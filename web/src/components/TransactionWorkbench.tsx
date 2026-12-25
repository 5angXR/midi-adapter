import type { ReactElement } from "react";
import { useEffect, useMemo, useState } from "react";

import type { WasmClient } from "../engine/wasmClient";
import type {
  AnnotationScope,
  AnnotationSuggestionDto,
  BitSlice,
  CapturedLogEntry,
  ColBehaviorDto,
  DirectedFrameDto,
  DissectReport,
  FieldAnnotation,
  FieldCodec,
  FieldConstraint,
  FieldRole,
  FrameAssistReport,
  LearnerFindingDto,
  MidiSpec,
  UsbDirWire,
  UsbPhaseDto,
  UserAnnotations,
} from "../types/protocol";
import { getSpecDev } from "../types/protocol";
import {
  arrLen,
  deleteAnnPreset,
  downloadTextFile,
  errToText,
  hexToBytes,
  isNumNaN,
  loadAnnPresets,
  readFileAsText,
  saveAnnPreset,
  toHexByte,
  toJsonStr,
} from "../utils/platform";
import type { SuggestedSubSplit } from "../utils/spanInspector";
import {
  formatScopeBadge,
  inferMinimalScope,
  makeEmptyScope,
  sameBitSlice,
  sameScope,
  scopeMatchesFrame,
} from "../utils/spanInspector";
import type { StepLockMap } from "../utils/stepSync";
import { applyStepLocks, setLockedField, unlockStepField } from "../utils/stepSync";
import { DissectorPane, roleLabel } from "./DissectorPane";
import { ActionBtn, FieldBox, FilePickBtn, SelectInput, TextInput } from "./FormPrimitives";
import type { ConstraintKind, ScopeMode } from "./StepAndFieldInspector";
import { StepAndFieldInspector } from "./StepAndFieldInspector";

function toDirectedFrames(entries: readonly CapturedLogEntry[]): readonly DirectedFrameDto[] {
  return entries.map((entry) => ({
    seq: entry.seq,
    ts_ms: entry.ts_ms,
    dir: entry.dir === "Host -> Dev" ? "host_to_dev" : "dev_to_host",
    bus: entry.bus,
    dev_addr: entry.dev_addr,
    bytes: entry.bytes,
  }));
}

function frameFingerprint(entry: CapturedLogEntry): string {
  const b = entry.bytes;
  const len = arrLen(b);
  const b0 = len > 0 ? (b[0] ?? 0) : 0;
  const b1 = len > 1 ? (b[1] ?? 0) : 0;
  const b2 = len > 2 ? (b[2] ?? 0) : 0;
  const b3 = len > 3 ? (b[3] ?? 0) : 0;
  return `${entry.dir}|${entry.bus}|${entry.dev_addr}|${len}|${b0}_${b1}_${b2}_${b3}`;
}

/**
 * Structure-aware stratified sampling for large captures: preserves rare control
 * frames (and ±2 transition neighbor windows) so mid-stream mode switches, section
 * markers, and NACKs are never lost in a sea of bulk data packets.
 */
function sampleForWork(
  entries: readonly CapturedLogEntry[],
  maxCnt: number,
): readonly CapturedLogEntry[] {
  const total = arrLen(entries);
  if (total <= maxCnt) {
    return entries;
  }
  const fpCnts = new Map<string, number>();
  const fps: string[] = [];
  for (let idx = 0; idx < total; idx += 1) {
    const entry = entries[idx];
    if (entry === undefined) {
      fps.push("");
      continue;
    }
    const fp = frameFingerprint(entry);
    fps.push(fp);
    fpCnts.set(fp, (fpCnts.get(fp) ?? 0) + 1);
  }

  const picked = new Uint8Array(total);
  const rareKeepCap = 12;
  const rareSeen = new Map<string, number>();
  let pickedCnt = 0;

  // 1. Keep rare fingerprints (<= 64 occurrences total) plus transition neighbor windows.
  for (let idx = 0; idx < total && pickedCnt < maxCnt; idx += 1) {
    const fp = fps[idx] ?? "";
    const cnt = fpCnts.get(fp) ?? 0;
    if (cnt > 0 && cnt <= 64) {
      const seen = rareSeen.get(fp) ?? 0;
      if (seen < rareKeepCap) {
        rareSeen.set(fp, seen + 1);
        const wStart = Math.max(0, idx - 2);
        const wEnd = Math.min(total - 1, idx + 2);
        for (let k = wStart; k <= wEnd && pickedCnt < maxCnt; k += 1) {
          if (picked[k] === 0) {
            picked[k] = 1;
            pickedCnt += 1;
          }
        }
      }
    }
  }

  // 2. Also capture the first occurrence of every distinct byte-4 transition (e.g. ACK 0x7F -> NACK 0x7E).
  const val4Seen = new Set<string>();
  for (let idx = 0; idx < total && pickedCnt < maxCnt; idx += 1) {
    const entry = entries[idx];
    if (entry === undefined || arrLen(entry.bytes) < 5) {
      continue;
    }
    if (arrLen(entry.bytes) > 16) {
      continue;
    }
    const key = `${fps[idx] ?? ""}|${entry.bytes[4] ?? 0}`;
    if (!val4Seen.has(key)) {
      val4Seen.add(key);
      const wStart = Math.max(0, idx - 2);
      const wEnd = Math.min(total - 1, idx + 4);
      for (let k = wStart; k <= wEnd && pickedCnt < maxCnt; k += 1) {
        if (picked[k] === 0) {
          picked[k] = 1;
          pickedCnt += 1;
        }
      }
    }
  }

  // 3. Keep contiguous head and tail anchors so bulk sequence/ACK chains stay intact.
  const remaining = maxCnt - pickedCnt;
  if (remaining > 0) {
    const headKeep = Math.min(total, Math.floor(remaining * 0.45));
    for (let idx = 0; idx < headKeep && pickedCnt < maxCnt; idx += 1) {
      if (picked[idx] === 0) {
        picked[idx] = 1;
        pickedCnt += 1;
      }
    }
    const tailKeep = Math.min(total, Math.floor(remaining * 0.2));
    for (let idx = Math.max(0, total - tailKeep); idx < total && pickedCnt < maxCnt; idx += 1) {
      if (picked[idx] === 0) {
        picked[idx] = 1;
        pickedCnt += 1;
      }
    }
    const midBudget = maxCnt - pickedCnt;
    if (midBudget > 0) {
      const stride = total / midBudget;
      for (let step = 0; step < midBudget; step += 1) {
        const idx = Math.min(total - 1, Math.floor(step * stride));
        if (picked[idx] === 0) {
          picked[idx] = 1;
          pickedCnt += 1;
        }
      }
    }
  }

  const out: CapturedLogEntry[] = [];
  for (let idx = 0; idx < total; idx += 1) {
    if (picked[idx] === 1) {
      const item = entries[idx];
      if (item !== undefined) {
        out.push(item);
      }
    }
  }
  return out;
}

function detectPhases(entries: readonly CapturedLogEntry[]): readonly UsbPhaseDto[] {
  const phases: UsbPhaseDto[] = [];
  let currBus = 0;
  let currAddr = 0;
  let hasCurr = false;
  let startIdx = 0;
  for (let idx = 0; idx < arrLen(entries); idx += 1) {
    const entry = entries[idx];
    if (entry === undefined || (entry.bus === 0 && entry.dev_addr === 0)) {
      continue;
    }
    if (!hasCurr) {
      currBus = entry.bus;
      currAddr = entry.dev_addr;
      startIdx = idx;
      hasCurr = true;
    } else if (currBus !== entry.bus || currAddr !== entry.dev_addr) {
      const phaseIdx = arrLen(phases);
      phases.push({
        phase_idx: phaseIdx,
        bus: currBus,
        dev_addr: currAddr,
        label: `阶段 #${phaseIdx + 1} [USB ${currBus}:${currAddr}] (${idx - startIdx} 帧)`,
        start_idx: startIdx,
        end_idx: idx,
        frame_cnt: idx - startIdx,
      });
      currBus = entry.bus;
      currAddr = entry.dev_addr;
      startIdx = idx;
    }
  }
  if (hasCurr) {
    const phaseIdx = arrLen(phases);
    const total = arrLen(entries);
    phases.push({
      phase_idx: phaseIdx,
      bus: currBus,
      dev_addr: currAddr,
      label: `阶段 #${phaseIdx + 1} [USB ${currBus}:${currAddr}] (${total - startIdx} 帧)`,
      start_idx: startIdx,
      end_idx: total,
      frame_cnt: total - startIdx,
    });
  }
  return phases;
}

function annKey(ann: FieldAnnotation): string {
  const bs =
    ann.bit_slice === null ? "" : `b${ann.bit_slice.bit_offset}_${ann.bit_slice.bit_width}`;
  return `${formatScopeBadge(ann.scope)}|${ann.start_col}-${ann.end_col}|${ann.role}|${bs}`;
}

function isSameTarget(a: FieldAnnotation, b: FieldAnnotation): boolean {
  return (
    a.start_col === b.start_col &&
    a.end_col === b.end_col &&
    sameScope(a.scope, b.scope) &&
    sameBitSlice(a.bit_slice, b.bit_slice)
  );
}

function upsertAnn(
  list: readonly FieldAnnotation[],
  next: FieldAnnotation,
): readonly FieldAnnotation[] {
  return [...list.filter((item) => !isSameTarget(item, next)), next];
}

export function TransactionWorkbench(props: {
  wasm: WasmClient;
  captureLog: readonly CapturedLogEntry[];
  specs: readonly MidiSpec[];
  onReplayWire: (bytes: Uint8Array) => void;
  onSaveAndOpenConsole: (devId: string, toml: string) => void;
}): ReactElement {
  const [annotations, setAnnotations] = useState<readonly FieldAnnotation[]>([]);
  const [selPhaseKey, setSelPhaseKey] = useState<string>("all");
  const [report, setReport] = useState<FrameAssistReport | null>(null);
  const [dissectReport, setDissectReport] = useState<DissectReport | null>(null);
  const [rawFindings, setRawFindings] = useState<readonly LearnerFindingDto[]>([]);
  const [stepLocks, setStepLocks] = useState<StepLockMap>({});
  const [excludedIdx, setExcludedIdx] = useState<readonly number[]>([]);

  const [selectedFamilyId, setSelectedFamilyId] = useState<string>("");
  const [sampleIdx, setSampleIdx] = useState<number>(0);
  const [framePage, setFramePage] = useState<number>(0);
  const [onlyUnexplained, setOnlyUnexplained] = useState<boolean>(false);
  const [inspectorTab, setInspectorTab] = useState<"field" | "step" | "timeline">("field");
  const [selectedFindingIdx, setSelectedFindingIdx] = useState<number | null>(null);
  const [showPresetDrawer, setShowPresetDrawer] = useState<boolean>(false);
  const [showExportDrawer, setShowExportDrawer] = useState<boolean>(false);

  const [editingKey, setEditingKey] = useState<string | null>(null);
  const [annStartStr, setAnnStartStr] = useState<string>("0");
  const [annEndStr, setAnnEndStr] = useState<string>("1");
  const [annRole, setAnnRole] = useState<FieldRole>("opcode");
  const [annLabel, setAnnLabel] = useState<string>("主指令码 Opcode");
  const [annCustomKey, setAnnCustomKey] = useState<string>("");
  const [annCodec, setAnnCodec] = useState<FieldCodec>("auto");
  const [annConstraintKind, setAnnConstraintKind] = useState<ConstraintKind>("auto");
  const [annStrideStr, setAnnStrideStr] = useState<string>("1");
  const [annModuloStr, setAnnModuloStr] = useState<string>("0");
  const [scopeMode, setScopeMode] = useState<ScopeMode>("global");
  const [customDir, setCustomDir] = useState<string>("any");
  const [customLenStr, setCustomLenStr] = useState<string>("");
  const [customMatchColStr, setCustomMatchColStr] = useState<string>("");
  const [customMatchHex, setCustomMatchHex] = useState<string>("");
  const [useBitSlice, setUseBitSlice] = useState<boolean>(false);
  const [bitOffsetStr, setBitOffsetStr] = useState<string>("0");
  const [bitWidthStr, setBitWidthStr] = useState<string>("1");

  const [presets, setPresets] = useState<Record<string, string>>(() => loadAnnPresets());
  const [presetName, setPresetName] = useState<string>("");

  const [mergeTargetId, setMergeTargetId] = useState<string>("");
  const [devId, setDevId] = useState<string>("my-dev-fw");
  const [devName, setDevName] = useState<string>("我的 MIDI 设备");
  const [txId, setTxId] = useState<string>("fw_update");
  const [txName, setTxName] = useState<string>("固件更新 / 事务流程");
  const [txToml, setTxToml] = useState<string>("");
  const [statusMsg, setStatusMsg] = useState<string>(
    "点 [一键智能预标注] 自动识别帧头/指令码/回显/校验, 或在左栏点任意帧做逐帧解码验证.",
  );

  const phases = useMemo(() => detectPhases(props.captureLog), [props.captureLog]);
  const activeCaptureLog = useMemo((): readonly CapturedLogEntry[] => {
    if (selPhaseKey === "all" || arrLen(phases) < 2) {
      return props.captureLog;
    }
    const idx = parseInt(selPhaseKey, 10);
    const chosen = phases.find((p) => p.phase_idx === idx);
    return chosen === undefined
      ? props.captureLog
      : props.captureLog.slice(chosen.start_idx, chosen.end_idx);
  }, [props.captureLog, phases, selPhaseKey]);

  const workCaptureLog = useMemo(() => sampleForWork(activeCaptureLog, 2048), [activeCaptureLog]);
  const isSampled = arrLen(activeCaptureLog) > arrLen(workCaptureLog);

  const findings = useMemo(() => applyStepLocks(rawFindings, stepLocks), [rawFindings, stepLocks]);

  // Inspect frame families & dynamic prefix tree when sampled capture changes.
  useEffect((): void => {
    if (arrLen(workCaptureLog) === 0) {
      setReport(null);
      return;
    }
    const resp = props.wasm.inspectFrames(toDirectedFrames(workCaptureLog), {
      fields: [],
    });
    if (resp.status === "frames_inspected") {
      setReport(resp.report);
      setSelectedFamilyId((prev) =>
        prev !== "" && !resp.report.families.some((f) => f.family_id === prev) ? "" : prev,
      );
    }
  }, [props.wasm, workCaptureLog]);

  // Debounced bi-directional sync on bounded sample so editing annotations stays instantaneous.
  useEffect((): (() => void) | undefined => {
    if (arrLen(workCaptureLog) === 0) {
      setRawFindings([]);
      setDissectReport(null);
      return undefined;
    }
    const timerId = window.setTimeout((): void => {
      const directed = toDirectedFrames(workCaptureLog);
      const learned = props.wasm.learnTransactions(directed, { fields: annotations });
      const nextFindings = learned.status === "tx_learned" ? learned.findings : [];
      setRawFindings(nextFindings);
      const dissected = props.wasm.dissectCapture(directed, { fields: annotations }, nextFindings);
      if (dissected.status === "capture_dissected") {
        setDissectReport(dissected.report);
      }
    }, 120);
    return (): void => {
      window.clearTimeout(timerId);
    };
  }, [props.wasm, workCaptureLog, annotations]);

  const dissectBySeq = useMemo(() => {
    const map = new Map<number, DissectReport["frames"][number]>();
    if (dissectReport !== null) {
      for (const f of dissectReport.frames) {
        map.set(f.seq, f);
      }
    }
    return map;
  }, [dissectReport]);

  const currFamily =
    report === null || selectedFamilyId === ""
      ? null
      : (report.families.find((f) => f.family_id === selectedFamilyId) ?? null);
  const sampleEntry = workCaptureLog[sampleIdx] ?? workCaptureLog[0];
  const currDir: UsbDirWire =
    sampleEntry === undefined
      ? "HostToDev"
      : sampleEntry.dir === "Host -> Dev"
        ? "HostToDev"
        : "DevToHost";
  const currBytes: readonly number[] = sampleEntry === undefined ? [] : sampleEntry.bytes;

  const activeBehaviors: readonly ColBehaviorDto[] =
    currFamily !== null
      ? currFamily.col_behaviors
      : report !== null
        ? (report.families.find((f) => f.sample_indices.includes(sampleIdx))?.col_behaviors ?? [])
        : [];

  const dissectedCurr =
    sampleEntry !== undefined ? (dissectBySeq.get(sampleEntry.seq) ?? null) : null;

  const activeBitSlice: BitSlice | null = useBitSlice
    ? {
        bit_offset: Math.max(0, parseInt(bitOffsetStr, 10) || 0),
        bit_width: Math.max(1, parseInt(bitWidthStr, 10) || 1),
      }
    : null;

  const buildCurrScope = (): AnnotationScope => {
    if (scopeMode === "global") {
      return makeEmptyScope();
    }
    if (scopeMode === "curr_family" && currFamily !== null) {
      return currFamily.scope;
    }
    if (scopeMode === "opcode_prefix") {
      const base = currFamily !== null ? currFamily.scope : null;
      return {
        dir: base !== null ? base.dir : currDir,
        exact_len: null,
        match_col: base !== null ? base.match_col : null,
        match_bytes: base !== null ? base.match_bytes : [],
      };
    }
    if (scopeMode === "dir_only") {
      return {
        dir: currFamily !== null ? currFamily.dir : currDir,
        exact_len: null,
        match_col: null,
        match_bytes: [],
      };
    }
    const parsedLen = parseInt(customLenStr, 10);
    const parsedCol = parseInt(customMatchColStr, 10);
    let matchBytes: number[] = [];
    if (customMatchHex.trim() !== "") {
      try {
        matchBytes = Array.from(hexToBytes(customMatchHex));
      } catch {
        matchBytes = [];
      }
    }
    return {
      dir: customDir === "h2d" ? "HostToDev" : customDir === "d2h" ? "DevToHost" : null,
      exact_len: isNumNaN(parsedLen) || parsedLen <= 0 ? null : parsedLen,
      match_col: isNumNaN(parsedCol) || parsedCol < 0 ? null : parsedCol,
      match_bytes: matchBytes,
    };
  };

  const customMatchHexErr = useMemo((): string => {
    if (scopeMode !== "custom_scope" || customMatchHex.trim() === "") {
      return "";
    }
    try {
      const parsed = hexToBytes(customMatchHex);
      if (arrLen(Array.from(parsed)) === 0) {
        return "未解析出有效字节";
      }
      return "";
    } catch (err) {
      return errToText(err);
    }
  }, [scopeMode, customMatchHex]);

  const handleAutoInferScope = (): void => {
    const res = inferMinimalScope(
      currDir,
      currBytes,
      currFamily !== null ? currFamily.scope : null,
      (report !== null ? report.families : []).map((fam) => ({
        scope: fam.scope,
        dir: fam.dir,
        frame_len: fam.frame_len,
      })),
    );
    const sc = res.scope;
    setScopeMode("custom_scope");
    setCustomDir(sc.dir === "HostToDev" ? "h2d" : sc.dir === "DevToHost" ? "d2h" : "any");
    setCustomLenStr(sc.exact_len === null ? "" : `${sc.exact_len}`);
    setCustomMatchColStr(sc.match_col === null ? "" : `${sc.match_col}`);
    setCustomMatchHex(sc.match_bytes.map((b) => toHexByte(b)).join(" "));
    setStatusMsg(res.reason);
  };

  const buildConstraint = (): FieldConstraint => {
    switch (annConstraintKind) {
      case "fixed_const":
        return { kind: "fixed_const" };
      case "wildcard_any":
        return { kind: "wildcard_any" };
      case "echo_req":
        return { kind: "echo_req" };
      case "increment":
        return {
          kind: "increment",
          stride: Math.max(1, parseInt(annStrideStr, 10) || 1),
          modulo: Math.max(0, parseInt(annModuloStr, 10) || 0),
        };
      default:
        return { kind: "auto" };
    }
  };

  const handleCommitAnn = (): void => {
    const startCol = parseInt(annStartStr, 10);
    const endCol = parseInt(annEndStr, 10);
    if (isNumNaN(startCol) || isNumNaN(endCol) || startCol < 0 || endCol <= startCol) {
      setStatusMsg("列范围无效: 需要满足 0 <= 起始列 < 结束列.");
      return;
    }
    const next: FieldAnnotation = {
      start_col: startCol,
      end_col: endCol,
      role: annRole,
      label: annLabel.trim() === "" ? roleLabel(annRole) : annLabel.trim(),
      custom_key: annRole === "custom" && annCustomKey.trim() !== "" ? annCustomKey.trim() : null,
      codec: annCodec,
      constraint: buildConstraint(),
      scope: buildCurrScope(),
      bit_slice: activeBitSlice,
    };
    const base =
      editingKey === null ? annotations : annotations.filter((item) => annKey(item) !== editingKey);
    setAnnotations(upsertAnn(base, next));
    setEditingKey(null);
    setStatusMsg(
      `已保存标注 [${startCol}..${endCol}) ${roleLabel(annRole)}, 已同步刷新解码与覆盖率.`,
    );
  };

  const handleSplitAnn = (): void => {
    const s = parseInt(annStartStr, 10);
    const e = parseInt(annEndStr, 10);
    if (isNumNaN(s) || isNumNaN(e) || e - s < 2 || editingKey === null) {
      return;
    }
    const target = annotations.find((item) => annKey(item) === editingKey);
    if (target === undefined) {
      return;
    }
    const mid = s + Math.floor((e - s) / 2);
    const rest = annotations.filter((item) => annKey(item) !== editingKey);
    setAnnotations([
      ...rest,
      { ...target, end_col: mid, label: `${target.label}_1`, bit_slice: null },
      { ...target, start_col: mid, label: `${target.label}_2`, bit_slice: null },
    ]);
    setEditingKey(null);
    setStatusMsg(`已拆分为 [${s}..${mid}) 与 [${mid}..${e}).`);
  };

  const loadIntoEditor = (ann: FieldAnnotation): void => {
    setInspectorTab("field");
    setEditingKey(annKey(ann));
    setAnnStartStr(`${ann.start_col}`);
    setAnnEndStr(`${ann.end_col}`);
    setAnnRole(ann.role);
    setAnnLabel(ann.label);
    setAnnCustomKey(ann.custom_key ?? "");
    setAnnCodec(ann.codec);
    setAnnConstraintKind(ann.constraint.kind);
    if (ann.constraint.kind === "increment") {
      setAnnStrideStr(`${ann.constraint.stride}`);
      setAnnModuloStr(`${ann.constraint.modulo}`);
    }
    if (ann.bit_slice !== null) {
      setUseBitSlice(true);
      setBitOffsetStr(`${ann.bit_slice.bit_offset}`);
      setBitWidthStr(`${ann.bit_slice.bit_width}`);
    } else {
      setUseBitSlice(false);
    }
    const sc = ann.scope;
    if (sc.dir === null && sc.exact_len === null && sc.match_col === null) {
      setScopeMode("global");
    } else if (currFamily !== null && sameScope(sc, currFamily.scope)) {
      setScopeMode("curr_family");
    } else {
      setScopeMode("custom_scope");
      setCustomDir(sc.dir === "HostToDev" ? "h2d" : sc.dir === "DevToHost" ? "d2h" : "any");
      setCustomLenStr(sc.exact_len === null ? "" : `${sc.exact_len}`);
      setCustomMatchColStr(sc.match_col === null ? "" : `${sc.match_col}`);
      setCustomMatchHex(sc.match_bytes.map((b) => toHexByte(b)).join(" "));
    }
  };

  const handleApplyAllPrimary = (): void => {
    if (report === null) {
      return;
    }
    const primaries = report.suggestions.filter((s) => s.layer === "primary");
    if (arrLen(primaries) === 0) {
      setStatusMsg("当前抓包暂无可自动采纳的主推荐标注.");
      return;
    }
    let next = [...annotations];
    for (const sug of primaries) {
      next = [...upsertAnn(next, sug.annotation)];
    }
    setAnnotations(next);
    setStatusMsg(`已一键采纳 ${arrLen(primaries)} 条智能预标注并实时完成逐帧校验.`);
  };

  const handleAcceptSuggestion = (sug: AnnotationSuggestionDto): void => {
    setAnnotations((prev) => upsertAnn(prev, sug.annotation));
    setStatusMsg(`已采纳: ${sug.annotation.label} (${sug.reason})`);
  };

  const handleApplySubSplits = (splits: readonly SuggestedSubSplit[]): void => {
    const scope = buildCurrScope();
    let next = [...annotations];
    for (const sp of splits) {
      const childAnn: FieldAnnotation = {
        start_col: sp.startCol,
        end_col: sp.endCol,
        role: sp.role,
        label: sp.label,
        custom_key: sp.role === "custom" ? `sub_${sp.startCol}_${sp.endCol}` : null,
        codec: sp.codec,
        constraint: { kind: "auto" },
        scope,
        bit_slice: null,
      };
      next = [...upsertAnn(next, childAnn)];
    }
    setAnnotations(next);
    setStatusMsg(`已嵌套添加 ${arrLen(splits)} 个子字段标注 (父字段已保留).`);
  };

  const handleSynthesizeTx = (): void => {
    const chosen = findings.filter((_, idx) => !excludedIdx.includes(idx));
    if (arrLen(chosen) === 0) {
      setStatusMsg("请至少保留 1 个识别步骤.");
      return;
    }
    const existingToml =
      mergeTargetId === ""
        ? null
        : props.specs.find((s) => getSpecDev(s).id === mergeTargetId) !== undefined
          ? txToml || null
          : null;
    const resp = props.wasm.synthesizeTxSpec({
      existingToml,
      devId,
      devName,
      txId,
      txName,
      findings: chosen,
    });
    if (resp.status === "spec_exported") {
      setTxToml(resp.toml);
      setShowExportDrawer(true);
      setStatusMsg(`已生成声明式事务配置 "${txId}".`);
    } else if (resp.status === "err") {
      setStatusMsg(`生成失败: ${resp.detail}`);
    }
  };

  const handleImportPreset = async (file: File): Promise<void> => {
    try {
      const parsed = JSON.parse(await readFileAsText(file)) as Partial<UserAnnotations>;
      if (Array.isArray(parsed.fields)) {
        setAnnotations(parsed.fields as FieldAnnotation[]);
        setStatusMsg(`已从 ${file.name} 导入 ${arrLen(parsed.fields)} 条标注.`);
      }
    } catch (err) {
      setStatusMsg(`导入失败: ${errToText(err)}`);
    }
  };

  const effectiveAnns =
    sampleEntry === undefined
      ? []
      : annotations.filter((item) => scopeMatchesFrame(item.scope, currDir, currBytes));
  const otherAnns =
    sampleEntry === undefined
      ? annotations
      : annotations.filter((item) => !scopeMatchesFrame(item.scope, currDir, currBytes));

  const pendingSuggestions =
    report === null
      ? []
      : report.suggestions.filter(
          (sug) => !annotations.some((item) => isSameTarget(item, sug.annotation)),
        );

  const covPct = dissectReport === null ? 0 : Math.round(dissectReport.coverage_pct);
  const filteredRows = useMemo(
    () =>
      workCaptureLog
        .map((entry, absIdx) => ({
          entry,
          absIdx,
          dis: dissectBySeq.get(entry.seq) ?? null,
        }))
        .filter((row) => !onlyUnexplained || row.dis?.status !== "explained"),
    [workCaptureLog, dissectBySeq, onlyUnexplained],
  );
  const pageSize = 100;
  const totalFramePages = Math.max(1, Math.ceil(arrLen(filteredRows) / pageSize));
  const safeFramePage = Math.min(framePage, totalFramePages - 1);
  const frameListRows = filteredRows.slice(
    safeFramePage * pageSize,
    safeFramePage * pageSize + pageSize,
  );

  return (
    <section className="panel-grid">
      <div className="card wb-topbar">
        <div className="card-head">
          <div className="row-gap">
            <strong>协议工作台</strong>
            {dissectReport !== null && (
              <span className={covPct === 100 ? "badge badge-live" : "badge"}>
                已解释 {dissectReport.explained_cnt}/{dissectReport.total_frames} ({covPct}%) · 部分{" "}
                {dissectReport.partial_cnt} · 未覆盖 {dissectReport.unmatched_cnt}
                {isSampled
                  ? ` · 预览抽样 ${arrLen(workCaptureLog)}/${arrLen(activeCaptureLog)}`
                  : ""}
              </span>
            )}
          </div>
          <div className="row-gap">
            <ActionBtn
              className="btn btn-accent btn-xs"
              label="一键智能预标注"
              title="按动态前缀树自动采纳全部主推荐标注"
              onClick={handleApplyAllPrimary}
            />
            <ActionBtn
              className={onlyUnexplained ? "btn btn-primary btn-xs" : "btn btn-secondary btn-xs"}
              label={onlyUnexplained ? "显示全部帧" : "仅看异常/未覆盖"}
              title="筛选出尚未完全解释的帧"
              onClick={(): void => setOnlyUnexplained((prev) => !prev)}
            />
            <ActionBtn
              className="btn btn-secondary btn-xs"
              label="模板"
              title="保存或导入导出标注模板"
              onClick={(): void => setShowPresetDrawer((prev) => !prev)}
            />
            <ActionBtn
              className="btn btn-secondary btn-xs"
              label="清空标注"
              title="清空全部标注"
              onClick={(): void => {
                setAnnotations([]);
                setEditingKey(null);
              }}
            />
            <ActionBtn
              className="btn btn-primary btn-xs"
              label="导出 .midispec.toml"
              title="从当前步骤列表合成并导出配置文件"
              onClick={handleSynthesizeTx}
            />
          </div>
        </div>
        <div className="progress-track">
          <div className="progress-fill" style={{ width: `${covPct}%` }} />
        </div>
        <p className="field-hint top-gap">{statusMsg}</p>

        {arrLen(phases) >= 2 && (
          <div className="cluster-list top-gap">
            <ActionBtn
              className={selPhaseKey === "all" ? "cluster-chip active" : "cluster-chip"}
              label={`全部阶段 (${arrLen(props.captureLog)} 帧)`}
              title="连贯学习跨重启全部阶段"
              onClick={(): void => {
                setSelPhaseKey("all");
                setSampleIdx(0);
              }}
            />
            {phases.map((phase) => (
              <ActionBtn
                key={`ph-${phase.phase_idx}`}
                className={
                  selPhaseKey === `${phase.phase_idx}` ? "cluster-chip active" : "cluster-chip"
                }
                label={phase.label}
                title="单独学习此 USB 阶段"
                onClick={(): void => {
                  setSelPhaseKey(`${phase.phase_idx}`);
                  setSampleIdx(0);
                }}
              />
            ))}
          </div>
        )}

        {showPresetDrawer && (
          <div className="inspector-box top-gap">
            <div className="row-gap">
              <div style={{ width: "200px" }}>
                <TextInput
                  currVal={presetName}
                  placeholder="模板名称"
                  onValChange={setPresetName}
                />
              </div>
              <ActionBtn
                className="btn btn-primary btn-xs"
                label="保存本地"
                title="保存到浏览器 localStorage"
                onClick={(): void => {
                  const clean = presetName.trim();
                  if (clean !== "") {
                    setPresets(saveAnnPreset(clean, toJsonStr({ fields: annotations })));
                    setPresetName("");
                  }
                }}
              />
              <ActionBtn
                className="btn btn-secondary btn-xs"
                label="导出 .ann.json"
                title="下载标注模板"
                onClick={(): void =>
                  downloadTextFile("frame-annotations.ann.json", toJsonStr({ fields: annotations }))
                }
              />
              <FilePickBtn
                accept=".json"
                label="导入 .ann.json"
                onFile={(file): void => {
                  void handleImportPreset(file);
                }}
              />
            </div>
            {arrLen(Object.keys(presets)) > 0 && (
              <div className="cluster-list top-gap">
                {Object.entries(presets).map(([name, json]) => (
                  <span key={`pr-${name}`} className="saved-chip">
                    <ActionBtn
                      className="btn btn-secondary btn-xs"
                      label={`载入: ${name}`}
                      title="载入此模板"
                      onClick={(): void => {
                        try {
                          const p = JSON.parse(json) as Partial<UserAnnotations>;
                          if (Array.isArray(p.fields)) {
                            setAnnotations(p.fields as FieldAnnotation[]);
                          }
                        } catch (err) {
                          setStatusMsg(`模板错误: ${errToText(err)}`);
                        }
                      }}
                    />
                    <ActionBtn
                      className="btn btn-danger btn-xs"
                      label="x"
                      title="删除模板"
                      onClick={(): void => setPresets(deleteAnnPreset(name))}
                    />
                  </span>
                ))}
              </div>
            )}
          </div>
        )}

        {showExportDrawer && (
          <div className="inspector-box top-gap">
            <div className="form-grid">
              <FieldBox label="设备 ID">
                <TextInput currVal={devId} placeholder="my-dev-fw" onValChange={setDevId} />
              </FieldBox>
              <FieldBox label="设备名">
                <TextInput
                  currVal={devName}
                  placeholder="我的 MIDI 设备"
                  onValChange={setDevName}
                />
              </FieldBox>
              <FieldBox label="事务 ID">
                <TextInput currVal={txId} placeholder="fw_update" onValChange={setTxId} />
              </FieldBox>
              <FieldBox label="事务名">
                <TextInput currVal={txName} placeholder="固件更新流程" onValChange={setTxName} />
              </FieldBox>
              {arrLen(props.specs) > 0 && (
                <FieldBox label="合并目标">
                  <SelectInput
                    currVal={mergeTargetId}
                    opts={[
                      { val: "", label: "新建独立设备配置" },
                      ...props.specs.map((s) => {
                        const id = getSpecDev(s).id;
                        return { val: id, label: id };
                      }),
                    ]}
                    onValChange={setMergeTargetId}
                  />
                </FieldBox>
              )}
            </div>
            {txToml !== "" && (
              <div className="top-gap">
                <div className="row-gap">
                  <ActionBtn
                    className="btn btn-primary btn-xs"
                    label="保存并前往 [3. 控制与回放] ->"
                    title="保存配置并打开回放执行器"
                    onClick={(): void => props.onSaveAndOpenConsole(devId, txToml)}
                  />
                  <ActionBtn
                    className="btn btn-secondary btn-xs"
                    label="下载 .midispec.toml"
                    title="下载到硬盘"
                    onClick={(): void => downloadTextFile(`${devId}.midispec.toml`, txToml)}
                  />
                  <ActionBtn
                    className="btn btn-secondary btn-xs"
                    label="收起"
                    title="收起导出面板"
                    onClick={(): void => setShowExportDrawer(false)}
                  />
                </div>
                <pre className="code-box">{txToml}</pre>
              </div>
            )}
          </div>
        )}
      </div>

      <div className="wb-grid">
        <aside className="wb-pane wb-left">
          {report !== null && arrLen(pendingSuggestions) > 0 && (
            <div className="suggest-panel">
              <span className="field-label">智能建议 ({arrLen(pendingSuggestions)})</span>
              <div className="chip-stack top-gap">
                {pendingSuggestions.slice(0, 6).map((sug) => (
                  <ActionBtn
                    key={sug.id}
                    className={
                      sug.layer === "primary" ? "suggest-chip primary" : "suggest-chip detail"
                    }
                    label={`[${sug.layer === "primary" ? "推荐" : "细分"}] ${sug.annotation.label} [${sug.annotation.start_col}..${sug.annotation.end_col})`}
                    title={sug.reason}
                    onClick={(): void => handleAcceptSuggestion(sug)}
                  />
                ))}
              </div>
            </div>
          )}

          {report !== null && arrLen(report.families) > 0 && (
            <div className="top-gap">
              <span className="field-label">帧族分组 ({arrLen(report.families)})</span>
              <div className="chip-stack top-gap">
                <ActionBtn
                  className={selectedFamilyId === "" ? "cluster-chip active" : "cluster-chip"}
                  label="全部帧族"
                  title="显示全部帧族"
                  onClick={(): void => {
                    setSelectedFamilyId("");
                    setScopeMode("global");
                  }}
                />
                {report.families.map((fam) => (
                  <ActionBtn
                    key={fam.family_id}
                    className={
                      selectedFamilyId === fam.family_id ? "cluster-chip active" : "cluster-chip"
                    }
                    label={fam.label}
                    title="定位到此帧族并默认局部作用域"
                    onClick={(): void => {
                      setSelectedFamilyId(fam.family_id);
                      setSampleIdx(fam.sample_indices[0] ?? 0);
                      setScopeMode("curr_family");
                    }}
                  />
                ))}
              </div>
            </div>
          )}

          <div className="top-gap">
            <span className="field-label">
              帧流 ({safeFramePage + 1}/{totalFramePages} 页, 共 {arrLen(filteredRows)} 帧)
            </span>
            <div className="chip-stack top-gap">
              {frameListRows.map((row) => {
                const icon =
                  row.dis?.status === "explained"
                    ? "[OK]"
                    : row.dis?.status === "partial"
                      ? "[!]"
                      : "[ ]";
                return (
                  <ActionBtn
                    key={`fl-${row.entry.seq}-${row.absIdx}`}
                    className={row.absIdx === sampleIdx ? "frame-item active" : "frame-item"}
                    label={`${icon} #${row.entry.seq} ${row.entry.dir === "Host -> Dev" ? "上位机" : "下位机"} ${arrLen(row.entry.bytes)}B`}
                    title={row.dis === null ? "" : row.dis.note}
                    onClick={(): void => {
                      setSampleIdx(row.absIdx);
                      if (row.dis !== null && row.dis.finding_idx !== null) {
                        setSelectedFindingIdx(row.dis.finding_idx);
                      }
                    }}
                  />
                );
              })}
            </div>
            {totalFramePages > 1 && (
              <div className="row-gap top-gap">
                <ActionBtn
                  className="btn btn-secondary btn-xs"
                  label="上页"
                  title="上一页 100 帧"
                  onClick={(): void => setFramePage(Math.max(0, safeFramePage - 1))}
                />
                <ActionBtn
                  className="btn btn-secondary btn-xs"
                  label="下页"
                  title="下一页 100 帧"
                  onClick={(): void =>
                    setFramePage(Math.min(totalFramePages - 1, safeFramePage + 1))
                  }
                />
              </div>
            )}
          </div>
        </aside>

        <DissectorPane
          sampleEntry={sampleEntry}
          sampleSeqList={workCaptureLog}
          currFamily={currFamily}
          activeBehaviors={activeBehaviors}
          dissectedFrame={dissectedCurr}
          annotations={annotations}
          selStartStr={annStartStr}
          selEndStr={annEndStr}
          activeBitSlice={activeBitSlice}
          activeCodec={annCodec}
          onSelectSpan={(lo, hi): void => {
            setAnnStartStr(`${lo}`);
            setAnnEndStr(`${hi}`);
            setEditingKey(null);
            setInspectorTab("field");
          }}
          onPickCodec={setAnnCodec}
          onApplySubSplits={handleApplySubSplits}
          onEditAnn={loadIntoEditor}
          onReplayWire={props.onReplayWire}
        />

        <StepAndFieldInspector
          inspectorTab={inspectorTab}
          onTabChange={setInspectorTab}
          timeline={report !== null ? (report.timeline ?? []) : []}
          editingKey={editingKey}
          annStartStr={annStartStr}
          annEndStr={annEndStr}
          annRole={annRole}
          annLabel={annLabel}
          annCustomKey={annCustomKey}
          annCodec={annCodec}
          annConstraintKind={annConstraintKind}
          annStrideStr={annStrideStr}
          annModuloStr={annModuloStr}
          scopeMode={scopeMode}
          customDir={customDir}
          customLenStr={customLenStr}
          customMatchColStr={customMatchColStr}
          customMatchHex={customMatchHex}
          customMatchHexErr={customMatchHexErr}
          onAutoInferScope={handleAutoInferScope}
          useBitSlice={useBitSlice}
          bitOffsetStr={bitOffsetStr}
          bitWidthStr={bitWidthStr}
          onStartChange={setAnnStartStr}
          onEndChange={setAnnEndStr}
          onRoleChange={setAnnRole}
          onLabelChange={setAnnLabel}
          onCustomKeyChange={setAnnCustomKey}
          onCodecChange={setAnnCodec}
          onConstraintKindChange={setAnnConstraintKind}
          onStrideChange={setAnnStrideStr}
          onModuloChange={setAnnModuloStr}
          onScopeModeChange={setScopeMode}
          onCustomDirChange={setCustomDir}
          onCustomLenChange={setCustomLenStr}
          onCustomMatchColChange={setCustomMatchColStr}
          onCustomMatchHexChange={setCustomMatchHex}
          onToggleBitSlice={setUseBitSlice}
          onBitOffsetChange={setBitOffsetStr}
          onBitWidthChange={setBitWidthStr}
          onCommitAnn={handleCommitAnn}
          onSplitAnn={handleSplitAnn}
          onCancelEdit={(): void => setEditingKey(null)}
          effectiveAnns={effectiveAnns}
          otherAnns={otherAnns}
          annKeyFn={annKey}
          onLoadAnn={loadIntoEditor}
          onDeleteAnn={(key): void => {
            setAnnotations((prev) => prev.filter((item) => annKey(item) !== key));
            if (editingKey === key) {
              setEditingKey(null);
            }
          }}
          findings={findings}
          selectedFindingIdx={selectedFindingIdx}
          excludedIdx={excludedIdx}
          stepLocks={stepLocks}
          onSelectFinding={setSelectedFindingIdx}
          onToggleExclude={(idx): void =>
            setExcludedIdx((prev) =>
              prev.includes(idx) ? prev.filter((item) => item !== idx) : [...prev, idx],
            )
          }
          onLockField={(finding, key, nextVal): void =>
            setStepLocks((prev) => setLockedField(prev, finding, key, nextVal))
          }
          onUnlockField={(finding, key): void =>
            setStepLocks((prev) => unlockStepField(prev, finding, key))
          }
          onReplayWire={props.onReplayWire}
        />
      </div>
    </section>
  );
}
