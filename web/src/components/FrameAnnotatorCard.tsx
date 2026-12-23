import type { ReactElement } from "react";
import { useEffect, useState } from "react";

import type { WasmClient } from "../engine/wasmClient";
import type {
  AnnotationScope,
  AnnotationSuggestionDto,
  BitSlice,
  CapturedLogEntry,
  ColBehaviorDto,
  ColBehaviorKind,
  DirectedFrameDto,
  FieldAnnotation,
  FieldCodec,
  FieldConstraint,
  FieldRole,
  FrameAssistReport,
  UsbDirWire,
  UserAnnotations,
} from "../types/protocol";
import {
  arrLen,
  bindWindowMouseUp,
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
import {
  byteToAsciiChar,
  findColAnn,
  formatConstraintBadge,
  formatScopeBadge,
  inspectByteSpan,
  makeEmptyScope,
  sameBitSlice,
  sameScope,
  scopeMatchesFrame,
} from "../utils/spanInspector";
import {
  ActionBtn,
  ByteCellBtn,
  CheckToggle,
  FieldBox,
  FilePickBtn,
  SelectInput,
  TextInput,
} from "./FormPrimitives";

const ROLE_META: readonly { role: FieldRole; label: string; color: string }[] = [
  { role: "header", label: "帧头 Header", color: "#334155" },
  { role: "model_id", label: "机型/标识 ModelId", color: "#475569" },
  { role: "opcode", label: "主指令码 Opcode", color: "#7c3aed" },
  { role: "sub_opcode", label: "子指令码 SubOp", color: "#6d28d9" },
  { role: "address", label: "地址/偏移 Address", color: "#0284c7" },
  { role: "seq_ctr", label: "包序号 SeqCtr", color: "#d97706" },
  { role: "total_cnt", label: "总数/分片 Total", color: "#b45309" },
  { role: "len", label: "长度 Len", color: "#0d9488" },
  { role: "status_ack", label: "状态/ACK Status", color: "#0891b2" },
  { role: "payload", label: "数据载荷 Payload", color: "#059669" },
  { role: "padding", label: "填充 Padding", color: "#64748b" },
  { role: "checksum", label: "校验和 Checksum", color: "#dc2626" },
  { role: "custom", label: "自定义 Custom", color: "#be185d" },
  { role: "ignore", label: "忽略 Ignore", color: "#3f3f46" },
];

const CODEC_OPTS: readonly { val: FieldCodec; label: string }[] = [
  { val: "auto", label: "自动推断 Auto" },
  { val: "raw_bytes", label: "原始字节 RawBytes" },
  { val: "ascii", label: "ASCII 文本" },
  { val: "u8", label: "U8 单字节" },
  { val: "u16_be", label: "U16 大端 BE" },
  { val: "u16_le", label: "U16 小端 LE" },
  { val: "u24_be", label: "U24 大端 BE" },
  { val: "u24_le", label: "U24 小端 LE" },
  { val: "u32_be", label: "U32 大端 BE" },
  { val: "u32_le", label: "U32 小端 LE" },
  { val: "midi_u7_be", label: "MIDI 7-bit 大端" },
  { val: "midi_u7_le", label: "MIDI 7-bit 小端" },
  { val: "nibble_be", label: "Nibble 高低半字节 BE" },
  { val: "nibble_le", label: "Nibble 低高半字节 LE" },
];

type ScopeMode = "global" | "curr_family" | "opcode_prefix" | "dir_only" | "custom_scope";
type ConstraintKind = FieldConstraint["kind"];

const SCOPE_OPTS: readonly { val: ScopeMode; label: string }[] = [
  { val: "global", label: "全局通用 (全部帧)" },
  { val: "curr_family", label: "仅当前帧族 (方向+指令+长度)" },
  { val: "opcode_prefix", label: "同方向+指令码 (不限长度)" },
  { val: "dir_only", label: "仅同方向全部帧" },
  { val: "custom_scope", label: "手动自定义作用域" },
];

const CONSTRAINT_OPTS: readonly { val: ConstraintKind; label: string }[] = [
  { val: "auto", label: "自动推断" },
  { val: "fixed_const", label: "固定常量 (严格匹配)" },
  { val: "wildcard_any", label: "动态通配 ?? (忽略变动)" },
  { val: "echo_req", label: "请求/响应回显 ($seq/回显)" },
  { val: "increment", label: "递增步长 (手动指定)" },
];

export function roleColor(role: FieldRole): string {
  const hit = ROLE_META.find((item) => item.role === role);
  return hit === undefined ? "#334155" : hit.color;
}

export function roleLabel(role: FieldRole): string {
  const hit = ROLE_META.find((item) => item.role === role);
  return hit === undefined ? role : hit.label;
}

function behaviorBadge(kind: ColBehaviorKind): string {
  switch (kind) {
    case "sysex_framing":
      return "界";
    case "const":
      return "恒";
    case "ascii_const":
      return "A";
    case "echo_peer":
      return "回";
    case "seq_inc":
      return "+1";
    case "addr_stride":
      return "+步";
    case "len_match":
      return "长";
    case "checksum":
      return "校";
    case "high_entropy":
      return "熵";
    case "varying":
      return "变";
  }
}

function sampleForInspect(entries: readonly CapturedLogEntry[]): readonly CapturedLogEntry[] {
  const maxInspect = 8192;
  const total = arrLen(entries);
  if (total <= maxInspect) {
    return entries;
  }
  const headKeep = 2048;
  const tailKeep = 1024;
  const midKeep = maxInspect - headKeep - tailKeep;
  const midSpan = total - headKeep - tailKeep;
  const out: CapturedLogEntry[] = [...entries.slice(0, headKeep)];
  for (let idx = 0; idx < midKeep; idx += 1) {
    const pick = headKeep + Math.floor((idx * midSpan) / midKeep);
    const item = entries[pick];
    if (item !== undefined) {
      out.push(item);
    }
  }
  out.push(...entries.slice(total - tailKeep));
  return out;
}

function toDirectedFrames(entries: readonly CapturedLogEntry[]): readonly DirectedFrameDto[] {
  return entries.map((entry) => ({
    seq: entry.seq,
    ts_ms: entry.ts_ms,
    dir: entry.dir === "Host -> Dev" ? "host_to_dev" : "dev_to_host",
    bytes: entry.bytes,
  }));
}

function toDirWire(dir: CapturedLogEntry["dir"]): UsbDirWire {
  return dir === "Host -> Dev" ? "HostToDev" : "DevToHost";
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
  const filtered = list.filter((item) => !isSameTarget(item, next));
  return [...filtered, next];
}

function buildPresetJson(fields: readonly FieldAnnotation[]): string {
  const payload: UserAnnotations = { fields };
  return toJsonStr(payload);
}

export function FrameAnnotatorCard(props: {
  wasm: WasmClient;
  captureLog: readonly CapturedLogEntry[];
  annotations: readonly FieldAnnotation[];
  onChangeAnnotations: (next: readonly FieldAnnotation[]) => void;
  onRunLearners: () => void;
  statusMsg: string;
  onStatusMsg: (msg: string) => void;
}): ReactElement {
  const [report, setReport] = useState<FrameAssistReport | null>(null);
  const [selectedFamilyId, setSelectedFamilyId] = useState<string>("");
  const [sampleIdx, setSampleIdx] = useState<number>(0);
  const [showSuggestDrawer, setShowSuggestDrawer] = useState<boolean>(true);
  const [showAlignMatrix, setShowAlignMatrix] = useState<boolean>(true);
  const [showPresetDrawer, setShowPresetDrawer] = useState<boolean>(false);

  const [dragAnchor, setDragAnchor] = useState<number | null>(null);
  const [isDragging, setIsDragging] = useState<boolean>(false);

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

  useEffect((): void => {
    if (arrLen(props.captureLog) === 0) {
      setReport(null);
      return;
    }
    const resp = props.wasm.inspectFrames(toDirectedFrames(sampleForInspect(props.captureLog)), {
      fields: [],
    });
    if (resp.status === "frames_inspected") {
      setReport(resp.report);
      setSelectedFamilyId((prev) =>
        prev !== "" && !resp.report.families.some((f) => f.family_id === prev) ? "" : prev,
      );
    }
  }, [props.wasm, props.captureLog]);

  useEffect((): (() => void) => {
    return bindWindowMouseUp((): void => {
      setIsDragging(false);
    });
  }, []);

  const currFamily =
    report === null || selectedFamilyId === ""
      ? null
      : (report.families.find((f) => f.family_id === selectedFamilyId) ?? null);

  const sampleEntry =
    props.captureLog[sampleIdx] ??
    props.captureLog.find((item) => item.dir === "Host -> Dev") ??
    props.captureLog[0];

  const currDir: UsbDirWire = sampleEntry === undefined ? "HostToDev" : toDirWire(sampleEntry.dir);
  const currBytes: readonly number[] = sampleEntry === undefined ? [] : sampleEntry.bytes;

  const selStart = parseInt(annStartStr, 10);
  const selEnd = parseInt(annEndStr, 10);
  const hasValidSel =
    !isNumNaN(selStart) &&
    !isNumNaN(selEnd) &&
    selStart >= 0 &&
    selEnd > selStart &&
    selEnd <= arrLen(currBytes);

  const activeBitSlice: BitSlice | null = useBitSlice
    ? {
        bit_offset: Math.max(0, parseInt(bitOffsetStr, 10) || 0),
        bit_width: Math.max(1, parseInt(bitWidthStr, 10) || 1),
      }
    : null;

  const inspectResult =
    hasValidSel && sampleEntry !== undefined
      ? inspectByteSpan({
          currBytes,
          familySamples: currFamily !== null ? currFamily.sample_frames : [currBytes],
          pairedBytes: currFamily !== null ? currFamily.paired_sample : null,
          startCol: selStart,
          endCol: selEnd,
          bitSlice: activeBitSlice,
        })
      : null;

  const activeFamilyBehaviors: readonly ColBehaviorDto[] =
    currFamily !== null
      ? currFamily.col_behaviors
      : report !== null && sampleEntry !== undefined
        ? (report.families.find((f) => f.sample_indices.includes(sampleIdx))?.col_behaviors ?? [])
        : [];

  const selectSpan = (lo: number, hi: number): void => {
    setAnnStartStr(`${lo}`);
    setAnnEndStr(`${hi}`);
    setEditingKey(null);
  };

  const handleDragStart = (col: number): void => {
    setDragAnchor(col);
    setIsDragging(true);
    selectSpan(col, col + 1);
  };

  const handleDragHover = (col: number): void => {
    if (!isDragging || dragAnchor === null) {
      return;
    }
    const lo = Math.min(dragAnchor, col);
    const hi = Math.max(dragAnchor, col) + 1;
    setAnnStartStr(`${lo}`);
    setAnnEndStr(`${hi}`);
  };

  const handleDragEnd = (col: number): void => {
    if (isDragging && dragAnchor !== null) {
      const lo = Math.min(dragAnchor, col);
      const hi = Math.max(dragAnchor, col) + 1;
      selectSpan(lo, hi);
      setIsDragging(false);
    }
  };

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

  const handleCommitAnnotation = (): void => {
    if (isNumNaN(selStart) || isNumNaN(selEnd) || selStart < 0 || selEnd <= selStart) {
      props.onStatusMsg("列范围无效: 需要满足 0 <= 起始列 < 结束列.");
      return;
    }
    if (scopeMode === "custom_scope" && customMatchHex.trim() !== "") {
      try {
        hexToBytes(customMatchHex);
      } catch (err) {
        props.onStatusMsg(`自定义匹配字节 Hex 无效: ${errToText(err)}`);
        return;
      }
    }
    const next: FieldAnnotation = {
      start_col: selStart,
      end_col: selEnd,
      role: annRole,
      label: annLabel.trim() === "" ? roleLabel(annRole) : annLabel.trim(),
      custom_key: annRole === "custom" && annCustomKey.trim() !== "" ? annCustomKey.trim() : null,
      codec: annCodec,
      constraint: buildConstraint(),
      scope: buildCurrScope(),
      bit_slice: activeBitSlice,
    };
    const base =
      editingKey === null
        ? props.annotations
        : props.annotations.filter((item) => annKey(item) !== editingKey);
    props.onChangeAnnotations(upsertAnn(base, next));
    setEditingKey(null);
    props.onStatusMsg(
      `已保存标注 [${selStart}..${selEnd}) ${roleLabel(annRole)} (${formatScopeBadge(next.scope)}).`,
    );
  };

  const handleSplitEditing = (): void => {
    if (!hasValidSel || selEnd - selStart < 2 || editingKey === null) {
      return;
    }
    const target = props.annotations.find((item) => annKey(item) === editingKey);
    if (target === undefined) {
      return;
    }
    const mid = selStart + Math.floor((selEnd - selStart) / 2);
    const left: FieldAnnotation = {
      ...target,
      end_col: mid,
      label: `${target.label}_1`,
      bit_slice: null,
    };
    const right: FieldAnnotation = {
      ...target,
      start_col: mid,
      label: `${target.label}_2`,
      bit_slice: null,
    };
    const rest = props.annotations.filter((item) => annKey(item) !== editingKey);
    props.onChangeAnnotations([...rest, left, right]);
    setEditingKey(null);
    props.onStatusMsg(`已拆分为 [${selStart}..${mid}) 与 [${mid}..${selEnd}).`);
  };

  const loadIntoEditor = (ann: FieldAnnotation): void => {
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
    props.onStatusMsg(`正在编辑标注 [${ann.start_col}..${ann.end_col}) ${ann.label}.`);
  };

  const handleApplyAllPrimary = (): void => {
    if (report === null) {
      return;
    }
    const primaries = report.suggestions.filter((s) => s.layer === "primary");
    if (arrLen(primaries) === 0) {
      props.onStatusMsg("当前抓包暂无可自动采纳的主推荐标注.");
      return;
    }
    let next = [...props.annotations];
    for (const sug of primaries) {
      next = [...upsertAnn(next, sug.annotation)];
    }
    props.onChangeAnnotations(next);
    props.onStatusMsg(
      `已一键采纳 ${arrLen(primaries)} 条智能预标注 (含公共帧头/指令码/回显/步长等). 你可随时点击任意标注微调, 或直接运行学习器.`,
    );
  };

  const handleAcceptSuggestion = (sug: AnnotationSuggestionDto): void => {
    props.onChangeAnnotations(upsertAnn(props.annotations, sug.annotation));
    if (sug.family_id !== null && report !== null) {
      const fam = report.families.find((f) => f.family_id === sug.family_id);
      if (fam !== undefined) {
        setSelectedFamilyId(fam.family_id);
        setSampleIdx(fam.sample_indices[0] ?? 0);
      }
    }
    props.onStatusMsg(`已采纳建议: ${sug.annotation.label} (${sug.reason}).`);
  };

  const handleSelectFamily = (famId: string): void => {
    setSelectedFamilyId(famId);
    if (famId === "" || report === null) {
      setScopeMode("global");
      return;
    }
    const fam = report.families.find((f) => f.family_id === famId);
    if (fam !== undefined) {
      setSampleIdx(fam.sample_indices[0] ?? 0);
      setScopeMode("curr_family");
      setCustomDir(fam.dir === "HostToDev" ? "h2d" : "d2h");
      setCustomLenStr(`${fam.frame_len}`);
    }
  };

  const handleSavePreset = (): void => {
    const clean = presetName.trim();
    if (clean === "") {
      props.onStatusMsg("请输入标注模板名称.");
      return;
    }
    const updated = saveAnnPreset(clean, buildPresetJson(props.annotations));
    setPresets(updated);
    setPresetName("");
    props.onStatusMsg(`已保存标注模板 "${clean}".`);
  };

  const handleImportPresetFile = async (file: File): Promise<void> => {
    try {
      const text = await readFileAsText(file);
      const parsed = JSON.parse(text) as Partial<UserAnnotations>;
      if (!Array.isArray(parsed.fields)) {
        props.onStatusMsg("模板文件格式无效: 缺少 fields 数组.");
        return;
      }
      props.onChangeAnnotations(parsed.fields as FieldAnnotation[]);
      props.onStatusMsg(`已从 ${file.name} 导入 ${arrLen(parsed.fields)} 条标注.`);
    } catch (err) {
      props.onStatusMsg(`导入模板失败: ${errToText(err)}`);
    }
  };

  const effectiveAnns =
    sampleEntry === undefined
      ? []
      : props.annotations.filter((item) => scopeMatchesFrame(item.scope, currDir, currBytes));
  const otherAnns =
    sampleEntry === undefined
      ? props.annotations
      : props.annotations.filter((item) => !scopeMatchesFrame(item.scope, currDir, currBytes));

  const pendingSuggestions =
    report === null
      ? []
      : report.suggestions.filter(
          (sug) => !props.annotations.some((item) => isSameTarget(item, sug.annotation)),
        );

  const jumpChoices = props.captureLog.slice(0, 200).map((entry, idx) => ({
    val: `${idx}`,
    label: `#${entry.seq} [${entry.dir === "Host -> Dev" ? "H->D" : "D->H"}] (${arrLen(entry.bytes)}B)`,
  }));

  const currCols = currBytes.map((byteVal, colPos) => ({
    colPos,
    byteVal,
    colKey: `c-${sampleEntry?.seq ?? 0}-${colPos}`,
  }));

  const alignRows: readonly {
    rowKey: string;
    label: string;
    cells: readonly { cellKey: string; colPos: number; val: number | undefined }[];
    isPeer: boolean;
  }[] =
    currFamily === null
      ? []
      : [
          ...currFamily.sample_frames.slice(0, 6).map((bytes, idx) => {
            const rowKey = `fam-${currFamily.family_id}-${currFamily.sample_indices[idx] ?? idx}`;
            return {
              rowKey,
              label: `#${props.captureLog[currFamily.sample_indices[idx] ?? 0]?.seq ?? idx + 1}`,
              cells: currCols.map((col) => ({
                cellKey: `${rowKey}-c${col.colPos}`,
                colPos: col.colPos,
                val: bytes[col.colPos],
              })),
              isPeer: false,
            };
          }),
          ...(currFamily.paired_sample !== null
            ? [
                {
                  rowKey: `peer-${currFamily.family_id}`,
                  label: currFamily.dir === "HostToDev" ? "配对响应" : "配对请求",
                  cells: currCols.map((col) => ({
                    cellKey: `peer-${currFamily.family_id}-c${col.colPos}`,
                    colPos: col.colPos,
                    val: currFamily.paired_sample?.[col.colPos],
                  })),
                  isPeer: true,
                },
              ]
            : []),
        ];

  return (
    <div className="card">
      <div className="card-head">
        <h2>第 1 步: 智能帧结构标注 (分层作用域 + 实时解码)</h2>
        <div className="row-gap">
          <ActionBtn
            className="btn btn-accent"
            label="一键智能预标注"
            title="自动采纳全部主推荐标注 (公共帧头/指令码/回显/步长/校验)"
            onClick={handleApplyAllPrimary}
          />
          <ActionBtn
            className="btn btn-primary"
            label="运行注册式学习器"
            title="按当前分层标注运行全部已注册学习器"
            onClick={props.onRunLearners}
          />
          <ActionBtn
            className="btn btn-secondary"
            label={showPresetDrawer ? "收起模板" : "模板管理"}
            title="保存, 载入或导入导出 JSON 标注模板"
            onClick={(): void => setShowPresetDrawer((prev) => !prev)}
          />
          <ActionBtn
            className="btn btn-secondary"
            label="清空标注"
            title="清空全部标注"
            onClick={(): void => {
              props.onChangeAnnotations([]);
              setEditingKey(null);
            }}
          />
        </div>
      </div>

      <p className="muted">
        {props.statusMsg} | 当前参与分析: <strong>{arrLen(props.captureLog)}</strong> 帧 | 已标注:{" "}
        <strong>{arrLen(props.annotations)}</strong> 条
      </p>

      {showPresetDrawer && (
        <div className="inspector-box top-gap">
          <div className="row-gap">
            <div style={{ width: "220px" }}>
              <TextInput
                currVal={presetName}
                placeholder="输入模板名称, 例如 Voclas 固件"
                onValChange={setPresetName}
              />
            </div>
            <ActionBtn
              className="btn btn-primary btn-xs"
              label="保存为本地模板"
              title="将当前全部标注保存到浏览器 localStorage"
              onClick={handleSavePreset}
            />
            <ActionBtn
              className="btn btn-secondary btn-xs"
              label="导出 .ann.json"
              title="下载 JSON 格式标注模板"
              onClick={(): void =>
                downloadTextFile("frame-annotations.ann.json", buildPresetJson(props.annotations))
              }
            />
            <FilePickBtn
              accept=".json"
              label="导入 .ann.json"
              onFile={(file): void => {
                void handleImportPresetFile(file);
              }}
            />
          </div>
          {arrLen(Object.keys(presets)) > 0 && (
            <div className="cluster-list top-gap">
              {Object.entries(presets).map(([name, json]) => (
                <span key={`preset-${name}`} className="saved-chip">
                  <ActionBtn
                    className="btn btn-secondary btn-xs"
                    label={`载入: ${name}`}
                    title="用此模板覆盖当前标注"
                    onClick={(): void => {
                      try {
                        const parsed = JSON.parse(json) as Partial<UserAnnotations>;
                        if (Array.isArray(parsed.fields)) {
                          props.onChangeAnnotations(parsed.fields as FieldAnnotation[]);
                          props.onStatusMsg(`已载入模板 "${name}".`);
                        }
                      } catch (err) {
                        props.onStatusMsg(`模板解析失败: ${errToText(err)}`);
                      }
                    }}
                  />
                  <ActionBtn
                    className="btn btn-danger btn-xs"
                    label="x"
                    title={`删除模板 ${name}`}
                    onClick={(): void => setPresets(deleteAnnPreset(name))}
                  />
                </span>
              ))}
            </div>
          )}
        </div>
      )}

      {report !== null && arrLen(pendingSuggestions) > 0 && (
        <div className="suggest-panel top-gap">
          <div className="card-head">
            <span className="field-label">
              智能辅助发现 ({arrLen(pendingSuggestions)} 条待采纳建议, 点击单条即可采纳)
            </span>
            <ActionBtn
              className="btn btn-secondary btn-xs"
              label={showSuggestDrawer ? "收起" : "展开"}
              title="展开或收起智能建议详情"
              onClick={(): void => setShowSuggestDrawer((prev) => !prev)}
            />
          </div>
          {showSuggestDrawer && (
            <div className="suggest-list top-gap">
              {pendingSuggestions.slice(0, 16).map((sug) => {
                const tierTag = sug.layer === "primary" ? "推荐" : "细分";
                const sugLabel = `[${tierTag}] [${formatScopeBadge(sug.annotation.scope)}] [${sug.annotation.start_col}..${sug.annotation.end_col}) ${sug.annotation.label} (${Math.round(sug.confidence * 100)}%) ${sug.reason}`;
                return (
                  <ActionBtn
                    key={sug.id}
                    className={
                      sug.layer === "primary" ? "suggest-chip primary" : "suggest-chip detail"
                    }
                    label={sugLabel}
                    title={`点击采纳: ${sug.annotation.label}`}
                    onClick={(): void => handleAcceptSuggestion(sug)}
                  />
                );
              })}
            </div>
          )}
        </div>
      )}

      {report !== null && arrLen(report.families) > 0 && (
        <div className="top-gap">
          <span className="field-label">自动帧族分组 (点选后可单独标注该类帧的专属字段):</span>
          <div className="cluster-list top-gap">
            <ActionBtn
              className={selectedFamilyId === "" ? "cluster-chip active" : "cluster-chip"}
              label={`全部抓包帧 (${arrLen(props.captureLog)})`}
              title="查看全部抓包帧并默认编辑全局标注"
              onClick={(): void => handleSelectFamily("")}
            />
            {report.families.map((fam) => (
              <ActionBtn
                key={fam.family_id}
                className={
                  selectedFamilyId === fam.family_id ? "cluster-chip active" : "cluster-chip"
                }
                label={fam.paired_family_id !== null ? `${fam.label} <-> 配对` : fam.label}
                title="切换到此帧族并查看多帧对齐透视表"
                onClick={(): void => handleSelectFamily(fam.family_id)}
              />
            ))}
          </div>
        </div>
      )}

      <div className="legend-row top-gap">
        {ROLE_META.map((item) => (
          <span key={item.role} className="legend-chip">
            <ActionBtn
              className="legend-dot"
              label=""
              title={`快速选择角色: ${item.label}`}
              bgColor={item.color}
              onClick={(): void => {
                setAnnRole(item.role);
                setAnnLabel(item.label);
              }}
            />
            {item.label}
          </span>
        ))}
      </div>

      {sampleEntry !== undefined ? (
        <div className="top-gap">
          <div className="row-gap">
            <FieldBox label="当前预览示例帧">
              <SelectInput
                currVal={`${Math.min(sampleIdx, Math.max(0, arrLen(jumpChoices) - 1))}`}
                opts={jumpChoices}
                onValChange={(val): void => setSampleIdx(parseInt(val, 10))}
              />
            </FieldBox>
            <ActionBtn
              className="btn btn-secondary btn-xs"
              label="上一帧"
              title="查看上一帧"
              onClick={(): void => setSampleIdx((prev) => Math.max(0, prev - 1))}
            />
            <ActionBtn
              className="btn btn-secondary btn-xs"
              label="下一帧"
              title="查看下一帧"
              onClick={(): void =>
                setSampleIdx((prev) => Math.min(arrLen(props.captureLog) - 1, prev + 1))
              }
            />
            {currFamily !== null && (
              <CheckToggle
                checked={showAlignMatrix}
                label="显示多帧对齐与配对响应对照表"
                onToggle={setShowAlignMatrix}
              />
            )}
          </div>

          <p className="field-hint top-gap">
            提示: 按住鼠标在字节格上拖拽可快速划选连续区间, 也可点击起止微调按钮; 格内小字显示 ASCII
            字符, 右上徽标代表自动分析列特征 (恒/A/回/+1/+步/长/校/熵/变).
          </p>

          <div className="byte-strip top-gap">
            {currCols.map((col) => {
              const ann = findColAnn(props.annotations, col.colPos, currDir, currBytes);
              const behavior = activeFamilyBehaviors[col.colPos];
              const inSel = hasValidSel && col.colPos >= selStart && col.colPos < selEnd;
              const ascii = byteToAsciiChar(col.byteVal);
              const subText = ascii === "." ? "" : `'${ascii}'`;
              const badge = behavior === undefined ? "" : behaviorBadge(behavior.kind);
              const tipParts = [
                `列 ${col.colPos} = 0x${toHexByte(col.byteVal)} (${col.byteVal})`,
                behavior === undefined ? "" : behavior.hint,
                ann === null
                  ? ""
                  : `已标 [${ann.start_col}..${ann.end_col}) ${roleLabel(ann.role)}: ${ann.label} (${formatScopeBadge(ann.scope)})`,
              ].filter((t) => t !== "");
              return (
                <ByteCellBtn
                  key={col.colKey}
                  className={inSel ? "byte-cell-rich selected" : "byte-cell-rich"}
                  colText={`${col.colPos}`}
                  hexText={toHexByte(col.byteVal)}
                  subText={subText}
                  badgeText={badge}
                  bgColor={ann !== null ? roleColor(ann.role) : undefined}
                  borderColor={inSel ? "#fbbf24" : undefined}
                  title={tipParts.join(" | ")}
                  onDragStart={(): void => handleDragStart(col.colPos)}
                  onDragHover={(): void => handleDragHover(col.colPos)}
                  onDragEnd={(): void => handleDragEnd(col.colPos)}
                  onClick={(): void => {
                    if (ann !== null && !isDragging) {
                      loadIntoEditor(ann);
                    }
                  }}
                />
              );
            })}
          </div>

          {hasValidSel && (
            <div className="row-gap top-gap">
              <span className="field-label">
                当前选区: [{selStart}..{selEnd}) ({selEnd - selStart}B)
              </span>
              <ActionBtn
                className="btn btn-secondary btn-xs"
                label="起点 -1"
                title="左边界向左扩 1 字节"
                onClick={(): void => setAnnStartStr(`${Math.max(0, selStart - 1)}`)}
              />
              <ActionBtn
                className="btn btn-secondary btn-xs"
                label="起点 +1"
                title="左边界向右缩 1 字节"
                onClick={(): void => setAnnStartStr(`${Math.min(selEnd - 1, selStart + 1)}`)}
              />
              <ActionBtn
                className="btn btn-secondary btn-xs"
                label="终点 -1"
                title="右边界向左缩 1 字节"
                onClick={(): void => setAnnEndStr(`${Math.max(selStart + 1, selEnd - 1)}`)}
              />
              <ActionBtn
                className="btn btn-secondary btn-xs"
                label="终点 +1"
                title="右边界向右扩 1 字节"
                onClick={(): void => setAnnEndStr(`${Math.min(arrLen(currBytes), selEnd + 1)}`)}
              />
            </div>
          )}

          {currFamily !== null && showAlignMatrix && arrLen(alignRows) > 0 && (
            <div className="align-wrap top-gap">
              <table className="align-matrix">
                <thead>
                  <tr>
                    <th className="align-row-head">帧</th>
                    {currCols.map((col) => (
                      <th
                        key={`ah-${currFamily.family_id}-${col.colKey}`}
                        className={
                          hasValidSel && col.colPos >= selStart && col.colPos < selEnd
                            ? "align-col-head sel"
                            : "align-col-head"
                        }
                      >
                        <ActionBtn
                          className="col-hdr-btn"
                          label={`${col.colPos}`}
                          title={`选中列 ${col.colPos}`}
                          onClick={(): void => selectSpan(col.colPos, col.colPos + 1)}
                        />
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {alignRows.map((row) => (
                    <tr key={row.rowKey} className={row.isPeer ? "align-peer-row" : undefined}>
                      <td className="align-row-head">{row.label}</td>
                      {row.cells.map((cell) => {
                        const refByte = currBytes[cell.colPos];
                        const isSame = cell.val !== undefined && cell.val === refByte;
                        const cellCls =
                          row.isPeer && isSame
                            ? "align-cell echo"
                            : !row.isPeer && !isSame
                              ? "align-cell diff"
                              : "align-cell";
                        return (
                          <td key={cell.cellKey} className={cellCls}>
                            {cell.val === undefined ? "--" : toHexByte(cell.val)}
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {inspectResult !== null && (
            <div className="inspector-box top-gap">
              <div className="row-gap">
                <span className="tag-action">实时解码器</span>
                <span className="mono">
                  Hex: <strong>{inspectResult.hexText}</strong> ({inspectResult.byteLen}B /{" "}
                  {inspectResult.bitLen}bit)
                </span>
                <span className="mono">
                  ASCII: <strong>{inspectResult.asciiText}</strong>
                </span>
                <span className={inspectResult.allMidiU7 ? "tag-h2d" : "tag-d2h"}>
                  {inspectResult.allMidiU7 ? "7-bit 安全" : "含 >=0x80 字节"}
                </span>
                {inspectResult.allNibble && <span className="tag-src">全半字节(&lt;0x10)</span>}
              </div>

              <div className="cluster-list top-gap">
                {inspectResult.decodedItems.map((item) => (
                  <ActionBtn
                    key={`dec-${item.codec}`}
                    className={annCodec === item.codec ? "cluster-chip active" : "cluster-chip"}
                    label={`${item.label}: ${item.displayVal}`}
                    title={`点击将字段编码设为 ${item.label}`}
                    onClick={(): void => setAnnCodec(item.codec)}
                  />
                ))}
              </div>

              <div className="row-gap top-gap muted">
                {inspectResult.peerEchoText !== null && <span>{inspectResult.peerEchoText}</span>}
                {inspectResult.lenRelation !== null && <span>| {inspectResult.lenRelation}</span>}
                {inspectResult.trajectoryText !== null && (
                  <span>| 跨帧变化: {inspectResult.trajectoryText}</span>
                )}
                {inspectResult.bitSliceSummary !== null && (
                  <span>| {inspectResult.bitSliceSummary}</span>
                )}
              </div>
            </div>
          )}
        </div>
      ) : (
        <div className="empty-box top-gap">暂无抓包帧. 请先到 [1. 抓包与过滤] 录制或导入数据.</div>
      )}

      <div className="form-grid top-gap">
        <FieldBox label="起始列 (含)">
          <TextInput currVal={annStartStr} placeholder="例如 8" onValChange={setAnnStartStr} />
        </FieldBox>
        <FieldBox label="结束列 (不含)">
          <TextInput currVal={annEndStr} placeholder="例如 9" onValChange={setAnnEndStr} />
        </FieldBox>
        <FieldBox label="语义角色 (14 种)">
          <SelectInput
            currVal={annRole}
            opts={ROLE_META.map((item) => ({ val: item.role, label: item.label }))}
            onValChange={(val): void => {
              const found = ROLE_META.find((item) => item.role === val);
              if (found !== undefined) {
                setAnnRole(found.role);
                if (editingKey === null) {
                  setAnnLabel(found.label);
                }
              }
            }}
          />
        </FieldBox>
        <FieldBox label="备注名称 (自由输入)">
          <TextInput currVal={annLabel} placeholder="例如 设备子型号" onValChange={setAnnLabel} />
        </FieldBox>
        {annRole === "custom" && (
          <FieldBox label="自定义 Key (英文标识)">
            <TextInput
              currVal={annCustomKey}
              placeholder="例如 bank_slot"
              onValChange={setAnnCustomKey}
            />
          </FieldBox>
        )}
        <FieldBox label="作用范围 (分层继承)">
          <SelectInput
            currVal={scopeMode}
            opts={SCOPE_OPTS}
            onValChange={(val): void => setScopeMode(val as ScopeMode)}
          />
        </FieldBox>
        <FieldBox label="数据编码">
          <SelectInput
            currVal={annCodec}
            opts={CODEC_OPTS}
            onValChange={(val): void => setAnnCodec(val as FieldCodec)}
          />
        </FieldBox>
        <FieldBox label="匹配/生成约束">
          <SelectInput
            currVal={annConstraintKind}
            opts={CONSTRAINT_OPTS}
            onValChange={(val): void => setAnnConstraintKind(val as ConstraintKind)}
          />
        </FieldBox>
      </div>

      {annConstraintKind === "increment" && (
        <div className="form-grid top-gap">
          <FieldBox label="步长 Stride">
            <TextInput currVal={annStrideStr} placeholder="例如 64" onValChange={setAnnStrideStr} />
          </FieldBox>
          <FieldBox label="取模 Modulo (0 表示不取模)">
            <TextInput
              currVal={annModuloStr}
              placeholder="例如 128"
              onValChange={setAnnModuloStr}
            />
          </FieldBox>
        </div>
      )}

      {scopeMode === "custom_scope" && (
        <div className="form-grid top-gap">
          <FieldBox label="方向限制">
            <SelectInput
              currVal={customDir}
              opts={[
                { val: "any", label: "不限方向" },
                { val: "h2d", label: "仅上位机 -> 下位机" },
                { val: "d2h", label: "仅下位机 -> 上位机" },
              ]}
              onValChange={setCustomDir}
            />
          </FieldBox>
          <FieldBox label="精确帧长 (留空不限)">
            <TextInput currVal={customLenStr} placeholder="例如 16" onValChange={setCustomLenStr} />
          </FieldBox>
          <FieldBox label="特征匹配列号 (留空不限)">
            <TextInput
              currVal={customMatchColStr}
              placeholder="例如 8"
              onValChange={setCustomMatchColStr}
            />
          </FieldBox>
          <FieldBox label="特征匹配字节 Hex">
            <TextInput
              currVal={customMatchHex}
              placeholder="例如 11 或 20 01"
              onValChange={setCustomMatchHex}
            />
          </FieldBox>
        </div>
      )}

      <div className="row-gap top-gap">
        <CheckToggle
          checked={useBitSlice}
          label="启用子字节位级切片 (BitSlice)"
          onToggle={setUseBitSlice}
        />
        {useBitSlice && (
          <>
            <div style={{ width: "120px" }}>
              <TextInput
                currVal={bitOffsetStr}
                placeholder="位偏移 0"
                onValChange={setBitOffsetStr}
              />
            </div>
            <div style={{ width: "120px" }}>
              <TextInput currVal={bitWidthStr} placeholder="位宽 1" onValChange={setBitWidthStr} />
            </div>
          </>
        )}
      </div>

      <div className="row-gap top-gap">
        <ActionBtn
          className="btn btn-primary"
          label={editingKey === null ? "添加字段标注" : "保存修改"}
          title="将当前配置写入分层标注列表"
          onClick={handleCommitAnnotation}
        />
        {editingKey !== null && hasValidSel && selEnd - selStart >= 2 && (
          <ActionBtn
            className="btn btn-secondary"
            label="从中间拆分为两段"
            title="把当前标注一分为二以便分别标注"
            onClick={handleSplitEditing}
          />
        )}
        {editingKey !== null && (
          <ActionBtn
            className="btn btn-secondary"
            label="取消编辑"
            title="退出编辑模式"
            onClick={(): void => setEditingKey(null)}
          />
        )}
      </div>

      {arrLen(effectiveAnns) > 0 && (
        <div className="top-gap">
          <span className="field-label">当前帧生效标注 (点击编辑, 右侧 x 删除):</span>
          <div className="cluster-list top-gap">
            {effectiveAnns.map((ann) => {
              const key = annKey(ann);
              const extra = [
                formatScopeBadge(ann.scope),
                ann.codec === "auto" ? "" : ann.codec,
                formatConstraintBadge(ann.constraint),
                ann.bit_slice === null
                  ? ""
                  : `b${ann.bit_slice.bit_offset}:${ann.bit_slice.bit_width}`,
              ]
                .filter((p) => p !== "")
                .join(" · ");
              return (
                <span key={key} className="saved-chip">
                  <ActionBtn
                    className={editingKey === key ? "cluster-chip active" : "cluster-chip"}
                    bgColor={roleColor(ann.role)}
                    label={`[${ann.start_col}..${ann.end_col}) ${ann.label} (${extra})`}
                    title="点击载入编辑器原地修改"
                    onClick={(): void => loadIntoEditor(ann)}
                  />
                  <ActionBtn
                    className="btn btn-danger btn-xs"
                    label="x"
                    title="删除此标注"
                    onClick={(): void => {
                      props.onChangeAnnotations(
                        props.annotations.filter((item) => annKey(item) !== key),
                      );
                      if (editingKey === key) {
                        setEditingKey(null);
                      }
                    }}
                  />
                </span>
              );
            })}
          </div>
        </div>
      )}

      {arrLen(otherAnns) > 0 && (
        <div className="top-gap">
          <span className="field-label muted">其他帧族专属标注 ({arrLen(otherAnns)} 条):</span>
          <div className="cluster-list top-gap">
            {otherAnns.map((ann) => {
              const key = annKey(ann);
              return (
                <span key={key} className="saved-chip">
                  <ActionBtn
                    className="cluster-chip"
                    label={`[${ann.start_col}..${ann.end_col}) ${ann.label} (${formatScopeBadge(ann.scope)})`}
                    title="点击编辑此跨帧族标注"
                    onClick={(): void => loadIntoEditor(ann)}
                  />
                  <ActionBtn
                    className="btn btn-danger btn-xs"
                    label="x"
                    title="删除此标注"
                    onClick={(): void =>
                      props.onChangeAnnotations(
                        props.annotations.filter((item) => annKey(item) !== key),
                      )
                    }
                  />
                </span>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
