import type { ReactElement } from "react";
import { useMemo, useState } from "react";

import type {
  BitSlice,
  CapturedLogEntry,
  ColBehaviorDto,
  ColBehaviorKind,
  DissectedFieldDto,
  FieldAnnotation,
  FieldCodec,
  FieldRole,
  FrameDissectDto,
  FrameFamilyDto,
  UsbDirWire,
} from "../types/protocol";
import { arrLen, isNumNaN, toHexByte } from "../utils/platform";
import type { SuggestedSubSplit } from "../utils/spanInspector";
import {
  byteToAsciiChar,
  findColAnn,
  formatScopeBadge,
  inspectByteSpan,
} from "../utils/spanInspector";
import { ActionBtn, ByteCellBtn, CheckToggle } from "./FormPrimitives";

export const ROLE_META: readonly { role: FieldRole; label: string; color: string }[] = [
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

function sameUsbEp(a: CapturedLogEntry, b: CapturedLogEntry): boolean {
  const aZero = a.bus === 0 && a.dev_addr === 0;
  const bZero = b.bus === 0 && b.dev_addr === 0;
  return aZero || bZero || (a.bus === b.bus && a.dev_addr === b.dev_addr);
}

interface DirPair {
  pairKey: string;
  req: CapturedLogEntry;
  rep: CapturedLogEntry | null;
  dtMs: number;
}

/**
 * Builds true directional pairs (Host->Dev paired with its actual subsequent Dev->Host reply
 * on the same USB endpoint) instead of pairing all frames with one arbitrary sample.
 */
function buildDirectionalPairs(
  entries: readonly CapturedLogEntry[],
  focusSeq: number,
  familySeqSet: ReadonlySet<number> | null,
): readonly DirPair[] {
  const pairs: DirPair[] = [];
  const total = arrLen(entries);
  for (let idx = 0; idx < total; idx += 1) {
    const curr = entries[idx];
    if (curr === undefined || curr.dir !== "Host -> Dev") {
      continue;
    }
    let rep: CapturedLogEntry | null = null;
    for (let scan = idx + 1; scan < total; scan += 1) {
      const next = entries[scan];
      if (next === undefined || !sameUsbEp(curr, next)) {
        break;
      }
      if (arrLen(next.bytes) === 1 && (next.bytes[0] ?? 0) >= 0xf8) {
        continue;
      }
      if (next.dir === "Dev -> Host") {
        rep = next;
        break;
      }
      break;
    }
    const matchesFocus =
      familySeqSet === null
        ? curr.seq === focusSeq || rep?.seq === focusSeq
        : familySeqSet.has(curr.seq) || (rep !== null && familySeqSet.has(rep.seq));
    if (matchesFocus) {
      pairs.push({
        pairKey: `p-${curr.seq}-${rep?.seq ?? "none"}`,
        req: curr,
        rep,
        dtMs: rep === null ? 0 : Math.max(0, rep.ts_ms - curr.ts_ms),
      });
      if (arrLen(pairs) >= 6) {
        break;
      }
    }
  }
  return pairs;
}

function renderFieldNodes(
  nodes: readonly DissectedFieldDto[],
  depth: number,
  currDir: UsbDirWire,
  currBytes: readonly number[],
  annotations: readonly FieldAnnotation[],
  onSelectSpan: (lo: number, hi: number) => void,
  onEditAnn: (ann: FieldAnnotation) => void,
): ReactElement[] {
  const elems: ReactElement[] = [];
  for (const fld of nodes) {
    const indentPx = depth * 18;
    const nodeKey = `dn-${depth}-${fld.start_col}-${fld.end_col}-${fld.role}-${fld.label}`;
    const metaText = `[${fld.start_col}..${fld.end_col}) ${fld.label}${fld.codec !== "auto" ? ` (${fld.codec})` : ""}: ${fld.hex}`;
    elems.push(
      <div key={nodeKey} className="dissect-node" style={{ paddingLeft: `${indentPx}px` }}>
        {depth > 0 && <span className="dissect-branch">|-</span>}
        <ActionBtn
          className={fld.is_conflict ? "cluster-chip active" : "cluster-chip"}
          bgColor={fld.is_conflict ? "#b91c1c" : roleColor(fld.role)}
          label={fld.is_conflict ? `[冲突] ${metaText}` : metaText}
          title="点击选中并在右侧编辑此字段"
          onClick={(): void => {
            onSelectSpan(fld.start_col, fld.end_col);
            const matched = findColAnn(annotations, fld.start_col, currDir, currBytes);
            if (matched !== null) {
              onEditAnn(matched);
            }
          }}
        />
        {fld.decoded_val !== "" && <span className="dissect-val">=&gt; {fld.decoded_val}</span>}
      </div>,
    );
    if (arrLen(fld.children) > 0) {
      elems.push(
        ...renderFieldNodes(
          fld.children,
          depth + 1,
          currDir,
          currBytes,
          annotations,
          onSelectSpan,
          onEditAnn,
        ),
      );
    }
  }
  return elems;
}

export function DissectorPane(props: {
  sampleEntry: CapturedLogEntry | undefined;
  sampleSeqList: readonly CapturedLogEntry[];
  currFamily: FrameFamilyDto | null;
  activeBehaviors: readonly ColBehaviorDto[];
  dissectedFrame: FrameDissectDto | null;
  annotations: readonly FieldAnnotation[];
  selStartStr: string;
  selEndStr: string;
  activeBitSlice: BitSlice | null;
  activeCodec: FieldCodec;
  onSelectSpan: (lo: number, hi: number) => void;
  onPickCodec: (codec: FieldCodec) => void;
  onApplySubSplits: (splits: readonly SuggestedSubSplit[]) => void;
  onEditAnn: (ann: FieldAnnotation) => void;
  onReplayWire: (bytes: Uint8Array) => void;
}): ReactElement {
  const [dragAnchor, setDragAnchor] = useState<number | null>(null);
  const [isDragging, setIsDragging] = useState<boolean>(false);
  const [showPairTable, setShowPairTable] = useState<boolean>(true);

  const familySeqSet = useMemo((): ReadonlySet<number> | null => {
    if (props.currFamily === null) {
      return null;
    }
    const s = new Set<number>();
    for (const idx of props.currFamily.sample_indices) {
      const seq = props.sampleSeqList[idx]?.seq;
      if (seq !== undefined) {
        s.add(seq);
      }
    }
    return s;
  }, [props.currFamily, props.sampleSeqList]);

  const dirPairs = useMemo((): readonly DirPair[] => {
    if (props.sampleEntry === undefined) {
      return [];
    }
    return buildDirectionalPairs(props.sampleSeqList, props.sampleEntry.seq, familySeqSet);
  }, [props.sampleSeqList, props.sampleEntry, familySeqSet]);

  if (props.sampleEntry === undefined) {
    return (
      <div className="wb-pane wb-center empty-box">
        暂无抓包帧. 请先到 [1. 抓包与过滤] 录制或导入数据.
      </div>
    );
  }

  const entry = props.sampleEntry;
  const currDir: UsbDirWire = entry.dir === "Host -> Dev" ? "HostToDev" : "DevToHost";
  const currBytes = entry.bytes;
  const selStart = parseInt(props.selStartStr, 10);
  const selEnd = parseInt(props.selEndStr, 10);
  const hasValidSel =
    !isNumNaN(selStart) &&
    !isNumNaN(selEnd) &&
    selStart >= 0 &&
    selEnd > selStart &&
    selEnd <= arrLen(currBytes);

  const activePair = dirPairs[0];
  const partnerBytes =
    activePair === undefined
      ? null
      : activePair.req.seq === entry.seq
        ? (activePair.rep?.bytes ?? null)
        : activePair.req.bytes;

  const inspectResult = hasValidSel
    ? inspectByteSpan({
        currBytes,
        familySamples: props.currFamily !== null ? props.currFamily.sample_frames : [currBytes],
        pairedBytes: partnerBytes,
        startCol: selStart,
        endCol: selEnd,
        bitSlice: props.activeBitSlice,
      })
    : null;

  const currCols = currBytes.map((byteVal, colPos) => ({
    colPos,
    byteVal,
    colKey: `dc-${entry.seq}-${colPos}`,
  }));

  const maxPairCols = dirPairs.reduce((acc, pair) => {
    const reqLen = arrLen(pair.req.bytes);
    const repLen = pair.rep === null ? 0 : arrLen(pair.rep.bytes);
    return Math.max(acc, reqLen, repLen);
  }, arrLen(currBytes));
  const pairColCnt = Math.min(maxPairCols, 64);
  const pairCols: { colPos: number; colKey: string }[] = [];
  for (let colPos = 0; colPos < pairColCnt; colPos += 1) {
    pairCols.push({ colPos, colKey: `pc-${colPos}` });
  }

  const statusTag =
    props.dissectedFrame === null
      ? null
      : props.dissectedFrame.status === "explained"
        ? { cls: "tag-h2d", text: "已完全解释" }
        : props.dissectedFrame.status === "partial"
          ? { cls: "tag-partial", text: "部分解释/冲突" }
          : { cls: "tag-d2h", text: "未覆盖" };

  return (
    <div className="wb-pane wb-center">
      <div className="card-head">
        <div className="row-gap">
          <strong>
            帧 #{entry.seq}{" "}
            <span className={entry.dir === "Host -> Dev" ? "tag-h2d" : "tag-d2h"}>
              {entry.dir === "Host -> Dev" ? "上位机发" : "下位机发"}
            </span>{" "}
            <span className="tag-src">{entry.src_label}</span> ({arrLen(currBytes)}B)
          </strong>
          {statusTag !== null && <span className={statusTag.cls}>{statusTag.text}</span>}
        </div>
        <ActionBtn
          className="btn btn-secondary btn-xs"
          label="重发此帧验证"
          title="向已连接的硬件直接发送此帧观察反馈"
          onClick={(): void => props.onReplayWire(new Uint8Array(currBytes))}
        />
      </div>

      {props.dissectedFrame !== null && (
        <div className="inspector-box top-gap">
          <div className="row-gap">
            <span className="field-label">
              Dissector 嵌套字段树 ({props.dissectedFrame.covered_bytes}/
              {props.dissectedFrame.interior_bytes}B)
            </span>
            <span className="muted">{props.dissectedFrame.note}</span>
            {props.dissectedFrame.finding_title !== null && (
              <span className="tag-action">归属: {props.dissectedFrame.finding_title}</span>
            )}
          </div>
          {arrLen(props.dissectedFrame.fields) === 0 ? (
            <p className="field-hint top-gap">
              此帧尚无命中标注, 可点顶部 [一键智能预标注] 或在下方拖拽划选.
            </p>
          ) : (
            <div className="dissect-tree top-gap">
              {renderFieldNodes(
                props.dissectedFrame.fields,
                0,
                currDir,
                currBytes,
                props.annotations,
                props.onSelectSpan,
                props.onEditAnn,
              )}
            </div>
          )}
        </div>
      )}

      <div className="byte-strip top-gap">
        {currCols.map((col) => {
          const ann = findColAnn(props.annotations, col.colPos, currDir, currBytes);
          const behavior = props.activeBehaviors[col.colPos];
          const inSel = hasValidSel && col.colPos >= selStart && col.colPos < selEnd;
          const ascii = byteToAsciiChar(col.byteVal);
          const subText = ascii === "." ? "" : `'${ascii}'`;
          const badge = behavior === undefined ? "" : behaviorBadge(behavior.kind);
          const tip = [
            `列 ${col.colPos} = 0x${toHexByte(col.byteVal)} (${col.byteVal})`,
            behavior === undefined ? "" : behavior.hint,
            ann === null
              ? ""
              : `已标 [${ann.start_col}..${ann.end_col}) ${ann.label} (${formatScopeBadge(ann.scope)})`,
          ]
            .filter((t) => t !== "")
            .join(" | ");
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
              title={tip}
              onDragStart={(): void => {
                setDragAnchor(col.colPos);
                setIsDragging(true);
                props.onSelectSpan(col.colPos, col.colPos + 1);
              }}
              onDragHover={(): void => {
                if (isDragging && dragAnchor !== null) {
                  props.onSelectSpan(
                    Math.min(dragAnchor, col.colPos),
                    Math.max(dragAnchor, col.colPos) + 1,
                  );
                }
              }}
              onDragEnd={(): void => {
                if (isDragging && dragAnchor !== null) {
                  props.onSelectSpan(
                    Math.min(dragAnchor, col.colPos),
                    Math.max(dragAnchor, col.colPos) + 1,
                  );
                  setIsDragging(false);
                }
              }}
              onClick={(): void => {
                if (ann !== null && !isDragging) {
                  props.onEditAnn(ann);
                }
              }}
            />
          );
        })}
      </div>

      {hasValidSel && (
        <div className="row-gap top-gap">
          <span className="field-label">
            选区 [{selStart}..{selEnd}) ({selEnd - selStart}B)
          </span>
          <ActionBtn
            className="btn btn-secondary btn-xs"
            label="起点 -1"
            title="左边界向左扩 1 字节"
            onClick={(): void => props.onSelectSpan(Math.max(0, selStart - 1), selEnd)}
          />
          <ActionBtn
            className="btn btn-secondary btn-xs"
            label="起点 +1"
            title="左边界向右缩 1 字节"
            onClick={(): void => props.onSelectSpan(Math.min(selEnd - 1, selStart + 1), selEnd)}
          />
          <ActionBtn
            className="btn btn-secondary btn-xs"
            label="终点 -1"
            title="右边界向左缩 1 字节"
            onClick={(): void => props.onSelectSpan(selStart, Math.max(selStart + 1, selEnd - 1))}
          />
          <ActionBtn
            className="btn btn-secondary btn-xs"
            label="终点 +1"
            title="右边界向右扩 1 字节"
            onClick={(): void =>
              props.onSelectSpan(selStart, Math.min(arrLen(currBytes), selEnd + 1))
            }
          />
        </div>
      )}

      {inspectResult !== null && (
        <div className="inspector-box top-gap">
          <div className="row-gap">
            <span className="tag-action">实时解码</span>
            <span className="mono">
              Hex: <strong>{inspectResult.hexText}</strong> ({inspectResult.byteLen}B)
            </span>
            <span className="mono">
              ASCII: <strong>{inspectResult.asciiText}</strong>
            </span>
            <span className={inspectResult.allMidiU7 ? "tag-h2d" : "tag-d2h"}>
              {inspectResult.allMidiU7 ? "7-bit 安全" : "含 >=0x80"}
            </span>
          </div>
          <div className="cluster-list top-gap">
            {inspectResult.decodedItems.map((item) => (
              <ActionBtn
                key={`dec-${item.codec}`}
                className={
                  props.activeCodec === item.codec ? "cluster-chip active" : "cluster-chip"
                }
                label={`${item.label}: ${item.displayVal}`}
                title="点击设为当前标注编码"
                onClick={(): void => props.onPickCodec(item.codec)}
              />
            ))}
          </div>
          {arrLen(inspectResult.subSplits) > 0 && (
            <div className="row-gap top-gap">
              <span className="tag-src">嵌套子字段建议</span>
              <span className="mono muted">
                {inspectResult.subSplits
                  .map((sp) => `[${sp.startCol}..${sp.endCol}) ${sp.codec}=${sp.displayVal}`)
                  .join(" + ")}
              </span>
              <ActionBtn
                className="btn btn-accent btn-xs"
                label="一键嵌套拆分为子字段"
                title="保留父字段并在其内部自动添加上述子字段标注"
                onClick={(): void => props.onApplySubSplits(inspectResult.subSplits)}
              />
            </div>
          )}
          <div className="row-gap top-gap muted">
            {inspectResult.peerEchoText !== null && <span>{inspectResult.peerEchoText}</span>}
            {inspectResult.lenRelation !== null && <span>| {inspectResult.lenRelation}</span>}
            {inspectResult.trajectoryText !== null && (
              <span>| 轨迹: {inspectResult.trajectoryText}</span>
            )}
            {inspectResult.bitSliceSummary !== null && (
              <span>| {inspectResult.bitSliceSummary}</span>
            )}
          </div>
        </div>
      )}

      {arrLen(dirPairs) > 0 && (
        <div className="top-gap">
          <CheckToggle
            checked={showPairTable}
            label={`显示方向配对对照表 (上位机发 <-> 下位机发, 共 ${arrLen(dirPairs)} 组)`}
            onToggle={setShowPairTable}
          />
          {showPairTable && (
            <div className="align-wrap top-gap">
              <table className="align-matrix">
                <thead>
                  <tr>
                    <th className="align-row-head">方向 / 帧号</th>
                    {pairCols.map((col) => (
                      <th
                        key={col.colKey}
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
                          onClick={(): void => props.onSelectSpan(col.colPos, col.colPos + 1)}
                        />
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {dirPairs.flatMap((pair, pairIdx) => {
                    const reqRow = (
                      <tr key={`${pair.pairKey}-h2d`} className="pair-h2d-row">
                        <td className="align-row-head">
                          #{pairIdx + 1} 上位机发 (帧 #{pair.req.seq})
                        </td>
                        {pairCols.map((col) => {
                          const b = pair.req.bytes[col.colPos];
                          return (
                            <td key={`${pair.pairKey}-h-${col.colPos}`} className="align-cell">
                              {b === undefined ? "--" : toHexByte(b)}
                            </td>
                          );
                        })}
                      </tr>
                    );
                    const repRow =
                      pair.rep === null ? (
                        <tr key={`${pair.pairKey}-d2h`} className="pair-d2h-row">
                          <td className="align-row-head">#{pairIdx + 1} 下位机发 (无响应)</td>
                          <td colSpan={arrLen(pairCols)} className="align-cell muted">
                            单向发送, 无对应下位机回复
                          </td>
                        </tr>
                      ) : (
                        <tr key={`${pair.pairKey}-d2h`} className="pair-d2h-row">
                          <td className="align-row-head">
                            #{pairIdx + 1} 下位机发 (帧 #{pair.rep.seq}, +{pair.dtMs}ms)
                          </td>
                          {pairCols.map((col) => {
                            const reqB = pair.req.bytes[col.colPos];
                            const repB = pair.rep?.bytes[col.colPos];
                            const isEcho =
                              reqB !== undefined && repB !== undefined && reqB === repB;
                            const cellCls =
                              repB === undefined
                                ? "align-cell"
                                : isEcho
                                  ? "align-cell echo"
                                  : "align-cell diff";
                            return (
                              <td key={`${pair.pairKey}-d-${col.colPos}`} className={cellCls}>
                                {repB === undefined ? "--" : toHexByte(repB)}
                              </td>
                            );
                          })}
                        </tr>
                      );
                    return [reqRow, repRow];
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
