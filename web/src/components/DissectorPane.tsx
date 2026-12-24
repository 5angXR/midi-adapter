import type { ReactElement } from "react";
import { useState } from "react";

import type {
  BitSlice,
  CapturedLogEntry,
  ColBehaviorDto,
  ColBehaviorKind,
  FieldAnnotation,
  FieldCodec,
  FieldRole,
  FrameDissectDto,
  FrameFamilyDto,
  UsbDirWire,
} from "../types/protocol";
import { arrLen, isNumNaN, toHexByte } from "../utils/platform";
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
  onEditAnn: (ann: FieldAnnotation) => void;
  onReplayWire: (bytes: Uint8Array) => void;
}): ReactElement {
  const [dragAnchor, setDragAnchor] = useState<number | null>(null);
  const [isDragging, setIsDragging] = useState<boolean>(false);
  const [showAlignMatrix, setShowAlignMatrix] = useState<boolean>(true);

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

  const inspectResult = hasValidSel
    ? inspectByteSpan({
        currBytes,
        familySamples: props.currFamily !== null ? props.currFamily.sample_frames : [currBytes],
        pairedBytes: props.currFamily !== null ? props.currFamily.paired_sample : null,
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

  const alignRows: readonly {
    rowKey: string;
    label: string;
    cells: readonly { cellKey: string; colPos: number; val: number | undefined }[];
    isPeer: boolean;
  }[] =
    props.currFamily === null
      ? []
      : [
          ...props.currFamily.sample_frames.slice(0, 6).map((bytes, idx) => {
            const sampleIdx = props.currFamily?.sample_indices[idx] ?? idx;
            const rowKey = `fam-${props.currFamily?.family_id ?? "x"}-${sampleIdx}`;
            return {
              rowKey,
              label: `#${props.sampleSeqList[sampleIdx]?.seq ?? idx + 1}`,
              cells: currCols.map((col) => ({
                cellKey: `${rowKey}-c${col.colPos}`,
                colPos: col.colPos,
                val: bytes[col.colPos],
              })),
              isPeer: false,
            };
          }),
          ...(props.currFamily.paired_sample !== null
            ? [
                {
                  rowKey: `peer-${props.currFamily.family_id}`,
                  label: props.currFamily.dir === "HostToDev" ? "配对响应" : "配对请求",
                  cells: currCols.map((col) => ({
                    cellKey: `peer-${props.currFamily?.family_id ?? "x"}-c${col.colPos}`,
                    colPos: col.colPos,
                    val: props.currFamily?.paired_sample?.[col.colPos],
                  })),
                  isPeer: true,
                },
              ]
            : []),
        ];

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
              {entry.dir === "Host -> Dev" ? "H->D" : "D->H"}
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
              Dissector 字段解析 ({props.dissectedFrame.covered_bytes}/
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
            <div className="cluster-list top-gap">
              {props.dissectedFrame.fields.map((fld) => (
                <ActionBtn
                  key={`df-${fld.start_col}-${fld.end_col}-${fld.role}`}
                  className="cluster-chip"
                  bgColor={roleColor(fld.role)}
                  label={`[${fld.start_col}..${fld.end_col}) ${fld.label}: ${fld.hex}`}
                  title="点击高亮并在右侧编辑此字段"
                  onClick={(): void => {
                    props.onSelectSpan(fld.start_col, fld.end_col);
                    const matched = findColAnn(
                      props.annotations,
                      fld.start_col,
                      currDir,
                      currBytes,
                    );
                    if (matched !== null) {
                      props.onEditAnn(matched);
                    }
                  }}
                />
              ))}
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

      {props.currFamily !== null && arrLen(alignRows) > 0 && (
        <div className="top-gap">
          <CheckToggle
            checked={showAlignMatrix}
            label="显示多帧对齐与配对响应对照表"
            onToggle={setShowAlignMatrix}
          />
          {showAlignMatrix && (
            <div className="align-wrap top-gap">
              <table className="align-matrix">
                <thead>
                  <tr>
                    <th className="align-row-head">帧</th>
                    {currCols.map((col) => (
                      <th
                        key={`ah-${props.currFamily?.family_id ?? "x"}-${col.colKey}`}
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
        </div>
      )}
    </div>
  );
}
