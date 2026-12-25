import type { ReactElement } from "react";

import type {
  FieldAnnotation,
  FieldCodec,
  FieldConstraint,
  FieldRole,
  LearnerFindingDto,
  TimelineEntryDto,
} from "../types/protocol";
import { arrLen, hexToBytes } from "../utils/platform";
import { formatConstraintBadge, formatScopeBadge } from "../utils/spanInspector";
import type { StepLockMap } from "../utils/stepSync";
import { findingStableId } from "../utils/stepSync";
import { ROLE_META, roleColor } from "./DissectorPane";
import { ActionBtn, CheckToggle, FieldBox, SelectInput, TextInput } from "./FormPrimitives";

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
  { val: "nibble_be", label: "Nibble BE" },
  { val: "nibble_le", label: "Nibble LE" },
];

export type ScopeMode = "global" | "curr_family" | "opcode_prefix" | "dir_only" | "custom_scope";
export type ConstraintKind = FieldConstraint["kind"];

const SCOPE_OPTS: readonly { val: ScopeMode; label: string }[] = [
  { val: "global", label: "全局通用 (全部帧)" },
  { val: "curr_family", label: "仅当前帧族" },
  { val: "opcode_prefix", label: "同方向+指令码" },
  { val: "dir_only", label: "仅同方向全部帧" },
  { val: "custom_scope", label: "自定义作用域" },
];

const CONSTRAINT_OPTS: readonly { val: ConstraintKind; label: string }[] = [
  { val: "auto", label: "自动推断" },
  { val: "fixed_const", label: "固定常量" },
  { val: "wildcard_any", label: "动态通配 ??" },
  { val: "echo_req", label: "请求/响应回显" },
  { val: "increment", label: "递增步长" },
];

export function StepAndFieldInspector(props: {
  inspectorTab: "field" | "step" | "timeline";
  onTabChange: (tab: "field" | "step" | "timeline") => void;
  timeline: readonly TimelineEntryDto[];
  editingKey: string | null;
  annStartStr: string;
  annEndStr: string;
  annRole: FieldRole;
  annLabel: string;
  annCustomKey: string;
  annCodec: FieldCodec;
  annConstraintKind: ConstraintKind;
  annStrideStr: string;
  annModuloStr: string;
  scopeMode: ScopeMode;
  customDir: string;
  customLenStr: string;
  customMatchColStr: string;
  customMatchHex: string;
  customMatchHexErr: string;
  onAutoInferScope: () => void;
  useBitSlice: boolean;
  bitOffsetStr: string;
  bitWidthStr: string;
  onStartChange: (v: string) => void;
  onEndChange: (v: string) => void;
  onRoleChange: (r: FieldRole) => void;
  onLabelChange: (v: string) => void;
  onCustomKeyChange: (v: string) => void;
  onCodecChange: (c: FieldCodec) => void;
  onConstraintKindChange: (k: ConstraintKind) => void;
  onStrideChange: (v: string) => void;
  onModuloChange: (v: string) => void;
  onScopeModeChange: (m: ScopeMode) => void;
  onCustomDirChange: (v: string) => void;
  onCustomLenChange: (v: string) => void;
  onCustomMatchColChange: (v: string) => void;
  onCustomMatchHexChange: (v: string) => void;
  onToggleBitSlice: (v: boolean) => void;
  onBitOffsetChange: (v: string) => void;
  onBitWidthChange: (v: string) => void;
  onCommitAnn: () => void;
  onSplitAnn: () => void;
  onCancelEdit: () => void;
  effectiveAnns: readonly FieldAnnotation[];
  otherAnns: readonly FieldAnnotation[];
  annKeyFn: (a: FieldAnnotation) => string;
  onLoadAnn: (a: FieldAnnotation) => void;
  onDeleteAnn: (key: string) => void;
  findings: readonly LearnerFindingDto[];
  selectedFindingIdx: number | null;
  excludedIdx: readonly number[];
  stepLocks: StepLockMap;
  onSelectFinding: (idx: number) => void;
  onToggleExclude: (idx: number) => void;
  onLockField: (finding: LearnerFindingDto, key: string, nextVal: unknown) => void;
  onUnlockField: (finding: LearnerFindingDto, key: string) => void;
  onReplayWire: (bytes: Uint8Array) => void;
}): ReactElement {
  const activeFinding =
    props.selectedFindingIdx === null ? undefined : props.findings[props.selectedFindingIdx];
  const stepObj = activeFinding?.steps[0];
  const lockedKeys =
    activeFinding === undefined
      ? []
      : (props.stepLocks[findingStableId(activeFinding)]?.lockedKeys ?? []);
  const isLocked = (key: string): boolean => lockedKeys.includes(key);

  const renderLockRow = (label: string, key: string): ReactElement => {
    const locked = isLocked(key);
    return (
      <span className="row-gap">
        <span>
          {label} {locked ? "[已锁定]" : ""}
        </span>
        {locked && activeFinding !== undefined && (
          <ActionBtn
            className="btn btn-secondary btn-xs"
            label="解锁"
            title="恢复自动推导值"
            onClick={(): void => props.onUnlockField(activeFinding, key)}
          />
        )}
      </span>
    );
  };

  return (
    <div className="wb-pane wb-right">
      <div className="row-gap">
        <ActionBtn
          className={
            props.inspectorTab === "field" ? "btn btn-primary btn-xs" : "btn btn-secondary btn-xs"
          }
          label="字段标注编辑"
          title="编辑字节区间语义, 作用域与编码"
          onClick={(): void => props.onTabChange("field")}
        />
        <ActionBtn
          className={
            props.inspectorTab === "step" ? "btn btn-primary btn-xs" : "btn btn-secondary btn-xs"
          }
          label={`学习步骤 (${arrLen(props.findings)})`}
          title="查看, 编辑并锁定学习出的步骤参数"
          onClick={(): void => props.onTabChange("step")}
        />
        <ActionBtn
          className={
            props.inspectorTab === "timeline"
              ? "btn btn-primary btn-xs"
              : "btn btn-secondary btn-xs"
          }
          label={`通信时序 (${arrLen(props.timeline)})`}
          title="按时间序折叠展示握手, 分块传输, 主动上报, 重枚举与异常毛刺"
          onClick={(): void => props.onTabChange("timeline")}
        />
      </div>

      {props.inspectorTab === "timeline" ? (
        <div className="top-gap">
          {arrLen(props.timeline) === 0 ? (
            <div className="empty-box">暂无时序摘要, 请先加载或录制抓包数据.</div>
          ) : (
            <div className="chip-stack">
              {props.timeline.map((item) => {
                const badge =
                  item.kind === "usb_reconnect"
                    ? "重连"
                    : item.kind === "chunk_run"
                      ? "分块"
                      : item.kind === "unsolicited"
                        ? "上报"
                        : item.kind === "glitch"
                          ? "毛刺"
                          : item.kind === "one_way"
                            ? "单向"
                            : "问答";
                const epText =
                  item.bus === 0 && item.dev_addr === 0 ? "" : `[${item.bus}:${item.dev_addr}] `;
                const seqText =
                  item.start_seq === item.end_seq
                    ? `#${item.start_seq}`
                    : `#${item.start_seq}..#${item.end_seq}`;
                const dtText = item.dt_from_prev_ms > 0 ? ` +${item.dt_from_prev_ms}ms` : "";
                return (
                  <div key={`${item.idx}-${item.start_seq}`} className="inspector-box">
                    <div className="card-head">
                      <strong>
                        {`${item.idx + 1}`.padStart(2, "0")}. [{badge}] {epText}
                        {item.label}
                      </strong>
                      <span className="field-label muted">
                        {seqText}
                        {dtText}
                      </span>
                    </div>
                    <div className="field-label">{item.note}</div>
                    {item.sample_req_hex !== "" && (
                      <div className="hex-mono field-label">H-&gt;D: {item.sample_req_hex}</div>
                    )}
                    {item.sample_rep_hex !== "" && (
                      <div className="hex-mono field-label">D-&gt;H: {item.sample_rep_hex}</div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      ) : props.inspectorTab === "field" ? (
        <div className="top-gap">
          <div className="form-grid-tight">
            <FieldBox label="起始列 (含)">
              <TextInput
                currVal={props.annStartStr}
                placeholder="8"
                onValChange={props.onStartChange}
              />
            </FieldBox>
            <FieldBox label="结束列 (不含)">
              <TextInput
                currVal={props.annEndStr}
                placeholder="9"
                onValChange={props.onEndChange}
              />
            </FieldBox>
            <FieldBox label="语义角色">
              <SelectInput
                currVal={props.annRole}
                opts={ROLE_META.map((item) => ({ val: item.role, label: item.label }))}
                onValChange={(val): void => {
                  const found = ROLE_META.find((item) => item.role === val);
                  if (found !== undefined) {
                    props.onRoleChange(found.role);
                    if (props.editingKey === null) {
                      props.onLabelChange(found.label);
                    }
                  }
                }}
              />
            </FieldBox>
            <FieldBox label="备注名称">
              <TextInput
                currVal={props.annLabel}
                placeholder="字段名"
                onValChange={props.onLabelChange}
              />
            </FieldBox>
            {props.annRole === "custom" && (
              <FieldBox label="自定义 Key">
                <TextInput
                  currVal={props.annCustomKey}
                  placeholder="bank_slot"
                  onValChange={props.onCustomKeyChange}
                />
              </FieldBox>
            )}
            <FieldBox label="作用范围">
              <div className="row-gap">
                <SelectInput
                  currVal={props.scopeMode}
                  opts={SCOPE_OPTS}
                  onValChange={(v): void => props.onScopeModeChange(v as ScopeMode)}
                />
                <ActionBtn
                  className="btn btn-secondary btn-xs"
                  label="自动推断"
                  title="根据当前帧与同前缀帧族自动计算最小区分作用域"
                  onClick={props.onAutoInferScope}
                />
              </div>
            </FieldBox>
            <FieldBox label="数据编码">
              <SelectInput
                currVal={props.annCodec}
                opts={CODEC_OPTS}
                onValChange={(v): void => props.onCodecChange(v as FieldCodec)}
              />
            </FieldBox>
            <FieldBox label="匹配约束">
              <SelectInput
                currVal={props.annConstraintKind}
                opts={CONSTRAINT_OPTS}
                onValChange={(v): void => props.onConstraintKindChange(v as ConstraintKind)}
              />
            </FieldBox>
          </div>

          {props.annConstraintKind === "increment" && (
            <div className="form-grid-tight top-gap">
              <FieldBox label="步长 Stride">
                <TextInput
                  currVal={props.annStrideStr}
                  placeholder="64"
                  onValChange={props.onStrideChange}
                />
              </FieldBox>
              <FieldBox label="取模 Modulo">
                <TextInput
                  currVal={props.annModuloStr}
                  placeholder="128"
                  onValChange={props.onModuloChange}
                />
              </FieldBox>
            </div>
          )}

          {props.scopeMode === "custom_scope" && (
            <div className="form-grid-tight top-gap">
              <FieldBox label="方向">
                <SelectInput
                  currVal={props.customDir}
                  opts={[
                    { val: "any", label: "不限" },
                    { val: "h2d", label: "H->D" },
                    { val: "d2h", label: "D->H" },
                  ]}
                  onValChange={props.onCustomDirChange}
                />
              </FieldBox>
              <FieldBox label="精确帧长">
                <TextInput
                  currVal={props.customLenStr}
                  placeholder="16"
                  onValChange={props.onCustomLenChange}
                />
              </FieldBox>
              <FieldBox label="匹配列号">
                <TextInput
                  currVal={props.customMatchColStr}
                  placeholder="0"
                  onValChange={props.onCustomMatchColChange}
                />
              </FieldBox>
              <FieldBox label="匹配 Hex">
                <TextInput
                  currVal={props.customMatchHex}
                  placeholder="F0 21"
                  onValChange={props.onCustomMatchHexChange}
                />
                {props.customMatchHexErr !== "" && (
                  <span className="field-label" style={{ color: "#f87171" }}>
                    Hex 无效: {props.customMatchHexErr}
                  </span>
                )}
              </FieldBox>
            </div>
          )}

          <div className="row-gap top-gap">
            <CheckToggle
              checked={props.useBitSlice}
              label="位切片 BitSlice"
              onToggle={props.onToggleBitSlice}
            />
            {props.useBitSlice && (
              <>
                <div style={{ width: "68px" }}>
                  <TextInput
                    currVal={props.bitOffsetStr}
                    placeholder="偏移"
                    onValChange={props.onBitOffsetChange}
                  />
                </div>
                <div style={{ width: "68px" }}>
                  <TextInput
                    currVal={props.bitWidthStr}
                    placeholder="位宽"
                    onValChange={props.onBitWidthChange}
                  />
                </div>
              </>
            )}
          </div>

          <div className="row-gap top-gap">
            <ActionBtn
              className="btn btn-primary btn-xs"
              label={props.editingKey === null ? "添加标注" : "保存修改"}
              title="写入标注并自动重算步骤与覆盖率"
              onClick={props.onCommitAnn}
            />
            {props.editingKey !== null && (
              <>
                <ActionBtn
                  className="btn btn-secondary btn-xs"
                  label="居中拆分"
                  title="把当前标注一分为二"
                  onClick={props.onSplitAnn}
                />
                <ActionBtn
                  className="btn btn-secondary btn-xs"
                  label="取消"
                  title="退出编辑"
                  onClick={props.onCancelEdit}
                />
              </>
            )}
          </div>

          {arrLen(props.effectiveAnns) > 0 && (
            <div className="top-gap">
              <span className="field-label">当前帧生效 ({arrLen(props.effectiveAnns)})</span>
              <div className="chip-stack top-gap">
                {props.effectiveAnns.map((ann) => {
                  const key = props.annKeyFn(ann);
                  const extra = [formatScopeBadge(ann.scope), formatConstraintBadge(ann.constraint)]
                    .filter((p) => p !== "")
                    .join(" ");
                  return (
                    <span key={key} className="saved-chip">
                      <ActionBtn
                        className={
                          props.editingKey === key ? "cluster-chip active" : "cluster-chip"
                        }
                        bgColor={roleColor(ann.role)}
                        label={`[${ann.start_col}..${ann.end_col}) ${ann.label} (${extra})`}
                        title="点击编辑"
                        onClick={(): void => props.onLoadAnn(ann)}
                      />
                      <ActionBtn
                        className="btn btn-danger btn-xs"
                        label="x"
                        title="删除"
                        onClick={(): void => props.onDeleteAnn(key)}
                      />
                    </span>
                  );
                })}
              </div>
            </div>
          )}

          {arrLen(props.otherAnns) > 0 && (
            <div className="top-gap">
              <span className="field-label muted">其他帧族 ({arrLen(props.otherAnns)})</span>
              <div className="chip-stack top-gap">
                {props.otherAnns.map((ann) => {
                  const key = props.annKeyFn(ann);
                  return (
                    <span key={key} className="saved-chip">
                      <ActionBtn
                        className="cluster-chip"
                        label={`[${ann.start_col}..${ann.end_col}) ${ann.label} (${formatScopeBadge(ann.scope)})`}
                        title="点击编辑"
                        onClick={(): void => props.onLoadAnn(ann)}
                      />
                      <ActionBtn
                        className="btn btn-danger btn-xs"
                        label="x"
                        title="删除"
                        onClick={(): void => props.onDeleteAnn(key)}
                      />
                    </span>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      ) : (
        <div className="top-gap">
          {arrLen(props.findings) === 0 ? (
            <div className="empty-box">暂无步骤, 请先标注或点 [一键智能预标注].</div>
          ) : (
            <div className="chip-stack">
              {props.findings.map((finding, idx) => {
                const isExcluded = props.excludedIdx.includes(idx);
                const isSel = props.selectedFindingIdx === idx;
                const badgeText =
                  finding.kind === "chunk_stream"
                    ? "分块"
                    : finding.kind === "usb_reconnect"
                      ? "重连"
                      : finding.kind === "device_notify"
                        ? "上报"
                        : "问答";
                const retryNote =
                  (finding.retry_cnt ?? 0) > 0 ? ` · 去重${finding.retry_cnt}次重试` : "";
                return (
                  <div
                    key={findingStableId(finding)}
                    className={isSel ? "step-row sel" : "step-row"}
                  >
                    <ActionBtn
                      className={isSel ? "cluster-chip active" : "cluster-chip"}
                      label={`[${badgeText}] ${finding.title}${retryNote}`}
                      title={finding.summary}
                      onClick={(): void => props.onSelectFinding(idx)}
                    />
                    <ActionBtn
                      className={isExcluded ? "btn btn-secondary btn-xs" : "btn btn-primary btn-xs"}
                      label={isExcluded ? "已排除" : "纳入"}
                      title="切换是否写入 TOML"
                      onClick={(): void => props.onToggleExclude(idx)}
                    />
                  </div>
                );
              })}
            </div>
          )}

          {activeFinding !== undefined && stepObj !== undefined && (
            <div className="inspector-box top-gap">
              <div className="card-head">
                <strong>编辑步骤 (修改即自动锁定)</strong>
                {typeof stepObj["send_hex"] === "string" && (
                  <ActionBtn
                    className="btn btn-secondary btn-xs"
                    label="重发验证"
                    title="发送此步骤的 send_hex 到硬件"
                    onClick={(): void => {
                      try {
                        props.onReplayWire(hexToBytes(stepObj["send_hex"] as string));
                      } catch {
                        // Ignore invalid draft hex.
                      }
                    }}
                  />
                )}
              </div>
              <p className="field-hint top-gap">{activeFinding.summary}</p>
              <div className="chip-stack top-gap">
                <FieldBox label="步骤名称">
                  {renderLockRow("", "label")}
                  <TextInput
                    currVal={
                      typeof stepObj["label"] === "string" ? stepObj["label"] : activeFinding.title
                    }
                    placeholder="步骤名"
                    onValChange={(v): void => props.onLockField(activeFinding, "label", v)}
                  />
                </FieldBox>
                {typeof stepObj["send_hex"] === "string" && (
                  <FieldBox label="发送帧 Hex">
                    {renderLockRow("", "send_hex")}
                    <TextInput
                      currVal={stepObj["send_hex"]}
                      placeholder="F0 ... F7"
                      onValChange={(v): void => props.onLockField(activeFinding, "send_hex", v)}
                    />
                  </FieldBox>
                )}
                {"expect_mask" in stepObj && (
                  <FieldBox label="期望响应掩码 (expect_mask)">
                    {renderLockRow("", "expect_mask")}
                    <TextInput
                      currVal={
                        typeof stepObj["expect_mask"] === "string" ? stepObj["expect_mask"] : ""
                      }
                      placeholder="留空为单向发送"
                      onValChange={(v): void =>
                        props.onLockField(activeFinding, "expect_mask", v.trim() === "" ? null : v)
                      }
                    />
                  </FieldBox>
                )}
                {"ack_mask" in stepObj && (
                  <FieldBox label="分块 ACK 掩码 (ack_mask)">
                    {renderLockRow("", "ack_mask")}
                    <TextInput
                      currVal={typeof stepObj["ack_mask"] === "string" ? stepObj["ack_mask"] : ""}
                      placeholder="F0 ... $seq F7"
                      onValChange={(v): void =>
                        props.onLockField(activeFinding, "ack_mask", v.trim() === "" ? null : v)
                      }
                    />
                  </FieldBox>
                )}
                {"settle_ms" in stepObj && (
                  <FieldBox label="重枚举等待 ms (settle_ms)">
                    {renderLockRow("", "settle_ms")}
                    <TextInput
                      currVal={`${typeof stepObj["settle_ms"] === "number" ? stepObj["settle_ms"] : 1500}`}
                      placeholder="2000"
                      onValChange={(v): void =>
                        props.onLockField(
                          activeFinding,
                          "settle_ms",
                          Math.max(100, parseInt(v, 10) || 1500),
                        )
                      }
                    />
                  </FieldBox>
                )}
                {"timeout_ms" in stepObj && (
                  <div className="form-grid-tight">
                    <FieldBox label="超时 ms">
                      {renderLockRow("", "timeout_ms")}
                      <TextInput
                        currVal={`${typeof stepObj["timeout_ms"] === "number" ? stepObj["timeout_ms"] : 1000}`}
                        placeholder="1000"
                        onValChange={(v): void =>
                          props.onLockField(
                            activeFinding,
                            "timeout_ms",
                            Math.max(50, parseInt(v, 10) || 1000),
                          )
                        }
                      />
                    </FieldBox>
                    <FieldBox label="重试次数">
                      {renderLockRow("", "retries")}
                      <TextInput
                        currVal={`${typeof stepObj["retries"] === "number" ? stepObj["retries"] : 2}`}
                        placeholder="2"
                        onValChange={(v): void =>
                          props.onLockField(
                            activeFinding,
                            "retries",
                            Math.max(0, parseInt(v, 10) || 0),
                          )
                        }
                      />
                    </FieldBox>
                  </div>
                )}
              </div>
              {arrLen(activeFinding.extra_reply_masks ?? []) > 0 && (
                <div className="top-gap">
                  <span className="field-label">
                    额外观测响应 ({arrLen(activeFinding.extra_reply_masks ?? [])} 帧)
                  </span>
                  {(activeFinding.extra_reply_masks ?? []).map((m) => (
                    <div key={m} className="mono field-hint">
                      {m}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
