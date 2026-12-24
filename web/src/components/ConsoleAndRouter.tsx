import type { ReactElement } from "react";
import { useState } from "react";

import type { WasmClient } from "../engine/wasmClient";
import { DEMO_AMP_SPEC_TOML, DEMO_PEDAL_SPEC_TOML } from "../presets/demoSpec";
import type {
  CapturedLogEntry,
  DevSnap,
  DryRunDiffDto,
  MidiSpec,
  ParamSpec,
  PlannedFrameDto,
  RouteRule,
  TxProgressSnap,
  TxRunMode,
} from "../types/protocol";
import { getSpecDev } from "../types/protocol";
import {
  arrLen,
  downloadTextFile,
  errToText,
  mapEntries,
  readFileAsBytes,
  readFileAsText,
  u8Len,
} from "../utils/platform";
import {
  ActionBtn,
  FieldBox,
  FilePickBtn,
  RangeInput,
  SelectInput,
  TextAreaInput,
} from "./FormPrimitives";

function paramBounds(param: ParamSpec): { min: number; max: number } {
  const scale = param.scale;
  if (scale.kind === "Linear" || scale.kind === "Log") {
    return { min: scale.raw_min, max: scale.raw_max };
  }
  if (scale.kind === "Toggle") {
    return { min: scale.off_raw, max: scale.on_raw };
  }
  const last = scale.options[arrLen(scale.options) - 1];
  return { min: 0, max: last === undefined ? 0 : last.raw };
}

function formatParamReadout(param: ParamSpec, rawVal: number, physVal: number | undefined): string {
  const scale = param.scale;
  if (scale.kind === "Toggle") {
    return rawVal === scale.on_raw ? "ON" : "OFF";
  }
  if (scale.kind === "Enum") {
    const opt = scale.options.find((item) => item.raw === rawVal);
    return opt === undefined ? `${rawVal}` : opt.label;
  }
  if (physVal === undefined) {
    return `${rawVal}`;
  }
  const suffix = scale.unit === "" ? "" : ` ${scale.unit}`;
  return `${physVal.toFixed(1)}${suffix} (${rawVal})`;
}

export function ConsoleAndRouter(props: {
  wasm: WasmClient;
  specs: readonly MidiSpec[];
  snaps: readonly DevSnap[];
  routes: readonly RouteRule[];
  savedSpecs: Record<string, string>;
  pendingCnt: number;
  tomlDraft: string;
  captureLog: readonly CapturedLogEntry[];
  txSnap: TxProgressSnap | null;
  txStatusNote: string;
  onTomlDraftChange: (toml: string) => void;
  onLoadToml: (toml: string) => void;
  onSaveSpec: (devId: string, toml: string) => void;
  onDeleteSavedSpec: (devId: string) => void;
  onRequestSnapshot: (devId: string) => void;
  onParamChange: (devId: string, paramId: string, rawVal: number) => void;
  onAddRoute: (rule: RouteRule) => void;
  onRemoveRoute: (idx: number) => void;
  onStartTx: (toml: string, txId: string, payload: readonly number[], mode: TxRunMode) => void;
  onStepTx: () => void;
  onAbortTx: () => void;
  onGoCapture: () => void;
}): ReactElement {
  const [srcDevId, setSrcDevId] = useState<string>("foot-pedal-v1");
  const [srcParamId, setSrcParamId] = useState<string>("pedal.exp1");
  const [dstDevId, setDstDevId] = useState<string>("generic-amp-v1");
  const [dstParamId, setDstParamId] = useState<string>("amp.drive");
  const [invertRoute, setInvertRoute] = useState<boolean>(false);
  const [showToml, setShowToml] = useState<boolean>(false);
  const [showRouter, setShowRouter] = useState<boolean>(false);

  const [selTxId, setSelTxId] = useState<string>("");
  const [payloadBytes, setPayloadBytes] = useState<readonly number[]>([]);
  const [payloadName, setPayloadName] = useState<string>("未选择 (纯握手无需选择)");
  const [plannedFrames, setPlannedFrames] = useState<readonly PlannedFrameDto[]>([]);
  const [dryRunDiff, setDryRunDiff] = useState<DryRunDiffDto | null>(null);
  const [runnerNote, setRunnerNote] = useState<string>("");

  const findSnap = (devId: string): DevSnap | undefined =>
    props.snaps.find((item) => item.dev_id === devId);

  const savedEntries = mapEntries(props.savedSpecs);
  const txChoices = props.specs.flatMap((spec) => {
    const devId = getSpecDev(spec).id;
    return (spec.transactions ?? []).map((tx) => ({
      val: `${devId}|${tx.id}`,
      devId,
      txId: tx.id,
      label: `${getSpecDev(spec).name} - ${tx.name} (${tx.id})`,
    }));
  });
  const activeTxChoice = txChoices.find((item) => item.val === selTxId) ?? txChoices[0];

  const handlePayloadFile = async (file: File): Promise<void> => {
    try {
      const raw = await readFileAsBytes(file);
      setPayloadBytes(Array.from(raw));
      setPayloadName(`${file.name} (${u8Len(raw)}B)`);
    } catch (err) {
      setRunnerNote(`读取载荷文件失败: ${errToText(err)}`);
    }
  };

  const resolveTxToml = (devId: string): string => {
    return props.savedSpecs[devId] ?? props.tomlDraft;
  };

  const handleDryRun = (): void => {
    if (activeTxChoice === undefined) {
      setRunnerNote("当前没有可执行的事务配置.");
      return;
    }
    const toml = resolveTxToml(activeTxChoice.devId);
    const recordedHost = props.captureLog
      .filter((item) => item.dir === "Host -> Dev")
      .map((item) => item.bytes);
    const resp = props.wasm.planTransaction({
      toml,
      txId: activeTxChoice.txId,
      payload: payloadBytes,
      recordedHostFrames: recordedHost,
    });
    if (resp.status === "tx_planned") {
      setPlannedFrames(resp.frames);
      setDryRunDiff(resp.diff);
      setRunnerNote(
        resp.diff !== null
          ? `离线模拟完成 (${arrLen(resp.frames)} 帧): ${resp.diff.detail}`
          : `离线模拟完成, 已展开 ${arrLen(resp.frames)} 帧 (未向硬件发送任何数据).`,
      );
    } else if (resp.status === "err") {
      setRunnerNote(`模拟失败: ${resp.detail}`);
    }
  };

  const progressPct =
    props.txSnap !== null && props.txSnap.total_frames > 0
      ? Math.round((props.txSnap.completed_frames * 100) / props.txSnap.total_frames)
      : 0;

  return (
    <section className="panel-grid">
      <div className="card">
        <div className="card-head">
          <h2>设备配置库</h2>
          <div className="row-gap">
            <FilePickBtn
              accept=".toml,.txt"
              label="导入 .midispec.toml"
              onFile={(file): void => {
                void readFileAsText(file).then((text): void => {
                  props.onTomlDraftChange(text);
                  props.onLoadToml(text);
                });
              }}
            />
            <ActionBtn
              className="btn btn-secondary"
              label="下载当前 TOML"
              title="导出当前 TOML 文本"
              onClick={(): void => downloadTextFile("device.midispec.toml", props.tomlDraft)}
            />
            <ActionBtn
              className="btn btn-secondary"
              label="加载示例设备体验"
              title="加载内置演示放大器与踏板配置"
              onClick={(): void => {
                props.onLoadToml(DEMO_AMP_SPEC_TOML);
                props.onLoadToml(DEMO_PEDAL_SPEC_TOML);
              }}
            />
            <ActionBtn
              className="btn btn-secondary"
              label={showToml ? "收起原始 TOML 编辑器" : "高级: 查看/编辑原始 TOML"}
              title="展开或收起底层 TOML 文本"
              onClick={(): void => setShowToml(!showToml)}
            />
          </div>
        </div>

        {arrLen(savedEntries) > 0 && (
          <div className="cluster-list top-gap">
            {savedEntries.map(([devId, toml]) => (
              <div key={devId} className="saved-chip">
                <ActionBtn
                  className="btn btn-secondary btn-xs"
                  label={`加载: ${devId}`}
                  title="从本地库加载此设备配置"
                  onClick={(): void => {
                    props.onTomlDraftChange(toml);
                    props.onLoadToml(toml);
                  }}
                />
                <ActionBtn
                  className="btn btn-danger btn-xs"
                  label="删"
                  title="从本地库删除"
                  onClick={(): void => props.onDeleteSavedSpec(devId)}
                />
              </div>
            ))}
          </div>
        )}

        {showToml && (
          <div className="top-gap">
            <TextAreaInput
              currVal={props.tomlDraft}
              rows={8}
              placeholder="在此粘贴或修改 .midispec.toml"
              onValChange={props.onTomlDraftChange}
            />
            <div className="row-gap top-gap">
              <ActionBtn
                className="btn btn-primary"
                label="加载上方 TOML"
                title="解析并注册 TOML 配置"
                onClick={(): void => props.onLoadToml(props.tomlDraft)}
              />
              <ActionBtn
                className="btn btn-secondary"
                label="保存到本地库"
                title="保存当前 TOML 到浏览器存储"
                onClick={(): void => {
                  const firstSpec = props.specs[0];
                  const id = firstSpec === undefined ? "custom-dev" : getSpecDev(firstSpec).id;
                  props.onSaveSpec(id, props.tomlDraft);
                }}
              />
            </div>
          </div>
        )}
      </div>

      {arrLen(props.specs) === 0 && (
        <div className="card empty-box">
          <h3>还没有已加载的设备配置</h3>
          <p className="muted top-gap">
            请先在 [1. 抓包与过滤] -&gt; [2. 协议学习] 中学习你的设备, 或导入已有的{" "}
            <code>.midispec.toml</code> 文件. 也可以点击上方 [加载示例设备体验] 查看控制面板效果.
          </p>
          <div className="row-gap top-gap">
            <ActionBtn
              className="btn btn-primary"
              label="前往 [1. 抓包与过滤]"
              title="回到第一步抓包"
              onClick={props.onGoCapture}
            />
          </div>
        </div>
      )}

      {arrLen(txChoices) > 0 && activeTxChoice !== undefined && (
        <div className="card">
          <div className="card-head">
            <h2>安全事务回放与刷写执行器</h2>
            <span className="badge">三阶防变砖保护</span>
          </div>
          <p className="muted">
            执行前请先关闭官方上位机, 并确保顶部连接设置中已绑定 WebMIDI 或桥接 MIDI 硬件口.
            建议严格按 <strong>1. 离线核对 -&gt; 2. 单步执行 -&gt; 3. 连续执行</strong> 顺序操作.
          </p>
          <div className="form-grid top-gap">
            <FieldBox label="选择事务流程">
              <SelectInput
                currVal={activeTxChoice.val}
                opts={txChoices.map((item) => ({ val: item.val, label: item.label }))}
                onValChange={setSelTxId}
              />
            </FieldBox>
            <FieldBox label="刷写载荷文件 (可选)">
              <FilePickBtn
                accept=".bin,.syx,.hex,.fw,*"
                label={payloadName}
                onFile={(file): void => {
                  void handlePayloadFile(file);
                }}
              />
            </FieldBox>
          </div>
          <div className="row-gap top-gap">
            <ActionBtn
              className="btn btn-secondary"
              label="1. 离线模拟核对 (Dry-Run, 不发硬件)"
              title="仅在本地模拟展开并与抓包逐字节比对"
              onClick={handleDryRun}
            />
            <ActionBtn
              className="btn btn-primary"
              label="2. 单步安全执行"
              title="初始化单步模式, 每次只发 1 帧并等 ACK"
              onClick={(): void =>
                props.onStartTx(
                  resolveTxToml(activeTxChoice.devId),
                  activeTxChoice.txId,
                  payloadBytes,
                  "step",
                )
              }
            />
            <ActionBtn
              className="btn btn-accent"
              label="发送下一帧"
              title="单步模式下发送下一帧"
              onClick={props.onStepTx}
            />
            <ActionBtn
              className="btn btn-primary"
              label="3. 连续自动执行 (超时熔断)"
              title="自动按 ACK 推进, 异常或超时立即中止"
              onClick={(): void =>
                props.onStartTx(
                  resolveTxToml(activeTxChoice.devId),
                  activeTxChoice.txId,
                  payloadBytes,
                  "continuous",
                )
              }
            />
            <ActionBtn
              className="btn btn-danger"
              label="紧急中止"
              title="立即触发熔断并停止发送"
              onClick={props.onAbortTx}
            />
          </div>

          {runnerNote !== "" && <p className="muted top-gap">{runnerNote}</p>}
          {dryRunDiff !== null && (
            <p className="muted top-gap">
              逐字节对比: <strong>{dryRunDiff.matched_cnt}</strong> / {dryRunDiff.planned_cnt} 一致
              (原抓包 {dryRunDiff.recorded_cnt} 帧) - {dryRunDiff.detail}
            </p>
          )}
          {props.txSnap !== null && (
            <div className="top-gap">
              <p className="muted">
                状态:{" "}
                <strong>
                  {props.txSnap.status.state === "waiting_reconnect"
                    ? "等待 USB 重枚举重连 (连续模式倒计时后自动继续; 单步模式确认重连后点 [发送下一帧])"
                    : props.txSnap.status.state}
                </strong>{" "}
                | 进度: {props.txSnap.completed_frames} / {props.txSnap.total_frames} ({progressPct}
                %) | 当前步骤: {props.txSnap.curr_label} | {props.txStatusNote}
              </p>
              <div className="progress-track">
                <div className="progress-fill" style={{ width: `${progressPct}%` }} />
              </div>
            </div>
          )}
          {arrLen(plannedFrames) > 0 && (
            <div className="hex-log top-gap">
              {plannedFrames.slice(0, 100).map((frame) => (
                <div key={`plan-${frame.idx}`} className="hex-row">
                  <span className="hex-line">
                    {frame.wait_ms > 0 && arrLen(frame.send_bytes) === 0 ? (
                      <>
                        #{frame.idx} [等待重连屏障] 等待下位机 USB 重枚举{" "}
                        <strong>{frame.wait_ms}ms</strong> ({frame.label})
                      </>
                    ) : (
                      <>
                        #{frame.idx} [{frame.label}] ({arrLen(frame.send_bytes)}B): {frame.send_hex}
                        {frame.expect_mask !== null ? ` ==> 期待回复: ${frame.expect_mask}` : ""}
                      </>
                    )}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {props.specs.map((spec) => {
        if (arrLen(spec.parameters) === 0) {
          return null;
        }
        const dev = getSpecDev(spec);
        const snap = findSnap(dev.id);
        const groups: Record<string, ParamSpec[]> = {};
        for (const param of spec.parameters) {
          const list = groups[param.group] ?? [];
          list.push(param);
          groups[param.group] = list;
        }
        return (
          <div key={dev.id} className="card">
            <div className="card-head">
              <div>
                <h3>{dev.name} - 动态参数控制台</h3>
                <span className="muted">
                  {dev.id} | 节流间隔 {dev.min_frame_interval_ms} ms | 待发队列: {props.pendingCnt}
                </span>
              </div>
              <ActionBtn
                className="btn btn-secondary"
                label="同步硬件当前快照"
                title="发送快照请求帧读取设备参数"
                onClick={(): void => props.onRequestSnapshot(dev.id)}
              />
            </div>
            {mapEntries(groups).map(([grpName, list]) => (
              <div key={grpName} className="param-group">
                <h4>{grpName}</h4>
                <div className="param-grid">
                  {list.map((param) => {
                    const currRaw = snap?.param_raw[param.id] ?? 0;
                    const currPhys = snap?.param_phys[param.id];
                    const bounds = paramBounds(param);
                    return (
                      <div key={param.id} className="param-card">
                        <div className="param-label">
                          <span>{param.label}</span>
                          <span className="mono">
                            {formatParamReadout(param, currRaw, currPhys)}
                          </span>
                        </div>
                        {param.scale.kind === "Toggle" ? (
                          <ActionBtn
                            className={
                              currRaw === param.scale.on_raw
                                ? "btn btn-accent"
                                : "btn btn-secondary"
                            }
                            label={currRaw === param.scale.on_raw ? "ON" : "OFF"}
                            title="切换开关状态"
                            onClick={(): void => {
                              const next =
                                param.scale.kind === "Toggle"
                                  ? currRaw === param.scale.on_raw
                                    ? param.scale.off_raw
                                    : param.scale.on_raw
                                  : 0;
                              props.onParamChange(dev.id, param.id, next);
                            }}
                          />
                        ) : param.scale.kind === "Enum" ? (
                          <SelectInput
                            currVal={`${currRaw}`}
                            opts={param.scale.options.map((opt) => ({
                              val: `${opt.raw}`,
                              label: opt.label,
                            }))}
                            onValChange={(val): void => {
                              props.onParamChange(dev.id, param.id, parseInt(val, 10));
                            }}
                          />
                        ) : (
                          <RangeInput
                            min={bounds.min}
                            max={bounds.max}
                            step={1}
                            currVal={currRaw}
                            disabled={false}
                            onValChange={(val): void => {
                              props.onParamChange(dev.id, param.id, Math.round(val));
                            }}
                          />
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            ))}
          </div>
        );
      })}

      <div className="card">
        <div className="card-head">
          <h3>跨设备实时路由矩阵 (可选)</h3>
          <ActionBtn
            className="btn btn-secondary btn-xs"
            label={showRouter ? "收起" : "展开配置"}
            title="将任意控制器参数映射到另一台设备"
            onClick={(): void => setShowRouter(!showRouter)}
          />
        </div>
        {showRouter && (
          <div className="top-gap">
            <div className="form-grid">
              <FieldBox label="源设备">
                <SelectInput
                  currVal={srcDevId}
                  opts={props.specs.map((spec) => {
                    const id = getSpecDev(spec).id;
                    return { val: id, label: id };
                  })}
                  onValChange={setSrcDevId}
                />
              </FieldBox>
              <FieldBox label="源参数">
                <SelectInput
                  currVal={srcParamId}
                  opts={(
                    props.specs.find((s) => getSpecDev(s).id === srcDevId)?.parameters ?? []
                  ).map((p) => ({ val: p.id, label: p.id }))}
                  onValChange={setSrcParamId}
                />
              </FieldBox>
              <FieldBox label="目标设备">
                <SelectInput
                  currVal={dstDevId}
                  opts={props.specs.map((spec) => {
                    const id = getSpecDev(spec).id;
                    return { val: id, label: id };
                  })}
                  onValChange={setDstDevId}
                />
              </FieldBox>
              <FieldBox label="目标参数">
                <SelectInput
                  currVal={dstParamId}
                  opts={(
                    props.specs.find((s) => getSpecDev(s).id === dstDevId)?.parameters ?? []
                  ).map((p) => ({ val: p.id, label: p.id }))}
                  onValChange={setDstParamId}
                />
              </FieldBox>
            </div>
            <div className="row-gap top-gap">
              <ActionBtn
                className={invertRoute ? "btn btn-accent" : "btn btn-secondary"}
                label={invertRoute ? "极性: 反转" : "极性: 正向"}
                title="切换映射方向"
                onClick={(): void => setInvertRoute(!invertRoute)}
              />
              <ActionBtn
                className="btn btn-primary"
                label="添加路由规则"
                title="创建跨设备实时参数映射"
                onClick={(): void =>
                  props.onAddRoute({
                    src_dev_id: srcDevId,
                    src_param_id: srcParamId,
                    dst_dev_id: dstDevId,
                    dst_param_id: dstParamId,
                    invert: invertRoute,
                  })
                }
              />
            </div>
            <div className="top-gap">
              {props.routes.map((rule, idx) => (
                <div
                  key={`${rule.src_dev_id}:${rule.src_param_id}->${rule.dst_dev_id}:${rule.dst_param_id}:${rule.invert ? "inv" : "dir"}`}
                  className="route-row"
                >
                  <span>
                    {rule.src_dev_id}.{rule.src_param_id} -&gt; {rule.dst_dev_id}.
                    {rule.dst_param_id} {rule.invert ? "(反转)" : ""}
                  </span>
                  <ActionBtn
                    className="btn btn-danger btn-xs"
                    label="删除"
                    title="移除该路由"
                    onClick={(): void => props.onRemoveRoute(idx)}
                  />
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
