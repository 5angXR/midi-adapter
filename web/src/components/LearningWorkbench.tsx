import type { ReactElement } from "react";
import { useState } from "react";

import type { WasmClient } from "../engine/wasmClient";
import type {
  BitLens,
  CapturedLogEntry,
  ClusterAnalysisDto,
  ColProfileDto,
  Endian,
  InferredParamDto,
  QuietFrameDto,
  ScaleSpec,
} from "../types/protocol";
import { arrLen, bytesToHex, downloadTextFile, isNumNaN } from "../utils/platform";
import { ActionBtn, FieldBox, SelectInput, TextInput } from "./FormPrimitives";

function buildDemoCapture(): {
  quiet: readonly QuietFrameDto[];
  active: readonly (readonly number[])[];
} {
  const quiet: QuietFrameDto[] = [0, 1, 2, 3].map((seq) => ({
    ts_ms: seq * 250,
    bytes: [0xf0, 0x00, 0x21, 0x45, 0x01, seq, 0xf7],
  }));
  const active: number[][] = [];
  for (let step = 0; step < 12; step += 1) {
    const val = Math.round((step * 2047) / 11);
    const b0 = 0x01;
    const b1 = 0x04;
    const b2 = val & 0xff;
    const b3 = (val >> 8) & 0xff;
    const msb =
      ((b0 >> 7) & 1) | (((b1 >> 7) & 1) << 1) | (((b2 >> 7) & 1) << 2) | (((b3 >> 7) & 1) << 3);
    const wire = [0xf0, 0x00, 0x21, 0x45, 0x12, msb, b0 & 0x7f, b1 & 0x7f, b2 & 0x7f, b3 & 0x7f];
    let sum = 0;
    for (let idx = 1; idx < arrLen(wire); idx += 1) {
      const byte = wire[idx];
      if (byte !== undefined) {
        sum += byte;
      }
    }
    const ck = (128 - (sum % 128)) & 0x7f;
    wire.push(ck, 0xf7);
    active.push(wire);
  }
  return { quiet, active };
}

function heatColor(prof: ColProfileDto): string {
  if (prof.role === "static_hdr" || prof.role === "eox") {
    return "#1e293b";
  }
  if (prof.role === "integrity_cand") {
    return "#991b1b";
  }
  if (prof.role === "seq_ctr") {
    return "#92400e";
  }
  const intensity = Math.min(1, prof.entropy_bits / 4);
  return `rgba(16, 185, 129, ${0.25 + intensity * 0.65})`;
}

function buildScaleSpec(
  kind: string,
  minRaw: number,
  maxRaw: number,
  physMinStr: string,
  physMaxStr: string,
  unit: string,
): ScaleSpec {
  const pMinRaw = parseFloat(physMinStr);
  const pMaxRaw = parseFloat(physMaxStr);
  const physMin = isNumNaN(pMinRaw) ? 0.0 : pMinRaw;
  const physMax = isNumNaN(pMaxRaw) ? 10.0 : pMaxRaw;
  if (kind === "Toggle") {
    return { kind: "Toggle", off_raw: minRaw, on_raw: maxRaw };
  }
  if (kind === "Log") {
    return {
      kind: "Log",
      raw_min: minRaw,
      raw_max: maxRaw,
      phys_min: physMin <= 0 ? 1.0 : physMin,
      phys_max: physMax <= 0 ? 1000.0 : physMax,
      unit,
    };
  }
  return {
    kind: "Linear",
    raw_min: minRaw,
    raw_max: maxRaw,
    phys_min: physMin,
    phys_max: physMax,
    unit,
  };
}

function resolveClusterBounds(cluster: ClusterAnalysisDto): { payStart: number; ckEnd: number } {
  if (cluster.integrity !== null) {
    const payStart = Math.max(
      arrLen(cluster.static_prefix),
      cluster.integrity.input_span.start_from_head,
    );
    const ckEnd = cluster.frame_len - cluster.integrity.target_span.start_from_head;
    return { payStart, ckEnd };
  }
  const safePrefix = Math.min(arrLen(cluster.static_prefix), Math.max(1, cluster.frame_len - 2));
  return { payStart: safePrefix, ckEnd: 1 };
}

export function LearningWorkbench(props: {
  wasm: WasmClient;
  captureLog: readonly CapturedLogEntry[];
  onReplayWire: (bytes: Uint8Array) => void;
  onSaveAndOpenConsole: (devId: string, toml: string) => void;
}): ReactElement {
  const [clusters, setClusters] = useState<readonly ClusterAnalysisDto[]>([]);
  const [bgCnt, setBgCnt] = useState<number>(0);
  const [selIdx, setSelIdx] = useState<number>(0);
  const [inferred, setInferred] = useState<InferredParamDto | null>(null);
  const [snapLens, setSnapLens] = useState<BitLens | null>(null);
  const [snapBaseFrame, setSnapBaseFrame] = useState<readonly number[] | null>(null);
  const [snapTweakFrame, setSnapTweakFrame] = useState<readonly number[] | null>(null);
  const [snapEndian, setSnapEndian] = useState<Endian>("Little");
  const [draftToml, setDraftToml] = useState<string>("");
  const [mergedCnt, setMergedCnt] = useState<number>(0);
  const [replayHex, setReplayHex] = useState<string>("");
  const [replayBytes, setReplayBytes] = useState<readonly number[]>([]);
  const [devId, setDevId] = useState<string>("my-device-v1");
  const [devName, setDevName] = useState<string>("我的 MIDI 设备");
  const [paramId, setParamId] = useState<string>("amp.drive");
  const [paramLabel, setParamLabel] = useState<string>("增益 Drive");
  const [paramGroup, setParamGroup] = useState<string>("主控");
  const [scaleKind, setScaleKind] = useState<string>("Linear");
  const [physMin, setPhysMin] = useState<string>("0");
  const [physMax, setPhysMax] = useState<string>("10");
  const [unit, setUnit] = useState<string>("");
  const [inferMode, setInferMode] = useState<string>("sweep");
  const [statusMsg, setStatusMsg] = useState<string>(
    "请先点击 [聚类分析与校验求解], 自动把当前过滤后的抓包按前缀和长度分组.",
  );

  const quietFrames: readonly QuietFrameDto[] = props.captureLog
    .filter((item) => item.phase === "quiet")
    .map((item) => ({ ts_ms: item.ts_ms, bytes: item.bytes }));
  const actionFrames: readonly (readonly number[])[] = props.captureLog
    .filter((item) => item.phase === "action")
    .map((item) => item.bytes);

  const runAnalysis = (
    quiet: readonly QuietFrameDto[],
    active: readonly (readonly number[])[],
    note: string,
  ): void => {
    const resp = props.wasm.analyzeCapture(quiet, active);
    if (resp.status === "capture_analyzed") {
      setBgCnt(resp.bg_pattern_cnt);
      setClusters(resp.clusters);
      setSelIdx(0);
      setInferred(null);
      setSnapLens(null);
      const prefix = note === "" ? "" : `${note} `;
      setStatusMsg(
        `${prefix}已过滤 ${resp.bg_pattern_cnt} 类静默心跳, 聚类得到 ${arrLen(resp.clusters)} 组 SysEx 帧簇.`,
      );
    } else if (resp.status === "err") {
      setStatusMsg(`分析出错: ${resp.detail}`);
    }
  };

  const handleAnalyzeClick = (): void => {
    if (arrLen(actionFrames) === 0 && arrLen(quietFrames) === 0) {
      setStatusMsg("当前没有抓包数据. 请先回到 [1. 抓包与过滤] 录制或导入数据.");
      return;
    }
    if (arrLen(actionFrames) === 0) {
      runAnalysis(
        [],
        quietFrames.map((item) => item.bytes),
        "动作桶为空, 已直接分析静默帧.",
      );
      return;
    }
    runAnalysis(quietFrames, actionFrames, "");
  };

  const selCluster = clusters[selIdx];

  const handleInfer = (): void => {
    if (selCluster === undefined) {
      setStatusMsg("请先选择 1 个帧簇.");
      return;
    }
    const { payStart, ckEnd } = resolveClusterBounds(selCluster);
    if (selCluster.frame_len <= payStart + ckEnd) {
      setStatusMsg("该帧簇没有可变数据载荷可供求解.");
      return;
    }
    if (inferMode === "snapshot") {
      if (snapBaseFrame === null || snapTweakFrame === null) {
        setStatusMsg("请先分别设置基准快照与修改后快照.");
        return;
      }
      const p0 = snapBaseFrame.slice(payStart, arrLen(snapBaseFrame) - ckEnd);
      const p1 = snapTweakFrame.slice(payStart, arrLen(snapTweakFrame) - ckEnd);
      const resp = props.wasm.inferSnapshot(p0, p1, [{ kind: "Identity" }], snapEndian);
      if (resp.status === "causal_result" && resp.snapshot_lens !== null) {
        setSnapLens(resp.snapshot_lens);
        setInferred({
          transform: { kind: "Identity" },
          lens: resp.snapshot_lens,
          min_val: 0,
          max_val: (1 << resp.snapshot_lens.bit_width) - 1,
          score: 100,
        });
        setStatusMsg(
          `快照异或差分定位成功: bit ${resp.snapshot_lens.bit_offset}, 位宽 ${resp.snapshot_lens.bit_width}.`,
        );
      } else if (resp.status === "err") {
        setStatusMsg(`快照差分出错: ${resp.detail}`);
      }
      return;
    }
    const payloads = selCluster.frames.map((frame) =>
      frame.slice(payStart, selCluster.frame_len - ckEnd),
    );
    const resp =
      inferMode === "toggle"
        ? props.wasm.inferToggle(
            payloads,
            payloads.map((_, idx) => idx % 2 === 1),
          )
        : props.wasm.inferSweep(payloads);
    if (resp.status === "causal_result") {
      const top = resp.candidates[0];
      if (top !== undefined) {
        setInferred(top);
        setSnapLens(null);
        const ckNote = selCluster.integrity === null ? "无校验和" : selCluster.integrity.alg.kind;
        setStatusMsg(
          `求解成功: bit ${top.lens.bit_offset}, 位宽 ${top.lens.bit_width} (${top.lens.endian}, 范围 ${top.min_val}..${top.max_val}, ${ckNote}).`,
        );
      } else {
        setStatusMsg("未找到匹配当前变化规律的参数位域 (旋钮建议匀速 0%->100% 录 6 帧以上).");
      }
    } else if (resp.status === "err") {
      setStatusMsg(`位域求解出错: ${resp.detail}`);
    }
  };

  const handleMergeParam = (): void => {
    if (selCluster === undefined || inferred === null) {
      return;
    }
    const sample = selCluster.frames[0];
    if (sample === undefined) {
      return;
    }
    const { payStart, ckEnd } = resolveClusterBounds(selCluster);
    const scale = buildScaleSpec(
      scaleKind,
      inferred.min_val,
      inferred.max_val,
      physMin,
      physMax,
      unit,
    );
    const resp = props.wasm.mergeLearnedParam({
      existingToml: draftToml === "" ? null : draftToml,
      devId,
      devName,
      sampleFrame: sample,
      payloadSpan: { start_from_head: payStart, end_from_tail: ckEnd },
      integrity: selCluster.integrity,
      paramId,
      paramLabel,
      paramGroup,
      scale,
      inferred,
      isSnapshot: snapLens !== null,
    });
    if (resp.status === "spec_exported") {
      setDraftToml(resp.toml);
      setMergedCnt((prev) => prev + 1);
      setReplayHex(resp.replay_hex);
      setReplayBytes(resp.replay_bytes);
      setStatusMsg(`已将参数 "${paramLabel}" 合并进草稿 (累计 ${mergedCnt + 1} 次).`);
    } else if (resp.status === "err") {
      setStatusMsg(`合并失败: ${resp.detail}`);
    }
  };

  const selClusterRows =
    selCluster === undefined
      ? []
      : selCluster.frames.map((frame, offset) => ({
          rowKey: `cl-${selIdx}-${offset + 1}-${arrLen(frame)}`,
          idx: offset + 1,
          byteLen: arrLen(frame),
          hex: bytesToHex(new Uint8Array(frame)),
          bytes: frame,
        }));

  return (
    <section className="panel-grid">
      <div className="card">
        <div className="card-head">
          <h2>第 1 步: 帧簇聚类与校验和自动求解</h2>
          <div className="row-gap">
            <ActionBtn
              className="btn btn-primary"
              label={`聚类分析与校验求解 (${arrLen(props.captureLog)} 帧)`}
              title="对当前过滤后的抓包进行聚类与校验求解"
              onClick={handleAnalyzeClick}
            />
            <ActionBtn
              className="btn btn-secondary"
              label="加载演示扫频样本"
              title="快速体验旋钮学习流程"
              onClick={(): void => {
                const demo = buildDemoCapture();
                runAnalysis(demo.quiet, demo.active, "已加载演示扫频样本.");
              }}
            />
          </div>
        </div>
        <p className="muted">
          {statusMsg} | 已过滤心跳模板: {bgCnt}
        </p>

        {arrLen(clusters) > 0 && (
          <div className="cluster-list top-gap">
            {clusters.map((cluster, idx) => (
              <ActionBtn
                key={`${cluster.frame_len}-${bytesToHex(new Uint8Array(cluster.static_prefix))}`}
                className={idx === selIdx ? "cluster-chip active" : "cluster-chip"}
                label={`帧簇 #${idx + 1}: ${cluster.frame_len}B x ${cluster.frame_cnt} 帧 | ${cluster.integrity === null ? "无校验/未解出" : cluster.integrity.alg.kind}`}
                title="点击选中此帧簇"
                onClick={(): void => setSelIdx(idx)}
              />
            ))}
          </div>
        )}

        {selCluster !== undefined && (
          <div className="heatmap-block">
            <h3>第 2 步: 字节熵热力图与参数位域求解</h3>
            <div className="heatmap-row">
              {selCluster.profiles.map((prof) => (
                <div
                  key={prof.col}
                  className="heat-cell"
                  style={{ backgroundColor: heatColor(prof) }}
                  title={`列 ${prof.col} | 熵=${prof.entropy_bits.toFixed(2)} | 角色=${prof.role}`}
                >
                  <span className="cell-idx">{prof.col}</span>
                  <span className="cell-h">{prof.entropy_bits.toFixed(1)}</span>
                </div>
              ))}
            </div>

            <div className="hex-log top-gap">
              {selClusterRows.map((row) => (
                <div key={row.rowKey} className="hex-row">
                  <span className="hex-line">
                    #{row.idx} ({row.byteLen}B): {row.hex}
                  </span>
                  <ActionBtn
                    className="btn btn-secondary btn-xs"
                    label="重发"
                    title="直接发送这一帧验证硬件反应"
                    onClick={(): void => props.onReplayWire(new Uint8Array(row.bytes))}
                  />
                </div>
              ))}
            </div>

            <div className="form-grid top-gap">
              <FieldBox label="学习模式">
                <SelectInput
                  currVal={inferMode}
                  opts={[
                    { val: "sweep", label: "旋钮 / 滑块单调扫描 (1..16-bit)" },
                    { val: "toggle", label: "开关切换 (开 / 关)" },
                    { val: "snapshot", label: "整包快照异或差分" },
                  ]}
                  onValChange={setInferMode}
                />
              </FieldBox>
              {inferMode === "snapshot" && (
                <FieldBox label="字节序">
                  <SelectInput
                    currVal={snapEndian}
                    opts={[
                      { val: "Little", label: "小端 (Little Endian)" },
                      { val: "Big", label: "大端 (Big Endian)" },
                    ]}
                    onValChange={(val): void => setSnapEndian(val === "Big" ? "Big" : "Little")}
                  />
                </FieldBox>
              )}
            </div>
            <div className="row-gap top-gap">
              {inferMode === "snapshot" && (
                <>
                  <ActionBtn
                    className="btn btn-secondary"
                    label={snapBaseFrame === null ? "将最新帧设为基准快照" : "基准快照已锁定"}
                    title="锁定最新帧为基准快照"
                    onClick={(): void => {
                      const last = props.captureLog[arrLen(props.captureLog) - 1];
                      if (last !== undefined) {
                        setSnapBaseFrame(last.bytes);
                      }
                    }}
                  />
                  <ActionBtn
                    className="btn btn-secondary"
                    label={snapTweakFrame === null ? "将最新帧设为修改后快照" : "修改后快照已锁定"}
                    title="锁定最新帧为修改后快照"
                    onClick={(): void => {
                      const last = props.captureLog[arrLen(props.captureLog) - 1];
                      if (last !== undefined) {
                        setSnapTweakFrame(last.bytes);
                      }
                    }}
                  />
                </>
              )}
              <ActionBtn
                className="btn btn-primary"
                label="求解参数位域 (支持无校验和)"
                title="自动推断流编码与参数位偏移/位宽"
                onClick={handleInfer}
              />
            </div>
          </div>
        )}
      </div>

      {inferred !== null && (
        <div className="card">
          <h3>第 3 步: 累积参数到 .midispec.toml 并真机验证</h3>
          <div className="form-grid top-gap">
            <FieldBox label="设备 ID">
              <TextInput currVal={devId} placeholder="my-device-v1" onValChange={setDevId} />
            </FieldBox>
            <FieldBox label="设备显示名">
              <TextInput currVal={devName} placeholder="我的 MIDI 设备" onValChange={setDevName} />
            </FieldBox>
            <FieldBox label="参数 ID">
              <TextInput currVal={paramId} placeholder="amp.drive" onValChange={setParamId} />
            </FieldBox>
            <FieldBox label="参数显示名">
              <TextInput
                currVal={paramLabel}
                placeholder="增益 Drive"
                onValChange={setParamLabel}
              />
            </FieldBox>
            <FieldBox label="所属分组">
              <TextInput currVal={paramGroup} placeholder="主控" onValChange={setParamGroup} />
            </FieldBox>
            <FieldBox label="数值映射类型">
              <SelectInput
                currVal={scaleKind}
                opts={[
                  { val: "Linear", label: "线性 (Linear)" },
                  { val: "Log", label: "对数 (Log)" },
                  { val: "Toggle", label: "开关 (Toggle)" },
                ]}
                onValChange={setScaleKind}
              />
            </FieldBox>
            <FieldBox label="显示最小值">
              <TextInput currVal={physMin} placeholder="0" onValChange={setPhysMin} />
            </FieldBox>
            <FieldBox label="显示最大值">
              <TextInput currVal={physMax} placeholder="10" onValChange={setPhysMax} />
            </FieldBox>
            <FieldBox label="单位 (可选)">
              <TextInput currVal={unit} placeholder="%, dB, Hz" onValChange={setUnit} />
            </FieldBox>
          </div>
          <div className="row-gap top-gap">
            <ActionBtn
              className="btn btn-primary"
              label={draftToml === "" ? "生成配置并加入此参数" : "合并此参数到当前草稿"}
              title="多参数会不断累积合并进同一份设备配置"
              onClick={handleMergeParam}
            />
          </div>

          {draftToml !== "" && (
            <div className="top-gap">
              <div className="row-gap">
                {arrLen(replayBytes) > 0 && (
                  <ActionBtn
                    className="btn btn-accent"
                    label={`发送 50% 中点验证帧 (${replayHex})`}
                    title="向硬件发送 50% 测试值确认反应"
                    onClick={(): void => props.onReplayWire(new Uint8Array(replayBytes))}
                  />
                )}
                <ActionBtn
                  className="btn btn-primary"
                  label="保存并打开 [3. 控制与回放] ->"
                  title="存入本地设备库并打开控制面板"
                  onClick={(): void => props.onSaveAndOpenConsole(devId, draftToml)}
                />
                <ActionBtn
                  className="btn btn-secondary"
                  label="下载 .midispec.toml"
                  title="导出配置文件备份"
                  onClick={(): void => downloadTextFile(`${devId}.midispec.toml`, draftToml)}
                />
                <ActionBtn
                  className="btn btn-secondary"
                  label="重置草稿"
                  title="清空草稿重新开始"
                  onClick={(): void => {
                    setDraftToml("");
                    setMergedCnt(0);
                  }}
                />
              </div>
              <pre className="code-box">{draftToml}</pre>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
