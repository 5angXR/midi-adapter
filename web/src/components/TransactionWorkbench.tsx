import type { ReactElement } from "react";
import { useState } from "react";

import type { WasmClient } from "../engine/wasmClient";
import type {
  CapturedLogEntry,
  DirectedFrameDto,
  FieldAnnotation,
  LearnerFindingDto,
  LearnerInfoDto,
  MidiSpec,
} from "../types/protocol";
import { getSpecDev } from "../types/protocol";
import { arrLen, downloadTextFile } from "../utils/platform";
import { ActionBtn, FieldBox, SelectInput, TextInput } from "./FormPrimitives";
import { FrameAnnotatorCard, roleColor } from "./FrameAnnotatorCard";

function toDirectedFrames(entries: readonly CapturedLogEntry[]): readonly DirectedFrameDto[] {
  return entries.map((entry) => ({
    seq: entry.seq,
    ts_ms: entry.ts_ms,
    dir: entry.dir === "Host -> Dev" ? "host_to_dev" : "dev_to_host",
    bytes: entry.bytes,
  }));
}

export function TransactionWorkbench(props: {
  wasm: WasmClient;
  captureLog: readonly CapturedLogEntry[];
  specs: readonly MidiSpec[];
  onSaveAndOpenConsole: (devId: string, toml: string) => void;
}): ReactElement {
  const [annotations, setAnnotations] = useState<readonly FieldAnnotation[]>([]);
  const [learners, setLearners] = useState<readonly LearnerInfoDto[]>([]);
  const [findings, setFindings] = useState<readonly LearnerFindingDto[]>([]);
  const [excludedIdx, setExcludedIdx] = useState<readonly number[]>([]);

  const [mergeTargetId, setMergeTargetId] = useState<string>("");
  const [devId, setDevId] = useState<string>("my-dev-fw");
  const [devName, setDevName] = useState<string>("我的 MIDI 设备");
  const [txId, setTxId] = useState<string>("fw_update");
  const [txName, setTxName] = useState<string>("固件更新 / 事务流程");
  const [txToml, setTxToml] = useState<string>("");
  const [statusMsg, setStatusMsg] = useState<string>(
    "可先点击 [一键智能预标注] 自动识别帧头/指令码/回显/步长/校验, 或拖拽字节划选并按帧族自由标注, 再点 [运行注册式学习器].",
  );

  const handleRunLearners = (): void => {
    if (arrLen(props.captureLog) === 0) {
      setStatusMsg("当前没有抓包数据. 请先回到 [1. 抓包与过滤] 抓包或导入 .pcapng / .jsonl.");
      return;
    }
    const resp = props.wasm.learnTransactions(toDirectedFrames(props.captureLog), {
      fields: annotations,
    });
    if (resp.status === "tx_learned") {
      setLearners(resp.learners);
      setFindings(resp.findings);
      setExcludedIdx([]);
      setStatusMsg(
        `已运行 ${arrLen(resp.learners)} 个注册式学习器, 识别出 ${arrLen(resp.findings)} 个握手问答/分块数据流.`,
      );
    } else if (resp.status === "err") {
      setStatusMsg(`学习出错: ${resp.detail}`);
    }
  };

  const handleSynthesizeTx = (): void => {
    const chosen = findings.filter((_, idx) => !excludedIdx.includes(idx));
    if (arrLen(chosen) === 0) {
      setStatusMsg("请先运行学习器并至少保留 1 个识别结果.");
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
      setStatusMsg(
        `已生成声明式事务配置 "${txId}". 可直接下载或一键保存前往 [3. 控制与回放] 验证.`,
      );
    } else if (resp.status === "err") {
      setStatusMsg(`生成失败: ${resp.detail}`);
    }
  };

  return (
    <section className="panel-grid">
      <FrameAnnotatorCard
        wasm={props.wasm}
        captureLog={props.captureLog}
        annotations={annotations}
        onChangeAnnotations={setAnnotations}
        onRunLearners={handleRunLearners}
        statusMsg={statusMsg}
        onStatusMsg={setStatusMsg}
      />

      <div className="card">
        <div className="card-head">
          <h2>第 2 步: 注册式学习器识别结果</h2>
          <ActionBtn
            className="btn btn-primary"
            label="生成 .midispec.toml"
            title="从已选中的识别结果合成声明式事务配置"
            onClick={handleSynthesizeTx}
          />
        </div>

        {arrLen(learners) > 0 && (
          <p className="muted">已加载学习器: {learners.map((item) => item.id).join(", ")}</p>
        )}

        {arrLen(findings) === 0 ? (
          <div className="empty-box top-gap">尚未运行学习器. 请先点击上方 [运行注册式学习器].</div>
        ) : (
          <div className="hex-log top-gap">
            {findings.map((finding, idx) => {
              const isExcluded = excludedIdx.includes(idx);
              const badgeColor = roleColor(finding.kind === "chunk_stream" ? "payload" : "opcode");
              return (
                <div
                  key={`find-${finding.learner_id}-${finding.first_seq}-${finding.title}`}
                  className="hex-row"
                >
                  <span className="hex-line">
                    <span className="tag-action" style={{ backgroundColor: badgeColor }}>
                      {finding.kind === "chunk_stream" ? "分块数据流" : "握手问答对"}
                    </span>{" "}
                    <strong>{finding.title}</strong> (置信度 {Math.round(finding.confidence * 100)}
                    %) - {finding.summary}
                  </span>
                  <ActionBtn
                    className={isExcluded ? "btn btn-secondary btn-xs" : "btn btn-primary btn-xs"}
                    label={isExcluded ? "已排除" : "已纳入"}
                    title="点击切换是否写入最终事务配置"
                    onClick={(): void =>
                      setExcludedIdx((prev) =>
                        prev.includes(idx) ? prev.filter((item) => item !== idx) : [...prev, idx],
                      )
                    }
                  />
                </div>
              );
            })}
          </div>
        )}

        <div className="form-grid top-gap">
          <FieldBox label="设备 ID (唯一英文标识)">
            <TextInput currVal={devId} placeholder="my-dev-fw" onValChange={setDevId} />
          </FieldBox>
          <FieldBox label="设备显示名称">
            <TextInput currVal={devName} placeholder="我的 MIDI 设备" onValChange={setDevName} />
          </FieldBox>
          <FieldBox label="事务 ID">
            <TextInput currVal={txId} placeholder="fw_update" onValChange={setTxId} />
          </FieldBox>
          <FieldBox label="事务显示名称">
            <TextInput currVal={txName} placeholder="固件更新流程" onValChange={setTxName} />
          </FieldBox>
          {arrLen(props.specs) > 0 && (
            <FieldBox label="合并目标 (可选)">
              <SelectInput
                currVal={mergeTargetId}
                opts={[
                  { val: "", label: "新建独立设备配置" },
                  ...props.specs.map((s) => {
                    const id = getSpecDev(s).id;
                    return { val: id, label: `覆盖/合并: ${id}` };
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
                className="btn btn-primary"
                label="第 3 步: 保存并前往 [3. 控制与回放] ->"
                title="保存到本地设备库并自动切换到 Dry-Run / 单步安全执行"
                onClick={(): void => props.onSaveAndOpenConsole(devId, txToml)}
              />
              <ActionBtn
                className="btn btn-secondary"
                label="下载 .midispec.toml 文件"
                title="下载配置备份到硬盘"
                onClick={(): void => downloadTextFile(`${devId}.midispec.toml`, txToml)}
              />
            </div>
            <pre className="code-box">{txToml}</pre>
          </div>
        )}
      </div>
    </section>
  );
}
