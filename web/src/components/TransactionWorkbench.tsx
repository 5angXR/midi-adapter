import type { ReactElement } from "react";
import { useState } from "react";

import type { WasmClient } from "../engine/wasmClient";
import type {
  CapturedLogEntry,
  DirectedFrameDto,
  FieldAnnotation,
  FieldRole,
  LearnerFindingDto,
  LearnerInfoDto,
  MidiSpec,
} from "../types/protocol";
import { getSpecDev } from "../types/protocol";
import { arrLen, downloadTextFile, isNumNaN, toHexByte } from "../utils/platform";
import { ActionBtn, FieldBox, SelectInput, TextInput } from "./FormPrimitives";

const ROLE_META: readonly { role: FieldRole; label: string; color: string }[] = [
  { role: "header", label: "帧头 Header", color: "#334155" },
  { role: "opcode", label: "指令码 Opcode", color: "#7c3aed" },
  { role: "address", label: "地址 Address", color: "#0284c7" },
  { role: "seq_ctr", label: "包序号 SeqCtr", color: "#d97706" },
  { role: "len", label: "长度 Len", color: "#0d9488" },
  { role: "payload", label: "数据载荷 Payload", color: "#059669" },
  { role: "checksum", label: "校验和 Checksum", color: "#dc2626" },
  { role: "ignore", label: "忽略 Ignore", color: "#475569" },
];

function roleColor(role: FieldRole): string {
  const hit = ROLE_META.find((item) => item.role === role);
  return hit === undefined ? "#334155" : hit.color;
}

function roleLabel(role: FieldRole): string {
  const hit = ROLE_META.find((item) => item.role === role);
  return hit === undefined ? role : hit.label;
}

function findRoleForCol(
  annotations: readonly FieldAnnotation[],
  col: number,
): FieldAnnotation | null {
  for (const ann of annotations) {
    if (col >= ann.start_col && col < ann.end_col) {
      return ann;
    }
  }
  return null;
}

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
  const [annotations, setAnnotations] = useState<readonly FieldAnnotation[]>([
    { start_col: 1, end_col: 8, role: "header", label: "帧头" },
    { start_col: 8, end_col: 9, role: "opcode", label: "指令码" },
    { start_col: 9, end_col: 13, role: "address", label: "地址" },
  ]);
  const [sampleIdx, setSampleIdx] = useState<number>(0);
  const [pickStart, setPickStart] = useState<number | null>(null);
  const [annStartStr, setAnnStartStr] = useState<string>("8");
  const [annEndStr, setAnnEndStr] = useState<string>("9");
  const [annRole, setAnnRole] = useState<FieldRole>("opcode");
  const [annLabel, setAnnLabel] = useState<string>("指令码");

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
    "第 1 步: 在下方字节条上点击起止字节标注关键字段 (也可先跳过直接使用默认标注), 然后点 [运行注册式学习器].",
  );

  const sampleEntry =
    props.captureLog[sampleIdx] ??
    props.captureLog.find((item) => item.dir === "Host -> Dev") ??
    props.captureLog[0];

  const sampleByteCells =
    sampleEntry === undefined
      ? []
      : sampleEntry.bytes.map((byteVal, colPos) => ({
          cellId: `b-${sampleEntry.seq}-${colPos}`,
          colPos,
          byteVal,
        }));

  const jumpChoices = props.captureLog.slice(0, 200).map((entry, idx) => ({
    val: `${idx}`,
    label: `#${entry.seq} [${entry.dir === "Host -> Dev" ? "上位机->下位机" : "下位机->上位机"}] (${arrLen(entry.bytes)}B)`,
  }));

  const handleByteCellClick = (col: number): void => {
    if (pickStart === null) {
      setPickStart(col);
      setAnnStartStr(`${col}`);
      setAnnEndStr(`${col + 1}`);
      setStatusMsg(`已选起始列 ${col}. 请再点击结束列 (点同一个字节两次表示只标 1 个字节).`);
    } else {
      const lo = Math.min(pickStart, col);
      const hi = Math.max(pickStart, col) + 1;
      setAnnStartStr(`${lo}`);
      setAnnEndStr(`${hi}`);
      setPickStart(null);
      setStatusMsg(`已选中列范围 [${lo}..${hi}). 选择字段含义后点 [添加字段标注].`);
    }
  };

  const handleAddAnnotation = (): void => {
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
    };
    setAnnotations((prev) => [
      ...prev.filter((item) => !(item.start_col === startCol && item.end_col === endCol)),
      next,
    ]);
    setPickStart(null);
    setStatusMsg(`已标注 [${startCol}..${endCol}) 为 ${roleLabel(annRole)}.`);
  };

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
      <div className="card">
        <div className="card-head">
          <h2>第 1 步: 标注帧头与关键字段 (人机协同先验)</h2>
          <div className="row-gap">
            <ActionBtn
              className="btn btn-primary"
              label="运行注册式学习器"
              title="按你的标注运行全部已注册学习器"
              onClick={handleRunLearners}
            />
            <ActionBtn
              className="btn btn-secondary"
              label="清空标注"
              title="清空全部自定义标注"
              onClick={(): void => setAnnotations([])}
            />
          </div>
        </div>
        <p className="muted">
          {statusMsg} | 当前参与分析: <strong>{arrLen(props.captureLog)}</strong> 帧 (来自 [1.
          抓包与过滤])
        </p>

        <div className="legend-row top-gap">
          {ROLE_META.map((item) => (
            <span key={item.role} className="legend-chip">
              <ActionBtn
                className="legend-dot"
                label=""
                title={item.label}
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
              <FieldBox label="选择要查看/标注的示例帧">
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
            </div>

            <div className="byte-strip top-gap">
              {sampleByteCells.map((cell) => {
                const ann = findRoleForCol(annotations, cell.colPos);
                const isAnchor = pickStart === cell.colPos;
                return (
                  <ActionBtn
                    key={cell.cellId}
                    className={isAnchor ? "byte-cell anchor" : "byte-cell"}
                    label={`${cell.colPos}:${toHexByte(cell.byteVal)}`}
                    bgColor={isAnchor ? "#f59e0b" : ann !== null ? roleColor(ann.role) : undefined}
                    title={
                      ann === null
                        ? `列 ${cell.colPos}: 点击选为起始/结束`
                        : `列 ${cell.colPos} [${roleLabel(ann.role)}: ${ann.label}]`
                    }
                    onClick={(): void => handleByteCellClick(cell.colPos)}
                  />
                );
              })}
            </div>
          </div>
        ) : (
          <div className="empty-box top-gap">
            暂无抓包帧. 请先到 [1. 抓包与过滤] 录制或导入数据.
          </div>
        )}

        <div className="form-grid top-gap">
          <FieldBox label="起始字节列 (含)">
            <TextInput currVal={annStartStr} placeholder="例如 8" onValChange={setAnnStartStr} />
          </FieldBox>
          <FieldBox label="结束字节列 (不含)">
            <TextInput currVal={annEndStr} placeholder="例如 9" onValChange={setAnnEndStr} />
          </FieldBox>
          <FieldBox label="字段含义">
            <SelectInput
              currVal={annRole}
              opts={ROLE_META.map((item) => ({ val: item.role, label: item.label }))}
              onValChange={(val): void => {
                const found = ROLE_META.find((item) => item.role === val);
                if (found !== undefined) {
                  setAnnRole(found.role);
                  setAnnLabel(found.label);
                }
              }}
            />
          </FieldBox>
          <FieldBox label="备注名称">
            <TextInput currVal={annLabel} placeholder="例如 指令码" onValChange={setAnnLabel} />
          </FieldBox>
        </div>
        <div className="row-gap top-gap">
          <ActionBtn
            className="btn btn-primary"
            label="添加字段标注"
            title="将选定字节范围加入标注先验"
            onClick={handleAddAnnotation}
          />
        </div>

        {arrLen(annotations) > 0 && (
          <div className="cluster-list top-gap">
            {annotations.map((ann) => (
              <ActionBtn
                key={`${ann.start_col}-${ann.end_col}-${ann.role}`}
                className="cluster-chip"
                bgColor={roleColor(ann.role)}
                label={`[${ann.start_col}..${ann.end_col}) ${roleLabel(ann.role)}: ${ann.label} x`}
                title="点击删除此标注"
                onClick={(): void =>
                  setAnnotations((prev) =>
                    prev.filter(
                      (item) =>
                        !(
                          item.start_col === ann.start_col &&
                          item.end_col === ann.end_col &&
                          item.role === ann.role
                        ),
                    ),
                  )
                }
              />
            ))}
          </div>
        )}
      </div>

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
