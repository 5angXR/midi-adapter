import type { ReactElement } from "react";
import { useState } from "react";

import type { WasmClient } from "../engine/wasmClient";
import type {
  CapturedLogEntry,
  DirectedFrameDto,
  DryRunDiffDto,
  FieldAnnotation,
  FieldRole,
  LearnerFindingDto,
  LearnerInfoDto,
  PlannedFrameDto,
  TxProgressSnap,
  TxRunMode,
} from "../types/protocol";
import {
  arrLen,
  downloadTextFile,
  errToText,
  isNumNaN,
  readFileAsBytes,
  toHexByte,
  u8Len,
} from "../utils/platform";
import { ActionBtn, FilePickBtn, SelectInput, TextInput } from "./FormPrimitives";

const ROLE_COLORS: Record<FieldRole, string> = {
  header: "#334155",
  opcode: "#7c3aed",
  address: "#0284c7",
  seq_ctr: "#d97706",
  len: "#0d9488",
  payload: "#059669",
  checksum: "#dc2626",
  ignore: "#475569",
};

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
  txSnap: TxProgressSnap | null;
  txStatusNote: string;
  onStartTx: (toml: string, txId: string, payload: readonly number[], mode: TxRunMode) => void;
  onStepTx: () => void;
  onAbortTx: () => void;
  onSaveSpec: (devId: string, toml: string) => void;
}): ReactElement {
  const [annotations, setAnnotations] = useState<readonly FieldAnnotation[]>([
    { start_col: 1, end_col: 8, role: "header", label: "Header" },
    { start_col: 8, end_col: 9, role: "opcode", label: "Opcode" },
    { start_col: 9, end_col: 13, role: "address", label: "Address" },
  ]);
  const [sampleIdx, setSampleIdx] = useState<number>(0);
  const [pickStart, setPickStart] = useState<number | null>(null);
  const [annStartStr, setAnnStartStr] = useState<string>("8");
  const [annEndStr, setAnnEndStr] = useState<string>("9");
  const [annRole, setAnnRole] = useState<FieldRole>("opcode");
  const [annLabel, setAnnLabel] = useState<string>("Opcode");

  const [learners, setLearners] = useState<readonly LearnerInfoDto[]>([]);
  const [findings, setFindings] = useState<readonly LearnerFindingDto[]>([]);
  const [excludedIdx, setExcludedIdx] = useState<readonly number[]>([]);

  const [devId, setDevId] = useState<string>("my-dev-fw");
  const [devName, setDevName] = useState<string>("My Device Firmware");
  const [txId, setTxId] = useState<string>("fw_update");
  const [txName, setTxName] = useState<string>("Firmware Update");
  const [txToml, setTxToml] = useState<string>("");

  const [payloadBytes, setPayloadBytes] = useState<readonly number[]>([]);
  const [payloadName, setPayloadName] = useState<string>("(none)");
  const [plannedFrames, setPlannedFrames] = useState<readonly PlannedFrameDto[]>([]);
  const [dryRunDiff, setDryRunDiff] = useState<DryRunDiffDto | null>(null);
  const [statusMsg, setStatusMsg] = useState<string>(
    "Annotate key byte columns (Opcode / Address / SeqCtr / Payload), then run Registered Learners.",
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

  const handleByteCellClick = (col: number): void => {
    if (pickStart === null) {
      setPickStart(col);
      setAnnStartStr(`${col}`);
      setAnnEndStr(`${col + 1}`);
    } else {
      const lo = Math.min(pickStart, col);
      const hi = Math.max(pickStart, col) + 1;
      setAnnStartStr(`${lo}`);
      setAnnEndStr(`${hi}`);
      setPickStart(null);
    }
  };

  const handleAddAnnotation = (): void => {
    const startCol = parseInt(annStartStr, 10);
    const endCol = parseInt(annEndStr, 10);
    if (isNumNaN(startCol) || isNumNaN(endCol) || startCol < 0 || endCol <= startCol) {
      setStatusMsg("Invalid column span: require 0 <= start < end.");
      return;
    }
    const next: FieldAnnotation = {
      start_col: startCol,
      end_col: endCol,
      role: annRole,
      label: annLabel === "" ? annRole : annLabel,
    };
    setAnnotations((prev) => [
      ...prev.filter((item) => !(item.start_col === startCol && item.end_col === endCol)),
      next,
    ]);
    setPickStart(null);
  };

  const handleRunLearners = (): void => {
    if (arrLen(props.captureLog) === 0) {
      setStatusMsg(
        "No recorded frames yet. Capture traffic in Protocol Learning or import .jsonl first.",
      );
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
        `Ran ${arrLen(resp.learners)} registered learner(s); discovered ${arrLen(resp.findings)} transaction step/stream(s).`,
      );
    } else if (resp.status === "err") {
      setStatusMsg(`Learner error: ${resp.detail}`);
    }
  };

  const handleSynthesizeTx = (): void => {
    const chosen = findings.filter((_, idx) => !excludedIdx.includes(idx));
    if (arrLen(chosen) === 0) {
      setStatusMsg("Select at least one learned finding first.");
      return;
    }
    const resp = props.wasm.synthesizeTxSpec({
      existingToml: null,
      devId,
      devName,
      txId,
      txName,
      findings: chosen,
    });
    if (resp.status === "spec_exported") {
      setTxToml(resp.toml);
      setStatusMsg(`Generated declarative [[transactions]] spec for "${txId}".`);
    } else if (resp.status === "err") {
      setStatusMsg(`Synthesize error: ${resp.detail}`);
    }
  };

  const handleDryRun = (): void => {
    if (txToml === "") {
      setStatusMsg("Generate or paste a transaction .midispec.toml first.");
      return;
    }
    const recordedHost = props.captureLog
      .filter((item) => item.dir === "Host -> Dev")
      .map((item) => item.bytes);
    const resp = props.wasm.planTransaction({
      toml: txToml,
      txId,
      payload: payloadBytes,
      recordedHostFrames: recordedHost,
    });
    if (resp.status === "tx_planned") {
      setPlannedFrames(resp.frames);
      setDryRunDiff(resp.diff);
      setStatusMsg(
        resp.diff !== null
          ? `Dry-Run planned ${arrLen(resp.frames)} frame(s): ${resp.diff.detail}`
          : `Dry-Run planned ${arrLen(resp.frames)} frame(s).`,
      );
    } else if (resp.status === "err") {
      setStatusMsg(`Dry-Run error: ${resp.detail}`);
    }
  };

  const handlePayloadFile = async (file: File): Promise<void> => {
    try {
      const raw = await readFileAsBytes(file);
      setPayloadBytes(Array.from(raw));
      setPayloadName(`${file.name} (${u8Len(raw)}B)`);
    } catch (err) {
      setStatusMsg(`Payload read error: ${errToText(err)}`);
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
          <h2>1. Human-in-the-Loop Byte Field Annotator</h2>
          <div className="row-gap">
            <ActionBtn
              className="btn btn-primary"
              label="Run Registered Learners"
              title="Run all registered protocol learners with your field annotations"
              onClick={handleRunLearners}
            />
            <ActionBtn
              className="btn btn-secondary"
              label="Clear Annotations"
              title="Clear all custom byte annotations"
              onClick={(): void => setAnnotations([])}
            />
          </div>
        </div>
        <p className="muted">
          Status: {statusMsg} | Captured frames available: {arrLen(props.captureLog)}
        </p>

        {sampleEntry !== undefined && (
          <div className="top-gap">
            <div className="row-gap">
              <span className="muted">
                Inspecting frame #{sampleEntry.seq} [{sampleEntry.dir}] ({arrLen(sampleEntry.bytes)}
                B) - click two byte cells to pick a span:
              </span>
              {arrLen(props.captureLog) > 1 && (
                <>
                  <ActionBtn
                    className="btn btn-secondary btn-xs"
                    label="Prev Frame"
                    title="Inspect previous captured frame"
                    onClick={(): void => setSampleIdx((prev) => Math.max(0, prev - 1))}
                  />
                  <ActionBtn
                    className="btn btn-secondary btn-xs"
                    label="Next Frame"
                    title="Inspect next captured frame"
                    onClick={(): void =>
                      setSampleIdx((prev) => Math.min(arrLen(props.captureLog) - 1, prev + 1))
                    }
                  />
                </>
              )}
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
                    title={
                      ann === null
                        ? `Col ${cell.colPos}`
                        : `Col ${cell.colPos} [${ann.role}: ${ann.label}]`
                    }
                    onClick={(): void => handleByteCellClick(cell.colPos)}
                  />
                );
              })}
            </div>
          </div>
        )}

        <div className="row-gap top-gap">
          <TextInput currVal={annStartStr} placeholder="start col" onValChange={setAnnStartStr} />
          <TextInput currVal={annEndStr} placeholder="end col (excl)" onValChange={setAnnEndStr} />
          <SelectInput
            currVal={annRole}
            opts={[
              { val: "header", label: "Header" },
              { val: "opcode", label: "Opcode" },
              { val: "address", label: "Address" },
              { val: "seq_ctr", label: "SeqCtr" },
              { val: "len", label: "Length" },
              { val: "payload", label: "Payload" },
              { val: "checksum", label: "Checksum" },
              { val: "ignore", label: "Ignore" },
            ]}
            onValChange={(val): void => setAnnRole(val as FieldRole)}
          />
          <TextInput currVal={annLabel} placeholder="field label" onValChange={setAnnLabel} />
          <ActionBtn
            className="btn btn-primary"
            label="Add Field Tag"
            title="Tag selected byte range"
            onClick={handleAddAnnotation}
          />
        </div>

        {arrLen(annotations) > 0 && (
          <div className="cluster-list top-gap">
            {annotations.map((ann) => (
              <ActionBtn
                key={`${ann.start_col}-${ann.end_col}-${ann.role}`}
                className="cluster-chip"
                label={`[${ann.start_col}..${ann.end_col}) ${ann.role}: ${ann.label} x`}
                title="Click to remove annotation"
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
          <h2>2. Registered Learners &amp; Transaction Spec Builder</h2>
          <ActionBtn
            className="btn btn-primary"
            label="Generate Transaction Spec"
            title="Synthesize [[transactions]] .midispec.toml from selected findings"
            onClick={handleSynthesizeTx}
          />
        </div>

        {arrLen(learners) > 0 && (
          <p className="muted">Active Registry: {learners.map((item) => item.id).join(", ")}</p>
        )}

        {arrLen(findings) > 0 && (
          <div className="hex-log top-gap">
            {findings.map((finding, idx) => {
              const isExcluded = excludedIdx.includes(idx);
              const badgeColor =
                ROLE_COLORS[finding.kind === "chunk_stream" ? "payload" : "opcode"];
              return (
                <div
                  key={`find-${finding.learner_id}-${finding.first_seq}-${finding.title}`}
                  className="hex-row"
                >
                  <span className="hex-line">
                    <span className="tag-action" style={{ background: badgeColor }}>
                      {finding.learner_id}
                    </span>{" "}
                    <strong>{finding.title}</strong> ({Math.round(finding.confidence * 100)}%) -{" "}
                    {finding.summary}
                  </span>
                  <ActionBtn
                    className={isExcluded ? "btn btn-secondary btn-xs" : "btn btn-primary btn-xs"}
                    label={isExcluded ? "Excluded" : "Included"}
                    title="Toggle whether this step is included in the generated transaction"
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

        <div className="row-gap top-gap">
          <TextInput currVal={devId} placeholder="dev id" onValChange={setDevId} />
          <TextInput currVal={devName} placeholder="dev name" onValChange={setDevName} />
          <TextInput currVal={txId} placeholder="tx id" onValChange={setTxId} />
          <TextInput currVal={txName} placeholder="tx name" onValChange={setTxName} />
          {txToml !== "" && (
            <>
              <ActionBtn
                className="btn btn-secondary"
                label="Save Spec to Library"
                title="Save transaction .midispec.toml to local library"
                onClick={(): void => props.onSaveSpec(devId, txToml)}
              />
              <ActionBtn
                className="btn btn-secondary"
                label="Download .midispec.toml"
                title="Download transaction spec file"
                onClick={(): void => downloadTextFile(`${devId}.midispec.toml`, txToml)}
              />
            </>
          )}
        </div>
        {txToml !== "" && <pre className="code-box">{txToml}</pre>}
      </div>

      <div className="card">
        <div className="card-head">
          <h2>3. Safe Transaction Runner (Dry-Run / Step / Continuous)</h2>
          <div className="row-gap">
            <FilePickBtn
              accept=".bin,.syx,.hex,.fw,*"
              label={`Load Payload (${payloadName})`}
              onFile={(file): void => {
                void handlePayloadFile(file);
              }}
            />
            <ActionBtn
              className="btn btn-secondary"
              label="Dry-Run & Byte Diff"
              title="Expand all frames without transmitting and verify byte-for-byte against capture"
              onClick={handleDryRun}
            />
            <ActionBtn
              className="btn btn-primary"
              label="Start Step-by-Step"
              title="Initialize safe step-by-step execution"
              onClick={(): void => props.onStartTx(txToml, txId, payloadBytes, "step")}
            />
            <ActionBtn
              className="btn btn-accent"
              label="Send Next Step"
              title="Transmit next frame and wait for ACK"
              onClick={props.onStepTx}
            />
            <ActionBtn
              className="btn btn-primary"
              label="Run Continuous"
              title="Transmit continuously with ACK verification and timeout circuit breaker"
              onClick={(): void => props.onStartTx(txToml, txId, payloadBytes, "continuous")}
            />
            <ActionBtn
              className="btn btn-danger"
              label="Emergency Abort"
              title="Immediately trip circuit breaker and halt transmission"
              onClick={props.onAbortTx}
            />
          </div>
        </div>

        {dryRunDiff !== null && (
          <p className="muted top-gap">
            Dry-Run Diff: <strong>{dryRunDiff.matched_cnt}</strong>/{dryRunDiff.planned_cnt} matched
            (recorded {dryRunDiff.recorded_cnt}) - {dryRunDiff.detail}
          </p>
        )}

        {props.txSnap !== null && (
          <div className="top-gap">
            <p className="muted">
              Runner: <strong>{props.txSnap.status.state}</strong> | Progress:{" "}
              {props.txSnap.completed_frames}/{props.txSnap.total_frames} ({progressPct}%) | Step:{" "}
              {props.txSnap.curr_label} | {props.txStatusNote}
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
                  #{frame.idx} [{frame.label}] ({arrLen(frame.send_bytes)}B): {frame.send_hex}
                  {frame.expect_mask !== null ? `  ==> EXPECT: ${frame.expect_mask}` : ""}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </section>
  );
}
