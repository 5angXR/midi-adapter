import type { ReactElement } from "react";
import { useEffect, useState } from "react";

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
import {
  arrLen,
  bytesToHex,
  downloadTextFile,
  errToText,
  isNumNaN,
  readFileAsBytes,
  readFileAsText,
  toJsonStr,
} from "../utils/platform";
import { ActionBtn, FilePickBtn, SelectInput, TextInput } from "./FormPrimitives";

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

function formatCaptureText(entries: readonly CapturedLogEntry[]): string {
  return entries
    .map(
      (entry) =>
        `#${entry.seq} [${entry.phase}] [${entry.dir}] ts=${entry.ts_ms} (${arrLen(entry.bytes)}B): ${bytesToHex(new Uint8Array(entry.bytes))}`,
    )
    .join("\n");
}

export function LearningWorkbench(props: {
  wasm: WasmClient;
  captureLog: readonly CapturedLogEntry[];
  capturePhase: "idle" | "quiet" | "action";
  onStartQuiet: () => void;
  onToggleAction: () => void;
  onClearCapture: () => void;
  onImportLog: (entries: readonly CapturedLogEntry[]) => void;
  onReplayWire: (bytes: Uint8Array) => void;
  onSaveSpec: (devId: string, toml: string) => void;
  onLoadSpecToConsole: (toml: string) => void;
}): ReactElement {
  const [clusters, setClusters] = useState<readonly ClusterAnalysisDto[]>([]);
  const [bgCnt, setBgCnt] = useState<number>(0);
  const [selIdx, setSelIdx] = useState<number>(0);
  const [logFilter, setLogFilter] = useState<string>("all");
  const [logPage, setLogPage] = useState<number>(0);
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
  const [devName, setDevName] = useState<string>("My MIDI Device");
  const [paramId, setParamId] = useState<string>("amp.drive");
  const [paramLabel, setParamLabel] = useState<string>("Amp Drive");
  const [paramGroup, setParamGroup] = useState<string>("Amp");
  const [scaleKind, setScaleKind] = useState<string>("Linear");
  const [physMin, setPhysMin] = useState<string>("0");
  const [physMax, setPhysMax] = useState<string>("10");
  const [unit, setUnit] = useState<string>("");
  const [inferMode, setInferMode] = useState<string>("sweep");
  const [statusMsg, setStatusMsg] = useState<string>(
    "Click Record Knob / Switch (or Record Quiet 3s first), or import a .pcap/.pcapng capture.",
  );

  useEffect((): (() => void) | undefined => {
    if (props.capturePhase !== "quiet") {
      return undefined;
    }
    const timer = window.setTimeout((): void => {
      setStatusMsg("Quiet baseline captured (3s). Next: click 2. Record Knob / Switch.");
    }, 3000);
    return (): void => window.clearTimeout(timer);
  }, [props.capturePhase]);

  const quietEntries = props.captureLog.filter((item) => item.phase === "quiet");
  const actionEntries = props.captureLog.filter((item) => item.phase === "action");
  const quietFrames: readonly QuietFrameDto[] = quietEntries.map((item) => ({
    ts_ms: item.ts_ms,
    bytes: item.bytes,
  }));
  const actionFrames: readonly (readonly number[])[] = actionEntries.map((item) => item.bytes);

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
      const prefixNote = note === "" ? "" : `${note} `;
      setStatusMsg(
        `${prefixNote}Filtered ${resp.bg_pattern_cnt} background heartbeat(s); found ${arrLen(resp.clusters)} frame cluster(s).`,
      );
    } else if (resp.status === "err") {
      setStatusMsg(`Analysis error: ${resp.detail}`);
    }
  };

  const handleAnalyzeClick = (): void => {
    if (arrLen(actionFrames) === 0 && arrLen(quietFrames) > 0) {
      runAnalysis(
        [],
        quietEntries.map((item) => item.bytes),
        "Action bucket empty; analyzed Quiet frames directly.",
      );
      return;
    }
    if (arrLen(actionFrames) === 0) {
      setStatusMsg("No captured frames yet. Click 2. Record Knob / Switch first.");
      return;
    }
    runAnalysis(quietFrames, actionFrames, "");
  };

  const handlePcapUpload = async (file: File): Promise<void> => {
    try {
      const bytes = await readFileAsBytes(file);
      const parsed = props.wasm.parsePcap(bytes);
      if (parsed.status === "pcap_parsed") {
        const imported: CapturedLogEntry[] = parsed.evts.map((evt, idx) => ({
          seq: idx + 1,
          ts_ms: Math.floor(evt.ts_us / 1000),
          dir: evt.dir === "host_to_dev" ? "Host -> Dev" : "Dev -> Host",
          phase: "action",
          bytes: evt.bytes,
        }));
        props.onImportLog(imported);
        const frames = parsed.evts.map((evt) => evt.bytes);
        runAnalysis(
          quietFrames,
          frames,
          `Parsed ${arrLen(frames)} MIDI frame(s) from ${parsed.format}.`,
        );
      } else if (parsed.status === "err") {
        setStatusMsg(`Capture parse error: ${parsed.detail}`);
      }
    } catch (err) {
      setStatusMsg(`Import failed: ${errToText(err)}`);
    }
  };

  const handleJsonlUpload = async (file: File): Promise<void> => {
    try {
      const text = await readFileAsText(file);
      const lines = text
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line !== "");
      const parsed: CapturedLogEntry[] = [];
      let seq = 1;
      for (const line of lines) {
        const row = JSON.parse(line) as {
          seq?: number;
          ts_us?: number;
          ts_ms?: number;
          dir?: string;
          bytes?: readonly number[];
        };
        if (Array.isArray(row.bytes)) {
          parsed.push({
            seq: typeof row.seq === "number" ? row.seq : seq,
            ts_ms:
              typeof row.ts_ms === "number"
                ? row.ts_ms
                : typeof row.ts_us === "number"
                  ? Math.floor(row.ts_us / 1000)
                  : 0,
            dir:
              row.dir === "host_to_dev" || row.dir === "Host -> Dev"
                ? "Host -> Dev"
                : "Dev -> Host",
            phase: "action",
            bytes: row.bytes,
          });
          seq += 1;
        }
      }
      props.onImportLog(parsed);
      setLogPage(0);
      setStatusMsg(`Loaded ${arrLen(parsed)} frame(s) from ${file.name}.`);
    } catch (err) {
      setStatusMsg(`JSONL import failed: ${errToText(err)}`);
    }
  };

  const selCluster = clusters[selIdx];

  const handleInfer = (): void => {
    if (selCluster === undefined) {
      setStatusMsg("Select a frame cluster first.");
      return;
    }
    const { payStart, ckEnd } = resolveClusterBounds(selCluster);
    if (selCluster.frame_len <= payStart + ckEnd) {
      setStatusMsg("Selected cluster has no variable payload bytes to solve.");
      return;
    }
    if (inferMode === "snapshot") {
      if (snapBaseFrame === null || snapTweakFrame === null) {
        setStatusMsg("Capture Base Dump and Tweaked Dump first.");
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
          `Snapshot XOR diff located ${resp.snapshot_lens.bit_width}-bit lens at bit ${resp.snapshot_lens.bit_offset}.`,
        );
      } else if (resp.status === "err") {
        setStatusMsg(`Snapshot diff error: ${resp.detail}`);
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
        const ckMode =
          selCluster.integrity === null ? "checksum-free" : selCluster.integrity.alg.kind;
        setStatusMsg(
          `Learned ${top.lens.bit_width}-bit ${top.lens.endian} lens at bit ${top.lens.bit_offset} (${top.min_val}..${top.max_val}, ${ckMode}).`,
        );
      } else {
        setStatusMsg("No parameter bit lens matched the recorded motion.");
      }
    } else if (resp.status === "err") {
      setStatusMsg(`Learning error: ${resp.detail}`);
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
      setStatusMsg(`Merged "${paramId}" into device spec (${mergedCnt + 1} learned step(s)).`);
    } else if (resp.status === "err") {
      setStatusMsg(`Merge error: ${resp.detail}`);
    }
  };

  const visibleLog = props.captureLog.filter((item) => {
    if (logFilter === "action") {
      return item.phase === "action";
    }
    if (logFilter === "quiet") {
      return item.phase === "quiet";
    }
    return true;
  });
  const pageSize = 100;
  const totalPages = Math.max(1, Math.ceil(arrLen(visibleLog) / pageSize));
  const safePage = Math.min(logPage, totalPages - 1);
  const pageSlice = visibleLog.slice(safePage * pageSize, (safePage + 1) * pageSize);

  const selClusterRows =
    selCluster === undefined
      ? []
      : selCluster.frames.map((frame, offset) => ({
          idx: offset + 1,
          byteLen: arrLen(frame),
          hex: bytesToHex(new Uint8Array(frame)),
          bytes: frame,
        }));

  return (
    <section className="panel-grid">
      <div className="card">
        <div className="card-head">
          <h2>Protocol Learning Workbench</h2>
          <div className="row-gap">
            <ActionBtn
              className={props.capturePhase === "quiet" ? "btn btn-accent" : "btn btn-secondary"}
              label={
                props.capturePhase === "quiet"
                  ? `Recording Quiet... (${arrLen(quietEntries)})`
                  : `1. Record Quiet 3s (${arrLen(quietEntries)})`
              }
              title="Record idle traffic for 3 seconds to filter heartbeats"
              onClick={props.onStartQuiet}
            />
            <ActionBtn
              className={props.capturePhase === "action" ? "btn btn-accent" : "btn btn-primary"}
              label={
                props.capturePhase === "action"
                  ? `Stop Action Capture (${arrLen(actionEntries)})`
                  : `2. Record Knob / Switch (${arrLen(actionEntries)})`
              }
              title="Start or stop capturing active MIDI frames (idle locks log from overwriting)"
              onClick={props.onToggleAction}
            />
            <ActionBtn
              className="btn btn-primary"
              label="3. Analyze Captured"
              title="Cluster frames and solve checksum algebra"
              onClick={handleAnalyzeClick}
            />
            <ActionBtn
              className="btn btn-secondary"
              label="Clear"
              title="Clear recorded frames"
              onClick={props.onClearCapture}
            />
            <FilePickBtn
              accept=".pcap,.pcapng"
              label="Import .pcap/.pcapng"
              onFile={(file): void => {
                void handlePcapUpload(file);
              }}
            />
            <FilePickBtn
              accept=".jsonl,.json"
              label="Import .jsonl"
              onFile={(file): void => {
                void handleJsonlUpload(file);
              }}
            />
            <ActionBtn
              className="btn btn-secondary"
              label="Load Demo Sweep"
              title="Load built-in demo sweep capture"
              onClick={(): void => {
                const demo = buildDemoCapture();
                runAnalysis(demo.quiet, demo.active, "Loaded demo sweep.");
              }}
            />
          </div>
        </div>
        <p className="muted">
          Status: {statusMsg} | Capture: <strong>{props.capturePhase}</strong> | Recorded:{" "}
          {arrLen(props.captureLog)} frame(s) | Quiet patterns filtered: {bgCnt}
        </p>

        {arrLen(props.captureLog) > 0 && (
          <div className="top-gap">
            <div className="row-gap">
              <SelectInput
                currVal={logFilter}
                opts={[
                  { val: "all", label: `All Recorded (${arrLen(props.captureLog)})` },
                  { val: "action", label: `Action Only (${arrLen(actionEntries)})` },
                  { val: "quiet", label: `Quiet Only (${arrLen(quietEntries)})` },
                ]}
                onValChange={setLogFilter}
              />
              <ActionBtn
                className="btn btn-secondary"
                label="Export Log (.txt)"
                title="Download full captured frame log with directions and hex"
                onClick={(): void =>
                  downloadTextFile("midi-capture-log.txt", formatCaptureText(visibleLog))
                }
              />
              <ActionBtn
                className="btn btn-secondary"
                label="Export JSON"
                title="Download structured JSON capture log"
                onClick={(): void =>
                  downloadTextFile("midi-capture-log.json", toJsonStr(visibleLog))
                }
              />
              {totalPages > 1 && (
                <>
                  <ActionBtn
                    className="btn btn-secondary btn-xs"
                    label="Prev Page"
                    title="Previous 100 frames"
                    onClick={(): void => setLogPage(Math.max(0, safePage - 1))}
                  />
                  <span className="muted">
                    Page {safePage + 1}/{totalPages}
                  </span>
                  <ActionBtn
                    className="btn btn-secondary btn-xs"
                    label="Next Page"
                    title="Next 100 frames"
                    onClick={(): void => setLogPage(Math.min(totalPages - 1, safePage + 1))}
                  />
                  <ActionBtn
                    className="btn btn-secondary btn-xs"
                    label="Latest"
                    title="Jump to latest page"
                    onClick={(): void => setLogPage(totalPages - 1)}
                  />
                </>
              )}
            </div>
            <div className="hex-log top-gap">
              {pageSlice.map((entry) => (
                <div key={`cap-${entry.seq}`} className="hex-row">
                  <span className="hex-line">
                    <span className={entry.phase === "action" ? "tag-action" : "tag-quiet"}>
                      {entry.phase}
                    </span>{" "}
                    <span className={entry.dir === "Host -> Dev" ? "tag-h2d" : "tag-d2h"}>
                      {entry.dir}
                    </span>{" "}
                    #{entry.seq} ({arrLen(entry.bytes)}B): {bytesToHex(new Uint8Array(entry.bytes))}
                  </span>
                  <ActionBtn
                    className="btn btn-secondary btn-xs"
                    label="Replay"
                    title="Send this exact frame to the connected device"
                    onClick={(): void => props.onReplayWire(new Uint8Array(entry.bytes))}
                  />
                </div>
              ))}
            </div>
          </div>
        )}

        {arrLen(clusters) > 0 && (
          <div className="cluster-list">
            {clusters.map((cluster, idx) => (
              <ActionBtn
                key={`${cluster.frame_len}-${bytesToHex(new Uint8Array(cluster.static_prefix))}`}
                className={idx === selIdx ? "cluster-chip active" : "cluster-chip"}
                label={`Cluster #${idx + 1}: ${cluster.frame_len}B x ${cluster.frame_cnt} | ${cluster.integrity === null ? "no-checksum / unsolved" : cluster.integrity.alg.kind}`}
                title="Select frame cluster"
                onClick={(): void => setSelIdx(idx)}
              />
            ))}
          </div>
        )}

        {selCluster !== undefined && (
          <div className="heatmap-block">
            <h3>Column Entropy &amp; Avalanche Profile</h3>
            <div className="heatmap-row">
              {selCluster.profiles.map((prof) => (
                <div
                  key={prof.col}
                  className="heat-cell"
                  style={{ backgroundColor: heatColor(prof) }}
                  title={`Col ${prof.col} | H=${prof.entropy_bits.toFixed(2)} | role=${prof.role}`}
                >
                  <span className="cell-idx">{prof.col}</span>
                  <span className="cell-h">{prof.entropy_bits.toFixed(1)}</span>
                </div>
              ))}
            </div>

            <div className="hex-log top-gap">
              {selClusterRows.map((row) => (
                <div key={`cl-${selIdx}-${row.idx}-${row.hex}`} className="hex-row">
                  <span className="hex-line">
                    Cluster Frame #{row.idx} ({row.byteLen}B): {row.hex}
                  </span>
                  <ActionBtn
                    className="btn btn-secondary btn-xs"
                    label="Replay"
                    title="Send this cluster frame to verify device response"
                    onClick={(): void => props.onReplayWire(new Uint8Array(row.bytes))}
                  />
                </div>
              ))}
            </div>

            <div className="row-gap top-gap">
              <SelectInput
                currVal={inferMode}
                opts={[
                  { val: "sweep", label: "Monotonic Knob Sweep (1..16-bit)" },
                  { val: "toggle", label: "Switch Toggle (On/Off)" },
                  { val: "snapshot", label: "Snapshot Dump XOR Diff" },
                ]}
                onValChange={setInferMode}
              />
              {inferMode === "snapshot" && (
                <>
                  <SelectInput
                    currVal={snapEndian}
                    opts={[
                      { val: "Little", label: "Little Endian" },
                      { val: "Big", label: "Big Endian" },
                    ]}
                    onValChange={(val): void => setSnapEndian(val === "Big" ? "Big" : "Little")}
                  />
                  <ActionBtn
                    className="btn btn-secondary"
                    label={snapBaseFrame === null ? "Use Latest as Base Dump" : "Base Dump Set"}
                    title="Pin the most recent recorded frame as Base Dump"
                    onClick={(): void => {
                      const last = props.captureLog[arrLen(props.captureLog) - 1];
                      if (last !== undefined) {
                        setSnapBaseFrame(last.bytes);
                      }
                    }}
                  />
                  <ActionBtn
                    className="btn btn-secondary"
                    label={
                      snapTweakFrame === null ? "Use Latest as Tweaked Dump" : "Tweaked Dump Set"
                    }
                    title="Pin the most recent recorded frame as Tweaked Dump"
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
                label="Solve Transform & BitLens"
                title="Learn stream transform and parameter bit lens (works with or without checksum)"
                onClick={handleInfer}
              />
            </div>
          </div>
        )}
      </div>

      {inferred !== null && (
        <div className="card">
          <h3>Multi-Parameter Device Spec Builder</h3>
          <div className="row-gap">
            <TextInput currVal={devId} placeholder="dev id" onValChange={setDevId} />
            <TextInput currVal={devName} placeholder="dev name" onValChange={setDevName} />
            <TextInput currVal={paramId} placeholder="param id" onValChange={setParamId} />
            <TextInput currVal={paramLabel} placeholder="label" onValChange={setParamLabel} />
            <TextInput currVal={paramGroup} placeholder="group" onValChange={setParamGroup} />
            <SelectInput
              currVal={scaleKind}
              opts={[
                { val: "Linear", label: "Linear" },
                { val: "Log", label: "Log" },
                { val: "Toggle", label: "Toggle" },
              ]}
              onValChange={setScaleKind}
            />
            <TextInput currVal={physMin} placeholder="phys min" onValChange={setPhysMin} />
            <TextInput currVal={physMax} placeholder="phys max" onValChange={setPhysMax} />
            <TextInput currVal={unit} placeholder="unit (Hz, %, dB)" onValChange={setUnit} />
            <ActionBtn
              className="btn btn-primary"
              label={
                draftToml === "" ? "Create Spec & Add Parameter" : "Merge Parameter into Draft Spec"
              }
              title="Add this learned parameter into the active .midispec.toml draft"
              onClick={handleMergeParam}
            />
          </div>

          {draftToml !== "" && (
            <div className="top-gap">
              <div className="row-gap">
                {arrLen(replayBytes) > 0 && (
                  <ActionBtn
                    className="btn btn-accent"
                    label={`Send 50% Verification Replay (${replayHex})`}
                    title="Send 50% midpoint frame to verify hardware response"
                    onClick={(): void => props.onReplayWire(new Uint8Array(replayBytes))}
                  />
                )}
                <ActionBtn
                  className="btn btn-primary"
                  label="Save to Local Library"
                  title="Persist this .midispec.toml in browser storage"
                  onClick={(): void => props.onSaveSpec(devId, draftToml)}
                />
                <ActionBtn
                  className="btn btn-secondary"
                  label="Open in Console"
                  title="Load this spec into the control panel"
                  onClick={(): void => props.onLoadSpecToConsole(draftToml)}
                />
                <ActionBtn
                  className="btn btn-secondary"
                  label="Download .midispec.toml"
                  title="Download spec file for backup or sharing"
                  onClick={(): void => downloadTextFile(`${devId}.midispec.toml`, draftToml)}
                />
                <ActionBtn
                  className="btn btn-secondary"
                  label="Reset Draft"
                  title="Start a new device spec draft"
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
