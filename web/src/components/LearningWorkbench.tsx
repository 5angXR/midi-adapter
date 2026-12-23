import type { ReactElement } from "react";
import { useEffect, useState } from "react";

import type { WasmClient } from "../engine/wasmClient";
import type {
  BitLens,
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
} from "../utils/platform";
import { ActionBtn, FilePickBtn, SelectInput, TextInput } from "./FormPrimitives";

function buildDemoCapture(): { quiet: QuietFrameDto[]; active: number[][] } {
  const quiet: QuietFrameDto[] = [];
  for (let i = 0; i < 4; i += 1) {
    quiet.push({ ts_ms: i * 1000, bytes: [0xf0, 0x00, 0x21, 0x45, 0x01, i, 0xf7] });
  }
  const active: number[][] = [];
  for (let step = 0; step < 12; step += 1) {
    if (step % 3 === 0) {
      active.push([0xf0, 0x00, 0x21, 0x45, 0x01, (step + 5) & 0x7f, 0xf7]);
    }
    const rawVal = Math.floor((step * 2047) / 11);
    const raw = [0x11, (rawVal & 0x07) << 5, (rawVal >> 3) & 0xff, 0x44];
    let msbByte = 0;
    for (let idx = 0; idx < 4; idx += 1) {
      msbByte |= (((raw[idx] ?? 0) >> 7) & 1) << idx;
    }
    const wire = [
      0xf0,
      0x00,
      0x21,
      0x45,
      0x12,
      msbByte,
      (raw[0] ?? 0) & 0x7f,
      (raw[1] ?? 0) & 0x7f,
      (raw[2] ?? 0) & 0x7f,
      (raw[3] ?? 0) & 0x7f,
    ];
    let sum = 0;
    for (let idx = 1; idx < arrLen(wire); idx += 1) {
      sum = (sum + (wire[idx] ?? 0)) % 128;
    }
    wire.push((128 - sum) % 128, 0xf7);
    active.push(wire);
  }
  return { quiet, active };
}

function heatColor(prof: ColProfileDto): string {
  if (prof.role === "eox") {
    return "#334155";
  }
  if (prof.role === "static_hdr") {
    return "#1e293b";
  }
  if (prof.role === "integrity_cand") {
    return "#b45309";
  }
  if (prof.role === "seq_ctr") {
    return "#4f46e5";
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

export function LearningWorkbench(props: {
  wasm: WasmClient;
  liveFrames: readonly (readonly number[])[];
  quietFrames: readonly QuietFrameDto[];
  capturePhase: "idle" | "quiet" | "action";
  onStartQuiet: () => void;
  onToggleAction: () => void;
  onClearCapture: () => void;
  onReplayWire: (bytes: Uint8Array) => void;
  onSaveSpec: (devId: string, toml: string) => void;
  onLoadSpecToConsole: (toml: string) => void;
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
    "Record quiet baseline + knob motion, or import a .pcap/.pcapng capture.",
  );

  useEffect((): (() => void) | undefined => {
    if (props.capturePhase !== "quiet") {
      return undefined;
    }
    const timer = window.setTimeout((): void => {
      setStatusMsg("Quiet baseline captured (3s). Next: record a knob sweep or switch toggle.");
    }, 3000);
    return (): void => window.clearTimeout(timer);
  }, [props.capturePhase]);

  const runAnalysis = (
    quiet: readonly QuietFrameDto[],
    active: readonly (readonly number[])[],
  ): void => {
    const resp = props.wasm.analyzeCapture(quiet, active);
    if (resp.status === "capture_analyzed") {
      setBgCnt(resp.bg_pattern_cnt);
      setClusters(resp.clusters);
      setSelIdx(0);
      setInferred(null);
      setSnapLens(null);
      setStatusMsg(
        `Filtered ${resp.bg_pattern_cnt} background heartbeat(s); found ${arrLen(resp.clusters)} frame cluster(s).`,
      );
    } else if (resp.status === "err") {
      setStatusMsg(`Analysis error: ${resp.detail}`);
    }
  };

  const handlePcapUpload = async (file: File): Promise<void> => {
    try {
      const bytes = await readFileAsBytes(file);
      const parsed = props.wasm.parsePcap(bytes);
      if (parsed.status === "pcap_parsed") {
        const frames = parsed.evts.map((evt) => evt.bytes);
        setStatusMsg(`Parsed ${arrLen(frames)} MIDI frame(s) from ${parsed.format}.`);
        runAnalysis(props.quietFrames, frames);
      } else if (parsed.status === "err") {
        setStatusMsg(`Capture parse error: ${parsed.detail}`);
      }
    } catch (err) {
      setStatusMsg(`Import failed: ${errToText(err)}`);
    }
  };

  const selCluster = clusters[selIdx];

  const handleInfer = (): void => {
    if (selCluster === undefined || selCluster.integrity === null) {
      setStatusMsg("Select a cluster with a solved checksum algorithm first.");
      return;
    }
    const payStart = Math.max(
      arrLen(selCluster.static_prefix),
      selCluster.integrity.input_span.start_from_head,
    );
    const ckEnd = selCluster.frame_len - selCluster.integrity.target_span.start_from_head;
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
        setStatusMsg(
          `Learned ${top.lens.bit_width}-bit ${top.lens.endian} lens at bit ${top.lens.bit_offset} (${top.min_val}..${top.max_val}).`,
        );
      } else {
        setStatusMsg("No parameter bit lens matched the recorded motion.");
      }
    } else if (resp.status === "err") {
      setStatusMsg(`Learning error: ${resp.detail}`);
    }
  };

  const handleMergeParam = (): void => {
    if (selCluster === undefined || selCluster.integrity === null || inferred === null) {
      return;
    }
    const sample = selCluster.frames[0];
    if (sample === undefined) {
      return;
    }
    const ckEnd = selCluster.frame_len - selCluster.integrity.target_span.start_from_head;
    const payStart = Math.max(
      arrLen(selCluster.static_prefix),
      selCluster.integrity.input_span.start_from_head,
    );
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

  const recentStart = Math.max(0, arrLen(props.liveFrames) - 8);
  const recentRows = props.liveFrames.slice(-8).map((frame, offset) => ({
    seq: recentStart + offset + 1,
    byteLen: arrLen(frame),
    hex: bytesToHex(new Uint8Array(frame)),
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
                  ? `Recording Quiet... (${arrLen(props.quietFrames)})`
                  : `1. Record Quiet 3s (${arrLen(props.quietFrames)})`
              }
              title="Record idle traffic for 3 seconds to filter heartbeats"
              onClick={props.onStartQuiet}
            />
            <ActionBtn
              className={props.capturePhase === "action" ? "btn btn-accent" : "btn btn-primary"}
              label={
                props.capturePhase === "action"
                  ? `Stop Action Capture (${arrLen(props.liveFrames)})`
                  : `2. Record Knob / Switch (${arrLen(props.liveFrames)})`
              }
              title="Start or stop capturing active MIDI frames"
              onClick={props.onToggleAction}
            />
            <ActionBtn
              className="btn btn-primary"
              label="3. Analyze Captured"
              title="Cluster frames and solve checksum algebra"
              onClick={(): void => runAnalysis(props.quietFrames, props.liveFrames)}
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
            <ActionBtn
              className="btn btn-secondary"
              label="Load Demo Sweep"
              title="Load built-in demo sweep capture"
              onClick={(): void => {
                const demo = buildDemoCapture();
                runAnalysis(demo.quiet, demo.active);
              }}
            />
          </div>
        </div>
        <p className="muted">
          Status: {statusMsg} | Quiet patterns filtered: {bgCnt}
        </p>

        {arrLen(recentRows) > 0 && (
          <div className="hex-log top-gap">
            {recentRows.map((row) => (
              <div key={`frame-${row.seq}-${row.byteLen}`} className="hex-line">
                #{row.seq} ({row.byteLen}B): {row.hex}
              </div>
            ))}
          </div>
        )}

        {arrLen(clusters) > 0 && (
          <div className="cluster-list">
            {clusters.map((cluster, idx) => (
              <ActionBtn
                key={`${cluster.frame_len}-${bytesToHex(new Uint8Array(cluster.static_prefix))}`}
                className={idx === selIdx ? "cluster-chip active" : "cluster-chip"}
                label={`Cluster #${idx + 1}: ${cluster.frame_len}B x ${cluster.frame_cnt} | ${cluster.integrity === null ? "unsolved" : cluster.integrity.alg.kind}`}
                title="Select frame cluster"
                onClick={(): void => setSelIdx(idx)}
              />
            ))}
          </div>
        )}

        {selCluster !== undefined && (
          <div className="heatmap-block">
            <h3>Column Entropy & Avalanche Profile</h3>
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
                    title="Pin the most recent captured frame as Base Dump"
                    onClick={(): void => {
                      const last = props.liveFrames[arrLen(props.liveFrames) - 1];
                      if (last !== undefined) {
                        setSnapBaseFrame(last);
                      }
                    }}
                  />
                  <ActionBtn
                    className="btn btn-secondary"
                    label={
                      snapTweakFrame === null ? "Use Latest as Tweaked Dump" : "Tweaked Dump Set"
                    }
                    title="Pin the most recent captured frame as Tweaked Dump"
                    onClick={(): void => {
                      const last = props.liveFrames[arrLen(props.liveFrames) - 1];
                      if (last !== undefined) {
                        setSnapTweakFrame(last);
                      }
                    }}
                  />
                </>
              )}
              <ActionBtn
                className="btn btn-primary"
                label="Solve Transform & BitLens"
                title="Learn stream transform and parameter bit lens"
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
