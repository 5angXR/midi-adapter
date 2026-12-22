import type { ReactElement } from "react";
import { useState } from "react";

import type { WasmClient } from "../engine/wasmClient";
import type {
  ClusterAnalysisDto,
  ColProfileDto,
  InferredParamDto,
  QuietFrameDto,
} from "../types/protocol";
import {
  arrLen,
  bytesToHex,
  downloadTextFile,
  errToText,
  readFileAsBytes,
} from "../utils/platform";
import { ActionBtn, FilePickBtn, SelectInput, TextInput } from "./FormPrimitives";

function buildDemoBlindCapture(): {
  quiet: QuietFrameDto[];
  active: number[][];
} {
  const quiet: QuietFrameDto[] = [];
  for (let i = 0; i < 4; i += 1) {
    quiet.push({ ts_ms: i * 1000, bytes: [0xf0, 0x00, 0x21, 0x45, 0x01, i, 0xf7] });
  }
  const active: number[][] = [];
  // Build a 12-step monotonic 11-bit cross-byte sweep wrapped in MsbBlockPack(7, LsbFirst, head)
  // with ModSum-128 two's complement checksum.
  for (let step = 0; step < 12; step += 1) {
    if (step % 3 === 0) {
      active.push([0xf0, 0x00, 0x21, 0x45, 0x01, (step + 5) & 0x7f, 0xf7]);
    }
    const rawVal = Math.floor((step * 2047) / 11);
    const raw = [0x11, (rawVal & 0x07) << 5, (rawVal >> 3) & 0xff, 0x44];
    let msbByte = 0;
    for (let idx = 0; idx < 4; idx += 1) {
      const byte = raw[idx] ?? 0;
      msbByte |= ((byte >> 7) & 1) << idx;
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
    const ck = (128 - sum) % 128;
    wire.push(ck, 0xf7);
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

export function ApreWorkbench(props: {
  wasm: WasmClient;
  liveFrames: readonly (readonly number[])[];
  onReplayWire: (bytes: Uint8Array) => void;
  onLoadSpecToConsole: (toml: string) => void;
}): ReactElement {
  const [clusters, setClusters] = useState<readonly ClusterAnalysisDto[]>([]);
  const [bgCnt, setBgCnt] = useState<number>(0);
  const [selIdx, setSelIdx] = useState<number>(0);
  const [inferred, setInferred] = useState<InferredParamDto | null>(null);
  const [exportedToml, setExportedToml] = useState<string>("");
  const [replayHex, setReplayHex] = useState<string>("");
  const [replayBytes, setReplayBytes] = useState<readonly number[]>([]);
  const [devId, setDevId] = useState<string>("inferred-dev-v1");
  const [paramId, setParamId] = useState<string>("knob.drive");
  const [statusMsg, setStatusMsg] = useState<string>("Ready for capture or demo analysis.");
  const [inferMode, setInferMode] = useState<string>("sweep");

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
      setExportedToml("");
      setStatusMsg(
        `Filtered ${resp.bg_pattern_cnt} background pattern(s); found ${arrLen(resp.clusters)} cluster(s).`,
      );
    } else if (resp.status === "err") {
      setStatusMsg(`Analysis error: ${resp.detail}`);
    }
  };

  const handleLoadDemo = (): void => {
    const demo = buildDemoBlindCapture();
    runAnalysis(demo.quiet, demo.active);
  };

  const handleAnalyzeLive = (): void => {
    runAnalysis([], props.liveFrames);
  };

  const handlePcapUpload = async (file: File): Promise<void> => {
    try {
      const bytes = await readFileAsBytes(file);
      const parsed = props.wasm.parsePcap(bytes);
      if (parsed.status === "pcap_parsed") {
        const frames = parsed.evts.map((evt) => evt.bytes);
        setStatusMsg(`Parsed ${arrLen(frames)} MIDI frame(s) from ${parsed.format}.`);
        runAnalysis([], frames);
      } else if (parsed.status === "err") {
        setStatusMsg(`PCAP error: ${parsed.detail}`);
      }
    } catch (err) {
      setStatusMsg(`Upload failed: ${errToText(err)}`);
    }
  };

  const selCluster = clusters[selIdx];

  const handleInfer = (): void => {
    if (selCluster === undefined || selCluster.integrity === null) {
      setStatusMsg("Select a cluster with a solved integrity algorithm first.");
      return;
    }
    const start = selCluster.integrity.input_span.start_from_head;
    const prefixEnd = arrLen(selCluster.static_prefix);
    const payStart = Math.max(prefixEnd, start);
    const ckEnd = selCluster.frame_len - selCluster.integrity.target_span.start_from_head;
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
        setStatusMsg(
          `Recovered ${top.lens.bit_width}-bit ${top.lens.endian} lens at bit ${top.lens.bit_offset}.`,
        );
      } else {
        setStatusMsg("No causal bit lens candidate matched.");
      }
    } else if (resp.status === "err") {
      setStatusMsg(`Causal solve error: ${resp.detail}`);
    }
  };

  const handleExport = (): void => {
    if (selCluster === undefined || selCluster.integrity === null || inferred === null) {
      return;
    }
    const sample = selCluster.frames[0];
    if (sample === undefined) {
      return;
    }
    const ckEnd = selCluster.frame_len - selCluster.integrity.target_span.start_from_head;
    const payloadStart = Math.max(
      arrLen(selCluster.static_prefix),
      selCluster.integrity.input_span.start_from_head,
    );
    const resp = props.wasm.exportSpec({
      devId,
      devName: devId,
      sampleFrame: sample,
      payloadSpan: { start_from_head: payloadStart, end_from_tail: ckEnd },
      integrity: selCluster.integrity,
      paramId,
      inferred,
      minVal: inferred.min_val,
      maxVal: inferred.max_val,
    });
    if (resp.status === "spec_exported") {
      setExportedToml(resp.toml);
      setReplayHex(resp.replay_hex);
      setReplayBytes(resp.replay_bytes);
      setStatusMsg("Synthesized .midispec.toml and 50% midpoint verification frame.");
    } else if (resp.status === "err") {
      setStatusMsg(`Export error: ${resp.detail}`);
    }
  };

  return (
    <section className="panel-grid">
      <div className="card">
        <div className="card-head">
          <h2>APRE Reverse Workbench</h2>
          <div className="row-gap">
            <ActionBtn
              className="btn btn-primary"
              label="Load Blind Sweep Demo"
              title="Run demo blind reverse capture"
              onClick={handleLoadDemo}
            />
            <ActionBtn
              className="btn btn-secondary"
              label={`Analyze Live (${arrLen(props.liveFrames)})`}
              title="Analyze captured live frames"
              onClick={handleAnalyzeLive}
            />
            <FilePickBtn
              accept=".pcap,.pcapng"
              label="Import .pcap/.pcapng"
              onFile={(file): void => {
                void handlePcapUpload(file);
              }}
            />
          </div>
        </div>
        <p className="muted">
          Status: {statusMsg} | Quiet patterns filtered: {bgCnt}
        </p>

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
                  { val: "sweep", label: "Monotonic Sweep (1..16-bit)" },
                  { val: "toggle", label: "Switch Toggle (On/Off)" },
                ]}
                onValChange={setInferMode}
              />
              <ActionBtn
                className="btn btn-primary"
                label="Solve Transform & BitLens"
                title="Infer transform and parameter bit lens"
                onClick={handleInfer}
              />
            </div>
          </div>
        )}
      </div>

      {inferred !== null && (
        <div className="card">
          <h3>Synthesize & Verify Replay</h3>
          <div className="row-gap">
            <TextInput currVal={devId} placeholder="dev id" onValChange={setDevId} />
            <TextInput currVal={paramId} placeholder="param id" onValChange={setParamId} />
            <ActionBtn
              className="btn btn-primary"
              label="Generate .midispec.toml"
              title="Synthesize declarative protocol spec"
              onClick={handleExport}
            />
          </div>
          {exportedToml !== "" && (
            <div className="top-gap">
              <div className="row-gap">
                <ActionBtn
                  className="btn btn-accent"
                  label={`Send 50% Midpoint Replay (${replayHex})`}
                  title="Send verification frame"
                  onClick={(): void => props.onReplayWire(new Uint8Array(replayBytes))}
                />
                <ActionBtn
                  className="btn btn-secondary"
                  label="Open in Console"
                  title="Load spec into console view"
                  onClick={(): void => props.onLoadSpecToConsole(exportedToml)}
                />
                <ActionBtn
                  className="btn btn-secondary"
                  label="Download TOML"
                  title="Save .midispec.toml file"
                  onClick={(): void => downloadTextFile(`${devId}.midispec.toml`, exportedToml)}
                />
              </div>
              <pre className="code-box">{exportedToml}</pre>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
