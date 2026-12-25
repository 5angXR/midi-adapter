import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

import { WasmClient } from "../engine/wasmClient";
import { DEMO_AMP_SPEC_TOML, DEMO_PEDAL_SPEC_TOML } from "../presets/demoSpec";
import { decodeBleMidiPkt, encodeBleMidiPkt } from "../transport/bleMidi";
import { decodeBinWsFrame } from "../transport/bridgeWs";
import {
  formatCaptureJsonChunks,
  formatCaptureJsonlChunks,
  parseCaptureImportText,
} from "../utils/captureFormat";
import { arrLen, toJsonStr, u8Len } from "../utils/platform";
import {
  inferMinimalScope,
  inspectByteSpan,
  makeEmptyScope,
  suggestSubSplits,
} from "../utils/spanInspector";
import { applyStepLocks, setLockedField, unlockStepField } from "../utils/stepSync";

async function loadRealWasm(): Promise<WasmClient> {
  const wasmPath = resolve(__dirname, "../../public/adapter_wasm.wasm");
  const bytes = new Uint8Array(readFileSync(wasmPath));
  return WasmClient.fromBytes(bytes);
}

describe("adapter_wasm real binary integration", () => {
  it("coalesces 100 burst updates and routes CC7 to SysEx", async () => {
    const wasm = await loadRealWasm();
    const r1 = wasm.loadSpec(DEMO_AMP_SPEC_TOML);
    const r2 = wasm.loadSpec(DEMO_PEDAL_SPEC_TOML);
    expect(r1.status).toBe("spec_loaded");
    expect(r2.status).toBe("spec_loaded");

    for (let i = 0; i < 100; i += 1) {
      const resp = wasm.setParam("generic-amp-v1", "amp.drive", i * 10);
      expect(resp.status).toBe("state");
      if (resp.status === "state") {
        expect(resp.pending_cnt).toBe(1);
      }
    }
    const polled = wasm.pollOutbound(0);
    expect(polled.status).toBe("outbound");
    if (polled.status === "outbound") {
      expect(arrLen(polled.frames)).toBe(1);
      expect(polled.pending_cnt).toBe(0);
    }

    const routed = wasm.addRoute(
      "foot-pedal-v1",
      "pedal.exp1",
      "generic-amp-v1",
      "amp.drive",
      false,
    );
    expect(routed.status).toBe("state");
    const fed = wasm.feedInbound("foot-pedal-v1", [0xb0, 11, 127]);
    expect(fed.status).toBe("inbound");
    const out2 = wasm.pollOutbound(16);
    expect(out2.status).toBe("outbound");
    if (out2.status === "outbound") {
      expect(arrLen(out2.frames)).toBe(1);
      expect(out2.frames[0]?.dev_id).toBe("generic-amp-v1");
    }
  });

  it("parses USBPCAP binary capture and executes full 4-stage APRE flow", async () => {
    const wasm = await loadRealWasm();
    const pcap = new Uint8Array([
      0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 249, 0, 0, 0, 1,
      0, 0, 0, 250, 0, 0, 0, 35, 0, 0, 0, 35, 0, 0, 0, 27, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
      0, 0, 2, 0, 7, 0, 1, 3, 8, 0, 0, 0, 0x04, 0xf0, 0x7e, 0x7f, 0x07, 0x06, 0x01, 0xf7,
    ]);
    const parsed = wasm.parsePcap(pcap);
    expect(parsed.status).toBe("pcap_parsed");
    if (parsed.status === "pcap_parsed") {
      expect(arrLen(parsed.evts)).toBe(1);
      expect(parsed.evts[0]?.bus).toBe(2);
      expect(parsed.evts[0]?.dev_addr).toBe(7);
      expect(parsed.evts[0]?.hex).toBe("F0 7E 7F 06 01 F7");
    }

    const quiet = [0, 1, 2, 3].map((i) => ({
      ts_ms: i * 1000,
      bytes: [0xf0, 0x00, 0x21, 0x45, 0x01, i, 0xf7],
    }));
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

    const analysis = wasm.analyzeCapture(quiet, active);
    expect(analysis.status).toBe("capture_analyzed");
    if (analysis.status !== "capture_analyzed") {
      return;
    }
    expect(arrLen(analysis.clusters)).toBe(1);
    const cluster = analysis.clusters[0];
    expect(cluster?.integrity).not.toBeNull();
    if (cluster === undefined || cluster.integrity === null) {
      return;
    }
    const payloads = cluster.frames.map((frame) => frame.slice(5, arrLen(frame) - 2));
    const causal = wasm.inferSweep(payloads);
    expect(causal.status).toBe("causal_result");
    if (causal.status !== "causal_result") {
      return;
    }
    const best = causal.candidates[0];
    expect(best?.lens.bit_offset).toBe(13);
    expect(best?.lens.bit_width).toBe(11);
    const sample = cluster.frames[0];
    if (best === undefined || sample === undefined) {
      return;
    }
    const exported = wasm.exportSpec({
      devId: "apre-test",
      devName: "APRE Test",
      sampleFrame: sample,
      payloadSpan: { start_from_head: 5, end_from_tail: 2 },
      integrity: cluster.integrity,
      paramId: "drive",
      inferred: best,
      minVal: 0,
      maxVal: 2047,
    });
    expect(exported.status).toBe("spec_exported");
  });

  it("roundtrips BLE-MIDI SysEx and decodes binary bridge WS frames", () => {
    const sysex = new Uint8Array([0xf0, 0x7e, 0x7f, 0x06, 0x01, 0xf7]);
    const blePkt = encodeBleMidiPkt(sysex, 1234);
    const decoded = decodeBleMidiPkt([blePkt]);
    expect(arrLen(decoded)).toBe(1);
    expect(Array.from(decoded[0] ?? [])).toEqual(Array.from(sysex));

    const wsFrame = new Uint8Array([1, 2, 0, 3, 0, 9, 0, 0, 0, 0, 0, 0, 0x01, 0xf4, 0xf0, 0xf7]);
    const parsedWs = decodeBinWsFrame(wsFrame);
    expect(parsedWs.dir).toBe("DevToHost");
    expect(parsedWs.cable).toBe(2);
    expect(parsedWs.bus).toBe(3);
    expect(parsedWs.devAddr).toBe(9);
    expect(parsedWs.tsUs).toBe(500);
    expect(u8Len(parsedWs.bytes)).toBe(2);
  });

  it("executes WasmHook plugin transforms end-to-end inside adapter_wasm", async () => {
    const wasm = await loadRealWasm();
    // Minimal valid WASM module: memory(1), alloc()->0, pack/unpack XOR byte 0 with 0x55.
    const pushSec = (out: number[], id: number, payload: readonly number[]): void => {
      out.push(id, arrLen(payload), ...payload);
    };
    const pushExp = (out: number[], name: string, kind: number, idx: number): void => {
      const chars = Array.from(name).map((ch) => ch.charCodeAt(0));
      out.push(arrLen(chars), ...chars, kind, idx);
    };
    const mod: number[] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    pushSec(mod, 1, [0x02, 0x60, 0x01, 0x7f, 0x01, 0x7f, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7e]);
    pushSec(mod, 3, [0x03, 0x00, 0x01, 0x01]);
    pushSec(mod, 5, [0x01, 0x00, 0x01]);
    const exp: number[] = [0x04];
    pushExp(exp, "memory", 0x02, 0);
    pushExp(exp, "alloc", 0x00, 0);
    pushExp(exp, "pack", 0x00, 1);
    pushExp(exp, "unpack", 0x00, 2);
    pushSec(mod, 7, exp);
    const fnAlloc = [0x00, 0x41, 0x00, 0x0b];
    const fnXor = [
      0x00, 0x20, 0x00, 0x20, 0x00, 0x2d, 0x00, 0x00, 0x41, 0xd5, 0x00, 0x73, 0x3a, 0x00, 0x00,
      0x20, 0x00, 0xad, 0x42, 0x20, 0x86, 0x20, 0x01, 0xad, 0x84, 0x0b,
    ];
    pushSec(mod, 10, [
      0x03,
      arrLen(fnAlloc),
      ...fnAlloc,
      arrLen(fnXor),
      ...fnXor,
      arrLen(fnXor),
      ...fnXor,
    ]);
    await wasm.registerPluginWasm(42, new Uint8Array(mod));

    const hookSpec = `schema_version = 1

[device]
id = "hook-dev"
name = "Hook Device"
min_frame_interval_ms = 1

[envelopes.hook_env]
prefix = "F0 00 21 45 77"
suffix = "F7"
payload_span = { start_from_head = 5, end_from_tail = 1 }
transforms = [
  { kind = "WasmHook", plugin_id = 42 }
]

[[parameters]]
id = "hook.val"
label = "Hook Val"
group = "Hook"
scale = { kind = "Linear", raw_min = 0, raw_max = 127, phys_min = 0.0, phys_max = 1.0, unit = "" }

[parameters.binding]
kind = "sys_ex"
write_envelope = "hook_env"
write_template_unpacked = "12 34"
write_lens = { bit_offset = 8, bit_width = 8, signed = false, endian = "Little" }
`;
    const loaded = wasm.loadSpec(hookSpec);
    expect(loaded.status).toBe("spec_loaded");
    const setResp = wasm.setParam("hook-dev", "hook.val", 0x5a);
    expect(setResp.status).toBe("state");
    const out = wasm.pollOutbound(0);
    expect(out.status).toBe("outbound");
    if (out.status === "outbound") {
      expect(out.frames[0]?.bytes).toEqual([0xf0, 0x00, 0x21, 0x45, 0x77, 0x12 ^ 0x55, 0x5a, 0xf7]);
      const decoded = wasm.feedInbound("hook-dev", out.frames[0]?.bytes ?? []);
      expect(decoded.status).toBe("inbound");
      if (decoded.status === "inbound") {
        expect(decoded.updates[0]?.raw_val).toBe(0x5a);
      }
    }
  });

  it("merges multiple learned parameters into one spec and removes routes", async () => {
    const wasm = await loadRealWasm();
    const sample = [0xf0, 0x00, 0x21, 0x45, 0x12, 0x00, 0x01, 0x04, 0x00, 0x00, 0x13, 0xf7];
    const integrity = {
      domain: "wire" as const,
      input_span: { start_from_head: 1, end_from_tail: 2 },
      target_span: { start_from_head: 10, end_from_tail: 1 },
      codec: "u7_be" as const,
      alg: {
        kind: "ModSum" as const,
        modulus: 128,
        init: 0,
        twos_complement: true,
        out_mask: 127,
      },
    };
    const r1 = wasm.mergeLearnedParam({
      existingToml: null,
      devId: "multi-dev",
      devName: "Multi Dev",
      sampleFrame: sample,
      payloadSpan: { start_from_head: 5, end_from_tail: 2 },
      integrity,
      paramId: "amp.drive",
      paramLabel: "Drive",
      paramGroup: "Amp",
      scale: {
        kind: "Linear",
        raw_min: 0,
        raw_max: 255,
        phys_min: 0,
        phys_max: 10,
        unit: "",
      },
      inferred: {
        transform: {
          kind: "MsbBlockPack",
          data_bytes_per_block: 7,
          bit_order: "LsbFirst",
          msb_at_head: true,
        },
        lens: { bit_offset: 16, bit_width: 8, signed: false, endian: "Little" },
        min_val: 0,
        max_val: 255,
        score: 110,
      },
      isSnapshot: false,
    });
    expect(r1.status).toBe("spec_exported");
    if (r1.status !== "spec_exported") {
      return;
    }

    const r2 = wasm.mergeLearnedParam({
      existingToml: r1.toml,
      devId: "multi-dev",
      devName: "Multi Dev",
      sampleFrame: sample,
      payloadSpan: { start_from_head: 5, end_from_tail: 2 },
      integrity,
      paramId: "amp.boost",
      paramLabel: "Boost",
      paramGroup: "Amp",
      scale: { kind: "Toggle", off_raw: 0, on_raw: 1 },
      inferred: {
        transform: {
          kind: "MsbBlockPack",
          data_bytes_per_block: 7,
          bit_order: "LsbFirst",
          msb_at_head: true,
        },
        lens: { bit_offset: 24, bit_width: 1, signed: false, endian: "Little" },
        min_val: 0,
        max_val: 1,
        score: 99,
      },
      isSnapshot: false,
    });
    expect(r2.status).toBe("spec_exported");
    if (r2.status !== "spec_exported") {
      return;
    }

    const loaded = wasm.loadSpec(r2.toml);
    expect(loaded.status).toBe("spec_loaded");
    if (loaded.status === "spec_loaded") {
      expect(arrLen(loaded.spec.parameters)).toBe(2);
    }

    const added = wasm.addRoute("multi-dev", "amp.drive", "multi-dev", "amp.boost", false);
    expect(added.status).toBe("state");
    const removed = wasm.removeRoute(0);
    expect(removed.status).toBe("state");
    if (removed.status === "state") {
      expect(arrLen(removed.routes)).toBe(0);
    }
  });

  it("learns annotated firmware transactions, verifies dry-run diff, and executes step runner", async () => {
    const wasm = await loadRealWasm();
    const hsReq = [
      0xf0, 0x21, 0x25, 0x7f, 0x56, 0x45, 0x01, 0x2c, 0x11, 0x00, 0x00, 0x38, 0x00, 0x0e, 0x02,
      0xf7,
    ];
    const hsRep = [
      0xf0, 0x21, 0x25, 0x7f, 0x56, 0x45, 0x01, 0x2c, 0x12, 0x00, 0x00, 0x38, 0x00, 0x00, 0x00,
      0x00, 0x00, 0xf7,
    ];
    const learned = wasm.learnTransactions(
      [
        { seq: 1, ts_ms: 10, dir: "host_to_dev", bus: 0, dev_addr: 0, bytes: hsReq },
        { seq: 2, ts_ms: 11, dir: "dev_to_host", bus: 0, dev_addr: 0, bytes: hsRep },
      ],
      {
        fields: [
          {
            start_col: 8,
            end_col: 9,
            role: "opcode",
            label: "Opcode",
            custom_key: null,
            codec: "auto",
            constraint: { kind: "auto" },
            scope: makeEmptyScope(),
            bit_slice: null,
          },
          {
            start_col: 9,
            end_col: 13,
            role: "address",
            label: "Address",
            custom_key: null,
            codec: "auto",
            constraint: { kind: "auto" },
            scope: makeEmptyScope(),
            bit_slice: null,
          },
          {
            start_col: 13,
            end_col: 17,
            role: "payload",
            label: "Data",
            custom_key: null,
            codec: "auto",
            constraint: { kind: "auto" },
            scope: makeEmptyScope(),
            bit_slice: null,
          },
        ],
      },
    );
    expect(learned.status).toBe("tx_learned");
    if (learned.status !== "tx_learned") {
      return;
    }
    expect(arrLen(learned.learners)).toBeGreaterThanOrEqual(2);
    expect(arrLen(learned.findings)).toBe(1);

    const synth = wasm.synthesizeTxSpec({
      existingToml: null,
      devId: "ve-boot",
      devName: "VE Boot",
      txId: "fw_probe",
      txName: "Boot Probe",
      findings: learned.findings,
    });
    expect(synth.status).toBe("spec_exported");
    if (synth.status !== "spec_exported") {
      return;
    }

    const planned = wasm.planTransaction({
      toml: synth.toml,
      txId: "fw_probe",
      payload: [],
      recordedHostFrames: [hsReq],
    });
    expect(planned.status).toBe("tx_planned");
    if (planned.status === "tx_planned") {
      expect(planned.diff?.matched_cnt).toBe(1);
      expect(planned.diff?.first_mismatch_idx).toBeNull();
    }

    const started = wasm.txStart({
      toml: synth.toml,
      txId: "fw_probe",
      payload: [],
      mode: "step",
      nowMs: 100,
    });
    expect(started.status).toBe("tx_runner_evt");

    const sent = wasm.txStep(100);
    expect(sent.status).toBe("tx_runner_evt");
    if (sent.status === "tx_runner_evt") {
      expect(sent.evt_kind).toBe("send_frame");
      expect(sent.send_bytes).toEqual(hsReq);
    }

    const done = wasm.txInbound(hsRep, 105);
    expect(done.status).toBe("tx_runner_evt");
    if (done.status === "tx_runner_evt") {
      expect(done.evt_kind).toBe("completed");
    }
  });

  it("auto-suggests scoped annotations via WASM inspectFrames and decodes spans accurately", async () => {
    const wasm = await loadRealWasm();
    const hsReq = [
      0xf0, 0x21, 0x25, 0x7f, 0x56, 0x45, 0x01, 0x2c, 0x11, 0x00, 0x00, 0x38, 0x00, 0x0e, 0x02,
      0xf7,
    ];
    const hsRep = [
      0xf0, 0x21, 0x25, 0x7f, 0x56, 0x45, 0x01, 0x2c, 0x12, 0x00, 0x00, 0x38, 0x00, 0x00, 0x00,
      0x00, 0x00, 0xf7,
    ];
    const inspected = wasm.inspectFrames(
      [
        { seq: 1, ts_ms: 10, dir: "host_to_dev", bus: 0, dev_addr: 0, bytes: hsReq },
        { seq: 2, ts_ms: 11, dir: "dev_to_host", bus: 0, dev_addr: 0, bytes: hsRep },
      ],
      { fields: [] },
    );
    expect(inspected.status).toBe("frames_inspected");
    if (inspected.status !== "frames_inspected") {
      return;
    }
    expect(inspected.report.shared_prefix_len).toBe(8);
    expect(inspected.report.opcode_col).toBe(8);
    expect(arrLen(inspected.report.families)).toBe(2);

    const primaries = inspected.report.suggestions
      .filter((s) => s.layer === "primary")
      .map((s) => s.annotation);
    const learned = wasm.learnTransactions(
      [
        { seq: 1, ts_ms: 10, dir: "host_to_dev", bus: 0, dev_addr: 0, bytes: hsReq },
        { seq: 2, ts_ms: 11, dir: "dev_to_host", bus: 0, dev_addr: 0, bytes: hsRep },
      ],
      { fields: primaries },
    );
    expect(learned.status).toBe("tx_learned");
    if (learned.status === "tx_learned") {
      expect(arrLen(learned.findings)).toBe(1);
    }

    const echoSpan = inspectByteSpan({
      currBytes: hsReq,
      familySamples: [hsReq],
      pairedBytes: hsRep,
      startCol: 9,
      endCol: 13,
      bitSlice: null,
    });
    expect(echoSpan.allMidiU7).toBe(true);
    expect(echoSpan.peerEchoText).toContain("完全回显");
    const u7Be = echoSpan.decodedItems.find((item) => item.codec === "midi_u7_be");
    expect(u7Be?.rawInt).toBe(7168);

    const nibSpan = inspectByteSpan({
      currBytes: hsReq,
      familySamples: [hsReq],
      pairedBytes: hsRep,
      startCol: 13,
      endCol: 15,
      bitSlice: null,
    });
    expect(nibSpan.allNibble).toBe(true);
    const nibBe = nibSpan.decodedItems.find((item) => item.codec === "nibble_be");
    expect(nibBe?.rawInt).toBe(0xe2);

    const mixedSplits = suggestSubSplits([0x56, 0x45, 0x01, 0x2c], 4);
    expect(arrLen(mixedSplits)).toBe(2);
    expect(mixedSplits[0]?.codec).toBe("ascii");
    expect(mixedSplits[0]?.displayVal).toBe('"VE"');
    expect(mixedSplits[1]?.codec).toBe("u16_be");
    expect(mixedSplits[1]?.displayVal).toBe("300 (0x12C)");
  });

  it("exports multi-line JSONL/JSON capture files and roundtrips legacy arrays", (): void => {
    const entries = [
      {
        seq: 1,
        ts_ms: 1000,
        bus: 1,
        dev_addr: 3,
        src_label: "USB 1:3",
        dir: "Host -> Dev" as const,
        phase: "action" as const,
        bytes: [0xf0, 0x21, 0x25, 0x11, 0xf7],
      },
      {
        seq: 2,
        ts_ms: 1012,
        bus: 1,
        dev_addr: 3,
        src_label: "USB 1:3",
        dir: "Dev -> Host" as const,
        phase: "action" as const,
        bytes: [0xf0, 0x21, 0x25, 0x12, 0xf7],
      },
    ];

    const jsonl = formatCaptureJsonlChunks(entries).join("");
    const jsonlLines = jsonl.trim().split("\n");
    expect(arrLen(jsonlLines)).toBe(2);
    expect(jsonl).toContain("F0 21 25 11 F7");
    expect(jsonl).not.toContain('"bytes"');
    const reJsonl = parseCaptureImportText(jsonl);
    expect(arrLen(reJsonl)).toBe(2);
    expect(reJsonl[0]?.bytes).toEqual([0xf0, 0x21, 0x25, 0x11, 0xf7]);
    expect(reJsonl[1]?.dir).toBe("Dev -> Host");

    const prettyJson = formatCaptureJsonChunks(entries).join("");
    const jsonLines = prettyJson.trim().split("\n");
    expect(arrLen(jsonLines)).toBeGreaterThanOrEqual(7);
    expect(prettyJson).toContain('"format": "midi_adapter_capture_v1"');
    const reJson = parseCaptureImportText(prettyJson);
    expect(arrLen(reJson)).toBe(2);
    expect(reJson[1]?.bytes).toEqual([0xf0, 0x21, 0x25, 0x12, 0xf7]);

    const legacySingleLine = toJsonStr(entries);
    const reLegacy = parseCaptureImportText(legacySingleLine);
    expect(arrLen(reLegacy)).toBe(2);
    expect(reLegacy[0]?.bytes).toEqual([0xf0, 0x21, 0x25, 0x11, 0xf7]);
  });

  it("isolates dual-mode USB phases and emits WaitReconnect across reboot", async () => {
    const wasm = await loadRealWasm();
    const normReq = [0xf0, 0x21, 0x25, 0x01, 0x01, 0x00, 0xf7];
    const normRep = [0xf0, 0x21, 0x25, 0x01, 0x02, 0x01, 0xf7];
    const rebootCmd = [0xf0, 0x21, 0x25, 0x01, 0x7e, 0x01, 0xf7];
    const dfuReq = [
      0xf0, 0x21, 0x25, 0x7f, 0x56, 0x45, 0x01, 0x2c, 0x11, 0x00, 0x00, 0x38, 0x00, 0x0e, 0x02,
      0xf7,
    ];
    const dfuRep = [
      0xf0, 0x21, 0x25, 0x7f, 0x56, 0x45, 0x01, 0x2c, 0x12, 0x00, 0x00, 0x38, 0x00, 0x00, 0x00,
      0x00, 0x00, 0xf7,
    ];
    const stream = [
      { seq: 1, ts_ms: 100, dir: "host_to_dev" as const, bus: 1, dev_addr: 3, bytes: normReq },
      { seq: 2, ts_ms: 105, dir: "dev_to_host" as const, bus: 1, dev_addr: 3, bytes: normRep },
      { seq: 3, ts_ms: 120, dir: "host_to_dev" as const, bus: 1, dev_addr: 3, bytes: rebootCmd },
      { seq: 4, ts_ms: 1920, dir: "host_to_dev" as const, bus: 1, dev_addr: 4, bytes: dfuReq },
      { seq: 5, ts_ms: 1925, dir: "dev_to_host" as const, bus: 1, dev_addr: 4, bytes: dfuRep },
    ];
    const inspected = wasm.inspectFrames(stream, { fields: [] });
    expect(inspected.status).toBe("frames_inspected");
    if (inspected.status !== "frames_inspected") {
      return;
    }
    expect(arrLen(inspected.report.phases)).toBe(2);
    const primaries = inspected.report.suggestions
      .filter((s) => s.layer === "primary")
      .map((s) => s.annotation);
    const learned = wasm.learnTransactions(stream, { fields: primaries });
    expect(learned.status).toBe("tx_learned");
    if (learned.status !== "tx_learned") {
      return;
    }
    expect(learned.findings.some((f) => f.kind === "usb_reconnect")).toBe(true);
    const synth = wasm.synthesizeTxSpec({
      existingToml: null,
      devId: "ve-dual",
      devName: "VE Dual",
      txId: "dual_fw",
      txName: "Dual FW",
      findings: learned.findings,
    });
    expect(synth.status).toBe("spec_exported");
    if (synth.status !== "spec_exported") {
      return;
    }
    const planned = wasm.planTransaction({
      toml: synth.toml,
      txId: "dual_fw",
      payload: [],
      recordedHostFrames: [normReq, rebootCmd, dfuReq],
    });
    expect(planned.status).toBe("tx_planned");
    if (planned.status === "tx_planned") {
      expect(planned.diff?.matched_cnt).toBe(3);
      expect(planned.diff?.first_mismatch_idx).toBeNull();
      expect(planned.frames.some((f) => f.wait_ms >= 1500)).toBe(true);
    }

    const dissected = wasm.dissectCapture(stream, { fields: primaries }, learned.findings);
    expect(dissected.status).toBe("capture_dissected");
    if (dissected.status === "capture_dissected") {
      expect(dissected.report.total_frames).toBe(5);
      expect(dissected.report.explained_cnt).toBeGreaterThanOrEqual(4);
    }

    const hsFinding = learned.findings[0];
    if (hsFinding !== undefined) {
      const locks = setLockedField({}, hsFinding, "timeout_ms", 2500);
      const locked = applyStepLocks(learned.findings, locks);
      expect(locked[0]?.steps[0]?.["timeout_ms"]).toBe(2500);
      const unlocked = applyStepLocks(
        learned.findings,
        unlockStepField(locks, hsFinding, "timeout_ms"),
      );
      expect(unlocked[0]?.steps[0]?.["timeout_ms"]).toBe(1000);
    }
  });

  it("infers minimal discriminating scopes without redundant dir or exact_len", () => {
    const uniqueRes = inferMinimalScope(
      "HostToDev",
      [0xf0, 0x7e, 0x48, 0x04, 0x00, 0xf7],
      { dir: "HostToDev", exact_len: 6, match_col: 0, match_bytes: [0xf0, 0x7e, 0x48, 0x04] },
      [
        {
          dir: "HostToDev",
          frame_len: 6,
          scope: {
            dir: "HostToDev",
            exact_len: 6,
            match_col: 0,
            match_bytes: [0xf0, 0x7e, 0x48, 0x04],
          },
        },
        {
          dir: "DevToHost",
          frame_len: 6,
          scope: {
            dir: "DevToHost",
            exact_len: 6,
            match_col: 0,
            match_bytes: [0xf0, 0x7e, 0x48, 0x03],
          },
        },
      ],
    );
    expect(uniqueRes.scope.dir).toBeNull();
    expect(uniqueRes.scope.exact_len).toBeNull();
    expect(uniqueRes.scope.match_bytes).toEqual([0xf0, 0x7e, 0x48, 0x04]);

    const conflictRes = inferMinimalScope(
      "HostToDev",
      [0xf0, 0x7e, 0x48, 0x02, 0x00, 0xf7],
      { dir: "HostToDev", exact_len: 6, match_col: 0, match_bytes: [0xf0, 0x7e, 0x48, 0x02] },
      [
        {
          dir: "DevToHost",
          frame_len: 10,
          scope: {
            dir: null,
            exact_len: null,
            match_col: 0,
            match_bytes: [0xf0, 0x7e, 0x48, 0x02],
          },
        },
        {
          dir: "HostToDev",
          frame_len: 12,
          scope: {
            dir: null,
            exact_len: null,
            match_col: 0,
            match_bytes: [0xf0, 0x7e, 0x48, 0x02],
          },
        },
      ],
    );
    expect(conflictRes.scope.dir).toBe("HostToDev");
    expect(conflictRes.scope.exact_len).toBe(6);
  });
});
