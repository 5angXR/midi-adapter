import type {
  DirectedFrameDto,
  Endian,
  FrameSpan,
  InferredParamDto,
  IntegritySpec,
  LearnerFindingDto,
  QuietFrameDto,
  ScaleSpec,
  StreamTransform,
  TxRunMode,
  UserAnnotations,
  WasmResp,
} from "../types/protocol";
import {
  bigIntToNum,
  fetchBytes,
  readWasmMem,
  toJsonStr,
  toWasmBuf,
  u8Len,
  wasmMemory,
  writeWasmMem,
} from "../utils/platform";

interface WasmAbi {
  mem: WebAssembly.Memory;
  prepareIn: (len: number) => number;
  execJson: () => number;
  outPtr: () => number;
  preparePluginOut: (len: number) => number;
}

interface PluginAbi {
  mem: WebAssembly.Memory;
  alloc: (len: number) => number;
  pack: (ptr: number, len: number) => bigint;
  unpack: (ptr: number, len: number) => bigint;
}

const textEnc = new TextEncoder();
const textDec = new TextDecoder();

export class WasmClient {
  private readonly abi: WasmAbi;
  private readonly plugins: Map<number, PluginAbi>;

  private constructor(abi: WasmAbi, plugins: Map<number, PluginAbi>) {
    this.abi = abi;
    this.plugins = plugins;
  }

  public static async fromBytes(wasmBytes: Uint8Array): Promise<WasmClient> {
    const plugins = new Map<number, PluginAbi>();
    let abiRef: WasmAbi | null = null;
    const imports: WebAssembly.Imports = {
      env: {
        host_plugin_xform: (pluginId: number, isPack: number, ptr: number, len: number): number => {
          const plugin = plugins.get(pluginId);
          if (plugin === undefined || abiRef === null) {
            return 0;
          }
          const input = readWasmMem(abiRef.mem, ptr, len);
          const inPtr = plugin.alloc(len);
          if (inPtr < 0) {
            return 0;
          }
          writeWasmMem(plugin.mem, inPtr, input);
          const packed = isPack === 1 ? plugin.pack(inPtr, len) : plugin.unpack(inPtr, len);
          const outPtr = bigIntToNum(packed >> 32n);
          const outLen = bigIntToNum(packed & 0xffffffffn);
          const outBytes = readWasmMem(plugin.mem, outPtr, outLen);
          const dstPtr = abiRef.preparePluginOut(outLen);
          writeWasmMem(abiRef.mem, dstPtr, outBytes);
          return 1;
        },
      },
    };
    const instantiated = await WebAssembly.instantiate(toWasmBuf(wasmBytes), imports);
    const exportsObj = instantiated.instance.exports;
    const prepareIn = exportsObj["wasm_prepare_in"];
    const execJson = exportsObj["wasm_exec_json"];
    const outPtr = exportsObj["wasm_out_ptr"];
    const preparePluginOut = exportsObj["wasm_prepare_plugin_out"];
    if (
      typeof prepareIn !== "function" ||
      typeof execJson !== "function" ||
      typeof outPtr !== "function" ||
      typeof preparePluginOut !== "function"
    ) {
      throw new Error("adapter_wasm.wasm missing required C-ABI exports");
    }
    abiRef = {
      mem: wasmMemory(exportsObj),
      prepareIn: prepareIn as (len: number) => number,
      execJson: execJson as () => number,
      outPtr: outPtr as () => number,
      preparePluginOut: preparePluginOut as (len: number) => number,
    };
    return new WasmClient(abiRef, plugins);
  }

  public async registerPluginWasm(pluginId: number, pluginBytes: Uint8Array): Promise<void> {
    const instantiated = await WebAssembly.instantiate(toWasmBuf(pluginBytes), {});
    const exportsObj = instantiated.instance.exports;
    const alloc = exportsObj["alloc"];
    const pack = exportsObj["pack"];
    const unpack = exportsObj["unpack"];
    if (typeof alloc !== "function" || typeof pack !== "function" || typeof unpack !== "function") {
      throw new Error(`Plugin ${pluginId} missing alloc/pack/unpack exports`);
    }
    this.plugins.set(pluginId, {
      mem: wasmMemory(exportsObj),
      alloc: alloc as (len: number) => number,
      pack: pack as (ptr: number, len: number) => bigint,
      unpack: unpack as (ptr: number, len: number) => bigint,
    });
  }

  public static async fromUrl(url: string): Promise<WasmClient> {
    const raw = await fetchBytes(url);
    return WasmClient.fromBytes(raw);
  }

  public execRaw(reqObj: Record<string, unknown>): WasmResp {
    const reqBytes = textEnc.encode(toJsonStr(reqObj));
    const inPtr = this.abi.prepareIn(u8Len(reqBytes));
    writeWasmMem(this.abi.mem, inPtr, reqBytes);
    const outLen = this.abi.execJson();
    const outPtr = this.abi.outPtr();
    const outBytes = readWasmMem(this.abi.mem, outPtr, outLen);
    return JSON.parse(textDec.decode(outBytes)) as WasmResp;
  }

  public loadSpec(toml: string): WasmResp {
    return this.execRaw({ op: "load_spec", toml });
  }

  public setParam(devId: string, paramId: string, rawVal: number): WasmResp {
    return this.execRaw({
      op: "set_param",
      dev_id: devId,
      param_id: paramId,
      raw_val: rawVal,
    });
  }

  public addRoute(
    srcDevId: string,
    srcParamId: string,
    dstDevId: string,
    dstParamId: string,
    invert: boolean,
  ): WasmResp {
    return this.execRaw({
      op: "add_route",
      src_dev_id: srcDevId,
      src_param_id: srcParamId,
      dst_dev_id: dstDevId,
      dst_param_id: dstParamId,
      invert,
    });
  }

  public feedInbound(devId: string, bytes: readonly number[]): WasmResp {
    return this.execRaw({ op: "feed_inbound", dev_id: devId, bytes });
  }

  public pollOutbound(nowMs: number): WasmResp {
    return this.execRaw({ op: "poll_outbound", now_ms: nowMs });
  }

  public parsePcap(bytes: Uint8Array): WasmResp {
    return this.execRaw({ op: "parse_pcap", bytes: Array.from(bytes) });
  }

  public analyzeCapture(
    quietFrames: readonly QuietFrameDto[],
    activeFrames: readonly (readonly number[])[],
  ): WasmResp {
    return this.execRaw({
      op: "analyze_capture",
      quiet_frames: quietFrames,
      active_frames: activeFrames,
    });
  }

  public inferSweep(payloads: readonly (readonly number[])[]): WasmResp {
    return this.execRaw({ op: "infer_causal", mode: "sweep", payloads });
  }

  public inferToggle(
    payloads: readonly (readonly number[])[],
    toggleStates: readonly boolean[],
  ): WasmResp {
    return this.execRaw({
      op: "infer_causal",
      mode: "toggle",
      payloads,
      toggle_states: toggleStates,
    });
  }

  public inferSnapshot(
    baseDump: readonly number[],
    tweakedDump: readonly number[],
    transforms: readonly StreamTransform[],
    endian: Endian,
  ): WasmResp {
    return this.execRaw({
      op: "infer_causal",
      mode: "snapshot",
      payloads: [],
      base_dump: baseDump,
      tweaked_dump: tweakedDump,
      transforms,
      endian,
    });
  }

  public exportSpec(args: {
    devId: string;
    devName: string;
    sampleFrame: readonly number[];
    payloadSpan: FrameSpan;
    integrity: IntegritySpec;
    paramId: string;
    inferred: InferredParamDto;
    minVal: number;
    maxVal: number;
  }): WasmResp {
    return this.execRaw({
      op: "export_spec",
      dev_id: args.devId,
      dev_name: args.devName,
      sample_frame: args.sampleFrame,
      payload_span: args.payloadSpan,
      integrity: args.integrity,
      param_id: args.paramId,
      inferred: args.inferred,
      min_val: args.minVal,
      max_val: args.maxVal,
    });
  }

  public removeRoute(idx: number): WasmResp {
    return this.execRaw({ op: "remove_route", idx });
  }

  public requestSnapshot(devId: string): WasmResp {
    return this.execRaw({ op: "request_snapshot", dev_id: devId });
  }

  public mergeLearnedParam(args: {
    existingToml: string | null;
    devId: string;
    devName: string;
    sampleFrame: readonly number[];
    payloadSpan: FrameSpan;
    integrity: IntegritySpec | null;
    paramId: string;
    paramLabel: string;
    paramGroup: string;
    scale: ScaleSpec;
    inferred: InferredParamDto;
    isSnapshot: boolean;
  }): WasmResp {
    return this.execRaw({
      op: "merge_learned_param",
      existing_toml: args.existingToml,
      dev_id: args.devId,
      dev_name: args.devName,
      sample_frame: args.sampleFrame,
      payload_span: args.payloadSpan,
      integrity: args.integrity,
      param_id: args.paramId,
      param_label: args.paramLabel,
      param_group: args.paramGroup,
      scale: args.scale,
      inferred: args.inferred,
      is_snapshot: args.isSnapshot,
    });
  }

  public learnTransactions(
    frames: readonly DirectedFrameDto[],
    annotations: UserAnnotations,
  ): WasmResp {
    return this.execRaw({
      op: "learn_transactions",
      frames,
      annotations,
    });
  }

  public inspectFrames(
    frames: readonly DirectedFrameDto[],
    annotations: UserAnnotations,
  ): WasmResp {
    return this.execRaw({
      op: "inspect_frames",
      frames,
      annotations,
    });
  }

  public dissectCapture(
    frames: readonly DirectedFrameDto[],
    annotations: UserAnnotations,
    findings: readonly LearnerFindingDto[],
  ): WasmResp {
    return this.execRaw({
      op: "dissect_capture",
      frames,
      annotations,
      findings,
    });
  }

  public synthesizeTxSpec(args: {
    existingToml: string | null;
    devId: string;
    devName: string;
    txId: string;
    txName: string;
    findings: readonly LearnerFindingDto[];
  }): WasmResp {
    return this.execRaw({
      op: "synthesize_tx_spec",
      existing_toml: args.existingToml,
      dev_id: args.devId,
      dev_name: args.devName,
      tx_id: args.txId,
      tx_name: args.txName,
      findings: args.findings,
    });
  }

  public planTransaction(args: {
    toml: string;
    txId: string;
    payload: readonly number[];
    recordedHostFrames: readonly (readonly number[])[];
  }): WasmResp {
    return this.execRaw({
      op: "plan_transaction",
      toml: args.toml,
      tx_id: args.txId,
      payload: args.payload,
      recorded_host_frames: args.recordedHostFrames,
    });
  }

  public txStart(args: {
    toml: string;
    txId: string;
    payload: readonly number[];
    mode: TxRunMode;
    nowMs: number;
  }): WasmResp {
    return this.execRaw({
      op: "tx_start",
      toml: args.toml,
      tx_id: args.txId,
      payload: args.payload,
      mode: args.mode,
      now_ms: args.nowMs,
    });
  }

  public txStep(nowMs: number): WasmResp {
    return this.execRaw({ op: "tx_step", now_ms: nowMs });
  }

  public txInbound(bytes: readonly number[], nowMs: number): WasmResp {
    return this.execRaw({ op: "tx_inbound", bytes, now_ms: nowMs });
  }

  public txPollTimeout(nowMs: number): WasmResp {
    return this.execRaw({ op: "tx_poll_timeout", now_ms: nowMs });
  }

  public txAbort(reason: string): WasmResp {
    return this.execRaw({ op: "tx_abort", reason });
  }

  public getState(): WasmResp {
    return this.execRaw({ op: "get_state" });
  }
}
