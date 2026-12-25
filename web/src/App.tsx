import type { ReactElement } from "react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { CapturePanel } from "./components/CapturePanel";
import { ConsoleAndRouter } from "./components/ConsoleAndRouter";
import { ActionBtn, FieldBox, SelectInput, TextInput } from "./components/FormPrimitives";
import { GuidePanel } from "./components/GuidePanel";
import { LearningWorkbench } from "./components/LearningWorkbench";
import { TransactionWorkbench } from "./components/TransactionWorkbench";
import { WasmClient } from "./engine/wasmClient";
import { BleMidiTransport } from "./transport/bleMidi";
import { BridgeWsClient } from "./transport/bridgeWs";
import type { OutTargetMode, ResolvedOutTarget } from "./transport/outRouter";
import { dispatchWireFrame, resolveOutTarget } from "./transport/outRouter";
import type { WebMidiPorts } from "./transport/webMidi";
import { WebMidiTransport } from "./transport/webMidi";
import type {
  BridgeServerEvt,
  CapturedLogEntry,
  CaptureFilterCfg,
  DevSnap,
  MidiPortListDto,
  MidiSpec,
  RouteRule,
  TxProgressSnap,
  TxRunMode,
  UsbpcapStateDto,
} from "./types/protocol";
import { getSpecDev } from "./types/protocol";
import {
  arrLen,
  deleteSpecFromStorage,
  errToText,
  hexToBytes,
  loadSavedSpecs,
  mapEntries,
  readRef,
  readUrlParam,
  saveSpecToStorage,
  startRoutingClock,
  u8Len,
  writeRef,
} from "./utils/platform";

const APP_VER = "0.3.4";
const DEFAULT_MAX_CAPTURE_FRAMES = 500_000;
const PRESERVE_HEAD_FRAMES = 64;

function parseOutMode(raw: string): OutTargetMode {
  if (raw === "webmidi" || raw === "ble" || raw === "bridge") {
    return raw;
  }
  return "auto";
}

function trimCaptureKeepingHead(
  items: readonly CapturedLogEntry[],
  maxFrames: number,
): readonly CapturedLogEntry[] {
  if (maxFrames <= 0 || arrLen(items) <= maxFrames) {
    return items;
  }
  const headCnt = Math.min(PRESERVE_HEAD_FRAMES, maxFrames);
  const tailCnt = maxFrames - headCnt;
  if (tailCnt <= 0) {
    return items.slice(0, headCnt);
  }
  return [...items.slice(0, headCnt), ...items.slice(arrLen(items) - tailCnt)];
}

function matchesPrefix(bytes: readonly number[], prefixHex: string): boolean {
  const clean = prefixHex.trim();
  if (clean === "") {
    return true;
  }
  try {
    const expected = hexToBytes(clean);
    if (arrLen(bytes) < u8Len(expected)) {
      return false;
    }
    for (let idx = 0; idx < u8Len(expected); idx += 1) {
      if (bytes[idx] !== expected[idx]) {
        return false;
      }
    }
    return true;
  } catch {
    return true;
  }
}

export function App(): ReactElement {
  const [wasm, setWasm] = useState<WasmClient | null>(null);
  const [savedSpecs, setSavedSpecs] = useState<Record<string, string>>(() => loadSavedSpecs());
  const [activeTab, setActiveTab] = useState<"capture" | "learn" | "console" | "guide">(() =>
    arrLen(mapEntries(loadSavedSpecs())) > 0 ? "console" : "capture",
  );
  const [learnMode, setLearnMode] = useState<"tx" | "param">("tx");
  const [showConn, setShowConn] = useState<boolean>(false);

  const [specs, setSpecs] = useState<readonly MidiSpec[]>([]);
  const [snaps, setSnaps] = useState<readonly DevSnap[]>([]);
  const [routes, setRoutes] = useState<readonly RouteRule[]>([]);
  const [pendingCnt, setPendingCnt] = useState<number>(0);
  const [tomlDraft, setTomlDraft] = useState<string>("");

  const [captureLog, setCaptureLog] = useState<readonly CapturedLogEntry[]>([]);
  const [maxCaptureFrames, setMaxCaptureFrames] = useState<number>(DEFAULT_MAX_CAPTURE_FRAMES);
  const [capturePhase, setCapturePhase] = useState<"idle" | "quiet" | "action">("idle");
  const [filterCfg, setFilterCfg] = useState<CaptureFilterCfg>({
    src_label: "",
    muted_srcs: [],
    dir: "all",
    msg_kind: "all",
    sysex_prefix: "",
    hide_realtime: true,
  });

  const [txSnap, setTxSnap] = useState<TxProgressSnap | null>(null);
  const [txStatusNote, setTxStatusNote] = useState<string>("");

  const [bridgeAddr, setBridgeAddr] = useState<string>(
    () => readUrlParam("bridge") || "127.0.0.1:17440",
  );
  const [bridgeToken, setBridgeToken] = useState<string>(() => readUrlParam("token"));
  const [connStatus, setConnStatus] = useState<string>("standalone");
  const [outMode, setOutMode] = useState<OutTargetMode>("auto");
  const [webPorts, setWebPorts] = useState<WebMidiPorts | null>(null);
  const [selDevIn, setSelDevIn] = useState<string>("");
  const [selDevOut, setSelDevOut] = useState<string>("");
  const [selCtrlIn, setSelCtrlIn] = useState<string>("");
  const [boundDevId, setBoundDevId] = useState<string>("");
  const [boundCtrlId, setBoundCtrlId] = useState<string>("");
  const [bridgePorts, setBridgePorts] = useState<MidiPortListDto | null>(null);
  const [usbpcapState, setUsbpcapState] = useState<UsbpcapStateDto | null>(null);
  const [brHwIn, setBrHwIn] = useState<string>("");
  const [brHwOut, setBrHwOut] = useState<string>("");
  const [brHostIn, setBrHostIn] = useState<string>("");
  const [brHostOut, setBrHostOut] = useState<string>("");

  const midiRef = useRef<WebMidiTransport>(new WebMidiTransport());
  const bleRef = useRef<BleMidiTransport>(new BleMidiTransport());
  const bridgeRef = useRef<BridgeWsClient>(new BridgeWsClient());
  const outModeRef = useRef<OutTargetMode>("auto");
  const phaseRef = useRef<"idle" | "quiet" | "action">("idle");
  const seqRef = useRef<number>(0);
  const maxFramesRef = useRef<number>(DEFAULT_MAX_CAPTURE_FRAMES);
  const pendingCaptureRef = useRef<CapturedLogEntry[]>([]);
  const flushTimerRef = useRef<number | null>(null);
  const wasmRef = useRef<WasmClient | null>(null);
  const selMidiPortsRef = useRef<{ devIn: string; devOut: string; ctrlIn: string }>({
    devIn: "",
    devOut: "",
    ctrlIn: "",
  });
  const boundIdsRef = useRef<{ devId: string; ctrlId: string }>({
    devId: "",
    ctrlId: "",
  });

  useEffect((): void => {
    writeRef(selMidiPortsRef, { devIn: selDevIn, devOut: selDevOut, ctrlIn: selCtrlIn });
  }, [selDevIn, selDevOut, selCtrlIn]);

  useEffect((): void => {
    writeRef(phaseRef, capturePhase);
  }, [capturePhase]);

  useEffect((): void => {
    writeRef(maxFramesRef, maxCaptureFrames);
  }, [maxCaptureFrames]);

  useEffect((): void => {
    writeRef(wasmRef, wasm);
  }, [wasm]);

  useEffect((): void => {
    writeRef(boundIdsRef, { devId: boundDevId, ctrlId: boundCtrlId });
  }, [boundDevId, boundCtrlId]);

  useEffect((): void => {
    writeRef(outModeRef, outMode);
  }, [outMode]);

  const getActiveOutTarget = useCallback((): ResolvedOutTarget => {
    return resolveOutTarget(readRef(outModeRef), {
      webmidiReady: readRef(midiRef).hasActiveOut(),
      bleReady: readRef(bleRef).isConnected(),
      bridgeReady: readRef(bridgeRef).isConnected(),
    });
  }, []);

  const sendWireFrame = useCallback((bytes: Uint8Array): void => {
    dispatchWireFrame(
      readRef(outModeRef),
      {
        webmidiReady: (): boolean => readRef(midiRef).hasActiveOut(),
        bleReady: (): boolean => readRef(bleRef).isConnected(),
        bridgeReady: (): boolean => readRef(bridgeRef).isConnected(),
        sendWebMidi: (payload): void => readRef(midiRef).send(payload),
        sendBle: (payload): void => readRef(bleRef).send(payload),
        sendBridge: (payload): void => readRef(bridgeRef).replayWire("HostToDev", payload),
      },
      bytes,
    );
  }, []);

  const handleTxResp = useCallback(
    (resp: ReturnType<WasmClient["txStep"]>): void => {
      if (resp.status === "tx_runner_evt") {
        setTxSnap(resp.snap);
        if (resp.detail !== "") {
          setTxStatusNote(resp.detail);
        }
        if (resp.send_bytes !== null) {
          sendWireFrame(new Uint8Array(resp.send_bytes));
        }
      } else if (resp.status === "err") {
        setTxStatusNote(`执行错误: ${resp.detail}`);
      }
    },
    [sendWireFrame],
  );

  const flushPendingCapture = useCallback((): void => {
    const queued = readRef(pendingCaptureRef);
    if (arrLen(queued) === 0) {
      return;
    }
    writeRef(pendingCaptureRef, []);
    const cap = readRef(maxFramesRef);
    setCaptureLog((prev) => trimCaptureKeepingHead([...prev, ...queued], cap));
  }, []);

  useEffect((): (() => void) => {
    return (): void => {
      const timerId = readRef(flushTimerRef);
      if (timerId !== null) {
        window.clearTimeout(timerId);
        writeRef(flushTimerRef, null);
      }
    };
  }, []);

  const recordInboundBytes = useCallback(
    (
      bytes: Uint8Array,
      sourceDevId: string,
      dir: "Host -> Dev" | "Dev -> Host",
      bus: number,
      devAddr: number,
      srcLabel: string,
    ): void => {
      const arr = Array.from(bytes);
      const phase = readRef(phaseRef);
      if (phase === "quiet" || phase === "action") {
        const nextSeq = readRef(seqRef) + 1;
        writeRef(seqRef, nextSeq);
        const entry: CapturedLogEntry = {
          seq: nextSeq,
          ts_ms: Date.now(),
          bus,
          dev_addr: devAddr,
          src_label: srcLabel,
          dir,
          phase,
          bytes: arr,
        };
        readRef(pendingCaptureRef).push(entry);
        if (readRef(flushTimerRef) === null) {
          const timerId = window.setTimeout((): void => {
            writeRef(flushTimerRef, null);
            flushPendingCapture();
          }, 40);
          writeRef(flushTimerRef, timerId);
        }
      }
      const client = readRef(wasmRef);
      if (client !== null) {
        if (dir === "Dev -> Host") {
          const txResp = client.txInbound(arr, Date.now());
          if (txResp.status === "tx_runner_evt" && txResp.evt_kind !== "none") {
            handleTxResp(txResp);
          }
        }
        if (sourceDevId !== "") {
          const resp = client.feedInbound(sourceDevId, arr);
          if (resp.status === "inbound") {
            const st = client.getState();
            if (st.status === "state") {
              setSnaps(st.devs);
              setPendingCnt(st.pending_cnt);
            }
          }
        }
      }
    },
    [handleTxResp, flushPendingCapture],
  );

  const connectBridge = useCallback(
    (addr: string, token: string): void => {
      readRef(bridgeRef).connect(addr, token, {
        onStatus: (status: string): void => {
          setConnStatus(status);
          if (status === "connected") {
            setShowConn(false);
          }
        },
        onEvt: (evt: BridgeServerEvt): void => {
          if (evt.type === "port_list") {
            setBridgePorts(evt);
          } else if (evt.type === "usbpcap_state") {
            setUsbpcapState(evt);
          } else if (evt.type === "state_snap") {
            setSnaps(evt.devs);
            setRoutes(evt.routes);
          } else if (evt.type === "err_evt") {
            setConnStatus(`bridge err: ${evt.detail}`);
          }
        },
        onBin: (evt): void => {
          const dirLabel = evt.dir === "HostToDev" ? "Host -> Dev" : "Dev -> Host";
          const srcLabel = evt.devAddr > 0 ? `USB ${evt.bus}:${evt.devAddr}` : "BridgeMIDI";
          recordInboundBytes(
            evt.bytes,
            readRef(boundIdsRef).devId,
            dirLabel,
            evt.bus,
            evt.devAddr,
            srcLabel,
          );
        },
      });
    },
    [recordInboundBytes],
  );

  useEffect((): (() => void) => {
    let active = true;
    void WasmClient.fromUrl("./adapter_wasm.wasm")
      .then((client): void => {
        if (!active) {
          return;
        }
        setWasm(client);
        const stored = mapEntries(loadSavedSpecs());
        const loadedSpecs: MidiSpec[] = [];
        for (const [, toml] of stored) {
          const res = client.loadSpec(toml);
          if (res.status === "spec_loaded") {
            loadedSpecs.push(res.spec);
            setSnaps(res.devs);
            setRoutes(res.routes);
          }
        }
        setSpecs(loadedSpecs);
        const firstSpec = loadedSpecs[0];
        if (firstSpec !== undefined) {
          setBoundDevId(getSpecDev(firstSpec).id);
          const firstToml = stored[0]?.[1];
          if (firstToml !== undefined) {
            setTomlDraft(firstToml);
          }
        }
        const urlBridge = readUrlParam("bridge");
        const urlToken = readUrlParam("token");
        if (urlBridge !== "" && urlToken !== "") {
          connectBridge(urlBridge, urlToken);
        }
      })
      .catch((err: unknown): void => {
        setConnStatus(`wasm err: ${errToText(err)}`);
      });
    return (): void => {
      active = false;
      readRef(bridgeRef).disconnect();
    };
  }, [connectBridge]);

  useEffect((): (() => void) | undefined => {
    if (wasm === null) {
      return undefined;
    }
    return startRoutingClock(4, (nowMs): void => {
      const resp = wasm.pollOutbound(nowMs);
      if (resp.status === "outbound") {
        setPendingCnt(resp.pending_cnt);
        for (const frame of resp.frames) {
          const rawBytes = new Uint8Array(frame.bytes);
          const target = getActiveOutTarget();
          if (target === "webmidi") {
            readRef(midiRef).send(rawBytes);
          } else if (target === "ble") {
            readRef(bleRef).send(rawBytes);
          }
        }
      }
      const toResp = wasm.txPollTimeout(nowMs);
      if (toResp.status === "tx_runner_evt" && toResp.evt_kind !== "none") {
        handleTxResp(toResp);
      }
    });
  }, [wasm, handleTxResp, getActiveOutTarget]);

  const applyWebMidiBind = useCallback(
    (inId: string, outId: string, ctrlId: string): void => {
      try {
        readRef(midiRef).bindPorts(
          inId,
          outId,
          ctrlId,
          (bytes): void =>
            recordInboundBytes(bytes, readRef(boundIdsRef).devId, "Dev -> Host", 0, 0, "WebMIDI"),
          (bytes): void =>
            recordInboundBytes(bytes, readRef(boundIdsRef).ctrlId, "Host -> Dev", 0, 0, "WebCtrl"),
        );
      } catch (err) {
        setConnStatus(`webmidi bind err: ${errToText(err)}`);
      }
    },
    [recordInboundBytes],
  );

  const pickHwPort = (
    list: readonly { id: string; name: string }[],
  ): { id: string; name: string } | undefined => {
    return (
      list.find((p) => !p.name.includes("Microsoft GS") && !p.name.includes("Midi Through")) ??
      list[0]
    );
  };

  const handleConnectWebMidi = async (): Promise<void> => {
    try {
      const ports = await readRef(midiRef).connect((updated): void => {
        setWebPorts(updated);
        const currSel = readRef(selMidiPortsRef);
        const inLost = currSel.devIn !== "" && !updated.inputs.some((p) => p.id === currSel.devIn);
        const outLost =
          currSel.devOut !== "" && !updated.outputs.some((p) => p.id === currSel.devOut);
        if (inLost || outLost) {
          const nextIn = inLost ? (pickHwPort(updated.inputs)?.id ?? "") : currSel.devIn;
          const nextOut = outLost ? (pickHwPort(updated.outputs)?.id ?? "") : currSel.devOut;
          setSelDevIn(nextIn);
          setSelDevOut(nextOut);
          applyWebMidiBind(nextIn, nextOut, currSel.ctrlIn);
          const nextName =
            updated.inputs.find((p) => p.id === nextIn)?.name ??
            updated.outputs.find((p) => p.id === nextOut)?.name ??
            "待重新枚举";
          setConnStatus(`webmidi 已自动跟随重连: ${nextName}`);
        }
      });
      setWebPorts(ports);
      const firstIn = pickHwPort(ports.inputs)?.id ?? "";
      const firstOut = pickHwPort(ports.outputs)?.id ?? "";
      setSelDevIn(firstIn);
      setSelDevOut(firstOut);
      applyWebMidiBind(firstIn, firstOut, selCtrlIn);
      setConnStatus(`webmidi (${arrLen(ports.inputs)} in / ${arrLen(ports.outputs)} out)`);
      setShowConn(true);
    } catch (err) {
      setConnStatus(`webmidi err: ${errToText(err)}`);
    }
  };

  const handleConnectBleMidi = async (): Promise<void> => {
    try {
      await readRef(bleRef).connect((bytes): void => {
        recordInboundBytes(bytes, readRef(boundIdsRef).devId, "Dev -> Host", 0, 0, "BLE-MIDI");
      });
      setConnStatus("ble-midi connected");
    } catch (err) {
      setConnStatus(`ble-midi err: ${errToText(err)}`);
    }
  };

  const handleLoadToml = (toml: string): void => {
    if (wasm === null) {
      return;
    }
    const resp = wasm.loadSpec(toml);
    if (resp.status === "spec_loaded") {
      const loadedId = getSpecDev(resp.spec).id;
      setSpecs((prev) => [...prev.filter((item) => getSpecDev(item).id !== loadedId), resp.spec]);
      setSnaps(resp.devs);
      setRoutes(resp.routes);
      setBoundDevId(loadedId);
    }
    if (connStatus === "connected") {
      readRef(bridgeRef).sendCmd({ type: "load_spec", toml });
    }
  };

  const handleSaveAndOpenConsole = (devId: string, toml: string): void => {
    setSavedSpecs(saveSpecToStorage(devId, toml));
    setTomlDraft(toml);
    handleLoadToml(toml);
    setActiveTab("console");
  };

  const handleParamChange = (devId: string, paramId: string, rawVal: number): void => {
    if (wasm === null) {
      return;
    }
    const resp = wasm.setParam(devId, paramId, rawVal);
    if (resp.status === "state") {
      setSnaps(resp.devs);
      setPendingCnt(resp.pending_cnt);
    }
    if (connStatus === "connected" && getActiveOutTarget() === "bridge") {
      readRef(bridgeRef).sendCmd({
        type: "set_param",
        dev_id: devId,
        param_id: paramId,
        raw_val: rawVal,
      });
    }
  };

  const handleAddRoute = (rule: RouteRule): void => {
    if (wasm === null) {
      return;
    }
    const resp = wasm.addRoute(
      rule.src_dev_id,
      rule.src_param_id,
      rule.dst_dev_id,
      rule.dst_param_id,
      rule.invert,
    );
    if (resp.status === "state") {
      setRoutes(resp.routes);
    }
    if (connStatus === "connected" && getActiveOutTarget() === "bridge") {
      readRef(bridgeRef).sendCmd({ type: "add_route", ...rule });
    }
  };

  const handleRemoveRoute = (idx: number): void => {
    if (wasm === null) {
      return;
    }
    const resp = wasm.removeRoute(idx);
    if (resp.status === "state") {
      setRoutes(resp.routes);
    }
    if (connStatus === "connected" && getActiveOutTarget() === "bridge") {
      readRef(bridgeRef).removeRoute(idx);
    }
  };

  const handleRequestSnapshot = (devId: string): void => {
    if (wasm === null) {
      return;
    }
    const resp = wasm.requestSnapshot(devId);
    if (resp.status === "outbound") {
      for (const frame of resp.frames) {
        sendWireFrame(new Uint8Array(frame.bytes));
      }
    }
  };

  const handleStartQuiet = (): void => {
    setCaptureLog((prev) => prev.filter((item) => item.phase !== "quiet"));
    setCapturePhase("quiet");
    window.setTimeout((): void => {
      setCapturePhase((curr) => (curr === "quiet" ? "idle" : curr));
    }, 3000);
  };

  const handleStartTx = (
    toml: string,
    txId: string,
    payload: readonly number[],
    mode: TxRunMode,
  ): void => {
    if (wasm === null) {
      return;
    }
    handleTxResp(wasm.txStart({ toml, txId, payload, mode, nowMs: Date.now() }));
  };

  const handleStepTx = (): void => {
    if (wasm === null) {
      return;
    }
    handleTxResp(wasm.txStep(Date.now()));
  };

  const handleAbortTx = (): void => {
    if (wasm === null) {
      return;
    }
    handleTxResp(wasm.txAbort("用户手动中止"));
  };

  const filteredCaptureLog = useMemo((): readonly CapturedLogEntry[] => {
    return captureLog.filter((item) => {
      if (filterCfg.hide_realtime && arrLen(item.bytes) === 1 && (item.bytes[0] ?? 0) >= 0xf8) {
        return false;
      }
      if (filterCfg.src_label !== "" && item.src_label !== filterCfg.src_label) {
        return false;
      }
      if (filterCfg.muted_srcs.includes(item.src_label)) {
        return false;
      }
      if (filterCfg.dir === "h2d" && item.dir !== "Host -> Dev") {
        return false;
      }
      if (filterCfg.dir === "d2h" && item.dir !== "Dev -> Host") {
        return false;
      }
      if (filterCfg.msg_kind === "sysex" && item.bytes[0] !== 0xf0) {
        return false;
      }
      if (filterCfg.msg_kind === "channel" && item.bytes[0] === 0xf0) {
        return false;
      }
      if (
        filterCfg.sysex_prefix.trim() !== "" &&
        !matchesPrefix(item.bytes, filterCfg.sysex_prefix)
      ) {
        return false;
      }
      return true;
    });
  }, [captureLog, filterCfg]);

  const specIdOpts = specs.map((spec) => {
    const id = getSpecDev(spec).id;
    return { val: id, label: id };
  });

  const connLabel =
    connStatus === "connected"
      ? `本地桥接已连接${usbpcapState !== null ? ` (bridge v${usbpcapState.bridge_ver})` : ""}`
      : connStatus === "standalone"
        ? "纯网页模式"
        : connStatus;

  return (
    <div className="app-shell">
      <header className="top-bar">
        <div className="brand-box">
          <h1>midi_adapter</h1>
          <span className="ver-pill">v{APP_VER}</span>
          <span className={connStatus === "connected" ? "conn-pill live" : "conn-pill"}>
            {connLabel}
          </span>
        </div>

        <nav className="step-tabs">
          <ActionBtn
            className={activeTab === "capture" ? "btn btn-primary" : "btn btn-secondary"}
            label="1. 抓包与过滤"
            title="连接设备, USB 旁路抓包, 按设备过滤"
            onClick={(): void => setActiveTab("capture")}
          />
          <ActionBtn
            className={activeTab === "learn" ? "btn btn-primary" : "btn btn-secondary"}
            label="2. 协议学习"
            title="标注字段并运行学习器生成 .midispec.toml"
            onClick={(): void => setActiveTab("learn")}
          />
          <ActionBtn
            className={activeTab === "console" ? "btn btn-primary" : "btn btn-secondary"}
            label="3. 控制与回放"
            title="加载配置, 控制参数, Dry-Run/单步/连续安全执行"
            onClick={(): void => setActiveTab("console")}
          />
        </nav>

        <div className="row-gap">
          <ActionBtn
            className={showConn ? "btn btn-accent" : "btn btn-secondary"}
            label="连接设置"
            title="展开或收起 WebMIDI 与本地桥接设置"
            onClick={(): void => setShowConn(!showConn)}
          />
          <ActionBtn
            className={activeTab === "guide" ? "btn btn-primary" : "btn btn-secondary"}
            label="? 使用指引"
            title="查看 3 步快速上手说明"
            onClick={(): void => setActiveTab("guide")}
          />
        </div>
      </header>

      {showConn && (
        <section className="conn-drawer">
          <div className="form-grid">
            <FieldBox label="本地桥接地址 (WebSocket)">
              <TextInput
                currVal={bridgeAddr}
                placeholder="127.0.0.1:17440"
                onValChange={setBridgeAddr}
              />
            </FieldBox>
            <FieldBox label="桥接认证 Token">
              <TextInput
                currVal={bridgeToken}
                placeholder="从终端打印的 URL 自动填入"
                onValChange={setBridgeToken}
              />
            </FieldBox>
            <FieldBox label="输出通道策略 (防双发)">
              <SelectInput
                currVal={outMode}
                opts={[
                  { val: "auto", label: "自动单路 (WebMIDI > BLE > 桥接)" },
                  { val: "webmidi", label: "仅 WebMIDI" },
                  { val: "ble", label: "仅 BLE-MIDI" },
                  { val: "bridge", label: "仅 本地桥接" },
                ]}
                onValChange={(val): void => setOutMode(parseOutMode(val))}
              />
            </FieldBox>
          </div>
          <div className="row-gap top-gap">
            <ActionBtn
              className="btn btn-accent"
              label="连接本地桥接"
              title="连接本地 adapter_bridge 守护进程"
              onClick={(): void => connectBridge(bridgeAddr, bridgeToken)}
            />
            <ActionBtn
              className="btn btn-secondary"
              label="连接 WebMIDI"
              title="开启浏览器 WebMIDI (SysEx)"
              onClick={(): void => void handleConnectWebMidi()}
            />
            <ActionBtn
              className="btn btn-secondary"
              label="连接 BLE-MIDI"
              title="连接蓝牙低功耗 MIDI"
              onClick={(): void => void handleConnectBleMidi()}
            />
          </div>

          {webPorts !== null && (
            <div className="form-grid top-gap">
              <FieldBox label="WebMIDI 硬件输入 (Dev In)">
                <SelectInput
                  currVal={selDevIn}
                  opts={[
                    { val: "", label: "未选择" },
                    ...webPorts.inputs.map((p) => ({ val: p.id, label: p.name })),
                  ]}
                  onValChange={(val): void => {
                    setSelDevIn(val);
                    applyWebMidiBind(val, selDevOut, selCtrlIn);
                  }}
                />
              </FieldBox>
              <FieldBox label="WebMIDI 硬件输出 (Dev Out)">
                <SelectInput
                  currVal={selDevOut}
                  opts={[
                    { val: "", label: "未选择" },
                    ...webPorts.outputs.map((p) => ({ val: p.id, label: p.name })),
                  ]}
                  onValChange={(val): void => {
                    setSelDevOut(val);
                    applyWebMidiBind(selDevIn, val, selCtrlIn);
                  }}
                />
              </FieldBox>
              <FieldBox label="外接控制器输入 (可选)">
                <SelectInput
                  currVal={selCtrlIn}
                  opts={[
                    { val: "", label: "未选择" },
                    ...webPorts.inputs.map((p) => ({ val: p.id, label: p.name })),
                  ]}
                  onValChange={(val): void => {
                    setSelCtrlIn(val);
                    applyWebMidiBind(selDevIn, selDevOut, val);
                  }}
                />
              </FieldBox>
              {arrLen(specIdOpts) > 0 && (
                <>
                  <FieldBox label="绑定设备规格">
                    <SelectInput
                      currVal={boundDevId}
                      opts={specIdOpts}
                      onValChange={setBoundDevId}
                    />
                  </FieldBox>
                  <FieldBox label="绑定控制器规格">
                    <SelectInput
                      currVal={boundCtrlId}
                      opts={specIdOpts}
                      onValChange={setBoundCtrlId}
                    />
                  </FieldBox>
                </>
              )}
            </div>
          )}

          {bridgePorts !== null && (
            <div className="top-gap">
              <p className="muted">
                桥接 MIDI 端口状态: {bridgePorts.active_desc} (提示: 用 USB 旁路偷听官方软件时请保持
                unconnected)
              </p>
              <div className="form-grid top-gap">
                <FieldBox label="硬件 MIDI 输入 (HW In)">
                  <SelectInput
                    currVal={brHwIn}
                    opts={[
                      { val: "", label: "未选择" },
                      ...bridgePorts.inputs.map((name) => ({ val: name, label: name })),
                    ]}
                    onValChange={setBrHwIn}
                  />
                </FieldBox>
                <FieldBox label="硬件 MIDI 输出 (HW Out)">
                  <SelectInput
                    currVal={brHwOut}
                    opts={[
                      { val: "", label: "未选择" },
                      ...bridgePorts.outputs.map((name) => ({ val: name, label: name })),
                    ]}
                    onValChange={setBrHwOut}
                  />
                </FieldBox>
                <FieldBox label="loopMIDI 上位机输入 (可选)">
                  <SelectInput
                    currVal={brHostIn}
                    opts={[
                      { val: "", label: "未选择" },
                      ...bridgePorts.inputs.map((name) => ({ val: name, label: name })),
                    ]}
                    onValChange={setBrHostIn}
                  />
                </FieldBox>
                <FieldBox label="loopMIDI 上位机输出 (可选)">
                  <SelectInput
                    currVal={brHostOut}
                    opts={[
                      { val: "", label: "未选择" },
                      ...bridgePorts.outputs.map((name) => ({ val: name, label: name })),
                    ]}
                    onValChange={setBrHostOut}
                  />
                </FieldBox>
              </div>
              <div className="row-gap top-gap">
                <ActionBtn
                  className="btn btn-primary"
                  label="绑定桥接 MIDI 端口"
                  title="仅在回放/日常控制或 loopMIDI 转发时绑定"
                  onClick={(): void =>
                    readRef(bridgeRef).connectPorts({
                      hw_in: brHwIn === "" ? null : brHwIn,
                      hw_out: brHwOut === "" ? null : brHwOut,
                      host_in: brHostIn === "" ? null : brHostIn,
                      host_out: brHostOut === "" ? null : brHostOut,
                    })
                  }
                />
                <ActionBtn
                  className="btn btn-danger"
                  label="断开桥接 MIDI 占用"
                  title="释放独占端口供官方上位机使用"
                  onClick={(): void => readRef(bridgeRef).disconnectPorts()}
                />
                <ActionBtn
                  className="btn btn-secondary"
                  label="刷新端口列表"
                  title="重新枚举系统 MIDI 端口"
                  onClick={(): void => readRef(bridgeRef).listPorts()}
                />
              </div>
            </div>
          )}
        </section>
      )}

      <main className="main-area">
        {wasm === null ? (
          <div className="card">正在加载本地 Rust/WASM 核心引擎 (adapter_wasm.wasm)...</div>
        ) : activeTab === "capture" ? (
          <CapturePanel
            wasm={wasm}
            bridgeConnected={connStatus === "connected"}
            bridgePorts={bridgePorts}
            usbpcapState={usbpcapState}
            captureLog={captureLog}
            filteredLog={filteredCaptureLog}
            maxCaptureFrames={maxCaptureFrames}
            onMaxCaptureFramesChange={(nextCap): void => {
              setMaxCaptureFrames(nextCap);
              setCaptureLog((prev) => trimCaptureKeepingHead(prev, nextCap));
            }}
            capturePhase={capturePhase}
            filterCfg={filterCfg}
            onFilterChange={setFilterCfg}
            onStartQuiet={handleStartQuiet}
            onToggleAction={(): void => {
              flushPendingCapture();
              setCapturePhase((prev) => (prev === "action" ? "idle" : "action"));
            }}
            onClearCapture={(): void => {
              writeRef(pendingCaptureRef, []);
              setCaptureLog([]);
              writeRef(seqRef, 0);
              setCapturePhase("idle");
            }}
            onImportLog={(entries): void => {
              writeRef(pendingCaptureRef, []);
              const needed = arrLen(entries);
              if (maxCaptureFrames > 0 && needed > maxCaptureFrames) {
                setMaxCaptureFrames(0);
                setCaptureLog(entries);
              } else {
                setCaptureLog(trimCaptureKeepingHead(entries, maxCaptureFrames));
              }
              writeRef(seqRef, needed);
              setCapturePhase("idle");
            }}
            onConnectWebMidi={(): void => void handleConnectWebMidi()}
            onConnectBleMidi={(): void => void handleConnectBleMidi()}
            onDisconnectBridgePorts={(): void => readRef(bridgeRef).disconnectPorts()}
            onRefreshUsbpcap={(): void => readRef(bridgeRef).listUsbpcap()}
            onStartUsbpcap={(args): void => {
              setCapturePhase("action");
              readRef(bridgeRef).startUsbpcap(args);
            }}
            onStopUsbpcap={(): void => {
              flushPendingCapture();
              readRef(bridgeRef).stopUsbpcap();
              setCapturePhase("idle");
            }}
            onReplayWire={sendWireFrame}
            onGoLearnTx={(): void => {
              setLearnMode("tx");
              setActiveTab("learn");
            }}
            onGoLearnParam={(): void => {
              setLearnMode("param");
              setActiveTab("learn");
            }}
          />
        ) : activeTab === "learn" ? (
          <div className="panel-grid">
            {learnMode === "tx" ? (
              <>
                <TransactionWorkbench
                  wasm={wasm}
                  captureLog={filteredCaptureLog}
                  specs={specs}
                  onReplayWire={sendWireFrame}
                  onSaveAndOpenConsole={handleSaveAndOpenConsole}
                />
                <div className="next-step-bar">
                  <ActionBtn
                    className="btn btn-secondary btn-xs"
                    label="扩展: 切换到旋钮 / 开关 / 快照参数学习 ->"
                    title="用于生成滑块与开关控制台"
                    onClick={(): void => setLearnMode("param")}
                  />
                </div>
              </>
            ) : (
              <>
                <div className="row-gap">
                  <ActionBtn
                    className="btn btn-secondary btn-xs"
                    label="<- 返回协议工作台 (固件升级 / 多步事务)"
                    title="回到三栏协议学习工作台"
                    onClick={(): void => setLearnMode("tx")}
                  />
                </div>
                <LearningWorkbench
                  wasm={wasm}
                  captureLog={filteredCaptureLog}
                  onReplayWire={sendWireFrame}
                  onSaveAndOpenConsole={handleSaveAndOpenConsole}
                />
              </>
            )}
          </div>
        ) : activeTab === "guide" ? (
          <GuidePanel
            onGoCapture={(): void => setActiveTab("capture")}
            onGoLearn={(): void => setActiveTab("learn")}
            onGoConsole={(): void => setActiveTab("console")}
          />
        ) : (
          <ConsoleAndRouter
            wasm={wasm}
            specs={specs}
            snaps={snaps}
            routes={routes}
            savedSpecs={savedSpecs}
            pendingCnt={pendingCnt}
            tomlDraft={tomlDraft}
            captureLog={filteredCaptureLog}
            txSnap={txSnap}
            txStatusNote={txStatusNote}
            onTomlDraftChange={setTomlDraft}
            onLoadToml={handleLoadToml}
            onSaveSpec={(devId, toml): void => setSavedSpecs(saveSpecToStorage(devId, toml))}
            onDeleteSavedSpec={(devId): void => setSavedSpecs(deleteSpecFromStorage(devId))}
            onRequestSnapshot={handleRequestSnapshot}
            onParamChange={handleParamChange}
            onAddRoute={handleAddRoute}
            onRemoveRoute={handleRemoveRoute}
            onStartTx={handleStartTx}
            onStepTx={handleStepTx}
            onAbortTx={handleAbortTx}
            onGoCapture={(): void => setActiveTab("capture")}
          />
        )}
      </main>
    </div>
  );
}
