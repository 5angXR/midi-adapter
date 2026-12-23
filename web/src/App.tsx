import type { ReactElement } from "react";
import { useCallback, useEffect, useRef, useState } from "react";

import { ConsoleAndRouter } from "./components/ConsoleAndRouter";
import { ActionBtn, SelectInput, TextInput } from "./components/FormPrimitives";
import { GuidePanel } from "./components/GuidePanel";
import { LearningWorkbench } from "./components/LearningWorkbench";
import { TransactionWorkbench } from "./components/TransactionWorkbench";
import { WasmClient } from "./engine/wasmClient";
import { DEMO_AMP_SPEC_TOML, DEMO_PEDAL_SPEC_TOML } from "./presets/demoSpec";
import { BleMidiTransport } from "./transport/bleMidi";
import { BridgeWsClient } from "./transport/bridgeWs";
import type { WebMidiPorts } from "./transport/webMidi";
import { WebMidiTransport } from "./transport/webMidi";
import type {
  BridgeServerEvt,
  CapturedLogEntry,
  DevSnap,
  MidiPortListDto,
  MidiSpec,
  RouteRule,
  TxProgressSnap,
  TxRunMode,
} from "./types/protocol";
import { getSpecDev } from "./types/protocol";
import {
  arrLen,
  deleteSpecFromStorage,
  errToText,
  loadSavedSpecs,
  mapEntries,
  readRef,
  readUrlParam,
  saveSpecToStorage,
  startRoutingClock,
  writeRef,
} from "./utils/platform";

export function App(): ReactElement {
  const [wasm, setWasm] = useState<WasmClient | null>(null);
  const [activeView, setActiveView] = useState<"learn" | "tx" | "console" | "guide">("console");
  const [specs, setSpecs] = useState<readonly MidiSpec[]>([]);
  const [snaps, setSnaps] = useState<readonly DevSnap[]>([]);
  const [routes, setRoutes] = useState<readonly RouteRule[]>([]);
  const [savedSpecs, setSavedSpecs] = useState<Record<string, string>>(() => loadSavedSpecs());
  const [pendingCnt, setPendingCnt] = useState<number>(0);
  const [tomlDraft, setTomlDraft] = useState<string>(DEMO_AMP_SPEC_TOML);
  const [captureLog, setCaptureLog] = useState<readonly CapturedLogEntry[]>([]);
  const [capturePhase, setCapturePhase] = useState<"idle" | "quiet" | "action">("idle");
  const [txSnap, setTxSnap] = useState<TxProgressSnap | null>(null);
  const [txStatusNote, setTxStatusNote] = useState<string>("");
  const [bridgeAddr, setBridgeAddr] = useState<string>(
    () => readUrlParam("bridge") || "127.0.0.1:17440",
  );
  const [bridgeToken, setBridgeToken] = useState<string>(() => readUrlParam("token"));
  const [connStatus, setConnStatus] = useState<string>("standalone");
  const [webPorts, setWebPorts] = useState<WebMidiPorts | null>(null);
  const [selDevIn, setSelDevIn] = useState<string>("");
  const [selDevOut, setSelDevOut] = useState<string>("");
  const [selCtrlIn, setSelCtrlIn] = useState<string>("");
  const [boundDevId, setBoundDevId] = useState<string>("generic-amp-v1");
  const [boundCtrlId, setBoundCtrlId] = useState<string>("foot-pedal-v1");
  const [bridgePorts, setBridgePorts] = useState<MidiPortListDto | null>(null);
  const [brHwIn, setBrHwIn] = useState<string>("");
  const [brHwOut, setBrHwOut] = useState<string>("");
  const [brHostIn, setBrHostIn] = useState<string>("");
  const [brHostOut, setBrHostOut] = useState<string>("");

  const midiRef = useRef<WebMidiTransport>(new WebMidiTransport());
  const bleRef = useRef<BleMidiTransport>(new BleMidiTransport());
  const bridgeRef = useRef<BridgeWsClient>(new BridgeWsClient());
  const phaseRef = useRef<"idle" | "quiet" | "action">("idle");
  const seqRef = useRef<number>(0);
  const wasmRef = useRef<WasmClient | null>(null);
  const boundIdsRef = useRef<{ devId: string; ctrlId: string }>({
    devId: "generic-amp-v1",
    ctrlId: "foot-pedal-v1",
  });

  useEffect((): void => {
    writeRef(phaseRef, capturePhase);
  }, [capturePhase]);

  useEffect((): void => {
    writeRef(wasmRef, wasm);
  }, [wasm]);

  useEffect((): void => {
    writeRef(boundIdsRef, { devId: boundDevId, ctrlId: boundCtrlId });
  }, [boundDevId, boundCtrlId]);

  const sendWireFrame = useCallback((bytes: Uint8Array): void => {
    readRef(midiRef).send(bytes);
    readRef(bleRef).send(bytes);
    if (readRef(bridgeRef).isConnected()) {
      readRef(bridgeRef).replayWire("HostToDev", bytes);
    }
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
        setTxStatusNote(`Runner error: ${resp.detail}`);
      }
    },
    [sendWireFrame],
  );

  const recordInboundBytes = useCallback(
    (bytes: Uint8Array, sourceDevId: string, dir: "Host -> Dev" | "Dev -> Host"): void => {
      const arr = Array.from(bytes);
      const phase = readRef(phaseRef);
      if (phase === "quiet" || phase === "action") {
        const nextSeq = readRef(seqRef) + 1;
        writeRef(seqRef, nextSeq);
        const entry: CapturedLogEntry = {
          seq: nextSeq,
          ts_ms: Date.now(),
          dir,
          phase,
          bytes: arr,
        };
        setCaptureLog((prev) => [...prev.slice(-65535), entry]);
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
    [handleTxResp],
  );

  const connectBridge = useCallback(
    (addr: string, token: string): void => {
      readRef(bridgeRef).connect(addr, token, {
        onStatus: setConnStatus,
        onEvt: (evt: BridgeServerEvt): void => {
          if (evt.type === "port_list") {
            setBridgePorts(evt);
          } else if (evt.type === "state_snap") {
            setSnaps(evt.devs);
            setRoutes(evt.routes);
          } else if (evt.type === "err_evt") {
            setConnStatus(`bridge err: ${evt.detail}`);
          }
        },
        onBin: (evt): void => {
          const dirLabel = evt.dir === "HostToDev" ? "Host -> Dev" : "Dev -> Host";
          recordInboundBytes(evt.bytes, readRef(boundIdsRef).devId, dirLabel);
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
        const initTomls =
          arrLen(stored) > 0
            ? stored.map(([, toml]) => toml)
            : [DEMO_AMP_SPEC_TOML, DEMO_PEDAL_SPEC_TOML];
        const loadedSpecs: MidiSpec[] = [];
        for (const toml of initTomls) {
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
          readRef(midiRef).send(rawBytes);
          readRef(bleRef).send(rawBytes);
        }
      }
      const toResp = wasm.txPollTimeout(nowMs);
      if (toResp.status === "tx_runner_evt" && toResp.evt_kind !== "none") {
        handleTxResp(toResp);
      }
    });
  }, [wasm, handleTxResp]);

  const applyWebMidiBind = useCallback(
    (inId: string, outId: string, ctrlId: string): void => {
      try {
        readRef(midiRef).bindPorts(
          inId,
          outId,
          ctrlId,
          (bytes): void => recordInboundBytes(bytes, readRef(boundIdsRef).devId, "Dev -> Host"),
          (bytes): void => recordInboundBytes(bytes, readRef(boundIdsRef).ctrlId, "Host -> Dev"),
        );
      } catch (err) {
        setConnStatus(`webmidi bind err: ${errToText(err)}`);
      }
    },
    [recordInboundBytes],
  );

  const handleConnectWebMidi = async (): Promise<void> => {
    try {
      const ports = await readRef(midiRef).connect((updated): void => {
        setWebPorts(updated);
      });
      setWebPorts(ports);
      const firstIn = ports.inputs[0]?.id ?? "";
      const firstOut = ports.outputs[0]?.id ?? "";
      setSelDevIn(firstIn);
      setSelDevOut(firstOut);
      applyWebMidiBind(firstIn, firstOut, selCtrlIn);
      setConnStatus(`webmidi (${arrLen(ports.inputs)} in / ${arrLen(ports.outputs)} out)`);
    } catch (err) {
      setConnStatus(`webmidi err: ${errToText(err)}`);
    }
  };

  const handleConnectBleMidi = async (): Promise<void> => {
    try {
      await readRef(bleRef).connect((bytes): void => {
        recordInboundBytes(bytes, readRef(boundIdsRef).devId, "Dev -> Host");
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

  const handleParamChange = (devId: string, paramId: string, rawVal: number): void => {
    if (wasm === null) {
      return;
    }
    const resp = wasm.setParam(devId, paramId, rawVal);
    if (resp.status === "state") {
      setSnaps(resp.devs);
      setPendingCnt(resp.pending_cnt);
    }
    if (connStatus === "connected") {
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
    if (connStatus === "connected") {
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
    if (connStatus === "connected") {
      readRef(bridgeRef).removeRoute(idx);
    }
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
    handleTxResp(wasm.txAbort("Aborted by user"));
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

  const specIdOpts = specs.map((spec) => {
    const id = getSpecDev(spec).id;
    return { val: id, label: id };
  });

  return (
    <div className="app-shell">
      <header className="top-bar">
        <div>
          <h1>midi_adapter</h1>
          <span className="muted">Mode: {connStatus}</span>
        </div>
        <div className="row-gap">
          <ActionBtn
            className={activeView === "console" ? "btn btn-primary" : "btn btn-secondary"}
            label="Console & Router"
            title="Switch to console and routing view"
            onClick={(): void => setActiveView("console")}
          />
          <ActionBtn
            className={activeView === "learn" ? "btn btn-primary" : "btn btn-secondary"}
            label="Protocol Learning"
            title="Switch to guided protocol learning view"
            onClick={(): void => setActiveView("learn")}
          />
          <ActionBtn
            className={activeView === "tx" ? "btn btn-primary" : "btn btn-secondary"}
            label="Transactions & FW"
            title="Byte annotator, registered transaction/chunk learners, and safe Transaction Runner"
            onClick={(): void => setActiveView("tx")}
          />
          <ActionBtn
            className={activeView === "guide" ? "btn btn-primary" : "btn btn-secondary"}
            label="Guide"
            title="Open built-in quick start guide"
            onClick={(): void => setActiveView("guide")}
          />
          <ActionBtn
            className="btn btn-secondary"
            label="WebMIDI"
            title="Enable browser WebMIDI ports"
            onClick={(): void => void handleConnectWebMidi()}
          />
          <ActionBtn
            className="btn btn-secondary"
            label="BLE-MIDI"
            title="Connect Bluetooth LE MIDI device"
            onClick={(): void => void handleConnectBleMidi()}
          />
          <TextInput
            currVal={bridgeAddr}
            placeholder="127.0.0.1:17440"
            onValChange={setBridgeAddr}
          />
          <TextInput
            currVal={bridgeToken}
            placeholder="bridge token"
            onValChange={setBridgeToken}
          />
          <ActionBtn
            className="btn btn-accent"
            label="Connect Bridge"
            title="Connect local adapter_bridge daemon"
            onClick={(): void => connectBridge(bridgeAddr, bridgeToken)}
          />
        </div>
      </header>

      {webPorts !== null && (
        <div className="sub-bar">
          <span className="muted">WebMIDI Ports:</span>
          <SelectInput
            currVal={selDevIn}
            opts={[
              { val: "", label: "Dev In (none)" },
              ...webPorts.inputs.map((p) => ({ val: p.id, label: `In: ${p.name}` })),
            ]}
            onValChange={(val): void => {
              setSelDevIn(val);
              applyWebMidiBind(val, selDevOut, selCtrlIn);
            }}
          />
          <SelectInput
            currVal={selDevOut}
            opts={[
              { val: "", label: "Dev Out (none)" },
              ...webPorts.outputs.map((p) => ({ val: p.id, label: `Out: ${p.name}` })),
            ]}
            onValChange={(val): void => {
              setSelDevOut(val);
              applyWebMidiBind(selDevIn, val, selCtrlIn);
            }}
          />
          <SelectInput
            currVal={selCtrlIn}
            opts={[
              { val: "", label: "Ctrl In (optional)" },
              ...webPorts.inputs.map((p) => ({ val: p.id, label: `Ctrl: ${p.name}` })),
            ]}
            onValChange={(val): void => {
              setSelCtrlIn(val);
              applyWebMidiBind(selDevIn, selDevOut, val);
            }}
          />
          {arrLen(specIdOpts) > 0 && (
            <>
              <SelectInput currVal={boundDevId} opts={specIdOpts} onValChange={setBoundDevId} />
              <SelectInput currVal={boundCtrlId} opts={specIdOpts} onValChange={setBoundCtrlId} />
            </>
          )}
        </div>
      )}

      {bridgePorts !== null && (
        <div className="sub-bar">
          <span className="muted">Bridge MIDI ({bridgePorts.active_desc}):</span>
          <SelectInput
            currVal={brHwIn}
            opts={[
              { val: "", label: "HW In (none)" },
              ...bridgePorts.inputs.map((name) => ({ val: name, label: `HW In: ${name}` })),
            ]}
            onValChange={setBrHwIn}
          />
          <SelectInput
            currVal={brHwOut}
            opts={[
              { val: "", label: "HW Out (none)" },
              ...bridgePorts.outputs.map((name) => ({ val: name, label: `HW Out: ${name}` })),
            ]}
            onValChange={setBrHwOut}
          />
          <SelectInput
            currVal={brHostIn}
            opts={[
              { val: "", label: "Loop Host In (opt)" },
              ...bridgePorts.inputs.map((name) => ({ val: name, label: `Host In: ${name}` })),
            ]}
            onValChange={setBrHostIn}
          />
          <SelectInput
            currVal={brHostOut}
            opts={[
              { val: "", label: "Loop Host Out (opt)" },
              ...bridgePorts.outputs.map((name) => ({ val: name, label: `Host Out: ${name}` })),
            ]}
            onValChange={setBrHostOut}
          />
          <ActionBtn
            className="btn btn-primary"
            label="Bind Bridge Ports"
            title="Connect selected hardware / loopMIDI ports on adapter_bridge"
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
            className="btn btn-secondary"
            label="Refresh"
            title="Refresh system MIDI port list"
            onClick={(): void => readRef(bridgeRef).listPorts()}
          />
        </div>
      )}

      <main className="main-area">
        {wasm === null ? (
          <div className="card">Loading adapter_wasm.wasm...</div>
        ) : activeView === "console" ? (
          <ConsoleAndRouter
            wasm={wasm}
            specs={specs}
            snaps={snaps}
            routes={routes}
            savedSpecs={savedSpecs}
            pendingCnt={pendingCnt}
            tomlDraft={tomlDraft}
            onTomlDraftChange={setTomlDraft}
            onLoadToml={handleLoadToml}
            onSaveSpec={(devId, toml): void => setSavedSpecs(saveSpecToStorage(devId, toml))}
            onDeleteSavedSpec={(devId): void => setSavedSpecs(deleteSpecFromStorage(devId))}
            onRequestSnapshot={handleRequestSnapshot}
            onParamChange={handleParamChange}
            onAddRoute={handleAddRoute}
            onRemoveRoute={handleRemoveRoute}
          />
        ) : activeView === "tx" ? (
          <TransactionWorkbench
            wasm={wasm}
            captureLog={captureLog}
            txSnap={txSnap}
            txStatusNote={txStatusNote}
            onStartTx={handleStartTx}
            onStepTx={handleStepTx}
            onAbortTx={handleAbortTx}
            onSaveSpec={(devId, toml): void => setSavedSpecs(saveSpecToStorage(devId, toml))}
          />
        ) : activeView === "guide" ? (
          <GuidePanel
            onGoLearn={(): void => setActiveView("learn")}
            onGoConsole={(): void => setActiveView("console")}
          />
        ) : (
          <LearningWorkbench
            wasm={wasm}
            captureLog={captureLog}
            capturePhase={capturePhase}
            onStartQuiet={handleStartQuiet}
            onToggleAction={(): void =>
              setCapturePhase((prev) => (prev === "action" ? "idle" : "action"))
            }
            onClearCapture={(): void => {
              setCaptureLog([]);
              writeRef(seqRef, 0);
              setCapturePhase("idle");
            }}
            onImportLog={(entries): void => {
              setCaptureLog(entries.slice(-65536));
              writeRef(seqRef, arrLen(entries));
              setCapturePhase("idle");
            }}
            onReplayWire={sendWireFrame}
            onSaveSpec={(devId, toml): void => setSavedSpecs(saveSpecToStorage(devId, toml))}
            onLoadSpecToConsole={(toml): void => {
              setTomlDraft(toml);
              handleLoadToml(toml);
              setActiveView("console");
            }}
          />
        )}
      </main>
    </div>
  );
}
