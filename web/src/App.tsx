import type { ReactElement } from "react";
import { useEffect, useRef, useState } from "react";

import { ApreWorkbench } from "./components/ApreWorkbench";
import { ConsoleAndRouter } from "./components/ConsoleAndRouter";
import { ActionBtn, TextInput } from "./components/FormPrimitives";
import { WasmClient } from "./engine/wasmClient";
import { DEMO_AMP_SPEC_TOML, DEMO_PEDAL_SPEC_TOML } from "./presets/demoSpec";
import { BleMidiTransport } from "./transport/bleMidi";
import { BridgeWsClient } from "./transport/bridgeWs";
import { WebMidiTransport } from "./transport/webMidi";
import type { DevSnap, MidiSpec, RouteRule } from "./types/protocol";
import { getSpecDev } from "./types/protocol";
import { arrLen, errToText, readRef } from "./utils/platform";

export function App(): ReactElement {
  const [wasm, setWasm] = useState<WasmClient | null>(null);
  const [activeView, setActiveView] = useState<"apre" | "console">("console");
  const [specs, setSpecs] = useState<readonly MidiSpec[]>([]);
  const [snaps, setSnaps] = useState<readonly DevSnap[]>([]);
  const [routes, setRoutes] = useState<readonly RouteRule[]>([]);
  const [pendingCnt, setPendingCnt] = useState<number>(0);
  const [tomlDraft, setTomlDraft] = useState<string>(DEMO_AMP_SPEC_TOML);
  const [liveFrames, setLiveFrames] = useState<readonly (readonly number[])[]>([]);
  const [bridgeAddr, setBridgeAddr] = useState<string>("127.0.0.1:17440");
  const [bridgeToken, setBridgeToken] = useState<string>("");
  const [connStatus, setConnStatus] = useState<string>("standalone");
  const midiRef = useRef<WebMidiTransport>(new WebMidiTransport());
  const bleRef = useRef<BleMidiTransport>(new BleMidiTransport());
  const bridgeRef = useRef<BridgeWsClient>(new BridgeWsClient());

  useEffect((): (() => void) => {
    let active = true;
    void WasmClient.fromUrl("/adapter_wasm.wasm")
      .then((client): void => {
        if (!active) {
          return;
        }
        setWasm(client);
        const r1 = client.loadSpec(DEMO_AMP_SPEC_TOML);
        const r2 = client.loadSpec(DEMO_PEDAL_SPEC_TOML);
        if (r1.status === "spec_loaded" && r2.status === "spec_loaded") {
          setSpecs([r1.spec, r2.spec]);
          setSnaps(r2.devs);
          setRoutes(r2.routes);
        }
      })
      .catch((err: unknown): void => {
        setConnStatus(`wasm err: ${errToText(err)}`);
      });
    return (): void => {
      active = false;
      readRef(bridgeRef).disconnect();
    };
  }, []);

  useEffect((): (() => void) | undefined => {
    if (wasm === null) {
      return undefined;
    }
    const timer = window.setInterval((): void => {
      const resp = wasm.pollOutbound(Date.now());
      if (resp.status === "outbound") {
        setPendingCnt(resp.pending_cnt);
        for (const frame of resp.frames) {
          const rawBytes = new Uint8Array(frame.bytes);
          readRef(midiRef).send(rawBytes);
          readRef(bleRef).send(rawBytes);
        }
      }
    }, 4);
    return (): void => window.clearInterval(timer);
  }, [wasm]);

  const handleLoadToml = (toml: string): void => {
    if (wasm === null) {
      return;
    }
    const resp = wasm.loadSpec(toml);
    if (resp.status === "spec_loaded") {
      setSpecs((prev) => [
        ...prev.filter((item) => getSpecDev(item).id !== getSpecDev(resp.spec).id),
        resp.spec,
      ]);
      setSnaps(resp.devs);
      setRoutes(resp.routes);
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

  const handleConnectBridge = (): void => {
    readRef(bridgeRef).connect(bridgeAddr, bridgeToken, {
      onStatus: setConnStatus,
      onJson: (rawJson: string): void => {
        if (rawJson.includes('"err_evt"')) {
          setConnStatus(`bridge err: ${rawJson}`);
        }
      },
      onBin: (evt): void => {
        setLiveFrames((prev) => [...prev.slice(-199), Array.from(evt.bytes)]);
      },
    });
  };

  const handleConnectWebMidi = async (): Promise<void> => {
    try {
      const ports = await readRef(midiRef).connect();
      setConnStatus(`webmidi (${arrLen(ports.inputs)} in / ${arrLen(ports.outputs)} out)`);
    } catch (err) {
      setConnStatus(`webmidi err: ${errToText(err)}`);
    }
  };

  const handleConnectBleMidi = async (): Promise<void> => {
    try {
      await readRef(bleRef).connect((bytes): void => {
        setLiveFrames((prev) => [...prev.slice(-199), Array.from(bytes)]);
      });
      setConnStatus("ble-midi connected");
    } catch (err) {
      setConnStatus(`ble-midi err: ${errToText(err)}`);
    }
  };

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
            className={activeView === "apre" ? "btn btn-primary" : "btn btn-secondary"}
            label="APRE Workbench"
            title="Switch to reverse engineering view"
            onClick={(): void => setActiveView("apre")}
          />
          <ActionBtn
            className="btn btn-secondary"
            label="WebMIDI"
            title="Connect browser WebMIDI ports"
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
            onClick={handleConnectBridge}
          />
        </div>
      </header>

      <main className="main-area">
        {wasm === null ? (
          <div className="card">Loading adapter_wasm.wasm...</div>
        ) : activeView === "console" ? (
          <ConsoleAndRouter
            wasm={wasm}
            specs={specs}
            snaps={snaps}
            routes={routes}
            pendingCnt={pendingCnt}
            tomlDraft={tomlDraft}
            onTomlDraftChange={setTomlDraft}
            onLoadToml={handleLoadToml}
            onParamChange={handleParamChange}
            onAddRoute={handleAddRoute}
          />
        ) : (
          <ApreWorkbench
            wasm={wasm}
            liveFrames={liveFrames}
            onReplayWire={(bytes): void => {
              readRef(midiRef).send(bytes);
              readRef(bleRef).send(bytes);
            }}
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
