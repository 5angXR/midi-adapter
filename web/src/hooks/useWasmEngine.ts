import { useCallback, useEffect, useRef, useState } from "react";

import { WasmClient } from "../engine/wasmClient";
import type { DevSnap, MidiSpec, RouteRule, TxProgressSnap, TxRunMode } from "../types/protocol";
import { getSpecDev } from "../types/protocol";
import {
  errToText,
  loadSavedSpecs,
  mapEntries,
  readRef,
  readUrlParam,
  startRoutingClock,
  writeRef,
} from "../utils/platform";
import type { CaptureBufApi } from "./useCaptureBuf";
import type { InboundFrameEvt, TransportHubApi } from "./useTransportHub";

export interface WasmEngineOpts {
  connStatus: string;
  sendWireFrame: TransportHubApi["sendWireFrame"];
  dispatchClockFrame: TransportHubApi["dispatchClockFrame"];
  connectBridge: TransportHubApi["connectBridge"];
  getActiveOutTarget: TransportHubApi["getActiveOutTarget"];
  sendBridgeCmd: TransportHubApi["sendBridgeCmd"];
  removeBridgeRoute: TransportHubApi["removeBridgeRoute"];
  enqueueCapture: CaptureBufApi["enqueueCapture"];
}

export interface WasmEngineApi {
  wasm: WasmClient | null;
  wasmErr: string;
  specs: readonly MidiSpec[];
  snaps: readonly DevSnap[];
  routes: readonly RouteRule[];
  pendingCnt: number;
  tomlDraft: string;
  setTomlDraft: (toml: string) => void;
  txSnap: TxProgressSnap | null;
  txStatusNote: string;
  boundDevId: string;
  setBoundDevId: (id: string) => void;
  boundCtrlId: string;
  setBoundCtrlId: (id: string) => void;
  recordInboundFrame: (evt: InboundFrameEvt) => void;
  applyBridgeStateSnap: (nextDevs: readonly DevSnap[], nextRoutes: readonly RouteRule[]) => void;
  handleLoadToml: (toml: string) => void;
  handleParamChange: (devId: string, paramId: string, rawVal: number) => void;
  handleAddRoute: (rule: RouteRule) => void;
  handleRemoveRoute: (idx: number) => void;
  handleRequestSnapshot: (devId: string) => void;
  handleStartTx: (toml: string, txId: string, payload: readonly number[], mode: TxRunMode) => void;
  handleStepTx: () => void;
  handleAbortTx: () => void;
}

export function useWasmEngine(opts: WasmEngineOpts): WasmEngineApi {
  const {
    connStatus,
    sendWireFrame,
    dispatchClockFrame,
    connectBridge,
    getActiveOutTarget,
    sendBridgeCmd,
    removeBridgeRoute,
    enqueueCapture,
  } = opts;

  const [wasm, setWasm] = useState<WasmClient | null>(null);
  const [wasmErr, setWasmErr] = useState<string>("");
  const [specs, setSpecs] = useState<readonly MidiSpec[]>([]);
  const [snaps, setSnaps] = useState<readonly DevSnap[]>([]);
  const [routes, setRoutes] = useState<readonly RouteRule[]>([]);
  const [pendingCnt, setPendingCnt] = useState<number>(0);
  const [tomlDraft, setTomlDraft] = useState<string>("");
  const [txSnap, setTxSnap] = useState<TxProgressSnap | null>(null);
  const [txStatusNote, setTxStatusNote] = useState<string>("");
  const [boundDevId, setBoundDevId] = useState<string>("");
  const [boundCtrlId, setBoundCtrlId] = useState<string>("");

  const wasmRef = useRef<WasmClient | null>(null);
  const boundIdsRef = useRef<{ devId: string; ctrlId: string }>({ devId: "", ctrlId: "" });

  useEffect((): void => {
    writeRef(wasmRef, wasm);
  }, [wasm]);

  useEffect((): void => {
    writeRef(boundIdsRef, { devId: boundDevId, ctrlId: boundCtrlId });
  }, [boundDevId, boundCtrlId]);

  const applyBridgeStateSnap = useCallback(
    (nextDevs: readonly DevSnap[], nextRoutes: readonly RouteRule[]): void => {
      setSnaps(nextDevs);
      setRoutes(nextRoutes);
    },
    [],
  );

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

  const recordInboundFrame = useCallback(
    (evt: InboundFrameEvt): void => {
      const arr = Array.from(evt.bytes);
      enqueueCapture(arr, evt.dir, evt.bus, evt.devAddr, evt.srcLabel);
      const client = readRef(wasmRef);
      if (client === null) {
        return;
      }
      if (evt.dir === "Dev -> Host") {
        const txResp = client.txInbound(arr, Date.now());
        if (txResp.status === "tx_runner_evt" && txResp.evt_kind !== "none") {
          handleTxResp(txResp);
        }
      }
      const ids = readRef(boundIdsRef);
      const sourceDevId = evt.isCtrl ? ids.ctrlId : ids.devId;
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
    },
    [enqueueCapture, handleTxResp],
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
        setWasmErr(errToText(err));
      });
    return (): void => {
      active = false;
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
          dispatchClockFrame(new Uint8Array(frame.bytes));
        }
      }
      const toResp = wasm.txPollTimeout(nowMs);
      if (toResp.status === "tx_runner_evt" && toResp.evt_kind !== "none") {
        handleTxResp(toResp);
      }
    });
  }, [wasm, handleTxResp, dispatchClockFrame]);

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
      sendBridgeCmd({ type: "load_spec", toml });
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
    if (connStatus === "connected" && getActiveOutTarget() === "bridge") {
      sendBridgeCmd({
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
      sendBridgeCmd({ type: "add_route", ...rule });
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
      removeBridgeRoute(idx);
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

  const handleStartTx = (
    toml: string,
    txId: string,
    payload: readonly number[],
    mode: TxRunMode,
  ): void => {
    if (wasm !== null) {
      handleTxResp(wasm.txStart({ toml, txId, payload, mode, nowMs: Date.now() }));
    }
  };

  const handleStepTx = (): void => {
    if (wasm !== null) {
      handleTxResp(wasm.txStep(Date.now()));
    }
  };

  const handleAbortTx = (): void => {
    if (wasm !== null) {
      handleTxResp(wasm.txAbort("用户手动中止"));
    }
  };

  return {
    wasm,
    wasmErr,
    specs,
    snaps,
    routes,
    pendingCnt,
    tomlDraft,
    setTomlDraft,
    txSnap,
    txStatusNote,
    boundDevId,
    setBoundDevId,
    boundCtrlId,
    setBoundCtrlId,
    recordInboundFrame,
    applyBridgeStateSnap,
    handleLoadToml,
    handleParamChange,
    handleAddRoute,
    handleRemoveRoute,
    handleRequestSnapshot,
    handleStartTx,
    handleStepTx,
    handleAbortTx,
  };
}
