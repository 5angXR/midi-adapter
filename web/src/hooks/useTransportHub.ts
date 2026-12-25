import { useCallback, useEffect, useRef, useState } from "react";

import { BleMidiTransport } from "../transport/bleMidi";
import { BridgeWsClient } from "../transport/bridgeWs";
import type { OutTargetMode, ResolvedOutTarget } from "../transport/outRouter";
import { dispatchWireFrame, resolveOutTarget } from "../transport/outRouter";
import type { WebMidiPorts } from "../transport/webMidi";
import { WebMidiTransport } from "../transport/webMidi";
import type {
  BridgeServerEvt,
  DevSnap,
  MidiPortListDto,
  PortConnectCfg,
  RecordModeWire,
  RouteRule,
  UsbpcapStateDto,
} from "../types/protocol";
import { arrLen, errToText, readRef, writeRef } from "../utils/platform";

export interface InboundFrameEvt {
  bytes: Uint8Array;
  isCtrl: boolean;
  dir: "Host -> Dev" | "Dev -> Host";
  bus: number;
  devAddr: number;
  srcLabel: string;
}

export interface TransportHubCallbacks {
  onInbound: (evt: InboundFrameEvt) => void;
  onBridgeConnected: () => void;
  onBridgeStateSnap: (devs: readonly DevSnap[], routes: readonly RouteRule[]) => void;
  onWebMidiConnected: () => void;
}

export interface UsbpcapStartArgs {
  hub: string;
  devAddr: number | null;
  recordPath: string | null;
  ignoreRealtime: boolean;
  recordMode: RecordModeWire;
  recordMaxMb: number;
}

export interface TransportHubApi {
  connStatus: string;
  outMode: OutTargetMode;
  setOutMode: (mode: OutTargetMode) => void;
  webPorts: WebMidiPorts | null;
  selDevIn: string;
  selDevOut: string;
  selCtrlIn: string;
  bridgePorts: MidiPortListDto | null;
  usbpcapState: UsbpcapStateDto | null;
  getActiveOutTarget: () => ResolvedOutTarget;
  sendWireFrame: (bytes: Uint8Array) => void;
  dispatchClockFrame: (bytes: Uint8Array) => void;
  connectBridge: (addr: string, token: string) => void;
  handleConnectWebMidi: () => Promise<void>;
  handleConnectBleMidi: () => Promise<void>;
  selectDevIn: (val: string) => void;
  selectDevOut: (val: string) => void;
  selectCtrlIn: (val: string) => void;
  sendBridgeCmd: (cmd: Record<string, unknown>) => void;
  removeBridgeRoute: (idx: number) => void;
  connectBridgePorts: (cfg: PortConnectCfg) => void;
  disconnectBridgePorts: () => void;
  listBridgePorts: () => void;
  listUsbpcap: () => void;
  startUsbpcap: (args: UsbpcapStartArgs) => void;
  stopUsbpcap: () => void;
}

function pickHwPort(
  list: readonly { id: string; name: string }[],
): { id: string; name: string } | undefined {
  return (
    list.find((p) => !p.name.includes("Microsoft GS") && !p.name.includes("Midi Through")) ??
    list[0]
  );
}

export function useTransportHub(cbs: TransportHubCallbacks): TransportHubApi {
  const [connStatus, setConnStatus] = useState<string>("standalone");
  const [outMode, setOutMode] = useState<OutTargetMode>("auto");
  const [webPorts, setWebPorts] = useState<WebMidiPorts | null>(null);
  const [selDevIn, setSelDevIn] = useState<string>("");
  const [selDevOut, setSelDevOut] = useState<string>("");
  const [selCtrlIn, setSelCtrlIn] = useState<string>("");
  const [bridgePorts, setBridgePorts] = useState<MidiPortListDto | null>(null);
  const [usbpcapState, setUsbpcapState] = useState<UsbpcapStateDto | null>(null);

  const midiRef = useRef<WebMidiTransport>(new WebMidiTransport());
  const bleRef = useRef<BleMidiTransport>(new BleMidiTransport());
  const bridgeRef = useRef<BridgeWsClient>(new BridgeWsClient());
  const outModeRef = useRef<OutTargetMode>("auto");
  const selMidiPortsRef = useRef<{ devIn: string; devOut: string; ctrlIn: string }>({
    devIn: "",
    devOut: "",
    ctrlIn: "",
  });
  const cbsRef = useRef<TransportHubCallbacks>(cbs);

  useEffect((): void => {
    writeRef(cbsRef, cbs);
  }, [cbs]);

  useEffect((): void => {
    writeRef(selMidiPortsRef, { devIn: selDevIn, devOut: selDevOut, ctrlIn: selCtrlIn });
  }, [selDevIn, selDevOut, selCtrlIn]);

  useEffect((): void => {
    writeRef(outModeRef, outMode);
  }, [outMode]);

  useEffect((): (() => void) => {
    return (): void => {
      readRef(bridgeRef).disconnect();
    };
  }, []);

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

  const dispatchClockFrame = useCallback(
    (bytes: Uint8Array): void => {
      const target = getActiveOutTarget();
      if (target === "webmidi") {
        readRef(midiRef).send(bytes);
      } else if (target === "ble") {
        readRef(bleRef).send(bytes);
      }
    },
    [getActiveOutTarget],
  );

  const connectBridge = useCallback((addr: string, token: string): void => {
    readRef(bridgeRef).connect(addr, token, {
      onStatus: (status: string): void => {
        setConnStatus(status);
        if (status === "connected") {
          readRef(cbsRef).onBridgeConnected();
        }
      },
      onEvt: (evt: BridgeServerEvt): void => {
        if (evt.type === "port_list") {
          setBridgePorts(evt);
        } else if (evt.type === "usbpcap_state") {
          setUsbpcapState(evt);
        } else if (evt.type === "state_snap") {
          readRef(cbsRef).onBridgeStateSnap(evt.devs, evt.routes);
        } else if (evt.type === "err_evt") {
          setConnStatus(`bridge err: ${evt.detail}`);
        }
      },
      onBin: (evt): void => {
        readRef(cbsRef).onInbound({
          bytes: evt.bytes,
          isCtrl: false,
          dir: evt.dir === "HostToDev" ? "Host -> Dev" : "Dev -> Host",
          bus: evt.bus,
          devAddr: evt.devAddr,
          srcLabel: evt.devAddr > 0 ? `USB ${evt.bus}:${evt.devAddr}` : "BridgeMIDI",
        });
      },
    });
  }, []);

  const applyWebMidiBind = useCallback((inId: string, outId: string, ctrlId: string): void => {
    try {
      readRef(midiRef).bindPorts(
        inId,
        outId,
        ctrlId,
        (bytes): void =>
          readRef(cbsRef).onInbound({
            bytes,
            isCtrl: false,
            dir: "Dev -> Host",
            bus: 0,
            devAddr: 0,
            srcLabel: "WebMIDI",
          }),
        (bytes): void =>
          readRef(cbsRef).onInbound({
            bytes,
            isCtrl: true,
            dir: "Host -> Dev",
            bus: 0,
            devAddr: 0,
            srcLabel: "WebCtrl",
          }),
      );
    } catch (err) {
      setConnStatus(`webmidi bind err: ${errToText(err)}`);
    }
  }, []);

  const handleConnectWebMidi = useCallback(async (): Promise<void> => {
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
      applyWebMidiBind(firstIn, firstOut, readRef(selMidiPortsRef).ctrlIn);
      setConnStatus(`webmidi (${arrLen(ports.inputs)} in / ${arrLen(ports.outputs)} out)`);
      readRef(cbsRef).onWebMidiConnected();
    } catch (err) {
      setConnStatus(`webmidi err: ${errToText(err)}`);
    }
  }, [applyWebMidiBind]);

  const handleConnectBleMidi = useCallback(async (): Promise<void> => {
    try {
      await readRef(bleRef).connect((bytes): void => {
        readRef(cbsRef).onInbound({
          bytes,
          isCtrl: false,
          dir: "Dev -> Host",
          bus: 0,
          devAddr: 0,
          srcLabel: "BLE-MIDI",
        });
      });
      setConnStatus("ble-midi connected");
    } catch (err) {
      setConnStatus(`ble-midi err: ${errToText(err)}`);
    }
  }, []);

  const selectDevIn = useCallback(
    (val: string): void => {
      setSelDevIn(val);
      const curr = readRef(selMidiPortsRef);
      applyWebMidiBind(val, curr.devOut, curr.ctrlIn);
    },
    [applyWebMidiBind],
  );

  const selectDevOut = useCallback(
    (val: string): void => {
      setSelDevOut(val);
      const curr = readRef(selMidiPortsRef);
      applyWebMidiBind(curr.devIn, val, curr.ctrlIn);
    },
    [applyWebMidiBind],
  );

  const selectCtrlIn = useCallback(
    (val: string): void => {
      setSelCtrlIn(val);
      const curr = readRef(selMidiPortsRef);
      applyWebMidiBind(curr.devIn, curr.devOut, val);
    },
    [applyWebMidiBind],
  );

  return {
    connStatus,
    outMode,
    setOutMode,
    webPorts,
    selDevIn,
    selDevOut,
    selCtrlIn,
    bridgePorts,
    usbpcapState,
    getActiveOutTarget,
    sendWireFrame,
    dispatchClockFrame,
    connectBridge,
    handleConnectWebMidi,
    handleConnectBleMidi,
    selectDevIn,
    selectDevOut,
    selectCtrlIn,
    sendBridgeCmd: useCallback((cmd: Record<string, unknown>): void => {
      readRef(bridgeRef).sendCmd(cmd);
    }, []),
    removeBridgeRoute: useCallback((idx: number): void => {
      readRef(bridgeRef).removeRoute(idx);
    }, []),
    connectBridgePorts: useCallback((cfg: PortConnectCfg): void => {
      readRef(bridgeRef).connectPorts(cfg);
    }, []),
    disconnectBridgePorts: useCallback((): void => {
      readRef(bridgeRef).disconnectPorts();
    }, []),
    listBridgePorts: useCallback((): void => {
      readRef(bridgeRef).listPorts();
    }, []),
    listUsbpcap: useCallback((): void => {
      readRef(bridgeRef).listUsbpcap();
    }, []),
    startUsbpcap: useCallback((args: UsbpcapStartArgs): void => {
      readRef(bridgeRef).startUsbpcap(args);
    }, []),
    stopUsbpcap: useCallback((): void => {
      readRef(bridgeRef).stopUsbpcap();
    }, []),
  };
}
