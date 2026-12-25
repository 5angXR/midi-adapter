export type OutTargetMode = "auto" | "webmidi" | "ble" | "bridge";
export type ResolvedOutTarget = "webmidi" | "ble" | "bridge" | "none";

export interface OutTransportState {
  readonly webmidiReady: boolean;
  readonly bleReady: boolean;
  readonly bridgeReady: boolean;
}

export interface OutTransports {
  readonly webmidiReady: () => boolean;
  readonly bleReady: () => boolean;
  readonly bridgeReady: () => boolean;
  readonly sendWebMidi: (bytes: Uint8Array) => void;
  readonly sendBle: (bytes: Uint8Array) => void;
  readonly sendBridge: (bytes: Uint8Array) => void;
}

export function resolveOutTarget(mode: OutTargetMode, st: OutTransportState): ResolvedOutTarget {
  if (mode === "webmidi") {
    return st.webmidiReady ? "webmidi" : "none";
  }
  if (mode === "ble") {
    return st.bleReady ? "ble" : "none";
  }
  if (mode === "bridge") {
    return st.bridgeReady ? "bridge" : "none";
  }
  if (st.webmidiReady) {
    return "webmidi";
  }
  if (st.bleReady) {
    return "ble";
  }
  if (st.bridgeReady) {
    return "bridge";
  }
  return "none";
}

export function dispatchWireFrame(
  mode: OutTargetMode,
  tx: OutTransports,
  bytes: Uint8Array,
): ResolvedOutTarget {
  const target = resolveOutTarget(mode, {
    webmidiReady: tx.webmidiReady(),
    bleReady: tx.bleReady(),
    bridgeReady: tx.bridgeReady(),
  });
  if (target === "webmidi") {
    tx.sendWebMidi(bytes);
  } else if (target === "ble") {
    tx.sendBle(bytes);
  } else if (target === "bridge") {
    tx.sendBridge(bytes);
  }
  return target;
}
