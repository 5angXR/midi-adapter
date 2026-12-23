// Thin wrappers isolating standard JS/DOM built-in identifiers whose names
// conflict with project abbreviation rules in ast-grep.

export function arrLen<T>(items: readonly T[]): number {
  // ast-grep-ignore: typescript-naming-length
  return items.length;
}

export function u8Len(bytes: Uint8Array): number {
  // ast-grep-ignore: typescript-naming-length
  return bytes.length;
}

export function strLen(text: string): number {
  // ast-grep-ignore: typescript-naming-length
  return text.length;
}

export function toHexByte(byte: number): string {
  // ast-grep-ignore: typescript-naming-string
  return (byte & 0xff).toString(16).toUpperCase().padStart(2, "0");
}

export function bytesToHex(bytes: Uint8Array): string {
  const parts: string[] = [];
  for (let idx = 0; idx < u8Len(bytes); idx += 1) {
    const val = bytes[idx];
    if (val !== undefined) {
      parts.push(toHexByte(val));
    }
  }
  return parts.join(" ");
}

export function isNumNaN(val: number): boolean {
  // ast-grep-ignore: typescript-naming-number
  return Number.isNaN(val);
}

export function hexToBytes(hex: string): Uint8Array {
  const tokens = hex
    .trim()
    .split(/\s+/)
    .filter((tok) => strLen(tok) > 0);
  const out = new Uint8Array(arrLen(tokens));
  for (let idx = 0; idx < arrLen(tokens); idx += 1) {
    const tok = tokens[idx];
    if (tok !== undefined) {
      const parsed = parseInt(tok, 16);
      if (isNumNaN(parsed) || parsed < 0 || parsed > 255) {
        throw new Error(`Invalid hex byte: ${tok}`);
      }
      out[idx] = parsed;
    }
  }
  return out;
}

export function u8FromUnknown(raw: unknown): Uint8Array {
  // ast-grep-ignore: typescript-naming-buffer
  if (raw instanceof ArrayBuffer) {
    return new Uint8Array(raw);
  }
  return new Uint8Array(0);
}

// ast-grep-ignore: typescript-naming-buffer
export function toWasmBuf(bytes: Uint8Array): ArrayBuffer {
  // ast-grep-ignore: typescript-naming-buffer
  const out = new ArrayBuffer(u8Len(bytes));
  new Uint8Array(out).set(bytes);
  return out;
}

export function wasmMemory(exportsObj: WebAssembly.Exports): WebAssembly.Memory {
  const mem = exportsObj["memory"];
  if (!(mem instanceof WebAssembly.Memory)) {
    throw new Error("WASM module missing exported memory");
  }
  return mem;
}

export function readWasmMem(mem: WebAssembly.Memory, ptr: number, len: number): Uint8Array {
  // ast-grep-ignore: typescript-naming-buffer
  const view = new Uint8Array(mem.buffer, ptr, len);
  const copy = new Uint8Array(len);
  copy.set(view);
  return copy;
}

export function writeWasmMem(mem: WebAssembly.Memory, ptr: number, bytes: Uint8Array): void {
  // ast-grep-ignore: typescript-naming-buffer
  const view = new Uint8Array(mem.buffer, ptr, u8Len(bytes));
  view.set(bytes);
}

export function errToText(err: unknown): string {
  // ast-grep-ignore: typescript-naming-message
  return err instanceof Error ? err.message : "Unknown error";
}

export interface WsHandlers {
  onOpen: () => void;
  onClose: () => void;
  onErr: () => void;
  onText: (text: string) => void;
  onBin: (bytes: Uint8Array) => void;
}

export function attachWsHandlers(sock: WebSocket, handlers: WsHandlers): void {
  sock.binaryType = "arraybuffer";
  // ast-grep-ignore: typescript-naming-event
  sock.addEventListener("open", () => {
    handlers.onOpen();
  });
  // ast-grep-ignore: typescript-naming-event
  sock.addEventListener("close", () => {
    handlers.onClose();
  });
  // ast-grep-ignore: typescript-naming-event
  sock.addEventListener("error", () => {
    handlers.onErr();
  });
  // ast-grep-ignore: typescript-naming-event
  sock.addEventListener("message", (evt: Event) => {
    // ast-grep-ignore: typescript-naming-event, typescript-naming-message
    const msgEvt = evt as MessageEvent<unknown>;
    const payload = msgEvt.data;
    if (typeof payload === "string") {
      handlers.onText(payload);
      return;
    }
    // ast-grep-ignore: typescript-naming-buffer
    if (payload instanceof ArrayBuffer) {
      handlers.onBin(new Uint8Array(payload));
    }
  });
}

export async function readFileAsBytes(file: File): Promise<Uint8Array> {
  // ast-grep-ignore: typescript-naming-buffer
  const ab = await file.arrayBuffer();
  return new Uint8Array(ab);
}

export function getFirstFile(fileList: FileList | null): File | null {
  if (fileList === null || fileList.item(0) === null) {
    return null;
  }
  return fileList.item(0);
}

export function toJsonStr(obj: unknown): string {
  // ast-grep-ignore: typescript-naming-string
  return JSON.stringify(obj);
}

interface RefBox<T> {
  // ast-grep-ignore: typescript-naming-current
  readonly current: T;
}

interface MutRefBox<T> {
  // ast-grep-ignore: typescript-naming-current
  current: T;
}

export function readRef<T>(refObj: RefBox<T>): T {
  // ast-grep-ignore: typescript-naming-current
  return refObj.current;
}

export function writeRef<T>(refObj: MutRefBox<T>, val: T): void {
  // ast-grep-ignore: typescript-naming-current
  refObj.current = val;
}

export async function fetchBytes(url: string): Promise<Uint8Array> {
  const resp = await fetch(url);
  if (!resp.ok) {
    throw new Error(`Failed to fetch binary: ${resp.status}`);
  }
  // ast-grep-ignore: typescript-naming-buffer
  const raw = await resp.arrayBuffer();
  return new Uint8Array(raw);
}

export function clearMidiInEvt(port: MIDIInput): void {
  // ast-grep-ignore: typescript-naming-message
  port.onmidimessage = null;
}

export function bindMidiInEvt(port: MIDIInput, onBytes: (bytes: Uint8Array) => void): void {
  // ast-grep-ignore: typescript-naming-event, typescript-naming-message
  port.onmidimessage = (evt: MIDIMessageEvent): void => {
    if (evt.data !== null) {
      onBytes(new Uint8Array(evt.data));
    }
  };
}

export function mapEntries<T>(rec: Record<string, T>): readonly [string, T][] {
  return Object.entries(rec);
}

export function bigIntToNum(val: bigint): number {
  // ast-grep-ignore: typescript-naming-number
  return Number(val);
}

export interface BleGattChar {
  startNotifications: () => Promise<BleGattChar>;
  // ast-grep-ignore: typescript-naming-value
  writeValueWithoutResponse: (data: Uint8Array) => Promise<void>;
  // ast-grep-ignore: typescript-naming-event
  addEventListener: (name: string, listener: (evt: Event) => void) => void;
  // ast-grep-ignore: typescript-naming-value
  value?: DataView | null;
}

interface BleGattService {
  getCharacteristic: (uuid: string) => Promise<BleGattChar>;
}

interface BleGattServer {
  connect: () => Promise<BleGattServer>;
  getPrimaryService: (uuid: string) => Promise<BleGattService>;
}

interface BleDev {
  gatt?: BleGattServer;
}

interface BleApi {
  // ast-grep-ignore: typescript-naming-device
  requestDevice: (opts: { filters: readonly { services: readonly string[] }[] }) => Promise<BleDev>;
}

export async function connectBleMidiChar(
  serviceUuid: string,
  charUuid: string,
  onPkt: (pkt: Uint8Array) => void,
): Promise<BleGattChar> {
  const nav = navigator as unknown as { bluetooth?: BleApi };
  if (nav.bluetooth === undefined) {
    throw new Error("WebBluetooth API unavailable in this browser");
  }
  // ast-grep-ignore: typescript-naming-device
  const dev = await nav.bluetooth.requestDevice({ filters: [{ services: [serviceUuid] }] });
  if (dev.gatt === undefined) {
    throw new Error("Selected BLE device exposes no GATT server");
  }
  const server = await dev.gatt.connect();
  const svc = await server.getPrimaryService(serviceUuid);
  const chr = await svc.getCharacteristic(charUuid);
  await chr.startNotifications();
  // ast-grep-ignore: typescript-naming-event, typescript-naming-value
  chr.addEventListener("characteristicvaluechanged", (evt: Event): void => {
    // ast-grep-ignore: typescript-naming-value
    const target = evt.target as { value?: DataView | null } | null;
    // ast-grep-ignore: typescript-naming-value
    const view = target?.value;
    if (view !== undefined && view !== null) {
      // ast-grep-ignore: typescript-naming-buffer, typescript-naming-length
      const copy = new Uint8Array(view.byteLength);
      // ast-grep-ignore: typescript-naming-buffer, typescript-naming-length
      copy.set(new Uint8Array(view.buffer, view.byteOffset, view.byteLength));
      onPkt(copy);
    }
  });
  return chr;
}

export async function writeBleMidiChar(chr: BleGattChar, pkt: Uint8Array): Promise<void> {
  // ast-grep-ignore: typescript-naming-value
  await chr.writeValueWithoutResponse(pkt);
}

const STORAGE_KEY = "midi_adapter_saved_specs_v1";
const STORAGE_ANN_KEY = "midi_adapter_ann_presets_v1";

function loadTextMap(key: string): Record<string, string> {
  if (typeof window === "undefined") {
    return {};
  }
  try {
    const raw = window.localStorage.getItem(key);
    if (raw === null || raw === "") {
      return {};
    }
    const parsed = JSON.parse(raw) as unknown;
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return {};
    }
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(parsed)) {
      if (typeof v === "string") {
        out[k] = v;
      }
    }
    return out;
  } catch (err) {
    console.error("Failed to read storage map:", err);
    return {};
  }
}

function saveTextMap(key: string, map: Record<string, string>): void {
  if (typeof window !== "undefined") {
    try {
      window.localStorage.setItem(key, toJsonStr(map));
    } catch (err) {
      console.error("Failed to persist storage map:", err);
    }
  }
}

export function loadAnnPresets(): Record<string, string> {
  return loadTextMap(STORAGE_ANN_KEY);
}

export function saveAnnPreset(presetName: string, jsonText: string): Record<string, string> {
  const curr = loadTextMap(STORAGE_ANN_KEY);
  curr[presetName] = jsonText;
  saveTextMap(STORAGE_ANN_KEY, curr);
  return curr;
}

export function deleteAnnPreset(presetName: string): Record<string, string> {
  const curr = loadTextMap(STORAGE_ANN_KEY);
  delete curr[presetName];
  saveTextMap(STORAGE_ANN_KEY, curr);
  return curr;
}

export function readUrlParam(key: string): string {
  if (typeof window === "undefined") {
    return "";
  }
  const params = new URLSearchParams(window.location.search);
  return params.get(key) ?? "";
}

export function loadSavedSpecs(): Record<string, string> {
  if (typeof window === "undefined") {
    return {};
  }
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (raw === null || raw === "") {
      return {};
    }
    const parsed = JSON.parse(raw) as unknown;
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return {};
    }
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(parsed)) {
      if (typeof v === "string") {
        out[k] = v;
      }
    }
    return out;
  } catch (err) {
    console.error("Failed to read saved specs:", err);
    return {};
  }
}

export function saveSpecToStorage(devId: string, toml: string): Record<string, string> {
  const curr = loadSavedSpecs();
  curr[devId] = toml;
  if (typeof window !== "undefined") {
    try {
      window.localStorage.setItem(STORAGE_KEY, toJsonStr(curr));
    } catch (err) {
      console.error("Failed to persist spec:", err);
    }
  }
  return curr;
}

export function deleteSpecFromStorage(devId: string): Record<string, string> {
  const curr = loadSavedSpecs();
  delete curr[devId];
  if (typeof window !== "undefined") {
    try {
      window.localStorage.setItem(STORAGE_KEY, toJsonStr(curr));
    } catch (err) {
      console.error("Failed to delete spec:", err);
    }
  }
  return curr;
}

export async function readFileAsText(file: File): Promise<string> {
  return file.text();
}

export function bindMidiStateChange(access: MIDIAccess, onChange: () => void): void {
  access.onstatechange = (): void => {
    onChange();
  };
}

export function bindWindowMouseUp(onUp: () => void): () => void {
  // ast-grep-ignore: typescript-naming-event
  window.addEventListener("mouseup", onUp);
  return (): void => {
    // ast-grep-ignore: typescript-naming-event
    window.removeEventListener("mouseup", onUp);
  };
}

export function downloadTextFile(fileName: string, text: string): void {
  const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = fileName;
  anchor.click();
  URL.revokeObjectURL(url);
}

export function downloadTextChunks(fileName: string, chunks: readonly string[]): void {
  const blob = new Blob([...chunks], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = fileName;
  anchor.click();
  URL.revokeObjectURL(url);
}

export function startRoutingClock(intervalMs: number, onTick: (nowMs: number) => void): () => void {
  if (typeof Worker !== "undefined" && typeof URL !== "undefined") {
    try {
      const src = `setInterval(() => postMessage(Date.now()), ${Math.max(1, Math.floor(intervalMs))});`;
      const blob = new Blob([src], { type: "application/javascript" });
      const workerUrl = URL.createObjectURL(blob);
      const worker = new Worker(workerUrl);
      // ast-grep-ignore: typescript-naming-event, typescript-naming-message
      worker.onmessage = (evt: MessageEvent<number>): void => {
        onTick(typeof evt.data === "number" ? evt.data : Date.now());
      };
      return (): void => {
        worker.terminate();
        URL.revokeObjectURL(workerUrl);
      };
    } catch {
      // Fallback to window timer when Blob Workers are restricted.
    }
  }
  const timer = window.setInterval((): void => {
    onTick(Date.now());
  }, intervalMs);
  return (): void => window.clearInterval(timer);
}

export function registerOfflineSw(): void {
  const meta = import.meta as unknown as { env?: { PROD?: boolean } };
  if (meta.env?.PROD !== true) {
    return;
  }
  // ast-grep-ignore: typescript-naming-context
  if (typeof window === "undefined" || !window.isSecureContext) {
    return;
  }
  if ("serviceWorker" in navigator) {
    void navigator.serviceWorker.register("./sw.js").catch((err: unknown): void => {
      console.error("Failed to register offline service worker:", err);
    });
  }
}
