import type {
  BinWsEvt,
  BridgeServerEvt,
  PortConnectCfg,
  RecordModeWire,
  WireDir,
} from "../types/protocol";
import { attachWsHandlers, bytesToHex, toJsonStr, u8Len } from "../utils/platform";

const BIN_HDR_LEN = 14;

export function decodeBinWsFrame(raw: Uint8Array): BinWsEvt {
  if (u8Len(raw) < BIN_HDR_LEN) {
    throw new Error("Binary WS frame truncated");
  }
  const tag = raw[0] ?? 0;
  const dir: WireDir = tag === 0 ? "HostToDev" : tag === 1 ? "DevToHost" : "RouterOut";
  const cable = raw[1] ?? 0;
  const bus = (((raw[2] ?? 0) << 8) | (raw[3] ?? 0)) >>> 0;
  const devAddr = (((raw[4] ?? 0) << 8) | (raw[5] ?? 0)) >>> 0;
  const hi =
    ((raw[6] ?? 0) * 16777216 + ((raw[7] ?? 0) << 16) + ((raw[8] ?? 0) << 8) + (raw[9] ?? 0)) >>> 0;
  const lo =
    ((raw[10] ?? 0) * 16777216 +
      ((raw[11] ?? 0) << 16) +
      ((raw[12] ?? 0) << 8) +
      (raw[13] ?? 0)) >>>
    0;
  const tsUs = hi * 4294967296 + lo;
  return { dir, cable, bus, devAddr, tsUs, bytes: raw.subarray(BIN_HDR_LEN) };
}

export interface BridgeCallbacks {
  onStatus: (status: string) => void;
  onEvt: (evt: BridgeServerEvt) => void;
  onBin: (evt: BinWsEvt) => void;
}

export class BridgeWsClient {
  private sock: WebSocket | null;

  public constructor() {
    this.sock = null;
  }

  public connect(hostAddr: string, token: string, cbs: BridgeCallbacks): void {
    this.disconnect();
    const url = `ws://${hostAddr}/?token=${encodeURIComponent(token)}`;
    const sock = new WebSocket(url);
    attachWsHandlers(sock, {
      onOpen: (): void => {
        cbs.onStatus("connected");
        this.listPorts();
        this.listUsbpcap();
      },
      onClose: (): void => {
        cbs.onStatus("disconnected");
      },
      onErr: (): void => {
        cbs.onStatus("error");
      },
      onText: (text: string): void => {
        try {
          const parsed = JSON.parse(text) as BridgeServerEvt;
          cbs.onEvt(parsed);
        } catch (err) {
          console.error("Failed to parse bridge JSON:", err);
        }
      },
      onBin: (bytes: Uint8Array): void => {
        try {
          cbs.onBin(decodeBinWsFrame(bytes));
        } catch (err) {
          console.error("Failed to decode binary bridge frame:", err);
        }
      },
    });
    this.sock = sock;
  }

  public isConnected(): boolean {
    return this.sock !== null && this.sock.readyState === WebSocket.OPEN;
  }

  public sendCmd(cmd: Record<string, unknown>): void {
    if (this.sock === null || this.sock.readyState !== WebSocket.OPEN) {
      return;
    }
    this.sock.send(toJsonStr(cmd));
  }

  public listPorts(): void {
    this.sendCmd({ type: "list_ports" });
  }

  public connectPorts(cfg: PortConnectCfg): void {
    this.sendCmd({ type: "connect_ports", ...cfg });
  }

  public disconnectPorts(): void {
    this.sendCmd({ type: "disconnect_ports" });
  }

  public listUsbpcap(): void {
    this.sendCmd({ type: "list_usbpcap" });
  }

  public startUsbpcap(args: {
    hub: string;
    devAddr: number | null;
    recordPath: string | null;
    ignoreRealtime: boolean;
    recordMode: RecordModeWire;
    recordMaxMb: number;
  }): void {
    this.sendCmd({
      type: "start_usbpcap",
      hub: args.hub,
      dev_addr: args.devAddr,
      record_path: args.recordPath,
      ignore_realtime: args.ignoreRealtime,
      record_mode: args.recordMode,
      record_max_mb: args.recordMaxMb,
    });
  }

  public stopUsbpcap(): void {
    this.sendCmd({ type: "stop_usbpcap" });
  }

  public removeRoute(idx: number): void {
    this.sendCmd({ type: "remove_route", idx });
  }

  public replayWire(dir: WireDir, bytes: Uint8Array): void {
    this.sendCmd({ type: "replay_wire", dir, hex: bytesToHex(bytes) });
  }

  public disconnect(): void {
    if (this.sock !== null) {
      this.sock.close();
      this.sock = null;
    }
  }
}
