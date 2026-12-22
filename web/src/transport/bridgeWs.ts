import type { BinWsEvt, WireDir } from "../types/protocol";
import { attachWsHandlers, toJsonStr, u8Len } from "../utils/platform";

const BIN_HDR_LEN = 10;

export function decodeBinWsFrame(raw: Uint8Array): BinWsEvt {
  if (u8Len(raw) < BIN_HDR_LEN) {
    throw new Error("Binary WS frame truncated");
  }
  const tag = raw[0] ?? 0;
  const dir: WireDir = tag === 0 ? "HostToDev" : tag === 1 ? "DevToHost" : "RouterOut";
  const cable = raw[1] ?? 0;
  const hi =
    ((raw[2] ?? 0) * 16777216 + ((raw[3] ?? 0) << 16) + ((raw[4] ?? 0) << 8) + (raw[5] ?? 0)) >>> 0;
  const lo =
    ((raw[6] ?? 0) * 16777216 + ((raw[7] ?? 0) << 16) + ((raw[8] ?? 0) << 8) + (raw[9] ?? 0)) >>> 0;
  const tsUs = hi * 4294967296 + lo;
  return { dir, cable, tsUs, bytes: raw.subarray(BIN_HDR_LEN) };
}

export interface BridgeCallbacks {
  onStatus: (status: string) => void;
  onJson: (rawJson: string) => void;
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
      },
      onClose: (): void => {
        cbs.onStatus("disconnected");
      },
      onErr: (): void => {
        cbs.onStatus("error");
      },
      onText: (text: string): void => {
        cbs.onJson(text);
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

  public sendCmd(cmd: Record<string, unknown>): void {
    if (this.sock === null || this.sock.readyState !== WebSocket.OPEN) {
      return;
    }
    this.sock.send(toJsonStr(cmd));
  }

  public disconnect(): void {
    if (this.sock !== null) {
      this.sock.close();
      this.sock = null;
    }
  }
}
