import type { BleGattChar } from "../utils/platform";
import { connectBleMidiChar, u8Len, writeBleMidiChar } from "../utils/platform";

const BLE_MIDI_SVC_UUID = "03b80e5a-ede8-4b33-a751-6ce34ec4c700";
const BLE_MIDI_CHAR_UUID = "7772e5db-3868-4112-a1a9-f2669d106bf3";

export class BleMidiTransport {
  private chr: BleGattChar | null;

  public constructor() {
    this.chr = null;
  }

  public async connect(onInbound: (bytes: Uint8Array) => void): Promise<void> {
    this.chr = await connectBleMidiChar(BLE_MIDI_SVC_UUID, BLE_MIDI_CHAR_UUID, (pkt): void => {
      for (const frame of decodeBleMidiPkt([pkt])) {
        onInbound(frame);
      }
    });
  }

  public isConnected(): boolean {
    return this.chr !== null;
  }

  public send(midiBytes: Uint8Array): void {
    if (this.chr === null || u8Len(midiBytes) === 0) {
      return;
    }
    const pkt = encodeBleMidiPkt(midiBytes, Date.now());
    void writeBleMidiChar(this.chr, pkt);
  }
}

/// Encodes raw MIDI bytes into a BLE-MIDI 1.0 packet (handles multi-packet SysEx).
export function encodeBleMidiPkt(midiBytes: Uint8Array, tsMs: number): Uint8Array {
  const ts13 = tsMs & 0x1fff;
  const hdr = 0x80 | ((ts13 >> 7) & 0x3f);
  const tsLow = 0x80 | (ts13 & 0x7f);
  const totalLen = u8Len(midiBytes);
  if (totalLen === 0) {
    return new Uint8Array(0);
  }
  const isSysEx = midiBytes[0] === 0xf0 && midiBytes[totalLen - 1] === 0xf7;
  if (!isSysEx) {
    const pkt = new Uint8Array(2 + totalLen);
    pkt[0] = hdr;
    pkt[1] = tsLow;
    pkt.set(midiBytes, 2);
    return pkt;
  }
  // BLE-MIDI SysEx requires a timestamp byte immediately before trailing 0xF7.
  const pkt = new Uint8Array(3 + totalLen);
  pkt[0] = hdr;
  pkt[1] = tsLow;
  pkt.set(midiBytes.subarray(0, totalLen - 1), 2);
  pkt[2 + totalLen - 1] = tsLow;
  pkt[2 + totalLen] = 0xf7;
  return pkt;
}

/// Decodes one or more BLE-MIDI 1.0 packets into raw MIDI byte frames.
export function decodeBleMidiPkt(packets: readonly Uint8Array[]): Uint8Array[] {
  const frames: Uint8Array[] = [];
  let inSysEx = false;
  let acc: number[] = [];

  for (const pkt of packets) {
    const pktLen = u8Len(pkt);
    if (pktLen < 2) {
      continue;
    }
    let idx = 1;
    while (idx < pktLen) {
      const byte = pkt[idx];
      if (byte === undefined) {
        break;
      }
      if ((byte & 0x80) !== 0 && idx + 1 < pktLen) {
        const next = pkt[idx + 1];
        if (next === 0xf0) {
          inSysEx = true;
          acc = [0xf0];
          idx += 2;
          continue;
        }
        if (next === 0xf7 && inSysEx) {
          acc.push(0xf7);
          frames.push(new Uint8Array(acc));
          acc = [];
          inSysEx = false;
          idx += 2;
          continue;
        }
        if (!inSysEx && next !== undefined && (next & 0x80) !== 0) {
          const msgBytes: number[] = [next];
          let cursor = idx + 2;
          while (cursor < pktLen) {
            const dataByte = pkt[cursor];
            if (dataByte === undefined || (dataByte & 0x80) !== 0) {
              break;
            }
            msgBytes.push(dataByte);
            cursor += 1;
          }
          frames.push(new Uint8Array(msgBytes));
          idx = cursor;
          continue;
        }
      }
      if (inSysEx) {
        acc.push(byte);
      }
      idx += 1;
    }
  }
  return frames;
}
