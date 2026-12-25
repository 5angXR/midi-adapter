import type { OutTargetMode } from "../transport/outRouter";
import type { CapturedLogEntry, CaptureFilterCfg } from "../types/protocol";
import { arrLen, hexToBytes, u8Len } from "./platform";

export const DEFAULT_MAX_CAPTURE_FRAMES = 500_000;
export const PRESERVE_HEAD_FRAMES = 64;

export function parseOutMode(raw: string): OutTargetMode {
  if (raw === "webmidi" || raw === "ble" || raw === "bridge") {
    return raw;
  }
  return "auto";
}

export function trimCaptureKeepingHead(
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

export function matchesPrefix(bytes: readonly number[], prefixHex: string): boolean {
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

export function filterCaptureEntries(
  entries: readonly CapturedLogEntry[],
  filterCfg: CaptureFilterCfg,
): readonly CapturedLogEntry[] {
  return entries.filter((item) => {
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
}
