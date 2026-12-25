import { describe, expect, it } from "vitest";

import type { CapturedLogEntry, CaptureFilterCfg } from "../types/protocol";
import {
  DEFAULT_MAX_CAPTURE_FRAMES,
  filterCaptureEntries,
  matchesPrefix,
  PRESERVE_HEAD_FRAMES,
  parseOutMode,
  trimCaptureKeepingHead,
} from "../utils/captureFilter";
import { arrLen } from "../utils/platform";

function makeEntry(
  seq: number,
  bytes: readonly number[],
  overrides?: Partial<Omit<CapturedLogEntry, "seq" | "bytes">>,
): CapturedLogEntry {
  return {
    seq,
    ts_ms: seq * 10,
    bus: 1,
    dev_addr: 2,
    src_label: overrides?.src_label ?? "USB 1:2",
    dir: overrides?.dir ?? "Host -> Dev",
    phase: overrides?.phase ?? "action",
    bytes,
  };
}

function makeEntries(cnt: number): readonly CapturedLogEntry[] {
  const out: CapturedLogEntry[] = [];
  for (let idx = 0; idx < cnt; idx += 1) {
    out.push(makeEntry(idx + 1, [0xf0, idx, 0xf7]));
  }
  return out;
}

const DEFAULT_FILTER: CaptureFilterCfg = {
  src_label: "",
  muted_srcs: [],
  dir: "all",
  msg_kind: "all",
  sysex_prefix: "",
  hide_realtime: true,
};

describe("captureFilter constants and parseOutMode", () => {
  it("exports expected capture buffer defaults", () => {
    expect(DEFAULT_MAX_CAPTURE_FRAMES).toBe(500_000);
    expect(PRESERVE_HEAD_FRAMES).toBe(64);
  });

  it("parses valid output target modes and falls back to auto", () => {
    expect(parseOutMode("webmidi")).toBe("webmidi");
    expect(parseOutMode("ble")).toBe("ble");
    expect(parseOutMode("bridge")).toBe("bridge");
    expect(parseOutMode("auto")).toBe("auto");
    expect(parseOutMode("")).toBe("auto");
    expect(parseOutMode("WEBMIDI")).toBe("auto");
    expect(parseOutMode("unknown")).toBe("auto");
  });
});

describe("trimCaptureKeepingHead", () => {
  it("returns original items when maxFrames is non-positive or not exceeded", () => {
    const items = makeEntries(10);
    expect(trimCaptureKeepingHead(items, 0)).toBe(items);
    expect(trimCaptureKeepingHead(items, -5)).toBe(items);
    expect(trimCaptureKeepingHead(items, 10)).toBe(items);
    expect(trimCaptureKeepingHead(items, 100)).toBe(items);
  });

  it("keeps only the first maxFrames entries when maxFrames is less than or equal to 64", () => {
    const items = makeEntries(100);
    const trimmed10 = trimCaptureKeepingHead(items, 10);
    expect(arrLen(trimmed10)).toBe(10);
    expect(trimmed10.map((entry) => entry.seq)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);

    const trimmed64 = trimCaptureKeepingHead(items, PRESERVE_HEAD_FRAMES);
    expect(arrLen(trimmed64)).toBe(64);
    expect(trimmed64[0]?.seq).toBe(1);
    expect(trimmed64[63]?.seq).toBe(64);
  });

  it("preserves the first 64 handshake frames and newest tail frames when exceeding maxFrames", () => {
    const items = makeEntries(120);
    const trimmed = trimCaptureKeepingHead(items, 70);
    expect(arrLen(trimmed)).toBe(70);
    expect(trimmed.slice(0, 64).map((entry) => entry.seq)).toEqual(
      makeEntries(64).map((entry) => entry.seq),
    );
    expect(trimmed.slice(64).map((entry) => entry.seq)).toEqual([115, 116, 117, 118, 119, 120]);
  });
});

describe("matchesPrefix", () => {
  it("matches multi-byte hex prefixes case-insensitively and ignores extra whitespace", () => {
    const frame = [0xf0, 0x7e, 0x7f, 0x06, 0x01, 0xf7];
    expect(matchesPrefix(frame, "")).toBe(true);
    expect(matchesPrefix(frame, "   ")).toBe(true);
    expect(matchesPrefix(frame, "F0 7E 7F")).toBe(true);
    expect(matchesPrefix(frame, "  f0   7e\t7f  ")).toBe(true);
    expect(matchesPrefix(frame, "F0 7E 00")).toBe(false);
  });

  it("returns false for frames shorter than prefix and true on malformed hex", () => {
    expect(matchesPrefix([0xf0, 0x7e], "F0 7E 7F")).toBe(false);
    expect(matchesPrefix([], "F0")).toBe(false);
    expect(matchesPrefix([0xf0, 0x7e], "ZZ")).toBe(true);
    expect(matchesPrefix([0xf0, 0x7e], "F0 GG")).toBe(true);
    expect(matchesPrefix([0xf0, 0x7e], "1FF")).toBe(true);
  });
});

describe("filterCaptureEntries", () => {
  const sampleEntries: readonly CapturedLogEntry[] = [
    makeEntry(1, [0xf8], { src_label: "USB 1:2", dir: "Host -> Dev" }),
    makeEntry(2, [0xfe], { src_label: "WebMIDI", dir: "Dev -> Host" }),
    makeEntry(3, [0xff], { src_label: "WebMIDI", dir: "Dev -> Host" }),
    makeEntry(4, [0xf0, 0x7e, 0x7f, 0x06, 0x01, 0xf7], {
      src_label: "USB 1:2",
      dir: "Host -> Dev",
    }),
    makeEntry(5, [0xf0, 0x41, 0x10, 0x00, 0xf7], { src_label: "WebMIDI", dir: "Dev -> Host" }),
    makeEntry(6, [0xb0, 0x07, 0x64], { src_label: "WebCtrl", dir: "Host -> Dev" }),
    makeEntry(7, [0xf8, 0x01], { src_label: "USB 1:2", dir: "Dev -> Host" }),
  ];

  it("hides 1-byte realtime messages (0xF8..0xFF) while preserving multi-byte SysEx and multi-byte frames", () => {
    const filtered = filterCaptureEntries(sampleEntries, {
      ...DEFAULT_FILTER,
      hide_realtime: true,
    });
    expect(filtered.map((entry) => entry.seq)).toEqual([4, 5, 6, 7]);

    const unfiltered = filterCaptureEntries(sampleEntries, {
      ...DEFAULT_FILTER,
      hide_realtime: false,
    });
    expect(unfiltered.map((entry) => entry.seq)).toEqual([1, 2, 3, 4, 5, 6, 7]);
  });

  it("filters by src_label and muted_srcs", () => {
    const bySrc = filterCaptureEntries(sampleEntries, {
      ...DEFAULT_FILTER,
      hide_realtime: false,
      src_label: "WebMIDI",
    });
    expect(bySrc.map((entry) => entry.seq)).toEqual([2, 3, 5]);

    const muted = filterCaptureEntries(sampleEntries, {
      ...DEFAULT_FILTER,
      hide_realtime: false,
      muted_srcs: ["USB 1:2", "WebCtrl"],
    });
    expect(muted.map((entry) => entry.seq)).toEqual([2, 3, 5]);
  });

  it("filters by direction (h2d, d2h, all)", () => {
    expect(
      filterCaptureEntries(sampleEntries, { ...DEFAULT_FILTER, dir: "h2d" }).map(
        (entry) => entry.seq,
      ),
    ).toEqual([4, 6]);
    expect(
      filterCaptureEntries(sampleEntries, { ...DEFAULT_FILTER, dir: "d2h" }).map(
        (entry) => entry.seq,
      ),
    ).toEqual([5, 7]);
    expect(
      filterCaptureEntries(sampleEntries, { ...DEFAULT_FILTER, dir: "all" }).map(
        (entry) => entry.seq,
      ),
    ).toEqual([4, 5, 6, 7]);
  });

  it("filters by msg_kind (sysex, channel, all) and sysex_prefix", () => {
    expect(
      filterCaptureEntries(sampleEntries, { ...DEFAULT_FILTER, msg_kind: "sysex" }).map(
        (entry) => entry.seq,
      ),
    ).toEqual([4, 5]);
    expect(
      filterCaptureEntries(sampleEntries, { ...DEFAULT_FILTER, msg_kind: "channel" }).map(
        (entry) => entry.seq,
      ),
    ).toEqual([6, 7]);
    expect(
      filterCaptureEntries(sampleEntries, {
        ...DEFAULT_FILTER,
        sysex_prefix: "  F0  41 10 ",
      }).map((entry) => entry.seq),
    ).toEqual([5]);
    expect(
      filterCaptureEntries(sampleEntries, {
        ...DEFAULT_FILTER,
        sysex_prefix: "not-hex",
      }).map((entry) => entry.seq),
    ).toEqual([4, 5, 6, 7]);
  });

  it("combines all filter dimensions together", () => {
    const filtered = filterCaptureEntries(sampleEntries, {
      src_label: "USB 1:2",
      muted_srcs: [],
      dir: "h2d",
      msg_kind: "sysex",
      sysex_prefix: "F0 7E",
      hide_realtime: true,
    });
    expect(filtered.map((entry) => entry.seq)).toEqual([4]);
  });
});
