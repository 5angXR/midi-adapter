import type { CapturedLogEntry } from "../types/protocol";
import { arrLen, bytesToHex, hexToBytes, toJsonStr } from "./platform";

const CHUNK_ROW_BATCH = 2000;

export interface ExportedCaptureRow {
  seq: number;
  ts_ms: number;
  dt_ms: number;
  src_label: string;
  bus: number;
  dev_addr: number;
  dir: "host_to_dev" | "dev_to_host";
  phase: "quiet" | "action";
  len: number;
  hex: string;
}

function toExportRow(
  entry: CapturedLogEntry,
  prev: CapturedLogEntry | undefined,
): ExportedCaptureRow {
  const dtMs = prev === undefined ? 0 : Math.max(0, entry.ts_ms - prev.ts_ms);
  return {
    seq: entry.seq,
    ts_ms: entry.ts_ms,
    dt_ms: dtMs,
    src_label: entry.src_label,
    bus: entry.bus,
    dev_addr: entry.dev_addr,
    dir: entry.dir === "Host -> Dev" ? "host_to_dev" : "dev_to_host",
    phase: entry.phase,
    len: arrLen(entry.bytes),
    hex: bytesToHex(new Uint8Array(entry.bytes)),
  };
}

export function formatCaptureTxtChunks(entries: readonly CapturedLogEntry[]): readonly string[] {
  const chunks: string[] = [];
  let batch: string[] = [];
  const total = arrLen(entries);
  for (let idx = 0; idx < total; idx += 1) {
    const entry = entries[idx];
    if (entry === undefined) {
      continue;
    }
    const prev = idx > 0 ? entries[idx - 1] : undefined;
    const dt = prev === undefined ? 0 : Math.max(0, entry.ts_ms - prev.ts_ms);
    batch.push(
      `#${entry.seq} +${dt}ms [${entry.src_label}] [${entry.dir}] (${arrLen(entry.bytes)}B): ${bytesToHex(new Uint8Array(entry.bytes))}\n`,
    );
    if (arrLen(batch) >= CHUNK_ROW_BATCH) {
      chunks.push(batch.join(""));
      batch = [];
    }
  }
  if (arrLen(batch) > 0) {
    chunks.push(batch.join(""));
  }
  return chunks;
}

export function formatCaptureJsonlChunks(entries: readonly CapturedLogEntry[]): readonly string[] {
  const chunks: string[] = [];
  let batch: string[] = [];
  const total = arrLen(entries);
  for (let idx = 0; idx < total; idx += 1) {
    const entry = entries[idx];
    if (entry === undefined) {
      continue;
    }
    const prev = idx > 0 ? entries[idx - 1] : undefined;
    batch.push(`${toJsonStr(toExportRow(entry, prev))}\n`);
    if (arrLen(batch) >= CHUNK_ROW_BATCH) {
      chunks.push(batch.join(""));
      batch = [];
    }
  }
  if (arrLen(batch) > 0) {
    chunks.push(batch.join(""));
  }
  return chunks;
}

export function formatCaptureJsonChunks(entries: readonly CapturedLogEntry[]): readonly string[] {
  const total = arrLen(entries);
  const chunks: string[] = [
    `{\n  "format": "midi_adapter_capture_v1",\n  "frame_cnt": ${total},\n  "frames": [\n`,
  ];
  let batch: string[] = [];
  for (let idx = 0; idx < total; idx += 1) {
    const entry = entries[idx];
    if (entry === undefined) {
      continue;
    }
    const prev = idx > 0 ? entries[idx - 1] : undefined;
    const comma = idx + 1 < total ? "," : "";
    batch.push(`    ${toJsonStr(toExportRow(entry, prev))}${comma}\n`);
    if (arrLen(batch) >= CHUNK_ROW_BATCH) {
      chunks.push(batch.join(""));
      batch = [];
    }
  }
  if (arrLen(batch) > 0) {
    chunks.push(batch.join(""));
  }
  chunks.push("  ]\n}\n");
  return chunks;
}

interface RawImportRow {
  seq?: unknown;
  ts_us?: unknown;
  ts_ms?: unknown;
  bus?: unknown;
  dev_addr?: unknown;
  src_label?: unknown;
  dir?: unknown;
  phase?: unknown;
  bytes?: unknown;
  hex?: unknown;
}

function parseSingleRow(raw: unknown, fallbackSeq: number): CapturedLogEntry | null {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return null;
  }
  const row = raw as RawImportRow;
  let bytes: number[] | null = null;
  if (Array.isArray(row.bytes) && row.bytes.every((n) => typeof n === "number")) {
    bytes = row.bytes as number[];
  } else if (typeof row.hex === "string" && row.hex.trim() !== "") {
    try {
      bytes = Array.from(hexToBytes(row.hex));
    } catch {
      return null;
    }
  }
  if (bytes === null) {
    return null;
  }
  const bus = typeof row.bus === "number" ? row.bus : 0;
  const devAddr = typeof row.dev_addr === "number" ? row.dev_addr : 0;
  const srcLabel =
    typeof row.src_label === "string" && row.src_label !== ""
      ? row.src_label
      : devAddr > 0
        ? `USB ${bus}:${devAddr}`
        : "JSONL";
  const tsMs =
    typeof row.ts_ms === "number"
      ? row.ts_ms
      : typeof row.ts_us === "number"
        ? Math.floor(row.ts_us / 1000)
        : 0;
  const dir: CapturedLogEntry["dir"] =
    row.dir === "host_to_dev" || row.dir === "Host -> Dev" ? "Host -> Dev" : "Dev -> Host";
  const phase: CapturedLogEntry["phase"] = row.phase === "quiet" ? "quiet" : "action";
  return {
    seq: typeof row.seq === "number" ? row.seq : fallbackSeq,
    ts_ms: tsMs,
    bus,
    dev_addr: devAddr,
    src_label: srcLabel,
    dir,
    phase,
    bytes,
  };
}

export function parseCaptureImportText(text: string): readonly CapturedLogEntry[] {
  const trimmed = text.trim();
  if (trimmed === "") {
    return [];
  }
  // Handle full JSON documents (midi_adapter_capture_v1 wrapper or legacy array).
  if (trimmed.startsWith("[") || trimmed.startsWith("{\n") || trimmed.startsWith("{\r\n")) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      const list = Array.isArray(parsed)
        ? parsed
        : typeof parsed === "object" &&
            parsed !== null &&
            "frames" in parsed &&
            Array.isArray((parsed as { frames: unknown }).frames)
          ? (parsed as { frames: unknown[] }).frames
          : null;
      if (list !== null) {
        const out: CapturedLogEntry[] = [];
        let seq = 1;
        for (const item of list) {
          const mapped = parseSingleRow(item, seq);
          if (mapped !== null) {
            out.push(mapped);
            seq += 1;
          }
        }
        return out;
      }
    } catch {
      // Fall through to line-by-line JSONL parsing.
    }
  }

  const lines = trimmed
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line !== "");
  const out: CapturedLogEntry[] = [];
  let seq = 1;
  for (const line of lines) {
    const parsed = JSON.parse(line) as unknown;
    const mapped = parseSingleRow(parsed, seq);
    if (mapped !== null) {
      out.push(mapped);
      seq += 1;
    }
  }
  return out;
}
