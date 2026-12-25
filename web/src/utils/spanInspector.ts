import type {
  AnnotationScope,
  BitSlice,
  FieldAnnotation,
  FieldCodec,
  FieldConstraint,
  UsbDirWire,
} from "../types/protocol";
import { arrLen, strLen, toHexByte } from "./platform";

export interface DecodedValItem {
  codec: FieldCodec;
  label: string;
  displayVal: string;
  rawInt: number | null;
}

export interface SuggestedSubSplit {
  startCol: number;
  endCol: number;
  role: "model_id" | "custom";
  codec: FieldCodec;
  label: string;
  displayVal: string;
}

export interface SpanInspectResult {
  hexText: string;
  byteLen: number;
  bitLen: number;
  asciiText: string;
  allMidiU7: boolean;
  allNibble: boolean;
  bitSliceSummary: string | null;
  decodedItems: readonly DecodedValItem[];
  subSplits: readonly SuggestedSubSplit[];
  lenRelation: string | null;
  peerEchoText: string | null;
  trajectoryText: string | null;
}

export function isPrintableAscii(byte: number): boolean {
  return byte >= 0x20 && byte <= 0x7e;
}

export function byteToAsciiChar(byte: number): string {
  // ast-grep-ignore: typescript-naming-string
  return isPrintableAscii(byte) ? String.fromCharCode(byte) : ".";
}

function readUIntBe(slice: readonly number[]): number {
  let acc = 0;
  for (const byte of slice) {
    acc = acc * 256 + (byte & 0xff);
  }
  return acc;
}

function readUIntLe(slice: readonly number[]): number {
  let acc = 0;
  let mul = 1;
  for (const byte of slice) {
    acc += (byte & 0xff) * mul;
    mul *= 256;
  }
  return acc;
}

function readMidiU7Be(slice: readonly number[]): number {
  let acc = 0;
  for (const byte of slice) {
    acc = acc * 128 + (byte & 0x7f);
  }
  return acc;
}

function readMidiU7Le(slice: readonly number[]): number {
  let acc = 0;
  let mul = 1;
  for (const byte of slice) {
    acc += (byte & 0x7f) * mul;
    mul *= 128;
  }
  return acc;
}

function readNibbleBe(slice: readonly number[]): number {
  let acc = 0;
  for (const byte of slice) {
    acc = acc * 16 + (byte & 0x0f);
  }
  return acc;
}

function readNibbleLe(slice: readonly number[]): number {
  let acc = 0;
  let mul = 1;
  for (const byte of slice) {
    acc += (byte & 0x0f) * mul;
    mul *= 16;
  }
  return acc;
}

function fmtDecHex(val: number): string {
  // ast-grep-ignore: typescript-naming-string
  const hex = val.toString(16).toUpperCase();
  return `${val} (0x${hex})`;
}

function extractBitSlice(slice: readonly number[], bitSlice: BitSlice): number | null {
  const totalBits = arrLen(slice) * 8;
  if (
    bitSlice.bit_width <= 0 ||
    bitSlice.bit_width > 31 ||
    bitSlice.bit_offset < 0 ||
    bitSlice.bit_offset + bitSlice.bit_width > totalBits
  ) {
    return null;
  }
  let acc = 0;
  for (let bit = 0; bit < bitSlice.bit_width; bit += 1) {
    const absBit = bitSlice.bit_offset + bit;
    const byteIdx = Math.floor(absBit / 8);
    const bitInByte = 7 - (absBit % 8);
    const byteVal = slice[byteIdx] ?? 0;
    acc = acc * 2 + ((byteVal >> bitInByte) & 1);
  }
  return acc;
}

export function scopeMatchesFrame(
  scope: AnnotationScope,
  dir: UsbDirWire,
  bytes: readonly number[],
): boolean {
  if (scope.dir !== null && scope.dir !== dir) {
    return false;
  }
  if (scope.exact_len !== null && arrLen(bytes) !== scope.exact_len) {
    return false;
  }
  if (scope.match_col !== null && arrLen(scope.match_bytes) > 0) {
    const end = scope.match_col + arrLen(scope.match_bytes);
    if (end > arrLen(bytes)) {
      return false;
    }
    for (let idx = 0; idx < arrLen(scope.match_bytes); idx += 1) {
      if (bytes[scope.match_col + idx] !== scope.match_bytes[idx]) {
        return false;
      }
    }
  }
  return true;
}

export function scopeSpecificity(scope: AnnotationScope): number {
  let score = 0;
  if (scope.dir !== null) {
    score += 1;
  }
  if (scope.match_col !== null && arrLen(scope.match_bytes) > 0) {
    score += 2;
  }
  if (scope.exact_len !== null) {
    score += 4;
  }
  return score;
}

export function findColAnn(
  annotations: readonly FieldAnnotation[],
  col: number,
  dir: UsbDirWire,
  bytes: readonly number[],
): FieldAnnotation | null {
  let best: FieldAnnotation | null = null;
  let bestScore = -1;
  for (const ann of annotations) {
    if (col < ann.start_col || col >= ann.end_col) {
      continue;
    }
    if (!scopeMatchesFrame(ann.scope, dir, bytes)) {
      continue;
    }
    const score = scopeSpecificity(ann.scope);
    if (score > bestScore) {
      best = ann;
      bestScore = score;
    }
  }
  return best;
}

export function sameScope(a: AnnotationScope, b: AnnotationScope): boolean {
  if (a.dir !== b.dir || a.exact_len !== b.exact_len || a.match_col !== b.match_col) {
    return false;
  }
  if (arrLen(a.match_bytes) !== arrLen(b.match_bytes)) {
    return false;
  }
  for (let idx = 0; idx < arrLen(a.match_bytes); idx += 1) {
    if (a.match_bytes[idx] !== b.match_bytes[idx]) {
      return false;
    }
  }
  return true;
}

export function sameBitSlice(a: BitSlice | null, b: BitSlice | null): boolean {
  if (a === null && b === null) {
    return true;
  }
  if (a === null || b === null) {
    return false;
  }
  return a.bit_offset === b.bit_offset && a.bit_width === b.bit_width;
}

export function formatScopeBadge(scope: AnnotationScope): string {
  const parts: string[] = [];
  if (scope.dir === "HostToDev") {
    parts.push("H->D");
  } else if (scope.dir === "DevToHost") {
    parts.push("D->H");
  }
  if (scope.match_col !== null && arrLen(scope.match_bytes) > 0) {
    const hex = scope.match_bytes.map((b) => toHexByte(b)).join("");
    parts.push(`@${scope.match_col}=0x${hex}`);
  }
  if (scope.exact_len !== null) {
    parts.push(`${scope.exact_len}B`);
  }
  return arrLen(parts) === 0 ? "全局" : parts.join(" ");
}

export function formatConstraintBadge(constraint: FieldConstraint): string {
  switch (constraint.kind) {
    case "auto":
      return "";
    case "fixed_const":
      return "固定";
    case "wildcard_any":
      return "通配??";
    case "echo_req":
      return "回显";
    case "increment":
      return constraint.modulo > 0
        ? `+${constraint.stride}%${constraint.modulo}`
        : `+${constraint.stride}`;
  }
}

export function makeEmptyScope(): AnnotationScope {
  return {
    dir: null,
    exact_len: null,
    match_col: null,
    match_bytes: [],
  };
}

function isAsciiAlnum(byte: number): boolean {
  return (
    (byte >= 0x30 && byte <= 0x39) ||
    (byte >= 0x41 && byte <= 0x5a) ||
    (byte >= 0x61 && byte <= 0x7a)
  );
}

/**
 * Automatically detects mixed ASCII + integer sub-fields inside a multi-byte span.
 * Example: [0x56, 0x45, 0x01, 0x2C] -> [0..2) ASCII "VE" + [2..4) U16 BE "300 (0x12C)".
 */
export function suggestSubSplits(
  slice: readonly number[],
  baseCol: number,
): readonly SuggestedSubSplit[] {
  const len = arrLen(slice);
  if (len < 3) {
    return [];
  }
  const splits: SuggestedSubSplit[] = [];
  let pos = 0;
  let sawAscii = false;
  let sawNonAscii = false;

  while (pos < len) {
    if (isAsciiAlnum(slice[pos] ?? 0)) {
      const start = pos;
      while (pos < len && isAsciiAlnum(slice[pos] ?? 0)) {
        pos += 1;
      }
      if (pos - start >= 2) {
        sawAscii = true;
        const text = slice
          .slice(start, pos)
          .map((b) => byteToAsciiChar(b))
          .join("");
        splits.push({
          startCol: baseCol + start,
          endCol: baseCol + pos,
          role: "model_id",
          codec: "ascii",
          label: `标识 ${text}`,
          displayVal: `"${text}"`,
        });
      } else {
        pos = start;
        const end = Math.min(len, pos + 1);
        const raw = slice[pos] ?? 0;
        sawNonAscii = true;
        splits.push({
          startCol: baseCol + pos,
          endCol: baseCol + end,
          role: "custom",
          codec: "u8",
          label: "子字段",
          displayVal: fmtDecHex(raw),
        });
        pos = end;
      }
    } else {
      const start = pos;
      while (pos < len && !isAsciiAlnum(slice[pos] ?? 0)) {
        pos += 1;
      }
      sawNonAscii = true;
      const chunk = slice.slice(start, pos);
      const cLen = arrLen(chunk);
      if (cLen === 1) {
        const val = chunk[0] ?? 0;
        splits.push({
          startCol: baseCol + start,
          endCol: baseCol + pos,
          role: "custom",
          codec: "u8",
          label: "子值 U8",
          displayVal: fmtDecHex(val),
        });
      } else if (cLen === 2) {
        const val = readUIntBe(chunk);
        splits.push({
          startCol: baseCol + start,
          endCol: baseCol + pos,
          role: "custom",
          codec: "u16_be",
          label: "子值 U16",
          displayVal: fmtDecHex(val),
        });
      } else if (cLen === 3) {
        const val = readUIntBe(chunk);
        splits.push({
          startCol: baseCol + start,
          endCol: baseCol + pos,
          role: "custom",
          codec: "u24_be",
          label: "子值 U24",
          displayVal: fmtDecHex(val),
        });
      } else if (cLen === 4) {
        const val = readUIntBe(chunk);
        splits.push({
          startCol: baseCol + start,
          endCol: baseCol + pos,
          role: "custom",
          codec: "u32_be",
          label: "子值 U32",
          displayVal: fmtDecHex(val),
        });
      } else {
        splits.push({
          startCol: baseCol + start,
          endCol: baseCol + pos,
          role: "custom",
          codec: "raw_bytes",
          label: "子段",
          displayVal: chunk.map((b) => toHexByte(b)).join(" "),
        });
      }
    }
  }
  return sawAscii && sawNonAscii && arrLen(splits) >= 2 ? splits : [];
}

export function inspectByteSpan(args: {
  currBytes: readonly number[];
  familySamples: readonly (readonly number[])[];
  pairedBytes: readonly number[] | null;
  startCol: number;
  endCol: number;
  bitSlice: BitSlice | null;
}): SpanInspectResult {
  const clampedStart = Math.max(0, args.startCol);
  const clampedEnd = Math.min(arrLen(args.currBytes), Math.max(clampedStart, args.endCol));
  const slice = args.currBytes.slice(clampedStart, clampedEnd);
  const byteLen = arrLen(slice);
  const hexText = slice.map((b) => toHexByte(b)).join(" ");
  const asciiText = slice.map((b) => byteToAsciiChar(b)).join("");
  const allMidiU7 = byteLen > 0 && slice.every((b) => b < 0x80);
  const allNibble = byteLen > 0 && slice.every((b) => b < 0x10);

  const decodedItems: DecodedValItem[] = [];
  if (byteLen === 1) {
    const val = slice[0] ?? 0;
    decodedItems.push({ codec: "u8", label: "U8", displayVal: fmtDecHex(val), rawInt: val });
  } else if (byteLen === 2) {
    const be = readUIntBe(slice);
    const le = readUIntLe(slice);
    decodedItems.push({ codec: "u16_be", label: "U16 BE", displayVal: fmtDecHex(be), rawInt: be });
    decodedItems.push({ codec: "u16_le", label: "U16 LE", displayVal: fmtDecHex(le), rawInt: le });
  } else if (byteLen === 3) {
    const be = readUIntBe(slice);
    const le = readUIntLe(slice);
    decodedItems.push({ codec: "u24_be", label: "U24 BE", displayVal: fmtDecHex(be), rawInt: be });
    decodedItems.push({ codec: "u24_le", label: "U24 LE", displayVal: fmtDecHex(le), rawInt: le });
  } else if (byteLen === 4) {
    const be = readUIntBe(slice);
    const le = readUIntLe(slice);
    decodedItems.push({ codec: "u32_be", label: "U32 BE", displayVal: fmtDecHex(be), rawInt: be });
    decodedItems.push({ codec: "u32_le", label: "U32 LE", displayVal: fmtDecHex(le), rawInt: le });
  }

  if (allMidiU7 && byteLen >= 2 && byteLen <= 4) {
    const u7Be = readMidiU7Be(slice);
    const u7Le = readMidiU7Le(slice);
    decodedItems.push({
      codec: "midi_u7_be",
      label: "MIDI 7-bit BE",
      displayVal: fmtDecHex(u7Be),
      rawInt: u7Be,
    });
    decodedItems.push({
      codec: "midi_u7_le",
      label: "MIDI 7-bit LE",
      displayVal: fmtDecHex(u7Le),
      rawInt: u7Le,
    });
  }

  if (allNibble && byteLen >= 2 && byteLen <= 8 && byteLen % 2 === 0) {
    const nibBe = readNibbleBe(slice);
    const nibLe = readNibbleLe(slice);
    decodedItems.push({
      codec: "nibble_be",
      label: "Nibble BE",
      displayVal: fmtDecHex(nibBe),
      rawInt: nibBe,
    });
    decodedItems.push({
      codec: "nibble_le",
      label: "Nibble LE",
      displayVal: fmtDecHex(nibLe),
      rawInt: nibLe,
    });
  }

  if (byteLen >= 2 && slice.every((b) => isPrintableAscii(b))) {
    decodedItems.push({
      codec: "ascii",
      label: "ASCII",
      displayVal: `"${asciiText}"`,
      rawInt: null,
    });
  }

  let bitSliceSummary: string | null = null;
  if (args.bitSlice !== null && byteLen > 0) {
    const extracted = extractBitSlice(slice, args.bitSlice);
    if (extracted !== null) {
      // ast-grep-ignore: typescript-naming-string
      const bin = extracted.toString(2).padStart(args.bitSlice.bit_width, "0");
      bitSliceSummary = `位 [${args.bitSlice.bit_offset}..${args.bitSlice.bit_offset + args.bitSlice.bit_width}) = 0b${bin} (${extracted})`;
    } else {
      bitSliceSummary = "位切片超出当前选区范围";
    }
  }

  let lenRelation: string | null = null;
  const firstInt = decodedItems.find((item) => item.rawInt !== null)?.rawInt ?? null;
  const totalLen = arrLen(args.currBytes);
  if (firstInt !== null && firstInt > 0) {
    if (firstInt === totalLen) {
      lenRelation = `等于帧总长 (${totalLen}B)`;
    } else if (firstInt === totalLen - 2) {
      lenRelation = `等于去头尾 (F0/F7) 长度 (${totalLen - 2}B)`;
    } else if (firstInt === totalLen - clampedEnd - 1) {
      lenRelation = `等于后续剩余有效字节数 (${totalLen - clampedEnd - 1}B)`;
    }
  }

  let peerEchoText: string | null = null;
  if (args.pairedBytes !== null && byteLen > 0 && clampedEnd <= arrLen(args.pairedBytes)) {
    const peerSlice = args.pairedBytes.slice(clampedStart, clampedEnd);
    const same = peerSlice.every((byte, idx) => byte === slice[idx]);
    const peerHex = peerSlice.map((b) => toHexByte(b)).join(" ");
    peerEchoText = same ? `与配对帧完全回显 (${peerHex})` : `配对帧同位置不同: ${peerHex}`;
  }

  let trajectoryText: string | null = null;
  if (arrLen(args.familySamples) >= 2 && byteLen > 0) {
    const samples = args.familySamples.slice(0, 6);
    const sliced = samples.map((f) => f.slice(clampedStart, clampedEnd));
    const allSame = sliced.every(
      (s) => arrLen(s) === byteLen && s.every((byte, idx) => byte === slice[idx]),
    );
    if (allSame) {
      trajectoryText = `在 ${arrLen(samples)} 帧样本中恒定不变`;
    } else if (byteLen <= 4) {
      const nums = sliced.map((s) => (allMidiU7 ? readMidiU7Be(s) : readUIntBe(s)));
      const diffs: number[] = [];
      for (let idx = 1; idx < arrLen(nums); idx += 1) {
        diffs.push((nums[idx] ?? 0) - (nums[idx - 1] ?? 0));
      }
      const firstDiff = diffs[0];
      const constStride = firstDiff !== undefined && diffs.every((d) => d === firstDiff);
      const seqStr = nums.join(" -> ");
      trajectoryText = constStride
        ? `${seqStr} (恒定步长 ${firstDiff >= 0 ? `+${firstDiff}` : `${firstDiff}`})`
        : seqStr;
    } else {
      trajectoryText = `在 ${arrLen(samples)} 帧样本中动态变化`;
    }
  }

  const subSplits = suggestSubSplits(slice, clampedStart);

  return {
    hexText: strLen(hexText) > 0 ? hexText : "(空)",
    byteLen,
    bitLen: byteLen * 8,
    asciiText,
    allMidiU7,
    allNibble,
    bitSliceSummary,
    decodedItems,
    subSplits,
    lenRelation,
    peerEchoText,
    trajectoryText,
  };
}

export interface InferredScopeResult {
  scope: AnnotationScope;
  reason: string;
}

/**
 * Infers the broadest safe AnnotationScope that matches `currBytes`/`currDir`
 * while staying within compatible frame families (preferring family prefix over
 * redundant dir/exact_len constraints).
 */
export function inferMinimalScope(
  currDir: UsbDirWire,
  currBytes: readonly number[],
  currFamilyScope: AnnotationScope | null,
  allFamilyScopes: readonly { scope: AnnotationScope; dir: UsbDirWire; frame_len: number }[],
): InferredScopeResult {
  if (arrLen(currBytes) === 0) {
    return { scope: makeEmptyScope(), reason: "空帧, 使用全局作用域" };
  }
  const currLen = arrLen(currBytes);
  // Start from the auto-clustered family prefix when available, otherwise use up to 4-byte head.
  const baseMatchCol =
    currFamilyScope !== null && currFamilyScope.match_col !== null ? currFamilyScope.match_col : 0;
  const baseMatchBytes =
    currFamilyScope !== null && arrLen(currFamilyScope.match_bytes) > 0
      ? currFamilyScope.match_bytes
      : currBytes.slice(0, Math.min(4, currLen));

  // Count other families whose length or direction would collide under this prefix.
  const matchingOthers = allFamilyScopes.filter((item) => {
    const samplePrefix = item.scope.match_bytes;
    if (arrLen(samplePrefix) === 0 || item.scope.match_col !== baseMatchCol) {
      return false;
    }
    if (arrLen(samplePrefix) < arrLen(baseMatchBytes)) {
      return false;
    }
    for (let idx = 0; idx < arrLen(baseMatchBytes); idx += 1) {
      if (samplePrefix[idx] !== baseMatchBytes[idx]) {
        return false;
      }
    }
    return true;
  });

  const oppDiffLen = matchingOthers.some(
    (item) => item.dir !== currDir && item.frame_len !== currLen,
  );
  const sameDirDiffLen = matchingOthers.some(
    (item) => item.dir === currDir && item.frame_len !== currLen,
  );

  const scope: AnnotationScope = {
    dir: oppDiffLen ? currDir : null,
    exact_len: sameDirDiffLen ? currLen : null,
    match_col: baseMatchCol,
    match_bytes: baseMatchBytes,
  };
  const badge = formatScopeBadge(scope);
  if (!oppDiffLen && !sameDirDiffLen) {
    return { scope, reason: `自动推断最小作用域: ${badge} (无需额外锁定方向或帧长)` };
  }
  return { scope, reason: `自动推断最小作用域: ${badge} (存在异构同前缀帧族)` };
}
