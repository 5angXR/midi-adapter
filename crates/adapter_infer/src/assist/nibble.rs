use alloc::format;
use alloc::string::String as StrBuf;
use alloc::vec::Vec;

use crate::registry::{FieldCodec, format_hex};

pub(super) fn preview_short_hex(bytes: &[u8], max_bytes: usize) -> StrBuf {
    if bytes.len() <= max_bytes {
        format_hex(bytes)
    } else {
        let head = format_hex(&bytes[..max_bytes]);
        format!("{head} ... ({}B)", bytes.len())
    }
}

pub(super) fn find_ascii_runs(
    frame: &[u8],
    start: usize,
    end: usize,
) -> Vec<(usize, usize, StrBuf)> {
    let mut out = Vec::new();
    let mut col = start;
    let bound = end.min(frame.len());
    while col < bound {
        if frame[col].is_ascii_alphanumeric() {
            let s = col;
            while col < bound && frame[col].is_ascii_alphanumeric() {
                col += 1;
            }
            if col - s >= 2 {
                let text: StrBuf = frame[s..col].iter().map(|&b| char::from(b)).collect();
                out.push((s, col, text));
            }
        } else {
            col += 1;
        }
    }
    out
}

pub(super) fn decode_nibbles(slice: &[u8], codec: FieldCodec) -> Vec<u8> {
    let mut out = Vec::with_capacity(slice.len() / 2);
    let big = matches!(codec, FieldCodec::NibbleBe);
    let mut idx = 0usize;
    while idx + 1 < slice.len() {
        let b = if big {
            (slice[idx] << 4) | slice[idx + 1]
        } else {
            (slice[idx + 1] << 4) | slice[idx]
        };
        out.push(b);
        idx += 2;
    }
    out
}

fn score_decoded_bytes(bytes: &[u8]) -> i64 {
    let mut score = 0i64;
    let mut run = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        if b.is_ascii_alphanumeric() {
            run += 1;
        } else {
            if run >= 3 {
                score += (run as i64) * 3;
            }
            run = 0;
        }
        if idx > 0 && b == bytes[idx - 1] {
            score += 1;
        }
        if b == 0x00 || b == 0xFF {
            score += 1;
        }
    }
    if run >= 3 {
        score += (run as i64) * 3;
    }
    score
}

pub(super) fn infer_nibble_endian_many(frames: &[Vec<u8>], start: usize, end: usize) -> FieldCodec {
    if end < start + 4 || frames.is_empty() {
        return FieldCodec::NibbleBe;
    }
    let mut be_score = 0i64;
    let mut le_score = 0i64;
    for f in frames.iter().take(16) {
        let be = decode_nibbles(&f[start..end], FieldCodec::NibbleBe);
        let le = decode_nibbles(&f[start..end], FieldCodec::NibbleLe);
        be_score += score_decoded_bytes(&be);
        le_score += score_decoded_bytes(&le);
    }
    if le_score > be_score {
        FieldCodec::NibbleLe
    } else {
        FieldCodec::NibbleBe
    }
}

pub(super) fn infer_nibble_endian(slice: &[u8]) -> FieldCodec {
    if slice.len() < 4 {
        return FieldCodec::NibbleBe;
    }
    let be = decode_nibbles(slice, FieldCodec::NibbleBe);
    let le = decode_nibbles(slice, FieldCodec::NibbleLe);
    if score_decoded_bytes(&le) > score_decoded_bytes(&be) {
        FieldCodec::NibbleLe
    } else {
        FieldCodec::NibbleBe
    }
}

pub(super) fn preview_nibble_ascii(slice: &[u8], codec: FieldCodec) -> StrBuf {
    let dec = decode_nibbles(slice, codec);
    let runs = find_ascii_runs(&dec, 0, dec.len().min(32));
    if let Some((_, _, text)) = runs.iter().find(|(s, e, _)| e - s >= 3) {
        format!(", 解码含 ASCII \"{text}\"")
    } else {
        StrBuf::new()
    }
}

pub(super) fn find_zero_runs(frames: &[Vec<u8>], start: usize, end: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut col = start;
    while col < end {
        if frames.iter().all(|f| f[col] == 0x00) {
            let s = col;
            while col < end && frames.iter().all(|f| f[col] == 0x00) {
                col += 1;
            }
            if col - s >= 3 {
                out.push((s, col));
            }
        } else {
            col += 1;
        }
    }
    out
}
