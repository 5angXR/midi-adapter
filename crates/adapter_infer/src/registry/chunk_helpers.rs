use alloc::format;
use alloc::string::String as StrBuf;
use alloc::vec;
use alloc::vec::Vec;

use adapter_core::{
    BitLens, Endian, IntegritySpec, StreamTransform, UsbDir, WireIntCodec, read_wire_int,
    resolve_span,
};

use crate::profile::{ColProfile, ColRole};

use super::types::{
    DirectedFrame, FieldAnnotation, FieldCodec, FieldConstraint, FieldRole, UserAnnotations,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct GroupKey {
    pub(super) len: usize,
    pub(super) tag: Vec<u8>,
}

pub(crate) fn is_sysex(bytes: &[u8]) -> bool {
    bytes.len() >= 3 && bytes.first() == Some(&0xF0) && bytes.last() == Some(&0xF7)
}

pub(super) fn has_opcode_ann(dir: UsbDir, bytes: &[u8], ann: &UserAnnotations) -> bool {
    ann.find_role_for(FieldRole::Opcode, dir, bytes).is_some()
}

pub(super) fn frame_group_key(dir: UsbDir, bytes: &[u8], ann: &UserAnnotations) -> GroupKey {
    let mut ops = ann.all_of_role_for(FieldRole::Opcode, dir, bytes);
    ops.extend(ann.all_of_role_for(FieldRole::SubOpcode, dir, bytes));
    if !ops.is_empty() {
        ops.sort_by_key(|a| a.start_col);
        let mut tag = Vec::new();
        for op_ann in ops {
            if op_ann.end_col <= bytes.len() {
                tag.extend_from_slice(&bytes[op_ann.start_col..op_ann.end_col]);
            }
        }
        if !tag.is_empty() {
            return GroupKey {
                len: bytes.len(),
                tag,
            };
        }
    }
    let hdr_len = bytes.len().clamp(1, 5);
    GroupKey {
        len: bytes.len(),
        tag: bytes[..hdr_len].to_vec(),
    }
}

pub(super) fn echo_field_matches(req: &[u8], rep: &[u8], ann: &UserAnnotations) -> bool {
    for item in ann.applicable_to(UsbDir::DevToHost, rep) {
        let is_echo_cand = matches!(item.role, FieldRole::Address | FieldRole::SeqCtr)
            || matches!(item.constraint, FieldConstraint::EchoReq);
        if is_echo_cand
            && item.end_col <= req.len()
            && item.end_col <= rep.len()
            && req[item.start_col..item.end_col] == rep[item.start_col..item.end_col]
        {
            return true;
        }
    }
    false
}

pub(super) fn build_reply_mask(req: &[u8], rep: &[u8], ann: &UserAnnotations) -> StrBuf {
    let has_rep_payload = ann
        .find_role_for(FieldRole::Payload, UsbDir::DevToHost, rep)
        .is_some();
    let mut tokens = Vec::with_capacity(rep.len());
    for (col, &byte) in rep.iter().enumerate() {
        if col == 0 || col + 1 == rep.len() {
            tokens.push(format!("{byte:02X}"));
            continue;
        }
        let is_wild = if let Some(col_ann) = ann.col_ann_for(col, UsbDir::DevToHost, rep) {
            match &col_ann.constraint {
                FieldConstraint::FixedConst => false,
                FieldConstraint::WildcardAny => true,
                FieldConstraint::EchoReq => req.get(col) != Some(&byte),
                FieldConstraint::Increment { .. } => true,
                FieldConstraint::Auto => matches!(
                    col_ann.role,
                    FieldRole::Payload
                        | FieldRole::Checksum
                        | FieldRole::Ignore
                        | FieldRole::Padding
                ),
            }
        } else {
            !has_rep_payload && col >= req.len().saturating_sub(2)
        };
        if is_wild {
            tokens.push(StrBuf::from("??"));
        } else {
            tokens.push(format!("{byte:02X}"));
        }
    }
    tokens.join(" ")
}

pub(super) fn determine_chunk_bounds(
    frames: &[Vec<u8>],
    solved_ck: Option<IntegritySpec>,
    ann: &UserAnnotations,
) -> (usize, usize) {
    let sample = &frames[0];
    let frame_len = sample.len();
    let ck_end = if let Some(ck_ann) =
        ann.find_role_for(FieldRole::Checksum, UsbDir::HostToDev, sample)
        && ck_ann.start_col < frame_len
    {
        frame_len - ck_ann.start_col
    } else if let Some(pay_ann) = ann.find_role_for(FieldRole::Payload, UsbDir::HostToDev, sample)
        && pay_ann.end_col <= frame_len.saturating_sub(1)
    {
        // Respect explicit human Payload boundary over speculative checksum matches.
        frame_len - pay_ann.end_col
    } else if let Some(ck) = solved_ck {
        resolve_span(frame_len, ck.target_span).map_or(1, |rng| frame_len - rng.start)
    } else {
        1
    };

    let mut prefix_len = common_prefix_len(frames);
    if let Some(op_ann) = ann.find_role_for(FieldRole::Opcode, UsbDir::HostToDev, sample) {
        prefix_len = prefix_len.min(op_ann.end_col);
    }
    if let Some(sub_ann) = ann.find_role_for(FieldRole::SubOpcode, UsbDir::HostToDev, sample) {
        prefix_len = prefix_len.min(sub_ann.end_col);
    }
    if let Some(seq_ann) = ann.find_role_for(FieldRole::SeqCtr, UsbDir::HostToDev, sample) {
        prefix_len = prefix_len.min(seq_ann.start_col);
    }
    if let Some(addr_ann) = ann.find_role_for(FieldRole::Address, UsbDir::HostToDev, sample) {
        prefix_len = prefix_len.min(addr_ann.start_col);
    }
    if let Some(pay_ann) = ann.find_role_for(FieldRole::Payload, UsbDir::HostToDev, sample) {
        prefix_len = prefix_len.min(pay_ann.start_col);
    }
    prefix_len = prefix_len.clamp(1, frame_len.saturating_sub(ck_end + 1));
    (prefix_len, ck_end)
}

pub(super) fn determine_data_start(
    sample: &[u8],
    prefix_len: usize,
    payload_end: usize,
    seq_end: Option<usize>,
    addr_end: Option<usize>,
    ann: &UserAnnotations,
) -> usize {
    if let Some(pay_ann) = ann.find_role_for(FieldRole::Payload, UsbDir::HostToDev, sample)
        && pay_ann.start_col >= prefix_len
        && pay_ann.start_col < payload_end
    {
        return pay_ann.start_col;
    }
    let meta_end = prefix_len
        .max(seq_end.unwrap_or(prefix_len))
        .max(addr_end.unwrap_or(prefix_len));
    meta_end.min(payload_end.saturating_sub(1))
}

pub(super) fn detect_payload_transform(
    raw_frames: &[Vec<u8>],
    payload_start_abs: usize,
    wire_chunk_bytes: usize,
    pay_ann: Option<&FieldAnnotation>,
) -> (Vec<StreamTransform>, usize) {
    if let Some(ann) = pay_ann {
        let all_nibble = wire_chunk_bytes.is_multiple_of(2)
            && raw_frames.iter().all(|frame| {
                let end = (payload_start_abs + wire_chunk_bytes).min(frame.len());
                frame[payload_start_abs..end].iter().all(|&b| b < 0x10)
            });
        if all_nibble {
            let endian = match ann.codec {
                FieldCodec::NibbleBe => Some(Endian::Big),
                FieldCodec::NibbleLe => Some(Endian::Little),
                _ => None,
            };
            if let Some(end) = endian {
                return (
                    vec![StreamTransform::GroupSplit {
                        chunk_bits: 4,
                        endian: end,
                    }],
                    wire_chunk_bytes / 2,
                );
            }
        }
    }
    (vec![StreamTransform::Identity], wire_chunk_bytes)
}

pub(super) struct DetectedSeq {
    pub(super) abs_col: usize,
    pub(super) abs_end: usize,
    pub(super) lens: BitLens,
    pub(super) codec: WireIntCodec,
    pub(super) start: i64,
    pub(super) modulo: u32,
}

pub(super) fn detect_seq_field(
    frames: &[Vec<u8>],
    prefix_len: usize,
    profiles: &[ColProfile],
    ann: &UserAnnotations,
) -> Option<DetectedSeq> {
    let sample = &frames[0];
    let explicit_ann = ann.find_role_for(FieldRole::SeqCtr, UsbDir::HostToDev, sample);
    let (start_col, end_col) = if let Some(seq_ann) = explicit_ann {
        (seq_ann.start_col, seq_ann.end_col)
    } else {
        let col = profiles
            .iter()
            .find(|p| p.role == ColRole::SeqCtr && p.col >= prefix_len)
            .map(|p| p.col)?;
        (col, col + 1)
    };
    if start_col < prefix_len || end_col > sample.len() || start_col >= end_col {
        return None;
    }
    let width_bytes = end_col - start_col;
    let rel_byte = start_col - prefix_len;

    let (codec, endian, modulo_opt) = if let Some(seq_ann) = explicit_ann {
        let (c, e) = seq_ann
            .codec
            .as_wire_int()
            .unwrap_or((WireIntCodec::RawBits, Endian::Big));
        let m = match seq_ann.constraint {
            FieldConstraint::Increment { modulo, .. } if modulo > 0 => Some(modulo),
            _ => None,
        };
        (c, e, m)
    } else {
        (WireIntCodec::RawBits, Endian::Big, None)
    };

    let first = read_wire_int(&sample[start_col..end_col], codec, endian)?;
    let all_u7 = frames
        .iter()
        .all(|f| f[start_col..end_col].iter().all(|&b| b < 0x80));
    let modulo = modulo_opt.unwrap_or(if width_bytes == 1 && all_u7 { 128 } else { 256 });
    let (bit_offset, bit_width) = if let Some(bs) = explicit_ann.and_then(|a| a.bit_slice) {
        (rel_byte * 8 + bs.bit_offset, bs.bit_width)
    } else {
        (rel_byte * 8, (width_bytes * 8) as u8)
    };
    Some(DetectedSeq {
        abs_col: start_col,
        abs_end: end_col,
        lens: BitLens {
            bit_offset,
            bit_width,
            signed: false,
            endian,
        },
        codec,
        start: first,
        modulo,
    })
}

pub(super) struct DetectedAddr {
    pub(super) abs_start: usize,
    pub(super) abs_end: usize,
    pub(super) lens: BitLens,
    pub(super) codec: WireIntCodec,
    pub(super) start: i64,
    pub(super) stride: i64,
}

pub(super) fn detect_addr_field(
    frames: &[Vec<u8>],
    prefix_len: usize,
    payload_end: usize,
    ann: &UserAnnotations,
) -> Option<DetectedAddr> {
    let sample = &frames[0];
    let addr_ann = ann.find_role_for(FieldRole::Address, UsbDir::HostToDev, sample)?;
    if addr_ann.start_col < prefix_len || addr_ann.end_col > payload_end {
        return None;
    }
    let width_bytes = addr_ann.end_col - addr_ann.start_col;
    if width_bytes == 0 || width_bytes > 4 {
        return None;
    }
    let rel_byte = addr_ann.start_col - prefix_len;

    if let Some((codec, endian)) = addr_ann.codec.as_wire_int() {
        let vals: Option<Vec<i64>> = frames
            .iter()
            .map(|f| read_wire_int(&f[addr_ann.start_col..addr_ann.end_col], codec, endian))
            .collect();
        if let Some(decoded) = vals {
            let explicit_stride = match addr_ann.constraint {
                FieldConstraint::Increment { stride, .. } if stride > 0 => Some(stride),
                _ => None,
            };
            let stride_opt = if decoded.len() >= 2 {
                let s = decoded[1] - decoded[0];
                if s > 0 && decoded.windows(2).all(|w| w[1] - w[0] == s) {
                    Some(s)
                } else {
                    explicit_stride
                }
            } else {
                explicit_stride
            };
            if let Some(stride) = stride_opt {
                return Some(DetectedAddr {
                    abs_start: addr_ann.start_col,
                    abs_end: addr_ann.end_col,
                    lens: BitLens {
                        bit_offset: rel_byte * 8,
                        bit_width: (width_bytes * 8) as u8,
                        signed: false,
                        endian,
                    },
                    codec,
                    start: decoded[0],
                    stride,
                });
            }
        }
    }

    let cands = [
        (WireIntCodec::RawBits, Endian::Big),
        (WireIntCodec::RawBits, Endian::Little),
        (WireIntCodec::MidiU7Be, Endian::Big),
        (WireIntCodec::MidiU7Le, Endian::Little),
        (WireIntCodec::NibbleBe, Endian::Big),
        (WireIntCodec::NibbleLe, Endian::Little),
    ];
    for (codec, endian) in cands {
        let Some(vals): Option<Vec<i64>> = frames
            .iter()
            .map(|f| read_wire_int(&f[addr_ann.start_col..addr_ann.end_col], codec, endian))
            .collect()
        else {
            continue;
        };
        if vals.len() >= 2 {
            let stride = vals[1] - vals[0];
            if stride > 0 && vals.windows(2).all(|w| w[1] - w[0] == stride) {
                return Some(DetectedAddr {
                    abs_start: addr_ann.start_col,
                    abs_end: addr_ann.end_col,
                    lens: BitLens {
                        bit_offset: rel_byte * 8,
                        bit_width: (width_bytes * 8) as u8,
                        signed: false,
                        endian,
                    },
                    codec,
                    start: vals[0],
                    stride,
                });
            }
        }
    }
    None
}

pub(super) fn infer_chunk_ack_mask(
    frames: &[DirectedFrame],
    chunk_indices: &[usize],
    seq_col: Option<usize>,
    ann: &UserAnnotations,
) -> Option<StrBuf> {
    let mut acks: Vec<(&[u8], Option<u8>)> = Vec::new();
    for &idx in chunk_indices {
        if let Some(next) = frames.get(idx + 1)
            && next.dir == UsbDir::DevToHost
            && is_sysex(&next.bytes)
        {
            let seq_val = seq_col.and_then(|c| frames[idx].bytes.get(c).copied());
            acks.push((next.bytes.as_slice(), seq_val));
        }
    }
    if acks.len() < 2 {
        return None;
    }
    let ack_len = acks[0].0.len();
    if !acks.iter().all(|(b, _)| b.len() == ack_len) {
        return None;
    }
    let sample_ack = acks[0].0;
    let mut tokens = Vec::with_capacity(ack_len);
    for col in 0..ack_len {
        let first = sample_ack[col];
        let col_ann = ann.col_ann_for(col, UsbDir::DevToHost, sample_ack);
        if col == 0 || col + 1 == ack_len {
            tokens.push(format!("{first:02X}"));
            continue;
        }
        if let Some(ca) = col_ann {
            match ca.constraint {
                FieldConstraint::WildcardAny => {
                    tokens.push(StrBuf::from("??"));
                    continue;
                }
                FieldConstraint::FixedConst => {
                    tokens.push(format!("{first:02X}"));
                    continue;
                }
                FieldConstraint::EchoReq
                    if acks
                        .iter()
                        .all(|(b, seq_opt)| seq_opt.is_some_and(|sv| b[col] == sv)) =>
                {
                    tokens.push(StrBuf::from("$seq"));
                    continue;
                }
                _ => {}
            }
        }
        if acks.iter().all(|(b, _)| b[col] == first) {
            tokens.push(format!("{first:02X}"));
        } else if acks
            .iter()
            .all(|(b, seq_opt)| seq_opt.is_some_and(|sv| b[col] == sv))
        {
            tokens.push(StrBuf::from("$seq"));
        } else {
            tokens.push(StrBuf::from("??"));
        }
    }
    Some(tokens.join(" "))
}

pub(crate) fn common_prefix_len(frames: &[Vec<u8>]) -> usize {
    let Some(first) = frames.first() else {
        return 0;
    };
    let min_len = frames.iter().map(Vec::len).min().unwrap_or(0);
    let mut len = 0usize;
    while len < min_len {
        let byte = first[len];
        if frames.iter().all(|f| f[len] == byte) {
            len += 1;
        } else {
            break;
        }
    }
    len
}

pub(crate) fn format_hex(bytes: &[u8]) -> StrBuf {
    let mut out = StrBuf::with_capacity(bytes.len() * 3);
    for (idx, byte) in bytes.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        out.push_str(&format!("{byte:02X}"));
    }
    out
}
