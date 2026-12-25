use alloc::vec::Vec;
use core::ops::Range;
use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// Bit packing order within a flag byte or packed bit stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BitOrder {
    LsbFirst,
    MsbFirst,
}

/// Byte or bit-chunk endianness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Endian {
    Little,
    Big,
}

/// Frame-relative byte range defined by offsets from head and tail.
///
/// When `start_from_tail` is `Some(k)`, resolution starts at `frame_len - k`
/// so variable-length frames anchor trailing fields (such as checksums) cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct FrameSpan {
    pub start_from_head: usize,
    pub end_from_tail: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_from_tail: Option<usize>,
}

impl FrameSpan {
    /// Creates a span starting at `start_from_head` and ending `end_from_tail` bytes before EOF.
    pub const fn new(start_from_head: usize, end_from_tail: usize) -> Self {
        Self {
            start_from_head,
            end_from_tail,
            start_from_tail: None,
        }
    }

    /// Creates a tail-anchored span `[frame_len - start_from_tail .. frame_len - end_from_tail)`.
    pub const fn from_tail(start_from_tail: usize, end_from_tail: usize) -> Self {
        Self {
            start_from_head: 0,
            end_from_tail,
            start_from_tail: Some(start_from_tail),
        }
    }
}

/// Domain over which an integrity check is computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityDomain {
    Wire,
    Unpacked,
}

/// Encoding used to serialize a checksum integer into MIDI-safe 7-bit bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityCodec {
    U7Be,
    U7Le,
    NibbleBe,
    NibbleLe,
}

/// Parametric non-cryptographic checksum algebra families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum IntegrityAlgebra {
    ModSum {
        modulus: u16,
        init: u16,
        twos_complement: bool,
        out_mask: u8,
    },
    BitXor {
        init: u8,
        out_mask: u8,
    },
    PolyCrc {
        width_bits: u8,
        in_bits_per_byte: u8,
        poly: u32,
        init: u32,
        xor_out: u32,
        reflect: bool,
    },
}

/// Declarative integrity specification for a frame envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IntegritySpec {
    pub domain: IntegrityDomain,
    pub input_span: FrameSpan,
    pub target_span: FrameSpan,
    pub codec: IntegrityCodec,
    pub alg: IntegrityAlgebra,
}

/// Resolves a `FrameSpan` against a slice of `frame_len` bytes.
pub fn resolve_span(frame_len: usize, span: FrameSpan) -> Result<Range<usize>, CoreError> {
    let start = match span.start_from_tail {
        Some(from_tail) => frame_len
            .checked_sub(from_tail)
            .ok_or(CoreError::SpanOutOfBounds)?,
        None => span.start_from_head,
    };
    let end = frame_len
        .checked_sub(span.end_from_tail)
        .ok_or(CoreError::SpanOutOfBounds)?;
    if start > end {
        return Err(CoreError::SpanOutOfBounds);
    }
    Ok(start..end)
}

/// Evaluates an `IntegrityAlgebra` over `slice`.
pub fn eval_integrity(alg: IntegrityAlgebra, slice: &[u8]) -> Result<u32, CoreError> {
    match alg {
        IntegrityAlgebra::ModSum {
            modulus,
            init,
            twos_complement,
            out_mask,
        } => eval_mod_sum(modulus, init, twos_complement, out_mask, slice),
        IntegrityAlgebra::BitXor { init, out_mask } => {
            let acc = slice.iter().fold(init, |prev, &byte| prev ^ byte);
            Ok(u32::from(acc & out_mask))
        }
        IntegrityAlgebra::PolyCrc {
            width_bits,
            in_bits_per_byte,
            poly,
            init,
            xor_out,
            reflect,
        } => eval_poly_crc(
            width_bits,
            in_bits_per_byte,
            poly,
            init,
            xor_out,
            reflect,
            slice,
        ),
    }
}

fn eval_mod_sum(
    modulus: u16,
    init: u16,
    twos_complement: bool,
    out_mask: u8,
    slice: &[u8],
) -> Result<u32, CoreError> {
    if modulus == 0 {
        return Err(CoreError::InvalidAlgebraCfg);
    }
    let sum = slice.iter().fold(init, |prev, &byte| {
        prev.wrapping_add(u16::from(byte)) % modulus
    });
    let res = if twos_complement {
        modulus.wrapping_sub(sum) % modulus
    } else {
        sum
    };
    Ok(u32::from(res) & u32::from(out_mask))
}

fn eval_poly_crc(
    width_bits: u8,
    in_bits_per_byte: u8,
    poly: u32,
    init: u32,
    xor_out: u32,
    reflect: bool,
    slice: &[u8],
) -> Result<u32, CoreError> {
    if width_bits == 0 || width_bits > 32 || in_bits_per_byte == 0 || in_bits_per_byte > 8 {
        return Err(CoreError::InvalidAlgebraCfg);
    }
    let mask = if width_bits == 32 {
        u32::MAX
    } else {
        (1u32 << width_bits) - 1
    };
    let crc = slice.iter().fold(init & mask, |prev_crc, &byte| {
        (0..in_bits_per_byte).fold(prev_crc, |curr_crc, bit_idx| {
            let shift = if reflect {
                bit_idx
            } else {
                (in_bits_per_byte - 1) - bit_idx
            };
            let in_bit = u32::from((byte >> shift) & 1);
            let msb = (curr_crc >> (width_bits - 1)) & 1;
            let shifted = (curr_crc << 1) & mask;
            if (msb ^ in_bit) != 0 {
                (shifted ^ poly) & mask
            } else {
                shifted
            }
        })
    });
    Ok((crc ^ xor_out) & mask)
}

/// Encodes a checksum integer into `byte_len` MIDI-safe bytes using `codec`.
pub fn encode_integrity_bytes(
    val: u32,
    byte_len: usize,
    codec: IntegrityCodec,
) -> Result<Vec<u8>, CoreError> {
    let (bits_per_byte, max_len, is_big) = codec_params(codec);
    if byte_len == 0 || byte_len > max_len {
        return Err(CoreError::InvalidAlgebraCfg);
    }
    let byte_mask = (1u32 << bits_per_byte) - 1;
    let mut out = Vec::with_capacity(byte_len);
    for idx in 0..byte_len {
        let shift_idx = if is_big { (byte_len - 1) - idx } else { idx };
        let chunk = (val >> (shift_idx * usize::from(bits_per_byte))) & byte_mask;
        out.push(chunk as u8);
    }
    Ok(out)
}

/// Decodes MIDI-safe checksum bytes into a raw integer using `codec`.
pub fn decode_integrity_bytes(bytes: &[u8], codec: IntegrityCodec) -> Result<u32, CoreError> {
    let (bits_per_byte, max_len, is_big) = codec_params(codec);
    if bytes.is_empty() || bytes.len() > max_len {
        return Err(CoreError::InvalidAlgebraCfg);
    }
    let limit = 1u8 << bits_per_byte;
    let mut acc: u32 = 0;
    for (idx, &byte) in bytes.iter().enumerate() {
        if byte >= limit {
            return Err(CoreError::MalformedPayload);
        }
        let shift_idx = if is_big { (bytes.len() - 1) - idx } else { idx };
        acc |= u32::from(byte) << (shift_idx * usize::from(bits_per_byte));
    }
    Ok(acc)
}

fn codec_params(codec: IntegrityCodec) -> (u8, usize, bool) {
    match codec {
        IntegrityCodec::U7Be => (7, 5, true),
        IntegrityCodec::U7Le => (7, 5, false),
        IntegrityCodec::NibbleBe => (4, 8, true),
        IntegrityCodec::NibbleLe => (4, 8, false),
    }
}
