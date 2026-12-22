use alloc::string::String as StrBuf;
use alloc::vec::Vec;
use libm::{exp, log, round};
use serde::{Deserialize, Serialize};

use crate::algebra::Endian;
use crate::error::CoreError;

/// Non-destructive bit-level lens into an unpacked byte buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BitLens {
    pub bit_offset: usize,
    pub bit_width: u8,
    pub signed: bool,
    pub endian: Endian,
}

/// Option entry for a discrete enumeration parameter scale.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnumOpt {
    pub raw: i64,
    pub label: StrBuf,
}

/// Mapping between raw integer parameter values and domain values.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum ScaleSpec {
    Linear {
        raw_min: i64,
        raw_max: i64,
        phys_min: f64,
        phys_max: f64,
        unit: StrBuf,
    },
    Log {
        raw_min: i64,
        raw_max: i64,
        phys_min: f64,
        phys_max: f64,
        unit: StrBuf,
    },
    Toggle {
        off_raw: i64,
        on_raw: i64,
    },
    Enum {
        options: Vec<EnumOpt>,
    },
}

/// Reads an integer through `lens` without modifying `buf`.
pub fn read_bits(buf: &[u8], lens: BitLens) -> Result<i64, CoreError> {
    let width = validate_lens(buf.len(), lens)?;
    let mut raw: u64 = 0;
    for idx in 0..width {
        let abs_bit = lens.bit_offset + idx;
        let byte = buf[abs_bit / 8];
        let bit_in_byte = bit_pos_in_byte(abs_bit, lens.endian);
        let bit_val = u64::from((byte >> bit_in_byte) & 1);
        let dst_pos = match lens.endian {
            Endian::Big => (width - 1) - idx,
            Endian::Little => idx,
        };
        raw |= bit_val << dst_pos;
    }
    if lens.signed && lens.bit_width < 64 {
        let sign_bit = 1u64 << (lens.bit_width - 1);
        if (raw & sign_bit) != 0 {
            let sign_ext = !((1u64 << lens.bit_width) - 1);
            return Ok((raw | sign_ext) as i64);
        }
    }
    Ok(raw as i64)
}

/// Writes `val` strictly into `lens`, preserving every other bit in `buf`.
pub fn write_bits(buf: &[u8], lens: BitLens, val: i64) -> Result<Vec<u8>, CoreError> {
    let width = validate_lens(buf.len(), lens)?;
    let mut out = buf.to_vec();
    let raw = val as u64;
    for idx in 0..width {
        let src_pos = match lens.endian {
            Endian::Big => (width - 1) - idx,
            Endian::Little => idx,
        };
        let bit_val = ((raw >> src_pos) & 1) as u8;
        let abs_bit = lens.bit_offset + idx;
        let byte_idx = abs_bit / 8;
        let bit_in_byte = bit_pos_in_byte(abs_bit, lens.endian);
        out[byte_idx] = (out[byte_idx] & !(1 << bit_in_byte)) | (bit_val << bit_in_byte);
    }
    Ok(out)
}

fn validate_lens(buf_len: usize, lens: BitLens) -> Result<usize, CoreError> {
    if lens.bit_width == 0 || lens.bit_width > 64 {
        return Err(CoreError::BitSliceOutOfBounds);
    }
    let width = usize::from(lens.bit_width);
    let end_bit = lens
        .bit_offset
        .checked_add(width)
        .ok_or(CoreError::BitSliceOutOfBounds)?;
    let total_bits = buf_len
        .checked_mul(8)
        .ok_or(CoreError::BitSliceOutOfBounds)?;
    if end_bit > total_bits {
        return Err(CoreError::BitSliceOutOfBounds);
    }
    Ok(width)
}

fn bit_pos_in_byte(abs_bit: usize, endian: Endian) -> usize {
    match endian {
        Endian::Big => 7 - (abs_bit % 8),
        Endian::Little => abs_bit % 8,
    }
}

/// Converts a raw integer value to a normalized domain float according to `scale`.
pub fn raw_to_phys(scale: &ScaleSpec, raw: i64) -> Result<f64, CoreError> {
    match scale {
        ScaleSpec::Linear {
            raw_min,
            raw_max,
            phys_min,
            phys_max,
            ..
        } => {
            if raw_max == raw_min {
                return Err(CoreError::ScaleOutOfRange);
            }
            let ratio = (raw - raw_min) as f64 / (raw_max - raw_min) as f64;
            Ok(phys_min + ratio * (phys_max - phys_min))
        }
        ScaleSpec::Log {
            raw_min,
            raw_max,
            phys_min,
            phys_max,
            ..
        } => {
            if raw_max == raw_min || *phys_min <= 0.0 || *phys_max <= 0.0 {
                return Err(CoreError::ScaleOutOfRange);
            }
            let ratio = (raw - raw_min) as f64 / (raw_max - raw_min) as f64;
            Ok(exp(
                log(*phys_min) + ratio * (log(*phys_max) - log(*phys_min))
            ))
        }
        ScaleSpec::Toggle { off_raw, on_raw } => {
            if raw == *off_raw {
                Ok(0.0)
            } else if raw == *on_raw {
                Ok(1.0)
            } else {
                Err(CoreError::ScaleOutOfRange)
            }
        }
        ScaleSpec::Enum { options } => options
            .iter()
            .position(|opt| opt.raw == raw)
            .map(|idx| idx as f64)
            .ok_or(CoreError::ScaleOutOfRange),
    }
}

/// Converts a domain float value to a raw integer clamped to `scale` bounds.
pub fn phys_to_raw(scale: &ScaleSpec, phys: f64) -> Result<i64, CoreError> {
    if !phys.is_finite() {
        return Err(CoreError::ScaleOutOfRange);
    }
    match scale {
        ScaleSpec::Linear {
            raw_min,
            raw_max,
            phys_min,
            phys_max,
            ..
        } => {
            if raw_max == raw_min || phys_max == phys_min {
                return Err(CoreError::ScaleOutOfRange);
            }
            let ratio = ((phys - phys_min) / (phys_max - phys_min)).clamp(0.0, 1.0);
            Ok(round(*raw_min as f64 + ratio * (*raw_max - *raw_min) as f64) as i64)
        }
        ScaleSpec::Log {
            raw_min,
            raw_max,
            phys_min,
            phys_max,
            ..
        } => {
            if raw_max == raw_min || *phys_min <= 0.0 || *phys_max <= 0.0 || phys <= 0.0 {
                return Err(CoreError::ScaleOutOfRange);
            }
            let ratio =
                ((log(phys) - log(*phys_min)) / (log(*phys_max) - log(*phys_min))).clamp(0.0, 1.0);
            Ok(round(*raw_min as f64 + ratio * (*raw_max - *raw_min) as f64) as i64)
        }
        ScaleSpec::Toggle { off_raw, on_raw } => {
            if phys >= 0.5 {
                Ok(*on_raw)
            } else {
                Ok(*off_raw)
            }
        }
        ScaleSpec::Enum { options } => {
            if options.is_empty() {
                return Err(CoreError::ScaleOutOfRange);
            }
            let idx = round(phys).clamp(0.0, (options.len() - 1) as f64) as usize;
            Ok(options[idx].raw)
        }
    }
}
