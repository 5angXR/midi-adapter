use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::algebra::{BitOrder, Endian};
use crate::error::CoreError;

/// Host interface for optional sandboxed transform plugins (`WasmHook`).
pub trait PluginHost {
    fn pack_hook(&self, plugin_id: u16, raw: &[u8]) -> Result<Vec<u8>, CoreError>;
    fn unpack_hook(&self, plugin_id: u16, src: &[u8]) -> Result<Vec<u8>, CoreError>;
}

/// Default plugin host that rejects every `WasmHook` invocation explicitly.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopPluginHost;

impl PluginHost for NoopPluginHost {
    fn pack_hook(&self, plugin_id: u16, _raw: &[u8]) -> Result<Vec<u8>, CoreError> {
        Err(CoreError::PluginUnavailable { plugin_id })
    }

    fn unpack_hook(&self, plugin_id: u16, _src: &[u8]) -> Result<Vec<u8>, CoreError> {
        Err(CoreError::PluginUnavailable { plugin_id })
    }
}

/// Invertible 7-bit stream transform operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum StreamTransform {
    Identity,
    GroupSplit {
        chunk_bits: u8,
        endian: Endian,
    },
    MsbBlockPack {
        data_bytes_per_block: u8,
        bit_order: BitOrder,
        msb_at_head: bool,
    },
    WasmHook {
        plugin_id: u16,
    },
}

/// Applies transforms in forward order to unpack wire payload into raw bytes.
pub fn unpack_chain(
    transforms: &[StreamTransform],
    wire: &[u8],
    host: &dyn PluginHost,
) -> Result<Vec<u8>, CoreError> {
    let mut curr = wire.to_vec();
    for &step in transforms {
        curr = match step {
            StreamTransform::Identity => curr,
            StreamTransform::GroupSplit { chunk_bits, endian } => {
                unpack_group_split(&curr, chunk_bits, endian)?
            }
            StreamTransform::MsbBlockPack {
                data_bytes_per_block,
                bit_order,
                msb_at_head,
            } => unpack_msb_block(&curr, data_bytes_per_block, bit_order, msb_at_head)?,
            StreamTransform::WasmHook { plugin_id } => host.unpack_hook(plugin_id, &curr)?,
        };
    }
    Ok(curr)
}

/// Applies transforms in reverse order to pack raw bytes into 7-bit safe wire payload.
pub fn pack_chain(
    transforms: &[StreamTransform],
    raw: &[u8],
    host: &dyn PluginHost,
) -> Result<Vec<u8>, CoreError> {
    let mut curr = raw.to_vec();
    for &step in transforms.iter().rev() {
        curr = match step {
            StreamTransform::Identity => curr,
            StreamTransform::GroupSplit { chunk_bits, endian } => {
                pack_group_split(&curr, chunk_bits, endian)?
            }
            StreamTransform::MsbBlockPack {
                data_bytes_per_block,
                bit_order,
                msb_at_head,
            } => pack_msb_block(&curr, data_bytes_per_block, bit_order, msb_at_head)?,
            StreamTransform::WasmHook { plugin_id } => host.pack_hook(plugin_id, &curr)?,
        };
    }
    Ok(curr)
}

/// Packs 8-bit raw bytes into blocks with one detached MSB flag byte per block.
pub fn pack_msb_block(
    raw: &[u8],
    data_bytes_per_block: u8,
    bit_order: BitOrder,
    msb_at_head: bool,
) -> Result<Vec<u8>, CoreError> {
    let blk_data = usize::from(data_bytes_per_block);
    if blk_data == 0 || blk_data > 7 {
        return Err(CoreError::InvalidTransformCfg);
    }
    let blocks = raw.len().div_ceil(blk_data);
    let mut out = Vec::with_capacity(raw.len() + blocks);

    for chunk in raw.chunks(blk_data) {
        let msb_byte = chunk.iter().enumerate().fold(0u8, |acc, (idx, &byte)| {
            let shift = msb_bit_shift(blk_data, idx, bit_order);
            acc | (((byte >> 7) & 0x01) << shift)
        });
        if msb_at_head {
            out.push(msb_byte & 0x7F);
            out.extend(chunk.iter().map(|&byte| byte & 0x7F));
        } else {
            out.extend(chunk.iter().map(|&byte| byte & 0x7F));
            out.push(msb_byte & 0x7F);
        }
    }
    Ok(out)
}

/// Unpacks MSB-flagged MIDI-safe blocks back into 8-bit raw bytes strictly.
pub fn unpack_msb_block(
    src: &[u8],
    data_bytes_per_block: u8,
    bit_order: BitOrder,
    msb_at_head: bool,
) -> Result<Vec<u8>, CoreError> {
    let blk_data = usize::from(data_bytes_per_block);
    if blk_data == 0 || blk_data > 7 {
        return Err(CoreError::InvalidTransformCfg);
    }
    let block_len = blk_data + 1;
    let mut out = Vec::with_capacity((src.len() * blk_data) / block_len);

    for chunk in src.chunks(block_len) {
        if chunk.len() < 2 {
            return Err(CoreError::MalformedPayload);
        }
        if chunk.iter().any(|&byte| (byte & 0x80) != 0) {
            return Err(CoreError::MalformedPayload);
        }
        let (msb_byte, data_slice) = if msb_at_head {
            (chunk[0], &chunk[1..])
        } else {
            (chunk[chunk.len() - 1], &chunk[..chunk.len() - 1])
        };
        for (idx, &low_byte) in data_slice.iter().enumerate() {
            let shift = msb_bit_shift(blk_data, idx, bit_order);
            let high_bit = ((msb_byte >> shift) & 0x01) << 7;
            out.push(high_bit | low_byte);
        }
    }
    Ok(out)
}

fn msb_bit_shift(blk_data: usize, idx: usize, bit_order: BitOrder) -> usize {
    match bit_order {
        BitOrder::LsbFirst => idx,
        BitOrder::MsbFirst => (blk_data - 1) - idx,
    }
}

/// Splits raw 8-bit bytes into `chunk_bits`-wide (1..=7) MIDI-safe chunks.
pub fn pack_group_split(raw: &[u8], chunk_bits: u8, endian: Endian) -> Result<Vec<u8>, CoreError> {
    if chunk_bits == 0 || chunk_bits > 7 {
        return Err(CoreError::InvalidTransformCfg);
    }
    let width = usize::from(chunk_bits);
    if 8 % width == 0 {
        return Ok(pack_byte_aligned_chunks(raw, width, endian));
    }
    Ok(pack_bitstream_chunks(raw, width, endian))
}

/// Reassembles `chunk_bits`-wide (1..=7) MIDI-safe chunks into raw 8-bit bytes strictly.
pub fn unpack_group_split(
    src: &[u8],
    chunk_bits: u8,
    endian: Endian,
) -> Result<Vec<u8>, CoreError> {
    if chunk_bits == 0 || chunk_bits > 7 {
        return Err(CoreError::InvalidTransformCfg);
    }
    let width = usize::from(chunk_bits);
    let limit = 1u8 << width;
    if src.iter().any(|&byte| byte >= limit) {
        return Err(CoreError::MalformedPayload);
    }
    if 8 % width == 0 {
        return unpack_byte_aligned_chunks(src, width, endian);
    }
    unpack_bitstream_chunks(src, width, endian)
}

fn pack_byte_aligned_chunks(raw: &[u8], width: usize, endian: Endian) -> Vec<u8> {
    let parts = 8 / width;
    let mask = (1u8 << width) - 1;
    let mut out = Vec::with_capacity(raw.len() * parts);
    for &byte in raw {
        for idx in 0..parts {
            let slot = match endian {
                Endian::Big => (parts - 1) - idx,
                Endian::Little => idx,
            };
            out.push((byte >> (slot * width)) & mask);
        }
    }
    out
}

fn unpack_byte_aligned_chunks(
    src: &[u8],
    width: usize,
    endian: Endian,
) -> Result<Vec<u8>, CoreError> {
    let parts = 8 / width;
    if !src.len().is_multiple_of(parts) {
        return Err(CoreError::MalformedPayload);
    }
    let mut out = Vec::with_capacity(src.len() / parts);
    for chunk in src.chunks(parts) {
        let mut byte: u8 = 0;
        for (idx, &part) in chunk.iter().enumerate() {
            let slot = match endian {
                Endian::Big => (parts - 1) - idx,
                Endian::Little => idx,
            };
            byte |= part << (slot * width);
        }
        out.push(byte);
    }
    Ok(out)
}

fn pack_bitstream_chunks(raw: &[u8], width: usize, endian: Endian) -> Vec<u8> {
    let total_bits = raw.len() * 8;
    let chunk_cnt = total_bits.div_ceil(width);
    let mut out = Vec::with_capacity(chunk_cnt);
    for chunk_idx in 0..chunk_cnt {
        let mut val: u8 = 0;
        for bit_idx in 0..width {
            let abs_bit = chunk_idx * width + bit_idx;
            if abs_bit >= total_bits {
                break;
            }
            let bit = read_stream_bit(raw, abs_bit, endian);
            let dst_pos = match endian {
                Endian::Big => (width - 1) - bit_idx,
                Endian::Little => bit_idx,
            };
            val |= bit << dst_pos;
        }
        out.push(val);
    }
    out
}

fn unpack_bitstream_chunks(src: &[u8], width: usize, endian: Endian) -> Result<Vec<u8>, CoreError> {
    let total_bits = src.len() * width;
    let byte_cnt = total_bits / 8;
    let pad_bits = total_bits % 8;
    if pad_bits >= width {
        return Err(CoreError::MalformedPayload);
    }
    // Reject non-zero trailing padding bits to preserve strict bijectivity.
    for abs_bit in (byte_cnt * 8)..total_bits {
        let chunk_idx = abs_bit / width;
        let bit_idx = abs_bit % width;
        let src_pos = match endian {
            Endian::Big => (width - 1) - bit_idx,
            Endian::Little => bit_idx,
        };
        if ((src[chunk_idx] >> src_pos) & 1) != 0 {
            return Err(CoreError::MalformedPayload);
        }
    }
    let mut out = alloc::vec![0u8; byte_cnt];
    for abs_bit in 0..(byte_cnt * 8) {
        let chunk_idx = abs_bit / width;
        let bit_idx = abs_bit % width;
        let src_pos = match endian {
            Endian::Big => (width - 1) - bit_idx,
            Endian::Little => bit_idx,
        };
        let bit = (src[chunk_idx] >> src_pos) & 1;
        write_stream_bit(&mut out, abs_bit, bit, endian);
    }
    Ok(out)
}

fn read_stream_bit(buf: &[u8], abs_bit: usize, endian: Endian) -> u8 {
    let byte = buf[abs_bit / 8];
    let pos = match endian {
        Endian::Big => 7 - (abs_bit % 8),
        Endian::Little => abs_bit % 8,
    };
    (byte >> pos) & 1
}

fn write_stream_bit(buf: &mut [u8], abs_bit: usize, bit: u8, endian: Endian) {
    let byte_idx = abs_bit / 8;
    let pos = match endian {
        Endian::Big => 7 - (abs_bit % 8),
        Endian::Little => abs_bit % 8,
    };
    buf[byte_idx] = (buf[byte_idx] & !(1 << pos)) | (bit << pos);
}
