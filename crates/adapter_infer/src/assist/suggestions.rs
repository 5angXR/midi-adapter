use alloc::format;
use alloc::string::String as StrBuf;
use alloc::vec::Vec;

use adapter_core::UsbDir;

use crate::registry::{
    AnnotationScope, DirectedFrame, FieldAnnotation, FieldCodec, FieldRole, format_hex,
};

use super::families::{FamilyBucket, HeaderGroup};
use super::nibble::{decode_nibbles, find_ascii_runs, infer_nibble_endian};
use super::{AnnotationSuggestionDto, FrameFamilyDto, SuggestionLayer};

pub(super) fn emit_header_suggestions(
    frames: &[DirectedFrame],
    hdr_groups: &[HeaderGroup],
    buckets: &[FamilyBucket],
    is_multi_hdr: bool,
    suggestions: &mut Vec<AnnotationSuggestionDto>,
) {
    for (gi, grp) in hdr_groups.iter().enumerate() {
        let grp_scope = if is_multi_hdr {
            AnnotationScope {
                dir: None,
                exact_len: None,
                match_col: Some(0),
                match_bytes: grp.root.clone(),
            }
        } else {
            AnnotationScope::default()
        };
        let first_frame = &frames[grp.frame_indices[0]].bytes;
        let id_prefix = if is_multi_hdr {
            grp.id.as_str()
        } else {
            "global"
        };
        if grp.prefix_len > 1 {
            let hdr_slice = &first_frame[1..grp.prefix_len];
            let ascii_runs = find_ascii_runs(first_frame, 1, grp.prefix_len);
            let ascii_note = if let Some((s, e, text)) = ascii_runs.first() {
                format!(", 内含 ASCII 标识 \"{text}\" (列 {s}..{e})")
            } else {
                StrBuf::new()
            };
            let mut hdr_ann = FieldAnnotation::simple(
                1,
                grp.prefix_len,
                FieldRole::Header,
                if is_multi_hdr {
                    "协议帧头"
                } else {
                    "公共帧头"
                },
            );
            hdr_ann.scope = grp_scope.clone();
            suggestions.push(AnnotationSuggestionDto {
                id: format!("{id_prefix}-header"),
                layer: SuggestionLayer::Primary,
                family_id: None,
                confidence: 0.95,
                reason: format!(
                    "{} 条 SysEx 帧在列 [1..{}) 共享固定前缀 ({}){}",
                    grp.frame_indices.len(),
                    grp.prefix_len,
                    format_hex(hdr_slice),
                    ascii_note
                ),
                annotation: hdr_ann,
            });

            for (run_idx, (s, e, text)) in ascii_runs.into_iter().enumerate() {
                let mut detail_ann =
                    FieldAnnotation::simple(s, e, FieldRole::ModelId, &format!("标识 {text}"));
                detail_ann.codec = FieldCodec::Ascii;
                detail_ann.scope = grp_scope.clone();
                suggestions.push(AnnotationSuggestionDto {
                    id: format!("{id_prefix}-ascii-{run_idx}"),
                    layer: SuggestionLayer::Detail,
                    family_id: None,
                    confidence: 0.88,
                    reason: format!("帧头列 [{s}..{e}) 为连续可打印 ASCII 字符 \"{text}\""),
                    annotation: detail_ann,
                });
                // Check for a trailing 2-byte non-zero model/version integer right after the ASCII tag.
                if e + 2 <= grp.prefix_len && (first_frame[e] != 0 || first_frame[e + 1] != 0) {
                    let val_be = u16::from_be_bytes([first_frame[e], first_frame[e + 1]]);
                    let mut num_ann = FieldAnnotation::simple(
                        e,
                        e + 2,
                        FieldRole::ModelId,
                        &format!("编号 {val_be}"),
                    );
                    num_ann.codec = FieldCodec::U16Be;
                    num_ann.scope = grp_scope.clone();
                    suggestions.push(AnnotationSuggestionDto {
                        id: format!("{id_prefix}-hdrnum-{run_idx}"),
                        layer: SuggestionLayer::Detail,
                        family_id: None,
                        confidence: 0.78,
                        reason: format!(
                            "紧随 ASCII 标识后的 2B 大端整数: 列 [{e}..{}) = {val_be} (0x{val_be:04X})",
                            e + 2
                        ),
                        annotation: num_ann,
                    });
                }
            }
        }

        if let Some(op_col) = grp.opcode_col {
            let mut op_vals: Vec<u8> = buckets
                .iter()
                .filter(|b| b.key.hdr_grp == gi)
                .filter_map(|b| b.key.op_byte)
                .collect();
            op_vals.sort_unstable();
            op_vals.dedup();
            let vals_str = op_vals
                .iter()
                .map(|v| format!("0x{v:02X}"))
                .collect::<Vec<StrBuf>>()
                .join(" / ");
            let mut op_ann =
                FieldAnnotation::simple(op_col, op_col + 1, FieldRole::Opcode, "指令码");
            op_ann.codec = FieldCodec::U8;
            op_ann.scope = grp_scope;
            suggestions.push(AnnotationSuggestionDto {
                id: format!("{id_prefix}-opcode"),
                layer: SuggestionLayer::Primary,
                family_id: None,
                confidence: 0.94,
                reason: format!("前缀后第 1 个分流字节 (列 {op_col}), 取值涵盖 {vals_str}"),
                annotation: op_ann,
            });
        }
    }
}

/// Deduplicates identical suggestions sharing the exact same minimal scope & byte span
/// (e.g. echoed H->D/D->H opcodes like F0 7E 48 7F where a single dir-agnostic rule suffices).
pub(super) fn dedup_suggestions(
    suggestions: Vec<AnnotationSuggestionDto>,
) -> Vec<AnnotationSuggestionDto> {
    let mut deduped: Vec<AnnotationSuggestionDto> = Vec::with_capacity(suggestions.len());
    for item in suggestions {
        let dup_pos = deduped.iter().position(|prev| {
            prev.layer == item.layer
                && prev.annotation.scope == item.annotation.scope
                && prev.annotation.start_col == item.annotation.start_col
                && prev.annotation.end_col == item.annotation.end_col
                && prev.annotation.bit_slice == item.annotation.bit_slice
        });
        if let Some(pos) = dup_pos {
            if item.confidence > deduped[pos].confidence {
                deduped[pos] = item;
            }
        } else {
            deduped.push(item);
        }
    }
    deduped
}

pub(super) fn append_bulk_meta_suggestions(
    frames: &[DirectedFrame],
    buckets: &[FamilyBucket],
    hdr_groups: &[HeaderGroup],
    families: &[FrameFamilyDto],
    suggestions: &mut Vec<AnnotationSuggestionDto>,
) {
    // Identify H->D bulk nibble families with >= 16 decoded bytes and >= 4 frames.
    for (bulk_bi, bulk) in buckets.iter().enumerate() {
        if bulk.key.dir != UsbDir::HostToDev || !bulk.key.is_sysex || bulk.indices.len() < 4 {
            continue;
        }
        let grp = &hdr_groups[bulk.key.hdr_grp];
        let body_start = grp.opcode_col.map_or(grp.prefix_len, |c| c + 1);
        if bulk.key.frame_len < body_start + 36 {
            continue;
        }
        // Check if payload region after optional 1B seq and before optional 2B checksum is nibble-encoded.
        let end_cands = [
            bulk.key.frame_len.saturating_sub(3),
            bulk.key.frame_len.saturating_sub(1),
        ];
        let start_cands = [body_start + 1, body_start];
        let mut dec_chunk_len: Option<usize> = None;
        for &ps in &start_cands {
            for &pe in &end_cands {
                if pe <= ps + 32 || !(pe - ps).is_multiple_of(2) {
                    continue;
                }
                let ok = bulk
                    .indices
                    .iter()
                    .take(8)
                    .all(|&fi| frames[fi].bytes[ps..pe].iter().all(|&b| b < 0x10));
                if ok {
                    dec_chunk_len = Some((pe - ps) / 2);
                    break;
                }
            }
            if dec_chunk_len.is_some() {
                break;
            }
        }
        let Some(chunk_bytes) = dec_chunk_len else {
            continue;
        };

        // Measure contiguous bulk-frame run lengths (sections) immediately following each control frame.
        for (ctrl_bi, ctrl) in buckets.iter().enumerate() {
            if ctrl_bi == bulk_bi
                || ctrl.key.dir != UsbDir::HostToDev
                || !ctrl.key.is_sysex
                || ctrl.key.frame_len > 32
            {
                continue;
            }
            let cgrp = &hdr_groups[ctrl.key.hdr_grp];
            let cs = cgrp.opcode_col.map_or(cgrp.prefix_len, |c| c + 1);
            let ce = ctrl.key.frame_len.saturating_sub(1);
            if ce < cs + 8 || !(ce - cs).is_multiple_of(2) {
                continue;
            }
            let all_nib = ctrl
                .indices
                .iter()
                .all(|&fi| frames[fi].bytes[cs..ce].iter().all(|&b| b < 0x10));
            if !all_nib {
                continue;
            }
            // Collect (ctrl_frame_idx, following_bulk_count) pairs for sections >= 4 packets.
            let mut pairs: Vec<(usize, usize)> = Vec::new();
            for &ci in &ctrl.indices {
                let mut bulk_cnt = 0usize;
                let mut prev_bulk_idx: Option<usize> = None;
                let mut scan = ci + 1;
                while scan < frames.len() {
                    let f = &frames[scan];
                    if f.dir == UsbDir::HostToDev {
                        if bulk.indices.binary_search(&scan).is_ok() {
                            // Deduplicate consecutive identical retransmissions so section counts stay accurate.
                            let is_retry =
                                prev_bulk_idx.is_some_and(|pi| frames[pi].bytes == f.bytes);
                            if !is_retry {
                                bulk_cnt += 1;
                                prev_bulk_idx = Some(scan);
                            }
                        } else if bulk_cnt > 0 {
                            break;
                        }
                    }
                    scan += 1;
                }
                if bulk_cnt >= 4 {
                    pairs.push((ci, bulk_cnt));
                }
            }
            if pairs.is_empty() {
                continue;
            }
            let dec_len = (ce - cs) / 2;
            let codec = infer_nibble_endian(&frames[pairs[0].0].bytes[cs..ce]);
            let scope = families[ctrl_bi].scope.clone();
            let mut byte_off = 0usize;
            while byte_off + 4 <= dec_len {
                let mut match_cnt = 0usize;
                let mut match_bytes_mode = 0usize;
                for &(ci, b_cnt) in &pairs {
                    let dec = decode_nibbles(&frames[ci].bytes[cs..ce], codec);
                    let v_be = u32::from_be_bytes([
                        dec[byte_off],
                        dec[byte_off + 1],
                        dec[byte_off + 2],
                        dec[byte_off + 3],
                    ]) as usize;
                    if v_be == b_cnt {
                        match_cnt += 1;
                    } else if v_be > 0 {
                        let ceil_chunks = v_be.div_ceil(chunk_bytes);
                        if ceil_chunks == b_cnt {
                            match_bytes_mode += 1;
                        }
                    }
                }
                let raw_s = cs + byte_off * 2;
                let raw_e = raw_s + 8;
                if match_cnt == pairs.len() {
                    let mut meta_ann =
                        FieldAnnotation::simple(raw_s, raw_e, FieldRole::Len, "分块数量");
                    meta_ann.codec = codec;
                    meta_ann.scope = scope.clone();
                    suggestions.push(AnnotationSuggestionDto {
                        id: format!("{}-meta-cnt-{byte_off}", ctrl.id),
                        layer: SuggestionLayer::Detail,
                        family_id: Some(ctrl.id.clone()),
                        confidence: 0.94,
                        reason: format!(
                            "解码 u32_be 与后续 {} 段分块帧数完全吻合 ({chunk_bytes}B/块)",
                            pairs.len()
                        ),
                        annotation: meta_ann,
                    });
                } else if match_bytes_mode == pairs.len() {
                    let mut meta_ann =
                        FieldAnnotation::simple(raw_s, raw_e, FieldRole::Len, "数据总字节数");
                    meta_ann.codec = codec;
                    meta_ann.scope = scope.clone();
                    suggestions.push(AnnotationSuggestionDto {
                        id: format!("{}-meta-size-{byte_off}", ctrl.id),
                        layer: SuggestionLayer::Detail,
                        family_id: Some(ctrl.id.clone()),
                        confidence: 0.92,
                        reason: format!(
                            "解码 u32_be 按每块 {chunk_bytes}B 向上取整后与后续 {} 段分块数完全吻合",
                            pairs.len()
                        ),
                        annotation: meta_ann,
                    });
                }
                byte_off += 4;
            }
        }
    }
}
