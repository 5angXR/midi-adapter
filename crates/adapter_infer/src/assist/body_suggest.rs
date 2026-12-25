use alloc::format;
use alloc::string::String as StrBuf;
use alloc::vec;
use alloc::vec::Vec;

use adapter_core::{IntegrityAlgebra, UsbDir, resolve_span};

use crate::registry::{
    AnnotationScope, DirectedFrame, FieldAnnotation, FieldCodec, FieldConstraint, FieldRole,
    format_hex,
};
use crate::solver::solve_integrity;

use super::body_spans::fill_remaining_span_suggestions;
use super::families::FamilyBucket;
use super::seq_ack::{
    AckNackCtx, SeqColHit, detect_ack_nack_col, detect_inc_seq_col, detect_stride_addr,
    format_seq_extra, map_integrity_codec,
};
use super::{AnnotationSuggestionDto, ColBehaviorDto, ColBehaviorKind, SuggestionLayer};

pub(super) struct BodySuggestCtx<'a> {
    pub(super) frames: &'a [DirectedFrame],
    pub(super) frame_to_bucket: &'a [usize],
    pub(super) buckets: &'a [FamilyBucket],
    pub(super) seq_cols_by_bucket: &'a [Option<SeqColHit>],
    pub(super) bucket_idx: usize,
    pub(super) bucket: &'a FamilyBucket,
    pub(super) fam_frames: &'a [Vec<u8>],
    pub(super) body_start: usize,
    pub(super) paired_idx: Option<usize>,
    pub(super) paired_sample: Option<&'a [u8]>,
    pub(super) scope: &'a AnnotationScope,
    pub(super) scope_note: &'a str,
}

pub(super) fn populate_family_suggestions(
    ctx: &BodySuggestCtx<'_>,
    col_behaviors: &mut [ColBehaviorDto],
    suggestions: &mut Vec<AnnotationSuggestionDto>,
) {
    let body_end = ctx.bucket.key.frame_len.saturating_sub(1);
    let mut covered: Vec<bool> = vec![false; ctx.bucket.key.frame_len];
    let data_end =
        detect_checksum_suggestion(ctx, body_end, &mut covered, col_behaviors, suggestions);

    detect_seq_or_ack_suggestion(ctx, data_end, &mut covered, col_behaviors, suggestions);
    detect_addr_suggestion(ctx, data_end, &mut covered, col_behaviors, suggestions);
    detect_len_suggestion(ctx, data_end, &mut covered, col_behaviors, suggestions);
    detect_echo_suggestions(ctx, data_end, &mut covered, col_behaviors, suggestions);
    fill_remaining_span_suggestions(ctx, data_end, &covered, col_behaviors, suggestions);
}

fn detect_checksum_suggestion(
    ctx: &BodySuggestCtx<'_>,
    body_end: usize,
    covered: &mut [bool],
    col_behaviors: &mut [ColBehaviorDto],
    suggestions: &mut Vec<AnnotationSuggestionDto>,
) -> usize {
    let mut data_end = body_end;
    if ctx.fam_frames.len() >= 4
        && let Ok(solved) = solve_integrity(ctx.fam_frames)
        && let Ok(ck_rng) = resolve_span(ctx.bucket.key.frame_len, solved.spec.target_span)
    {
        let cs = ck_rng.start;
        let ce = ck_rng.end;
        if cs >= ctx.body_start && ce <= body_end && cs < ce {
            let alg_name = match solved.spec.alg {
                IntegrityAlgebra::ModSum { .. } => "ModSum",
                IntegrityAlgebra::BitXor { .. } => "BitXor",
                IntegrityAlgebra::PolyCrc { .. } => "PolyCrc",
            };
            let ck_codec = map_integrity_codec(solved.spec.codec);
            let mut ck_ann = FieldAnnotation::simple(cs, ce, FieldRole::Checksum, "校验和");
            ck_ann.codec = ck_codec;
            ck_ann.scope = ctx.scope.clone();
            let (in_s, in_e) = resolve_span(ctx.bucket.key.frame_len, solved.spec.input_span)
                .map_or((0, 0), |rng| (rng.start, rng.end));
            suggestions.push(AnnotationSuggestionDto {
                id: format!("{}-ck", ctx.bucket.id),
                layer: SuggestionLayer::Primary,
                family_id: Some(ctx.bucket.id.clone()),
                confidence: 0.97,
                reason: format!(
                    "自动求解成功: {alg_name} ({ck_codec:?}) 覆盖 [{in_s}..{in_e}) -> [{cs}..{ce}){}",
                    ctx.scope_note
                ),
                annotation: ck_ann,
            });
            for col in cs..ce {
                covered[col] = true;
                col_behaviors[col].kind = ColBehaviorKind::Checksum;
                col_behaviors[col].hint = format!("校验和 ({alg_name}/{ck_codec:?})");
            }
            data_end = cs;
        }
    }
    data_end
}

fn detect_seq_or_ack_suggestion(
    ctx: &BodySuggestCtx<'_>,
    data_end: usize,
    covered: &mut [bool],
    col_behaviors: &mut [ColBehaviorDto],
    suggestions: &mut Vec<AnnotationSuggestionDto>,
) {
    if ctx.fam_frames.len() >= 3 && ctx.bucket.key.dir == UsbDir::HostToDev {
        if let Some(seq_hit) = detect_inc_seq_col(ctx.fam_frames, ctx.body_start, data_end) {
            let seq_col = seq_hit.col;
            let modulo = seq_hit.modulo;
            let mut seq_ann =
                FieldAnnotation::simple(seq_col, seq_col + 1, FieldRole::SeqCtr, "包序号");
            seq_ann.codec = if modulo == 128 {
                FieldCodec::MidiU7Be
            } else {
                FieldCodec::U8
            };
            seq_ann.constraint = FieldConstraint::Increment { stride: 1, modulo };
            seq_ann.scope = ctx.scope.clone();
            let extra = format_seq_extra(&seq_hit);
            suggestions.push(AnnotationSuggestionDto {
                id: format!("{}-seq", ctx.bucket.id),
                layer: SuggestionLayer::Primary,
                family_id: Some(ctx.bucket.id.clone()),
                confidence: 0.95,
                reason: format!(
                    "跨 {} 帧递增 (mod {modulo}){extra}{}",
                    ctx.fam_frames.len(),
                    ctx.scope_note
                ),
                annotation: seq_ann,
            });
            covered[seq_col] = true;
            col_behaviors[seq_col].kind = ColBehaviorKind::SeqInc;
            col_behaviors[seq_col].hint = format!("+1 递增 (mod {modulo}){extra}");
        }
    } else if ctx.fam_frames.len() >= 2
        && ctx.bucket.key.dir == UsbDir::DevToHost
        && let Some(pi) = ctx.paired_idx
        && let Some(req_seq_hit) = ctx.seq_cols_by_bucket[pi]
    {
        let req_bucket = &ctx.buckets[pi];
        let req_seq_col = req_seq_hit.col;
        let pairs: Vec<(&[u8], u8)> = req_bucket
            .indices
            .iter()
            .filter_map(|&ri| {
                let next = ctx.frames.get(ri + 1)?;
                if next.dir == UsbDir::DevToHost && ctx.frame_to_bucket[ri + 1] == ctx.bucket_idx {
                    let sv = *ctx.frames[ri].bytes.get(req_seq_col)?;
                    Some((next.bytes.as_slice(), sv))
                } else {
                    None
                }
            })
            .collect();
        if pairs.len() >= 2 {
            for col in ctx.body_start..data_end {
                if covered[col] {
                    continue;
                }
                if col_behaviors[col].distinct_cnt > 1
                    && pairs.iter().all(|(b, sv)| b.get(col) == Some(sv))
                {
                    let mut ack_seq =
                        FieldAnnotation::simple(col, col + 1, FieldRole::SeqCtr, "回显序号");
                    ack_seq.constraint = FieldConstraint::EchoReq;
                    ack_seq.scope = ctx.scope.clone();
                    suggestions.push(AnnotationSuggestionDto {
                        id: format!("{}-ack-seq-{col}", ctx.bucket.id),
                        layer: SuggestionLayer::Primary,
                        family_id: Some(ctx.bucket.id.clone()),
                        confidence: 0.96,
                        reason: format!(
                            "与配对请求帧列 {req_seq_col} 逐帧完全一致 (可作 $seq 校验){}",
                            ctx.scope_note
                        ),
                        annotation: ack_seq,
                    });
                    covered[col] = true;
                    col_behaviors[col].kind = ColBehaviorKind::EchoPeer;
                    col_behaviors[col].hint = StrBuf::from("回显请求包序号 ($seq)");
                }
            }
        }
        // Detect ACK/NACK flow-control byte by correlating reply value with next H2D seq advance vs retry.
        if ctx.bucket.key.frame_len <= 10
            && let Some(ack_hit) = detect_ack_nack_col(&AckNackCtx {
                frames: ctx.frames,
                frame_to_bucket: ctx.frame_to_bucket,
                req_indices: &req_bucket.indices,
                ack_bucket_idx: ctx.bucket_idx,
                start: ctx.body_start,
                end: data_end,
                covered,
                req_seq: req_seq_hit,
            })
        {
            let col = ack_hit.col;
            let mut st_ann =
                FieldAnnotation::simple(col, col + 1, FieldRole::StatusAck, "ACK/NACK 状态");
            st_ann.codec = FieldCodec::U8;
            st_ann.constraint = FieldConstraint::WildcardAny;
            st_ann.scope = ctx.scope.clone();
            suggestions.push(AnnotationSuggestionDto {
                id: format!("{}-ack-nack-{col}", ctx.bucket.id),
                layer: SuggestionLayer::Primary,
                family_id: Some(ctx.bucket.id.clone()),
                confidence: 0.95,
                reason: format!("流控关联识别: {}{}", ack_hit.summary, ctx.scope_note),
                annotation: st_ann,
            });
            covered[col] = true;
            col_behaviors[col].kind = ColBehaviorKind::Varying;
            col_behaviors[col].hint = ack_hit.summary;
        }
    }
}

fn detect_addr_suggestion(
    ctx: &BodySuggestCtx<'_>,
    data_end: usize,
    covered: &mut [bool],
    col_behaviors: &mut [ColBehaviorDto],
    suggestions: &mut Vec<AnnotationSuggestionDto>,
) {
    if ctx.fam_frames.len() >= 3
        && ctx.bucket.key.dir == UsbDir::HostToDev
        && let Some(addr_hit) =
            detect_stride_addr(ctx.fam_frames, ctx.body_start, data_end, covered)
    {
        let mut addr_ann = FieldAnnotation::simple(
            addr_hit.start,
            addr_hit.end,
            FieldRole::Address,
            "地址/偏移",
        );
        addr_ann.codec = addr_hit.codec;
        addr_ann.constraint = FieldConstraint::Increment {
            stride: addr_hit.stride,
            modulo: 0,
        };
        addr_ann.scope = ctx.scope.clone();
        suggestions.push(AnnotationSuggestionDto {
            id: format!("{}-addr", ctx.bucket.id),
            layer: SuggestionLayer::Primary,
            family_id: Some(ctx.bucket.id.clone()),
            confidence: 0.92,
            reason: format!(
                "按 {:?} 解码跨 {} 帧恒定步长 +{} (起始 0x{:X})",
                addr_hit.codec,
                ctx.fam_frames.len(),
                addr_hit.stride,
                addr_hit.start_val
            ),
            annotation: addr_ann,
        });
        for col in addr_hit.start..addr_hit.end {
            covered[col] = true;
            col_behaviors[col].kind = ColBehaviorKind::AddrStride;
            col_behaviors[col].hint = format!("步长 +{} ({:?})", addr_hit.stride, addr_hit.codec);
        }
    }
}

fn detect_len_suggestion(
    ctx: &BodySuggestCtx<'_>,
    data_end: usize,
    covered: &mut [bool],
    col_behaviors: &mut [ColBehaviorDto],
    suggestions: &mut Vec<AnnotationSuggestionDto>,
) {
    let len_scan_end = (ctx.body_start + 4).min(data_end);
    for col in ctx.body_start..len_scan_end {
        if covered[col] || col_behaviors[col].distinct_cnt != 1 {
            continue;
        }
        let val = usize::from(ctx.fam_frames[0][col]);
        let rem_bytes = data_end.saturating_sub(col + 1);
        let frame_len = ctx.bucket.key.frame_len;
        let match_desc = if val > 0 && val == frame_len {
            Some("等于帧总字节数")
        } else if val > 0 && val == frame_len.saturating_sub(2) {
            Some("等于去头尾 (F0/F7) 长度")
        } else if val > 0 && val == rem_bytes && rem_bytes >= 2 {
            Some("等于后续剩余有效字节数")
        } else {
            None
        };
        if let Some(desc) = match_desc {
            let mut len_ann = FieldAnnotation::simple(col, col + 1, FieldRole::Len, "长度");
            len_ann.codec = FieldCodec::U8;
            len_ann.scope = ctx.scope.clone();
            suggestions.push(AnnotationSuggestionDto {
                id: format!("{}-len-{col}", ctx.bucket.id),
                layer: SuggestionLayer::Primary,
                family_id: Some(ctx.bucket.id.clone()),
                confidence: 0.78,
                reason: format!("列 {col} 取值 {val} {desc}"),
                annotation: len_ann,
            });
            covered[col] = true;
            col_behaviors[col].kind = ColBehaviorKind::LenMatch;
            col_behaviors[col].hint = StrBuf::from(desc);
            break;
        }
    }
}

fn detect_echo_suggestions(
    ctx: &BodySuggestCtx<'_>,
    data_end: usize,
    covered: &mut [bool],
    col_behaviors: &mut [ColBehaviorDto],
    suggestions: &mut Vec<AnnotationSuggestionDto>,
) {
    let Some(peer) = ctx.paired_sample else {
        return;
    };
    let peer_end = peer.len().saturating_sub(1);
    let max_echo_end = data_end.min(peer_end);
    let mut col = ctx.body_start;
    while col < max_echo_end {
        if covered[col] {
            col += 1;
            continue;
        }
        let same_const =
            col_behaviors[col].distinct_cnt == 1 && ctx.fam_frames[0][col] == peer[col];
        if !same_const {
            col += 1;
            continue;
        }
        let start = col;
        while col < max_echo_end
            && !covered[col]
            && col_behaviors[col].distinct_cnt == 1
            && ctx.fam_frames[0][col] == peer[col]
        {
            col += 1;
        }
        let run = &ctx.fam_frames[0][start..col];
        let has_nonzero = run.iter().any(|&b| b != 0);
        let run_len = col - start;
        if (run_len >= 2 && has_nonzero) || (ctx.fam_frames.len() == 1 && has_nonzero) {
            let role = if run_len >= 2 {
                FieldRole::Address
            } else {
                FieldRole::Custom
            };
            let label = if role == FieldRole::Address {
                "回显地址/参数"
            } else {
                "回显字段"
            };
            let mut echo_ann = FieldAnnotation::simple(start, col, role, label);
            if ctx.bucket.key.dir == UsbDir::DevToHost {
                echo_ann.constraint = FieldConstraint::EchoReq;
            }
            echo_ann.scope = ctx.scope.clone();
            let kind_hint = if ctx.bucket.key.dir == UsbDir::DevToHost {
                "与配对请求帧同位置原样回显"
            } else {
                "在配对响应帧同位置原样回显"
            };
            suggestions.push(AnnotationSuggestionDto {
                id: format!("{}-echo-{start}-{col}", ctx.bucket.id),
                layer: SuggestionLayer::Primary,
                family_id: Some(ctx.bucket.id.clone()),
                confidence: if run_len >= 2 { 0.9 } else { 0.72 },
                reason: format!("{kind_hint} ({}), 列 [{start}..{col})", format_hex(run)),
                annotation: echo_ann,
            });
            for c in start..col {
                covered[c] = true;
                col_behaviors[c].kind = ColBehaviorKind::EchoPeer;
                col_behaviors[c].hint = StrBuf::from(kind_hint);
            }
        }
    }
}
