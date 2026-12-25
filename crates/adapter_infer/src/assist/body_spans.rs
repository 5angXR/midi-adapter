use alloc::format;
use alloc::vec::Vec;

use adapter_core::UsbDir;

use crate::registry::{FieldAnnotation, FieldCodec, FieldConstraint, FieldRole};

use super::body_suggest::BodySuggestCtx;
use super::nibble::{
    find_ascii_runs, find_zero_runs, infer_nibble_endian_many, preview_nibble_ascii,
};
use super::{AnnotationSuggestionDto, ColBehaviorDto, SuggestionLayer};

pub(super) fn fill_remaining_span_suggestions(
    ctx: &BodySuggestCtx<'_>,
    data_end: usize,
    covered: &[bool],
    col_behaviors: &[ColBehaviorDto],
    suggestions: &mut Vec<AnnotationSuggestionDto>,
) {
    let mut col = ctx.body_start;
    while col < data_end {
        if covered[col] {
            col += 1;
            continue;
        }
        let start = col;
        while col < data_end && !covered[col] {
            col += 1;
        }
        let rem_len = col - start;
        let all_nibble = rem_len >= 2
            && rem_len.is_multiple_of(2)
            && ctx
                .fam_frames
                .iter()
                .all(|f| f[start..col].iter().all(|&b| b < 0x10));
        let all_const = (start..col).all(|c| col_behaviors[c].distinct_cnt == 1);
        let nibble_codec = if all_nibble {
            Some(infer_nibble_endian_many(ctx.fam_frames, start, col))
        } else {
            None
        };
        let (role, label, constraint, reason) = if ctx.bucket.key.dir == UsbDir::DevToHost {
            if rem_len == 1 && all_const && ctx.fam_frames.len() >= 2 {
                (
                    FieldRole::StatusAck,
                    "ACK 状态",
                    FieldConstraint::FixedConst,
                    format!(
                        "响应帧列 [{start}..{col}) 在 {} 帧中保持恒定 (0x{:02X}){}",
                        ctx.fam_frames.len(),
                        ctx.fam_frames[0][start],
                        ctx.scope_note
                    ),
                )
            } else if let Some(nc) = nibble_codec {
                let preview = preview_nibble_ascii(&ctx.fam_frames[0][start..col], nc);
                (
                    FieldRole::Payload,
                    "Nibble 响应数据",
                    FieldConstraint::WildcardAny,
                    format!(
                        "响应帧区间 [{start}..{col}) ({rem_len}B -> {}B) 所有字节 < 0x10, 推断为 {nc:?}{preview}{}",
                        rem_len / 2,
                        ctx.scope_note
                    ),
                )
            } else {
                (
                    FieldRole::Payload,
                    "响应数据/状态",
                    FieldConstraint::WildcardAny,
                    format!(
                        "响应帧剩余区间 [{start}..{col}) ({rem_len}B), 默认作为可变数据通配 ??{}",
                        ctx.scope_note
                    ),
                )
            }
        } else if let Some(nc) = nibble_codec {
            let preview = preview_nibble_ascii(&ctx.fam_frames[0][start..col], nc);
            (
                FieldRole::Payload,
                "Nibble 数据载荷",
                FieldConstraint::Auto,
                format!(
                    "请求帧区间 [{start}..{col}) ({rem_len}B -> {}B) 所有字节 < 0x10, 推断为 {nc:?}{preview}{}",
                    rem_len / 2,
                    ctx.scope_note
                ),
            )
        } else {
            (
                FieldRole::Payload,
                "数据载荷",
                FieldConstraint::Auto,
                format!(
                    "请求帧剩余区间 [{start}..{col}) ({rem_len}B){}",
                    ctx.scope_note
                ),
            )
        };
        let mut rem_ann = FieldAnnotation::simple(start, col, role, label);
        rem_ann.constraint = constraint;
        rem_ann.scope = ctx.scope.clone();
        if let Some(nc) = nibble_codec {
            rem_ann.codec = nc;
        }
        suggestions.push(AnnotationSuggestionDto {
            id: format!("{}-rem-{start}-{col}", ctx.bucket.id),
            layer: SuggestionLayer::Primary,
            family_id: Some(ctx.bucket.id.clone()),
            confidence: if all_nibble || ctx.fam_frames.len() >= 3 {
                0.86
            } else {
                0.68
            },
            reason,
            annotation: rem_ann,
        });

        // Nested detail hints inside non-nibble body spans (embedded ASCII tags & zero padding).
        if !all_nibble && rem_len >= 4 {
            for (r_idx, (as_s, as_e, text)) in find_ascii_runs(&ctx.fam_frames[0], start, col)
                .into_iter()
                .enumerate()
            {
                if as_e - as_s >= 3
                    && ctx
                        .fam_frames
                        .iter()
                        .all(|f| f[as_s..as_e] == ctx.fam_frames[0][as_s..as_e])
                {
                    let mut asc_ann = FieldAnnotation::simple(
                        as_s,
                        as_e,
                        FieldRole::ModelId,
                        &format!("ASCII {text}"),
                    );
                    asc_ann.codec = FieldCodec::Ascii;
                    asc_ann.scope = ctx.scope.clone();
                    suggestions.push(AnnotationSuggestionDto {
                        id: format!("{}-body-ascii-{r_idx}", ctx.bucket.id),
                        layer: SuggestionLayer::Detail,
                        family_id: Some(ctx.bucket.id.clone()),
                        confidence: 0.85,
                        reason: format!(
                            "数据区列 [{as_s}..{as_e}) 为固定可打印 ASCII \"{text}\"{}",
                            ctx.scope_note
                        ),
                        annotation: asc_ann,
                    });
                }
            }
            for (p_idx, (ps, pe)) in find_zero_runs(ctx.fam_frames, start, col)
                .into_iter()
                .enumerate()
            {
                let mut pad_ann = FieldAnnotation::simple(ps, pe, FieldRole::Padding, "0x00 填充");
                pad_ann.constraint = FieldConstraint::FixedConst;
                pad_ann.scope = ctx.scope.clone();
                suggestions.push(AnnotationSuggestionDto {
                    id: format!("{}-pad-{p_idx}", ctx.bucket.id),
                    layer: SuggestionLayer::Detail,
                    family_id: Some(ctx.bucket.id.clone()),
                    confidence: 0.8,
                    reason: format!("列 [{ps}..{pe}) 在全部样本中恒为 0x00 填充"),
                    annotation: pad_ann,
                });
            }
        }
    }
}
