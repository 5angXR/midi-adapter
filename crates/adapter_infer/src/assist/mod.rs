mod body_spans;
mod body_suggest;
mod families;
mod nibble;
mod phases;
mod seq_ack;
mod suggestions;
mod timeline;

use alloc::format;
use alloc::string::String as StrBuf;
use alloc::vec;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use adapter_core::UsbDir;

use crate::registry::{
    AnnotationScope, DirectedFrame, FieldAnnotation, UserAnnotations, common_prefix_len, is_sysex,
};

use body_suggest::{BodySuggestCtx, populate_family_suggestions};
use families::{
    HeaderGroup, bucket_families, build_non_sysex_families, detect_opcode_col, format_scope_note,
    infer_minimal_scope, init_col_behaviors, pair_directional_families, split_header_groups,
};
pub use phases::build_usb_phases;
use seq_ack::{SeqColHit, detect_inc_seq_col};
use suggestions::{append_bulk_meta_suggestions, dedup_suggestions, emit_header_suggestions};
use timeline::build_protocol_timeline;

/// Observed behavioral category for a single byte column across a frame family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColBehaviorKind {
    SysexFraming,
    Const,
    AsciiConst,
    EchoPeer,
    SeqInc,
    AddrStride,
    LenMatch,
    Checksum,
    HighEntropy,
    Varying,
}

/// Per-column diagnostic summary assisting human frame annotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColBehaviorDto {
    pub col: usize,
    pub kind: ColBehaviorKind,
    pub min_byte: u8,
    pub max_byte: u8,
    pub distinct_cnt: usize,
    pub ascii_char: Option<char>,
    pub hint: StrBuf,
}

/// Auto-clustered group of structurally similar directional frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameFamilyDto {
    pub family_id: StrBuf,
    pub label: StrBuf,
    pub dir: UsbDir,
    pub frame_len: usize,
    pub frame_cnt: usize,
    pub sample_indices: Vec<usize>,
    pub sample_frames: Vec<Vec<u8>>,
    pub paired_family_id: Option<StrBuf>,
    pub paired_sample: Option<Vec<u8>>,
    pub scope: AnnotationScope,
    pub col_behaviors: Vec<ColBehaviorDto>,
}

/// Recommendation layer distinguishing non-overlapping primary spans from detail sub-spans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuggestionLayer {
    Primary,
    Detail,
}

/// Candidate field annotation with confidence score and Chinese rationale.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnnotationSuggestionDto {
    pub id: StrBuf,
    pub layer: SuggestionLayer,
    pub family_id: Option<StrBuf>,
    pub confidence: f64,
    pub reason: StrBuf,
    pub annotation: FieldAnnotation,
}

/// Contiguous run of captured frames sharing the same USB `(bus, dev_addr)` endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbPhaseDto {
    pub phase_idx: usize,
    pub bus: u16,
    pub dev_addr: u16,
    pub label: StrBuf,
    pub start_idx: usize,
    pub end_idx: usize,
    pub frame_cnt: usize,
}

/// Folded chronological communication step summarizing protocol ordering across a capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineEntryDto {
    pub idx: usize,
    pub kind: StrBuf,
    pub bus: u16,
    pub dev_addr: u16,
    pub label: StrBuf,
    pub start_seq: u64,
    pub end_seq: u64,
    pub start_ts_ms: u64,
    pub end_ts_ms: u64,
    pub dt_from_prev_ms: u64,
    pub repeat_cnt: usize,
    pub retry_cnt: usize,
    pub sample_req_hex: StrBuf,
    pub sample_rep_hex: StrBuf,
    pub note: StrBuf,
}

/// Full structural assistance report returned to the browser workbench.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FrameAssistReport {
    pub shared_prefix_len: usize,
    pub opcode_col: Option<usize>,
    pub phases: Vec<UsbPhaseDto>,
    pub families: Vec<FrameFamilyDto>,
    pub suggestions: Vec<AnnotationSuggestionDto>,
    #[serde(default)]
    pub timeline: Vec<TimelineEntryDto>,
}

/// Inspects captured frames and emits USB phases, multi-header families, column traits, and suggestions.
pub fn inspect_frames(frames: &[DirectedFrame], ann: &UserAnnotations) -> FrameAssistReport {
    let phases = build_usb_phases(frames);
    let sysex_indices: Vec<usize> = frames
        .iter()
        .enumerate()
        .filter_map(|(idx, f)| if is_sysex(&f.bytes) { Some(idx) } else { None })
        .collect();

    if sysex_indices.is_empty() {
        return FrameAssistReport {
            shared_prefix_len: 0,
            opcode_col: None,
            phases,
            families: build_non_sysex_families(frames),
            suggestions: Vec::new(),
            timeline: Vec::new(),
        };
    }

    let sysex_frames: Vec<Vec<u8>> = sysex_indices
        .iter()
        .map(|&i| frames[i].bytes.clone())
        .collect();
    let min_sysex_len = sysex_frames.iter().map(Vec::len).min().unwrap_or(0);
    let raw_prefix = common_prefix_len(&sysex_frames);
    let shared_prefix_len = raw_prefix.min(min_sysex_len.saturating_sub(1));
    let global_opcode_col = detect_opcode_col(&sysex_frames, shared_prefix_len, min_sysex_len, ann);

    // Partition SysEx frames with a dynamic prefix tree so dual-mode forks at any column never collapse.
    let mut hdr_groups: Vec<HeaderGroup> = Vec::new();
    split_header_groups(frames, &sysex_indices, 0, &mut hdr_groups);
    let is_multi_hdr = hdr_groups.len() >= 2;
    if !is_multi_hdr && !hdr_groups.is_empty() {
        hdr_groups[0].prefix_len = shared_prefix_len;
        hdr_groups[0].opcode_col = global_opcode_col;
    }

    let (buckets, frame_to_bucket) = bucket_families(frames, &hdr_groups);
    let paired_map = pair_directional_families(frames, &buckets, &frame_to_bucket);

    let mut suggestions: Vec<AnnotationSuggestionDto> = Vec::new();
    emit_header_suggestions(
        frames,
        &hdr_groups,
        &buckets,
        is_multi_hdr,
        &mut suggestions,
    );

    // First pass: detect SeqCtr columns for HostToDev chunk streams (resilient to retries/resets).
    let mut seq_cols_by_bucket: Vec<Option<SeqColHit>> = vec![None; buckets.len()];
    for (bi, bucket) in buckets.iter().enumerate() {
        if bucket.key.dir == UsbDir::HostToDev && bucket.key.is_sysex && bucket.indices.len() >= 3 {
            let grp = &hdr_groups[bucket.key.hdr_grp];
            let body_start = grp.opcode_col.map_or(grp.prefix_len, |c| c + 1);
            let fam_frames: Vec<Vec<u8>> = bucket
                .indices
                .iter()
                .map(|&i| frames[i].bytes.clone())
                .collect();
            let end_col = bucket.key.frame_len.saturating_sub(1);
            if let Some(hit) = detect_inc_seq_col(&fam_frames, body_start, end_col) {
                seq_cols_by_bucket[bi] = Some(hit);
            }
        }
    }

    let mut families: Vec<FrameFamilyDto> = Vec::with_capacity(buckets.len());
    for (bi, bucket) in buckets.iter().enumerate() {
        let grp = &hdr_groups[bucket.key.hdr_grp];
        let body_start = grp.opcode_col.map_or(grp.prefix_len, |c| c + 1);
        let fam_frames: Vec<Vec<u8>> = bucket
            .indices
            .iter()
            .map(|&i| frames[i].bytes.clone())
            .collect();
        let paired_idx = paired_map[bi];
        let paired_family_id = paired_idx.map(|pi| buckets[pi].id.clone());
        let paired_sample = paired_idx.map(|pi| frames[buckets[pi].indices[0]].bytes.clone());
        let scope = infer_minimal_scope(bucket, grp, is_multi_hdr, &fam_frames[0], &buckets);
        let scope_note = format_scope_note(&scope);

        let mut col_behaviors = init_col_behaviors(
            &fam_frames,
            grp.prefix_len,
            grp.opcode_col,
            bucket.key.is_sysex,
        );

        if bucket.key.is_sysex && bucket.key.frame_len > body_start {
            populate_family_suggestions(
                &BodySuggestCtx {
                    frames,
                    frame_to_bucket: &frame_to_bucket,
                    buckets: &buckets,
                    seq_cols_by_bucket: &seq_cols_by_bucket,
                    bucket_idx: bi,
                    bucket,
                    fam_frames: &fam_frames,
                    body_start,
                    paired_idx,
                    paired_sample: paired_sample.as_deref(),
                    scope: &scope,
                    scope_note: &scope_note,
                },
                &mut col_behaviors,
                &mut suggestions,
            );
        }

        let sample_indices: Vec<usize> = bucket.indices.iter().take(8).copied().collect();
        let sample_frames: Vec<Vec<u8>> = sample_indices
            .iter()
            .map(|&i| frames[i].bytes.clone())
            .collect();
        let dir_text = match bucket.key.dir {
            UsbDir::HostToDev => "上位机->下位机",
            UsbDir::DevToHost => "下位机->上位机",
        };
        let label = match bucket.key.op_byte {
            Some(op) => format!(
                "[{dir_text}] Op 0x{op:02X} · {}B (x{})",
                bucket.key.frame_len,
                bucket.indices.len()
            ),
            None if bucket.key.is_sysex => format!(
                "[{dir_text}] SysEx {}B (x{})",
                bucket.key.frame_len,
                bucket.indices.len()
            ),
            None => format!(
                "[{dir_text}] 非 SysEx {}B (x{})",
                bucket.key.frame_len,
                bucket.indices.len()
            ),
        };

        families.push(FrameFamilyDto {
            family_id: bucket.id.clone(),
            label,
            dir: bucket.key.dir,
            frame_len: bucket.key.frame_len,
            frame_cnt: bucket.indices.len(),
            sample_indices,
            sample_frames,
            paired_family_id,
            paired_sample,
            scope,
            col_behaviors,
        });
    }

    // Cross-family metadata correlation: detect section total-size / chunk-count hints.
    append_bulk_meta_suggestions(frames, &buckets, &hdr_groups, &families, &mut suggestions);
    let deduped = dedup_suggestions(suggestions);
    let timeline = build_protocol_timeline(frames, &frame_to_bucket, &buckets, &hdr_groups);

    FrameAssistReport {
        shared_prefix_len,
        opcode_col: global_opcode_col,
        phases,
        families,
        suggestions: deduped,
        timeline,
    }
}
