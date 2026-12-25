use alloc::format;
use alloc::string::String as StrBuf;
use alloc::vec;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use adapter_core::{Endian, IntegrityAlgebra, IntegrityCodec, UsbDir, WireIntCodec, read_wire_int};

use crate::registry::{
    AnnotationScope, DirectedFrame, FieldAnnotation, FieldCodec, FieldConstraint, FieldRole,
    UserAnnotations, common_prefix_len, format_hex, is_sysex,
};
use crate::solver::solve_integrity;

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

struct HeaderGroup {
    id: StrBuf,
    root: Vec<u8>,
    frame_indices: Vec<usize>,
    prefix_len: usize,
    opcode_col: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FamilyKey {
    hdr_grp: usize,
    dir: UsbDir,
    is_sysex: bool,
    op_byte: Option<u8>,
    frame_len: usize,
}

struct FamilyBucket {
    id: StrBuf,
    key: FamilyKey,
    indices: Vec<usize>,
}

/// Builds contiguous USB communication phases so cross-reboot mode switches can be isolated cleanly.
pub fn build_usb_phases(frames: &[DirectedFrame]) -> Vec<UsbPhaseDto> {
    let mut phases: Vec<UsbPhaseDto> = Vec::new();
    let mut curr_ep: Option<(u16, u16)> = None;
    let mut start_idx = 0usize;

    for (idx, frame) in frames.iter().enumerate() {
        let ep = (frame.bus, frame.dev_addr);
        if ep == (0, 0) {
            continue;
        }
        match curr_ep {
            None => {
                curr_ep = Some(ep);
                start_idx = idx;
            }
            Some(prev) if prev != ep => {
                let phase_idx = phases.len();
                let end_idx = idx;
                let frame_cnt = end_idx.saturating_sub(start_idx);
                phases.push(UsbPhaseDto {
                    phase_idx,
                    bus: prev.0,
                    dev_addr: prev.1,
                    label: format!(
                        "阶段 #{} [USB {}:{}] (帧 #{}..#{}, {} 帧)",
                        phase_idx + 1,
                        prev.0,
                        prev.1,
                        frames[start_idx].seq,
                        frames[end_idx.saturating_sub(1)].seq,
                        frame_cnt
                    ),
                    start_idx,
                    end_idx,
                    frame_cnt,
                });
                curr_ep = Some(ep);
                start_idx = idx;
            }
            Some(_) => {}
        }
    }
    if let Some(last) = curr_ep {
        let phase_idx = phases.len();
        let end_idx = frames.len();
        let frame_cnt = end_idx.saturating_sub(start_idx);
        phases.push(UsbPhaseDto {
            phase_idx,
            bus: last.0,
            dev_addr: last.1,
            label: format!(
                "阶段 #{} [USB {}:{}] (帧 #{}..#{}, {} 帧)",
                phase_idx + 1,
                last.0,
                last.1,
                frames[start_idx].seq,
                frames[end_idx.saturating_sub(1)].seq,
                frame_cnt
            ),
            start_idx,
            end_idx,
            frame_cnt,
        });
    }
    phases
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

    let mut frame_to_hdr: Vec<usize> = vec![0; frames.len()];
    for (gi, grp) in hdr_groups.iter().enumerate() {
        for &f_idx in &grp.frame_indices {
            frame_to_hdr[f_idx] = gi;
        }
    }

    let mut buckets: Vec<FamilyBucket> = Vec::new();
    let mut frame_to_bucket: Vec<usize> = vec![0; frames.len()];
    for (idx, frame) in frames.iter().enumerate() {
        let sysex = is_sysex(&frame.bytes);
        let hdr_grp = if sysex { frame_to_hdr[idx] } else { 0 };
        let op_byte = if sysex {
            hdr_groups[hdr_grp]
                .opcode_col
                .and_then(|c| frame.bytes.get(c).copied())
        } else {
            None
        };
        let key = FamilyKey {
            hdr_grp,
            dir: frame.dir,
            is_sysex: sysex,
            op_byte,
            frame_len: frame.bytes.len(),
        };
        if let Some(bi) = buckets.iter().position(|b| b.key == key) {
            buckets[bi].indices.push(idx);
            frame_to_bucket[idx] = bi;
        } else {
            let bi = buckets.len();
            let id = make_family_id(&key, bi);
            buckets.push(FamilyBucket {
                id,
                key,
                indices: vec![idx],
            });
            frame_to_bucket[idx] = bi;
        }
    }

    // Infer dominant Host->Dev <-> Dev->Host pairing only within the same USB endpoint (O(N)).
    let mut pair_cnts: Vec<(usize, usize, usize)> = Vec::new();
    for idx in 0..frames.len().saturating_sub(1) {
        if frames[idx].dir == UsbDir::HostToDev
            && frames[idx + 1].dir == UsbDir::DevToHost
            && frames[idx].same_usb_ep(&frames[idx + 1])
        {
            let ri = frame_to_bucket[idx];
            let pi = frame_to_bucket[idx + 1];
            if let Some(entry) = pair_cnts.iter_mut().find(|e| e.0 == ri && e.1 == pi) {
                entry.2 += 1;
            } else {
                pair_cnts.push((ri, pi, 1));
            }
        }
    }
    let mut paired_map: Vec<Option<usize>> = vec![None; buckets.len()];
    pair_cnts.sort_by_key(|a| core::cmp::Reverse(a.2));
    for (ri, pi, _) in pair_cnts {
        if paired_map[ri].is_none() {
            paired_map[ri] = Some(pi);
        }
        if paired_map[pi].is_none() {
            paired_map[pi] = Some(ri);
        }
    }

    let mut suggestions: Vec<AnnotationSuggestionDto> = Vec::new();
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

    let mut seq_cols_by_bucket: Vec<Option<SeqColHit>> = vec![None; buckets.len()];

    // First pass: detect SeqCtr columns for HostToDev chunk streams (resilient to retries/resets).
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
        let grp_prefix_len = grp.prefix_len;
        let opcode_col = grp.opcode_col;
        let body_start = opcode_col.map_or(grp_prefix_len, |c| c + 1);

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

        let mut col_behaviors =
            init_col_behaviors(&fam_frames, grp_prefix_len, opcode_col, bucket.key.is_sysex);

        if bucket.key.is_sysex && bucket.key.frame_len > body_start {
            let body_end = bucket.key.frame_len.saturating_sub(1);
            let mut covered: Vec<bool> = vec![false; bucket.key.frame_len];
            let mut data_end = body_end;

            // 1. Checksum detection on families with >= 4 frames.
            if fam_frames.len() >= 4
                && let Ok(solved) = solve_integrity(&fam_frames)
            {
                let cs = solved.spec.target_span.start_from_head;
                let ce = bucket
                    .key
                    .frame_len
                    .saturating_sub(solved.spec.target_span.end_from_tail);
                if cs >= body_start && ce <= body_end && cs < ce {
                    let alg_name = match solved.spec.alg {
                        IntegrityAlgebra::ModSum { .. } => "ModSum",
                        IntegrityAlgebra::BitXor { .. } => "BitXor",
                        IntegrityAlgebra::PolyCrc { .. } => "PolyCrc",
                    };
                    let ck_codec = map_integrity_codec(solved.spec.codec);
                    let mut ck_ann = FieldAnnotation::simple(cs, ce, FieldRole::Checksum, "校验和");
                    ck_ann.codec = ck_codec;
                    ck_ann.scope = scope.clone();
                    let in_s = solved.spec.input_span.start_from_head;
                    let in_e = bucket
                        .key
                        .frame_len
                        .saturating_sub(solved.spec.input_span.end_from_tail);
                    suggestions.push(AnnotationSuggestionDto {
                        id: format!("{}-ck", bucket.id),
                        layer: SuggestionLayer::Primary,
                        family_id: Some(bucket.id.clone()),
                        confidence: 0.97,
                        reason: format!(
                            "自动求解成功: {alg_name} ({ck_codec:?}) 覆盖 [{in_s}..{in_e}) -> [{cs}..{ce}){scope_note}"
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

            // 2. Multi-frame SeqCtr (resilient to retries/resets), ACK echoed $seq, or ACK/NACK flow byte.
            if fam_frames.len() >= 3 && bucket.key.dir == UsbDir::HostToDev {
                if let Some(seq_hit) = detect_inc_seq_col(&fam_frames, body_start, data_end) {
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
                    seq_ann.scope = scope.clone();
                    let extra = format_seq_extra(&seq_hit);
                    suggestions.push(AnnotationSuggestionDto {
                        id: format!("{}-seq", bucket.id),
                        layer: SuggestionLayer::Primary,
                        family_id: Some(bucket.id.clone()),
                        confidence: 0.95,
                        reason: format!(
                            "跨 {} 帧递增 (mod {modulo}){extra}{scope_note}",
                            fam_frames.len()
                        ),
                        annotation: seq_ann,
                    });
                    covered[seq_col] = true;
                    col_behaviors[seq_col].kind = ColBehaviorKind::SeqInc;
                    col_behaviors[seq_col].hint = format!("+1 递增 (mod {modulo}){extra}");
                }
            } else if fam_frames.len() >= 2
                && bucket.key.dir == UsbDir::DevToHost
                && let Some(pi) = paired_idx
                && let Some(req_seq_hit) = seq_cols_by_bucket[pi]
            {
                let req_bucket = &buckets[pi];
                let req_seq_col = req_seq_hit.col;
                let pairs: Vec<(&[u8], u8)> = req_bucket
                    .indices
                    .iter()
                    .filter_map(|&ri| {
                        let next = frames.get(ri + 1)?;
                        if next.dir == UsbDir::DevToHost && frame_to_bucket[ri + 1] == bi {
                            let sv = *frames[ri].bytes.get(req_seq_col)?;
                            Some((next.bytes.as_slice(), sv))
                        } else {
                            None
                        }
                    })
                    .collect();
                if pairs.len() >= 2 {
                    for col in body_start..data_end {
                        if covered[col] {
                            continue;
                        }
                        if col_behaviors[col].distinct_cnt > 1
                            && pairs.iter().all(|(b, sv)| b.get(col) == Some(sv))
                        {
                            let mut ack_seq = FieldAnnotation::simple(
                                col,
                                col + 1,
                                FieldRole::SeqCtr,
                                "回显序号",
                            );
                            ack_seq.constraint = FieldConstraint::EchoReq;
                            ack_seq.scope = scope.clone();
                            suggestions.push(AnnotationSuggestionDto {
                                id: format!("{}-ack-seq-{col}", bucket.id),
                                layer: SuggestionLayer::Primary,
                                family_id: Some(bucket.id.clone()),
                                confidence: 0.96,
                                reason: format!(
                                    "与配对请求帧列 {req_seq_col} 逐帧完全一致 (可作 $seq 校验){scope_note}"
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
                if bucket.key.frame_len <= 10
                    && let Some(ack_hit) = detect_ack_nack_col(&AckNackCtx {
                        frames,
                        frame_to_bucket: &frame_to_bucket,
                        req_indices: &req_bucket.indices,
                        ack_bucket_idx: bi,
                        start: body_start,
                        end: data_end,
                        covered: &covered,
                        req_seq: req_seq_hit,
                    })
                {
                    let col = ack_hit.col;
                    let mut st_ann = FieldAnnotation::simple(
                        col,
                        col + 1,
                        FieldRole::StatusAck,
                        "ACK/NACK 状态",
                    );
                    st_ann.codec = FieldCodec::U8;
                    st_ann.constraint = FieldConstraint::WildcardAny;
                    st_ann.scope = scope.clone();
                    suggestions.push(AnnotationSuggestionDto {
                        id: format!("{}-ack-nack-{col}", bucket.id),
                        layer: SuggestionLayer::Primary,
                        family_id: Some(bucket.id.clone()),
                        confidence: 0.95,
                        reason: format!("流控关联识别: {}{scope_note}", ack_hit.summary),
                        annotation: st_ann,
                    });
                    covered[col] = true;
                    col_behaviors[col].kind = ColBehaviorKind::Varying;
                    col_behaviors[col].hint = ack_hit.summary;
                }
            }

            // 3. Multi-frame constant-stride Address detection (8-bit, MIDI u7, nibble).
            if fam_frames.len() >= 3
                && bucket.key.dir == UsbDir::HostToDev
                && let Some(addr_hit) =
                    detect_stride_addr(&fam_frames, body_start, data_end, &covered)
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
                addr_ann.scope = scope.clone();
                suggestions.push(AnnotationSuggestionDto {
                    id: format!("{}-addr", bucket.id),
                    layer: SuggestionLayer::Primary,
                    family_id: Some(bucket.id.clone()),
                    confidence: 0.92,
                    reason: format!(
                        "按 {:?} 解码跨 {} 帧恒定步长 +{} (起始 0x{:X})",
                        addr_hit.codec,
                        fam_frames.len(),
                        addr_hit.stride,
                        addr_hit.start_val
                    ),
                    annotation: addr_ann,
                });
                for col in addr_hit.start..addr_hit.end {
                    covered[col] = true;
                    col_behaviors[col].kind = ColBehaviorKind::AddrStride;
                    col_behaviors[col].hint =
                        format!("步长 +{} ({:?})", addr_hit.stride, addr_hit.codec);
                }
            }

            // 4. Length match column check near start of body.
            let len_scan_end = (body_start + 4).min(data_end);
            for col in body_start..len_scan_end {
                if covered[col] || col_behaviors[col].distinct_cnt != 1 {
                    continue;
                }
                let val = usize::from(fam_frames[0][col]);
                let rem_bytes = data_end.saturating_sub(col + 1);
                let frame_len = bucket.key.frame_len;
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
                    len_ann.scope = scope.clone();
                    suggestions.push(AnnotationSuggestionDto {
                        id: format!("{}-len-{col}", bucket.id),
                        layer: SuggestionLayer::Primary,
                        family_id: Some(bucket.id.clone()),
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

            // 5. Request <-> Reply echoed byte runs (works even on 1-frame handshake pairs!).
            if let Some(peer) = &paired_sample {
                let peer_end = peer.len().saturating_sub(1);
                let max_echo_end = data_end.min(peer_end);
                let mut col = body_start;
                while col < max_echo_end {
                    if covered[col] {
                        col += 1;
                        continue;
                    }
                    let same_const =
                        col_behaviors[col].distinct_cnt == 1 && fam_frames[0][col] == peer[col];
                    if !same_const {
                        col += 1;
                        continue;
                    }
                    let start = col;
                    while col < max_echo_end
                        && !covered[col]
                        && col_behaviors[col].distinct_cnt == 1
                        && fam_frames[0][col] == peer[col]
                    {
                        col += 1;
                    }
                    let run = &fam_frames[0][start..col];
                    let has_nonzero = run.iter().any(|&b| b != 0);
                    let run_len = col - start;
                    if (run_len >= 2 && has_nonzero) || (fam_frames.len() == 1 && has_nonzero) {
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
                        if bucket.key.dir == UsbDir::DevToHost {
                            echo_ann.constraint = FieldConstraint::EchoReq;
                        }
                        echo_ann.scope = scope.clone();
                        let kind_hint = if bucket.key.dir == UsbDir::DevToHost {
                            "与配对请求帧同位置原样回显"
                        } else {
                            "在配对响应帧同位置原样回显"
                        };
                        suggestions.push(AnnotationSuggestionDto {
                            id: format!("{}-echo-{start}-{col}", bucket.id),
                            layer: SuggestionLayer::Primary,
                            family_id: Some(bucket.id.clone()),
                            confidence: if run_len >= 2 { 0.9 } else { 0.72 },
                            reason: format!(
                                "{kind_hint} ({}), 列 [{start}..{col})",
                                format_hex(run)
                            ),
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

            // 6. Remaining uncovered contiguous spans -> Payload (H2D) or StatusAck/Payload (D2H).
            let mut col = body_start;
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
                    && fam_frames
                        .iter()
                        .all(|f| f[start..col].iter().all(|&b| b < 0x10));
                let all_const = (start..col).all(|c| col_behaviors[c].distinct_cnt == 1);
                let nibble_codec = if all_nibble {
                    Some(infer_nibble_endian_many(&fam_frames, start, col))
                } else {
                    None
                };
                let (role, label, constraint, reason) = if bucket.key.dir == UsbDir::DevToHost {
                    if rem_len == 1 && all_const && fam_frames.len() >= 2 {
                        (
                            FieldRole::StatusAck,
                            "ACK 状态",
                            FieldConstraint::FixedConst,
                            format!(
                                "响应帧列 [{start}..{col}) 在 {} 帧中保持恒定 (0x{:02X}){scope_note}",
                                fam_frames.len(),
                                fam_frames[0][start]
                            ),
                        )
                    } else if let Some(nc) = nibble_codec {
                        let preview = preview_nibble_ascii(&fam_frames[0][start..col], nc);
                        (
                            FieldRole::Payload,
                            "Nibble 响应数据",
                            FieldConstraint::WildcardAny,
                            format!(
                                "响应帧区间 [{start}..{col}) ({rem_len}B -> {}B) 所有字节 < 0x10, 推断为 {nc:?}{preview}{scope_note}",
                                rem_len / 2
                            ),
                        )
                    } else {
                        (
                            FieldRole::Payload,
                            "响应数据/状态",
                            FieldConstraint::WildcardAny,
                            format!(
                                "响应帧剩余区间 [{start}..{col}) ({rem_len}B), 默认作为可变数据通配 ??{scope_note}"
                            ),
                        )
                    }
                } else if let Some(nc) = nibble_codec {
                    let preview = preview_nibble_ascii(&fam_frames[0][start..col], nc);
                    (
                        FieldRole::Payload,
                        "Nibble 数据载荷",
                        FieldConstraint::Auto,
                        format!(
                            "请求帧区间 [{start}..{col}) ({rem_len}B -> {}B) 所有字节 < 0x10, 推断为 {nc:?}{preview}{scope_note}",
                            rem_len / 2
                        ),
                    )
                } else {
                    (
                        FieldRole::Payload,
                        "数据载荷",
                        FieldConstraint::Auto,
                        format!("请求帧剩余区间 [{start}..{col}) ({rem_len}B){scope_note}"),
                    )
                };
                let mut rem_ann = FieldAnnotation::simple(start, col, role, label);
                rem_ann.constraint = constraint;
                rem_ann.scope = scope.clone();
                if let Some(nc) = nibble_codec {
                    rem_ann.codec = nc;
                }
                suggestions.push(AnnotationSuggestionDto {
                    id: format!("{}-rem-{start}-{col}", bucket.id),
                    layer: SuggestionLayer::Primary,
                    family_id: Some(bucket.id.clone()),
                    confidence: if all_nibble || fam_frames.len() >= 3 {
                        0.86
                    } else {
                        0.68
                    },
                    reason,
                    annotation: rem_ann,
                });

                // Nested detail hints inside non-nibble body spans (embedded ASCII tags & zero padding).
                if !all_nibble && rem_len >= 4 {
                    for (r_idx, (as_s, as_e, text)) in find_ascii_runs(&fam_frames[0], start, col)
                        .into_iter()
                        .enumerate()
                    {
                        if as_e - as_s >= 3
                            && fam_frames
                                .iter()
                                .all(|f| f[as_s..as_e] == fam_frames[0][as_s..as_e])
                        {
                            let mut asc_ann = FieldAnnotation::simple(
                                as_s,
                                as_e,
                                FieldRole::ModelId,
                                &format!("ASCII {text}"),
                            );
                            asc_ann.codec = FieldCodec::Ascii;
                            asc_ann.scope = scope.clone();
                            suggestions.push(AnnotationSuggestionDto {
                                id: format!("{}-body-ascii-{r_idx}", bucket.id),
                                layer: SuggestionLayer::Detail,
                                family_id: Some(bucket.id.clone()),
                                confidence: 0.85,
                                reason: format!(
                                    "数据区列 [{as_s}..{as_e}) 为固定可打印 ASCII \"{text}\"{scope_note}"
                                ),
                                annotation: asc_ann,
                            });
                        }
                    }
                    for (p_idx, (ps, pe)) in find_zero_runs(&fam_frames, start, col)
                        .into_iter()
                        .enumerate()
                    {
                        let mut pad_ann =
                            FieldAnnotation::simple(ps, pe, FieldRole::Padding, "0x00 填充");
                        pad_ann.constraint = FieldConstraint::FixedConst;
                        pad_ann.scope = scope.clone();
                        suggestions.push(AnnotationSuggestionDto {
                            id: format!("{}-pad-{p_idx}", bucket.id),
                            layer: SuggestionLayer::Detail,
                            family_id: Some(bucket.id.clone()),
                            confidence: 0.8,
                            reason: format!("列 [{ps}..{pe}) 在全部样本中恒为 0x00 填充"),
                            annotation: pad_ann,
                        });
                    }
                }
            }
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

    // Deduplicate identical Primary suggestions sharing the exact same minimal scope & byte span
    // (e.g. echoed H->D/D->H opcodes like F0 7E 48 7F where a single dir-agnostic rule suffices).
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

fn preview_short_hex(bytes: &[u8], max_bytes: usize) -> StrBuf {
    if bytes.len() <= max_bytes {
        format_hex(bytes)
    } else {
        let head = format_hex(&bytes[..max_bytes]);
        format!("{head} ... ({}B)", bytes.len())
    }
}

fn bucket_short_name(bucket: &FamilyBucket) -> StrBuf {
    match bucket.key.op_byte {
        Some(op) => format!("Op 0x{op:02X} ({}B)", bucket.key.frame_len),
        None if bucket.key.is_sysex => format!("SysEx ({}B)", bucket.key.frame_len),
        None => format!("非SysEx ({}B)", bucket.key.frame_len),
    }
}

/// Builds a folded chronological protocol timeline capturing mode switches, handshakes,
/// bulk streaming runs (with exact retry counts), unsolicited device frames, and stray glitches.
fn build_protocol_timeline(
    frames: &[DirectedFrame],
    frame_to_bucket: &[usize],
    buckets: &[FamilyBucket],
    _hdr_groups: &[HeaderGroup],
) -> Vec<TimelineEntryDto> {
    let mut out: Vec<TimelineEntryDto> = Vec::new();
    let mut last_ep: Option<(u16, u16)> = None;
    let mut last_ts_ms: Option<u64> = None;
    let mut last_fold_key: Option<(usize, Option<usize>, u16, u16)> = None;
    let mut last_req_idx: Option<usize> = None;

    let mut idx = 0usize;
    while idx < frames.len() {
        let frame = &frames[idx];
        let ep = (frame.bus, frame.dev_addr);
        if ep != (0, 0)
            && let Some(prev_ep) = last_ep
            && prev_ep != ep
        {
            let dt = last_ts_ms.map_or(0, |t| frame.ts_ms.saturating_sub(t));
            let entry_idx = out.len();
            out.push(TimelineEntryDto {
                idx: entry_idx,
                kind: StrBuf::from("usb_reconnect"),
                bus: ep.0,
                dev_addr: ep.1,
                label: format!(
                    "USB 重枚举 ({}:{} -> {}:{})",
                    prev_ep.0, prev_ep.1, ep.0, ep.1
                ),
                start_seq: frame.seq,
                end_seq: frame.seq,
                start_ts_ms: frame.ts_ms,
                end_ts_ms: frame.ts_ms,
                dt_from_prev_ms: dt,
                repeat_cnt: 1,
                retry_cnt: 0,
                sample_req_hex: StrBuf::new(),
                sample_rep_hex: StrBuf::new(),
                note: format!("模式切换间隔 {dt}ms"),
            });
            last_fold_key = None;
            last_req_idx = None;
        }
        if ep != (0, 0) {
            last_ep = Some(ep);
        }

        // Skip 1-byte realtime heartbeat noise in timeline summaries.
        if frame.bytes.len() == 1 && frame.bytes[0] >= 0xF8 {
            idx += 1;
            continue;
        }

        let dt = last_ts_ms.map_or(0, |t| frame.ts_ms.saturating_sub(t));

        // Stray non-SysEx frames (e.g. capture glitches).
        if !is_sysex(&frame.bytes) {
            let entry_idx = out.len();
            out.push(TimelineEntryDto {
                idx: entry_idx,
                kind: StrBuf::from("glitch"),
                bus: ep.0,
                dev_addr: ep.1,
                label: format!("异常/非 SysEx ({}B)", frame.bytes.len()),
                start_seq: frame.seq,
                end_seq: frame.seq,
                start_ts_ms: frame.ts_ms,
                end_ts_ms: frame.ts_ms,
                dt_from_prev_ms: dt,
                repeat_cnt: 1,
                retry_cnt: 0,
                sample_req_hex: preview_short_hex(&frame.bytes, 12),
                sample_rep_hex: StrBuf::new(),
                note: StrBuf::from("疑似抓包毛刺或非标准帧"),
            });
            last_ts_ms = Some(frame.ts_ms);
            last_fold_key = None;
            last_req_idx = None;
            idx += 1;
            continue;
        }

        // Unsolicited Dev->Host SysEx frames (no immediate preceding Host->Dev request).
        if frame.dir == UsbDir::DevToHost {
            let bi = frame_to_bucket[idx];
            let b_name = bucket_short_name(&buckets[bi]);
            let ascii_hint = find_ascii_runs(&frame.bytes, 1, frame.bytes.len().saturating_sub(1))
                .into_iter()
                .find(|(s, e, _)| e - s >= 3)
                .map(|(_, _, text)| format!("含 ASCII \"{text}\""))
                .unwrap_or_else(|| StrBuf::from("设备主动上报"));
            let entry_idx = out.len();
            out.push(TimelineEntryDto {
                idx: entry_idx,
                kind: StrBuf::from("unsolicited"),
                bus: ep.0,
                dev_addr: ep.1,
                label: format!("D->H 主动上报 {b_name}"),
                start_seq: frame.seq,
                end_seq: frame.seq,
                start_ts_ms: frame.ts_ms,
                end_ts_ms: frame.ts_ms,
                dt_from_prev_ms: dt,
                repeat_cnt: 1,
                retry_cnt: 0,
                sample_req_hex: StrBuf::new(),
                sample_rep_hex: preview_short_hex(&frame.bytes, 14),
                note: ascii_hint,
            });
            last_ts_ms = Some(frame.ts_ms);
            last_fold_key = None;
            last_req_idx = None;
            idx += 1;
            continue;
        }

        // Host->Dev SysEx: peek immediately following Dev->Host SysEx reply(ies) within 500ms.
        let req_bi = frame_to_bucket[idx];
        let mut rep_bi: Option<usize> = None;
        let mut rep_idx: Option<usize> = None;
        let mut end_seq = frame.seq;
        let mut end_ts_ms = frame.ts_ms;
        let mut scan = idx + 1;
        while scan < frames.len() {
            let next = &frames[scan];
            if !frame.same_usb_ep(next) {
                break;
            }
            if next.bytes.len() == 1 && next.bytes[0] >= 0xF8 {
                scan += 1;
                continue;
            }
            if next.dir == UsbDir::DevToHost
                && is_sysex(&next.bytes)
                && next.ts_ms.saturating_sub(frame.ts_ms) <= 500
            {
                if rep_bi.is_none() {
                    rep_bi = Some(frame_to_bucket[scan]);
                    rep_idx = Some(scan);
                }
                end_seq = next.seq;
                end_ts_ms = next.ts_ms;
                scan += 1;
                continue;
            }
            break;
        }

        let fold_key = (req_bi, rep_bi, ep.0, ep.1);
        if last_fold_key == Some(fold_key)
            && let Some(prev_entry) = out.last_mut()
        {
            let is_retry = last_req_idx.is_some_and(|pi| frames[pi].bytes == frame.bytes);
            if is_retry {
                prev_entry.retry_cnt += 1;
            } else {
                prev_entry.repeat_cnt += 1;
            }
            prev_entry.end_seq = end_seq;
            prev_entry.end_ts_ms = end_ts_ms;
            if prev_entry.repeat_cnt >= 3 {
                prev_entry.kind = StrBuf::from("chunk_run");
            }
            let r_note = if prev_entry.retry_cnt > 0 {
                format!(", 含 {} 次重传", prev_entry.retry_cnt)
            } else {
                StrBuf::new()
            };
            prev_entry.note = format!(
                "连续 {} 帧{} (耗时 {}ms)",
                prev_entry.repeat_cnt,
                r_note,
                prev_entry.end_ts_ms.saturating_sub(prev_entry.start_ts_ms)
            );
            last_req_idx = Some(idx);
            last_ts_ms = Some(end_ts_ms);
            idx = scan;
            continue;
        }

        let req_name = bucket_short_name(&buckets[req_bi]);
        let (kind, label, sample_rep_hex, note) = if let (Some(rbi), Some(ri)) = (rep_bi, rep_idx) {
            let rep_name = bucket_short_name(&buckets[rbi]);
            let reply_dt = frames[ri].ts_ms.saturating_sub(frame.ts_ms);
            (
                StrBuf::from("req_rep"),
                format!("H->D {req_name} <-> D->H {rep_name}"),
                preview_short_hex(&frames[ri].bytes, 12),
                format!("响应延迟 {reply_dt}ms"),
            )
        } else {
            (
                StrBuf::from("one_way"),
                format!("H->D {req_name} (单向)"),
                StrBuf::new(),
                StrBuf::from("无立即响应"),
            )
        };
        let entry_idx = out.len();
        out.push(TimelineEntryDto {
            idx: entry_idx,
            kind,
            bus: ep.0,
            dev_addr: ep.1,
            label,
            start_seq: frame.seq,
            end_seq,
            start_ts_ms: frame.ts_ms,
            end_ts_ms,
            dt_from_prev_ms: dt,
            repeat_cnt: 1,
            retry_cnt: 0,
            sample_req_hex: preview_short_hex(&frame.bytes, 14),
            sample_rep_hex,
            note,
        });
        last_fold_key = Some(fold_key);
        last_req_idx = Some(idx);
        last_ts_ms = Some(end_ts_ms);
        idx = scan;
    }

    out
}

fn build_non_sysex_families(frames: &[DirectedFrame]) -> Vec<FrameFamilyDto> {
    let mut buckets: Vec<FamilyBucket> = Vec::new();
    for (idx, frame) in frames.iter().enumerate() {
        let key = FamilyKey {
            hdr_grp: 0,
            dir: frame.dir,
            is_sysex: false,
            op_byte: None,
            frame_len: frame.bytes.len(),
        };
        if let Some(b) = buckets.iter_mut().find(|item| item.key == key) {
            b.indices.push(idx);
        } else {
            let id = make_family_id(&key, buckets.len());
            buckets.push(FamilyBucket {
                id,
                key,
                indices: vec![idx],
            });
        }
    }
    buckets
        .into_iter()
        .map(|b| {
            let sample_indices: Vec<usize> = b.indices.iter().take(8).copied().collect();
            let sample_frames: Vec<Vec<u8>> = sample_indices
                .iter()
                .map(|&i| frames[i].bytes.clone())
                .collect();
            let col_behaviors = init_col_behaviors(&sample_frames, 0, None, false);
            let dir_text = match b.key.dir {
                UsbDir::HostToDev => "上位机->下位机",
                UsbDir::DevToHost => "下位机->上位机",
            };
            FrameFamilyDto {
                family_id: b.id,
                label: format!(
                    "[{dir_text}] 非 SysEx {}B (x{})",
                    b.key.frame_len,
                    b.indices.len()
                ),
                dir: b.key.dir,
                frame_len: b.key.frame_len,
                frame_cnt: b.indices.len(),
                sample_indices,
                sample_frames,
                paired_family_id: None,
                paired_sample: None,
                scope: AnnotationScope {
                    dir: Some(b.key.dir),
                    exact_len: Some(b.key.frame_len),
                    match_col: None,
                    match_bytes: Vec::new(),
                },
                col_behaviors,
            }
        })
        .collect()
}

fn split_header_groups(
    frames: &[DirectedFrame],
    indices: &[usize],
    depth: usize,
    out: &mut Vec<HeaderGroup>,
) {
    if indices.is_empty() {
        return;
    }
    let grp_bytes: Vec<Vec<u8>> = indices.iter().map(|&i| frames[i].bytes.clone()).collect();
    let min_len = grp_bytes.iter().map(Vec::len).min().unwrap_or(0);
    let p_len = common_prefix_len(&grp_bytes).min(min_len.saturating_sub(1));
    let can_branch =
        depth < 16 && indices.len() >= 2 && p_len >= 1 && p_len < min_len.saturating_sub(1);

    if can_branch {
        let mut branches: Vec<(u8, Vec<usize>)> = Vec::new();
        for &idx in indices {
            let byte = frames[idx].bytes[p_len];
            if let Some((_, list)) = branches.iter_mut().find(|(b, _)| *b == byte) {
                list.push(idx);
            } else {
                branches.push((byte, vec![idx]));
            }
        }
        // Split as distinct protocol headers only when fanout is bounded and branches carry
        // genuinely distinct deeper static sub-prefixes (never splitting on opcodes, 128-way
        // sequence counters, or identical constant commands).
        if branches.len() >= 2 && branches.len() <= 8 {
            let mut deep_cnt = 0usize;
            let mut has_very_deep = false;
            for (_, list) in &branches {
                if list.len() < 2 {
                    continue;
                }
                let sub_bytes: Vec<Vec<u8>> =
                    list.iter().map(|&i| frames[i].bytes.clone()).collect();
                let sub_min = sub_bytes.iter().map(Vec::len).min().unwrap_or(0);
                let sub_max = sub_bytes.iter().map(Vec::len).max().unwrap_or(0);
                let sub_p = common_prefix_len(&sub_bytes).min(sub_min.saturating_sub(1));
                let has_variance = sub_min != sub_max
                    || sub_bytes
                        .iter()
                        .any(|b| b.get(sub_p) != sub_bytes[0].get(sub_p));
                if has_variance && sub_p > p_len + 1 {
                    deep_cnt += 1;
                    if sub_p >= p_len + 3 {
                        has_very_deep = true;
                    }
                }
            }
            if deep_cnt >= 2 || (p_len <= 4 && branches.len() <= 4 && has_very_deep) {
                for (_, list) in branches {
                    split_header_groups(frames, &list, depth + 1, out);
                }
                return;
            }
        }
    }

    let root = frames[indices[0]].bytes[..p_len].to_vec();
    let opcode_col = if p_len >= 2 && p_len < min_len.saturating_sub(1) {
        let first = grp_bytes[0][p_len];
        if grp_bytes.iter().any(|f| f[p_len] != first) {
            Some(p_len)
        } else {
            None
        }
    } else {
        None
    };
    let gid = format!("h{}", out.len());
    out.push(HeaderGroup {
        id: gid,
        root,
        frame_indices: indices.to_vec(),
        prefix_len: p_len,
        opcode_col,
    });
}

fn make_family_id(key: &FamilyKey, idx: usize) -> StrBuf {
    let d = match key.dir {
        UsbDir::HostToDev => "h2d",
        UsbDir::DevToHost => "d2h",
    };
    match key.op_byte {
        Some(op) => format!("{d}-h{}-op{op:02x}-{}b", key.hdr_grp, key.frame_len),
        None => format!("{d}-f{idx}-{}b", key.frame_len),
    }
}

fn detect_opcode_col(
    sysex_frames: &[Vec<u8>],
    shared_prefix_len: usize,
    min_sysex_len: usize,
    ann: &UserAnnotations,
) -> Option<usize> {
    if let Some(op_ann) = ann.find_role(FieldRole::Opcode)
        && op_ann.scope.dir.is_none()
        && op_ann.scope.exact_len.is_none()
        && op_ann.start_col < min_sysex_len.saturating_sub(1)
    {
        return Some(op_ann.start_col);
    }
    if shared_prefix_len >= 2 && shared_prefix_len < min_sysex_len.saturating_sub(1) {
        let first = sysex_frames[0][shared_prefix_len];
        if sysex_frames.iter().any(|f| f[shared_prefix_len] != first) {
            return Some(shared_prefix_len);
        }
    }
    None
}

fn find_ascii_runs(frame: &[u8], start: usize, end: usize) -> Vec<(usize, usize, StrBuf)> {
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

fn init_col_behaviors(
    frames: &[Vec<u8>],
    shared_prefix_len: usize,
    opcode_col: Option<usize>,
    is_sysex: bool,
) -> Vec<ColBehaviorDto> {
    let Some(first) = frames.first() else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(first.len());
    for col in 0..first.len() {
        let mut min_b = u8::MAX;
        let mut max_b = 0u8;
        let mut seen: Vec<u8> = Vec::new();
        for f in frames {
            let b = f[col];
            min_b = min_b.min(b);
            max_b = max_b.max(b);
            if !seen.contains(&b) {
                seen.push(b);
            }
        }
        let distinct_cnt = seen.len();
        let ascii_char = if distinct_cnt == 1 && (0x20..=0x7E).contains(&min_b) {
            Some(char::from(min_b))
        } else {
            None
        };
        let (kind, hint) = if is_sysex && (col == 0 || col + 1 == first.len()) {
            (
                ColBehaviorKind::SysexFraming,
                StrBuf::from("SysEx 边界 (F0/F7)"),
            )
        } else if opcode_col == Some(col) {
            (ColBehaviorKind::Const, format!("指令码 0x{min_b:02X}"))
        } else if col < shared_prefix_len {
            if let Some(ch) = ascii_char {
                (
                    ColBehaviorKind::AsciiConst,
                    format!("公共帧头 ASCII '{ch}'"),
                )
            } else {
                (ColBehaviorKind::Const, format!("公共帧头 0x{min_b:02X}"))
            }
        } else if distinct_cnt == 1 {
            if let Some(ch) = ascii_char {
                (ColBehaviorKind::AsciiConst, format!("恒定 ASCII '{ch}'"))
            } else {
                (ColBehaviorKind::Const, format!("恒定 0x{min_b:02X}"))
            }
        } else if distinct_cnt >= frames.len().min(6) && distinct_cnt >= 4 {
            (
                ColBehaviorKind::HighEntropy,
                format!("{distinct_cnt} 种取值 (高频变化)"),
            )
        } else {
            (
                ColBehaviorKind::Varying,
                format!("{distinct_cnt} 种取值 (0x{min_b:02X}..0x{max_b:02X})"),
            )
        };
        out.push(ColBehaviorDto {
            col,
            kind,
            min_byte: min_b,
            max_byte: max_b,
            distinct_cnt,
            ascii_char,
            hint,
        });
    }
    out
}

#[derive(Debug, Clone, Copy)]
struct SeqColHit {
    col: usize,
    modulo: u32,
    retry_cnt: usize,
    reset_cnt: usize,
}

fn format_seq_extra(hit: &SeqColHit) -> StrBuf {
    if hit.retry_cnt == 0 && hit.reset_cnt == 0 {
        return StrBuf::from(", 严格连续");
    }
    format!(
        ", 含 {} 次重传 / {} 次归零重置",
        hit.retry_cnt, hit.reset_cnt
    )
}

fn detect_inc_seq_col(frames: &[Vec<u8>], start: usize, end: usize) -> Option<SeqColHit> {
    if frames.len() < 3 {
        return None;
    }
    let total = frames.len().saturating_sub(1);
    let mut best: Option<(usize, SeqColHit)> = None;

    for col in start..end {
        let all_u7 = frames.iter().all(|f| f[col] < 0x80);
        let modulo: u32 = if all_u7 { 128 } else { 256 };
        let mut distinct: Vec<u8> = Vec::new();
        let mut inc_ok = 0usize;
        let mut retry_cnt = 0usize;
        let mut reset_cnt = 0usize;
        let mut bad = 0usize;

        for f in frames {
            let b = f[col];
            if !distinct.contains(&b) {
                distinct.push(b);
            }
        }
        if distinct.len() < 3 {
            continue;
        }
        for w in frames.windows(2) {
            let prev = u32::from(w[0][col]);
            let curr = u32::from(w[1][col]);
            if (prev + 1) % modulo == curr {
                inc_ok += 1;
            } else if curr == prev {
                retry_cnt += 1;
            } else if curr == 0 && prev != 0 {
                reset_cnt += 1;
            } else {
                bad += 1;
            }
        }
        let valid = inc_ok + retry_cnt + reset_cnt;
        if inc_ok >= 2 && valid * 10 >= total * 9 && inc_ok >= bad * 2 {
            let cand = SeqColHit {
                col,
                modulo,
                retry_cnt,
                reset_cnt,
            };
            let replace = match best {
                None => true,
                Some((best_inc, _)) => inc_ok > best_inc,
            };
            if replace {
                best = Some((inc_ok, cand));
            }
        }
    }
    best.map(|(_, hit)| hit)
}

struct AckNackHit {
    col: usize,
    summary: StrBuf,
}

struct AckNackCtx<'a> {
    frames: &'a [DirectedFrame],
    frame_to_bucket: &'a [usize],
    req_indices: &'a [usize],
    ack_bucket_idx: usize,
    start: usize,
    end: usize,
    covered: &'a [bool],
    req_seq: SeqColHit,
}

fn detect_ack_nack_col(ctx: &AckNackCtx<'_>) -> Option<AckNackHit> {
    for col in ctx.start..ctx.end {
        if ctx.covered[col] {
            continue;
        }
        // Track (value, advance_cnt, repeat_cnt) tuples without requiring std HashMap (no_std).
        let mut stats: Vec<(u8, usize, usize)> = Vec::new();
        for &ri in ctx.req_indices {
            let Some(ack_f) = ctx.frames.get(ri + 1) else {
                continue;
            };
            let Some(next_req) = ctx.frames.get(ri + 2) else {
                continue;
            };
            if ack_f.dir != UsbDir::DevToHost
                || next_req.dir != UsbDir::HostToDev
                || ctx.frame_to_bucket[ri + 1] != ctx.ack_bucket_idx
                || ctx.frame_to_bucket[ri + 2] != ctx.frame_to_bucket[ri]
                || !ctx.frames[ri].same_usb_ep(ack_f)
                || !ack_f.same_usb_ep(next_req)
            {
                continue;
            }
            let Some(&sv_prev) = ctx.frames[ri].bytes.get(ctx.req_seq.col) else {
                continue;
            };
            let Some(&sv_next) = next_req.bytes.get(ctx.req_seq.col) else {
                continue;
            };
            let Some(&val) = ack_f.bytes.get(col) else {
                continue;
            };
            let adv = u32::from(sv_next) == (u32::from(sv_prev) + 1) % ctx.req_seq.modulo;
            let rep = sv_next == sv_prev;
            if !adv && !rep {
                continue;
            }
            if let Some(entry) = stats.iter_mut().find(|e| e.0 == val) {
                if adv {
                    entry.1 += 1;
                } else {
                    entry.2 += 1;
                }
            } else {
                stats.push((val, usize::from(adv), usize::from(rep)));
            }
        }
        if !(2..=4).contains(&stats.len()) {
            continue;
        }
        let mut ack_vals: Vec<u8> = Vec::new();
        let mut nack_vals: Vec<u8> = Vec::new();
        for (val, adv_cnt, rep_cnt) in stats {
            if adv_cnt >= 2 && adv_cnt > rep_cnt * 2 {
                ack_vals.push(val);
            } else if rep_cnt >= 1 && rep_cnt >= adv_cnt {
                nack_vals.push(val);
            }
        }
        if !ack_vals.is_empty() && !nack_vals.is_empty() {
            let ack_s = ack_vals
                .iter()
                .map(|v| format!("0x{v:02X}"))
                .collect::<Vec<StrBuf>>()
                .join("/");
            let nack_s = nack_vals
                .iter()
                .map(|v| format!("0x{v:02X}"))
                .collect::<Vec<StrBuf>>()
                .join("/");
            return Some(AckNackHit {
                col,
                summary: format!("ACK={ack_s}(推进序号) / NACK={nack_s}(触发重传)"),
            });
        }
    }
    None
}

fn map_integrity_codec(codec: IntegrityCodec) -> FieldCodec {
    match codec {
        IntegrityCodec::U7Be => FieldCodec::MidiU7Be,
        IntegrityCodec::U7Le => FieldCodec::MidiU7Le,
        IntegrityCodec::NibbleBe => FieldCodec::NibbleBe,
        IntegrityCodec::NibbleLe => FieldCodec::NibbleLe,
    }
}

fn infer_minimal_scope(
    bucket: &FamilyBucket,
    grp: &HeaderGroup,
    is_multi_hdr: bool,
    sample: &[u8],
    all_buckets: &[FamilyBucket],
) -> AnnotationScope {
    if !bucket.key.is_sysex {
        let same_dir_other_len = all_buckets.iter().any(|b| {
            !b.key.is_sysex
                && b.key.dir == bucket.key.dir
                && b.key.frame_len != bucket.key.frame_len
        });
        return AnnotationScope {
            dir: Some(bucket.key.dir),
            exact_len: same_dir_other_len.then_some(bucket.key.frame_len),
            match_col: None,
            match_bytes: Vec::new(),
        };
    }

    let match_end = grp
        .opcode_col
        .map_or(grp.prefix_len, |c| c + 1)
        .min(sample.len());
    let (match_col, match_bytes) = if is_multi_hdr {
        (Some(0), sample[..match_end].to_vec())
    } else if let Some(op) = bucket.key.op_byte {
        (grp.opcode_col, vec![op])
    } else {
        (None, Vec::new())
    };

    // Only include `dir` if another bucket shares `(hdr_grp, op_byte)` in the opposite direction
    // with a different frame length.
    let opp_conflicts = all_buckets.iter().any(|b| {
        b.key.is_sysex
            && b.key.hdr_grp == bucket.key.hdr_grp
            && b.key.op_byte == bucket.key.op_byte
            && b.key.dir != bucket.key.dir
            && b.key.frame_len != bucket.key.frame_len
    });
    // Only include `exact_len` if another bucket shares `(hdr_grp, op_byte, dir)` with a different length.
    let same_op_diff_len = all_buckets.iter().any(|b| {
        b.key.is_sysex
            && b.key.hdr_grp == bucket.key.hdr_grp
            && b.key.op_byte == bucket.key.op_byte
            && b.key.dir == bucket.key.dir
            && b.key.frame_len != bucket.key.frame_len
    });

    AnnotationScope {
        dir: opp_conflicts.then_some(bucket.key.dir),
        exact_len: same_op_diff_len.then_some(bucket.key.frame_len),
        match_col,
        match_bytes,
    }
}

fn format_scope_note(scope: &AnnotationScope) -> StrBuf {
    let mut parts: Vec<StrBuf> = Vec::new();
    match scope.dir {
        Some(UsbDir::HostToDev) => parts.push(StrBuf::from("H->D")),
        Some(UsbDir::DevToHost) => parts.push(StrBuf::from("D->H")),
        None => {}
    }
    if let Some(col) = scope.match_col
        && !scope.match_bytes.is_empty()
    {
        let hx: StrBuf = scope
            .match_bytes
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
        parts.push(format!("@{col}=0x{hx}"));
    }
    if let Some(len) = scope.exact_len {
        parts.push(format!("{len}B"));
    }
    if parts.is_empty() {
        StrBuf::from(" · 自动作用域: 全局")
    } else {
        format!(" · 自动作用域: {}", parts.join(" "))
    }
}

fn decode_nibbles(slice: &[u8], codec: FieldCodec) -> Vec<u8> {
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

fn infer_nibble_endian_many(frames: &[Vec<u8>], start: usize, end: usize) -> FieldCodec {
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

fn infer_nibble_endian(slice: &[u8]) -> FieldCodec {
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

fn preview_nibble_ascii(slice: &[u8], codec: FieldCodec) -> StrBuf {
    let dec = decode_nibbles(slice, codec);
    let runs = find_ascii_runs(&dec, 0, dec.len().min(32));
    if let Some((_, _, text)) = runs.iter().find(|(s, e, _)| e - s >= 3) {
        format!(", 解码含 ASCII \"{text}\"")
    } else {
        StrBuf::new()
    }
}

fn find_zero_runs(frames: &[Vec<u8>], start: usize, end: usize) -> Vec<(usize, usize)> {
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

fn append_bulk_meta_suggestions(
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

struct StrideAddrHit {
    start: usize,
    end: usize,
    codec: FieldCodec,
    start_val: i64,
    stride: i64,
}

fn detect_stride_addr(
    frames: &[Vec<u8>],
    start: usize,
    end: usize,
    covered: &[bool],
) -> Option<StrideAddrHit> {
    let codec_cands: [(FieldCodec, WireIntCodec, Endian); 6] = [
        (FieldCodec::MidiU7Be, WireIntCodec::MidiU7Be, Endian::Big),
        (FieldCodec::MidiU7Le, WireIntCodec::MidiU7Le, Endian::Little),
        (FieldCodec::U16Be, WireIntCodec::RawBits, Endian::Big),
        (FieldCodec::U16Le, WireIntCodec::RawBits, Endian::Little),
        (FieldCodec::NibbleBe, WireIntCodec::NibbleBe, Endian::Big),
        (FieldCodec::NibbleLe, WireIntCodec::NibbleLe, Endian::Little),
    ];
    for width in [4usize, 3, 2, 1] {
        if end < start + width {
            continue;
        }
        for col in start..=(end - width) {
            if covered[col..col + width].iter().any(|&c| c) {
                continue;
            }
            // Skip pure single-byte +1 seq counters already handled as SeqCtr.
            if width == 1
                && frames
                    .windows(2)
                    .all(|w| i64::from(w[1][col]) - i64::from(w[0][col]) == 1)
            {
                continue;
            }
            for (fc, wc, endian) in codec_cands {
                if matches!(wc, WireIntCodec::RawBits) && width != 2 {
                    continue;
                }
                let Some(vals): Option<Vec<i64>> = frames
                    .iter()
                    .map(|f| read_wire_int(&f[col..col + width], wc, endian))
                    .collect()
                else {
                    continue;
                };
                if vals.len() < 3 {
                    continue;
                }
                let stride = vals[1] - vals[0];
                if stride > 1 && vals.windows(2).all(|w| w[1] - w[0] == stride) {
                    let mapped_fc = if width == 3 && matches!(fc, FieldCodec::U16Be) {
                        FieldCodec::U24Be
                    } else if width == 4 && matches!(fc, FieldCodec::U16Be) {
                        FieldCodec::U32Be
                    } else if width == 1 && matches!(fc, FieldCodec::MidiU7Be) {
                        FieldCodec::U8
                    } else {
                        fc
                    };
                    return Some(StrideAddrHit {
                        start: col,
                        end: col + width,
                        codec: mapped_fc,
                        start_val: vals[0],
                        stride,
                    });
                }
            }
        }
    }
    None
}
