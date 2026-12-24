use alloc::format;
use alloc::string::String as StrBuf;
use alloc::vec;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use adapter_core::{Endian, IntegrityAlgebra, UsbDir, WireIntCodec, read_wire_int};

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

/// Full structural assistance report returned to the browser workbench.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FrameAssistReport {
    pub shared_prefix_len: usize,
    pub opcode_col: Option<usize>,
    pub phases: Vec<UsbPhaseDto>,
    pub families: Vec<FrameFamilyDto>,
    pub suggestions: Vec<AnnotationSuggestionDto>,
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

    let mut seq_cols_by_bucket: Vec<Option<usize>> = vec![None; buckets.len()];

    // First pass: detect SeqCtr columns for HostToDev chunk streams so DevToHost ACKs can link.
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
            if let Some((col, _)) = detect_inc_seq_col(&fam_frames, body_start, end_col) {
                seq_cols_by_bucket[bi] = Some(col);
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
        let scope = if is_multi_hdr && bucket.key.is_sysex {
            let match_end = opcode_col
                .map_or(grp_prefix_len, |c| c + 1)
                .min(bucket.key.frame_len);
            AnnotationScope {
                dir: Some(bucket.key.dir),
                exact_len: Some(bucket.key.frame_len),
                match_col: Some(0),
                match_bytes: fam_frames[0][..match_end].to_vec(),
            }
        } else {
            AnnotationScope {
                dir: Some(bucket.key.dir),
                exact_len: Some(bucket.key.frame_len),
                match_col: if bucket.key.op_byte.is_some() {
                    opcode_col
                } else {
                    None
                },
                match_bytes: bucket.key.op_byte.map_or_else(Vec::new, |b| vec![b]),
            }
        };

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
                    let mut ck_ann = FieldAnnotation::simple(cs, ce, FieldRole::Checksum, "校验和");
                    ck_ann.scope = scope.clone();
                    suggestions.push(AnnotationSuggestionDto {
                        id: format!("{}-ck", bucket.id),
                        layer: SuggestionLayer::Primary,
                        family_id: Some(bucket.id.clone()),
                        confidence: 0.97,
                        reason: format!("自动求解成功: {alg_name} 校验区间 [{cs}..{ce})"),
                        annotation: ck_ann,
                    });
                    for col in cs..ce {
                        covered[col] = true;
                        col_behaviors[col].kind = ColBehaviorKind::Checksum;
                        col_behaviors[col].hint = format!("校验和 ({alg_name})");
                    }
                    data_end = cs;
                }
            }

            // 2. Multi-frame SeqCtr (+1 mod 128/256) or ACK echoed $seq.
            if fam_frames.len() >= 3 && bucket.key.dir == UsbDir::HostToDev {
                if let Some((seq_col, modulo)) =
                    detect_inc_seq_col(&fam_frames, body_start, data_end)
                {
                    let mut seq_ann =
                        FieldAnnotation::simple(seq_col, seq_col + 1, FieldRole::SeqCtr, "包序号");
                    seq_ann.codec = if modulo == 128 {
                        FieldCodec::MidiU7Be
                    } else {
                        FieldCodec::U8
                    };
                    seq_ann.constraint = FieldConstraint::Increment { stride: 1, modulo };
                    seq_ann.scope = scope.clone();
                    suggestions.push(AnnotationSuggestionDto {
                        id: format!("{}-seq", bucket.id),
                        layer: SuggestionLayer::Primary,
                        family_id: Some(bucket.id.clone()),
                        confidence: 0.95,
                        reason: format!("跨 {} 帧严格 +1 递增 (mod {modulo})", fam_frames.len()),
                        annotation: seq_ann,
                    });
                    covered[seq_col] = true;
                    col_behaviors[seq_col].kind = ColBehaviorKind::SeqInc;
                    col_behaviors[seq_col].hint = format!("+1 递增 (mod {modulo})");
                }
            } else if fam_frames.len() >= 2
                && bucket.key.dir == UsbDir::DevToHost
                && let Some(pi) = paired_idx
                && let Some(req_seq_col) = seq_cols_by_bucket[pi]
            {
                let req_bucket = &buckets[pi];
                let pairs: Vec<(&[u8], u8)> = req_bucket
                    .indices
                    .iter()
                    .filter_map(|&ri| {
                        let next = frames.get(ri + 1)?;
                        if next.dir == UsbDir::DevToHost && bucket.indices.contains(&(ri + 1)) {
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
                                    "与配对请求帧列 {req_seq_col} 逐帧完全一致 (可作 $seq 校验)"
                                ),
                                annotation: ack_seq,
                            });
                            covered[col] = true;
                            col_behaviors[col].kind = ColBehaviorKind::EchoPeer;
                            col_behaviors[col].hint = StrBuf::from("回显请求包序号 ($seq)");
                        }
                    }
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
                let all_nibble = fam_frames
                    .iter()
                    .all(|f| f[start..col].iter().all(|&b| b < 0x10));
                let all_const = (start..col).all(|c| col_behaviors[c].distinct_cnt == 1);
                let (role, label, constraint, reason) = if bucket.key.dir == UsbDir::DevToHost {
                    if rem_len == 1 && all_const && fam_frames.len() >= 2 {
                        (
                            FieldRole::StatusAck,
                            "ACK 状态",
                            FieldConstraint::FixedConst,
                            format!(
                                "响应帧列 [{start}..{col}) 在 {} 帧中保持恒定 (0x{:02X})",
                                fam_frames.len(),
                                fam_frames[0][start]
                            ),
                        )
                    } else {
                        (
                            FieldRole::Payload,
                            "响应数据/状态",
                            FieldConstraint::WildcardAny,
                            format!(
                                "响应帧剩余区间 [{start}..{col}) ({rem_len}B), 默认作为可变数据通配 ??"
                            ),
                        )
                    }
                } else {
                    let extra = if rem_len == 2 && all_nibble {
                        ", 所有字节均 < 0x10, 疑似高低半字节 Nibble 编码"
                    } else {
                        ""
                    };
                    (
                        FieldRole::Payload,
                        "数据载荷",
                        FieldConstraint::Auto,
                        format!("请求帧剩余区间 [{start}..{col}) ({rem_len}B){extra}"),
                    )
                };
                let mut rem_ann = FieldAnnotation::simple(start, col, role, label);
                rem_ann.constraint = constraint;
                rem_ann.scope = scope.clone();
                if bucket.key.dir == UsbDir::HostToDev && rem_len == 2 && all_nibble {
                    rem_ann.codec = FieldCodec::NibbleBe;
                }
                suggestions.push(AnnotationSuggestionDto {
                    id: format!("{}-rem-{start}-{col}", bucket.id),
                    layer: SuggestionLayer::Primary,
                    family_id: Some(bucket.id.clone()),
                    confidence: if fam_frames.len() >= 3 { 0.84 } else { 0.68 },
                    reason,
                    annotation: rem_ann,
                });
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

    FrameAssistReport {
        shared_prefix_len,
        opcode_col: global_opcode_col,
        phases,
        families,
        suggestions,
    }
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
        // Split as distinct protocol headers when every branch has >= 2 frames and at least
        // one branch carries a longer static sub-prefix (e.g. normal mode vs DFU mode).
        let all_multi = branches.iter().all(|(_, list)| list.len() >= 2);
        let has_deep_branch = branches.iter().any(|(_, list)| {
            if list.len() < 2 {
                return false;
            }
            let sub_bytes: Vec<Vec<u8>> = list.iter().map(|&i| frames[i].bytes.clone()).collect();
            let sub_min = sub_bytes.iter().map(Vec::len).min().unwrap_or(0);
            let sub_p = common_prefix_len(&sub_bytes).min(sub_min.saturating_sub(1));
            sub_p > p_len + 1
        });

        if branches.len() >= 2 && all_multi && has_deep_branch {
            for (_, list) in branches {
                split_header_groups(frames, &list, depth + 1, out);
            }
            return;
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

fn detect_inc_seq_col(frames: &[Vec<u8>], start: usize, end: usize) -> Option<(usize, u32)> {
    for col in start..end {
        let all_u7 = frames.iter().all(|f| f[col] < 0x80);
        let modulo: u32 = if all_u7 { 128 } else { 256 };
        let ok = frames.windows(2).all(|w| {
            let prev = u32::from(w[0][col]);
            let curr = u32::from(w[1][col]);
            (prev + 1) % modulo == curr
        });
        if ok {
            return Some((col, modulo));
        }
    }
    None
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
