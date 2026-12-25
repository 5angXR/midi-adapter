use alloc::format;
use alloc::string::String as StrBuf;
use alloc::vec;
use alloc::vec::Vec;

use adapter_core::UsbDir;

use crate::registry::{
    AnnotationScope, DirectedFrame, FieldRole, UserAnnotations, common_prefix_len, is_sysex,
};

use super::{ColBehaviorDto, ColBehaviorKind, FrameFamilyDto};

pub(super) struct HeaderGroup {
    pub(super) id: StrBuf,
    pub(super) root: Vec<u8>,
    pub(super) frame_indices: Vec<usize>,
    pub(super) prefix_len: usize,
    pub(super) opcode_col: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FamilyKey {
    pub(super) hdr_grp: usize,
    pub(super) dir: UsbDir,
    pub(super) is_sysex: bool,
    pub(super) op_byte: Option<u8>,
    pub(super) frame_len: usize,
}

pub(super) struct FamilyBucket {
    pub(super) id: StrBuf,
    pub(super) key: FamilyKey,
    pub(super) indices: Vec<usize>,
}

pub(super) fn bucket_families(
    frames: &[DirectedFrame],
    hdr_groups: &[HeaderGroup],
) -> (Vec<FamilyBucket>, Vec<usize>) {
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
    (buckets, frame_to_bucket)
}

/// Infers dominant Host->Dev <-> Dev->Host pairing only within the same USB endpoint (O(N)).
pub(super) fn pair_directional_families(
    frames: &[DirectedFrame],
    buckets: &[FamilyBucket],
    frame_to_bucket: &[usize],
) -> Vec<Option<usize>> {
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
    paired_map
}

pub(super) fn bucket_short_name(bucket: &FamilyBucket) -> StrBuf {
    match bucket.key.op_byte {
        Some(op) => format!("Op 0x{op:02X} ({}B)", bucket.key.frame_len),
        None if bucket.key.is_sysex => format!("SysEx ({}B)", bucket.key.frame_len),
        None => format!("非SysEx ({}B)", bucket.key.frame_len),
    }
}

pub(super) fn build_non_sysex_families(frames: &[DirectedFrame]) -> Vec<FrameFamilyDto> {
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

pub(super) fn split_header_groups(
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

pub(super) fn detect_opcode_col(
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

pub(super) fn init_col_behaviors(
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

pub(super) fn infer_minimal_scope(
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

pub(super) fn format_scope_note(scope: &AnnotationScope) -> StrBuf {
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
