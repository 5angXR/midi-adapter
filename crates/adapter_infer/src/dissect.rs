use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String as StrBuf;
use alloc::vec;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use adapter_core::{Endian, UsbDir, WireIntCodec, read_wire_int};

use crate::registry::{
    BitSlice, DirectedFrame, FieldAnnotation, FieldCodec, FieldRole, LearnerFinding,
    UserAnnotations, is_sysex,
};

/// Three-state reverse validation status for a single captured frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameDissectStatus {
    Explained,
    Partial,
    Unmatched,
}

/// Hierarchical decoded field node attached to a single frame during reverse dissection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DissectedFieldDto {
    pub start_col: usize,
    pub end_col: usize,
    pub role: FieldRole,
    pub codec: FieldCodec,
    pub label: StrBuf,
    pub hex: StrBuf,
    pub decoded_val: StrBuf,
    pub is_conflict: bool,
    #[serde(default)]
    pub children: Vec<DissectedFieldDto>,
}

/// Per-frame reverse dissection result showing byte coverage, conflicts, and nested field tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameDissectDto {
    pub seq: u64,
    pub dir: UsbDir,
    pub bus: u16,
    pub dev_addr: u16,
    pub status: FrameDissectStatus,
    pub covered_bytes: usize,
    pub interior_bytes: usize,
    pub finding_idx: Option<usize>,
    pub finding_title: Option<StrBuf>,
    pub fields: Vec<DissectedFieldDto>,
    pub note: StrBuf,
}

/// Aggregate capture coverage report produced by `dissect_capture`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DissectReport {
    pub total_frames: usize,
    pub explained_cnt: usize,
    pub partial_cnt: usize,
    pub unmatched_cnt: usize,
    pub coverage_pct: f64,
    pub frames: Vec<FrameDissectDto>,
}

struct EffectiveSpan<'a> {
    start: usize,
    end: usize,
    spec: u8,
    ann: &'a FieldAnnotation,
    is_conflict: bool,
}

/// Dissects every captured frame against current annotations and learned transaction findings.
/// Uses O(N) seq-to-finding indexing, deduplicates overridden annotations, builds a true nested
/// field tree, flags real crossing/same-specificity conflicts, and decodes leaf values.
pub fn dissect_capture(
    frames: &[DirectedFrame],
    ann: &UserAnnotations,
    findings: &[LearnerFinding],
) -> DissectReport {
    let mut seq_to_finding: BTreeMap<u64, usize> = BTreeMap::new();
    for (idx, finding) in findings.iter().enumerate() {
        for &seq in &finding.source_seqs {
            seq_to_finding.entry(seq).or_insert(idx);
        }
    }

    let mut explained_cnt = 0usize;
    let mut partial_cnt = 0usize;
    let mut unmatched_cnt = 0usize;
    let mut out = Vec::with_capacity(frames.len());

    for frame in frames {
        let len = frame.bytes.len();
        let (int_start, int_end) = if is_sysex(&frame.bytes) && len >= 2 {
            (1usize, len - 1)
        } else {
            (0usize, len)
        };
        let interior_bytes = int_end.saturating_sub(int_start);

        let (deduped, has_conflict, conflict_note) =
            collect_effective_spans(frame, ann, int_start, int_end);

        let mut covered_flags = vec![false; interior_bytes];
        for item in &deduped {
            for col in item.start..item.end {
                covered_flags[col - int_start] = true;
            }
        }
        let covered_bytes = covered_flags
            .iter()
            .fold(0usize, |acc, &c| acc + usize::from(c));

        let fields = build_field_tree(&frame.bytes, &deduped);
        let finding_idx = seq_to_finding.get(&frame.seq).copied();
        let finding_title = finding_idx.map(|i| findings[i].title.clone());

        // Require non-empty semantic coverage (not solely an Ignore placeholder) for Explained.
        let only_ignore =
            !deduped.is_empty() && deduped.iter().all(|d| d.ann.role == FieldRole::Ignore);
        let (status, note) = if interior_bytes == 0 {
            (FrameDissectStatus::Explained, StrBuf::from("空载荷控制帧"))
        } else if has_conflict {
            (FrameDissectStatus::Partial, conflict_note)
        } else if covered_bytes == interior_bytes && !only_ignore {
            if !findings.is_empty() && finding_idx.is_none() {
                (
                    FrameDissectStatus::Partial,
                    StrBuf::from("字段已全覆盖, 但未归属任何学习步骤"),
                )
            } else if finding_idx.is_some() {
                (
                    FrameDissectStatus::Explained,
                    StrBuf::from("字节与步骤均已完全解释"),
                )
            } else {
                (
                    FrameDissectStatus::Explained,
                    StrBuf::from("全部内部字节已标注解释"),
                )
            }
        } else if only_ignore {
            (
                FrameDissectStatus::Partial,
                StrBuf::from("仅标记为忽略, 尚未实际解析"),
            )
        } else if covered_bytes > 0 || finding_idx.is_some() {
            let uncov = interior_bytes.saturating_sub(covered_bytes);
            (
                FrameDissectStatus::Partial,
                format!("仍有 {uncov}B 未覆盖标注"),
            )
        } else {
            (
                FrameDissectStatus::Unmatched,
                StrBuf::from("未被任何标注或学习步骤覆盖"),
            )
        };

        match status {
            FrameDissectStatus::Explained => explained_cnt += 1,
            FrameDissectStatus::Partial => partial_cnt += 1,
            FrameDissectStatus::Unmatched => unmatched_cnt += 1,
        }

        out.push(FrameDissectDto {
            seq: frame.seq,
            dir: frame.dir,
            bus: frame.bus,
            dev_addr: frame.dev_addr,
            status,
            covered_bytes,
            interior_bytes,
            finding_idx,
            finding_title,
            fields,
            note,
        });
    }

    let total_frames = frames.len();
    let coverage_pct = if total_frames == 0 {
        0.0
    } else {
        (explained_cnt as f64 * 100.0) / (total_frames as f64)
    };

    DissectReport {
        total_frames,
        explained_cnt,
        partial_cnt,
        unmatched_cnt,
        coverage_pct,
        frames: out,
    }
}

fn collect_effective_spans<'a>(
    frame: &DirectedFrame,
    ann: &'a UserAnnotations,
    int_start: usize,
    int_end: usize,
) -> (Vec<EffectiveSpan<'a>>, bool, StrBuf) {
    let mut kept: Vec<EffectiveSpan<'a>> = Vec::new();
    let mut has_conflict = false;
    let mut conflict_note = StrBuf::new();

    // `applicable_to` returns annotations ordered by descending scope specificity.
    for item in ann.applicable_to(frame.dir, &frame.bytes) {
        let s = item.start_col.max(int_start);
        let e = item.end_col.min(int_end);
        if s >= e {
            continue;
        }
        let spec = item.scope.specificity();

        // Check exact same-span collisions (including bit-slice).
        if let Some(pos) = kept
            .iter()
            .position(|k| k.start == s && k.end == e && k.ann.bit_slice == item.bit_slice)
        {
            let prev = &mut kept[pos];
            if prev.spec > spec {
                // Narrower scope cleanly overrides broader scope; skip duplicate.
                continue;
            }
            if prev.ann.role == item.role && prev.ann.codec == item.codec {
                // Exact duplicate annotation; keep only one copy.
                continue;
            }
            // Same span, same specificity, differing role/codec -> genuine conflict!
            prev.is_conflict = true;
            has_conflict = true;
            if conflict_note.is_empty() {
                conflict_note = format!(
                    "列 [{s}..{e}) 存在重复冲突标注 ({} vs {})",
                    prev.ann.label, item.label
                );
            }
            kept.push(EffectiveSpan {
                start: s,
                end: e,
                spec,
                ann: item,
                is_conflict: true,
            });
            continue;
        }

        // Check partial-overlap crossings (neither span contains the other).
        let mut crossed = false;
        for prev in &mut kept {
            let overlaps = s < prev.end && prev.start < e;
            let contains_prev = s <= prev.start && prev.end <= e;
            let contained_by_prev = prev.start <= s && e <= prev.end;
            if overlaps && !contains_prev && !contained_by_prev {
                prev.is_conflict = true;
                crossed = true;
                has_conflict = true;
                if conflict_note.is_empty() {
                    conflict_note = format!(
                        "标注 [{s}..{e}) {} 与 [{prev_s}..{prev_e}) {} 交叉重叠",
                        item.label,
                        prev.ann.label,
                        prev_s = prev.start,
                        prev_e = prev.end
                    );
                }
            }
        }

        kept.push(EffectiveSpan {
            start: s,
            end: e,
            spec,
            ann: item,
            is_conflict: crossed,
        });
    }

    // Order widest parents before narrower children so tree attachment is deterministic.
    kept.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| b.end.cmp(&a.end))
            .then_with(|| b.spec.cmp(&a.spec))
    });
    (kept, has_conflict, conflict_note)
}

fn build_field_tree(frame_bytes: &[u8], spans: &[EffectiveSpan<'_>]) -> Vec<DissectedFieldDto> {
    let mut nodes: Vec<(usize, usize, DissectedFieldDto)> = Vec::with_capacity(spans.len());
    for sp in spans {
        let slice = &frame_bytes[sp.start..sp.end];
        let dto = DissectedFieldDto {
            start_col: sp.start,
            end_col: sp.end,
            role: sp.ann.role,
            codec: sp.ann.codec,
            label: sp.ann.label.clone(),
            hex: fmt_hex(slice),
            decoded_val: format_decoded_val(slice, sp.ann.codec, sp.ann.bit_slice),
            is_conflict: sp.is_conflict,
            children: Vec::new(),
        };
        nodes.push((sp.start, sp.end, dto));
    }

    // Nest strictly contained spans into their tightest enclosing parent node (back-to-front).
    let mut roots: Vec<DissectedFieldDto> = Vec::new();
    let mut parents: Vec<Option<usize>> = vec![None; nodes.len()];
    for i in 0..nodes.len() {
        let (cs, ce, _) = &nodes[i];
        let mut best_p: Option<(usize, usize)> = None;
        for (j, (ps, pe, _)) in nodes.iter().enumerate() {
            if i == j {
                continue;
            }
            let strictly_inside = *ps <= *cs && *ce <= *pe && (*cs > *ps || *ce < *pe);
            if strictly_inside {
                let width = pe - ps;
                if best_p.is_none_or(|(_, bw)| width < bw) {
                    best_p = Some((j, width));
                }
            }
        }
        parents[i] = best_p.map(|(j, _)| j);
    }

    // Attach children from deepest (narrowest) outward to root.
    let mut order: Vec<usize> = (0..nodes.len()).collect();
    order.sort_by_key(|&i| nodes[i].1 - nodes[i].0);
    let mut taken: Vec<Option<DissectedFieldDto>> =
        nodes.into_iter().map(|(_, _, dto)| Some(dto)).collect();
    for idx in order {
        if let Some(p_idx) = parents[idx]
            && let Some(child_dto) = taken[idx].take()
            && let Some(parent_dto) = &mut taken[p_idx]
        {
            parent_dto.children.push(child_dto);
        }
    }
    for slot in taken.into_iter().flatten() {
        roots.push(slot);
    }
    for root in &mut roots {
        sort_children_recursive(root);
    }
    roots.sort_by_key(|f| f.start_col);
    roots
}

fn sort_children_recursive(node: &mut DissectedFieldDto) {
    node.children.sort_by_key(|c| c.start_col);
    for child in &mut node.children {
        sort_children_recursive(child);
    }
}

fn format_decoded_val(slice: &[u8], codec: FieldCodec, bit_slice: Option<BitSlice>) -> StrBuf {
    if slice.is_empty() {
        return StrBuf::new();
    }
    if let Some(bs) = bit_slice {
        if let Some(val) = extract_bit_slice(slice, bs) {
            return format!(
                "b[{}..{}]={val} (0x{val:X})",
                bs.bit_offset,
                bs.bit_offset + usize::from(bs.bit_width)
            );
        }
        return StrBuf::from("位切片越界");
    }
    match codec {
        FieldCodec::Ascii => {
            let text: StrBuf = slice
                .iter()
                .map(|&b| {
                    if (0x20..=0x7E).contains(&b) {
                        char::from(b)
                    } else {
                        '.'
                    }
                })
                .collect();
            format!("\"{text}\"")
        }
        FieldCodec::U8 => {
            let v = slice[0];
            format!("{v} (0x{v:02X})")
        }
        FieldCodec::U16Be | FieldCodec::U24Be | FieldCodec::U32Be => {
            read_wire_int(slice, WireIntCodec::RawBits, Endian::Big)
                .map_or_else(StrBuf::new, |v| format!("{v} (0x{v:X})"))
        }
        FieldCodec::U16Le | FieldCodec::U24Le | FieldCodec::U32Le => {
            read_wire_int(slice, WireIntCodec::RawBits, Endian::Little)
                .map_or_else(StrBuf::new, |v| format!("{v} (0x{v:X})"))
        }
        FieldCodec::MidiU7Be => read_wire_int(slice, WireIntCodec::MidiU7Be, Endian::Big)
            .map_or_else(|| StrBuf::from("含>=0x80"), |v| format!("{v} (0x{v:X})")),
        FieldCodec::MidiU7Le => read_wire_int(slice, WireIntCodec::MidiU7Le, Endian::Little)
            .map_or_else(|| StrBuf::from("含>=0x80"), |v| format!("{v} (0x{v:X})")),
        FieldCodec::NibbleBe => read_wire_int(slice, WireIntCodec::NibbleBe, Endian::Big)
            .map_or_else(|| StrBuf::from("含>=0x10"), |v| format!("{v} (0x{v:X})")),
        FieldCodec::NibbleLe => read_wire_int(slice, WireIntCodec::NibbleLe, Endian::Little)
            .map_or_else(|| StrBuf::from("含>=0x10"), |v| format!("{v} (0x{v:X})")),
        FieldCodec::RawBytes => fmt_hex(slice),
        FieldCodec::Auto => {
            if slice.len() == 1 {
                format!("{} (0x{:02X})", slice[0], slice[0])
            } else if slice.len() >= 2 && slice.iter().all(|&b| b.is_ascii_alphanumeric()) {
                let text: StrBuf = slice.iter().map(|&b| char::from(b)).collect();
                format!("\"{text}\"")
            } else {
                StrBuf::new()
            }
        }
    }
}

fn extract_bit_slice(slice: &[u8], bs: BitSlice) -> Option<u64> {
    let total_bits = slice.len() * 8;
    if bs.bit_width == 0
        || bs.bit_width > 32
        || bs.bit_offset + usize::from(bs.bit_width) > total_bits
    {
        return None;
    }
    let mut acc = 0u64;
    for bit in 0..usize::from(bs.bit_width) {
        let abs_bit = bs.bit_offset + bit;
        let byte_idx = abs_bit / 8;
        let bit_in_byte = 7 - (abs_bit % 8);
        acc = (acc << 1) | u64::from((slice[byte_idx] >> bit_in_byte) & 1);
    }
    Some(acc)
}

fn fmt_hex(bytes: &[u8]) -> StrBuf {
    let mut out = StrBuf::with_capacity(bytes.len() * 3);
    for (idx, byte) in bytes.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        out.push_str(&format!("{byte:02X}"));
    }
    out
}
