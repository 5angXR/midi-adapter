use alloc::format;
use alloc::string::String as StrBuf;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use adapter_core::UsbDir;

use crate::registry::{DirectedFrame, FieldRole, LearnerFinding, UserAnnotations, is_sysex};

/// Three-state reverse validation status for a single captured frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameDissectStatus {
    Explained,
    Partial,
    Unmatched,
}

/// Decoded field slice attached to a single frame during reverse dissection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DissectedFieldDto {
    pub start_col: usize,
    pub end_col: usize,
    pub role: FieldRole,
    pub label: StrBuf,
    pub hex: StrBuf,
}

/// Per-frame reverse dissection result showing byte coverage and finding linkage.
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

/// Dissects every captured frame against current annotations and learned transaction findings.
pub fn dissect_capture(
    frames: &[DirectedFrame],
    ann: &UserAnnotations,
    findings: &[LearnerFinding],
) -> DissectReport {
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

        let mut covered_flags = alloc::vec![false; interior_bytes];
        let mut role_at_col: Vec<Option<(FieldRole, u8)>> = alloc::vec![None; interior_bytes];
        let mut has_conflict = false;
        let mut fields = Vec::new();

        for item in ann.applicable_to(frame.dir, &frame.bytes) {
            let s = item.start_col.max(int_start);
            let e = item.end_col.min(int_end);
            if s >= e {
                continue;
            }
            let spec = item.scope.specificity();
            for col in s..e {
                let rel = col - int_start;
                covered_flags[rel] = true;
                if let Some((prev_role, prev_spec)) = role_at_col[rel] {
                    if prev_role != item.role && prev_spec == spec && item.bit_slice.is_none() {
                        has_conflict = true;
                    }
                } else {
                    role_at_col[rel] = Some((item.role, spec));
                }
            }
            fields.push(DissectedFieldDto {
                start_col: item.start_col,
                end_col: item.end_col.min(len),
                role: item.role,
                label: item.label.clone(),
                hex: fmt_hex(&frame.bytes[s..e]),
            });
        }
        fields.sort_by_key(|f| f.start_col);

        let covered_bytes = covered_flags
            .iter()
            .fold(0usize, |acc, &c| acc + usize::from(c));
        let finding_hit = match_frame_finding(frame, findings);
        let finding_idx = finding_hit.map(|(idx, _)| idx);
        let finding_title = finding_hit.map(|(_, f)| f.title.clone());

        let (status, note) = if interior_bytes == 0 {
            (FrameDissectStatus::Explained, StrBuf::from("空载荷控制帧"))
        } else if has_conflict {
            (
                FrameDissectStatus::Partial,
                StrBuf::from("同优先级标注存在字节列重叠冲突"),
            )
        } else if covered_bytes == interior_bytes && (finding_idx.is_some() || !findings.is_empty())
        {
            let msg = if finding_idx.is_some() {
                StrBuf::from("字节与步骤均已完全解释")
            } else {
                StrBuf::from("字段已全覆盖, 但未归属任何步骤")
            };
            let st = if finding_idx.is_some() {
                FrameDissectStatus::Explained
            } else {
                FrameDissectStatus::Partial
            };
            (st, msg)
        } else if covered_bytes == interior_bytes {
            (
                FrameDissectStatus::Explained,
                StrBuf::from("全部内部字节已标注解释"),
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

fn match_frame_finding<'a>(
    frame: &DirectedFrame,
    findings: &'a [LearnerFinding],
) -> Option<(usize, &'a LearnerFinding)> {
    for (idx, finding) in findings.iter().enumerate() {
        if finding.source_seqs.contains(&frame.seq) {
            return Some((idx, finding));
        }
    }
    None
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
