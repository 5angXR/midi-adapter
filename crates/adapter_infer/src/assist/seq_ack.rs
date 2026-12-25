use alloc::format;
use alloc::string::String as StrBuf;
use alloc::vec::Vec;

use adapter_core::{Endian, IntegrityCodec, UsbDir, WireIntCodec, read_wire_int};

use crate::registry::{DirectedFrame, FieldCodec};

#[derive(Debug, Clone, Copy)]
pub(super) struct SeqColHit {
    pub(super) col: usize,
    pub(super) modulo: u32,
    pub(super) retry_cnt: usize,
    pub(super) reset_cnt: usize,
}

pub(super) fn format_seq_extra(hit: &SeqColHit) -> StrBuf {
    if hit.retry_cnt == 0 && hit.reset_cnt == 0 {
        return StrBuf::from(", 严格连续");
    }
    format!(
        ", 含 {} 次重传 / {} 次归零重置",
        hit.retry_cnt, hit.reset_cnt
    )
}

pub(super) fn detect_inc_seq_col(
    frames: &[Vec<u8>],
    start: usize,
    end: usize,
) -> Option<SeqColHit> {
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

pub(super) struct AckNackHit {
    pub(super) col: usize,
    pub(super) summary: StrBuf,
}

pub(super) struct AckNackCtx<'a> {
    pub(super) frames: &'a [DirectedFrame],
    pub(super) frame_to_bucket: &'a [usize],
    pub(super) req_indices: &'a [usize],
    pub(super) ack_bucket_idx: usize,
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) covered: &'a [bool],
    pub(super) req_seq: SeqColHit,
}

pub(super) fn detect_ack_nack_col(ctx: &AckNackCtx<'_>) -> Option<AckNackHit> {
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

pub(super) fn map_integrity_codec(codec: IntegrityCodec) -> FieldCodec {
    match codec {
        IntegrityCodec::U7Be => FieldCodec::MidiU7Be,
        IntegrityCodec::U7Le => FieldCodec::MidiU7Le,
        IntegrityCodec::NibbleBe => FieldCodec::NibbleBe,
        IntegrityCodec::NibbleLe => FieldCodec::NibbleLe,
    }
}

pub(super) struct StrideAddrHit {
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) codec: FieldCodec,
    pub(super) start_val: i64,
    pub(super) stride: i64,
}

pub(super) fn detect_stride_addr(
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
