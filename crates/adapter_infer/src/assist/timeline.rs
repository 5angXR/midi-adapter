use alloc::format;
use alloc::string::String as StrBuf;
use alloc::vec::Vec;

use adapter_core::UsbDir;

use crate::registry::{DirectedFrame, is_sysex};

use super::TimelineEntryDto;
use super::families::{FamilyBucket, HeaderGroup, bucket_short_name};
use super::nibble::{find_ascii_runs, preview_short_hex};

/// Builds a folded chronological protocol timeline capturing mode switches, handshakes,
/// bulk streaming runs (with exact retry counts), unsolicited device frames, and stray glitches.
pub(super) fn build_protocol_timeline(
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
