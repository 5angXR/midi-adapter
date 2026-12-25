use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String as StrBuf;
use alloc::vec;
use alloc::vec::Vec;

use adapter_core::{TxStepSpec, UsbDir};

use super::chunk_helpers::{build_reply_mask, echo_field_matches, format_hex, is_sysex};
use super::chunk_learner::ChunkStreamLearner;
use super::types::{DirectedFrame, LearnerCtx, LearnerFinding, ProtocolLearner};

/// Built-in learner detecting request -> response handshake or finalize steps.
pub struct HandshakePairLearner;

impl ProtocolLearner for HandshakePairLearner {
    fn id(&self) -> &str {
        "handshake_pair"
    }

    fn desc(&self) -> &str {
        "Detects Host->Dev request and Dev->Host reply pairs (handshake, erase, verify, reboot)"
    }

    fn analyze(&self, ctx: &LearnerCtx<'_>) -> Vec<LearnerFinding> {
        let owned_chunk_seqs: BTreeSet<u64> = ChunkStreamLearner
            .analyze(ctx)
            .into_iter()
            .flat_map(|f| f.source_seqs)
            .collect();
        let mut findings: Vec<LearnerFinding> = Vec::new();
        let mut prev_first_idx: Option<usize> = None;
        let mut idx = 0usize;
        let mut step_num = 1usize;

        while idx < ctx.frames.len() {
            let curr = &ctx.frames[idx];
            if curr.dir != UsbDir::HostToDev || !is_sysex(&curr.bytes) {
                idx += 1;
                continue;
            }
            if owned_chunk_seqs.contains(&curr.seq) {
                idx += 1;
                continue;
            }

            // Deduplicate consecutive identical Host->Dev retries on the same USB endpoint (O(1)).
            if let Some(p_idx) = prev_first_idx
                && let Some(prev_f) = findings.last_mut()
                && prev_f.kind == "handshake_pair"
                && ctx.frames[p_idx].bytes == curr.bytes
                && ctx.frames[p_idx].same_usb_ep(curr)
            {
                prev_f.retry_cnt += 1;
                prev_f.frame_cnt += 1;
                prev_f.source_seqs.push(curr.seq);
                idx += 1;
                continue;
            }

            // Collect 1-to-N replies on the same USB endpoint within a 500ms window,
            // skipping 1-byte realtime/heartbeat frames.
            let mut replies: Vec<&DirectedFrame> = Vec::new();
            let mut source_seqs: Vec<u64> = vec![curr.seq];
            let mut scan = idx + 1;
            while scan < ctx.frames.len() {
                let next = &ctx.frames[scan];
                if !curr.same_usb_ep(next) {
                    break;
                }
                if next.bytes.len() == 1 && next.bytes[0] >= 0xF8 {
                    scan += 1;
                    continue;
                }
                if next.dir == UsbDir::DevToHost
                    && is_sysex(&next.bytes)
                    && next.ts_ms.saturating_sub(curr.ts_ms) <= 500
                {
                    replies.push(next);
                    source_seqs.push(next.seq);
                    scan += 1;
                    continue;
                }
                break;
            }

            let mut extra_reply_masks = Vec::new();
            let (expect_mask, confidence, summary) = if let Some(first_rep) = replies.first() {
                let mask = build_reply_mask(&curr.bytes, &first_rep.bytes, ctx.annotations);
                for extra in replies.iter().skip(1) {
                    extra_reply_masks.push(build_reply_mask(
                        &curr.bytes,
                        &extra.bytes,
                        ctx.annotations,
                    ));
                }
                let echoed = echo_field_matches(&curr.bytes, &first_rep.bytes, ctx.annotations);
                let conf = if echoed { 0.96 } else { 0.85 };
                let multi_note = if replies.len() > 1 {
                    format!(", {} replies", replies.len())
                } else {
                    StrBuf::new()
                };
                let sum = format!(
                    "Host {}B -> Dev {}B reply (dt={}ms{}{})",
                    curr.bytes.len(),
                    first_rep.bytes.len(),
                    first_rep.ts_ms.saturating_sub(curr.ts_ms),
                    if echoed { ", field echoed" } else { "" },
                    multi_note
                );
                (Some(mask), conf, sum)
            } else {
                (
                    None,
                    0.65,
                    format!(
                        "Host {}B one-way command (no immediate reply)",
                        curr.bytes.len()
                    ),
                )
            };

            let consumed = scan.saturating_sub(idx);
            let label = format!("Step #{step_num} ({}B)", curr.bytes.len());
            findings.push(LearnerFinding {
                learner_id: StrBuf::from(self.id()),
                kind: StrBuf::from("handshake_pair"),
                title: label.clone(),
                confidence,
                first_seq: curr.seq,
                frame_cnt: source_seqs.len(),
                source_seqs,
                retry_cnt: 0,
                extra_reply_masks,
                steps: vec![TxStepSpec::SendAndExpect {
                    label,
                    send_hex: format_hex(&curr.bytes),
                    expect_mask,
                    timeout_ms: 1000,
                    retries: 2,
                }],
                envelopes: BTreeMap::new(),
                summary,
            });
            prev_first_idx = Some(idx);
            step_num += 1;
            idx += consumed.max(1);
        }
        findings
    }
}

/// Built-in learner capturing unsolicited `Dev -> Host` SysEx announcements (e.g. boot info / final digest).
pub struct UnsolicitedNotifyLearner;

impl ProtocolLearner for UnsolicitedNotifyLearner {
    fn id(&self) -> &str {
        "device_notify"
    }

    fn desc(&self) -> &str {
        "Detects unsolicited Dev->Host SysEx frames not immediately replying to a Host->Dev request"
    }

    fn analyze(&self, ctx: &LearnerCtx<'_>) -> Vec<LearnerFinding> {
        let mut findings: Vec<LearnerFinding> = Vec::new();
        let mut notify_num = 1usize;
        for (idx, frame) in ctx.frames.iter().enumerate() {
            if frame.dir != UsbDir::DevToHost || !is_sysex(&frame.bytes) {
                continue;
            }
            // Walk back over consecutive Dev->Host replies (1-to-N) and 1-byte realtime frames.
            let mut is_reply = false;
            let mut back = idx;
            while back > 0 {
                back -= 1;
                let prev = &ctx.frames[back];
                if !frame.same_usb_ep(prev) {
                    break;
                }
                if prev.bytes.len() == 1 && prev.bytes[0] >= 0xF8 {
                    continue;
                }
                if prev.dir == UsbDir::HostToDev && is_sysex(&prev.bytes) {
                    // Only treat as unsolicited when the prior Host frame is far away (> 500ms)
                    // or when another Dev->Host frame already sat between them (unless close 1-to-N).
                    let dt = frame.ts_ms.saturating_sub(prev.ts_ms);
                    if dt <= 500 {
                        is_reply = true;
                    }
                    break;
                }
                if prev.dir == UsbDir::DevToHost && is_sysex(&prev.bytes) {
                    // If the preceding Dev->Host frame had a very tight timestamp gap (<= 50ms),
                    // keep walking back to see if this is a multi-reply burst.
                    if frame.ts_ms.saturating_sub(prev.ts_ms) <= 50 {
                        continue;
                    }
                    break;
                }
                break;
            }
            if is_reply {
                continue;
            }
            let mask = build_reply_mask(&[], &frame.bytes, ctx.annotations);
            let label = format!("Device Notify #{notify_num} ({}B)", frame.bytes.len());
            findings.push(LearnerFinding {
                learner_id: StrBuf::from(self.id()),
                kind: StrBuf::from("device_notify"),
                title: label.clone(),
                confidence: 0.85,
                first_seq: frame.seq,
                frame_cnt: 1,
                source_seqs: vec![frame.seq],
                retry_cnt: 0,
                extra_reply_masks: Vec::new(),
                steps: vec![TxStepSpec::ExpectOnly {
                    label,
                    expect_mask: mask,
                    timeout_ms: 2000,
                }],
                envelopes: BTreeMap::new(),
                summary: format!("Unsolicited Dev->Host {}B SysEx frame", frame.bytes.len()),
            });
            notify_num += 1;
        }
        findings
    }
}

/// Built-in learner detecting USB device re-enumeration transitions across mode switches.
pub struct UsbReconnectLearner;

impl ProtocolLearner for UsbReconnectLearner {
    fn id(&self) -> &str {
        "usb_reconnect"
    }

    fn desc(&self) -> &str {
        "Detects USB device re-enumeration transitions across mode switches (normal -> bootloader)"
    }

    fn analyze(&self, ctx: &LearnerCtx<'_>) -> Vec<LearnerFinding> {
        let mut findings: Vec<LearnerFinding> = Vec::new();
        let mut last_ep: Option<(u16, u16, u64, u64)> = None;
        for frame in ctx.frames {
            if frame.bus == 0 && frame.dev_addr == 0 {
                continue;
            }
            if let Some((prev_bus, prev_addr, prev_seq, prev_ts)) = last_ep
                && (prev_bus != frame.bus || prev_addr != frame.dev_addr)
            {
                let dt_ms = frame.ts_ms.saturating_sub(prev_ts);
                let settle_ms = dt_ms.saturating_add(1000).clamp(1500, 10_000);
                let label = format!(
                    "Wait USB Re-enum ({prev_bus}:{prev_addr} -> {}:{})",
                    frame.bus, frame.dev_addr
                );
                findings.push(LearnerFinding {
                    learner_id: StrBuf::from(self.id()),
                    kind: StrBuf::from("usb_reconnect"),
                    title: label.clone(),
                    confidence: 0.98,
                    first_seq: prev_seq,
                    frame_cnt: 0,
                    source_seqs: Vec::new(),
                    retry_cnt: 0,
                    extra_reply_masks: Vec::new(),
                    steps: vec![TxStepSpec::WaitReconnect { label, settle_ms }],
                    envelopes: BTreeMap::new(),
                    summary: format!(
                        "USB endpoint changed {prev_bus}:{prev_addr} -> {}:{} (observed dt={dt_ms}ms, wait {settle_ms}ms)",
                        frame.bus, frame.dev_addr
                    ),
                });
            }
            last_ep = Some((frame.bus, frame.dev_addr, frame.seq, frame.ts_ms));
        }
        findings
    }
}
