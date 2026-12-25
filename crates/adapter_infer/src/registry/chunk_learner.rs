use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String as StrBuf;
use alloc::vec;
use alloc::vec::Vec;

use adapter_core::{EnvelopeSpec, FrameSpan, TxStepSpec, UsbDir, WireIntCodec, resolve_span};

use crate::profile::profile_cluster;
use crate::solver::solve_integrity;

use super::chunk_helpers::{
    GroupKey, detect_addr_field, detect_payload_transform, detect_seq_field,
    determine_chunk_bounds, determine_data_start, format_hex, frame_group_key, has_opcode_ann,
    infer_chunk_ack_mask, is_sysex,
};
use super::types::{FieldRole, LearnerCtx, LearnerFinding, ProtocolLearner};

/// Built-in learner detecting repeating chunked data transfers with seq/address strides and ACK masks.
pub struct ChunkStreamLearner;

impl ProtocolLearner for ChunkStreamLearner {
    fn id(&self) -> &str {
        "chunk_stream"
    }

    fn desc(&self) -> &str {
        "Detects repeating chunked data transfers (seq counter, address stride, checksum, ACK mask)"
    }

    fn analyze(&self, ctx: &LearnerCtx<'_>) -> Vec<LearnerFinding> {
        let mut grouped: Vec<(GroupKey, Vec<usize>)> = Vec::new();
        for (idx, frame) in ctx.frames.iter().enumerate() {
            if frame.dir != UsbDir::HostToDev || !is_sysex(&frame.bytes) {
                continue;
            }
            let key = frame_group_key(frame.dir, &frame.bytes, ctx.annotations);
            if let Some((_, indices)) = grouped.iter_mut().find(|(k, _)| *k == key) {
                indices.push(idx);
            } else {
                grouped.push((key, vec![idx]));
            }
        }

        let mut findings: Vec<LearnerFinding> = Vec::new();
        for (stream_idx, (key, indices)) in grouped.into_iter().enumerate() {
            if indices.len() < 3 {
                continue;
            }
            // Deduplicate consecutive identical Host->Dev retries so seq/addr stride stays exact.
            let mut dedup_indices: Vec<usize> = Vec::with_capacity(indices.len());
            let mut retry_cnt = 0u32;
            let mut source_seqs: Vec<u64> = Vec::new();
            for &idx in &indices {
                let frame = &ctx.frames[idx];
                source_seqs.push(frame.seq);
                if let Some(next) = ctx.frames.get(idx + 1)
                    && next.dir == UsbDir::DevToHost
                    && is_sysex(&next.bytes)
                    && frame.same_usb_ep(next)
                {
                    source_seqs.push(next.seq);
                }
                if let Some(&prev_idx) = dedup_indices.last()
                    && ctx.frames[prev_idx].bytes == frame.bytes
                {
                    retry_cnt += 1;
                } else {
                    dedup_indices.push(idx);
                }
            }
            if dedup_indices.len() < 3 {
                continue;
            }
            let raw_frames: Vec<Vec<u8>> = dedup_indices
                .iter()
                .map(|&i| ctx.frames[i].bytes.clone())
                .collect();
            let frame_len = raw_frames[0].len();
            if frame_len < 6 {
                continue;
            }
            let sample = &raw_frames[0];
            let has_op_ann = has_opcode_ann(UsbDir::HostToDev, sample, ctx.annotations);
            let mut has_short_tail = false;
            if has_op_ann && let Some(&last_idx) = indices.last() {
                for (c_idx, cand) in ctx.frames.iter().enumerate().skip(last_idx + 1) {
                    if cand.dir == UsbDir::HostToDev
                        && is_sysex(&cand.bytes)
                        && cand.bytes.len() < frame_len
                        && frame_group_key(cand.dir, &cand.bytes, ctx.annotations).tag == key.tag
                    {
                        has_short_tail = true;
                        source_seqs.push(cand.seq);
                        if let Some(ack) = ctx.frames.get(c_idx + 1)
                            && ack.dir == UsbDir::DevToHost
                            && is_sysex(&ack.bytes)
                            && cand.same_usb_ep(ack)
                        {
                            source_seqs.push(ack.seq);
                        }
                    }
                }
            }
            let first_seq = ctx.frames[dedup_indices[0]].seq;
            let raw_ck = solve_integrity(&raw_frames).ok().map(|s| s.spec);
            let profiles = profile_cluster(&raw_frames);

            let (prefix_len, ck_end) = determine_chunk_bounds(&raw_frames, raw_ck, ctx.annotations);
            let solved_ck = raw_ck
                .filter(|ck| {
                    resolve_span(frame_len, ck.target_span)
                        .is_ok_and(|rng| rng.start >= frame_len.saturating_sub(ck_end))
                })
                .map(|mut ck| {
                    if has_short_tail && let Ok(rng) = resolve_span(frame_len, ck.target_span) {
                        ck.target_span = FrameSpan::from_tail(
                            frame_len - rng.start,
                            ck.target_span.end_from_tail,
                        );
                    }
                    ck
                });
            if frame_len <= prefix_len + ck_end {
                continue;
            }
            let wire_payload_len = frame_len - prefix_len - ck_end;

            let seq_info = detect_seq_field(&raw_frames, prefix_len, &profiles, ctx.annotations);
            let addr_info =
                detect_addr_field(&raw_frames, prefix_len, frame_len - ck_end, ctx.annotations);
            // Require genuine streaming evidence so small repeated control commands (e.g. 4x
            // session select or metadata frames) stay as HandshakePair steps instead of chunks.
            let is_true_chunk = seq_info.is_some()
                || addr_info.is_some()
                || solved_ck.is_some()
                || (frame_len >= 32 && dedup_indices.len() >= 4);
            if !is_true_chunk {
                continue;
            }
            let payload_start_abs = determine_data_start(
                sample,
                prefix_len,
                frame_len - ck_end,
                seq_info.as_ref().map(|s| s.abs_end),
                addr_info.as_ref().map(|a| a.abs_end),
                ctx.annotations,
            );
            let hdr_len = payload_start_abs.saturating_sub(prefix_len);
            let wire_chunk_bytes = wire_payload_len.saturating_sub(hdr_len);
            if wire_chunk_bytes == 0 {
                continue;
            }

            let pay_ann =
                ctx.annotations
                    .find_role_for(FieldRole::Payload, UsbDir::HostToDev, sample);
            let (transforms, chunk_size) =
                detect_payload_transform(&raw_frames, payload_start_abs, wire_chunk_bytes, pay_ann);
            if chunk_size == 0 {
                continue;
            }

            let hdr_tpl = &raw_frames[0][prefix_len..prefix_len + hdr_len];
            let env_name = format!("chunk_stream_{}", stream_idx + 1);
            let env = EnvelopeSpec {
                prefix: format_hex(&raw_frames[0][..prefix_len]),
                suffix: StrBuf::from("F7"),
                request_frame: None,
                payload_span: FrameSpan::new(prefix_len, ck_end),
                integrity: solved_ck,
                transforms,
                chunking: None,
            };

            let ack_mask = infer_chunk_ack_mask(
                ctx.frames,
                &dedup_indices,
                seq_info.as_ref().map(|s| s.abs_col),
                ctx.annotations,
            );
            let mut envs = BTreeMap::new();
            envs.insert(env_name.clone(), env);

            let mut summary_parts = vec![format!(
                "{} chunks x {}B payload",
                raw_frames.len(),
                chunk_size
            )];
            if retry_cnt > 0 {
                summary_parts.push(format!("{retry_cnt} retry(s) deduped"));
            }
            if has_short_tail {
                summary_parts.push(StrBuf::from("short tail merged"));
            }
            if let Some(s) = &seq_info {
                summary_parts.push(format!(
                    "seq@col{} (start={}, mod={})",
                    s.abs_col, s.start, s.modulo
                ));
            }
            if let Some(a) = &addr_info {
                summary_parts.push(format!(
                    "addr@col{}..{} (start=0x{:X}, stride={}, codec={:?})",
                    a.abs_start, a.abs_end, a.start, a.stride, a.codec
                ));
            }
            if solved_ck.is_some() {
                summary_parts.push(StrBuf::from("checksum solved"));
            }
            if ack_mask.is_some() {
                summary_parts.push(StrBuf::from("ACK matched"));
            }

            let title = format!(
                "Chunk Stream #{} ({} frames)",
                stream_idx + 1,
                raw_frames.len()
            );
            findings.push(LearnerFinding {
                learner_id: StrBuf::from(self.id()),
                kind: StrBuf::from("chunk_stream"),
                title: title.clone(),
                confidence: if solved_ck.is_some() || seq_info.is_some() || addr_info.is_some() {
                    0.94
                } else {
                    0.78
                },
                first_seq,
                frame_cnt: raw_frames.len(),
                source_seqs,
                retry_cnt,
                extra_reply_masks: Vec::new(),
                steps: vec![TxStepSpec::ChunkedTransfer {
                    label: title,
                    envelope: env_name,
                    header_template_unpacked: format_hex(hdr_tpl),
                    chunk_size,
                    seq_lens: seq_info.as_ref().map(|s| s.lens),
                    seq_codec: seq_info.as_ref().map_or(WireIntCodec::RawBits, |s| s.codec),
                    seq_start: seq_info.as_ref().map_or(0, |s| s.start),
                    seq_mod: seq_info.as_ref().map_or(0, |s| s.modulo),
                    addr_lens: addr_info.as_ref().map(|a| a.lens),
                    addr_codec: addr_info
                        .as_ref()
                        .map_or(WireIntCodec::RawBits, |a| a.codec),
                    addr_start: addr_info.as_ref().map_or(0, |a| a.start),
                    addr_stride: addr_info.as_ref().map_or(0, |a| a.stride),
                    pad_byte: if has_short_tail { None } else { Some(0x00) },
                    ack_mask,
                    timeout_ms: 1500,
                    retries: 2,
                }],
                envelopes: envs,
                summary: summary_parts.join(", "),
            });
        }
        findings
    }
}
