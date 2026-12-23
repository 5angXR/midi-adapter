use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String as StrBuf;
use alloc::vec;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use adapter_core::{
    BitLens, DevMeta, Endian, EnvelopeSpec, FrameSpan, IntegritySpec, MidiSpec, StreamTransform,
    TransactionSpec, TxStepSpec, UsbDir,
};

use crate::error::InferError;
use crate::profile::{ColRole, profile_cluster};
use crate::solver::solve_integrity;

/// Captured directional MIDI frame fed into registered protocol learners.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectedFrame {
    pub seq: u64,
    pub ts_ms: u64,
    pub dir: UsbDir,
    pub bytes: Vec<u8>,
}

/// Semantic role annotated by a human operator onto a byte column range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldRole {
    Header,
    Opcode,
    Address,
    SeqCtr,
    Len,
    Payload,
    Checksum,
    Ignore,
}

/// User-supplied annotation covering `[start_col .. end_col)` within a SysEx frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldAnnotation {
    pub start_col: usize,
    pub end_col: usize,
    pub role: FieldRole,
    pub label: StrBuf,
}

/// Collection of user-supplied protocol field annotations guiding learners.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UserAnnotations {
    pub fields: Vec<FieldAnnotation>,
}

impl UserAnnotations {
    /// Returns the first annotation matching `role`.
    pub fn find_role(&self, role: FieldRole) -> Option<&FieldAnnotation> {
        self.fields
            .iter()
            .find(|item| item.role == role && item.start_col < item.end_col)
    }

    /// Returns all valid annotations matching `role`.
    pub fn all_of_role(&self, role: FieldRole) -> Vec<&FieldAnnotation> {
        self.fields
            .iter()
            .filter(|item| item.role == role && item.start_col < item.end_col)
            .collect()
    }
}

/// Immutable context passed to every registered `ProtocolLearner`.
pub struct LearnerCtx<'a> {
    pub frames: &'a [DirectedFrame],
    pub annotations: &'a UserAnnotations,
}

/// Structured protocol proposal emitted by a registered `ProtocolLearner`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LearnerFinding {
    pub learner_id: StrBuf,
    pub kind: StrBuf,
    pub title: StrBuf,
    pub confidence: f64,
    pub first_seq: u64,
    pub frame_cnt: usize,
    pub steps: Vec<TxStepSpec>,
    pub envelopes: BTreeMap<StrBuf, EnvelopeSpec>,
    pub summary: StrBuf,
}

/// Extensible trait implemented by all pluggable protocol learners.
pub trait ProtocolLearner: Send + Sync {
    /// Unique stable identifier for this learner.
    fn id(&self) -> &str;

    /// Human-readable description of what protocol pattern this learner detects.
    fn desc(&self) -> &str;

    /// Inspects directional capture frames and user annotations to emit structured proposals.
    fn analyze(&self, ctx: &LearnerCtx<'_>) -> Vec<LearnerFinding>;
}

/// Pluggable registry holding ordered `ProtocolLearner` implementations.
pub struct LearnerRegistry {
    learners: Vec<Box<dyn ProtocolLearner>>,
}

impl LearnerRegistry {
    /// Creates an empty learner registry.
    pub fn new() -> Self {
        Self {
            learners: Vec::new(),
        }
    }

    /// Creates a registry pre-populated with built-in transaction and chunked-transfer learners.
    pub fn with_defaults() -> Self {
        let mut reg = Self::new();
        reg.register(Box::new(HandshakePairLearner));
        reg.register(Box::new(ChunkStreamLearner));
        reg
    }

    /// Registers a custom learner plugin into the registry.
    pub fn register(&mut self, learner: Box<dyn ProtocolLearner>) {
        self.learners.push(learner);
    }

    /// Lists `(id, description)` metadata for all registered learners.
    pub fn list_learners(&self) -> Vec<(StrBuf, StrBuf)> {
        self.learners
            .iter()
            .map(|item| (StrBuf::from(item.id()), StrBuf::from(item.desc())))
            .collect()
    }

    /// Runs every registered learner and returns findings sorted chronologically by `first_seq`.
    pub fn run_all(&self, ctx: &LearnerCtx<'_>) -> Vec<LearnerFinding> {
        let mut out = Vec::new();
        for learner in &self.learners {
            out.extend(learner.analyze(ctx));
        }
        out.sort_by_key(|item| item.first_seq);
        out
    }
}

impl Default for LearnerRegistry {
    fn default() -> Self {
        Self::with_defaults()
    }
}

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
        let chunk_keys = detect_chunk_run_keys(ctx.frames, ctx.annotations);
        let mut findings = Vec::new();
        let mut idx = 0usize;
        let mut step_num = 1usize;

        let has_op_ann = ctx.annotations.find_role(FieldRole::Opcode).is_some();
        while idx < ctx.frames.len() {
            let curr = &ctx.frames[idx];
            if curr.dir != UsbDir::HostToDev || !is_sysex(&curr.bytes) {
                idx += 1;
                continue;
            }
            let key = frame_group_key(&curr.bytes, ctx.annotations);
            let is_chunk_member = if has_op_ann {
                chunk_keys.iter().any(|ck| ck.tag == key.tag)
            } else {
                chunk_keys.contains(&key)
            };
            if is_chunk_member {
                idx += 1;
                continue;
            }

            let reply = ctx
                .frames
                .get(idx + 1)
                .filter(|next| next.dir == UsbDir::DevToHost && is_sysex(&next.bytes));

            let (expect_mask, confidence, summary, consumed) = if let Some(rep) = reply {
                let mask = build_reply_mask(&curr.bytes, &rep.bytes, ctx.annotations);
                let addr_matched = addr_echoes(&curr.bytes, &rep.bytes, ctx.annotations);
                let conf = if addr_matched { 0.96 } else { 0.85 };
                let sum = format!(
                    "Host {}B -> Dev {}B reply (dt={}ms{})",
                    curr.bytes.len(),
                    rep.bytes.len(),
                    rep.ts_ms.saturating_sub(curr.ts_ms),
                    if addr_matched { ", address echoed" } else { "" }
                );
                (Some(mask), conf, sum, 2usize)
            } else {
                (
                    None,
                    0.65,
                    format!(
                        "Host {}B one-way command (no immediate reply)",
                        curr.bytes.len()
                    ),
                    1usize,
                )
            };

            let label = format!("Step #{step_num} ({}B)", curr.bytes.len());
            findings.push(LearnerFinding {
                learner_id: StrBuf::from(self.id()),
                kind: StrBuf::from("handshake_pair"),
                title: label.clone(),
                confidence,
                first_seq: curr.seq,
                frame_cnt: consumed,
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
            step_num += 1;
            idx += consumed;
        }
        findings
    }
}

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
            let key = frame_group_key(&frame.bytes, ctx.annotations);
            if let Some((_, indices)) = grouped.iter_mut().find(|(k, _)| *k == key) {
                indices.push(idx);
            } else {
                grouped.push((key, vec![idx]));
            }
        }

        let mut findings = Vec::new();
        let has_op_ann = ctx.annotations.find_role(FieldRole::Opcode).is_some();
        for (stream_idx, (key, indices)) in grouped.into_iter().enumerate() {
            if indices.len() < 3 {
                continue;
            }
            let raw_frames: Vec<Vec<u8>> = indices
                .iter()
                .map(|&i| ctx.frames[i].bytes.clone())
                .collect();
            let frame_len = raw_frames[0].len();
            if frame_len < 6 {
                continue;
            }
            let has_short_tail = if has_op_ann && let Some(&last_idx) = indices.last() {
                ctx.frames.iter().skip(last_idx + 1).any(|cand| {
                    cand.dir == UsbDir::HostToDev
                        && is_sysex(&cand.bytes)
                        && cand.bytes.len() < frame_len
                        && frame_group_key(&cand.bytes, ctx.annotations).tag == key.tag
                })
            } else {
                false
            };
            let first_seq = ctx.frames[indices[0]].seq;
            let solved_ck = solve_integrity(&raw_frames).ok().map(|s| s.spec);
            let profiles = profile_cluster(&raw_frames);

            let (prefix_len, ck_end) =
                determine_chunk_bounds(&raw_frames, solved_ck, ctx.annotations);
            if frame_len <= prefix_len + ck_end {
                continue;
            }
            let wire_payload_len = frame_len - prefix_len - ck_end;

            // Detect header inside payload: SeqCtr + Address fields (annotated or inferred).
            let seq_info = detect_seq_field(&raw_frames, prefix_len, &profiles, ctx.annotations);
            let addr_info =
                detect_addr_field(&raw_frames, prefix_len, frame_len - ck_end, ctx.annotations);
            let payload_start_abs = determine_data_start(
                prefix_len,
                frame_len - ck_end,
                seq_info.as_ref().map(|s| s.abs_end),
                addr_info.as_ref().map(|a| a.abs_end),
                ctx.annotations,
            );
            let hdr_len = payload_start_abs.saturating_sub(prefix_len);
            let chunk_size = wire_payload_len.saturating_sub(hdr_len);
            if chunk_size == 0 {
                continue;
            }

            let hdr_tpl = &raw_frames[0][prefix_len..prefix_len + hdr_len];
            let env_name = format!("chunk_stream_{}", stream_idx + 1);
            let env = EnvelopeSpec {
                prefix: format_hex(&raw_frames[0][..prefix_len]),
                suffix: StrBuf::from("F7"),
                request_frame: None,
                payload_span: FrameSpan {
                    start_from_head: prefix_len,
                    end_from_tail: ck_end,
                },
                integrity: solved_ck,
                transforms: vec![StreamTransform::Identity],
                chunking: None,
            };

            let ack_mask =
                infer_chunk_ack_mask(ctx.frames, &indices, seq_info.as_ref().map(|s| s.abs_col));
            let mut envs = BTreeMap::new();
            envs.insert(env_name.clone(), env);

            let mut summary_parts = vec![format!(
                "{} chunks x {}B payload",
                raw_frames.len(),
                chunk_size
            )];
            if let Some(s) = &seq_info {
                summary_parts.push(format!(
                    "seq@col{} (start={}, mod={})",
                    s.abs_col, s.start, s.modulo
                ));
            }
            if let Some(a) = &addr_info {
                summary_parts.push(format!(
                    "addr@col{}..{} (start=0x{:X}, stride={})",
                    a.abs_start, a.abs_end, a.start, a.stride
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
                steps: vec![TxStepSpec::ChunkedTransfer {
                    label: title,
                    envelope: env_name,
                    header_template_unpacked: format_hex(hdr_tpl),
                    chunk_size,
                    seq_lens: seq_info.as_ref().map(|s| s.lens),
                    seq_start: seq_info.as_ref().map_or(0, |s| s.start),
                    seq_mod: seq_info.as_ref().map_or(0, |s| s.modulo),
                    addr_lens: addr_info.as_ref().map(|a| a.lens),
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

/// Synthesizes or merges learned transaction findings into a declarative `MidiSpec`.
pub fn synthesize_tx_spec(
    existing: Option<&MidiSpec>,
    dev_id: &str,
    dev_name: &str,
    tx_id: &str,
    tx_name: &str,
    findings: &[LearnerFinding],
) -> Result<MidiSpec, InferError> {
    if findings.is_empty() {
        return Err(InferError::InsufficientSamples);
    }
    let mut spec = match existing {
        Some(prev) => prev.clone(),
        None => MidiSpec {
            schema_version: 1,
            dev: DevMeta {
                id: StrBuf::from(dev_id),
                name: StrBuf::from(dev_name),
                identity_reply_mask: None,
                min_frame_interval_ms: 8,
            },
            session: None,
            envelopes: BTreeMap::new(),
            parameters: Vec::new(),
            transactions: Vec::new(),
        },
    };
    let mut steps = Vec::new();
    for finding in findings {
        for (env_k, env_v) in &finding.envelopes {
            spec.envelopes.insert(env_k.clone(), env_v.clone());
        }
        steps.extend(finding.steps.clone());
    }
    let tx = TransactionSpec {
        id: StrBuf::from(tx_id),
        name: StrBuf::from(tx_name),
        steps,
    };
    if let Some(slot) = spec.transactions.iter_mut().find(|item| item.id == tx_id) {
        *slot = tx;
    } else {
        spec.transactions.push(tx);
    }
    Ok(spec)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GroupKey {
    len: usize,
    tag: Vec<u8>,
}

fn is_sysex(bytes: &[u8]) -> bool {
    bytes.len() >= 3 && bytes.first() == Some(&0xF0) && bytes.last() == Some(&0xF7)
}

fn frame_group_key(bytes: &[u8], ann: &UserAnnotations) -> GroupKey {
    if let Some(op_ann) = ann.find_role(FieldRole::Opcode)
        && op_ann.end_col <= bytes.len()
    {
        return GroupKey {
            len: bytes.len(),
            tag: bytes[op_ann.start_col..op_ann.end_col].to_vec(),
        };
    }
    let hdr_len = bytes.len().clamp(1, 5);
    GroupKey {
        len: bytes.len(),
        tag: bytes[..hdr_len].to_vec(),
    }
}

fn detect_chunk_run_keys(frames: &[DirectedFrame], ann: &UserAnnotations) -> Vec<GroupKey> {
    let mut cnts: Vec<(GroupKey, usize)> = Vec::new();
    for frame in frames {
        if frame.dir != UsbDir::HostToDev || !is_sysex(&frame.bytes) {
            continue;
        }
        let key = frame_group_key(&frame.bytes, ann);
        if let Some((_, cnt)) = cnts.iter_mut().find(|(k, _)| *k == key) {
            *cnt += 1;
        } else {
            cnts.push((key, 1));
        }
    }
    cnts.into_iter()
        .filter_map(|(key, cnt)| if cnt >= 3 { Some(key) } else { None })
        .collect()
}

fn addr_echoes(req: &[u8], rep: &[u8], ann: &UserAnnotations) -> bool {
    let Some(addr) = ann.find_role(FieldRole::Address) else {
        return false;
    };
    addr.end_col <= req.len()
        && addr.end_col <= rep.len()
        && req[addr.start_col..addr.end_col] == rep[addr.start_col..addr.end_col]
}

fn build_reply_mask(req: &[u8], rep: &[u8], ann: &UserAnnotations) -> StrBuf {
    let payload_ann = ann.find_role(FieldRole::Payload);
    let ck_ann = ann.find_role(FieldRole::Checksum);
    let ig_anns = ann.all_of_role(FieldRole::Ignore);
    let mut tokens = Vec::with_capacity(rep.len());
    for (col, &byte) in rep.iter().enumerate() {
        let is_edge = col == 0 || col + 1 == rep.len();
        let is_wild = !is_edge
            && (payload_ann.is_some_and(|a| col >= a.start_col && col < a.end_col)
                || ck_ann.is_some_and(|a| col >= a.start_col && col < a.end_col)
                || ig_anns
                    .iter()
                    .any(|a| col >= a.start_col && col < a.end_col)
                || (payload_ann.is_none()
                    && col >= req.len().saturating_sub(2)
                    && col + 1 < rep.len()));
        if is_wild {
            tokens.push(StrBuf::from("??"));
        } else {
            tokens.push(format!("{byte:02X}"));
        }
    }
    tokens.join(" ")
}

fn determine_chunk_bounds(
    frames: &[Vec<u8>],
    solved_ck: Option<IntegritySpec>,
    ann: &UserAnnotations,
) -> (usize, usize) {
    let frame_len = frames[0].len();
    let ck_end = if let Some(ck_ann) = ann.find_role(FieldRole::Checksum)
        && ck_ann.start_col < frame_len
    {
        frame_len - ck_ann.start_col
    } else if let Some(ck) = solved_ck {
        frame_len - ck.target_span.start_from_head
    } else {
        1
    };

    let mut prefix_len = common_prefix_len(frames);
    if let Some(op_ann) = ann.find_role(FieldRole::Opcode) {
        prefix_len = prefix_len.min(op_ann.end_col);
    }
    if let Some(seq_ann) = ann.find_role(FieldRole::SeqCtr) {
        prefix_len = prefix_len.min(seq_ann.start_col);
    }
    if let Some(addr_ann) = ann.find_role(FieldRole::Address) {
        prefix_len = prefix_len.min(addr_ann.start_col);
    }
    if let Some(pay_ann) = ann.find_role(FieldRole::Payload) {
        prefix_len = prefix_len.min(pay_ann.start_col);
    }
    prefix_len = prefix_len.clamp(1, frame_len.saturating_sub(ck_end + 1));
    (prefix_len, ck_end)
}

fn determine_data_start(
    prefix_len: usize,
    payload_end: usize,
    seq_end: Option<usize>,
    addr_end: Option<usize>,
    ann: &UserAnnotations,
) -> usize {
    if let Some(pay_ann) = ann.find_role(FieldRole::Payload)
        && pay_ann.start_col >= prefix_len
        && pay_ann.start_col < payload_end
    {
        return pay_ann.start_col;
    }
    let meta_end = prefix_len
        .max(seq_end.unwrap_or(prefix_len))
        .max(addr_end.unwrap_or(prefix_len));
    meta_end.min(payload_end.saturating_sub(1))
}

struct DetectedSeq {
    abs_col: usize,
    abs_end: usize,
    lens: BitLens,
    start: i64,
    modulo: u32,
}

fn detect_seq_field(
    frames: &[Vec<u8>],
    prefix_len: usize,
    profiles: &[crate::profile::ColProfile],
    ann: &UserAnnotations,
) -> Option<DetectedSeq> {
    let cand_col = if let Some(seq_ann) = ann.find_role(FieldRole::SeqCtr) {
        Some(seq_ann.start_col)
    } else {
        profiles
            .iter()
            .find(|p| p.role == ColRole::SeqCtr && p.col >= prefix_len)
            .map(|p| p.col)
    }?;
    if cand_col < prefix_len || cand_col >= frames[0].len() {
        return None;
    }
    let rel_byte = cand_col - prefix_len;
    let first = i64::from(frames[0][cand_col]);
    let all_u7 = frames.iter().all(|f| f[cand_col] < 0x80);
    let modulo = if all_u7 { 128 } else { 256 };
    Some(DetectedSeq {
        abs_col: cand_col,
        abs_end: cand_col + 1,
        lens: BitLens {
            bit_offset: rel_byte * 8,
            bit_width: 8,
            signed: false,
            endian: Endian::Big,
        },
        start: first,
        modulo,
    })
}

struct DetectedAddr {
    abs_start: usize,
    abs_end: usize,
    lens: BitLens,
    start: i64,
    stride: i64,
}

fn detect_addr_field(
    frames: &[Vec<u8>],
    prefix_len: usize,
    payload_end: usize,
    ann: &UserAnnotations,
) -> Option<DetectedAddr> {
    let addr_ann = ann.find_role(FieldRole::Address)?;
    if addr_ann.start_col < prefix_len || addr_ann.end_col > payload_end {
        return None;
    }
    let width_bytes = addr_ann.end_col - addr_ann.start_col;
    if width_bytes == 0 || width_bytes > 4 {
        return None;
    }
    for endian in [Endian::Big, Endian::Little] {
        let vals: Vec<i64> = frames
            .iter()
            .map(|f| read_u7_or_u8_int(&f[addr_ann.start_col..addr_ann.end_col], endian))
            .collect();
        if vals.len() >= 2 {
            let stride = vals[1] - vals[0];
            if stride > 0 && vals.windows(2).all(|w| w[1] - w[0] == stride) {
                let rel_byte = addr_ann.start_col - prefix_len;
                return Some(DetectedAddr {
                    abs_start: addr_ann.start_col,
                    abs_end: addr_ann.end_col,
                    lens: BitLens {
                        bit_offset: rel_byte * 8,
                        bit_width: (width_bytes * 8) as u8,
                        signed: false,
                        endian,
                    },
                    start: vals[0],
                    stride,
                });
            }
        }
    }
    None
}

fn read_u7_or_u8_int(slice: &[u8], endian: Endian) -> i64 {
    let mut acc = 0i64;
    match endian {
        Endian::Big => {
            for &b in slice {
                acc = (acc << 8) | i64::from(b);
            }
        }
        Endian::Little => {
            for (idx, &b) in slice.iter().enumerate() {
                acc |= i64::from(b) << (idx * 8);
            }
        }
    }
    acc
}

fn infer_chunk_ack_mask(
    frames: &[DirectedFrame],
    chunk_indices: &[usize],
    seq_col: Option<usize>,
) -> Option<StrBuf> {
    let mut acks: Vec<(&[u8], Option<u8>)> = Vec::new();
    for &idx in chunk_indices {
        if let Some(next) = frames.get(idx + 1)
            && next.dir == UsbDir::DevToHost
            && is_sysex(&next.bytes)
        {
            let seq_val = seq_col.and_then(|c| frames[idx].bytes.get(c).copied());
            acks.push((next.bytes.as_slice(), seq_val));
        }
    }
    if acks.len() < 2 {
        return None;
    }
    let ack_len = acks[0].0.len();
    if !acks.iter().all(|(b, _)| b.len() == ack_len) {
        return None;
    }
    let mut tokens = Vec::with_capacity(ack_len);
    for col in 0..ack_len {
        let first = acks[0].0[col];
        if acks.iter().all(|(b, _)| b[col] == first) {
            tokens.push(format!("{first:02X}"));
        } else if acks
            .iter()
            .all(|(b, seq_opt)| seq_opt.is_some_and(|sv| b[col] == sv))
        {
            tokens.push(StrBuf::from("$seq"));
        } else {
            tokens.push(StrBuf::from("??"));
        }
    }
    Some(tokens.join(" "))
}

fn common_prefix_len(frames: &[Vec<u8>]) -> usize {
    let Some(first) = frames.first() else {
        return 0;
    };
    let mut len = 0usize;
    while len < first.len() {
        let byte = first[len];
        if frames.iter().all(|f| f[len] == byte) {
            len += 1;
        } else {
            break;
        }
    }
    len
}

fn format_hex(bytes: &[u8]) -> StrBuf {
    let mut out = StrBuf::with_capacity(bytes.len() * 3);
    for (idx, byte) in bytes.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        out.push_str(&format!("{byte:02X}"));
    }
    out
}
