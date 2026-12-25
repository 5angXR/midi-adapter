use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String as StrBuf;
use alloc::vec;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use adapter_core::{
    BitLens, DevMeta, Endian, EnvelopeSpec, FrameSpan, IntegritySpec, MidiSpec, StreamTransform,
    TransactionSpec, TxStepSpec, UsbDir, WireIntCodec, read_wire_int, resolve_span,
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
    #[serde(default)]
    pub bus: u16,
    #[serde(default)]
    pub dev_addr: u16,
    pub bytes: Vec<u8>,
}

impl DirectedFrame {
    /// Creates a frame without USB endpoint metadata.
    pub fn new(seq: u64, ts_ms: u64, dir: UsbDir, bytes: Vec<u8>) -> Self {
        Self {
            seq,
            ts_ms,
            dir,
            bus: 0,
            dev_addr: 0,
            bytes,
        }
    }

    /// Creates a frame tagged with its observed USB `(bus, dev_addr)` endpoint.
    pub fn with_usb(
        seq: u64,
        ts_ms: u64,
        dir: UsbDir,
        bus: u16,
        dev_addr: u16,
        bytes: Vec<u8>,
    ) -> Self {
        Self {
            seq,
            ts_ms,
            dir,
            bus,
            dev_addr,
            bytes,
        }
    }

    /// Returns `true` unless both frames carry distinct non-zero USB `(bus, dev_addr)` endpoints.
    pub fn same_usb_ep(&self, other: &Self) -> bool {
        let a_zero = self.bus == 0 && self.dev_addr == 0;
        let b_zero = other.bus == 0 && other.dev_addr == 0;
        a_zero || b_zero || (self.bus == other.bus && self.dev_addr == other.dev_addr)
    }
}

/// Semantic role annotated by a human operator onto a byte column range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldRole {
    Header,
    ModelId,
    Opcode,
    SubOpcode,
    Address,
    SeqCtr,
    TotalCnt,
    Len,
    StatusAck,
    Payload,
    Padding,
    Checksum,
    Custom,
    Ignore,
}

/// Explicit encoding hint attached to an annotated byte span.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldCodec {
    #[default]
    Auto,
    RawBytes,
    Ascii,
    U8,
    U16Be,
    U16Le,
    U24Be,
    U24Le,
    U32Be,
    U32Le,
    MidiU7Be,
    MidiU7Le,
    NibbleBe,
    NibbleLe,
}

impl FieldCodec {
    /// Maps a field codec into `(WireIntCodec, Endian)` when integer decoding applies.
    pub fn as_wire_int(self) -> Option<(WireIntCodec, Endian)> {
        match self {
            Self::U8 | Self::U16Be | Self::U24Be | Self::U32Be => {
                Some((WireIntCodec::RawBits, Endian::Big))
            }
            Self::U16Le | Self::U24Le | Self::U32Le => {
                Some((WireIntCodec::RawBits, Endian::Little))
            }
            Self::MidiU7Be => Some((WireIntCodec::MidiU7Be, Endian::Big)),
            Self::MidiU7Le => Some((WireIntCodec::MidiU7Le, Endian::Little)),
            Self::NibbleBe => Some((WireIntCodec::NibbleBe, Endian::Big)),
            Self::NibbleLe => Some((WireIntCodec::NibbleLe, Endian::Little)),
            Self::Auto | Self::RawBytes | Self::Ascii => None,
        }
    }
}

/// Optional matching or generation constraint guiding transaction learners.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FieldConstraint {
    #[default]
    Auto,
    FixedConst,
    WildcardAny,
    EchoReq,
    Increment {
        stride: i64,
        modulo: u32,
    },
}

/// Optional sub-byte bit slice relative to the annotated byte span.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitSlice {
    pub bit_offset: usize,
    pub bit_width: u8,
}

/// Scoping rule deciding which frames inherit a `FieldAnnotation`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AnnotationScope {
    pub dir: Option<UsbDir>,
    pub exact_len: Option<usize>,
    pub match_col: Option<usize>,
    pub match_bytes: Vec<u8>,
}

impl AnnotationScope {
    /// Returns `true` when this scope matches the given frame direction and bytes.
    pub fn matches(&self, dir: UsbDir, bytes: &[u8]) -> bool {
        if let Some(req_dir) = self.dir
            && req_dir != dir
        {
            return false;
        }
        if let Some(req_len) = self.exact_len
            && bytes.len() != req_len
        {
            return false;
        }
        if let Some(col) = self.match_col
            && !self.match_bytes.is_empty()
        {
            let Some(end) = col.checked_add(self.match_bytes.len()) else {
                return false;
            };
            if end > bytes.len() || bytes[col..end] != self.match_bytes[..] {
                return false;
            }
        }
        true
    }

    /// Specificity weight used so narrower frame-family scopes override global rules.
    pub fn specificity(&self) -> u8 {
        let mut score = 0u8;
        if self.dir.is_some() {
            score += 1;
        }
        if self.match_col.is_some() && !self.match_bytes.is_empty() {
            score += 2;
        }
        if self.exact_len.is_some() {
            score += 4;
        }
        score
    }
}

/// User-supplied annotation covering `[start_col .. end_col)` within matching frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldAnnotation {
    pub start_col: usize,
    pub end_col: usize,
    pub role: FieldRole,
    pub label: StrBuf,
    #[serde(default)]
    pub custom_key: Option<StrBuf>,
    #[serde(default)]
    pub codec: FieldCodec,
    #[serde(default)]
    pub constraint: FieldConstraint,
    #[serde(default)]
    pub scope: AnnotationScope,
    #[serde(default)]
    pub bit_slice: Option<BitSlice>,
}

impl FieldAnnotation {
    /// Constructs a global annotation with default codec and auto constraint.
    pub fn simple(start_col: usize, end_col: usize, role: FieldRole, label: &str) -> Self {
        Self {
            start_col,
            end_col,
            role,
            label: StrBuf::from(label),
            custom_key: None,
            codec: FieldCodec::Auto,
            constraint: FieldConstraint::Auto,
            scope: AnnotationScope::default(),
            bit_slice: None,
        }
    }
}

/// Collection of user-supplied protocol field annotations guiding learners.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UserAnnotations {
    pub fields: Vec<FieldAnnotation>,
}

impl UserAnnotations {
    /// Returns valid annotations applicable to `(dir, bytes)`, ordered by descending specificity.
    pub fn applicable_to(&self, dir: UsbDir, bytes: &[u8]) -> Vec<&FieldAnnotation> {
        let mut out: Vec<&FieldAnnotation> = self
            .fields
            .iter()
            .filter(|item| item.start_col < item.end_col && item.scope.matches(dir, bytes))
            .collect();
        out.sort_by_key(|a| core::cmp::Reverse(a.scope.specificity()));
        out
    }

    /// Returns the most specific annotation matching `role` for the given frame.
    pub fn find_role_for(
        &self,
        role: FieldRole,
        dir: UsbDir,
        bytes: &[u8],
    ) -> Option<&FieldAnnotation> {
        self.applicable_to(dir, bytes)
            .into_iter()
            .find(|item| item.role == role)
    }

    /// Returns all applicable annotations matching `role` ordered by descending specificity.
    pub fn all_of_role_for(
        &self,
        role: FieldRole,
        dir: UsbDir,
        bytes: &[u8],
    ) -> Vec<&FieldAnnotation> {
        self.applicable_to(dir, bytes)
            .into_iter()
            .filter(|item| item.role == role)
            .collect()
    }

    /// Returns the most specific annotation covering byte column `col` for the given frame.
    pub fn col_ann_for(&self, col: usize, dir: UsbDir, bytes: &[u8]) -> Option<&FieldAnnotation> {
        self.applicable_to(dir, bytes)
            .into_iter()
            .find(|item| col >= item.start_col && col < item.end_col)
    }

    /// Returns the first annotation matching `role` regardless of scope.
    pub fn find_role(&self, role: FieldRole) -> Option<&FieldAnnotation> {
        self.fields
            .iter()
            .find(|item| item.role == role && item.start_col < item.end_col)
    }

    /// Returns all valid annotations matching `role` regardless of scope.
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
    #[serde(default)]
    pub source_seqs: Vec<u64>,
    #[serde(default)]
    pub retry_cnt: u32,
    #[serde(default)]
    pub extra_reply_masks: Vec<StrBuf>,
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

    /// Creates a registry pre-populated with built-in transaction, chunk, notify, and reconnect learners.
    pub fn with_defaults() -> Self {
        let mut reg = Self::new();
        reg.register(Box::new(HandshakePairLearner));
        reg.register(Box::new(ChunkStreamLearner));
        reg.register(Box::new(UnsolicitedNotifyLearner));
        reg.register(Box::new(UsbReconnectLearner));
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

    /// Runs every registered learner and returns findings sorted chronologically, placing
    /// `usb_reconnect` barriers right after the frame that triggered the reboot.
    pub fn run_all(&self, ctx: &LearnerCtx<'_>) -> Vec<LearnerFinding> {
        let mut out = Vec::new();
        for learner in &self.learners {
            out.extend(learner.analyze(ctx));
        }
        out.sort_by_key(|item| (item.first_seq, u8::from(item.kind == "usb_reconnect")));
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

pub(crate) fn is_sysex(bytes: &[u8]) -> bool {
    bytes.len() >= 3 && bytes.first() == Some(&0xF0) && bytes.last() == Some(&0xF7)
}

fn has_opcode_ann(dir: UsbDir, bytes: &[u8], ann: &UserAnnotations) -> bool {
    ann.find_role_for(FieldRole::Opcode, dir, bytes).is_some()
}

fn frame_group_key(dir: UsbDir, bytes: &[u8], ann: &UserAnnotations) -> GroupKey {
    let mut ops = ann.all_of_role_for(FieldRole::Opcode, dir, bytes);
    ops.extend(ann.all_of_role_for(FieldRole::SubOpcode, dir, bytes));
    if !ops.is_empty() {
        ops.sort_by_key(|a| a.start_col);
        let mut tag = Vec::new();
        for op_ann in ops {
            if op_ann.end_col <= bytes.len() {
                tag.extend_from_slice(&bytes[op_ann.start_col..op_ann.end_col]);
            }
        }
        if !tag.is_empty() {
            return GroupKey {
                len: bytes.len(),
                tag,
            };
        }
    }
    let hdr_len = bytes.len().clamp(1, 5);
    GroupKey {
        len: bytes.len(),
        tag: bytes[..hdr_len].to_vec(),
    }
}

fn echo_field_matches(req: &[u8], rep: &[u8], ann: &UserAnnotations) -> bool {
    for item in ann.applicable_to(UsbDir::DevToHost, rep) {
        let is_echo_cand = matches!(item.role, FieldRole::Address | FieldRole::SeqCtr)
            || matches!(item.constraint, FieldConstraint::EchoReq);
        if is_echo_cand
            && item.end_col <= req.len()
            && item.end_col <= rep.len()
            && req[item.start_col..item.end_col] == rep[item.start_col..item.end_col]
        {
            return true;
        }
    }
    false
}

fn build_reply_mask(req: &[u8], rep: &[u8], ann: &UserAnnotations) -> StrBuf {
    let has_rep_payload = ann
        .find_role_for(FieldRole::Payload, UsbDir::DevToHost, rep)
        .is_some();
    let mut tokens = Vec::with_capacity(rep.len());
    for (col, &byte) in rep.iter().enumerate() {
        if col == 0 || col + 1 == rep.len() {
            tokens.push(format!("{byte:02X}"));
            continue;
        }
        let is_wild = if let Some(col_ann) = ann.col_ann_for(col, UsbDir::DevToHost, rep) {
            match &col_ann.constraint {
                FieldConstraint::FixedConst => false,
                FieldConstraint::WildcardAny => true,
                FieldConstraint::EchoReq => req.get(col) != Some(&byte),
                FieldConstraint::Increment { .. } => true,
                FieldConstraint::Auto => matches!(
                    col_ann.role,
                    FieldRole::Payload
                        | FieldRole::Checksum
                        | FieldRole::Ignore
                        | FieldRole::Padding
                ),
            }
        } else {
            !has_rep_payload && col >= req.len().saturating_sub(2)
        };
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
    let sample = &frames[0];
    let frame_len = sample.len();
    let ck_end = if let Some(ck_ann) =
        ann.find_role_for(FieldRole::Checksum, UsbDir::HostToDev, sample)
        && ck_ann.start_col < frame_len
    {
        frame_len - ck_ann.start_col
    } else if let Some(pay_ann) = ann.find_role_for(FieldRole::Payload, UsbDir::HostToDev, sample)
        && pay_ann.end_col <= frame_len.saturating_sub(1)
    {
        // Respect explicit human Payload boundary over speculative checksum matches.
        frame_len - pay_ann.end_col
    } else if let Some(ck) = solved_ck {
        resolve_span(frame_len, ck.target_span).map_or(1, |rng| frame_len - rng.start)
    } else {
        1
    };

    let mut prefix_len = common_prefix_len(frames);
    if let Some(op_ann) = ann.find_role_for(FieldRole::Opcode, UsbDir::HostToDev, sample) {
        prefix_len = prefix_len.min(op_ann.end_col);
    }
    if let Some(sub_ann) = ann.find_role_for(FieldRole::SubOpcode, UsbDir::HostToDev, sample) {
        prefix_len = prefix_len.min(sub_ann.end_col);
    }
    if let Some(seq_ann) = ann.find_role_for(FieldRole::SeqCtr, UsbDir::HostToDev, sample) {
        prefix_len = prefix_len.min(seq_ann.start_col);
    }
    if let Some(addr_ann) = ann.find_role_for(FieldRole::Address, UsbDir::HostToDev, sample) {
        prefix_len = prefix_len.min(addr_ann.start_col);
    }
    if let Some(pay_ann) = ann.find_role_for(FieldRole::Payload, UsbDir::HostToDev, sample) {
        prefix_len = prefix_len.min(pay_ann.start_col);
    }
    prefix_len = prefix_len.clamp(1, frame_len.saturating_sub(ck_end + 1));
    (prefix_len, ck_end)
}

fn determine_data_start(
    sample: &[u8],
    prefix_len: usize,
    payload_end: usize,
    seq_end: Option<usize>,
    addr_end: Option<usize>,
    ann: &UserAnnotations,
) -> usize {
    if let Some(pay_ann) = ann.find_role_for(FieldRole::Payload, UsbDir::HostToDev, sample)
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

fn detect_payload_transform(
    raw_frames: &[Vec<u8>],
    payload_start_abs: usize,
    wire_chunk_bytes: usize,
    pay_ann: Option<&FieldAnnotation>,
) -> (Vec<StreamTransform>, usize) {
    if let Some(ann) = pay_ann {
        let all_nibble = wire_chunk_bytes.is_multiple_of(2)
            && raw_frames.iter().all(|frame| {
                let end = (payload_start_abs + wire_chunk_bytes).min(frame.len());
                frame[payload_start_abs..end].iter().all(|&b| b < 0x10)
            });
        if all_nibble {
            let endian = match ann.codec {
                FieldCodec::NibbleBe => Some(Endian::Big),
                FieldCodec::NibbleLe => Some(Endian::Little),
                _ => None,
            };
            if let Some(end) = endian {
                return (
                    vec![StreamTransform::GroupSplit {
                        chunk_bits: 4,
                        endian: end,
                    }],
                    wire_chunk_bytes / 2,
                );
            }
        }
    }
    (vec![StreamTransform::Identity], wire_chunk_bytes)
}

struct DetectedSeq {
    abs_col: usize,
    abs_end: usize,
    lens: BitLens,
    codec: WireIntCodec,
    start: i64,
    modulo: u32,
}

fn detect_seq_field(
    frames: &[Vec<u8>],
    prefix_len: usize,
    profiles: &[crate::profile::ColProfile],
    ann: &UserAnnotations,
) -> Option<DetectedSeq> {
    let sample = &frames[0];
    let explicit_ann = ann.find_role_for(FieldRole::SeqCtr, UsbDir::HostToDev, sample);
    let (start_col, end_col) = if let Some(seq_ann) = explicit_ann {
        (seq_ann.start_col, seq_ann.end_col)
    } else {
        let col = profiles
            .iter()
            .find(|p| p.role == ColRole::SeqCtr && p.col >= prefix_len)
            .map(|p| p.col)?;
        (col, col + 1)
    };
    if start_col < prefix_len || end_col > sample.len() || start_col >= end_col {
        return None;
    }
    let width_bytes = end_col - start_col;
    let rel_byte = start_col - prefix_len;

    let (codec, endian, modulo_opt) = if let Some(seq_ann) = explicit_ann {
        let (c, e) = seq_ann
            .codec
            .as_wire_int()
            .unwrap_or((WireIntCodec::RawBits, Endian::Big));
        let m = match seq_ann.constraint {
            FieldConstraint::Increment { modulo, .. } if modulo > 0 => Some(modulo),
            _ => None,
        };
        (c, e, m)
    } else {
        (WireIntCodec::RawBits, Endian::Big, None)
    };

    let first = read_wire_int(&sample[start_col..end_col], codec, endian)?;
    let all_u7 = frames
        .iter()
        .all(|f| f[start_col..end_col].iter().all(|&b| b < 0x80));
    let modulo = modulo_opt.unwrap_or(if width_bytes == 1 && all_u7 { 128 } else { 256 });
    let (bit_offset, bit_width) = if let Some(bs) = explicit_ann.and_then(|a| a.bit_slice) {
        (rel_byte * 8 + bs.bit_offset, bs.bit_width)
    } else {
        (rel_byte * 8, (width_bytes * 8) as u8)
    };
    Some(DetectedSeq {
        abs_col: start_col,
        abs_end: end_col,
        lens: BitLens {
            bit_offset,
            bit_width,
            signed: false,
            endian,
        },
        codec,
        start: first,
        modulo,
    })
}

struct DetectedAddr {
    abs_start: usize,
    abs_end: usize,
    lens: BitLens,
    codec: WireIntCodec,
    start: i64,
    stride: i64,
}

fn detect_addr_field(
    frames: &[Vec<u8>],
    prefix_len: usize,
    payload_end: usize,
    ann: &UserAnnotations,
) -> Option<DetectedAddr> {
    let sample = &frames[0];
    let addr_ann = ann.find_role_for(FieldRole::Address, UsbDir::HostToDev, sample)?;
    if addr_ann.start_col < prefix_len || addr_ann.end_col > payload_end {
        return None;
    }
    let width_bytes = addr_ann.end_col - addr_ann.start_col;
    if width_bytes == 0 || width_bytes > 4 {
        return None;
    }
    let rel_byte = addr_ann.start_col - prefix_len;

    if let Some((codec, endian)) = addr_ann.codec.as_wire_int() {
        let vals: Option<Vec<i64>> = frames
            .iter()
            .map(|f| read_wire_int(&f[addr_ann.start_col..addr_ann.end_col], codec, endian))
            .collect();
        if let Some(decoded) = vals {
            let explicit_stride = match addr_ann.constraint {
                FieldConstraint::Increment { stride, .. } if stride > 0 => Some(stride),
                _ => None,
            };
            let stride_opt = if decoded.len() >= 2 {
                let s = decoded[1] - decoded[0];
                if s > 0 && decoded.windows(2).all(|w| w[1] - w[0] == s) {
                    Some(s)
                } else {
                    explicit_stride
                }
            } else {
                explicit_stride
            };
            if let Some(stride) = stride_opt {
                return Some(DetectedAddr {
                    abs_start: addr_ann.start_col,
                    abs_end: addr_ann.end_col,
                    lens: BitLens {
                        bit_offset: rel_byte * 8,
                        bit_width: (width_bytes * 8) as u8,
                        signed: false,
                        endian,
                    },
                    codec,
                    start: decoded[0],
                    stride,
                });
            }
        }
    }

    let cands = [
        (WireIntCodec::RawBits, Endian::Big),
        (WireIntCodec::RawBits, Endian::Little),
        (WireIntCodec::MidiU7Be, Endian::Big),
        (WireIntCodec::MidiU7Le, Endian::Little),
        (WireIntCodec::NibbleBe, Endian::Big),
        (WireIntCodec::NibbleLe, Endian::Little),
    ];
    for (codec, endian) in cands {
        let Some(vals): Option<Vec<i64>> = frames
            .iter()
            .map(|f| read_wire_int(&f[addr_ann.start_col..addr_ann.end_col], codec, endian))
            .collect()
        else {
            continue;
        };
        if vals.len() >= 2 {
            let stride = vals[1] - vals[0];
            if stride > 0 && vals.windows(2).all(|w| w[1] - w[0] == stride) {
                return Some(DetectedAddr {
                    abs_start: addr_ann.start_col,
                    abs_end: addr_ann.end_col,
                    lens: BitLens {
                        bit_offset: rel_byte * 8,
                        bit_width: (width_bytes * 8) as u8,
                        signed: false,
                        endian,
                    },
                    codec,
                    start: vals[0],
                    stride,
                });
            }
        }
    }
    None
}

fn infer_chunk_ack_mask(
    frames: &[DirectedFrame],
    chunk_indices: &[usize],
    seq_col: Option<usize>,
    ann: &UserAnnotations,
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
    let sample_ack = acks[0].0;
    let mut tokens = Vec::with_capacity(ack_len);
    for col in 0..ack_len {
        let first = sample_ack[col];
        let col_ann = ann.col_ann_for(col, UsbDir::DevToHost, sample_ack);
        if col == 0 || col + 1 == ack_len {
            tokens.push(format!("{first:02X}"));
            continue;
        }
        if let Some(ca) = col_ann {
            match ca.constraint {
                FieldConstraint::WildcardAny => {
                    tokens.push(StrBuf::from("??"));
                    continue;
                }
                FieldConstraint::FixedConst => {
                    tokens.push(format!("{first:02X}"));
                    continue;
                }
                FieldConstraint::EchoReq
                    if acks
                        .iter()
                        .all(|(b, seq_opt)| seq_opt.is_some_and(|sv| b[col] == sv)) =>
                {
                    tokens.push(StrBuf::from("$seq"));
                    continue;
                }
                _ => {}
            }
        }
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

pub(crate) fn common_prefix_len(frames: &[Vec<u8>]) -> usize {
    let Some(first) = frames.first() else {
        return 0;
    };
    let min_len = frames.iter().map(Vec::len).min().unwrap_or(0);
    let mut len = 0usize;
    while len < min_len {
        let byte = first[len];
        if frames.iter().all(|f| f[len] == byte) {
            len += 1;
        } else {
            break;
        }
    }
    len
}

pub(crate) fn format_hex(bytes: &[u8]) -> StrBuf {
    let mut out = StrBuf::with_capacity(bytes.len() * 3);
    for (idx, byte) in bytes.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        out.push_str(&format!("{byte:02X}"));
    }
    out
}
