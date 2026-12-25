use alloc::format;
use alloc::string::String as StrBuf;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::algebra::Endian;
use crate::error::CoreError;
use crate::framing::{HexMask, parse_hex_bytes};
use crate::lens::{BitLens, write_bits};
use crate::spec::{MidiSpec, assemble_envelope};
use crate::transform::PluginHost;

/// Wire encoding strategy for chunk header integers (`seq_ctr` and `address`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireIntCodec {
    #[default]
    RawBits,
    MidiU7Be,
    MidiU7Le,
    NibbleBe,
    NibbleLe,
}

impl WireIntCodec {
    /// Returns `true` when the codec is the default bit-packed `RawBits` encoding.
    pub fn is_raw_bits(&self) -> bool {
        matches!(self, Self::RawBits)
    }
}

/// Decodes an integer from a byte slice according to `codec` and `endian`.
pub fn read_wire_int(slice: &[u8], codec: WireIntCodec, endian: Endian) -> Option<i64> {
    if slice.is_empty() || slice.len() > 8 {
        return None;
    }
    match codec {
        WireIntCodec::RawBits => {
            let mut acc = 0i64;
            match endian {
                Endian::Big => {
                    for &byte in slice {
                        acc = (acc << 8) | i64::from(byte);
                    }
                }
                Endian::Little => {
                    for (idx, &byte) in slice.iter().enumerate() {
                        acc |= i64::from(byte) << (idx * 8);
                    }
                }
            }
            Some(acc)
        }
        WireIntCodec::MidiU7Be => {
            if slice.iter().any(|&byte| byte >= 0x80) {
                return None;
            }
            let mut acc = 0i64;
            for &byte in slice {
                acc = (acc << 7) | i64::from(byte & 0x7F);
            }
            Some(acc)
        }
        WireIntCodec::MidiU7Le => {
            if slice.iter().any(|&byte| byte >= 0x80) {
                return None;
            }
            let mut acc = 0i64;
            for (idx, &byte) in slice.iter().enumerate() {
                acc |= i64::from(byte & 0x7F) << (idx * 7);
            }
            Some(acc)
        }
        WireIntCodec::NibbleBe => {
            if slice.iter().any(|&byte| byte >= 0x10) {
                return None;
            }
            let mut acc = 0i64;
            for &byte in slice {
                acc = (acc << 4) | i64::from(byte & 0x0F);
            }
            Some(acc)
        }
        WireIntCodec::NibbleLe => {
            if slice.iter().any(|&byte| byte >= 0x10) {
                return None;
            }
            let mut acc = 0i64;
            for (idx, &byte) in slice.iter().enumerate() {
                acc |= i64::from(byte & 0x0F) << (idx * 4);
            }
            Some(acc)
        }
    }
}

/// Encodes `val` into a copy of `buf` at `lens` using `codec`.
pub fn write_wire_int(
    buf: &[u8],
    lens: BitLens,
    codec: WireIntCodec,
    val: i64,
) -> Result<Vec<u8>, CoreError> {
    if codec.is_raw_bits() {
        return write_bits(buf, lens, val);
    }
    if !lens.bit_offset.is_multiple_of(8)
        || !lens.bit_width.is_multiple_of(8)
        || lens.bit_width == 0
    {
        return Err(CoreError::MalformedPayload);
    }
    let byte_start = lens.bit_offset / 8;
    let byte_width = usize::from(lens.bit_width / 8);
    let byte_end = byte_start
        .checked_add(byte_width)
        .ok_or(CoreError::MalformedPayload)?;
    if byte_end > buf.len() {
        return Err(CoreError::MalformedPayload);
    }
    let mut out = buf.to_vec();
    let mut rem = val.max(0) as u64;
    match codec {
        WireIntCodec::RawBits => return write_bits(buf, lens, val),
        WireIntCodec::MidiU7Be => {
            for idx in (byte_start..byte_end).rev() {
                out[idx] = (rem & 0x7F) as u8;
                rem >>= 7;
            }
        }
        WireIntCodec::MidiU7Le => {
            for slot in &mut out[byte_start..byte_end] {
                *slot = (rem & 0x7F) as u8;
                rem >>= 7;
            }
        }
        WireIntCodec::NibbleBe => {
            for idx in (byte_start..byte_end).rev() {
                out[idx] = (rem & 0x0F) as u8;
                rem >>= 4;
            }
        }
        WireIntCodec::NibbleLe => {
            for slot in &mut out[byte_start..byte_end] {
                *slot = (rem & 0x0F) as u8;
                rem >>= 4;
            }
        }
    }
    Ok(out)
}

/// Declarative multi-step protocol transaction (handshake, firmware transfer, state dump).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionSpec {
    pub id: StrBuf,
    pub name: StrBuf,
    pub steps: Vec<TxStepSpec>,
}

/// Ordered step inside a declarative `TransactionSpec`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TxStepSpec {
    SendAndExpect {
        label: StrBuf,
        send_hex: StrBuf,
        expect_mask: Option<StrBuf>,
        timeout_ms: u64,
        retries: u8,
    },
    ChunkedTransfer {
        label: StrBuf,
        envelope: StrBuf,
        header_template_unpacked: StrBuf,
        chunk_size: usize,
        seq_lens: Option<BitLens>,
        #[serde(default, skip_serializing_if = "WireIntCodec::is_raw_bits")]
        seq_codec: WireIntCodec,
        seq_start: i64,
        seq_mod: u32,
        addr_lens: Option<BitLens>,
        #[serde(default, skip_serializing_if = "WireIntCodec::is_raw_bits")]
        addr_codec: WireIntCodec,
        addr_start: i64,
        addr_stride: i64,
        pad_byte: Option<u8>,
        ack_mask: Option<StrBuf>,
        timeout_ms: u64,
        retries: u8,
    },
    WaitReconnect {
        label: StrBuf,
        settle_ms: u64,
    },
    ExpectOnly {
        label: StrBuf,
        expect_mask: StrBuf,
        timeout_ms: u64,
    },
}

/// Concrete pre-expanded frame produced by `plan_transaction` for dry-run or execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedTxFrame {
    pub idx: usize,
    pub step_idx: usize,
    pub chunk_idx: Option<usize>,
    pub label: StrBuf,
    pub send_bytes: Vec<u8>,
    pub expect_mask: Option<StrBuf>,
    pub expected_seq: Option<u8>,
    pub timeout_ms: u64,
    pub retries: u8,
    #[serde(default)]
    pub wait_ms: u64,
}

/// Result of comparing planned transaction frames against recorded `Host -> Dev` wire frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DryRunDiff {
    pub planned_cnt: usize,
    pub recorded_cnt: usize,
    pub matched_cnt: usize,
    pub first_mismatch_idx: Option<usize>,
    pub detail: StrBuf,
}

/// Execution stepping policy for `TransactionRunner`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxRunMode {
    Step,
    Continuous,
}

/// Current state machine status of `TransactionRunner`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum TxRunnerState {
    Idle,
    WaitingAck {
        frame_idx: usize,
        sent_at_ms: u64,
        attempts: u8,
    },
    WaitingReconnect {
        frame_idx: usize,
        until_ms: u64,
    },
    PausedReady {
        next_idx: usize,
    },
    Completed,
    Aborted {
        reason: StrBuf,
        failed_idx: usize,
    },
}

/// Serializable progress snapshot for UI and bridge status reporting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxProgressSnap {
    pub tx_id: StrBuf,
    pub mode: TxRunMode,
    pub total_frames: usize,
    pub completed_frames: usize,
    pub curr_label: StrBuf,
    pub status: TxRunnerState,
}

/// Event emitted by `TransactionRunner` after inbound ACK or timeout polling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxEvt {
    None,
    SendFrame { idx: usize, bytes: Vec<u8> },
    WaitingReconnect { idx: usize, settle_ms: u64 },
    StepAcked { idx: usize },
    Completed,
    Aborted { idx: usize, reason: StrBuf },
}

/// Expands a declarative `TransactionSpec` into concrete wire frames for dry-run verification or execution.
pub fn plan_transaction(
    spec: &MidiSpec,
    tx_id: &str,
    payload: &[u8],
    host: &dyn PluginHost,
) -> Result<Vec<PlannedTxFrame>, CoreError> {
    let tx = spec
        .transactions
        .iter()
        .find(|item| item.id == tx_id)
        .ok_or_else(|| CoreError::UnknownTransaction(StrBuf::from(tx_id)))?;
    let mut planned = Vec::new();
    for (step_idx, step) in tx.steps.iter().enumerate() {
        match step {
            TxStepSpec::SendAndExpect {
                label,
                send_hex,
                expect_mask,
                timeout_ms,
                retries,
            } => {
                let send_bytes = parse_hex_bytes(send_hex)?;
                if let Some(mask_str) = expect_mask {
                    let _ = HexMask::parse(mask_str)?;
                }
                planned.push(PlannedTxFrame {
                    idx: planned.len(),
                    step_idx,
                    chunk_idx: None,
                    label: label.clone(),
                    send_bytes,
                    expect_mask: expect_mask.clone(),
                    expected_seq: None,
                    timeout_ms: *timeout_ms,
                    retries: *retries,
                    wait_ms: 0,
                });
            }
            TxStepSpec::ChunkedTransfer {
                label,
                envelope,
                header_template_unpacked,
                chunk_size,
                seq_lens,
                seq_codec,
                seq_start,
                seq_mod,
                addr_lens,
                addr_codec,
                addr_start,
                addr_stride,
                pad_byte,
                ack_mask,
                timeout_ms,
                retries,
            } => {
                if *chunk_size == 0 {
                    return Err(CoreError::MalformedPayload);
                }
                let env = spec
                    .envelopes
                    .get(envelope)
                    .ok_or_else(|| CoreError::UnknownEnvelope(envelope.clone()))?;
                let hdr_tpl = parse_hex_bytes(header_template_unpacked)?;
                if let Some(mask_str) = ack_mask {
                    let _ = HexMask::parse(mask_str)?;
                }
                let chunks: Vec<&[u8]> = if payload.is_empty() {
                    Vec::new()
                } else {
                    payload.chunks(*chunk_size).collect()
                };
                for (chunk_idx, chunk) in chunks.into_iter().enumerate() {
                    let mut hdr = hdr_tpl.clone();
                    let raw_seq = seq_start.saturating_add(chunk_idx as i64);
                    let eff_seq = if *seq_mod > 0 {
                        raw_seq.rem_euclid(i64::from(*seq_mod))
                    } else {
                        raw_seq
                    };
                    if let Some(lens) = seq_lens {
                        hdr = write_wire_int(&hdr, *lens, *seq_codec, eff_seq)?;
                    }
                    if let Some(lens) = addr_lens {
                        let addr_val =
                            addr_start.saturating_add(addr_stride.saturating_mul(chunk_idx as i64));
                        hdr = write_wire_int(&hdr, *lens, *addr_codec, addr_val)?;
                    }
                    let mut unpacked = Vec::with_capacity(hdr.len() + *chunk_size);
                    unpacked.extend_from_slice(&hdr);
                    unpacked.extend_from_slice(chunk);
                    if let Some(pad) = pad_byte
                        && chunk.len() < *chunk_size
                    {
                        unpacked.resize(hdr.len() + *chunk_size, *pad);
                    }
                    let wire = assemble_envelope(env, &unpacked, host)?;
                    planned.push(PlannedTxFrame {
                        idx: planned.len(),
                        step_idx,
                        chunk_idx: Some(chunk_idx),
                        label: format!("{label} #{chunk_idx}"),
                        send_bytes: wire,
                        expect_mask: ack_mask.clone(),
                        expected_seq: seq_lens.map(|_| (eff_seq & 0xFF) as u8),
                        timeout_ms: *timeout_ms,
                        retries: *retries,
                        wait_ms: 0,
                    });
                }
            }
            TxStepSpec::WaitReconnect { label, settle_ms } => {
                planned.push(PlannedTxFrame {
                    idx: planned.len(),
                    step_idx,
                    chunk_idx: None,
                    label: label.clone(),
                    send_bytes: Vec::new(),
                    expect_mask: None,
                    expected_seq: None,
                    timeout_ms: 0,
                    retries: 0,
                    wait_ms: (*settle_ms).max(1),
                });
            }
            TxStepSpec::ExpectOnly {
                label,
                expect_mask,
                timeout_ms,
            } => {
                let _ = HexMask::parse(expect_mask)?;
                planned.push(PlannedTxFrame {
                    idx: planned.len(),
                    step_idx,
                    chunk_idx: None,
                    label: label.clone(),
                    send_bytes: Vec::new(),
                    expect_mask: Some(expect_mask.clone()),
                    expected_seq: None,
                    timeout_ms: *timeout_ms,
                    retries: 0,
                    wait_ms: 0,
                });
            }
        }
    }
    Ok(planned)
}

/// Byte-for-byte dry-run diff comparing wire frames (skipping `WaitReconnect` barriers) against recorded `Host -> Dev` frames.
pub fn verify_dry_run(planned: &[PlannedTxFrame], recorded_host_frames: &[Vec<u8>]) -> DryRunDiff {
    let wire_planned: Vec<&PlannedTxFrame> = planned
        .iter()
        .filter(|frame| !frame.send_bytes.is_empty())
        .collect();
    let min_cnt = wire_planned.len().min(recorded_host_frames.len());
    let mut matched_cnt = 0usize;
    let mut first_mismatch_idx = None;
    for idx in 0..min_cnt {
        if wire_planned[idx].send_bytes == recorded_host_frames[idx] {
            matched_cnt += 1;
        } else if first_mismatch_idx.is_none() {
            first_mismatch_idx = Some(idx);
        }
    }
    if first_mismatch_idx.is_none() && wire_planned.len() != recorded_host_frames.len() {
        first_mismatch_idx = Some(min_cnt);
    }
    let detail = match first_mismatch_idx {
        None => format!(
            "Exact byte-for-byte match across all {} frame(s).",
            wire_planned.len()
        ),
        Some(idx) if idx < min_cnt => format!(
            "Frame #{idx} differs (planned {}B vs recorded {}B).",
            wire_planned[idx].send_bytes.len(),
            recorded_host_frames[idx].len()
        ),
        Some(idx) => format!(
            "Frame count differs at #{idx} (planned {} vs recorded {}).",
            wire_planned.len(),
            recorded_host_frames.len()
        ),
    };
    DryRunDiff {
        planned_cnt: wire_planned.len(),
        recorded_cnt: recorded_host_frames.len(),
        matched_cnt,
        first_mismatch_idx,
        detail,
    }
}

/// Safe `#![no_std]` transaction runner supporting Step-by-Step and Continuous modes with ACK timeout breaker.
#[derive(Debug, Clone)]
pub struct TransactionRunner {
    tx_id: StrBuf,
    planned: Vec<PlannedTxFrame>,
    mode: TxRunMode,
    state: TxRunnerState,
    completed_frames: usize,
}

impl TransactionRunner {
    /// Creates a new transaction runner initialized in `PausedReady` (or `Completed` if empty).
    pub fn new(tx_id: StrBuf, planned: Vec<PlannedTxFrame>, mode: TxRunMode) -> Self {
        let state = if planned.is_empty() {
            TxRunnerState::Completed
        } else {
            TxRunnerState::PausedReady { next_idx: 0 }
        };
        Self {
            tx_id,
            planned,
            mode,
            state,
            completed_frames: 0,
        }
    }

    /// Returns a serializable progress snapshot.
    pub fn snapshot(&self) -> TxProgressSnap {
        let curr_label = match &self.state {
            TxRunnerState::WaitingAck { frame_idx, .. }
            | TxRunnerState::WaitingReconnect { frame_idx, .. } => self
                .planned
                .get(*frame_idx)
                .map(|f| f.label.clone())
                .unwrap_or_default(),
            TxRunnerState::PausedReady { next_idx } => self
                .planned
                .get(*next_idx)
                .map(|f| f.label.clone())
                .unwrap_or_default(),
            _ => StrBuf::new(),
        };
        TxProgressSnap {
            tx_id: self.tx_id.clone(),
            mode: self.mode,
            total_frames: self.planned.len(),
            completed_frames: self.completed_frames,
            curr_label,
            status: self.state.clone(),
        }
    }

    /// Dispatches the next pending frame (used to start Continuous mode or step once in Step mode).
    pub fn advance_step(&mut self, now_ms: u64) -> TxEvt {
        let next_idx = match self.state {
            TxRunnerState::PausedReady { next_idx } => next_idx,
            TxRunnerState::WaitingReconnect { frame_idx, .. } => {
                self.completed_frames = frame_idx + 1;
                if frame_idx + 1 >= self.planned.len() {
                    self.state = TxRunnerState::Completed;
                    return TxEvt::Completed;
                }
                frame_idx + 1
            }
            _ => return TxEvt::None,
        };
        self.dispatch_idx(next_idx, now_ms, 0)
    }

    /// Feeds an inbound `Dev -> Host` wire frame; validates ACK mask and advances or trips breaker.
    pub fn on_inbound(&mut self, frame: &[u8], now_ms: u64) -> TxEvt {
        let frame_idx = match self.state {
            TxRunnerState::WaitingAck { frame_idx, .. } => frame_idx,
            _ => return TxEvt::None,
        };
        let Some(plan) = self.planned.get(frame_idx) else {
            return TxEvt::None;
        };
        let Some(mask_str) = &plan.expect_mask else {
            return TxEvt::None;
        };
        let Ok(mask) = HexMask::parse(mask_str) else {
            return self.trip_breaker(frame_idx, StrBuf::from("invalid expect_mask syntax"));
        };
        let Some(caps) = mask.matches(frame) else {
            return TxEvt::None;
        };
        if let Some(exp_seq) = plan.expected_seq
            && let Some(actual_seq) = caps.chunk_seq.or(caps.seq_u7)
            && actual_seq != exp_seq
        {
            return self.trip_breaker(
                frame_idx,
                format!("ACK seq mismatch: expected {exp_seq}, got {actual_seq}"),
            );
        }

        self.completed_frames = frame_idx + 1;
        let next_idx = frame_idx + 1;
        if next_idx >= self.planned.len() {
            self.state = TxRunnerState::Completed;
            return TxEvt::Completed;
        }
        match self.mode {
            TxRunMode::Step => {
                self.state = TxRunnerState::PausedReady { next_idx };
                TxEvt::StepAcked { idx: frame_idx }
            }
            TxRunMode::Continuous => self.dispatch_idx(next_idx, now_ms, 0),
        }
    }

    /// Polls ACK timeout or `WaitReconnect` settle timer; trips breaker if ACK retries exhaust.
    pub fn poll_timeout(&mut self, now_ms: u64) -> TxEvt {
        match self.state {
            TxRunnerState::WaitingReconnect {
                frame_idx,
                until_ms,
            } => {
                if now_ms < until_ms {
                    return TxEvt::None;
                }
                self.completed_frames = frame_idx + 1;
                let next_idx = frame_idx + 1;
                if next_idx >= self.planned.len() {
                    self.state = TxRunnerState::Completed;
                    return TxEvt::Completed;
                }
                match self.mode {
                    TxRunMode::Step => {
                        self.state = TxRunnerState::PausedReady { next_idx };
                        TxEvt::StepAcked { idx: frame_idx }
                    }
                    TxRunMode::Continuous => self.dispatch_idx(next_idx, now_ms, 0),
                }
            }
            TxRunnerState::WaitingAck {
                frame_idx,
                sent_at_ms,
                attempts,
            } => {
                let Some(plan) = self.planned.get(frame_idx) else {
                    return TxEvt::None;
                };
                let timeout_ms = plan.timeout_ms.max(1);
                if now_ms.saturating_sub(sent_at_ms) < timeout_ms {
                    return TxEvt::None;
                }
                if attempts < plan.retries {
                    return self.dispatch_idx(frame_idx, now_ms, attempts + 1);
                }
                self.trip_breaker(
                    frame_idx,
                    format!(
                        "ACK timeout after {}ms ({} attempt(s)) on {}",
                        timeout_ms,
                        attempts + 1,
                        plan.label
                    ),
                )
            }
            _ => TxEvt::None,
        }
    }

    /// Immediately aborts execution and prevents any further frames from being sent.
    pub fn abort(&mut self, reason: &str) -> TxEvt {
        let idx = match self.state {
            TxRunnerState::WaitingAck { frame_idx, .. }
            | TxRunnerState::WaitingReconnect { frame_idx, .. } => frame_idx,
            TxRunnerState::PausedReady { next_idx } => next_idx,
            _ => self.completed_frames,
        };
        self.trip_breaker(idx, StrBuf::from(reason))
    }

    fn dispatch_idx(&mut self, idx: usize, now_ms: u64, attempts: u8) -> TxEvt {
        let Some(plan) = self.planned.get(idx) else {
            self.state = TxRunnerState::Completed;
            return TxEvt::Completed;
        };
        if plan.wait_ms > 0 && plan.send_bytes.is_empty() {
            self.state = TxRunnerState::WaitingReconnect {
                frame_idx: idx,
                until_ms: now_ms.saturating_add(plan.wait_ms),
            };
            return TxEvt::WaitingReconnect {
                idx,
                settle_ms: plan.wait_ms,
            };
        }
        let bytes = plan.send_bytes.clone();
        if plan.expect_mask.is_some() {
            self.state = TxRunnerState::WaitingAck {
                frame_idx: idx,
                sent_at_ms: now_ms,
                attempts,
            };
        } else {
            self.completed_frames = idx + 1;
            let next_idx = idx + 1;
            if next_idx >= self.planned.len() {
                self.state = TxRunnerState::Completed;
            } else {
                self.state = TxRunnerState::PausedReady { next_idx };
            }
        }
        TxEvt::SendFrame { idx, bytes }
    }

    fn trip_breaker(&mut self, failed_idx: usize, reason: StrBuf) -> TxEvt {
        self.state = TxRunnerState::Aborted {
            reason: reason.clone(),
            failed_idx,
        };
        TxEvt::Aborted {
            idx: failed_idx,
            reason,
        }
    }
}
