use alloc::string::String as StrBuf;
use alloc::vec;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::algebra::{FrameSpan, resolve_span};
use crate::error::CoreError;

/// Unified frame representation produced by Layer 1 framing normalization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogicalFrame {
    SysEx(Vec<u8>),
    Cc7 {
        ch: u8,
        cc: u8,
        val: u8,
    },
    Cc14 {
        ch: u8,
        msb_cc: u8,
        val: u16,
    },
    Nrpn {
        ch: u8,
        addr: u16,
        val: u16,
        is_14bit: bool,
    },
    Pc {
        ch: u8,
        prog: u8,
    },
}

/// Declarative multi-chunk SysEx reassembly rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkRule {
    pub prefix: Vec<u8>,
    pub seq_offset: usize,
    pub eof_mask: Option<(usize, u8)>,
    pub total_chunks: Option<u8>,
    pub payload_span: FrameSpan,
}

/// Configuration for `MidiStreamParser`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParserCfg {
    /// Bitmask for CC 0..=31 treated as 14-bit MSB/LSB pairs.
    pub cc14_msb_mask: u32,
    pub enable_nrpn: bool,
    pub nrpn_14bit: bool,
    pub chunk_rules: Vec<ChunkRule>,
}

/// Hex byte pattern supporting `??` wildcards and `$seq_u7` / `$chunk_seq` tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HexMask {
    tokens: Vec<MaskToken>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MaskToken {
    Literal(u8),
    Wildcard,
    SeqU7,
    ChunkSeq,
}

/// Result of matching a `HexMask` against a concrete byte slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MaskCaptures {
    pub seq_u7: Option<u8>,
    pub chunk_seq: Option<u8>,
}

/// Step in a declarative `on_connect` handshake sequence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnConnectStep {
    pub send_template: StrBuf,
    pub expect_reply_mask: Option<StrBuf>,
}

/// Declarative auto-ACK rule for Stop-and-Wait chunked transfers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoAckSpec {
    pub match_mask: StrBuf,
    pub reply_template: StrBuf,
}

/// Declarative session specification loaded from `.midispec.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSpec {
    pub on_connect: Vec<OnConnectStep>,
    pub heartbeat_interval_ms: Option<u64>,
    pub heartbeat_template: Option<StrBuf>,
    pub auto_acks: Vec<AutoAckSpec>,
}

/// Stateful session helper for handshake, periodic heartbeat, and auto-ACK frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionFsm {
    connect_steps: Vec<CompiledConnectStep>,
    connect_idx: usize,
    awaiting_reply: bool,
    heartbeat_interval_ms: Option<u64>,
    heartbeat_tpl: Option<HexMask>,
    last_heartbeat_ms: Option<u64>,
    seq_u7: u8,
    auto_acks: Vec<CompiledAck>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CompiledConnectStep {
    send_tpl: HexMask,
    expect_mask: Option<HexMask>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CompiledAck {
    match_mask: HexMask,
    reply_tpl: HexMask,
}

impl HexMask {
    /// Parses a whitespace-delimited hex mask/template string.
    pub fn parse(input: &str) -> Result<Self, CoreError> {
        let mut tokens = Vec::new();
        for tok in input.split_whitespace() {
            let parsed = match tok {
                "??" => MaskToken::Wildcard,
                "$seq_u7" => MaskToken::SeqU7,
                "$seq" | "$chunk_seq" => MaskToken::ChunkSeq,
                hex => {
                    if hex.len() != 2 {
                        return Err(CoreError::MalformedPayload);
                    }
                    let byte =
                        u8::from_str_radix(hex, 16).map_err(|_| CoreError::MalformedPayload)?;
                    MaskToken::Literal(byte)
                }
            };
            tokens.push(parsed);
        }
        if tokens.is_empty() {
            return Err(CoreError::MalformedPayload);
        }
        Ok(Self { tokens })
    }

    /// Checks whether `bytes` matches this mask and returns any captured variables.
    pub fn matches(&self, bytes: &[u8]) -> Option<MaskCaptures> {
        if bytes.len() != self.tokens.len() {
            return None;
        }
        let mut captures = MaskCaptures::default();
        for (&tok, &byte) in self.tokens.iter().zip(bytes.iter()) {
            match tok {
                MaskToken::Literal(expected) => {
                    if byte != expected {
                        return None;
                    }
                }
                MaskToken::Wildcard => {}
                MaskToken::SeqU7 => captures.seq_u7 = Some(byte & 0x7F),
                MaskToken::ChunkSeq => captures.chunk_seq = Some(byte & 0x7F),
            }
        }
        Some(captures)
    }

    /// Renders a template into concrete bytes using the supplied captures.
    pub fn render(&self, captures: MaskCaptures) -> Result<Vec<u8>, CoreError> {
        let mut out = Vec::with_capacity(self.tokens.len());
        for &tok in &self.tokens {
            let byte = match tok {
                MaskToken::Literal(val) => val,
                MaskToken::Wildcard => return Err(CoreError::MalformedPayload),
                MaskToken::SeqU7 => captures.seq_u7.ok_or(CoreError::MalformedPayload)? & 0x7F,
                MaskToken::ChunkSeq => {
                    captures.chunk_seq.ok_or(CoreError::MalformedPayload)? & 0x7F
                }
            };
            out.push(byte);
        }
        Ok(out)
    }
}

/// Encodes a `LogicalFrame` back into raw wire MIDI bytes symmetrically.
pub fn encode_logical_frame(frame: &LogicalFrame) -> Vec<u8> {
    match frame {
        LogicalFrame::SysEx(bytes) => bytes.clone(),
        LogicalFrame::Cc7 { ch, cc, val } => vec![0xB0 | (ch & 0x0F), cc & 0x7F, val & 0x7F],
        LogicalFrame::Cc14 { ch, msb_cc, val } => {
            let status = 0xB0 | (ch & 0x0F);
            let msb = msb_cc & 0x1F;
            vec![
                status,
                msb,
                ((val >> 7) & 0x7F) as u8,
                status,
                msb + 32,
                (val & 0x7F) as u8,
            ]
        }
        LogicalFrame::Nrpn {
            ch,
            addr,
            val,
            is_14bit,
        } => {
            let status = 0xB0 | (ch & 0x0F);
            let mut out = vec![
                status,
                99,
                ((addr >> 7) & 0x7F) as u8,
                status,
                98,
                (addr & 0x7F) as u8,
            ];
            if *is_14bit {
                out.extend_from_slice(&[
                    status,
                    6,
                    ((val >> 7) & 0x7F) as u8,
                    status,
                    38,
                    (val & 0x7F) as u8,
                ]);
            } else {
                out.extend_from_slice(&[status, 6, (val & 0x7F) as u8]);
            }
            out
        }
        LogicalFrame::Pc { ch, prog } => vec![0xC0 | (ch & 0x0F), prog & 0x7F],
    }
}

/// Parses a whitespace-delimited list of hex bytes into a `Vec<u8>`.
pub fn parse_hex_bytes(input: &str) -> Result<Vec<u8>, CoreError> {
    let mut out = Vec::new();
    for tok in input.split_whitespace() {
        if tok.len() != 2 {
            return Err(CoreError::MalformedPayload);
        }
        let byte = u8::from_str_radix(tok, 16).map_err(|_| CoreError::MalformedPayload)?;
        out.push(byte);
    }
    Ok(out)
}

/// Formats bytes as uppercase space-delimited hex pairs.
pub fn format_hex_bytes(bytes: &[u8]) -> StrBuf {
    let mut out = StrBuf::with_capacity(bytes.len() * 3);
    for (idx, &byte) in bytes.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let hi = hex_nibble(byte >> 4);
        let lo = hex_nibble(byte & 0x0F);
        out.push(hi);
        out.push(lo);
    }
    out
}

fn hex_nibble(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'A' + (nibble - 10)) as char,
        _ => '0',
    }
}

impl SessionFsm {
    /// Compiles a declarative `SessionSpec` into an executable `SessionFsm`.
    pub fn from_spec(spec: &SessionSpec) -> Result<Self, CoreError> {
        let mut connect_steps = Vec::with_capacity(spec.on_connect.len());
        for step in &spec.on_connect {
            let send_tpl = HexMask::parse(&step.send_template)?;
            let expect_mask = match &step.expect_reply_mask {
                Some(mask_str) => Some(HexMask::parse(mask_str)?),
                None => None,
            };
            connect_steps.push(CompiledConnectStep {
                send_tpl,
                expect_mask,
            });
        }
        let heartbeat_tpl = match &spec.heartbeat_template {
            Some(tpl) => Some(HexMask::parse(tpl)?),
            None => None,
        };
        let mut auto_acks = Vec::with_capacity(spec.auto_acks.len());
        for ack in &spec.auto_acks {
            auto_acks.push(CompiledAck {
                match_mask: HexMask::parse(&ack.match_mask)?,
                reply_tpl: HexMask::parse(&ack.reply_template)?,
            });
        }
        Ok(Self {
            connect_steps,
            connect_idx: 0,
            awaiting_reply: false,
            heartbeat_interval_ms: spec.heartbeat_interval_ms,
            heartbeat_tpl,
            last_heartbeat_ms: None,
            seq_u7: 0,
            auto_acks,
        })
    }

    /// Emits the next `on_connect` frame if ready and not blocked waiting for a reply.
    pub fn next_connect_frame(&mut self) -> Result<Option<Vec<u8>>, CoreError> {
        if self.awaiting_reply || self.connect_idx >= self.connect_steps.len() {
            return Ok(None);
        }
        let step = &self.connect_steps[self.connect_idx];
        let captures = MaskCaptures {
            seq_u7: Some(self.seq_u7),
            chunk_seq: None,
        };
        let frame = step.send_tpl.render(captures)?;
        self.seq_u7 = (self.seq_u7 + 1) & 0x7F;
        if step.expect_mask.is_some() {
            self.awaiting_reply = true;
        } else {
            self.connect_idx += 1;
        }
        Ok(Some(frame))
    }

    /// Returns `true` when every `on_connect` step has completed.
    pub fn is_connected(&self) -> bool {
        self.connect_idx >= self.connect_steps.len() && !self.awaiting_reply
    }

    /// Processes an inbound frame, advancing handshake state and returning any auto-ACK frame.
    pub fn on_inbound(&mut self, bytes: &[u8]) -> Result<Option<Vec<u8>>, CoreError> {
        if self.awaiting_reply
            && let Some(step) = self.connect_steps.get(self.connect_idx)
            && let Some(mask) = &step.expect_mask
            && mask.matches(bytes).is_some()
        {
            self.awaiting_reply = false;
            self.connect_idx += 1;
        }
        for ack in &self.auto_acks {
            if let Some(mut captures) = ack.match_mask.matches(bytes) {
                if captures.seq_u7.is_none() {
                    captures.seq_u7 = Some(self.seq_u7);
                    self.seq_u7 = (self.seq_u7 + 1) & 0x7F;
                }
                return Ok(Some(ack.reply_tpl.render(captures)?));
            }
        }
        Ok(None)
    }

    /// Emits a periodic heartbeat frame if `now_ms` crosses the configured interval.
    pub fn poll_heartbeat(&mut self, now_ms: u64) -> Result<Option<Vec<u8>>, CoreError> {
        let (Some(interval), Some(tpl)) = (self.heartbeat_interval_ms, &self.heartbeat_tpl) else {
            return Ok(None);
        };
        let due = match self.last_heartbeat_ms {
            None => true,
            Some(prev_ms) => now_ms.saturating_sub(prev_ms) >= interval,
        };
        if !due {
            return Ok(None);
        }
        self.last_heartbeat_ms = Some(now_ms);
        let captures = MaskCaptures {
            seq_u7: Some(self.seq_u7),
            chunk_seq: None,
        };
        self.seq_u7 = (self.seq_u7 + 1) & 0x7F;
        Ok(Some(tpl.render(captures)?))
    }
}

/// Streaming MIDI parser normalizing SysEx, multi-chunk SysEx, CC7/CC14, NRPN, and PC.
#[derive(Debug, Clone)]
pub struct MidiStreamParser {
    cfg: ParserCfg,
    running_status: u8,
    data_buf: Vec<u8>,
    in_sysex: bool,
    sysex_buf: Vec<u8>,
    cc14_msb: [[Option<u8>; 32]; 16],
    nrpn_msb: [Option<u8>; 16],
    nrpn_lsb: [Option<u8>; 16],
    nrpn_val_msb: [Option<u8>; 16],
    chunk_bufs: Vec<ChunkState>,
}

#[derive(Debug, Clone)]
struct ChunkState {
    acc: Vec<u8>,
    next_seq: u8,
    prefix: Vec<u8>,
}

impl MidiStreamParser {
    /// Creates a new stream parser with explicit configuration.
    pub fn new(cfg: ParserCfg) -> Self {
        let chunk_bufs = cfg
            .chunk_rules
            .iter()
            .map(|_| ChunkState {
                acc: Vec::new(),
                next_seq: 0,
                prefix: Vec::new(),
            })
            .collect();
        Self {
            cfg,
            running_status: 0,
            data_buf: Vec::with_capacity(2),
            in_sysex: false,
            sysex_buf: Vec::new(),
            cc14_msb: [[None; 32]; 16],
            nrpn_msb: [None; 16],
            nrpn_lsb: [None; 16],
            nrpn_val_msb: [None; 16],
            chunk_bufs,
        }
    }

    /// Feeds raw MIDI bytes and returns all completed `LogicalFrame`s.
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<LogicalFrame> {
        let mut out = Vec::new();
        for &byte in bytes {
            self.feed_byte(byte, &mut out);
        }
        out
    }

    fn feed_byte(&mut self, byte: u8, out: &mut Vec<LogicalFrame>) {
        // Real-time bytes (0xF8..=0xFF) must not interrupt SysEx or running status.
        if byte >= 0xF8 {
            return;
        }
        if byte == 0xF0 {
            self.in_sysex = true;
            self.sysex_buf.clear();
            self.sysex_buf.push(0xF0);
            self.data_buf.clear();
            return;
        }
        if byte == 0xF7 {
            if self.in_sysex {
                self.in_sysex = false;
                self.sysex_buf.push(0xF7);
                let frame = core::mem::take(&mut self.sysex_buf);
                self.emit_sysex(frame, out);
            }
            return;
        }
        if self.in_sysex {
            if byte < 0x80 {
                self.sysex_buf.push(byte);
            } else {
                // Non-realtime status byte aborts malformed SysEx cleanly.
                self.in_sysex = false;
                self.sysex_buf.clear();
                self.running_status = byte;
                self.data_buf.clear();
            }
            return;
        }
        if byte >= 0x80 {
            if byte >= 0xF0 {
                self.running_status = 0;
            } else {
                self.running_status = byte;
            }
            self.data_buf.clear();
            return;
        }
        self.feed_data_byte(byte, out);
    }

    fn feed_data_byte(&mut self, byte: u8, out: &mut Vec<LogicalFrame>) {
        let msg_type = self.running_status & 0xF0;
        let ch = self.running_status & 0x0F;
        match msg_type {
            0xB0 => {
                self.data_buf.push(byte);
                if self.data_buf.len() == 2 {
                    let cc = self.data_buf[0];
                    let val = self.data_buf[1];
                    self.data_buf.clear();
                    self.handle_cc(ch, cc, val, out);
                }
            }
            0xC0 => {
                out.push(LogicalFrame::Pc { ch, prog: byte });
            }
            0x80 | 0x90 | 0xA0 | 0xE0 => {
                self.data_buf.push(byte);
                if self.data_buf.len() == 2 {
                    self.data_buf.clear();
                }
            }
            _ => {}
        }
    }

    fn handle_cc(&mut self, ch: u8, cc: u8, val: u8, out: &mut Vec<LogicalFrame>) {
        let ch_idx = usize::from(ch);
        if self.cfg.enable_nrpn && self.handle_nrpn_cc(ch_idx, ch, cc, val, out) {
            return;
        }
        if cc < 32 && (self.cfg.cc14_msb_mask & (1u32 << cc)) != 0 {
            self.cc14_msb[ch_idx][usize::from(cc)] = Some(val);
            return;
        }
        if (32..64).contains(&cc) {
            let msb_cc = cc - 32;
            if (self.cfg.cc14_msb_mask & (1u32 << msb_cc)) != 0
                && let Some(msb) = self.cc14_msb[ch_idx][usize::from(msb_cc)]
            {
                let combined = (u16::from(msb) << 7) | u16::from(val);
                out.push(LogicalFrame::Cc14 {
                    ch,
                    msb_cc,
                    val: combined,
                });
                return;
            }
        }
        out.push(LogicalFrame::Cc7 { ch, cc, val });
    }

    fn handle_nrpn_cc(
        &mut self,
        ch_idx: usize,
        ch: u8,
        cc: u8,
        val: u8,
        out: &mut Vec<LogicalFrame>,
    ) -> bool {
        match cc {
            99 => {
                self.nrpn_msb[ch_idx] = Some(val);
                true
            }
            98 => {
                self.nrpn_lsb[ch_idx] = Some(val);
                true
            }
            6 => {
                if self.cfg.nrpn_14bit {
                    self.nrpn_val_msb[ch_idx] = Some(val);
                } else if let (Some(addr_hi), Some(addr_lo)) =
                    (self.nrpn_msb[ch_idx], self.nrpn_lsb[ch_idx])
                {
                    let addr = (u16::from(addr_hi) << 7) | u16::from(addr_lo);
                    out.push(LogicalFrame::Nrpn {
                        ch,
                        addr,
                        val: u16::from(val),
                        is_14bit: false,
                    });
                }
                true
            }
            38 => {
                if self.cfg.nrpn_14bit
                    && let (Some(addr_hi), Some(addr_lo), Some(val_hi)) = (
                        self.nrpn_msb[ch_idx],
                        self.nrpn_lsb[ch_idx],
                        self.nrpn_val_msb[ch_idx],
                    )
                {
                    let addr = (u16::from(addr_hi) << 7) | u16::from(addr_lo);
                    let combined = (u16::from(val_hi) << 7) | u16::from(val);
                    out.push(LogicalFrame::Nrpn {
                        ch,
                        addr,
                        val: combined,
                        is_14bit: true,
                    });
                }
                true
            }
            _ => false,
        }
    }

    fn emit_sysex(&mut self, frame: Vec<u8>, out: &mut Vec<LogicalFrame>) {
        for rule_idx in 0..self.cfg.chunk_rules.len() {
            let rule = &self.cfg.chunk_rules[rule_idx];
            if !frame.starts_with(&rule.prefix) || frame.len() <= rule.seq_offset {
                continue;
            }
            let seq = frame[rule.seq_offset];
            let Ok(span) = resolve_span(frame.len(), rule.payload_span) else {
                continue;
            };
            let state = &mut self.chunk_bufs[rule_idx];
            if seq == 0 {
                state.acc.clear();
                state.prefix = rule.prefix.clone();
                state.next_seq = 0;
            }
            if seq != state.next_seq {
                state.acc.clear();
                state.next_seq = 0;
                return;
            }
            state.acc.extend_from_slice(&frame[span]);
            state.next_seq = seq.wrapping_add(1);
            let is_eof_flag = rule
                .eof_mask
                .is_some_and(|(off, mask)| frame.get(off).is_some_and(|&byte| (byte & mask) != 0));
            let is_total = rule.total_chunks.is_some_and(|tot| state.next_seq >= tot);
            if is_eof_flag || is_total {
                let mut assembled = vec![];
                assembled.extend_from_slice(&state.prefix);
                assembled.extend_from_slice(&state.acc);
                assembled.push(0xF7);
                state.acc.clear();
                state.next_seq = 0;
                out.push(LogicalFrame::SysEx(assembled));
            }
            return;
        }
        out.push(LogicalFrame::SysEx(frame));
    }
}
