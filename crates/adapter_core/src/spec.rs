use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String as StrBuf;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use toml::{from_str as toml_from_str, to_string as toml_to_str};

use crate::algebra::{
    IntegrityDomain, IntegritySpec, decode_integrity_bytes, encode_integrity_bytes, eval_integrity,
    resolve_span,
};
use crate::error::CoreError;
use crate::framing::{LogicalFrame, SessionSpec, parse_hex_bytes};
use crate::lens::{BitLens, ScaleSpec, read_bits, write_bits};
use crate::transaction::TransactionSpec;
use crate::transform::{PluginHost, StreamTransform, pack_chain, unpack_chain};

/// Top-level declarative device protocol specification (`.midispec.toml`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MidiSpec {
    pub schema_version: u32,
    #[serde(rename = "device")]
    pub dev: DevMeta,
    pub session: Option<SessionSpec>,
    pub envelopes: BTreeMap<StrBuf, EnvelopeSpec>,
    #[serde(default)]
    pub parameters: Vec<ParamSpec>,
    #[serde(default)]
    pub transactions: Vec<TransactionSpec>,
}

/// Device metadata section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevMeta {
    pub id: StrBuf,
    pub name: StrBuf,
    pub identity_reply_mask: Option<StrBuf>,
    pub min_frame_interval_ms: u64,
}

/// Declarative multi-chunk SysEx envelope framing metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkingSpec {
    pub seq_offset: usize,
    pub eof_mask: Option<(usize, u8)>,
    pub total_chunks: Option<u8>,
}

/// Envelope framing, integrity, and transform pipeline descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvelopeSpec {
    pub prefix: StrBuf,
    pub suffix: StrBuf,
    pub request_frame: Option<StrBuf>,
    pub payload_span: crate::algebra::FrameSpan,
    pub integrity: Option<IntegritySpec>,
    pub transforms: Vec<StreamTransform>,
    pub chunking: Option<ChunkingSpec>,
}

/// SysEx write and/or snapshot binding for a parameter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysExBinding {
    pub write_envelope: Option<StrBuf>,
    pub write_template_unpacked: Option<StrBuf>,
    pub write_lens: Option<BitLens>,
    pub snapshot_envelope: Option<StrBuf>,
    pub snapshot_lens: Option<BitLens>,
}

/// Protocol binding describing how a parameter maps onto wire MIDI frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ParamBinding {
    SysEx(SysExBinding),
    Cc7 { ch: u8, cc: u8 },
    Cc14 { ch: u8, msb_cc: u8 },
    Nrpn { ch: u8, addr: u16, is_14bit: bool },
    Pc { ch: u8 },
}

/// Single normalized parameter definition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParamSpec {
    pub id: StrBuf,
    pub label: StrBuf,
    pub group: StrBuf,
    pub scale: ScaleSpec,
    pub binding: ParamBinding,
}

impl MidiSpec {
    /// Parses a `.midispec.toml` document strictly.
    pub fn from_toml(toml_str: &str) -> Result<Self, CoreError> {
        toml_from_str(toml_str).map_err(|err| CoreError::SpecParseErr(format!("{err}")))
    }

    /// Serializes this specification back to canonical `.midispec.toml` format.
    pub fn to_toml(&self) -> Result<StrBuf, CoreError> {
        toml_to_str(self).map_err(|err| CoreError::SpecParseErr(format!("{err}")))
    }

    /// Looks up a parameter definition by identifier.
    pub fn find_param(&self, param_id: &str) -> Result<&ParamSpec, CoreError> {
        self.parameters
            .iter()
            .find(|param| param.id == param_id)
            .ok_or_else(|| CoreError::UnknownParam(StrBuf::from(param_id)))
    }

    /// Encodes a parameter write into a normalized `LogicalFrame`.
    pub fn encode_param_frame(
        &self,
        param_id: &str,
        raw_val: i64,
        host: &dyn PluginHost,
    ) -> Result<LogicalFrame, CoreError> {
        let param = self.find_param(param_id)?;
        match &param.binding {
            ParamBinding::SysEx(sysex) => {
                let bytes = self.encode_sysex_param(sysex, raw_val, host)?;
                Ok(LogicalFrame::SysEx(bytes))
            }
            ParamBinding::Cc7 { ch, cc } => Ok(LogicalFrame::Cc7 {
                ch: *ch,
                cc: *cc,
                val: (raw_val & 0x7F) as u8,
            }),
            ParamBinding::Cc14 { ch, msb_cc } => Ok(LogicalFrame::Cc14 {
                ch: *ch,
                msb_cc: *msb_cc,
                val: (raw_val & 0x3FFF) as u16,
            }),
            ParamBinding::Nrpn { ch, addr, is_14bit } => {
                let mask = if *is_14bit { 0x3FFF } else { 0x7F };
                Ok(LogicalFrame::Nrpn {
                    ch: *ch,
                    addr: *addr,
                    val: (raw_val & mask) as u16,
                    is_14bit: *is_14bit,
                })
            }
            ParamBinding::Pc { ch } => Ok(LogicalFrame::Pc {
                ch: *ch,
                prog: (raw_val & 0x7F) as u8,
            }),
        }
    }

    /// Encodes a SysEx parameter write frame directly to wire bytes.
    pub fn encode_param_write(
        &self,
        param_id: &str,
        raw_val: i64,
        host: &dyn PluginHost,
    ) -> Result<Vec<u8>, CoreError> {
        let param = self.find_param(param_id)?;
        match &param.binding {
            ParamBinding::SysEx(sysex) => self.encode_sysex_param(sysex, raw_val, host),
            _ => Err(CoreError::UnknownEnvelope(StrBuf::from(param_id))),
        }
    }

    fn encode_sysex_param(
        &self,
        sysex: &SysExBinding,
        raw_val: i64,
        host: &dyn PluginHost,
    ) -> Result<Vec<u8>, CoreError> {
        let env_name = sysex
            .write_envelope
            .as_deref()
            .ok_or_else(|| CoreError::UnknownEnvelope(StrBuf::from("<missing>")))?;
        let env = self
            .envelopes
            .get(env_name)
            .ok_or_else(|| CoreError::UnknownEnvelope(StrBuf::from(env_name)))?;
        let tpl_str = sysex
            .write_template_unpacked
            .as_deref()
            .ok_or(CoreError::MalformedPayload)?;
        let lens = sysex.write_lens.ok_or(CoreError::BitSliceOutOfBounds)?;
        let tpl = parse_hex_bytes(tpl_str)?;
        let unpacked = write_bits(&tpl, lens, raw_val)?;
        assemble_envelope(env, &unpacked, host)
    }

    /// Performs non-destructive bit-level RMW on an existing snapshot SysEx frame.
    pub fn patch_dump_rmw(
        &self,
        env_name: &str,
        wire_frame: &[u8],
        updates: &[(&str, i64)],
        host: &dyn PluginHost,
    ) -> Result<Vec<u8>, CoreError> {
        let env = self
            .envelopes
            .get(env_name)
            .ok_or_else(|| CoreError::UnknownEnvelope(StrBuf::from(env_name)))?;
        let mut unpacked = verify_and_unpack(env, wire_frame, host)?;
        for &(param_id, raw_val) in updates {
            let param = self.find_param(param_id)?;
            let ParamBinding::SysEx(sysex) = &param.binding else {
                return Err(CoreError::UnknownParam(StrBuf::from(param_id)));
            };
            if sysex.snapshot_envelope.as_deref() != Some(env_name) {
                return Err(CoreError::UnknownEnvelope(StrBuf::from(env_name)));
            }
            let lens = sysex.snapshot_lens.ok_or(CoreError::BitSliceOutOfBounds)?;
            unpacked = write_bits(&unpacked, lens, raw_val)?;
        }
        assemble_envelope(env, &unpacked, host)
    }

    /// Decodes an inbound `LogicalFrame` into matching `(param_id, raw_val)` pairs.
    pub fn decode_inbound(
        &self,
        frame: &LogicalFrame,
        host: &dyn PluginHost,
    ) -> Result<Vec<(StrBuf, i64)>, CoreError> {
        match frame {
            LogicalFrame::SysEx(bytes) => self.decode_sysex_inbound(bytes, host),
            LogicalFrame::Cc7 { ch, cc, val } => Ok(self
                .parameters
                .iter()
                .filter(|param| {
                    matches!(param.binding, ParamBinding::Cc7 { ch: pch, cc: pcc } if pch == *ch && pcc == *cc)
                })
                .map(|param| (param.id.clone(), i64::from(*val)))
                .collect()),
            LogicalFrame::Cc14 { ch, msb_cc, val } => Ok(self
                .parameters
                .iter()
                .filter(|param| {
                    matches!(param.binding, ParamBinding::Cc14 { ch: pch, msb_cc: pm } if pch == *ch && pm == *msb_cc)
                })
                .map(|param| (param.id.clone(), i64::from(*val)))
                .collect()),
            LogicalFrame::Nrpn {
                ch,
                addr,
                val,
                is_14bit,
            } => Ok(self
                .parameters
                .iter()
                .filter(|param| {
                    matches!(
                        param.binding,
                        ParamBinding::Nrpn {
                            ch: pch,
                            addr: paddr,
                            is_14bit: p14,
                        } if pch == *ch && paddr == *addr && p14 == *is_14bit
                    )
                })
                .map(|param| (param.id.clone(), i64::from(*val)))
                .collect()),
            LogicalFrame::Pc { ch, prog } => Ok(self
                .parameters
                .iter()
                .filter(|param| {
                    matches!(param.binding, ParamBinding::Pc { ch: pch } if pch == *ch)
                })
                .map(|param| (param.id.clone(), i64::from(*prog)))
                .collect()),
        }
    }

    fn decode_sysex_inbound(
        &self,
        wire: &[u8],
        host: &dyn PluginHost,
    ) -> Result<Vec<(StrBuf, i64)>, CoreError> {
        let mut results = Vec::new();
        for (env_name, env) in &self.envelopes {
            let prefix = parse_hex_bytes(&env.prefix)?;
            let suffix = parse_hex_bytes(&env.suffix)?;
            if !wire.starts_with(&prefix) || !wire.ends_with(&suffix) {
                continue;
            }
            let unpacked = verify_and_unpack(env, wire, host)?;
            for param in &self.parameters {
                let ParamBinding::SysEx(sysex) = &param.binding else {
                    continue;
                };
                if sysex.snapshot_envelope.as_deref() == Some(env_name.as_str())
                    && let Some(lens) = sysex.snapshot_lens
                {
                    results.push((param.id.clone(), read_bits(&unpacked, lens)?));
                    continue;
                }
                if sysex.write_envelope.as_deref() == Some(env_name.as_str())
                    && let (Some(tpl_str), Some(lens)) =
                        (&sysex.write_template_unpacked, sysex.write_lens)
                {
                    let tpl = parse_hex_bytes(tpl_str)?;
                    if matches_fixed_bits(&unpacked, &tpl, lens)? {
                        results.push((param.id.clone(), read_bits(&unpacked, lens)?));
                    }
                }
            }
            if !results.is_empty() {
                return Ok(results);
            }
        }
        Ok(results)
    }
}

/// Checks whether all non-lens bits in `unpacked` match the template fixed bits.
fn matches_fixed_bits(unpacked: &[u8], tpl: &[u8], lens: BitLens) -> Result<bool, CoreError> {
    if unpacked.len() != tpl.len() {
        return Ok(false);
    }
    // Rewriting the lens bits with template's own bits isolates all fixed address/header bits.
    let tpl_val = read_bits(tpl, lens)?;
    let masked = write_bits(unpacked, lens, tpl_val)?;
    Ok(masked == tpl)
}

/// Verifies envelope framing/integrity and unpacks payload bytes.
pub fn verify_and_unpack(
    env: &EnvelopeSpec,
    wire: &[u8],
    host: &dyn PluginHost,
) -> Result<Vec<u8>, CoreError> {
    let prefix = parse_hex_bytes(&env.prefix)?;
    let suffix = parse_hex_bytes(&env.suffix)?;
    if !wire.starts_with(&prefix) || !wire.ends_with(&suffix) {
        return Err(CoreError::MalformedPayload);
    }
    let payload_range = resolve_span(wire.len(), env.payload_span)?;
    let wire_payload = &wire[payload_range];

    if let Some(integrity) = env.integrity {
        let target_range = resolve_span(wire.len(), integrity.target_span)?;
        let expected = decode_integrity_bytes(&wire[target_range], integrity.codec)?;
        match integrity.domain {
            IntegrityDomain::Wire => {
                let in_range = resolve_span(wire.len(), integrity.input_span)?;
                let actual = eval_integrity(integrity.alg, &wire[in_range])?;
                if actual != expected {
                    return Err(CoreError::IntegrityMismatch { expected, actual });
                }
            }
            IntegrityDomain::Unpacked => {
                let unpacked = unpack_chain(&env.transforms, wire_payload, host)?;
                let in_range = resolve_span(unpacked.len(), integrity.input_span)?;
                let actual = eval_integrity(integrity.alg, &unpacked[in_range])?;
                if actual != expected {
                    return Err(CoreError::IntegrityMismatch { expected, actual });
                }
                return Ok(unpacked);
            }
        }
    }
    unpack_chain(&env.transforms, wire_payload, host)
}

/// Packs unpacked bytes into a complete framed wire SysEx with computed integrity.
pub fn assemble_envelope(
    env: &EnvelopeSpec,
    unpacked: &[u8],
    host: &dyn PluginHost,
) -> Result<Vec<u8>, CoreError> {
    let prefix = parse_hex_bytes(&env.prefix)?;
    let suffix = parse_hex_bytes(&env.suffix)?;
    let wire_payload = pack_chain(&env.transforms, unpacked, host)?;
    let total_len = env
        .payload_span
        .start_from_head
        .checked_add(wire_payload.len())
        .and_then(|val| val.checked_add(env.payload_span.end_from_tail))
        .ok_or(CoreError::SpanOutOfBounds)?;
    if total_len < prefix.len() + suffix.len() {
        return Err(CoreError::SpanOutOfBounds);
    }
    let mut frame = alloc::vec![0u8; total_len];
    frame[..prefix.len()].copy_from_slice(&prefix);
    let suffix_start = total_len - suffix.len();
    frame[suffix_start..].copy_from_slice(&suffix);
    let payload_range = resolve_span(total_len, env.payload_span)?;
    if payload_range.len() != wire_payload.len() {
        return Err(CoreError::SpanOutOfBounds);
    }
    frame[payload_range].copy_from_slice(&wire_payload);

    if let Some(integrity) = env.integrity {
        let target_range = resolve_span(total_len, integrity.target_span)?;
        let target_len = target_range.len();
        let checksum_val = match integrity.domain {
            IntegrityDomain::Wire => {
                let in_range = resolve_span(total_len, integrity.input_span)?;
                eval_integrity(integrity.alg, &frame[in_range])?
            }
            IntegrityDomain::Unpacked => {
                let in_range = resolve_span(unpacked.len(), integrity.input_span)?;
                eval_integrity(integrity.alg, &unpacked[in_range])?
            }
        };
        let encoded = encode_integrity_bytes(checksum_val, target_len, integrity.codec)?;
        frame[target_range].copy_from_slice(&encoded);
    }
    Ok(frame)
}
