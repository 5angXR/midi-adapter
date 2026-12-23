use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String as StrBuf;
use alloc::vec;
use alloc::vec::Vec;

use adapter_core::framing::format_hex_bytes;
use adapter_core::spec::{DevMeta, EnvelopeSpec, MidiSpec, ParamBinding, ParamSpec, SysExBinding};
use adapter_core::{
    BitLens, BitOrder, Endian, FrameSpan, IntegritySpec, NoopPluginHost, ScaleSpec,
    StreamTransform, read_bits, unpack_chain, write_bits,
};

use crate::error::InferError;

/// Ranked causal hypothesis pairing a stream transform with a parameter `BitLens`.
#[derive(Debug, Clone, PartialEq)]
pub struct InferredParam {
    pub transform: StreamTransform,
    pub lens: BitLens,
    pub min_val: i64,
    pub max_val: i64,
    pub score: f64,
}

fn candidate_transforms() -> Vec<StreamTransform> {
    vec![
        StreamTransform::Identity,
        StreamTransform::MsbBlockPack {
            data_bytes_per_block: 7,
            bit_order: BitOrder::LsbFirst,
            msb_at_head: true,
        },
        StreamTransform::MsbBlockPack {
            data_bytes_per_block: 7,
            bit_order: BitOrder::LsbFirst,
            msb_at_head: false,
        },
        StreamTransform::MsbBlockPack {
            data_bytes_per_block: 7,
            bit_order: BitOrder::MsbFirst,
            msb_at_head: true,
        },
        StreamTransform::MsbBlockPack {
            data_bytes_per_block: 7,
            bit_order: BitOrder::MsbFirst,
            msb_at_head: false,
        },
        StreamTransform::GroupSplit {
            chunk_bits: 4,
            endian: Endian::Big,
        },
        StreamTransform::GroupSplit {
            chunk_bits: 4,
            endian: Endian::Little,
        },
    ]
}

/// Infers switch/toggle `BitLens` candidates from binary toggle payloads and user states.
pub fn infer_switch_toggle(
    payloads: &[Vec<u8>],
    states: &[bool],
) -> Result<Vec<InferredParam>, InferError> {
    if payloads.len() < 2 || payloads.len() != states.len() {
        return Err(InferError::InsufficientSamples);
    }
    let host = NoopPluginHost;
    let mut hits = Vec::new();
    for transform in candidate_transforms() {
        let Some(unpacked) = unpack_all(payloads, transform, &host) else {
            continue;
        };
        let Some(raw_len) = uniform_len(&unpacked) else {
            continue;
        };
        for endian in [Endian::Little, Endian::Big] {
            let Some((min_bit, max_bit)) = changed_bit_bounds(&unpacked, endian) else {
                continue;
            };
            let span_width = max_bit - min_bit + 1;
            if span_width > 8 {
                continue;
            }
            let lens = BitLens {
                bit_offset: min_bit,
                bit_width: span_width as u8,
                signed: false,
                endian,
            };
            if is_bijective_toggle(&unpacked, states, lens) {
                let Ok(first_val) = read_bits(&unpacked[0], lens) else {
                    continue;
                };
                let (mut min_v, mut max_v) = (first_val, first_val);
                for buf in &unpacked {
                    if let Ok(val) = read_bits(buf, lens) {
                        min_v = min_v.min(val);
                        max_v = max_v.max(val);
                    }
                }
                let score = (raw_len as f64) * 0.0 + 100.0 - (span_width as f64);
                hits.push(InferredParam {
                    transform,
                    lens,
                    min_val: min_v,
                    max_val: max_v,
                    score,
                });
            }
        }
    }
    hits.sort_by(|a, b| b.score.total_cmp(&a.score));
    if hits.is_empty() {
        return Err(InferError::NoLensSolution);
    }
    Ok(hits)
}

/// Infers continuous monotonic `BitLens` candidates (1..=16 bits) from knob sweep payloads.
pub fn infer_monotonic_sweep(payloads: &[Vec<u8>]) -> Result<Vec<InferredParam>, InferError> {
    if payloads.len() < 5 {
        return Err(InferError::InsufficientSamples);
    }
    let host = NoopPluginHost;
    let mut hits = Vec::new();
    for transform in candidate_transforms() {
        let Some(unpacked) = unpack_all(payloads, transform, &host) else {
            continue;
        };
        if uniform_len(&unpacked).is_none() {
            continue;
        }
        let total_bits = unpacked[0].len() * 8;
        for endian in [Endian::Little, Endian::Big] {
            let Some((min_bit, max_bit)) = changed_bit_bounds(&unpacked, endian) else {
                continue;
            };
            let span_width = max_bit - min_bit + 1;
            if span_width > 16 {
                continue;
            }
            // Prefer exact-fit lens covering every changing bit with zero dead padding.
            let max_w = 16usize.min(total_bits);
            for width in span_width..=max_w {
                let start_min = (max_bit + 1).saturating_sub(width);
                let start_max = min_bit.min(total_bits - width);
                for offset in start_min..=start_max {
                    let lens = BitLens {
                        bit_offset: offset,
                        bit_width: width as u8,
                        signed: false,
                        endian,
                    };
                    if let Some(hit) = score_monotonic_lens(&unpacked, transform, lens, span_width)
                    {
                        hits.push(hit);
                    }
                }
            }
        }
    }
    hits.sort_by(|a, b| b.score.total_cmp(&a.score));
    if hits.is_empty() {
        return Err(InferError::NoLensSolution);
    }
    Ok(hits)
}

fn score_monotonic_lens(
    unpacked: &[Vec<u8>],
    transform: StreamTransform,
    lens: BitLens,
    span_width: usize,
) -> Option<InferredParam> {
    let mut vals = Vec::with_capacity(unpacked.len());
    for buf in unpacked {
        vals.push(read_bits(buf, lens).ok()?);
    }
    let first = *vals.first()?;
    let last = *vals.last()?;
    if last <= first {
        return None;
    }
    let mut strict_inc_cnt = 0usize;
    let mut max_step = 0i64;
    for pair in vals.windows(2) {
        let delta = pair[1] - pair[0];
        if delta < 0 {
            return None;
        }
        if delta > 0 {
            strict_inc_cnt += 1;
        }
        max_step = max_step.max(delta);
    }
    if strict_inc_cnt < 2 {
        return None;
    }
    let range = (last - first) as f64;
    let avg_step = range / (strict_inc_cnt as f64);
    let smoothness = if max_step > 0 {
        (avg_step / max_step as f64).min(1.0)
    } else {
        0.0
    };
    let pad_penalty = (usize::from(lens.bit_width) - span_width) as f64 * 12.0;
    let transform_bonus = match transform {
        StreamTransform::MsbBlockPack { .. } => 2.0,
        StreamTransform::GroupSplit { .. } => 1.0,
        StreamTransform::Identity => 0.0,
        StreamTransform::WasmHook { .. } => 0.0,
    };
    // Reward smooth monotonic trajectories covering full bit span with zero dead bits.
    let score =
        100.0 + smoothness * 25.0 + (strict_inc_cnt as f64) * 0.5 + transform_bonus - pad_penalty;
    Some(InferredParam {
        transform,
        lens,
        min_val: first,
        max_val: last,
        score,
    })
}

/// Extracts the exact contiguous changed `BitLens` between two patch dump payloads.
pub fn infer_snapshot_diff(
    base_dump_payload: &[u8],
    tweaked_dump_payload: &[u8],
    transforms: &[StreamTransform],
    endian: Endian,
) -> Result<BitLens, InferError> {
    let host = NoopPluginHost;
    let base_raw = unpack_chain(transforms, base_dump_payload, &host)?;
    let tweaked_raw = unpack_chain(transforms, tweaked_dump_payload, &host)?;
    if base_raw.len() != tweaked_raw.len() {
        return Err(InferError::NoLensSolution);
    }
    let Some((min_bit, max_bit)) = changed_bit_bounds(&[base_raw, tweaked_raw], endian) else {
        return Err(InferError::NoLensSolution);
    };
    let width = max_bit - min_bit + 1;
    if width > 64 {
        return Err(InferError::NoLensSolution);
    }
    Ok(BitLens {
        bit_offset: min_bit,
        bit_width: width as u8,
        signed: false,
        endian,
    })
}

/// Constructs an active 50%-midpoint replay SysEx frame from an inferred solution.
pub fn build_midpoint_replay(
    spec: &MidiSpec,
    param_id: &str,
    min_val: i64,
    max_val: i64,
) -> Result<Vec<u8>, InferError> {
    let mid = min_val + (max_val - min_val) / 2;
    let host = NoopPluginHost;
    Ok(spec.encode_param_write(param_id, mid, &host)?)
}

/// Inputs for synthesizing a declarative `MidiSpec` from an inferred cluster.
#[derive(Debug, Clone)]
pub struct SynthSpecArgs<'a> {
    pub dev_id: &'a str,
    pub dev_name: &'a str,
    pub sample_frame: &'a [u8],
    pub payload_span: FrameSpan,
    pub integrity: IntegritySpec,
    pub param_id: &'a str,
    pub inferred: &'a InferredParam,
}

/// Synthesizes a valid declarative `MidiSpec` from inferred framing, integrity, and parameter lens.
pub fn synthesize_midispec(args: SynthSpecArgs<'_>) -> Result<MidiSpec, InferError> {
    let host = NoopPluginHost;
    let payload_span = args.payload_span;
    let sample_frame = args.sample_frame;
    let inferred = args.inferred;
    let prefix_bytes = &sample_frame[..payload_span.start_from_head];
    let suffix_start = sample_frame.len() - 1;
    let suffix_bytes = &sample_frame[suffix_start..];
    let wire_payload = &sample_frame
        [payload_span.start_from_head..(sample_frame.len() - payload_span.end_from_tail)];
    let unpacked_sample = unpack_chain(&[inferred.transform], wire_payload, &host)?;
    let zeroed_tpl = write_bits(&unpacked_sample, inferred.lens, 0)?;

    let mut envelopes = BTreeMap::new();
    envelopes.insert(
        StrBuf::from("param_write"),
        EnvelopeSpec {
            prefix: format_hex_bytes(prefix_bytes),
            suffix: format_hex_bytes(suffix_bytes),
            request_frame: None,
            payload_span,
            integrity: Some(args.integrity),
            transforms: vec![inferred.transform],
            chunking: None,
        },
    );

    let max_raw = if inferred.lens.bit_width >= 63 {
        i64::MAX
    } else {
        (1i64 << inferred.lens.bit_width) - 1
    };

    let parameters = vec![ParamSpec {
        id: StrBuf::from(args.param_id),
        label: StrBuf::from(args.param_id),
        group: StrBuf::from("Inferred"),
        scale: ScaleSpec::Linear {
            raw_min: 0,
            raw_max: max_raw,
            phys_min: 0.0,
            phys_max: 1.0,
            unit: StrBuf::from(""),
        },
        binding: ParamBinding::SysEx(SysExBinding {
            write_envelope: Some(StrBuf::from("param_write")),
            write_template_unpacked: Some(format_hex_bytes(&zeroed_tpl)),
            write_lens: Some(inferred.lens),
            snapshot_envelope: None,
            snapshot_lens: None,
        }),
    }];

    Ok(MidiSpec {
        schema_version: 1,
        dev: DevMeta {
            id: StrBuf::from(args.dev_id),
            name: StrBuf::from(args.dev_name),
            identity_reply_mask: None,
            min_frame_interval_ms: 8,
        },
        session: None,
        envelopes,
        parameters,
        transactions: Vec::new(),
    })
}

/// Inputs for merging a learned parameter into a new or existing `MidiSpec`.
#[derive(Debug, Clone)]
pub struct MergeParamArgs<'a> {
    pub dev_id: &'a str,
    pub dev_name: &'a str,
    pub sample_frame: &'a [u8],
    pub payload_span: FrameSpan,
    pub integrity: Option<IntegritySpec>,
    pub param_id: &'a str,
    pub param_label: &'a str,
    pub param_group: &'a str,
    pub scale: ScaleSpec,
    pub inferred: &'a InferredParam,
    pub is_snapshot: bool,
}

/// Synthesizes or merges a learned parameter into a multi-parameter `MidiSpec`.
pub fn merge_learned_param(
    existing: Option<&MidiSpec>,
    args: MergeParamArgs<'_>,
) -> Result<MidiSpec, InferError> {
    let host = NoopPluginHost;
    let span = args.payload_span;
    let frame = args.sample_frame;
    if frame.len() < span.start_from_head + span.end_from_tail + 1 {
        return Err(InferError::InsufficientSamples);
    }
    let prefix_hex = format_hex_bytes(&frame[..span.start_from_head]);
    let suffix_hex = format_hex_bytes(&frame[frame.len() - 1..]);
    let wire_payload = &frame[span.start_from_head..(frame.len() - span.end_from_tail)];
    let unpacked_sample = unpack_chain(&[args.inferred.transform], wire_payload, &host)?;
    let zeroed_tpl = write_bits(&unpacked_sample, args.inferred.lens, 0)?;

    let cand_env = EnvelopeSpec {
        prefix: prefix_hex,
        suffix: suffix_hex,
        request_frame: None,
        payload_span: span,
        integrity: args.integrity,
        transforms: vec![args.inferred.transform],
        chunking: None,
    };

    let mut spec = match existing {
        Some(prev) => prev.clone(),
        None => MidiSpec {
            schema_version: 1,
            dev: DevMeta {
                id: StrBuf::from(args.dev_id),
                name: StrBuf::from(args.dev_name),
                identity_reply_mask: None,
                min_frame_interval_ms: 8,
            },
            session: None,
            envelopes: BTreeMap::new(),
            parameters: Vec::new(),
            transactions: Vec::new(),
        },
    };

    let env_name = find_or_insert_env(&mut spec.envelopes, cand_env, args.is_snapshot);
    let tpl_hex = format_hex_bytes(&zeroed_tpl);
    upsert_learned_param(&mut spec.parameters, &env_name, &tpl_hex, &args);
    Ok(spec)
}

fn find_or_insert_env(
    envelopes: &mut BTreeMap<StrBuf, EnvelopeSpec>,
    cand: EnvelopeSpec,
    is_snapshot: bool,
) -> StrBuf {
    for (name, env) in envelopes.iter() {
        if env.prefix == cand.prefix
            && env.suffix == cand.suffix
            && env.payload_span == cand.payload_span
            && env.integrity == cand.integrity
            && env.transforms == cand.transforms
        {
            return name.clone();
        }
    }
    let base = if is_snapshot {
        "patch_dump"
    } else {
        "param_write"
    };
    if !envelopes.contains_key(base) {
        envelopes.insert(StrBuf::from(base), cand);
        return StrBuf::from(base);
    }
    let mut idx = 2usize;
    loop {
        let name = format!("{base}_{idx}");
        if !envelopes.contains_key(&name) {
            envelopes.insert(name.clone(), cand);
            return name;
        }
        idx += 1;
    }
}

fn upsert_learned_param(
    params: &mut Vec<ParamSpec>,
    env_name: &str,
    tpl_hex: &str,
    args: &MergeParamArgs<'_>,
) {
    if let Some(prev) = params.iter_mut().find(|item| item.id == args.param_id) {
        prev.label = StrBuf::from(args.param_label);
        prev.group = StrBuf::from(args.param_group);
        prev.scale = args.scale.clone();
        if let ParamBinding::SysEx(sysex) = &mut prev.binding {
            if args.is_snapshot {
                sysex.snapshot_envelope = Some(StrBuf::from(env_name));
                sysex.snapshot_lens = Some(args.inferred.lens);
            } else {
                sysex.write_envelope = Some(StrBuf::from(env_name));
                sysex.write_template_unpacked = Some(StrBuf::from(tpl_hex));
                sysex.write_lens = Some(args.inferred.lens);
            }
            return;
        }
    }
    let binding = if args.is_snapshot {
        SysExBinding {
            write_envelope: None,
            write_template_unpacked: None,
            write_lens: None,
            snapshot_envelope: Some(StrBuf::from(env_name)),
            snapshot_lens: Some(args.inferred.lens),
        }
    } else {
        SysExBinding {
            write_envelope: Some(StrBuf::from(env_name)),
            write_template_unpacked: Some(StrBuf::from(tpl_hex)),
            write_lens: Some(args.inferred.lens),
            snapshot_envelope: None,
            snapshot_lens: None,
        }
    };
    params.push(ParamSpec {
        id: StrBuf::from(args.param_id),
        label: StrBuf::from(args.param_label),
        group: StrBuf::from(args.param_group),
        scale: args.scale.clone(),
        binding: ParamBinding::SysEx(binding),
    });
}

fn unpack_all(
    payloads: &[Vec<u8>],
    transform: StreamTransform,
    host: &NoopPluginHost,
) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::with_capacity(payloads.len());
    for payload in payloads {
        out.push(unpack_chain(&[transform], payload, host).ok()?);
    }
    Some(out)
}

fn uniform_len(bufs: &[Vec<u8>]) -> Option<usize> {
    let len = bufs.first()?.len();
    bufs.iter().all(|buf| buf.len() == len).then_some(len)
}

fn changed_bit_bounds(bufs: &[Vec<u8>], endian: Endian) -> Option<(usize, usize)> {
    let byte_len = bufs.first()?.len();
    let total_bits = byte_len * 8;
    let mut min_bit: Option<usize> = None;
    let mut max_bit: Option<usize> = None;
    for abs_bit in 0..total_bits {
        let byte_idx = abs_bit / 8;
        let pos = match endian {
            Endian::Big => 7 - (abs_bit % 8),
            Endian::Little => abs_bit % 8,
        };
        let base_bit = (bufs[0][byte_idx] >> pos) & 1;
        let changed = bufs[1..]
            .iter()
            .any(|buf| ((buf[byte_idx] >> pos) & 1) != base_bit);
        if changed {
            min_bit = Some(min_bit.map_or(abs_bit, |prev| prev.min(abs_bit)));
            max_bit = Some(abs_bit);
        }
    }
    Some((min_bit?, max_bit?))
}

fn is_bijective_toggle(unpacked: &[Vec<u8>], states: &[bool], lens: BitLens) -> bool {
    let mut off_val: Option<i64> = None;
    let mut on_val: Option<i64> = None;
    for (buf, &state) in unpacked.iter().zip(states.iter()) {
        let Ok(val) = read_bits(buf, lens) else {
            return false;
        };
        if state {
            if let Some(prev) = on_val
                && prev != val
            {
                return false;
            }
            on_val = Some(val);
        } else {
            if let Some(prev) = off_val
                && prev != val
            {
                return false;
            }
            off_val = Some(val);
        }
    }
    matches!((off_val, on_val), (Some(a), Some(b)) if a != b)
}
