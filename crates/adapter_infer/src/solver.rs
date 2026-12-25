use alloc::vec;
use alloc::vec::Vec;

use adapter_core::{
    FrameSpan, IntegrityAlgebra, IntegrityCodec, IntegrityDomain, IntegritySpec,
    decode_integrity_bytes, eval_integrity,
};

use crate::error::InferError;

/// Recovered integrity specification plus canonical confidence metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolvedIntegrity {
    pub spec: IntegritySpec,
    pub is_canonical_crc: bool,
}

/// Binary polynomial over GF(2) stored in little-endian `u64` limbs.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Gf2Poly {
    limbs: Vec<u64>,
}

impl Gf2Poly {
    fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    fn from_u64(val: u64) -> Self {
        if val == 0 {
            Self::zero()
        } else {
            Self { limbs: vec![val] }
        }
    }

    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn trim(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    fn degree(&self) -> Option<usize> {
        let top = *self.limbs.last()?;
        let base = (self.limbs.len() - 1) * 64;
        Some(base + (63 - top.leading_zeros() as usize))
    }

    fn set_bit(&mut self, bit: usize) {
        let word = bit / 64;
        if self.limbs.len() <= word {
            self.limbs.resize(word + 1, 0);
        }
        self.limbs[word] |= 1u64 << (bit % 64);
    }

    fn xor_shifted(&mut self, other: &Self, shift: usize) {
        if other.is_zero() {
            return;
        }
        let word_shift = shift / 64;
        let bit_shift = shift % 64;
        let extra = usize::from(bit_shift != 0);
        let needed = other.limbs.len() + word_shift + extra;
        if self.limbs.len() < needed {
            self.limbs.resize(needed, 0);
        }
        for (idx, &limb) in other.limbs.iter().enumerate() {
            self.limbs[idx + word_shift] ^= limb << bit_shift;
            if bit_shift != 0 {
                self.limbs[idx + word_shift + 1] ^= limb >> (64 - bit_shift);
            }
        }
        self.trim();
    }

    fn rem(&self, divisor: &Self) -> Self {
        let Some(div_deg) = divisor.degree() else {
            return Self::zero();
        };
        let mut rem = self.clone();
        while let Some(rem_deg) = rem.degree() {
            if rem_deg < div_deg {
                break;
            }
            rem.xor_shifted(divisor, rem_deg - div_deg);
        }
        rem
    }

    fn gcd(mut lhs: Self, mut rhs: Self) -> Self {
        while !rhs.is_zero() {
            let rem = lhs.rem(&rhs);
            lhs = rhs;
            rhs = rem;
        }
        lhs
    }

    fn to_u64_low(&self) -> u64 {
        self.limbs.first().copied().unwrap_or(0)
    }
}

/// Solves integrity algebra (`ModSum`, `BitXor`, or GF(2) `PolyCrc`) over a fixed-length cluster.
pub fn solve_integrity(frames: &[Vec<u8>]) -> Result<SolvedIntegrity, InferError> {
    if frames.len() < 4 {
        return Err(InferError::InsufficientSamples);
    }
    let frame_len = frames[0].len();
    if frame_len < 4 || frames.iter().any(|frame| frame.len() != frame_len) {
        return Err(InferError::InsufficientSamples);
    }
    let sample = sample_diverse_frames(frames, 24);
    // Reject identical/zero-variance clusters so tuned `init` values never fabricate checksums.
    if sample.iter().all(|f| f == &sample[0]) {
        return Err(InferError::InsufficientSamples);
    }
    let max_start = common_prefix_len(&sample).min(frame_len - 2);

    // Phase A: fast search for 1-byte U7 and 2-byte nibble ModSum / BitXor before trailing F7.
    if let Some(solved) = search_simple_checksums(frames, &sample, frame_len, max_start) {
        return Ok(solved);
    }
    // Phase B: exact GF(2) differential polynomial-GCD solver for PolyCrc.
    if let Some(solved) = search_poly_crc(&sample, frames, frame_len, max_start) {
        return Ok(solved);
    }
    Err(InferError::NoIntegritySolution)
}

fn sample_diverse_frames(frames: &[Vec<u8>], limit: usize) -> Vec<Vec<u8>> {
    if frames.len() <= limit {
        return frames.to_vec();
    }
    let mut out = Vec::with_capacity(limit);
    let step = frames.len() / limit;
    let mut idx = 0usize;
    while out.len() < limit && idx < frames.len() {
        out.push(frames[idx].clone());
        idx += step.max(1);
    }
    out
}

fn common_prefix_len(frames: &[Vec<u8>]) -> usize {
    let first = &frames[0];
    let mut len = 0usize;
    while len < first.len() {
        let byte = first[len];
        if frames.iter().all(|frame| frame[len] == byte) {
            len += 1;
        } else {
            break;
        }
    }
    len
}

fn build_start_candidates(max_start: usize, target_start: usize) -> Vec<usize> {
    let limit = target_start.saturating_sub(1);
    let mut out = Vec::new();
    // Try full interior start (1) first so CRC covers static header bytes on unseen frames,
    // then prefix boundary down, then skip up to 4 dynamic header columns (seq/len).
    if 1 <= limit {
        out.push(1);
    }
    for start in (1..=max_start.min(limit)).rev() {
        if !out.contains(&start) {
            out.push(start);
        }
    }
    let extra_end = max_start.saturating_add(4).min(limit);
    for start in max_start.saturating_add(1)..=extra_end {
        if !out.contains(&start) {
            out.push(start);
        }
    }
    out
}

fn search_simple_checksums(
    full_frames: &[Vec<u8>],
    sample: &[Vec<u8>],
    frame_len: usize,
    max_start: usize,
) -> Option<SolvedIntegrity> {
    // 1. 1-byte U7Be checksum before trailing F7 (mod 128).
    let target_start_1 = frame_len - 2;
    if target_start_1 > 1 {
        let target_span = FrameSpan {
            start_from_head: target_start_1,
            end_from_tail: 1,
        };
        let sample_targets: Vec<u32> = sample
            .iter()
            .map(|frame| u32::from(frame[target_start_1]))
            .collect();
        let starts = build_start_candidates(max_start, target_start_1);

        for start in starts {
            let input_span = FrameSpan {
                start_from_head: start,
                end_from_tail: frame_len - target_start_1,
            };
            let end = target_start_1;
            for twos in [true, false] {
                for init in 0u16..128u16 {
                    let alg = IntegrityAlgebra::ModSum {
                        modulus: 128,
                        init,
                        twos_complement: twos,
                        out_mask: 0x7F,
                    };
                    if all_match(sample, start..end, alg, &sample_targets)
                        && verify_full_codec(
                            full_frames,
                            start..end,
                            target_start_1,
                            1,
                            IntegrityCodec::U7Be,
                            alg,
                        )
                    {
                        return Some(SolvedIntegrity {
                            spec: IntegritySpec {
                                domain: IntegrityDomain::Wire,
                                input_span,
                                target_span,
                                codec: IntegrityCodec::U7Be,
                                alg,
                            },
                            is_canonical_crc: false,
                        });
                    }
                }
            }
            for init in 0u8..128u8 {
                let alg = IntegrityAlgebra::BitXor {
                    init,
                    out_mask: 0x7F,
                };
                if all_match(sample, start..end, alg, &sample_targets)
                    && verify_full_codec(
                        full_frames,
                        start..end,
                        target_start_1,
                        1,
                        IntegrityCodec::U7Be,
                        alg,
                    )
                {
                    return Some(SolvedIntegrity {
                        spec: IntegritySpec {
                            domain: IntegrityDomain::Wire,
                            input_span,
                            target_span,
                            codec: IntegrityCodec::U7Be,
                            alg,
                        },
                        is_canonical_crc: false,
                    });
                }
            }
        }
    }

    // 2. 2-byte Nibble-encoded 8-bit checksum (mod 256 / BitXor) before trailing F7.
    if frame_len > 5 {
        let target_start_2 = frame_len - 3;
        let target_span = FrameSpan {
            start_from_head: target_start_2,
            end_from_tail: 1,
        };
        let starts = build_start_candidates(max_start, target_start_2);
        for codec in [IntegrityCodec::NibbleBe, IntegrityCodec::NibbleLe] {
            let Some(sample_targets) = decode_targets(sample, target_start_2, 2, codec) else {
                continue;
            };
            for &start in &starts {
                let input_span = FrameSpan {
                    start_from_head: start,
                    end_from_tail: frame_len - target_start_2,
                };
                let end = target_start_2;
                let algs = [
                    IntegrityAlgebra::ModSum {
                        modulus: 256,
                        init: 0,
                        twos_complement: false,
                        out_mask: 0xFF,
                    },
                    IntegrityAlgebra::ModSum {
                        modulus: 256,
                        init: 0,
                        twos_complement: true,
                        out_mask: 0xFF,
                    },
                    IntegrityAlgebra::BitXor {
                        init: 0,
                        out_mask: 0xFF,
                    },
                ];
                for alg in algs {
                    if all_match(sample, start..end, alg, &sample_targets)
                        && verify_full_codec(full_frames, start..end, target_start_2, 2, codec, alg)
                    {
                        return Some(SolvedIntegrity {
                            spec: IntegritySpec {
                                domain: IntegrityDomain::Wire,
                                input_span,
                                target_span,
                                codec,
                                alg,
                            },
                            is_canonical_crc: false,
                        });
                    }
                }
            }
        }
    }
    None
}

fn verify_full_codec(
    frames: &[Vec<u8>],
    range: core::ops::Range<usize>,
    target_start: usize,
    ck_len: usize,
    codec: IntegrityCodec,
    alg: IntegrityAlgebra,
) -> bool {
    for frame in frames {
        let Ok(expected) =
            decode_integrity_bytes(&frame[target_start..target_start + ck_len], codec)
        else {
            return false;
        };
        let Ok(actual) = eval_integrity(alg, &frame[range.clone()]) else {
            return false;
        };
        if actual != expected {
            return false;
        }
    }
    true
}

fn search_poly_crc(
    sample: &[Vec<u8>],
    full_frames: &[Vec<u8>],
    frame_len: usize,
    max_start: usize,
) -> Option<SolvedIntegrity> {
    let layouts: &[(usize, u8, &[IntegrityCodec])] = &[
        (1, 7, &[IntegrityCodec::U7Be]),
        (2, 8, &[IntegrityCodec::U7Be, IntegrityCodec::U7Le]),
        (2, 8, &[IntegrityCodec::NibbleBe, IntegrityCodec::NibbleLe]),
        (2, 14, &[IntegrityCodec::U7Be, IntegrityCodec::U7Le]),
        (2, 16, &[IntegrityCodec::U7Be, IntegrityCodec::U7Le]),
        (4, 16, &[IntegrityCodec::NibbleBe, IntegrityCodec::NibbleLe]),
    ];

    for &(ck_len, width_bits, codecs) in layouts {
        if frame_len <= ck_len + 2 {
            continue;
        }
        let target_start = frame_len - 1 - ck_len;
        if target_start <= 1 {
            continue;
        }
        for &codec in codecs {
            let Some(targets) = decode_targets(sample, target_start, ck_len, codec) else {
                continue;
            };
            let mask = (1u32 << width_bits) - 1;
            if targets.iter().any(|&val| val > mask) {
                continue;
            }
            if let Some(solved) = try_crc_candidates(&CrcSearchCtx {
                sample,
                full_frames,
                frame_len,
                max_start,
                target_start,
                ck_len,
                width_bits,
                codec,
                targets: &targets,
            }) {
                return Some(solved);
            }
        }
    }
    None
}

fn decode_targets(
    frames: &[Vec<u8>],
    target_start: usize,
    ck_len: usize,
    codec: IntegrityCodec,
) -> Option<Vec<u32>> {
    let mut out = Vec::with_capacity(frames.len());
    for frame in frames {
        let slice = &frame[target_start..target_start + ck_len];
        out.push(decode_integrity_bytes(slice, codec).ok()?);
    }
    Some(out)
}

struct CrcSearchCtx<'a> {
    sample: &'a [Vec<u8>],
    full_frames: &'a [Vec<u8>],
    frame_len: usize,
    max_start: usize,
    target_start: usize,
    ck_len: usize,
    width_bits: u8,
    codec: IntegrityCodec,
    targets: &'a [u32],
}

fn try_crc_candidates(ctx: &CrcSearchCtx<'_>) -> Option<SolvedIntegrity> {
    let target_span = FrameSpan {
        start_from_head: ctx.target_start,
        end_from_tail: 1,
    };
    let end = ctx.target_start;
    let start_cands = build_start_candidates(ctx.max_start, ctx.target_start);

    for start in start_cands {
        let input_span = FrameSpan {
            start_from_head: start,
            end_from_tail: ctx.frame_len - ctx.target_start,
        };
        for in_bits in [7u8, 8u8] {
            for reflect in [false, true] {
                if let Some(poly) = solve_poly_gcd(
                    ctx.sample,
                    start..end,
                    ctx.width_bits,
                    in_bits,
                    reflect,
                    ctx.targets,
                ) {
                    let alg_zero = IntegrityAlgebra::PolyCrc {
                        width_bits: ctx.width_bits,
                        in_bits_per_byte: in_bits,
                        poly,
                        init: 0,
                        xor_out: 0,
                        reflect,
                    };
                    let Ok(base_crc) = eval_integrity(alg_zero, &ctx.sample[0][start..end]) else {
                        continue;
                    };
                    let xor_out = base_crc ^ ctx.targets[0];
                    let alg = IntegrityAlgebra::PolyCrc {
                        width_bits: ctx.width_bits,
                        in_bits_per_byte: in_bits,
                        poly,
                        init: 0,
                        xor_out,
                        reflect,
                    };
                    if all_match(ctx.sample, start..end, alg, ctx.targets)
                        && verify_full_codec(
                            ctx.full_frames,
                            start..end,
                            ctx.target_start,
                            ctx.ck_len,
                            ctx.codec,
                            alg,
                        )
                    {
                        return Some(SolvedIntegrity {
                            spec: IntegritySpec {
                                domain: IntegrityDomain::Wire,
                                input_span,
                                target_span,
                                codec: ctx.codec,
                                alg,
                            },
                            is_canonical_crc: true,
                        });
                    }
                }
            }
        }
    }
    None
}

fn solve_poly_gcd(
    frames: &[Vec<u8>],
    range: core::ops::Range<usize>,
    width_bits: u8,
    in_bits: u8,
    reflect: bool,
    targets: &[u32],
) -> Option<u32> {
    let base = &frames[0][range.clone()];
    let mut g = Gf2Poly::zero();
    let mut diff_cnt = 0usize;
    let width = usize::from(width_bits);

    for idx in 1..frames.len() {
        let other = &frames[idx][range.clone()];
        let diff: Vec<u8> = base.iter().zip(other.iter()).map(|(a, b)| a ^ b).collect();
        let dc = targets[idx] ^ targets[0];
        if diff.iter().all(|&byte| byte == 0) {
            if dc != 0 {
                return None;
            }
            continue;
        }
        diff_cnt += 1;
        let q = build_crc_relation_poly(&diff, dc, width, in_bits, reflect);
        g = if g.is_zero() { q } else { Gf2Poly::gcd(g, q) };
        if g.degree().is_none_or(|deg| deg < width) {
            return None;
        }
    }

    if diff_cnt < 2 {
        return None;
    }
    let g_deg = g.degree()?;
    let mask = (1u32 << width_bits) - 1;
    if g_deg == width {
        let poly = (g.to_u64_low() as u32) & mask;
        return verify_diff_poly(frames, range, width_bits, in_bits, reflect, poly, targets)
            .then_some(poly);
    }
    // Handle small accidental common factors by testing divisors up to degree delta <= 4.
    let extra = g_deg - width;
    if extra <= 4 {
        let limit = 1u64 << extra;
        for low in 0..limit {
            let cof = Gf2Poly::from_u64((1u64 << extra) | low);
            if g.rem(&cof).is_zero() {
                let quot = div_exact(&g, &cof);
                if quot.degree() == Some(width) {
                    let poly = (quot.to_u64_low() as u32) & mask;
                    if verify_diff_poly(
                        frames,
                        range.clone(),
                        width_bits,
                        in_bits,
                        reflect,
                        poly,
                        targets,
                    ) {
                        return Some(poly);
                    }
                }
            }
        }
    }
    None
}

fn build_crc_relation_poly(
    diff: &[u8],
    delta_crc: u32,
    width: usize,
    in_bits: u8,
    reflect: bool,
) -> Gf2Poly {
    let total_bits = diff.len() * usize::from(in_bits);
    let mut poly = Gf2Poly::from_u64(u64::from(delta_crc));
    for (byte_idx, &byte) in diff.iter().enumerate() {
        for bit_idx in 0..in_bits {
            let shift = if reflect {
                bit_idx
            } else {
                (in_bits - 1) - bit_idx
            };
            if ((byte >> shift) & 1) != 0 {
                let stream_idx = byte_idx * usize::from(in_bits) + usize::from(bit_idx);
                let power = (total_bits - 1 - stream_idx) + width;
                poly.set_bit(power);
            }
        }
    }
    poly
}

fn div_exact(num: &Gf2Poly, den: &Gf2Poly) -> Gf2Poly {
    let Some(den_deg) = den.degree() else {
        return Gf2Poly::zero();
    };
    let mut rem = num.clone();
    let mut quot = Gf2Poly::zero();
    while let Some(rem_deg) = rem.degree() {
        if rem_deg < den_deg {
            break;
        }
        let shift = rem_deg - den_deg;
        quot.set_bit(shift);
        rem.xor_shifted(den, shift);
    }
    quot
}

fn verify_diff_poly(
    frames: &[Vec<u8>],
    range: core::ops::Range<usize>,
    width_bits: u8,
    in_bits: u8,
    reflect: bool,
    poly: u32,
    targets: &[u32],
) -> bool {
    let alg = IntegrityAlgebra::PolyCrc {
        width_bits,
        in_bits_per_byte: in_bits,
        poly,
        init: 0,
        xor_out: 0,
        reflect,
    };
    let base = &frames[0][range.clone()];
    for idx in 1..frames.len() {
        let other = &frames[idx][range.clone()];
        let diff: Vec<u8> = base.iter().zip(other.iter()).map(|(a, b)| a ^ b).collect();
        let Ok(res) = eval_integrity(alg, &diff) else {
            return false;
        };
        if res != (targets[idx] ^ targets[0]) {
            return false;
        }
    }
    true
}

fn all_match(
    frames: &[Vec<u8>],
    range: core::ops::Range<usize>,
    alg: IntegrityAlgebra,
    targets: &[u32],
) -> bool {
    for (frame, &expected) in frames.iter().zip(targets.iter()) {
        let Ok(actual) = eval_integrity(alg, &frame[range.clone()]) else {
            return false;
        };
        if actual != expected {
            return false;
        }
    }
    true
}
