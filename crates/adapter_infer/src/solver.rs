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

    fn trailing_zero_bits(&self) -> Option<usize> {
        for (idx, &limb) in self.limbs.iter().enumerate() {
            if limb != 0 {
                return Some(idx * 64 + limb.trailing_zeros() as usize);
            }
        }
        None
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

    fn mul(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self::zero();
        }
        let mut out = Self::zero();
        for (idx, &limb) in self.limbs.iter().enumerate() {
            let mut bits = limb;
            while bits != 0 {
                let bit = bits.trailing_zeros() as usize;
                out.xor_shifted(other, idx * 64 + bit);
                bits &= bits - 1;
            }
        }
        out
    }

    fn shr_exact(&self, shift: usize) -> Self {
        if shift == 0 || self.is_zero() {
            return self.clone();
        }
        let word_shift = shift / 64;
        if word_shift >= self.limbs.len() {
            return Self::zero();
        }
        let bit_shift = shift % 64;
        let new_len = self.limbs.len() - word_shift;
        let mut out = vec![0u64; new_len];
        for idx in 0..new_len {
            let low = self.limbs[idx + word_shift] >> bit_shift;
            let high = if bit_shift != 0 && idx + word_shift + 1 < self.limbs.len() {
                self.limbs[idx + word_shift + 1] << (64 - bit_shift)
            } else {
                0
            };
            out[idx] = low | high;
        }
        let mut poly = Self { limbs: out };
        poly.trim();
        poly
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

/// Solves integrity algebra (`ModSum`, `BitXor`, or GF(2) `PolyCrc`) over fixed- or variable-length clusters.
pub fn solve_integrity(frames: &[Vec<u8>]) -> Result<SolvedIntegrity, InferError> {
    if frames.len() < 4 {
        return Err(InferError::InsufficientSamples);
    }
    let min_len = frames.iter().map(Vec::len).min().unwrap_or(0);
    let max_len = frames.iter().map(Vec::len).max().unwrap_or(0);
    if min_len < 4 {
        return Err(InferError::InsufficientSamples);
    }
    if distinct_frame_cnt(frames, 4) < 4 {
        return Err(InferError::InsufficientSamples);
    }
    let is_var_len = min_len != max_len;
    let sample = sample_diverse_frames(frames, 24, is_var_len);
    let max_start = common_prefix_len(&sample).min(min_len - 2);

    // Phase A: O(1) algebraic search for 1-byte U7 and 2-byte nibble ModSum / BitXor before trailing F7.
    if let Some(solved) = search_simple_checksums(frames, &sample, min_len, max_start, is_var_len) {
        return Ok(solved);
    }
    // Phase B: exact GF(2) differential GCD & cross-length resultant solver for PolyCrc.
    if let Some(solved) = search_poly_crc(&sample, frames, min_len, max_start, is_var_len) {
        return Ok(solved);
    }
    Err(InferError::NoIntegritySolution)
}

fn distinct_frame_cnt(frames: &[Vec<u8>], stop_at: usize) -> usize {
    let mut seen: Vec<&[u8]> = Vec::new();
    for frame in frames {
        let slice = frame.as_slice();
        if !seen.contains(&slice) {
            seen.push(slice);
            if seen.len() >= stop_at {
                break;
            }
        }
    }
    seen.len()
}

fn distinct_slice_cnt(frames: &[Vec<u8>], start: usize, ck_len: usize, stop_at: usize) -> usize {
    let mut seen: Vec<&[u8]> = Vec::new();
    for frame in frames {
        let end = frame.len() - 1 - ck_len;
        let slice = &frame[start..end];
        if !seen.contains(&slice) {
            seen.push(slice);
            if seen.len() >= stop_at {
                break;
            }
        }
    }
    seen.len()
}

fn sample_diverse_frames(frames: &[Vec<u8>], limit: usize, is_var_len: bool) -> Vec<Vec<u8>> {
    if frames.len() <= limit {
        return frames.to_vec();
    }
    let mut out = Vec::with_capacity(limit);
    let mut picked = vec![false; frames.len()];
    if is_var_len {
        let mut seen_lens: Vec<usize> = Vec::new();
        for (idx, frame) in frames.iter().enumerate() {
            if !seen_lens.contains(&frame.len()) {
                seen_lens.push(frame.len());
                out.push(frame.clone());
                picked[idx] = true;
                if out.len() >= limit {
                    return out;
                }
            }
        }
    }
    let step = (frames.len() / limit).max(1);
    let mut idx = 0usize;
    while out.len() < limit && idx < frames.len() {
        if !picked[idx] {
            out.push(frames[idx].clone());
            picked[idx] = true;
        }
        idx += step;
    }
    for (pos, frame) in frames.iter().enumerate() {
        if out.len() >= limit {
            break;
        }
        if !picked[pos] {
            out.push(frame.clone());
        }
    }
    out
}

fn common_prefix_len(frames: &[Vec<u8>]) -> usize {
    let first = &frames[0];
    let max_len = frames.iter().map(Vec::len).min().unwrap_or(0);
    let mut len = 0usize;
    while len < max_len {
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

fn make_target_span(min_len: usize, ck_len: usize, is_var_len: bool) -> FrameSpan {
    if is_var_len {
        FrameSpan::from_tail(1 + ck_len, 1)
    } else {
        FrameSpan::new(min_len - 1 - ck_len, 1)
    }
}

fn search_simple_checksums(
    full_frames: &[Vec<u8>],
    sample: &[Vec<u8>],
    min_len: usize,
    max_start: usize,
    is_var_len: bool,
) -> Option<SolvedIntegrity> {
    let min_distinct = if is_var_len { 4 } else { 3 };

    // 1. 1-byte U7Be checksum before trailing F7 (mod 128).
    let min_target_1 = min_len - 2;
    if min_target_1 > 1
        && let Some(sample_targets) = decode_tail_targets(sample, 1, IntegrityCodec::U7Be)
    {
        let target_span = make_target_span(min_len, 1, is_var_len);
        let input_tail = 2;
        let starts = build_start_candidates(max_start, min_target_1);

        for start in starts {
            if min_target_1 <= start
                || distinct_slice_cnt(sample, start, 1, min_distinct) < min_distinct
            {
                continue;
            }
            let input_span = FrameSpan::new(start, input_tail);
            let s0_slice = &sample[0][start..sample[0].len() - input_tail];
            let s0_target = sample_targets[0];

            if let Some(alg) = deduce_mod_sum_alg(s0_slice, s0_target, 128, true, 0x7F)
                && all_varlen_match(sample, start, 1, alg, &sample_targets)
                && verify_varlen_codec(full_frames, start, 1, IntegrityCodec::U7Be, alg)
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
            if let Some(alg) = deduce_mod_sum_alg(s0_slice, s0_target, 128, false, 0x7F)
                && all_varlen_match(sample, start, 1, alg, &sample_targets)
                && verify_varlen_codec(full_frames, start, 1, IntegrityCodec::U7Be, alg)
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
            let xor_raw = s0_slice.iter().fold(0u8, |acc, &b| acc ^ b) & 0x7F;
            let xor_init = (xor_raw ^ (s0_target as u8)) & 0x7F;
            let xor_alg = IntegrityAlgebra::BitXor {
                init: xor_init,
                out_mask: 0x7F,
            };
            if all_varlen_match(sample, start, 1, xor_alg, &sample_targets)
                && verify_varlen_codec(full_frames, start, 1, IntegrityCodec::U7Be, xor_alg)
            {
                return Some(SolvedIntegrity {
                    spec: IntegritySpec {
                        domain: IntegrityDomain::Wire,
                        input_span,
                        target_span,
                        codec: IntegrityCodec::U7Be,
                        alg: xor_alg,
                    },
                    is_canonical_crc: false,
                });
            }
        }
    }

    // 2. 2-byte Nibble-encoded 8-bit checksum (mod 256 / BitXor) before trailing F7.
    if min_len > 5 {
        let min_target_2 = min_len - 3;
        let target_span = make_target_span(min_len, 2, is_var_len);
        let input_tail = 3;
        let starts = build_start_candidates(max_start, min_target_2);
        for codec in [IntegrityCodec::NibbleBe, IntegrityCodec::NibbleLe] {
            let Some(sample_targets) = decode_tail_targets(sample, 2, codec) else {
                continue;
            };
            for &start in &starts {
                if min_target_2 <= start
                    || distinct_slice_cnt(sample, start, 2, min_distinct) < min_distinct
                {
                    continue;
                }
                let input_span = FrameSpan::new(start, input_tail);
                let s0_slice = &sample[0][start..sample[0].len() - input_tail];
                let s0_target = sample_targets[0];
                let mut cands: Vec<IntegrityAlgebra> = Vec::with_capacity(6);
                cands.push(IntegrityAlgebra::ModSum {
                    modulus: 256,
                    init: 0,
                    twos_complement: false,
                    out_mask: 0xFF,
                });
                cands.push(IntegrityAlgebra::ModSum {
                    modulus: 256,
                    init: 0,
                    twos_complement: true,
                    out_mask: 0xFF,
                });
                cands.push(IntegrityAlgebra::BitXor {
                    init: 0,
                    out_mask: 0xFF,
                });
                if let Some(a) = deduce_mod_sum_alg(s0_slice, s0_target, 256, false, 0xFF)
                    && !cands.contains(&a)
                {
                    cands.push(a);
                }
                if let Some(a) = deduce_mod_sum_alg(s0_slice, s0_target, 256, true, 0xFF)
                    && !cands.contains(&a)
                {
                    cands.push(a);
                }
                let xor_raw = s0_slice.iter().fold(0u8, |acc, &b| acc ^ b);
                let xor_cand = IntegrityAlgebra::BitXor {
                    init: xor_raw ^ (s0_target as u8),
                    out_mask: 0xFF,
                };
                if !cands.contains(&xor_cand) {
                    cands.push(xor_cand);
                }
                for alg in cands {
                    if all_varlen_match(sample, start, 2, alg, &sample_targets)
                        && verify_varlen_codec(full_frames, start, 2, codec, alg)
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

fn deduce_mod_sum_alg(
    s0_slice: &[u8],
    s0_target: u32,
    modulus: u16,
    twos_complement: bool,
    out_mask: u8,
) -> Option<IntegrityAlgebra> {
    if s0_target >= u32::from(modulus) {
        return None;
    }
    let raw_sum = s0_slice.iter().fold(0u16, |prev, &byte| {
        prev.wrapping_add(u16::from(byte)) % modulus
    });
    let target = s0_target as u16;
    let init = if twos_complement {
        modulus.wrapping_sub(raw_sum.wrapping_add(target) % modulus) % modulus
    } else {
        target.wrapping_add(modulus).wrapping_sub(raw_sum) % modulus
    };
    Some(IntegrityAlgebra::ModSum {
        modulus,
        init,
        twos_complement,
        out_mask,
    })
}

fn verify_varlen_codec(
    frames: &[Vec<u8>],
    start: usize,
    ck_len: usize,
    codec: IntegrityCodec,
    alg: IntegrityAlgebra,
) -> bool {
    let tail_total = 1 + ck_len;
    for frame in frames {
        if frame.len() <= start + tail_total {
            return false;
        }
        let ck_start = frame.len() - tail_total;
        let Ok(expected) = decode_integrity_bytes(&frame[ck_start..ck_start + ck_len], codec)
        else {
            return false;
        };
        let Ok(actual) = eval_integrity(alg, &frame[start..ck_start]) else {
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
    min_len: usize,
    max_start: usize,
    is_var_len: bool,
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
        if min_len <= ck_len + 2 {
            continue;
        }
        let min_target_start = min_len - 1 - ck_len;
        if min_target_start <= 1 {
            continue;
        }
        for &codec in codecs {
            let Some(targets) = decode_tail_targets(sample, ck_len, codec) else {
                continue;
            };
            let mask = (1u32 << width_bits) - 1;
            if targets.iter().any(|&val| val > mask) {
                continue;
            }
            if let Some(solved) = try_crc_candidates(&CrcSearchCtx {
                sample,
                full_frames,
                min_len,
                max_start,
                ck_len,
                width_bits,
                codec,
                targets: &targets,
                is_var_len,
            }) {
                return Some(solved);
            }
        }
    }
    None
}

fn decode_tail_targets(
    frames: &[Vec<u8>],
    ck_len: usize,
    codec: IntegrityCodec,
) -> Option<Vec<u32>> {
    let tail_total = 1 + ck_len;
    let mut out = Vec::with_capacity(frames.len());
    for frame in frames {
        if frame.len() < tail_total {
            return None;
        }
        let start = frame.len() - tail_total;
        let slice = &frame[start..start + ck_len];
        out.push(decode_integrity_bytes(slice, codec).ok()?);
    }
    Some(out)
}

struct CrcSearchCtx<'a> {
    sample: &'a [Vec<u8>],
    full_frames: &'a [Vec<u8>],
    min_len: usize,
    max_start: usize,
    ck_len: usize,
    width_bits: u8,
    codec: IntegrityCodec,
    targets: &'a [u32],
    is_var_len: bool,
}

fn try_crc_candidates(ctx: &CrcSearchCtx<'_>) -> Option<SolvedIntegrity> {
    let target_span = make_target_span(ctx.min_len, ctx.ck_len, ctx.is_var_len);
    let tail_total = 1 + ctx.ck_len;
    let min_target_start = ctx.min_len - tail_total;
    let start_cands = build_start_candidates(ctx.max_start, min_target_start);

    for start in start_cands {
        if min_target_start <= start {
            continue;
        }
        let min_distinct = if ctx.is_var_len && ctx.width_bits <= 8 {
            5
        } else {
            4
        };
        if ctx.is_var_len
            && distinct_slice_cnt(ctx.full_frames, start, ctx.ck_len, min_distinct) < min_distinct
        {
            continue;
        }
        let input_span = FrameSpan::new(start, tail_total);
        let slices: Vec<&[u8]> = ctx
            .sample
            .iter()
            .map(|f| &f[start..f.len() - tail_total])
            .collect();

        for in_bits in [7u8, 8u8] {
            for reflect in [false, true] {
                // Sub-solver B1: exact differential GCD (all fixed-length clusters + init=0 varlen clusters).
                if let Some(poly) =
                    solve_poly_gcd_direct(&slices, ctx.width_bits, in_bits, reflect, ctx.targets)
                {
                    let alg_zero = IntegrityAlgebra::PolyCrc {
                        width_bits: ctx.width_bits,
                        in_bits_per_byte: in_bits,
                        poly,
                        init: 0,
                        xor_out: 0,
                        reflect,
                    };
                    if let Ok(base_crc) = eval_integrity(alg_zero, slices[0]) {
                        let xor_out = base_crc ^ ctx.targets[0];
                        let alg = IntegrityAlgebra::PolyCrc {
                            width_bits: ctx.width_bits,
                            in_bits_per_byte: in_bits,
                            poly,
                            init: 0,
                            xor_out,
                            reflect,
                        };
                        if all_varlen_match(ctx.sample, start, ctx.ck_len, alg, ctx.targets)
                            && verify_varlen_codec(
                                ctx.full_frames,
                                start,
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

                // Sub-solver B2: cross-length GF(2) resultant elimination for arbitrary non-zero init.
                if ctx.is_var_len
                    && let Some(alg) =
                        solve_varlen_poly_crc_with_init(ctx, &slices, start, in_bits, reflect)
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
    None
}

fn solve_poly_gcd_direct(
    slices: &[&[u8]],
    width_bits: u8,
    in_bits: u8,
    reflect: bool,
    targets: &[u32],
) -> Option<u32> {
    let width = usize::from(width_bits);
    let f0 = build_frame_poly(slices[0], targets[0], width, in_bits, reflect);
    let mut g = Gf2Poly::zero();
    let mut diff_cnt = 0usize;

    for idx in 1..slices.len() {
        let same_slice = slices[idx] == slices[0];
        if same_slice {
            if targets[idx] != targets[0] {
                return None;
            }
            continue;
        }
        let fk = build_frame_poly(slices[idx], targets[idx], width, in_bits, reflect);
        let mut bk = fk;
        bk.xor_shifted(&f0, 0);
        if bk.is_zero() {
            continue;
        }
        diff_cnt += 1;
        g = if g.is_zero() { bk } else { Gf2Poly::gcd(g, bk) };
        if g.degree().is_none_or(|deg| deg < width) {
            return None;
        }
    }

    if diff_cnt < 2 {
        return None;
    }
    if let Some(tz) = g.trailing_zero_bits()
        && tz > 0
    {
        g = g.shr_exact(tz);
    }
    extract_candidate_poly(&g, width_bits, 4, |poly| {
        verify_direct_diff_poly(slices, width_bits, in_bits, reflect, poly, targets)
    })
}

fn pick_anchor_idx(slices: &[&[u8]]) -> usize {
    let mut best_idx = 0usize;
    let mut best_cnt = 0usize;
    let mut best_len = usize::MAX;
    for (idx, &slice) in slices.iter().enumerate() {
        let len = slice.len();
        let cnt = slices
            .iter()
            .fold(0usize, |acc, &item| acc + usize::from(item.len() == len));
        if cnt > best_cnt || (cnt == best_cnt && len < best_len) {
            best_idx = idx;
            best_cnt = cnt;
            best_len = len;
        }
    }
    best_idx
}

fn solve_varlen_poly_crc_with_init(
    ctx: &CrcSearchCtx<'_>,
    slices: &[&[u8]],
    start: usize,
    in_bits: u8,
    reflect: bool,
) -> Option<IntegrityAlgebra> {
    let width = usize::from(ctx.width_bits);
    let anchor = pick_anchor_idx(slices);
    let base_slice = slices[anchor];
    let base_bits = base_slice.len() * usize::from(in_bits);
    let base_target = ctx.targets[anchor];
    let f0 = build_frame_poly(base_slice, base_target, width, in_bits, reflect);

    let mut g = Gf2Poly::zero();
    let mut eq_cnt = 0usize;
    let mut cross_terms: Vec<(usize, Gf2Poly)> = Vec::new();

    for (idx, &slice) in slices.iter().enumerate() {
        if idx == anchor {
            continue;
        }
        if slice == base_slice {
            if ctx.targets[idx] != base_target {
                return None;
            }
            continue;
        }
        let mut bk = build_frame_poly(slice, ctx.targets[idx], width, in_bits, reflect);
        bk.xor_shifted(&f0, 0);
        let k_bits = slice.len() * usize::from(in_bits);
        if k_bits == base_bits {
            if !bk.is_zero() {
                eq_cnt += 1;
                g = if g.is_zero() { bk } else { Gf2Poly::gcd(g, bk) };
                if g.degree().is_none_or(|deg| deg < width) {
                    return None;
                }
            }
        } else if k_bits <= 4096 && base_bits <= 4096 {
            cross_terms.push((k_bits, bk));
        }
    }

    if cross_terms.len() >= 2 && eq_cnt < 2 {
        let max_pairs = 12usize;
        let mut pair_cnt = 0usize;
        for j in 1..cross_terms.len() {
            if pair_cnt >= max_pairs {
                break;
            }
            let pairs: &[(usize, usize)] = if j >= 2 {
                &[(0, j), (j - 1, j)]
            } else {
                &[(0, j)]
            };
            for &(a_idx, b_idx) in pairs {
                let (ka, ref ba) = cross_terms[a_idx];
                let (kb, ref bb) = cross_terms[b_idx];
                if ka == kb {
                    let mut diff_b = ba.clone();
                    diff_b.xor_shifted(bb, 0);
                    if !diff_b.is_zero() {
                        eq_cnt += 1;
                        g = if g.is_zero() {
                            diff_b
                        } else {
                            Gf2Poly::gcd(g, diff_b)
                        };
                    }
                } else {
                    let aa = build_binomial_poly(ka, base_bits);
                    let ab = build_binomial_poly(kb, base_bits);
                    let d = Gf2Poly::gcd(aa.clone(), ab.clone());
                    let aa_red = div_exact(&aa, &d);
                    let ab_red = div_exact(&ab, &d);
                    let mut res = ab_red.mul(ba);
                    res.xor_shifted(&aa_red.mul(bb), 0);
                    if !res.is_zero() {
                        eq_cnt += 1;
                        g = if g.is_zero() {
                            res
                        } else {
                            Gf2Poly::gcd(g, res)
                        };
                    }
                }
                pair_cnt += 1;
                if g.degree().is_some_and(|deg| deg < width) {
                    return None;
                }
            }
        }
    }

    if eq_cnt < 2 {
        return None;
    }
    if let Some(tz) = g.trailing_zero_bits()
        && tz > 0
    {
        g = g.shr_exact(tz);
    }
    let mask = (1u32 << ctx.width_bits) - 1;
    let g_deg = g.degree()?;
    if g_deg < width || g_deg - width > 6 {
        return None;
    }

    let extra = g_deg - width;
    let limit = 1u64 << extra;
    for low in 0..limit {
        let cof = Gf2Poly::from_u64((1u64 << extra) | low);
        if !g.rem(&cof).is_zero() {
            continue;
        }
        let quot = div_exact(&g, &cof);
        if quot.degree() != Some(width) {
            continue;
        }
        let poly = (quot.to_u64_low() as u32) & mask;
        if let Some((init, xor_out)) = solve_gf2_init_xor(
            slices,
            ctx.targets,
            anchor,
            ctx.width_bits,
            in_bits,
            reflect,
            poly,
        ) {
            let alg = IntegrityAlgebra::PolyCrc {
                width_bits: ctx.width_bits,
                in_bits_per_byte: in_bits,
                poly,
                init,
                xor_out,
                reflect,
            };
            if all_varlen_match(ctx.sample, start, ctx.ck_len, alg, ctx.targets)
                && verify_varlen_codec(ctx.full_frames, start, ctx.ck_len, ctx.codec, alg)
            {
                return Some(alg);
            }
        }
    }
    None
}

fn build_binomial_poly(deg_a: usize, deg_b: usize) -> Gf2Poly {
    let mut poly = Gf2Poly::zero();
    poly.set_bit(deg_a);
    poly.set_bit(deg_b);
    poly.trim();
    poly
}

fn extract_candidate_poly<F>(
    g: &Gf2Poly,
    width_bits: u8,
    max_extra: usize,
    mut check: F,
) -> Option<u32>
where
    F: FnMut(u32) -> bool,
{
    let width = usize::from(width_bits);
    let g_deg = g.degree()?;
    if g_deg < width {
        return None;
    }
    let mask = (1u32 << width_bits) - 1;
    if g_deg == width {
        let poly = (g.to_u64_low() as u32) & mask;
        return check(poly).then_some(poly);
    }
    let extra = g_deg - width;
    if extra <= max_extra {
        let limit = 1u64 << extra;
        for low in 0..limit {
            let cof = Gf2Poly::from_u64((1u64 << extra) | low);
            if g.rem(&cof).is_zero() {
                let quot = div_exact(g, &cof);
                if quot.degree() == Some(width) {
                    let poly = (quot.to_u64_low() as u32) & mask;
                    if check(poly) {
                        return Some(poly);
                    }
                }
            }
        }
    }
    None
}

fn u32_parity(mut val: u32) -> u32 {
    val ^= val >> 16;
    val ^= val >> 8;
    val ^= val >> 4;
    val ^= val >> 2;
    val ^= val >> 1;
    val & 1
}

fn solve_gf2_init_xor(
    slices: &[&[u8]],
    targets: &[u32],
    anchor: usize,
    width_bits: u8,
    in_bits: u8,
    reflect: bool,
    poly: u32,
) -> Option<(u32, u32)> {
    let width = usize::from(width_bits);
    let max_slice_len = slices.iter().map(|s| s.len()).max().unwrap_or(0);
    let zeros = vec![0u8; max_slice_len];
    let mut z_cache: Vec<(usize, [u32; 32])> = Vec::new();
    let mut get_z = |len: usize| -> Result<[u32; 32], ()> {
        if let Some((_, arr)) = z_cache.iter().find(|(k, _)| *k == len) {
            return Ok(*arr);
        }
        let mut basis = [0u32; 32];
        for (bit_idx, slot) in basis.iter_mut().enumerate().take(width) {
            let alg = IntegrityAlgebra::PolyCrc {
                width_bits,
                in_bits_per_byte: in_bits,
                poly,
                init: 1u32 << bit_idx,
                xor_out: 0,
                reflect,
            };
            *slot = eval_integrity(alg, &zeros[..len]).map_err(|_| ())?;
        }
        z_cache.push((len, basis));
        Ok(basis)
    };

    let alg_zero = IntegrityAlgebra::PolyCrc {
        width_bits,
        in_bits_per_byte: in_bits,
        poly,
        init: 0,
        xor_out: 0,
        reflect,
    };
    let e0_anchor = eval_integrity(alg_zero, slices[anchor]).ok()?;
    let z_anchor = get_z(slices[anchor].len()).ok()?;

    let mut pivot_mask = [0u32; 32];
    let mut pivot_rhs = [0u32; 32];

    for (idx, &slice) in slices.iter().enumerate() {
        if idx == anchor {
            continue;
        }
        let e0_curr = eval_integrity(alg_zero, slice).ok()?;
        let z_curr = get_z(slice.len()).ok()?;
        let rhs_vec = (targets[idx] ^ targets[anchor]) ^ (e0_curr ^ e0_anchor);

        for row in 0..width {
            let mut coeff = 0u32;
            for col in 0..width {
                if (((z_curr[col] ^ z_anchor[col]) >> row) & 1) != 0 {
                    coeff |= 1u32 << col;
                }
            }
            let mut rhs_bit = (rhs_vec >> row) & 1;
            while coeff != 0 {
                let lead = 31 - coeff.leading_zeros() as usize;
                if pivot_mask[lead] != 0 {
                    coeff ^= pivot_mask[lead];
                    rhs_bit ^= pivot_rhs[lead];
                } else {
                    pivot_mask[lead] = coeff;
                    pivot_rhs[lead] = rhs_bit;
                    break;
                }
            }
            if coeff == 0 && rhs_bit != 0 {
                return None;
            }
        }
    }

    let mut init = 0u32;
    for col in 0..width {
        if pivot_mask[col] != 0 {
            let lower = pivot_mask[col] & !(1u32 << col);
            let rhs_bit = pivot_rhs[col] ^ u32_parity(lower & init);
            if rhs_bit != 0 {
                init |= 1u32 << col;
            }
        }
    }

    let alg_init = IntegrityAlgebra::PolyCrc {
        width_bits,
        in_bits_per_byte: in_bits,
        poly,
        init,
        xor_out: 0,
        reflect,
    };
    let anchor_crc = eval_integrity(alg_init, slices[anchor]).ok()?;
    let xor_out = anchor_crc ^ targets[anchor];
    Some((init, xor_out))
}

fn build_frame_poly(
    slice: &[u8],
    target_crc: u32,
    width: usize,
    in_bits: u8,
    reflect: bool,
) -> Gf2Poly {
    let total_bits = slice.len() * usize::from(in_bits);
    let mut poly = Gf2Poly::from_u64(u64::from(target_crc));
    for (byte_idx, &byte) in slice.iter().enumerate() {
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

fn verify_direct_diff_poly(
    slices: &[&[u8]],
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
    let Ok(r0) = eval_integrity(alg, slices[0]) else {
        return false;
    };
    for idx in 1..slices.len() {
        let Ok(ri) = eval_integrity(alg, slices[idx]) else {
            return false;
        };
        if (ri ^ r0) != (targets[idx] ^ targets[0]) {
            return false;
        }
    }
    true
}

fn all_varlen_match(
    frames: &[Vec<u8>],
    start: usize,
    ck_len: usize,
    alg: IntegrityAlgebra,
    targets: &[u32],
) -> bool {
    let tail_total = 1 + ck_len;
    for (frame, &expected) in frames.iter().zip(targets.iter()) {
        if frame.len() <= start + tail_total {
            return false;
        }
        let end = frame.len() - tail_total;
        let Ok(actual) = eval_integrity(alg, &frame[start..end]) else {
            return false;
        };
        if actual != expected {
            return false;
        }
    }
    true
}
