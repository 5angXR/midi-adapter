use alloc::vec::Vec;
use libm::log2;

/// Inferred structural role of a byte column within a frame cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColRole {
    StaticHdr,
    SeqCtr,
    Payload,
    IntegrityCand,
    Eox,
}

/// Column statistics produced by Stage 2 entropy and avalanche profiling.
#[derive(Debug, Clone, PartialEq)]
pub struct ColProfile {
    pub col: usize,
    pub entropy_bits: f64,
    pub avalanche_ratio: f64,
    pub role: ColRole,
}

/// Computes Shannon entropy, rolling-counter detection, and avalanche score per column.
pub fn profile_cluster(frames: &[Vec<u8>]) -> Vec<ColProfile> {
    let Some(first) = frames.first() else {
        return Vec::new();
    };
    let len = first.len();
    if frames.iter().any(|frame| frame.len() != len) {
        return Vec::new();
    }

    let mut profiles = Vec::with_capacity(len);
    for col in 0..len {
        let entropy_bits = column_entropy(frames, col);
        let is_seq = is_rolling_seq(frames, col);
        let avalanche_ratio = column_avalanche(frames, col);
        let role = classify_column(col, len, frames, entropy_bits, is_seq, avalanche_ratio);
        profiles.push(ColProfile {
            col,
            entropy_bits,
            avalanche_ratio,
            role,
        });
    }
    profiles
}

fn column_entropy(frames: &[Vec<u8>], col: usize) -> f64 {
    let mut freqs = [0u32; 256];
    for frame in frames {
        freqs[usize::from(frame[col])] += 1;
    }
    let total = frames.len() as f64;
    let mut ent = 0.0f64;
    for &cnt in &freqs {
        if cnt > 0 {
            let prob = f64::from(cnt) / total;
            ent -= prob * log2(prob);
        }
    }
    ent
}

fn is_rolling_seq(frames: &[Vec<u8>], col: usize) -> bool {
    if frames.len() < 3 {
        return false;
    }
    frames.windows(2).all(|pair| {
        let prev = i16::from(pair[0][col]);
        let curr = i16::from(pair[1][col]);
        (curr - prev).rem_euclid(128) == 1
    })
}

fn column_avalanche(frames: &[Vec<u8>], col: usize) -> f64 {
    if frames.len() < 2 {
        return 0.0;
    }
    let mut diff_sum = 0u32;
    let mut pairs = 0u32;
    for pair in frames.windows(2) {
        let xor_val = pair[0][col] ^ pair[1][col];
        // ast-grep-ignore: rust-naming-count
        diff_sum += xor_val.count_ones();
        pairs += 1;
    }
    if pairs == 0 {
        0.0
    } else {
        f64::from(diff_sum) / (f64::from(pairs) * 7.0)
    }
}

fn classify_column(
    col: usize,
    len: usize,
    frames: &[Vec<u8>],
    entropy_bits: f64,
    is_seq: bool,
    avalanche_ratio: f64,
) -> ColRole {
    if col + 1 == len && frames.iter().all(|frame| frame[col] == 0xF7) {
        return ColRole::Eox;
    }
    if entropy_bits == 0.0 {
        return ColRole::StaticHdr;
    }
    if is_seq {
        return ColRole::SeqCtr;
    }
    if col + 3 >= len && col + 1 < len && (entropy_bits >= 1.5 || avalanche_ratio >= 0.35) {
        return ColRole::IntegrityCand;
    }
    ColRole::Payload
}
