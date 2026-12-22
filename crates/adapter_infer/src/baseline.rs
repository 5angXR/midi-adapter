use alloc::vec;
use alloc::vec::Vec;

/// Captured frame with monotonic millisecond timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimestampedFrame {
    pub ts_ms: u64,
    pub bytes: Vec<u8>,
}

/// Mask representing a recurring background frame (with optional rolling counter byte).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BgPattern {
    pub len: usize,
    /// `None` marks a wildcard/counter column that changes across repeats.
    pub fixed: Vec<Option<u8>>,
}

/// Collection of background heartbeat/polling patterns learned during quiet capture.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BackgroundMask {
    pub patterns: Vec<BgPattern>,
}

/// Homogeneous cluster of active frames sharing length and static prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameCluster {
    pub frame_len: usize,
    pub static_prefix: Vec<u8>,
    pub frames: Vec<Vec<u8>>,
}

impl BackgroundMask {
    /// Returns `true` if `frame` matches any learned background heartbeat pattern.
    pub fn is_background(&self, frame: &[u8]) -> bool {
        self.patterns.iter().any(|pat| {
            pat.len == frame.len()
                && pat
                    .fixed
                    .iter()
                    .zip(frame.iter())
                    .all(|(opt, &byte)| opt.is_none_or(|expected| expected == byte))
        })
    }
}

/// Extracts repeating background patterns (including 7-bit rolling sequence counters).
pub fn learn_quiet_mask(quiet_frames: &[TimestampedFrame], min_repeats: usize) -> BackgroundMask {
    let threshold = min_repeats.max(2);
    let mut by_len: Vec<(usize, Vec<&[u8]>)> = Vec::new();
    for tf in quiet_frames {
        if let Some((_, list)) = by_len.iter_mut().find(|(len, _)| *len == tf.bytes.len()) {
            list.push(tf.bytes.as_slice());
        } else {
            by_len.push((tf.bytes.len(), vec![tf.bytes.as_slice()]));
        }
    }

    let mut patterns = Vec::new();
    for (len, list) in by_len {
        if list.len() < threshold || len == 0 {
            continue;
        }
        // Group same-length frames that agree on all columns except at most 1 rolling byte.
        let mut groups: Vec<Vec<&[u8]>> = Vec::new();
        for &frame in &list {
            let mut placed = false;
            for grp in &mut groups {
                if differs_by_at_most_one(grp[0], frame) {
                    grp.push(frame);
                    placed = true;
                    break;
                }
            }
            if !placed {
                groups.push(vec![frame]);
            }
        }
        for grp in groups {
            if grp.len() < threshold {
                continue;
            }
            let fixed = build_bg_pattern(&grp, len);
            // Guard against masking an entire variable frame: require at least half fixed bytes.
            let fixed_cnt = fixed
                .iter()
                .fold(0usize, |acc, item| acc + usize::from(item.is_some()));
            if fixed_cnt * 2 >= len {
                patterns.push(BgPattern { len, fixed });
            }
        }
    }
    BackgroundMask { patterns }
}

fn differs_by_at_most_one(lhs: &[u8], rhs: &[u8]) -> bool {
    let diff_cnt = lhs
        .iter()
        .zip(rhs.iter())
        .fold(0usize, |acc, (a, b)| acc + usize::from(a != b));
    diff_cnt <= 1
}

fn build_bg_pattern(grp: &[&[u8]], len: usize) -> Vec<Option<u8>> {
    let mut fixed = Vec::with_capacity(len);
    for col in 0..len {
        let first = grp[0][col];
        let all_same = grp.iter().all(|frame| frame[col] == first);
        if all_same {
            fixed.push(Some(first));
        } else {
            let is_seq = grp.windows(2).all(|pair| {
                let prev = i16::from(pair[0][col]);
                let curr = i16::from(pair[1][col]);
                (curr - prev).rem_euclid(128) == 1
            });
            if is_seq {
                fixed.push(None);
            } else {
                fixed.push(Some(first));
            }
        }
    }
    fixed
}

/// Filters background noise frames and clusters active SysEx frames by length and prefix.
pub fn cluster_active_frames(frames: &[Vec<u8>], mask: &BackgroundMask) -> Vec<FrameCluster> {
    let mut by_len: Vec<(usize, Vec<Vec<u8>>)> = Vec::new();
    for frame in frames {
        if frame.len() < 3 || frame.first() != Some(&0xF0) || frame.last() != Some(&0xF7) {
            continue;
        }
        if mask.is_background(frame) {
            continue;
        }
        if let Some((_, group)) = by_len.iter_mut().find(|(len, _)| *len == frame.len()) {
            group.push(frame.clone());
        } else {
            by_len.push((frame.len(), vec![frame.clone()]));
        }
    }

    let mut clusters = Vec::new();
    for (frame_len, group) in by_len {
        // Sub-cluster by first 4 header bytes when present to separate distinct opcodes.
        let hdr_len = frame_len.clamp(1, 4);
        let mut sub: Vec<Vec<Vec<u8>>> = Vec::new();
        for frame in group {
            if let Some(bucket) = sub
                .iter_mut()
                .find(|bucket| bucket[0][..hdr_len] == frame[..hdr_len])
            {
                bucket.push(frame);
            } else {
                sub.push(vec![frame]);
            }
        }
        for frames in sub {
            let prefix = common_prefix(&frames);
            clusters.push(FrameCluster {
                frame_len,
                static_prefix: prefix,
                frames,
            });
        }
    }
    clusters
}

fn common_prefix(frames: &[Vec<u8>]) -> Vec<u8> {
    let Some(first) = frames.first() else {
        return Vec::new();
    };
    let mut len = 0usize;
    while len < first.len() {
        let byte = first[len];
        if frames.iter().all(|frame| frame[len] == byte) {
            len += 1;
        } else {
            break;
        }
    }
    first[..len].to_vec()
}
