#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod baseline;
pub mod causal;
pub mod error;
pub mod profile;
pub mod solver;

pub use baseline::{
    BackgroundMask, FrameCluster, TimestampedFrame, cluster_active_frames, learn_quiet_mask,
};
pub use causal::{
    InferredParam, SynthSpecArgs, build_midpoint_replay, infer_monotonic_sweep,
    infer_snapshot_diff, infer_switch_toggle, synthesize_midispec,
};
pub use error::InferError;
pub use profile::{ColProfile, ColRole, profile_cluster};
pub use solver::{SolvedIntegrity, solve_integrity};
