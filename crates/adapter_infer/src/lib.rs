#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod assist;
pub mod baseline;
pub mod causal;
pub mod dissect;
pub mod error;
pub mod profile;
pub mod registry;
pub mod solver;

pub use assist::{
    AnnotationSuggestionDto, ColBehaviorDto, ColBehaviorKind, FrameAssistReport, FrameFamilyDto,
    SuggestionLayer, TimelineEntryDto, UsbPhaseDto, build_usb_phases, inspect_frames,
};
pub use baseline::{
    BackgroundMask, FrameCluster, TimestampedFrame, cluster_active_frames, learn_quiet_mask,
};
pub use causal::{
    InferredParam, MergeParamArgs, SynthSpecArgs, build_midpoint_replay, infer_monotonic_sweep,
    infer_snapshot_diff, infer_switch_toggle, merge_learned_param, synthesize_midispec,
};
pub use dissect::{
    DissectReport, DissectedFieldDto, FrameDissectDto, FrameDissectStatus, dissect_capture,
};
pub use error::InferError;
pub use profile::{ColProfile, ColRole, profile_cluster};
pub use registry::{
    AnnotationScope, BitSlice, ChunkStreamLearner, DirectedFrame, FieldAnnotation, FieldCodec,
    FieldConstraint, FieldRole, HandshakePairLearner, LearnerCtx, LearnerFinding, LearnerRegistry,
    ProtocolLearner, UnsolicitedNotifyLearner, UsbReconnectLearner, UserAnnotations,
    synthesize_tx_spec,
};
pub use solver::{SolvedIntegrity, solve_integrity};
