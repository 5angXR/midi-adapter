mod chunk_helpers;
mod chunk_learner;
mod learners;
mod synth;
mod types;

use alloc::boxed::Box;
use alloc::string::String as StrBuf;
use alloc::vec::Vec;

pub(crate) use chunk_helpers::{common_prefix_len, format_hex, is_sysex};
pub use chunk_learner::ChunkStreamLearner;
pub use learners::{HandshakePairLearner, UnsolicitedNotifyLearner, UsbReconnectLearner};
pub use synth::synthesize_tx_spec;
pub use types::{
    AnnotationScope, BitSlice, DirectedFrame, FieldAnnotation, FieldCodec, FieldConstraint,
    FieldRole, LearnerCtx, LearnerFinding, ProtocolLearner, UserAnnotations,
};

/// Pluggable registry holding ordered `ProtocolLearner` implementations.
pub struct LearnerRegistry {
    learners: Vec<Box<dyn ProtocolLearner>>,
}

impl LearnerRegistry {
    /// Creates an empty learner registry.
    pub fn new() -> Self {
        Self {
            learners: Vec::new(),
        }
    }

    /// Creates a registry pre-populated with built-in transaction, chunk, notify, and reconnect learners.
    pub fn with_defaults() -> Self {
        let mut reg = Self::new();
        reg.register(Box::new(HandshakePairLearner));
        reg.register(Box::new(ChunkStreamLearner));
        reg.register(Box::new(UnsolicitedNotifyLearner));
        reg.register(Box::new(UsbReconnectLearner));
        reg
    }

    /// Registers a custom learner plugin into the registry.
    pub fn register(&mut self, learner: Box<dyn ProtocolLearner>) {
        self.learners.push(learner);
    }

    /// Lists `(id, description)` metadata for all registered learners.
    pub fn list_learners(&self) -> Vec<(StrBuf, StrBuf)> {
        self.learners
            .iter()
            .map(|item| (StrBuf::from(item.id()), StrBuf::from(item.desc())))
            .collect()
    }

    /// Runs every registered learner and returns findings sorted chronologically, placing
    /// `usb_reconnect` barriers right after the frame that triggered the reboot.
    pub fn run_all(&self, ctx: &LearnerCtx<'_>) -> Vec<LearnerFinding> {
        let mut out = Vec::new();
        for learner in &self.learners {
            out.extend(learner.analyze(ctx));
        }
        out.sort_by_key(|item| (item.first_seq, u8::from(item.kind == "usb_reconnect")));
        out
    }
}

impl Default for LearnerRegistry {
    fn default() -> Self {
        Self::with_defaults()
    }
}
