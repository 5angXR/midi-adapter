use adapter_core::CoreError;
use thiserror::Error;

/// Unified error type for `adapter_infer` APRE algorithms.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum InferError {
    #[error("insufficient samples for inference")]
    InsufficientSamples,
    #[error("no consistent integrity algorithm found")]
    NoIntegritySolution,
    #[error("no matching bit lens candidate found")]
    NoLensSolution,
    #[error("core protocol error: {0}")]
    Core(#[from] CoreError),
}
