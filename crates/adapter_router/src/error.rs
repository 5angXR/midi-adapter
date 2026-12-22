use alloc::string::String as StrBuf;

use adapter_core::CoreError;
use thiserror::Error;

/// Unified error type for `adapter_router` state routing and scheduling.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RouterError {
    #[error("unknown device: {0}")]
    UnknownDev(StrBuf),
    #[error("core protocol error: {0}")]
    Core(#[from] CoreError),
}
