use alloc::string::String as StrBuf;
use thiserror::Error;

/// Unified error type for `adapter_core` protocol operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CoreError {
    #[error("frame span exceeds frame bounds")]
    SpanOutOfBounds,
    #[error("invalid integrity algebra configuration")]
    InvalidAlgebraCfg,
    #[error("invalid stream transform configuration")]
    InvalidTransformCfg,
    #[error("malformed protocol payload")]
    MalformedPayload,
    #[error("integrity mismatch: expected 0x{expected:x}, actual 0x{actual:x}")]
    IntegrityMismatch { expected: u32, actual: u32 },
    #[error("bit slice exceeds buffer bounds or width limit")]
    BitSliceOutOfBounds,
    #[error("scale conversion out of range")]
    ScaleOutOfRange,
    #[error("unknown envelope: {0}")]
    UnknownEnvelope(StrBuf),
    #[error("unknown parameter: {0}")]
    UnknownParam(StrBuf),
    #[error("unknown transaction: {0}")]
    UnknownTransaction(StrBuf),
    #[error("plugin hook unavailable for plugin_id {plugin_id}")]
    PluginUnavailable { plugin_id: u16 },
    #[error("failed to parse midispec: {0}")]
    SpecParseErr(StrBuf),
    #[error("failed to parse pcap capture: {0}")]
    PcapParseErr(StrBuf),
}
