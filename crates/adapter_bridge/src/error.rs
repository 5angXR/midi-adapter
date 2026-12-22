use std::string::String as StrBuf;

use adapter_core::CoreError;
use adapter_router::RouterError;
use thiserror::Error;

/// Unified error type for `adapter_bridge` native daemon operations.
#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("bridge server refuses non-loopback bind address: {0}")]
    NonLoopbackBind(StrBuf),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("websocket error: {0}")]
    Ws(StrBuf),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("midi port error: {0}")]
    Midi(StrBuf),
    #[error("wasm plugin error: {0}")]
    WasmPlugin(StrBuf),
    #[error("core protocol error: {0}")]
    Core(#[from] CoreError),
    #[error("router error: {0}")]
    Router(#[from] RouterError),
}
