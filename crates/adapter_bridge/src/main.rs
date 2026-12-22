use std::env;
use std::net::SocketAddr;
use std::string::String as StrBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use adapter_bridge::{BridgeCfg, MidirBackend, start_bridge_server};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr_str =
        env::var("ADAPTER_BRIDGE_ADDR").unwrap_or_else(|_| StrBuf::from("127.0.0.1:17440"));
    let bind_addr: SocketAddr = addr_str.parse()?;
    let token = env::var("ADAPTER_BRIDGE_TOKEN").unwrap_or_else(|_| generate_ephemeral_token());
    let origin_env = env::var("ADAPTER_BRIDGE_ORIGINS")
        .unwrap_or_else(|_| StrBuf::from("http://127.0.0.1:5173,http://localhost:5173"));
    let allowed_origins: Vec<StrBuf> = origin_env
        .split(',')
        .map(|part| StrBuf::from(part.trim()))
        .filter(|part| !part.is_empty())
        .collect();

    let cfg = BridgeCfg {
        bind_addr,
        auth_token: token.clone(),
        allowed_origins,
    };
    let backend = Arc::new(MidirBackend::new());
    let handle = start_bridge_server(cfg, backend).await?;
    println!(
        "adapter_bridge listening on ws://{}/?token={}",
        handle.local_addr(),
        token
    );
    tokio::signal::ctrl_c().await?;
    handle.shutdown();
    Ok(())
}

fn generate_ephemeral_token() -> StrBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|dur| dur.as_nanos())
        .unwrap_or(0);
    let pid = u128::from(std::process::id());
    format!("{:016x}{:016x}", nanos, pid)
}
