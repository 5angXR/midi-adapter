use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::error::BridgeError;

/// Starts a loopback-only HTTP/1.1 static file server for the built Web Workbench.
pub async fn start_static_web_server(
    bind_addr: SocketAddr,
    web_dir: PathBuf,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<SocketAddr, BridgeError> {
    if !bind_addr.ip().is_loopback() {
        return Err(BridgeError::NonLoopbackBind(format!("{bind_addr}")));
    }
    let root = Arc::new(std::fs::canonicalize(&web_dir)?);
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;

    tokio::spawn(async move {
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else {
                        break;
                    };
                    let root_c = Arc::clone(&root);
                    tokio::spawn(async move {
                        let _ = serve_http_conn(stream, &root_c).await;
                    });
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });

    Ok(local_addr)
}

async fn serve_http_conn(mut stream: TcpStream, root: &Path) -> Result<(), BridgeError> {
    let mut req_buf = [0u8; 4096];
    let n = stream.read(&mut req_buf).await?;
    if n == 0 {
        return Ok(());
    }
    let req_str = core::str::from_utf8(&req_buf[..n]).unwrap_or("");
    let first_line = req_str.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");
    if method != "GET" && method != "HEAD" {
        write_err(&mut stream, "405 Method Not Allowed", b"method not allowed").await?;
        return Ok(());
    }

    let path_only = raw_target.split('?').next().unwrap_or("/");
    let rel = path_only.trim_start_matches('/');
    if rel.contains("..") || rel.contains('\\') {
        write_err(&mut stream, "403 Forbidden", b"forbidden").await?;
        return Ok(());
    }
    let rel_path = if rel.is_empty() { "index.html" } else { rel };
    let candidate = root.join(rel_path);
    let Ok(canonical) = std::fs::canonicalize(&candidate) else {
        write_err(&mut stream, "404 Not Found", b"not found").await?;
        return Ok(());
    };
    if !canonical.starts_with(root) || !canonical.is_file() {
        write_err(&mut stream, "403 Forbidden", b"forbidden").await?;
        return Ok(());
    }

    let body = tokio::fs::read(&canonical).await?;
    let mime = mime_for_path(&canonical);
    let hdr = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(hdr.as_bytes()).await?;
    if method == "GET" {
        stream.write_all(&body).await?;
    }
    Ok(())
}

async fn write_err(stream: &mut TcpStream, status: &str, body: &[u8]) -> Result<(), BridgeError> {
    let hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(hdr.as_bytes()).await?;
    stream.write_all(body).await?;
    Ok(())
}

fn mime_for_path(path: &Path) -> &'static str {
    match path.extension().and_then(|ext| ext.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("js") | Some("mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("wasm") => "application/wasm",
        Some("json") => "application/json; charset=utf-8",
        Some("webmanifest") => "application/manifest+json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        _ => "application/octet-stream",
    }
}
