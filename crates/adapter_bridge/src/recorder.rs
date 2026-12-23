use std::path::PathBuf;
use std::string::String as StrBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use serde_json::to_string as to_json_str;
use tokio::fs::File;
use tokio::io::{AsyncWriteExt, BufWriter};
use tokio::sync::{broadcast, watch};

use crate::error::BridgeError;
use crate::mitm::MidiPortBackend;
use crate::protocol::WireDir;

/// Default maximum capture log file size (64 MiB covers typical multi-MB MCU firmware updates).
pub const DEFAULT_RECORD_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Optional packet-level filter applied while writing JSONL capture logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordFilter {
    pub bus: Option<u16>,
    pub dev_addr: Option<u16>,
    pub ignore_realtime: bool,
}

#[derive(Debug, Serialize)]
struct RecordedLine<'a> {
    seq: u64,
    ts_us: u64,
    dir: &'a str,
    cable: u8,
    bus: u16,
    dev_addr: u16,
    hex: StrBuf,
    bytes: &'a [u8],
}

/// Summary returned when a bounded JSONL recorder stops cleanly or reaches its byte cap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordStats {
    pub frames_written: u64,
    pub bytes_written: u64,
    pub cap_reached: bool,
}

/// Records all tapped bidirectional MIDI/SysEx frames to a bounded JSONL file.
pub async fn record_tap_jsonl(
    path: PathBuf,
    max_bytes: u64,
    backend: Arc<dyn MidiPortBackend>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<RecordStats, BridgeError> {
    let cnt_atomic = Arc::new(AtomicU64::new(0));
    record_tap_jsonl_filtered(
        path,
        max_bytes,
        RecordFilter {
            bus: None,
            dev_addr: None,
            ignore_realtime: false,
        },
        cnt_atomic,
        backend,
        shutdown_rx,
    )
    .await
}

/// Records tapped MIDI/SysEx frames matching `filter` to a bounded JSONL file, updating `cnt_atomic`.
pub async fn record_tap_jsonl_filtered(
    path: PathBuf,
    max_bytes: u64,
    filter: RecordFilter,
    cnt_atomic: Arc<AtomicU64>,
    backend: Arc<dyn MidiPortBackend>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<RecordStats, BridgeError> {
    let file = File::create(&path).await?;
    let mut writer = BufWriter::new(file);
    let mut tap_rx = backend.subscribe_taps();
    let mut seq = 0u64;
    let mut bytes_written = 0u64;
    let mut cap_reached = false;

    loop {
        tokio::select! {
            evt_res = tap_rx.recv() => {
                let evt = match evt_res {
                    Ok(item) => item,
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                };
                if filter.ignore_realtime && evt.bytes.len() == 1 && evt.bytes[0] >= 0xF8 {
                    continue;
                }
                if let Some(want_bus) = filter.bus
                    && evt.bus != want_bus
                {
                    continue;
                }
                if let Some(want_addr) = filter.dev_addr
                    && evt.dev_addr != want_addr
                {
                    continue;
                }
                seq += 1;
                let dir = match evt.dir {
                    WireDir::HostToDev => "host_to_dev",
                    WireDir::DevToHost => "dev_to_host",
                    WireDir::RouterOut => "router_out",
                };
                let line = RecordedLine {
                    seq,
                    ts_us: evt.ts_us,
                    dir,
                    cable: evt.cable,
                    bus: evt.bus,
                    dev_addr: evt.dev_addr,
                    hex: format_hex(&evt.bytes),
                    bytes: &evt.bytes,
                };
                let encoded = to_json_str(&line)?;
                let line_len = (encoded.len() + 1) as u64;
                if bytes_written.saturating_add(line_len) > max_bytes {
                    cap_reached = true;
                    break;
                }
                writer.write_all(encoded.as_bytes()).await?;
                writer.write_all(b"\n").await?;
                writer.flush().await?;
                bytes_written += line_len;
                cnt_atomic.store(seq, Ordering::Relaxed);
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }
    writer.flush().await?;
    Ok(RecordStats {
        frames_written: if cap_reached {
            seq.saturating_sub(1)
        } else {
            seq
        },
        bytes_written,
        cap_reached,
    })
}

fn format_hex(bytes: &[u8]) -> StrBuf {
    let mut out = StrBuf::with_capacity(bytes.len() * 3);
    for (idx, byte) in bytes.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        out.push_str(&format!("{byte:02X}"));
    }
    out
}
