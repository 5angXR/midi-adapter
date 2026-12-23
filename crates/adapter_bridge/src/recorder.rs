use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::string::String as StrBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonVal, to_string as to_json_str};
use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, BufWriter};
use tokio::sync::{broadcast, watch};

use crate::error::BridgeError;
use crate::mitm::MidiPortBackend;
use crate::protocol::WireDir;

/// Default maximum capture log file size (512 MiB; `0` means unlimited).
pub const DEFAULT_RECORD_MAX_BYTES: u64 = 512 * 1024 * 1024;

/// Flush interval balancing throughput and crash-safety during bursts.
const RECORD_FLUSH_INTERVAL_MS: u64 = 250;

/// File opening policy controlling how existing capture JSONL files are handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordMode {
    #[default]
    AutoRoll,
    Append,
    Overwrite,
}

/// Optional packet-level filter applied while writing JSONL capture logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordFilter {
    pub bus: Option<u16>,
    pub dev_addr: Option<u16>,
    pub ignore_realtime: bool,
}

/// Prepared capture file handle plus resolved path and sequence/byte starting offsets.
pub struct PreparedRecordTarget {
    pub file: File,
    pub actual_path: PathBuf,
    pub init_seq: u64,
    pub init_bytes: u64,
}

#[derive(Debug, Serialize)]
struct RecordedLine<'a> {
    seq: u64,
    ts_us: u64,
    dir: &'a str,
    cable: u8,
    bus: u16,
    dev_addr: u16,
    len: usize,
    hex: StrBuf,
}

/// Summary returned when a JSONL recorder stops cleanly or reaches its byte cap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordStats {
    pub actual_path: PathBuf,
    pub frames_written: u64,
    pub bytes_written: u64,
    pub cap_reached: bool,
}

/// Opens a capture file according to `mode`, preventing accidental overwrites under `AutoRoll`.
pub async fn prepare_record_target(
    requested: &Path,
    mode: RecordMode,
) -> Result<PreparedRecordTarget, BridgeError> {
    if let Some(parent) = requested.parent()
        && !parent.as_os_str().is_empty()
    {
        tokio::fs::create_dir_all(parent).await?;
    }
    match mode {
        RecordMode::Overwrite => {
            let file = File::create(requested).await?;
            Ok(PreparedRecordTarget {
                file,
                actual_path: requested.to_path_buf(),
                init_seq: 0,
                init_bytes: 0,
            })
        }
        RecordMode::Append => {
            let (init_seq, init_bytes) = scan_existing_jsonl(requested).await;
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(requested)
                .await?;
            Ok(PreparedRecordTarget {
                file,
                actual_path: requested.to_path_buf(),
                init_seq,
                init_bytes,
            })
        }
        RecordMode::AutoRoll => match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(requested)
            .await
        {
            Ok(file) => Ok(PreparedRecordTarget {
                file,
                actual_path: requested.to_path_buf(),
                init_seq: 0,
                init_bytes: 0,
            }),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                let stamp = format_utc_stamp(SystemTime::now());
                for suffix_idx in 0u32..10_000 {
                    let cand = build_rolled_path(requested, &stamp, suffix_idx);
                    match OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&cand)
                        .await
                    {
                        Ok(file) => {
                            return Ok(PreparedRecordTarget {
                                file,
                                actual_path: cand,
                                init_seq: 0,
                                init_bytes: 0,
                            });
                        }
                        Err(roll_err) if roll_err.kind() == ErrorKind::AlreadyExists => continue,
                        Err(roll_err) => return Err(roll_err.into()),
                    }
                }
                Err(BridgeError::Midi(StrBuf::from(
                    "unable to allocate unique capture filename",
                )))
            }
            Err(err) => Err(err.into()),
        },
    }
}

/// Records all tapped bidirectional MIDI/SysEx frames to a JSONL file using `AutoRoll`.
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

/// Records tapped MIDI/SysEx frames matching `filter` using `AutoRoll` anti-overwrite protection.
pub async fn record_tap_jsonl_filtered(
    path: PathBuf,
    max_bytes: u64,
    filter: RecordFilter,
    cnt_atomic: Arc<AtomicU64>,
    backend: Arc<dyn MidiPortBackend>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<RecordStats, BridgeError> {
    let target = prepare_record_target(&path, RecordMode::AutoRoll).await?;
    record_tap_prepared(target, max_bytes, filter, cnt_atomic, backend, shutdown_rx).await
}

/// Records tapped MIDI/SysEx frames into a pre-opened `PreparedRecordTarget`.
/// Pass `max_bytes == 0` for unlimited recording.
pub async fn record_tap_prepared(
    target: PreparedRecordTarget,
    max_bytes: u64,
    filter: RecordFilter,
    cnt_atomic: Arc<AtomicU64>,
    backend: Arc<dyn MidiPortBackend>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<RecordStats, BridgeError> {
    let actual_path = target.actual_path;
    let mut writer = BufWriter::with_capacity(64 * 1024, target.file);
    let mut tap_rx = backend.subscribe_taps();
    let mut seq = target.init_seq;
    let mut frames_written = 0u64;
    let mut bytes_written = target.init_bytes;
    let mut cap_reached = false;
    let mut dirty = false;
    let mut flush_tick = tokio::time::interval(Duration::from_millis(RECORD_FLUSH_INTERVAL_MS));
    flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    cnt_atomic.store(seq, Ordering::Relaxed);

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
                let next_seq = seq + 1;
                let dir = match evt.dir {
                    WireDir::HostToDev => "host_to_dev",
                    WireDir::DevToHost => "dev_to_host",
                    WireDir::RouterOut => "router_out",
                };
                let line = RecordedLine {
                    seq: next_seq,
                    ts_us: evt.ts_us,
                    dir,
                    cable: evt.cable,
                    bus: evt.bus,
                    dev_addr: evt.dev_addr,
                    len: evt.bytes.len(),
                    hex: format_hex(&evt.bytes),
                };
                let encoded = to_json_str(&line)?;
                let line_len = (encoded.len() + 1) as u64;
                if max_bytes > 0 && bytes_written.saturating_add(line_len) > max_bytes {
                    cap_reached = true;
                    break;
                }
                writer.write_all(encoded.as_bytes()).await?;
                writer.write_all(b"\n").await?;
                seq = next_seq;
                frames_written += 1;
                bytes_written += line_len;
                dirty = true;
                cnt_atomic.store(seq, Ordering::Relaxed);
            }
            _ = flush_tick.tick() => {
                if dirty {
                    writer.flush().await?;
                    dirty = false;
                }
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
        actual_path,
        frames_written,
        bytes_written,
        cap_reached,
    })
}

async fn scan_existing_jsonl(path: &Path) -> (u64, u64) {
    let Ok(meta) = tokio::fs::metadata(path).await else {
        return (0, 0);
    };
    let init_bytes = meta.len();
    let Ok(file) = File::open(path).await else {
        return (0, init_bytes);
    };
    let mut reader = BufReader::new(file);
    let mut line_buf = StrBuf::new();
    let mut max_seq = 0u64;
    let mut non_empty_cnt = 0u64;
    while let Ok(read_n) = reader.read_line(&mut line_buf).await {
        if read_n == 0 {
            break;
        }
        let trimmed = line_buf.trim();
        if !trimmed.is_empty() {
            non_empty_cnt += 1;
            if let Ok(parsed) = serde_json::from_str::<JsonVal>(trimmed)
                && let Some(row_seq) = parsed.get("seq").and_then(|v| v.as_u64())
            {
                max_seq = max_seq.max(row_seq);
            }
        }
        line_buf.clear();
    }
    (max_seq.max(non_empty_cnt), init_bytes)
}

fn build_rolled_path(requested: &Path, stamp: &str, suffix_idx: u32) -> PathBuf {
    let stem = requested
        .file_stem()
        // ast-grep-ignore: rust-naming-string
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| StrBuf::from("capture"));
    let ext = requested
        .extension()
        // ast-grep-ignore: rust-naming-string
        .map(|e| e.to_string_lossy().into_owned())
        .unwrap_or_default();
    let file_name = if suffix_idx == 0 {
        if ext.is_empty() {
            format!("{stem}-{stamp}")
        } else {
            format!("{stem}-{stamp}.{ext}")
        }
    } else if ext.is_empty() {
        format!("{stem}-{stamp}-{suffix_idx}")
    } else {
        format!("{stem}-{stamp}-{suffix_idx}.{ext}")
    };
    match requested.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(file_name),
        _ => PathBuf::from(file_name),
    }
}

fn format_utc_stamp(now: SystemTime) -> StrBuf {
    let secs = now
        .duration_since(UNIX_EPOCH)
        .map(|dur| dur.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let tod = secs % 86_400;
    let hour = tod / 3600;
    let min = (tod % 3600) / 60;
    let sec = tod % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}{month:02}{day:02}-{hour:02}{min:02}{sec:02}")
}

// Howard Hinnant's Euclidean civil-date conversion from days since 1970-01-01.
fn civil_from_days(z_days: i64) -> (i64, u32, u32) {
    let z = z_days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    (year, month as u32, day as u32)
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
