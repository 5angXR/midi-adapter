use std::env;
use std::path::PathBuf;
use std::process::Stdio;
use std::string::String as StrBuf;
use std::sync::Arc;

use adapter_core::{StreamingPcapReader, UsbDir};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::sync::watch;

use crate::error::BridgeError;
use crate::mitm::{MidiPortBackend, TapEvt};
use crate::protocol::WireDir;

const USBPCAP_BIN_NAMES: &[&str] = &["USBPcapCMD.exe", "USBPcapCMD"];

/// Continuously reads a live `USBPcapCMD -o -` / `dumpcap -w -` stream and emits tapped MIDI frames.
pub async fn pump_pcap_stream<R: AsyncRead + Unpin>(
    mut reader: R,
    backend: Arc<dyn MidiPortBackend>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<usize, BridgeError> {
    let mut parser = StreamingPcapReader::new();
    let mut buf = [0u8; 4096];
    let mut total_cnt = 0usize;

    loop {
        tokio::select! {
            read_res = reader.read(&mut buf) => {
                let n = read_res?;
                if n == 0 {
                    break;
                }
                let evts = parser.push(&buf[..n])?;
                for evt in evts {
                    let dir = match evt.dir {
                        UsbDir::HostToDev => WireDir::HostToDev,
                        UsbDir::DevToHost => WireDir::DevToHost,
                    };
                    backend.emit_tap(TapEvt {
                        dir,
                        cable: evt.cable,
                        ts_us: evt.ts_us,
                        bytes: evt.bytes,
                    });
                    total_cnt += 1;
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }
    Ok(total_cnt)
}

/// Locates `USBPcapCMD` across explicit env override, `PATH`, OS program directories, and Windows registry.
pub fn find_usbpcap_cmd() -> Option<PathBuf> {
    if let Some(explicit) = env::var_os("USBPCAP_CMD") {
        let cand = PathBuf::from(explicit);
        if cand.is_file() {
            return Some(cand);
        }
    }
    let mut dirs = Vec::new();
    if let Some(path_var) = env::var_os("PATH") {
        dirs.extend(env::split_paths(&path_var));
    }
    for env_key in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
        if let Some(base) = env::var_os(env_key) {
            let root = PathBuf::from(base);
            dirs.push(root.join("USBPcap"));
            dirs.push(root.join("Wireshark").join("extcap"));
        }
    }
    if let Some(reg_dir) = query_windows_usbpcap_dir() {
        dirs.push(reg_dir);
    }
    find_usbpcap_in_dirs(&dirs)
}

/// Searches candidate directories for a `USBPcapCMD` binary.
pub fn find_usbpcap_in_dirs(dirs: &[PathBuf]) -> Option<PathBuf> {
    for dir in dirs {
        for bin in USBPCAP_BIN_NAMES {
            let cand = dir.join(bin);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

/// Spawns `USBPcapCMD -d <hub_dev> -o -` using dynamic binary discovery and streams MIDI traffic.
pub fn spawn_usbpcap_stream(
    hub_dev: &str,
    backend: Arc<dyn MidiPortBackend>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(PathBuf, tokio::task::JoinHandle<Result<usize, BridgeError>>), BridgeError> {
    let exe = find_usbpcap_cmd().ok_or_else(|| {
        BridgeError::Midi(StrBuf::from(
            "USBPcapCMD not found in PATH, ProgramFiles, or Windows Registry (install Wireshark/USBPcap or set USBPCAP_CMD)",
        ))
    })?;
    let mut child = Command::new(&exe)
        .args(["-d", hub_dev, "-o", "-"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| BridgeError::Midi(StrBuf::from("failed to capture USBPcapCMD stdout")))?;
    let task = tokio::spawn(async move {
        let res = pump_pcap_stream(stdout, backend, shutdown_rx).await;
        let _ = child.kill().await;
        res
    });
    Ok((exe, task))
}

#[cfg(windows)]
fn query_windows_usbpcap_dir() -> Option<PathBuf> {
    for key in [
        r"HKLM\SOFTWARE\USBPcap",
        r"HKLM\SOFTWARE\WOW6432Node\USBPcap",
    ] {
        let Ok(out) = std::process::Command::new("reg")
            .args(["query", key, "/v", "InstallDir"])
            .output()
        else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        let text = StrBuf::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if let Some((_, rhs)) = line.split_once("REG_SZ") {
                let trimmed = rhs.trim();
                if !trimmed.is_empty() {
                    return Some(PathBuf::from(trimmed));
                }
            }
        }
    }
    None
}

#[cfg(not(windows))]
fn query_windows_usbpcap_dir() -> Option<PathBuf> {
    None
}
