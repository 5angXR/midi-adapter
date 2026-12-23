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

/// Discovered `USBPcap` root-hub capture interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbpcapIf {
    pub path: StrBuf,
    pub desc: StrBuf,
}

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

/// Normalizes shorthand hub specifiers (`"1"`, `"USBPcap1"`, `"auto"`, or full device path).
pub fn normalize_usbpcap_target(raw: &str) -> StrBuf {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
        return StrBuf::from("auto");
    }
    if trimmed.chars().all(|ch| ch.is_ascii_digit()) {
        return format!(r"\\.\USBPcap{trimmed}");
    }
    if trimmed.starts_with("USBPcap") || trimmed.starts_with("usbpcap") {
        let suffix = &trimmed[7..];
        return format!(r"\\.\USBPcap{suffix}");
    }
    StrBuf::from(trimmed)
}

/// Parses `USBPcapCMD --extcap-interfaces` output into concrete root-hub interface descriptors.
pub fn parse_usbpcap_interfaces(text: &str) -> Vec<UsbpcapIf> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("interface ") {
            continue;
        }
        let path = extract_braced_field(trimmed, "value=");
        if let Some(path_str) = path {
            let desc =
                extract_braced_field(trimmed, "display=").unwrap_or_else(|| path_str.clone());
            out.push(UsbpcapIf {
                path: path_str,
                desc,
            });
        }
    }
    out
}

fn extract_braced_field(line: &str, key_prefix: &str) -> Option<StrBuf> {
    let mut rest = line;
    while let Some(open_idx) = rest.find('{') {
        let after_open = &rest[open_idx + 1..];
        let close_idx = after_open.find('}')?;
        let token = &after_open[..close_idx];
        if let Some(val_str) = token.strip_prefix(key_prefix) {
            let clean = val_str.trim();
            if !clean.is_empty() {
                return Some(StrBuf::from(clean));
            }
        }
        rest = &after_open[close_idx + 1..];
    }
    None
}

/// Lists all available `USBPcap` root-hub interfaces via `USBPcapCMD --extcap-interfaces`.
pub fn list_usbpcap_interfaces() -> Result<(PathBuf, Vec<UsbpcapIf>), BridgeError> {
    let exe = find_usbpcap_cmd().ok_or_else(|| {
        BridgeError::Midi(StrBuf::from(
            "USBPcapCMD not found in PATH, ProgramFiles, or Windows Registry (install USBPcap or set USBPCAP_CMD)",
        ))
    })?;
    let out = std::process::Command::new(&exe)
        .arg("--extcap-interfaces")
        .output()?;
    let stdout = StrBuf::from_utf8_lossy(&out.stdout);
    let ifs = parse_usbpcap_interfaces(&stdout);
    Ok((exe, ifs))
}

/// Builds the `USBPcapCMD` argument vector for live streaming of all devices on a USB root hub.
pub fn build_usbpcap_args(hub_dev: &str) -> [StrBuf; 5] {
    [
        StrBuf::from("-d"),
        StrBuf::from(hub_dev),
        StrBuf::from("-A"),
        StrBuf::from("-o"),
        StrBuf::from("-"),
    ]
}

/// Spawns `USBPcapCMD -d <hub_dev> -A -o -` using dynamic binary discovery and streams MIDI traffic.
pub fn spawn_usbpcap_stream(
    hub_dev: &str,
    backend: Arc<dyn MidiPortBackend>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(PathBuf, tokio::task::JoinHandle<Result<usize, BridgeError>>), BridgeError> {
    let exe = find_usbpcap_cmd().ok_or_else(|| {
        BridgeError::Midi(StrBuf::from(
            "USBPcapCMD not found in PATH, ProgramFiles, or Windows Registry (install USBPcap or set USBPCAP_CMD)",
        ))
    })?;
    let args = build_usbpcap_args(hub_dev);
    let mut child = Command::new(&exe)
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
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

/// Starts live `USBPcap` capture for either `"auto"` (all detected hubs) or a specific hub target.
pub fn start_usbpcap_capture(
    raw_target: &str,
    backend: Arc<dyn MidiPortBackend>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(PathBuf, Vec<StrBuf>), BridgeError> {
    let target = normalize_usbpcap_target(raw_target);
    if target == "auto" {
        let (exe, ifs) = list_usbpcap_interfaces()?;
        if ifs.is_empty() {
            return Err(BridgeError::Midi(format!(
                "USBPcapCMD found at {}, but no USBPcap root-hub interfaces exist. Install the USBPcap kernel driver (e.g. `winget install --id desowin.USBPcap`) and reboot Windows.",
                exe.display()
            )));
        }
        let mut active_hubs = Vec::with_capacity(ifs.len());
        for iface in ifs {
            let _ = spawn_usbpcap_stream(&iface.path, Arc::clone(&backend), shutdown_rx.clone())?;
            active_hubs.push(iface.path);
        }
        return Ok((exe, active_hubs));
    }
    let (exe, _task) = spawn_usbpcap_stream(&target, backend, shutdown_rx)?;
    Ok((exe, vec![target]))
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
