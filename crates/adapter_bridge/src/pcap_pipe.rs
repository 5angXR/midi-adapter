use std::env;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::string::String as StrBuf;
use std::sync::Arc;

use adapter_core::{StreamingPcapReader, UsbDir};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::sync::watch;

use crate::error::BridgeError;
use crate::mitm::{MidiPortBackend, TapEvt};
use crate::protocol::WireDir;

const USBPCAP_BIN_NAMES: &[&str] = &["USBPcapCMD.exe", "USBPcapCMD"];

/// Discovered `USBPcap` root-hub capture interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbpcapIf {
    pub path: StrBuf,
    pub desc: StrBuf,
}

/// Individual USB device discovered beneath a `USBPcap` root-hub interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbpcapDev {
    pub hub: StrBuf,
    pub dev_addr: u16,
    pub label: StrBuf,
}

/// Continuously reads a live `USBPcapCMD -o -` / `dumpcap -w -` stream and emits tapped MIDI frames.
pub async fn pump_pcap_stream<R: AsyncRead + Unpin>(
    reader: R,
    backend: Arc<dyn MidiPortBackend>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<usize, BridgeError> {
    pump_pcap_stream_filtered(reader, backend, false, shutdown_rx).await
}

/// Continuously reads a live PCAP/PCAPNG stream and optionally suppresses 1-byte realtime `F8..FF` traffic.
pub async fn pump_pcap_stream_filtered<R: AsyncRead + Unpin>(
    mut reader: R,
    backend: Arc<dyn MidiPortBackend>,
    ignore_realtime: bool,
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
                    if ignore_realtime && evt.bytes.len() == 1 && evt.bytes[0] >= 0xF8 {
                        continue;
                    }
                    let dir = match evt.dir {
                        UsbDir::HostToDev => WireDir::HostToDev,
                        UsbDir::DevToHost => WireDir::DevToHost,
                    };
                    backend.emit_tap(TapEvt {
                        dir,
                        cable: evt.cable,
                        bus: evt.bus,
                        dev_addr: evt.dev_addr,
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

/// Collects all candidate `USBPcapCMD` paths in priority order (explicit env -> Registry -> PATH -> ProgramFiles).
pub fn find_usbpcap_candidates() -> Vec<PathBuf> {
    let mut cands = Vec::new();
    if let Some(explicit) = env::var_os("USBPCAP_CMD") {
        let cand = PathBuf::from(explicit);
        if cand.is_file() {
            cands.push(cand);
        }
    }
    let mut dirs = Vec::new();
    if let Some(reg_dir) = query_windows_usbpcap_dir() {
        dirs.push(reg_dir);
    }
    if let Some(path_var) = env::var_os("PATH") {
        dirs.extend(env::split_paths(&path_var));
    }
    for env_key in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
        if let Some(base) = env::var_os(env_key) {
            let root = PathBuf::from(base);
            dirs.push(root.join("USBPcap"));
        }
    }
    for env_key in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
        if let Some(base) = env::var_os(env_key) {
            let root = PathBuf::from(base);
            dirs.push(root.join("Wireshark").join("extcap"));
        }
    }
    for hit in find_all_usbpcap_in_dirs(&dirs) {
        if !cands.contains(&hit) {
            cands.push(hit);
        }
    }
    cands
}

/// Locates the highest-priority `USBPcapCMD` executable on the system.
pub fn find_usbpcap_cmd() -> Option<PathBuf> {
    find_usbpcap_candidates().into_iter().next()
}

/// Searches candidate directories for the first `USBPcapCMD` binary.
pub fn find_usbpcap_in_dirs(dirs: &[PathBuf]) -> Option<PathBuf> {
    find_all_usbpcap_in_dirs(dirs).into_iter().next()
}

/// Returns all unique `USBPcapCMD` binaries found across candidate directories in priority order.
pub fn find_all_usbpcap_in_dirs(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for dir in dirs {
        for bin in USBPCAP_BIN_NAMES {
            let cand = dir.join(bin);
            if cand.is_file() && !found.contains(&cand) {
                found.push(cand);
            }
        }
    }
    found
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

/// Parses `USBPcapCMD --extcap-config --extcap-interface <hub>` output into USB devices.
/// Child interface lines sharing `{parent=<addr>}` are merged into the root device label.
pub fn parse_usbpcap_extcap_devs(hub_path: &str, text: &str) -> Vec<UsbpcapDev> {
    let mut devs: Vec<UsbpcapDev> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("value ") {
            continue;
        }
        let Some(display) = extract_braced_field(trimmed, "display=") else {
            continue;
        };
        let parent_opt =
            extract_braced_field(trimmed, "parent=").and_then(|raw| raw.parse::<u16>().ok());
        let val_addr_opt =
            extract_braced_field(trimmed, "value=").and_then(|raw| raw.parse::<u16>().ok());

        if let Some(parent_addr) = parent_opt {
            if let Some(existing) = devs.iter_mut().find(|item| item.dev_addr == parent_addr) {
                if !existing.label.contains(&display) {
                    existing.label.push_str(" / ");
                    existing.label.push_str(&display);
                }
            } else {
                devs.push(UsbpcapDev {
                    hub: StrBuf::from(hub_path),
                    dev_addr: parent_addr,
                    label: display,
                });
            }
        } else if let Some(dev_addr) = val_addr_opt {
            if let Some(existing) = devs.iter_mut().find(|item| item.dev_addr == dev_addr) {
                if existing.label.is_empty() {
                    existing.label = display;
                }
            } else {
                devs.push(UsbpcapDev {
                    hub: StrBuf::from(hub_path),
                    dev_addr,
                    label: display,
                });
            }
        }
    }
    devs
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

/// Lists all available `USBPcap` root-hub interfaces, preferring the first candidate that reports hubs.
pub fn list_usbpcap_interfaces() -> Result<(PathBuf, Vec<UsbpcapIf>), BridgeError> {
    let cands = find_usbpcap_candidates();
    let Some(first_exe) = cands.first().cloned() else {
        return Err(BridgeError::Midi(StrBuf::from(
            "USBPcapCMD not found in PATH, ProgramFiles, or Windows Registry (install USBPcap or set USBPCAP_CMD)",
        )));
    };
    for exe in &cands {
        let Ok(out) = std::process::Command::new(exe)
            .arg("--extcap-interfaces")
            .output()
        else {
            continue;
        };
        let stdout = StrBuf::from_utf8_lossy(&out.stdout);
        let ifs = parse_usbpcap_interfaces(&stdout);
        if !ifs.is_empty() {
            return Ok((exe.clone(), ifs));
        }
    }
    Ok((first_exe, Vec::new()))
}

/// Lists all available `USBPcap` root hubs along with discovered attached USB devices.
pub fn list_usbpcap_devs() -> Result<(PathBuf, Vec<UsbpcapIf>, Vec<UsbpcapDev>), BridgeError> {
    let (exe, ifs) = list_usbpcap_interfaces()?;
    let mut devs = Vec::new();
    for iface in &ifs {
        let Ok(out) = std::process::Command::new(&exe)
            .args(["--extcap-config", "--extcap-interface", &iface.path])
            .output()
        else {
            continue;
        };
        let stdout = StrBuf::from_utf8_lossy(&out.stdout);
        devs.extend(parse_usbpcap_extcap_devs(&iface.path, &stdout));
    }
    Ok((exe, ifs, devs))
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

/// Builds the `USBPcapCMD` argument vector, optionally filtering to a single USB device address.
pub fn build_usbpcap_args_filtered(hub_dev: &str, dev_addr: Option<u16>) -> Vec<StrBuf> {
    if let Some(addr) = dev_addr {
        vec![
            StrBuf::from("-d"),
            StrBuf::from(hub_dev),
            StrBuf::from("--devices"),
            format!("{addr}"),
            StrBuf::from("-o"),
            StrBuf::from("-"),
        ]
    } else {
        build_usbpcap_args(hub_dev).to_vec()
    }
}

/// Spawns `USBPcapCMD` with an auto-restart supervisor loop so USB bus resets during firmware
/// mode switches never permanently terminate live capture.
pub fn spawn_usbpcap_stream_filtered(
    exe: &Path,
    hub_dev: &str,
    dev_addr: Option<u16>,
    ignore_realtime: bool,
    backend: Arc<dyn MidiPortBackend>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<tokio::task::JoinHandle<Result<usize, BridgeError>>, BridgeError> {
    let exe_owned = exe.to_path_buf();
    let args = build_usbpcap_args_filtered(hub_dev, dev_addr);
    let mut first_child = Command::new(&exe_owned)
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()?;
    let first_stdout = first_child
        .stdout
        .take()
        .ok_or_else(|| BridgeError::Midi(StrBuf::from("failed to capture USBPcapCMD stdout")))?;

    let task = tokio::spawn(async move {
        let mut total_cnt = 0usize;
        let mut curr_child = Some(first_child);
        let mut curr_stdout = Some(first_stdout);

        while !*shutdown_rx.borrow() {
            let stdout = match curr_stdout.take() {
                Some(handle) => handle,
                None => {
                    let mut child = match Command::new(&exe_owned)
                        .args(&args)
                        .stdout(Stdio::piped())
                        .stderr(Stdio::inherit())
                        .kill_on_drop(true)
                        .spawn()
                    {
                        Ok(proc_h) => proc_h,
                        Err(_) => {
                            if wait_restart_or_shutdown(&mut shutdown_rx, 500).await {
                                break;
                            }
                            continue;
                        }
                    };
                    let Some(out_h) = child.stdout.take() else {
                        let _ = child.kill().await;
                        if wait_restart_or_shutdown(&mut shutdown_rx, 500).await {
                            break;
                        }
                        continue;
                    };
                    curr_child = Some(child);
                    out_h
                }
            };

            let res = pump_pcap_stream_filtered(
                stdout,
                Arc::clone(&backend),
                ignore_realtime,
                shutdown_rx.clone(),
            )
            .await;
            if let Some(mut child) = curr_child.take() {
                let _ = child.kill().await;
            }
            if let Ok(cnt) = res {
                total_cnt += cnt;
            }
            if *shutdown_rx.borrow() {
                break;
            }
            if wait_restart_or_shutdown(&mut shutdown_rx, 250).await {
                break;
            }
        }
        Ok(total_cnt)
    });
    Ok(task)
}

async fn wait_restart_or_shutdown(shutdown_rx: &mut watch::Receiver<bool>, delay_ms: u64) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(std::time::Duration::from_millis(delay_ms)) => *shutdown_rx.borrow(),
        _ = shutdown_rx.changed() => *shutdown_rx.borrow(),
    }
}

/// Spawns `USBPcapCMD -d <hub_dev> -A -o -` using a specific binary path and streams MIDI traffic.
pub fn spawn_usbpcap_stream_with_exe(
    exe: &Path,
    hub_dev: &str,
    backend: Arc<dyn MidiPortBackend>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<tokio::task::JoinHandle<Result<usize, BridgeError>>, BridgeError> {
    spawn_usbpcap_stream_filtered(exe, hub_dev, None, false, backend, shutdown_rx)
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
    let task = spawn_usbpcap_stream_with_exe(&exe, hub_dev, backend, shutdown_rx)?;
    Ok((exe, task))
}

/// Starts live `USBPcap` capture for either `"auto"` (all detected hubs) or a specific hub target.
pub fn start_usbpcap_capture(
    raw_target: &str,
    backend: Arc<dyn MidiPortBackend>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(PathBuf, Vec<StrBuf>), BridgeError> {
    start_usbpcap_capture_filtered(raw_target, None, false, backend, shutdown_rx)
}

/// Starts live `USBPcap` capture with optional single-device filter and realtime suppression.
pub fn start_usbpcap_capture_filtered(
    raw_target: &str,
    dev_addr: Option<u16>,
    ignore_realtime: bool,
    backend: Arc<dyn MidiPortBackend>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(PathBuf, Vec<StrBuf>), BridgeError> {
    let target = normalize_usbpcap_target(raw_target);
    let (exe, ifs) = list_usbpcap_interfaces()?;
    if target == "auto" {
        if ifs.is_empty() {
            return Err(BridgeError::Midi(format!(
                "USBPcapCMD found at {}, but no USBPcap root-hub interfaces exist. Install the USBPcap kernel driver (e.g. `winget install --id desowin.USBPcap`) and reboot Windows.",
                exe.display()
            )));
        }
        let mut active_hubs = Vec::with_capacity(ifs.len());
        for iface in ifs {
            let task = spawn_usbpcap_stream_filtered(
                &exe,
                &iface.path,
                dev_addr,
                ignore_realtime,
                Arc::clone(&backend),
                shutdown_rx.clone(),
            )?;
            drop(task);
            active_hubs.push(iface.path);
        }
        return Ok((exe, active_hubs));
    }
    let task = spawn_usbpcap_stream_filtered(
        &exe,
        &target,
        dev_addr,
        ignore_realtime,
        backend,
        shutdown_rx,
    )?;
    drop(task);
    Ok((exe, vec![target]))
}

#[cfg(windows)]
fn query_windows_usbpcap_dir() -> Option<PathBuf> {
    for (key, val_name) in [
        (r"HKLM\SOFTWARE\USBPcap", "InstallDir"),
        (r"HKLM\SOFTWARE\WOW6432Node\USBPcap", "InstallDir"),
        (
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\USBPcap",
            "UninstallString",
        ),
        (
            r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\USBPcap",
            "UninstallString",
        ),
    ] {
        let Ok(out) = std::process::Command::new("reg")
            .args(["query", key, "/v", val_name])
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
                let cleaned = rhs.trim().trim_matches('"');
                if cleaned.is_empty() {
                    continue;
                }
                let path = PathBuf::from(cleaned);
                if val_name == "UninstallString" {
                    if let Some(parent) = path.parent() {
                        return Some(parent.to_path_buf());
                    }
                } else {
                    return Some(path);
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
