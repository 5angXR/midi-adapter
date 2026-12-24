use std::env::{self, current_exe as curr_exe_path};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::string::String as StrBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use adapter_bridge::{
    BridgeCfg, DEFAULT_RECORD_MAX_BYTES, MidiPortBackend, MidirBackend, PortConnectCfg,
    RecordFilter, RecordMode, list_usbpcap_devs, prepare_record_target, pump_pcap_stream,
    record_tap_prepared, start_bridge_server, start_static_web_server,
    start_usbpcap_capture_filtered,
};

struct CliOpts {
    show_help: bool,
    show_ver: bool,
    list_ports: bool,
    list_usbpcap: bool,
    bind_addr: StrBuf,
    token: StrBuf,
    origins: Vec<StrBuf>,
    web_dir: Option<PathBuf>,
    web_port: u16,
    no_web: bool,
    ports: PortConnectCfg,
    virtual_mitm: Option<StrBuf>,
    pcap_stdin: bool,
    pcap_file: Option<PathBuf>,
    usbpcap_dev: Option<StrBuf>,
    usbpcap_addr: Option<u16>,
    record_path: Option<PathBuf>,
    record_max_mb: u64,
    record_mode: RecordMode,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let opts = parse_cli_opts()?;
    if opts.show_ver {
        println!("adapter_bridge {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if opts.show_help {
        print_help();
        return Ok(());
    }

    let backend = Arc::new(MidirBackend::new());
    if opts.list_ports {
        print_ports(&backend.list_ports());
        return Ok(());
    }
    if opts.list_usbpcap {
        let (exe, ifs, devs) = list_usbpcap_devs()?;
        println!("USBPcapCMD: {}", exe.display());
        if ifs.is_empty() {
            println!("No USBPcap root-hub interfaces found.");
            println!(
                "Install the USBPcap kernel driver (e.g. `winget install --id desowin.USBPcap`) and reboot Windows."
            );
        } else {
            for iface in ifs {
                println!("  {}  ({})", iface.path, iface.desc);
                for dev in devs.iter().filter(|d| d.hub == iface.path) {
                    println!(
                        "    --usbpcap {} --usbpcap-dev {}  ({})",
                        iface.path, dev.dev_addr, dev.label
                    );
                }
            }
        }
        return Ok(());
    }

    setup_init_ports(&backend, &opts)?;

    let web_dir = if opts.no_web {
        None
    } else {
        opts.web_dir.clone().or_else(detect_default_web_dir)
    };
    let mut allowed_origins = opts.origins.clone();
    for extra in [
        format!("http://127.0.0.1:{}", opts.web_port),
        format!("http://localhost:{}", opts.web_port),
    ] {
        if !allowed_origins.contains(&extra) {
            allowed_origins.push(extra);
        }
    }

    let bind_addr: SocketAddr = opts.bind_addr.parse()?;
    let cfg = BridgeCfg {
        bind_addr,
        auth_token: opts.token.clone(),
        allowed_origins,
    };
    let backend_dyn: Arc<dyn MidiPortBackend> = backend.clone();
    let handle = start_bridge_server(cfg, Arc::clone(&backend_dyn)).await?;
    let ws_addr = handle.local_addr();

    println!("adapter_bridge v{}", env!("CARGO_PKG_VERSION"));
    if let Some(dir) = web_dir {
        let http_bind: SocketAddr = format!("127.0.0.1:{}", opts.web_port).parse()?;
        let http_addr =
            start_static_web_server(http_bind, dir.clone(), handle.subscribe_shutdown()).await?;
        println!("Serving Web Workbench from {}", dir.display());
        println!(
            "Open Web Workbench: http://{}/?bridge={}&token={}",
            http_addr, ws_addr, opts.token
        );
    }
    println!(
        "Bridge WebSocket ready: ws://{}/?token={}",
        ws_addr, opts.token
    );
    print_ports(&backend.list_ports());

    let record_task = if let Some(rec_path) = opts.record_path.clone() {
        let max_bytes = if opts.record_max_mb == 0 {
            0
        } else {
            opts.record_max_mb.saturating_mul(1024 * 1024)
        };
        let target = prepare_record_target(&rec_path, opts.record_mode).await?;
        let cap_label = if max_bytes == 0 {
            StrBuf::from("unlimited")
        } else {
            format!("{} MB", opts.record_max_mb)
        };
        println!(
            "Recording MIDI/SysEx traffic to {} (mode={:?}, cap={cap_label})",
            target.actual_path.display(),
            opts.record_mode
        );
        Some(tokio::spawn(record_tap_prepared(
            target,
            max_bytes,
            RecordFilter {
                bus: None,
                dev_addr: opts.usbpcap_addr,
                ignore_realtime: true,
            },
            Arc::new(std::sync::atomic::AtomicU64::new(0)),
            Arc::clone(&backend_dyn),
            handle.subscribe_shutdown(),
        )))
    } else {
        None
    };

    if let Some(pcap_path) = opts.pcap_file {
        let file = tokio::fs::File::open(&pcap_path).await?;
        let cnt =
            pump_pcap_stream(file, Arc::clone(&backend_dyn), handle.subscribe_shutdown()).await?;
        println!("Ingested {cnt} MIDI frame(s) from {}", pcap_path.display());
    }
    if opts.pcap_stdin {
        println!("Reading live PCAP/PCAPNG stream from stdin...");
        let back_c = Arc::clone(&backend_dyn);
        let sd_c = handle.subscribe_shutdown();
        tokio::spawn(async move {
            let stdin = tokio::io::stdin();
            let _ = pump_pcap_stream(stdin, back_c, sd_c).await;
        });
    }

    if let Some(hub_dev) = opts.usbpcap_dev {
        let (exe, hubs) = start_usbpcap_capture_filtered(
            &hub_dev,
            opts.usbpcap_addr,
            true,
            Arc::clone(&backend_dyn),
            handle.subscribe_shutdown(),
        )?;
        println!(
            "Streaming live USBPcap capture from {:?} (dev_addr={:?}) via {}",
            hubs,
            opts.usbpcap_addr,
            exe.display()
        );
    }

    tokio::signal::ctrl_c().await?;
    handle.shutdown();
    if let Some(task) = record_task
        && let Ok(Ok(stats)) = task.await
    {
        println!(
            "Recorder saved {} frame(s) ({} bytes, cap_reached={}) -> {}",
            stats.frames_written,
            stats.bytes_written,
            stats.cap_reached,
            stats.actual_path.display()
        );
    }
    Ok(())
}

fn setup_init_ports(
    backend: &MidirBackend,
    opts: &CliOpts,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(prefix) = &opts.virtual_mitm {
        #[cfg(unix)]
        {
            let _ = backend.start_virtual_mitm(prefix)?;
            return Ok(());
        }
        #[cfg(not(unix))]
        {
            let _ = prefix;
            return Err(
                "virtual MITM ports require Unix ALSA/CoreMIDI; on Windows use --hw-in/--hw-out with loopMIDI --host-in/--host-out".into(),
            );
        }
    }
    let has_port = opts.ports.hw_in.is_some()
        || opts.ports.hw_out.is_some()
        || opts.ports.host_in.is_some()
        || opts.ports.host_out.is_some();
    if has_port {
        let _ = backend.connect_ports(&opts.ports)?;
    }
    Ok(())
}

fn parse_cli_opts() -> Result<CliOpts, Box<dyn std::error::Error>> {
    let origin_env = env::var("ADAPTER_BRIDGE_ORIGINS")
        .unwrap_or_else(|_| StrBuf::from("http://127.0.0.1:5173,http://localhost:5173"));
    let mut opts = CliOpts {
        show_help: false,
        show_ver: false,
        list_ports: false,
        list_usbpcap: false,
        bind_addr: env::var("ADAPTER_BRIDGE_ADDR")
            .unwrap_or_else(|_| StrBuf::from("127.0.0.1:17440")),
        token: env::var("ADAPTER_BRIDGE_TOKEN").unwrap_or_else(|_| generate_ephemeral_token()),
        origins: origin_env
            .split(',')
            .map(|part| StrBuf::from(part.trim()))
            .filter(|part| !part.is_empty())
            .collect(),
        web_dir: None,
        web_port: 5173,
        no_web: false,
        ports: PortConnectCfg {
            hw_in: None,
            hw_out: None,
            host_in: None,
            host_out: None,
        },
        virtual_mitm: None,
        pcap_stdin: false,
        pcap_file: None,
        usbpcap_dev: None,
        usbpcap_addr: None,
        record_path: None,
        record_max_mb: DEFAULT_RECORD_MAX_BYTES / (1024 * 1024),
        record_mode: RecordMode::AutoRoll,
    };

    let mut args = env::args().skip(1).peekable();
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "-h" | "--help" => opts.show_help = true,
            "-V" | "--version" => opts.show_ver = true,
            "--list-ports" => opts.list_ports = true,
            "--usbpcap-list" => opts.list_usbpcap = true,
            "--no-web" => opts.no_web = true,
            "--pcap-stdin" => opts.pcap_stdin = true,
            "--addr" => opts.bind_addr = next_val(&mut args, "--addr")?,
            "--token" => opts.token = next_val(&mut args, "--token")?,
            "--origins" => {
                opts.origins = next_val(&mut args, "--origins")?
                    .split(',')
                    .map(|part| StrBuf::from(part.trim()))
                    .filter(|part| !part.is_empty())
                    .collect();
            }
            "--web-dir" => opts.web_dir = Some(PathBuf::from(next_val(&mut args, "--web-dir")?)),
            "--web-port" => opts.web_port = next_val(&mut args, "--web-port")?.parse()?,
            "--hw-in" => opts.ports.hw_in = Some(next_val(&mut args, "--hw-in")?),
            "--hw-out" => opts.ports.hw_out = Some(next_val(&mut args, "--hw-out")?),
            "--host-in" => opts.ports.host_in = Some(next_val(&mut args, "--host-in")?),
            "--host-out" => opts.ports.host_out = Some(next_val(&mut args, "--host-out")?),
            "--virtual-mitm" => opts.virtual_mitm = Some(next_val(&mut args, "--virtual-mitm")?),
            "--pcap-file" => {
                opts.pcap_file = Some(PathBuf::from(next_val(&mut args, "--pcap-file")?))
            }
            "--record" => opts.record_path = Some(PathBuf::from(next_val(&mut args, "--record")?)),
            "--record-max-mb" => {
                opts.record_max_mb = next_val(&mut args, "--record-max-mb")?.parse()?
            }
            "--record-append" => opts.record_mode = RecordMode::Append,
            "--record-overwrite" => opts.record_mode = RecordMode::Overwrite,
            "--usbpcap-dev" => {
                opts.usbpcap_addr = Some(next_val(&mut args, "--usbpcap-dev")?.parse()?)
            }
            "--usbpcap" => {
                let next_is_val = args.peek().is_some_and(|cand| !cand.starts_with('-'));
                let target = if next_is_val {
                    args.next().unwrap_or_else(|| StrBuf::from("auto"))
                } else {
                    StrBuf::from("auto")
                };
                opts.usbpcap_dev = Some(target);
            }
            other => return Err(format!("unknown flag: {other} (use --help)").into()),
        }
    }
    Ok(opts)
}

fn next_val<I: Iterator<Item = StrBuf>>(
    args: &mut I,
    flag: &str,
) -> Result<StrBuf, Box<dyn std::error::Error>> {
    args.next()
        .ok_or_else(|| format!("missing value for {flag}").into())
}

fn detect_default_web_dir() -> Option<PathBuf> {
    let mut cands = Vec::new();
    if let Ok(exe) = curr_exe_path()
        && let Some(parent) = exe.parent()
    {
        cands.push(parent.join("web"));
        cands.push(parent.join("web").join("dist"));
    }
    cands.push(PathBuf::from("web/dist"));
    cands.push(PathBuf::from("web"));
    cands
        .into_iter()
        .find(|dir| dir.join("index.html").is_file())
}

fn print_ports(list: &adapter_bridge::MidiPortList) {
    println!("MIDI Inputs  ({}): {:?}", list.inputs.len(), list.inputs);
    println!("MIDI Outputs ({}): {:?}", list.outputs.len(), list.outputs);
    println!("Active MIDI wiring: {}", list.active_desc);
}

fn print_help() {
    println!(
        "adapter_bridge v{} - Local MIDI bridge, USB-MIDI capture pipe, and static UI host",
        env!("CARGO_PKG_VERSION")
    );
    println!("Flags:");
    println!("  -V, --version           Print version and exit");
    println!("  --list-ports            Print detected system MIDI input/output ports and exit");
    println!("  --addr <IP:PORT>        Loopback WS bind address (default 127.0.0.1:17440)");
    println!("  --token <TOKEN>         Pairing token (ephemeral random hex if omitted)");
    println!("  --origins <CSV>         Allowed browser Origin headers (comma-separated)");
    println!("  --web-dir <DIR>         Static web UI directory (auto-detects ./web/dist)");
    println!("  --web-port <PORT>       Loopback HTTP port for static web UI (default 5173)");
    println!("  --no-web                Disable built-in static HTTP server");
    println!("  --hw-in <NAME>          Hardware MIDI input port (substring match)");
    println!("  --hw-out <NAME>         Hardware MIDI output port (substring match)");
    println!("  --host-in <NAME>        Host loopback input port (e.g. Windows loopMIDI)");
    println!("  --host-out <NAME>       Host loopback output port (e.g. Windows loopMIDI)");
    println!("  --virtual-mitm <PREFIX> Create Unix ALSA/CoreMIDI virtual MITM ports");
    println!("  --pcap-stdin            Stream live USBPcap/usbmon PCAP/PCAPNG from stdin");
    println!("  --pcap-file <PATH>      Ingest an offline PCAP/PCAPNG capture on startup");
    println!("  --usbpcap-list          List detected USBPcap root-hub interfaces and exit");
    println!(
        "  --usbpcap [TARGET]      Auto-capture all hubs continuously (recommended for reboot/DFU switches)"
    );
    println!(
        "  --usbpcap-dev <ADDR>    Lock capture to one USB address (avoid when device reboots into DFU)"
    );
    println!(
        "  --record <PATH>         Save all bidirectional MIDI/SysEx frames to JSONL (auto-rolls if exists)"
    );
    println!("  --record-append         Append to existing JSONL capture file instead of rolling");
    println!("  --record-overwrite      Overwrite existing JSONL capture file explicitly");
    println!("  --record-max-mb <MB>    Max capture file size in MiB (default 512, 0 = unlimited)");
}

fn generate_ephemeral_token() -> StrBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|dur| dur.as_nanos())
        .unwrap_or(0);
    let pid = u128::from(std::process::id());
    format!("{:016x}{:016x}", nanos, pid)
}
