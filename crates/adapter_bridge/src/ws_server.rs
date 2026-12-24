use std::net::SocketAddr;
use std::path::Path;
use std::string::String as StrBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use adapter_core::{MidiSpec, MidiStreamParser, ParserCfg, parse_hex_bytes, parse_pcap_usb_midi};
use adapter_router::{RouteRule, RouterEngine};
use futures_util::{SinkExt, StreamExt};
use serde_json::to_string as to_json_str;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, watch};
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::Message as WsMsg;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;

use crate::error::BridgeError;
use crate::mitm::{MidiPortBackend, TapEvt, now_us};
use crate::pcap_pipe::{list_usbpcap_devs, start_usbpcap_capture_filtered};
use crate::protocol::{ClientCmd, ServerEvt, UsbpcapStateEvt, WireDir, encode_bin_ws_frame};
use crate::recorder::{
    DEFAULT_RECORD_MAX_BYTES, RecordFilter, RecordMode, prepare_record_target, record_tap_prepared,
};
use crate::wasm_host::WasmiPluginHost;

/// Security and network configuration for the local WebSocket bridge daemon.
#[derive(Debug, Clone)]
pub struct BridgeCfg {
    pub bind_addr: SocketAddr,
    pub auth_token: StrBuf,
    pub allowed_origins: Vec<StrBuf>,
}

/// Running handle for `adapter_bridge` WebSocket server.
pub struct BridgeHandle {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
}

impl BridgeHandle {
    /// Returns the actual bound loopback address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns a receiver watching for bridge shutdown.
    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    /// Signals background server tasks to shut down cleanly.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

struct LiveCaptureState {
    stop_tx: Option<watch::Sender<bool>>,
    active_desc: StrBuf,
    record_path: Option<StrBuf>,
    recorded_cnt: Arc<AtomicU64>,
}

impl LiveCaptureState {
    fn new() -> Self {
        Self {
            stop_tx: None,
            active_desc: StrBuf::from("idle"),
            record_path: None,
            recorded_cnt: Arc::new(AtomicU64::new(0)),
        }
    }

    fn stop_active(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(true);
        }
        self.active_desc = StrBuf::from("idle");
        self.record_path = None;
    }
}

/// Starts the loopback-only, Origin+Token-authenticated WebSocket bridge server.
pub async fn start_bridge_server(
    cfg: BridgeCfg,
    backend: Arc<dyn MidiPortBackend>,
) -> Result<BridgeHandle, BridgeError> {
    if !cfg.bind_addr.ip().is_loopback() {
        return Err(BridgeError::NonLoopbackBind(format!("{}", cfg.bind_addr)));
    }
    let listener = TcpListener::bind(cfg.bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let router = Arc::new(Mutex::new(RouterEngine::new()));
    let plugin_host = Arc::new(WasmiPluginHost::new());
    let cap_mgr = Arc::new(Mutex::new(LiveCaptureState::new()));

    spawn_pacing_loop(
        Arc::clone(&router),
        Arc::clone(&backend),
        shutdown_rx.clone(),
    );
    spawn_inbound_router_loop(
        Arc::clone(&router),
        Arc::clone(&backend),
        Arc::clone(&plugin_host),
        shutdown_rx.clone(),
    );
    spawn_accept_loop(
        listener,
        cfg,
        backend,
        router,
        plugin_host,
        cap_mgr,
        shutdown_rx,
    );

    Ok(BridgeHandle {
        local_addr,
        shutdown_tx,
    })
}

fn spawn_inbound_router_loop(
    router: Arc<Mutex<RouterEngine>>,
    backend: Arc<dyn MidiPortBackend>,
    plugin_host: Arc<WasmiPluginHost>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let mut tap_rx = backend.subscribe_taps();
        let mut parser = MidiStreamParser::new(ParserCfg {
            cc14_msb_mask: 0,
            enable_nrpn: true,
            nrpn_14bit: true,
            chunk_rules: Vec::new(),
        });
        loop {
            tokio::select! {
                tap_res = tap_rx.recv() => {
                    let Ok(tap) = tap_res else {
                        continue;
                    };
                    if tap.dir != WireDir::DevToHost {
                        continue;
                    }
                    let frames = parser.feed(&tap.bytes);
                    if frames.is_empty() {
                        continue;
                    }
                    let mut guard = router.lock().await;
                    let dev_ids: Vec<StrBuf> =
                        guard.snapshots().into_iter().map(|snap| snap.dev_id).collect();
                    for frame in &frames {
                        for dev_id in &dev_ids {
                            let _ = guard.on_inbound_frame(dev_id, frame, plugin_host.as_ref());
                        }
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });
}

fn spawn_pacing_loop(
    router: Arc<Mutex<RouterEngine>>,
    backend: Arc<dyn MidiPortBackend>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let epoch = Instant::now();
        let mut ticker = tokio::time::interval(Duration::from_millis(2));
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let now_ms = epoch.elapsed().as_millis() as u64;
                    let ready = {
                        let mut guard = router.lock().await;
                        guard.poll_outbound(now_ms)
                    };
                    for (dev_id, bytes) in ready {
                        let _ = backend.send_to_dev(&dev_id, &bytes);
                        backend.emit_tap(TapEvt {
                            dir: WireDir::RouterOut,
                            cable: 0,
                            bus: 0,
                            dev_addr: 0,
                            ts_us: now_us(),
                            bytes,
                        });
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });
}

fn spawn_accept_loop(
    listener: TcpListener,
    cfg: BridgeCfg,
    backend: Arc<dyn MidiPortBackend>,
    router: Arc<Mutex<RouterEngine>>,
    plugin_host: Arc<WasmiPluginHost>,
    cap_mgr: Arc<Mutex<LiveCaptureState>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else {
                        break;
                    };
                    let cfg_c = cfg.clone();
                    let back_c = Arc::clone(&backend);
                    let rtr_c = Arc::clone(&router);
                    let host_c = Arc::clone(&plugin_host);
                    let cap_c = Arc::clone(&cap_mgr);
                    let sd_c = shutdown_rx.clone();
                    tokio::spawn(async move {
                        let _ = handle_ws_client(stream, cfg_c, back_c, rtr_c, host_c, cap_c, sd_c).await;
                    });
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        let mut guard = cap_mgr.lock().await;
                        guard.stop_active();
                        break;
                    }
                }
            }
        }
    });
}

async fn handle_ws_client(
    stream: TcpStream,
    cfg: BridgeCfg,
    backend: Arc<dyn MidiPortBackend>,
    router: Arc<Mutex<RouterEngine>>,
    plugin_host: Arc<WasmiPluginHost>,
    cap_mgr: Arc<Mutex<LiveCaptureState>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), BridgeError> {
    let ws = accept_hdr_async(stream, move |req: &Request, resp: Response| {
        verify_handshake(req, &cfg).map(|()| resp)
    })
    .await
    .map_err(|err| BridgeError::Ws(format!("{err}")))?;

    let (mut sink, mut source) = ws.split();
    let mut tap_rx = backend.subscribe_taps();
    let mut seen_eps: Vec<(u16, u16)> = Vec::new();

    loop {
        tokio::select! {
            tap_res = tap_rx.recv() => {
                if let Ok(tap) = tap_res {
                    let bin = encode_bin_ws_frame(tap.dir, tap.cable, tap.bus, tap.dev_addr, tap.ts_us, &tap.bytes);
                    if sink.send(WsMsg::Binary(bin.into())).await.is_err() {
                        break;
                    }
                    if tap.dev_addr > 0 {
                        let ep = (tap.bus, tap.dev_addr);
                        if !seen_eps.contains(&ep) {
                            seen_eps.push(ep);
                            if seen_eps.len() >= 2 {
                                let evt = build_usbpcap_state(
                                    &cap_mgr,
                                    format!(
                                        "检测到新枚举 USB 设备 {}:{} (模式切换/重连), 已自动持续捕获",
                                        tap.bus, tap.dev_addr
                                    ),
                                )
                                .await;
                                let json = to_json_str(&evt)?;
                                if sink.send(WsMsg::Text(json.into())).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            next = source.next() => {
                let Some(Ok(msg)) = next else {
                    break;
                };
                if let WsMsg::Text(text) = msg {
                    let evt = dispatch_cmd(&text, &backend, &router, &plugin_host, &cap_mgr).await;
                    let json = to_json_str(&evt)?;
                    if sink.send(WsMsg::Text(json.into())).await.is_err() {
                        break;
                    }
                } else if matches!(msg, WsMsg::Close(_)) {
                    break;
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }
    Ok(())
}

fn verify_handshake(req: &Request, cfg: &BridgeCfg) -> Result<(), ErrorResponse> {
    let origin = req
        .headers()
        .get("origin")
        .and_then(|val| val.to_str().ok());
    let origin_ok =
        origin.is_some_and(|hdr| cfg.allowed_origins.iter().any(|allowed| allowed == hdr));
    if !origin_ok {
        return Err(http_reject(StatusCode::FORBIDDEN, "forbidden origin"));
    }

    let query = req.uri().query().unwrap_or("");
    let token = query
        .split('&')
        .find_map(|pair| pair.strip_prefix("token="));
    let token_ok =
        token.is_some_and(|tok| const_time_eq(tok.as_bytes(), cfg.auth_token.as_bytes()));
    if !token_ok {
        return Err(http_reject(StatusCode::UNAUTHORIZED, "invalid token"));
    }
    Ok(())
}

fn http_reject(status: StatusCode, reason: &'static str) -> ErrorResponse {
    tokio_tungstenite::tungstenite::http::Response::builder()
        .status(status)
        .body(Some(StrBuf::from(reason)))
        .unwrap_or_else(|_| ErrorResponse::new(Some(StrBuf::from(reason))))
}

fn const_time_eq(lhs: &[u8], rhs: &[u8]) -> bool {
    if lhs.len() != rhs.len() {
        return false;
    }
    let diff = lhs
        .iter()
        .zip(rhs.iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b));
    diff == 0
}

async fn dispatch_cmd(
    text: &str,
    backend: &Arc<dyn MidiPortBackend>,
    router: &Arc<Mutex<RouterEngine>>,
    plugin_host: &Arc<WasmiPluginHost>,
    cap_mgr: &Arc<Mutex<LiveCaptureState>>,
) -> ServerEvt {
    let cmd: ClientCmd = match serde_json::from_str(text) {
        Ok(parsed) => parsed,
        Err(err) => {
            return ServerEvt::ErrEvt {
                detail: format!("{err}"),
            };
        }
    };
    match cmd {
        ClientCmd::Ping => ServerEvt::Pong,
        ClientCmd::GetState => state_snap_evt(router).await,
        ClientCmd::ListPorts => ServerEvt::PortList(backend.list_ports()),
        ClientCmd::ConnectPorts { cfg } => match backend.connect_ports(&cfg) {
            Ok(list) => ServerEvt::PortList(list),
            Err(err) => err_evt(format!("{err}")),
        },
        ClientCmd::DisconnectPorts => match backend.disconnect_ports() {
            Ok(list) => ServerEvt::PortList(list),
            Err(err) => err_evt(format!("{err}")),
        },
        ClientCmd::ListUsbpcap => build_usbpcap_state(cap_mgr, StrBuf::new()).await,
        ClientCmd::StartUsbpcap {
            hub,
            dev_addr,
            record_path,
            ignore_realtime,
            record_mode,
            record_max_mb,
        } => {
            handle_start_usbpcap(StartUsbpcapArgs {
                backend,
                cap_mgr,
                hub: &hub,
                dev_addr,
                record_path,
                ignore_realtime,
                record_mode,
                record_max_mb,
            })
            .await
        }
        ClientCmd::StopUsbpcap => {
            {
                let mut guard = cap_mgr.lock().await;
                guard.stop_active();
            }
            build_usbpcap_state(cap_mgr, StrBuf::from("USB capture stopped")).await
        }
        ClientCmd::LoadSpec { toml } => match MidiSpec::from_toml(&toml) {
            Ok(spec) => {
                let mut guard = router.lock().await;
                guard.register_dev(spec);
                drop(guard);
                state_snap_evt(router).await
            }
            Err(err) => err_evt(format!("{err}")),
        },
        ClientCmd::SetParam {
            dev_id,
            param_id,
            raw_val,
        } => {
            let mut guard = router.lock().await;
            match guard.set_param_raw(&dev_id, &param_id, raw_val, plugin_host.as_ref()) {
                Ok(()) => ServerEvt::ParamChanged {
                    dev_id,
                    param_id,
                    raw_val,
                },
                Err(err) => err_evt(format!("{err}")),
            }
        }
        ClientCmd::AddRoute {
            src_dev_id,
            src_param_id,
            dst_dev_id,
            dst_param_id,
            invert,
        } => {
            let mut guard = router.lock().await;
            let rule = RouteRule {
                src_dev_id,
                src_param_id,
                dst_dev_id,
                dst_param_id,
                invert,
            };
            match guard.add_route(rule) {
                Ok(()) => {
                    drop(guard);
                    state_snap_evt(router).await
                }
                Err(err) => err_evt(format!("{err}")),
            }
        }
        ClientCmd::RemoveRoute { idx } => {
            let mut guard = router.lock().await;
            let _ = guard.remove_route(idx);
            drop(guard);
            state_snap_evt(router).await
        }
        ClientCmd::ReplayWire { dir, hex } => handle_replay(backend, dir, &hex),
        ClientCmd::IngestPcapHex { hex } => handle_ingest_pcap(backend, &hex),
    }
}

struct StartUsbpcapArgs<'a> {
    backend: &'a Arc<dyn MidiPortBackend>,
    cap_mgr: &'a Arc<Mutex<LiveCaptureState>>,
    hub: &'a str,
    dev_addr: Option<u16>,
    record_path: Option<StrBuf>,
    ignore_realtime: bool,
    record_mode: RecordMode,
    record_max_mb: Option<u64>,
}

async fn handle_start_usbpcap(args: StartUsbpcapArgs<'_>) -> ServerEvt {
    let (stop_tx, stop_rx) = watch::channel(false);
    let rec_cnt = Arc::new(AtomicU64::new(0));
    let start_res = start_usbpcap_capture_filtered(
        args.hub,
        args.dev_addr,
        args.ignore_realtime,
        Arc::clone(args.backend),
        stop_rx.clone(),
    );
    let (_exe, hubs) = match start_res {
        Ok(res) => res,
        Err(err) => return err_evt(format!("{err}")),
    };

    let max_bytes = match args.record_max_mb {
        Some(0) => 0,
        Some(mb) => mb.saturating_mul(1024 * 1024),
        None => DEFAULT_RECORD_MAX_BYTES,
    };
    let clean_rec = args
        .record_path
        .map(|s| StrBuf::from(s.trim()))
        .filter(|s| !s.is_empty());
    let actual_rec_path = if let Some(ref path_str) = clean_rec {
        let target = match prepare_record_target(Path::new(path_str), args.record_mode).await {
            Ok(res) => res,
            Err(err) => {
                let _ = stop_tx.send(true);
                return err_evt(format!("failed to open capture file: {err}"));
            }
        };
        let actual_display = format!("{}", target.actual_path.display());
        rec_cnt.store(target.init_seq, Ordering::Relaxed);
        let task = tokio::spawn(record_tap_prepared(
            target,
            max_bytes,
            RecordFilter {
                bus: None,
                dev_addr: args.dev_addr,
                ignore_realtime: args.ignore_realtime,
            },
            Arc::clone(&rec_cnt),
            Arc::clone(args.backend),
            stop_rx,
        ));
        drop(task);
        Some(actual_display)
    } else {
        None
    };

    let desc = match args.dev_addr {
        Some(addr) => format!("capturing {} [dev #{}]", hubs.join(", "), addr),
        None => format!("capturing {} (all devs)", hubs.join(", ")),
    };
    {
        let mut guard = args.cap_mgr.lock().await;
        guard.stop_active();
        guard.stop_tx = Some(stop_tx);
        guard.active_desc = desc.clone();
        guard.record_path = actual_rec_path.clone();
        guard.recorded_cnt = rec_cnt;
    }
    let note = match actual_rec_path {
        Some(ref path) => format!("Started: {desc} -> {path}"),
        None => format!("Started: {desc}"),
    };
    build_usbpcap_state(args.cap_mgr, note).await
}

async fn build_usbpcap_state(cap_mgr: &Arc<Mutex<LiveCaptureState>>, note: StrBuf) -> ServerEvt {
    let (active_desc, record_path, recorded_frames) = {
        let guard = cap_mgr.lock().await;
        (
            guard.active_desc.clone(),
            guard.record_path.clone(),
            guard.recorded_cnt.load(Ordering::Relaxed),
        )
    };
    match list_usbpcap_devs() {
        Ok((exe, hubs, devs)) => ServerEvt::UsbpcapState(UsbpcapStateEvt {
            bridge_ver: StrBuf::from(env!("CARGO_PKG_VERSION")),
            available: !hubs.is_empty(),
            exe_path: format!("{}", exe.display()),
            hubs,
            devs,
            active_desc,
            record_path,
            recorded_frames,
            note,
        }),
        Err(err) => ServerEvt::UsbpcapState(UsbpcapStateEvt {
            bridge_ver: StrBuf::from(env!("CARGO_PKG_VERSION")),
            available: false,
            exe_path: StrBuf::new(),
            hubs: Vec::new(),
            devs: Vec::new(),
            active_desc,
            record_path,
            recorded_frames,
            note: if note.is_empty() {
                format!("{err}")
            } else {
                note
            },
        }),
    }
}

async fn state_snap_evt(router: &Arc<Mutex<RouterEngine>>) -> ServerEvt {
    let guard = router.lock().await;
    ServerEvt::StateSnap {
        devs: guard.snapshots(),
        routes: guard.routes().to_vec(),
    }
}

fn err_evt(detail: StrBuf) -> ServerEvt {
    ServerEvt::ErrEvt { detail }
}

fn handle_replay(backend: &Arc<dyn MidiPortBackend>, dir: WireDir, hex: &str) -> ServerEvt {
    let bytes = match parse_hex_bytes(hex) {
        Ok(parsed) => parsed,
        Err(err) => return err_evt(format!("{err}")),
    };
    let send_res = match dir {
        WireDir::HostToDev | WireDir::RouterOut => backend.send_to_dev("replay", &bytes),
        WireDir::DevToHost => backend.send_to_host(&bytes),
    };
    backend.emit_tap(TapEvt {
        dir,
        cable: 0,
        bus: 0,
        dev_addr: 0,
        ts_us: now_us(),
        bytes,
    });
    match send_res {
        Ok(()) => ServerEvt::Pong,
        Err(err) => err_evt(format!("{err}")),
    }
}

fn handle_ingest_pcap(backend: &Arc<dyn MidiPortBackend>, hex: &str) -> ServerEvt {
    match parse_hex_bytes(hex).and_then(|bytes| parse_pcap_usb_midi(&bytes)) {
        Ok((_fmt, evts)) => {
            let frame_cnt = evts.len();
            for evt in evts {
                let dir = match evt.dir {
                    adapter_core::UsbDir::HostToDev => WireDir::HostToDev,
                    adapter_core::UsbDir::DevToHost => WireDir::DevToHost,
                };
                backend.emit_tap(TapEvt {
                    dir,
                    cable: evt.cable,
                    bus: evt.bus,
                    dev_addr: evt.dev_addr,
                    ts_us: evt.ts_us,
                    bytes: evt.bytes,
                });
            }
            ServerEvt::PcapIngested { frame_cnt }
        }
        Err(err) => err_evt(format!("{err}")),
    }
}
