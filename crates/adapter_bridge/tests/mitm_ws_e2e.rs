use std::net::SocketAddr;
use std::string::String as StrBuf;
use std::sync::Arc;
use std::time::Duration;

use adapter_bridge::{
    BridgeCfg, BridgeError, ClientCmd, LoopbackMitmBackend, MidiPortBackend, PortConnectCfg,
    RecordFilter, RecordMode, ServerEvt, TapEvt, UsbpcapDev, UsbpcapIf, WasmiPluginHost, WireDir,
    build_usbpcap_args, build_usbpcap_args_filtered, decode_bin_ws_frame, encode_bin_ws_frame,
    find_usbpcap_in_dirs, normalize_usbpcap_target, parse_usbpcap_extcap_devs,
    parse_usbpcap_interfaces, prepare_record_target, pump_pcap_stream, record_tap_jsonl,
    record_tap_prepared, start_bridge_server, start_static_web_server,
};
use adapter_core::PluginHost;
use futures_util::{SinkExt, StreamExt};
use serde_json::to_string as to_json_str;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message as WsMsg;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue as HdrVal;

const DEMO_SPEC: &str = r#"
schema_version = 1

[device]
id = "amp-e2e"
name = "E2E Amp"
min_frame_interval_ms = 20

[envelopes.param_write]
prefix = "F0 00 21 45 12"
suffix = "F7"
payload_span = { start_from_head = 5, end_from_tail = 2 }
transforms = [
  { kind = "MsbBlockPack", data_bytes_per_block = 7, bit_order = "LsbFirst", msb_at_head = true }
]

[envelopes.param_write.integrity]
domain = "wire"
input_span = { start_from_head = 5, end_from_tail = 2 }
target_span = { start_from_head = 10, end_from_tail = 1 }
codec = "u7_be"
alg = { kind = "ModSum", modulus = 128, init = 0, twos_complement = true, out_mask = 127 }

[[parameters]]
id = "amp.gain"
label = "Gain"
group = "Amp"
scale = { kind = "Linear", raw_min = 0, raw_max = 1000, phys_min = 0.0, phys_max = 10.0, unit = "" }

[parameters.binding]
kind = "sys_ex"
write_envelope = "param_write"
write_template_unpacked = "01 02 00 00"
write_lens = { bit_offset = 16, bit_width = 16, signed = false, endian = "Little" }
"#;

/// Builds a minimal valid WebAssembly module exporting:
/// - `memory` (1 page)
/// - `alloc(i32) -> i32` (returns 0)
/// - `pack(ptr: i32, len: i32) -> i64` (returns `(ptr << 32) | len`, XORing byte `ptr` with 0x55)
/// - `unpack(ptr: i32, len: i32) -> i64` (inverse of `pack`)
fn minimal_xor_wasm_module() -> Vec<u8> {
    let mut out = vec![0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];
    // Type section (id=1): 2 types -> (i32)->i32, (i32,i32)->i64
    let type_sec = [
        0x02, // count
        0x60, 0x01, 0x7F, 0x01, 0x7F, // type 0: (i32)->i32
        0x60, 0x02, 0x7F, 0x7F, 0x01, 0x7E, // type 1: (i32, i32)->i64
    ];
    push_section(&mut out, 1, &type_sec);
    // Function section (id=3): alloc(type 0), pack(type 1), unpack(type 1)
    push_section(&mut out, 3, &[0x03, 0x00, 0x01, 0x01]);
    // Memory section (id=5): 1 memory, min=1 page
    push_section(&mut out, 5, &[0x01, 0x00, 0x01]);
    // Export section (id=7): memory, alloc, pack, unpack
    let mut exp = vec![0x04];
    push_export(&mut exp, b"memory", 0x02, 0);
    push_export(&mut exp, b"alloc", 0x00, 0);
    push_export(&mut exp, b"pack", 0x00, 1);
    push_export(&mut exp, b"unpack", 0x00, 2);
    push_section(&mut out, 7, &exp);
    // Code section (id=10)
    let fn_alloc = [0x00, 0x41, 0x00, 0x0B];
    let fn_xor_hook = [
        0x00, // 0 locals
        // mem[ptr] = mem[ptr] ^ 0x55
        0x20, 0x00, // local.get 0 (ptr)
        0x20, 0x00, // local.get 0 (ptr)
        0x2D, 0x00, 0x00, // i32.load8_u align=0 off=0
        0x41, 0xD5, 0x00, // i32.const 0x55 (SLEB128)
        0x73, // i32.xor
        0x3A, 0x00, 0x00, // i32.store8 align=0 off=0
        // return ((ptr as i64) << 32) | (len as i64)
        0x20, 0x00, // local.get 0
        0xAD, // i64.extend_i32_u
        0x42, 0x20, // i64.const 32
        0x86, // i64.shl
        0x20, 0x01, // local.get 1
        0xAD, // i64.extend_i32_u
        0x84, // i64.or
        0x0B, // end
    ];
    let mut code = vec![0x03];
    push_vec(&mut code, &fn_alloc);
    push_vec(&mut code, &fn_xor_hook);
    push_vec(&mut code, &fn_xor_hook);
    push_section(&mut out, 10, &code);
    out
}

fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    out.push(payload.len() as u8);
    out.extend_from_slice(payload);
}

fn push_export(out: &mut Vec<u8>, name: &[u8], kind: u8, idx: u8) {
    out.push(name.len() as u8);
    out.extend_from_slice(name);
    out.push(kind);
    out.push(idx);
}

fn push_vec(out: &mut Vec<u8>, bytes: &[u8]) {
    out.push(bytes.len() as u8);
    out.extend_from_slice(bytes);
}

#[tokio::test]
async fn rejects_non_loopback_bind() {
    let backend = Arc::new(LoopbackMitmBackend::new());
    let cfg = BridgeCfg {
        bind_addr: "0.0.0.0:0".parse::<SocketAddr>().unwrap(),
        auth_token: StrBuf::from("secret"),
        allowed_origins: vec![StrBuf::from("http://127.0.0.1:5173")],
    };
    let res = start_bridge_server(cfg, backend).await;
    assert!(matches!(res, Err(BridgeError::NonLoopbackBind(_))));
}

#[tokio::test]
async fn enforces_origin_and_token_and_proxies_mitm_with_coalescing() {
    let backend = Arc::new(LoopbackMitmBackend::new());
    let mut dev_rx = backend.take_dev_inbox().unwrap();
    let mut host_rx = backend.take_host_inbox().unwrap();
    let cfg = BridgeCfg {
        bind_addr: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        auth_token: StrBuf::from("tok-123"),
        allowed_origins: vec![StrBuf::from("http://127.0.0.1:5173")],
    };
    let backend_dyn: Arc<dyn MidiPortBackend> = backend.clone();
    let handle = start_bridge_server(cfg, backend_dyn).await.unwrap();
    let addr = handle.local_addr();

    // Evil Origin rejected with 403.
    let mut bad_origin_req = format!("ws://{addr}/?token=tok-123")
        .into_client_request()
        .unwrap();
    bad_origin_req
        .headers_mut()
        .insert("Origin", HdrVal::from_static("https://evil.example"));
    let err_origin = connect_async(bad_origin_req).await.unwrap_err();
    assert!(
        format!("{err_origin}").contains("403"),
        "expected 403 Forbidden, got: {err_origin}"
    );

    // Wrong token rejected with 401.
    let mut bad_tok_req = format!("ws://{addr}/?token=wrong")
        .into_client_request()
        .unwrap();
    bad_tok_req
        .headers_mut()
        .insert("Origin", HdrVal::from_static("http://127.0.0.1:5173"));
    let err_tok = connect_async(bad_tok_req).await.unwrap_err();
    assert!(
        format!("{err_tok}").contains("401"),
        "expected 401 Unauthorized, got: {err_tok}"
    );

    // Authorized client connects cleanly.
    let mut ok_req = format!("ws://{addr}/?token=tok-123")
        .into_client_request()
        .unwrap();
    ok_req
        .headers_mut()
        .insert("Origin", HdrVal::from_static("http://127.0.0.1:5173"));
    let (ws, _resp) = connect_async(ok_req).await.unwrap();
    let (mut sink, mut source) = ws.split();

    // Observe bidirectional MITM traffic via binary WS frames.
    let host_sysex = [0xF0u8, 0x00, 0x21, 0x45, 0x01, 0x02, 0xF7];
    backend.simulate_host_tx("amp-e2e", &host_sysex).unwrap();
    let forwarded_to_dev = dev_rx.recv().await.unwrap();
    assert_eq!(forwarded_to_dev.1, host_sysex);
    let bin_msg = source.next().await.unwrap().unwrap();
    let WsMsg::Binary(raw_bin) = bin_msg else {
        panic!("expected binary WS frame");
    };
    let parsed_bin = decode_bin_ws_frame(&raw_bin).unwrap();
    assert_eq!(parsed_bin.dir, WireDir::HostToDev);
    assert_eq!(parsed_bin.midi, host_sysex);

    // Load spec over JSON control channel.
    let load_cmd = to_json_str(&ClientCmd::LoadSpec {
        toml: StrBuf::from(DEMO_SPEC),
    })
    .unwrap();
    sink.send(WsMsg::Text(load_cmd.into())).await.unwrap();
    let snap_txt = loop {
        if let Some(Ok(WsMsg::Text(txt))) = source.next().await {
            break txt;
        }
    };
    let evt: ServerEvt = serde_json::from_str(&snap_txt).unwrap();
    assert!(matches!(evt, ServerEvt::StateSnap { .. }));

    // Burst 20 SetParam updates on amp.gain; coalescing delivers latest frame to device.
    for step in 0..20i64 {
        let cmd = to_json_str(&ClientCmd::SetParam {
            dev_id: StrBuf::from("amp-e2e"),
            param_id: StrBuf::from("amp.gain"),
            raw_val: step * 50,
        })
        .unwrap();
        sink.send(WsMsg::Text(cmd.into())).await.unwrap();
    }
    let router_pkt = tokio::time::timeout(Duration::from_millis(200), dev_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(router_pkt.0, "amp-e2e");
    assert_eq!(router_pkt.1[0], 0xF0);
    assert_eq!(router_pkt.1.last(), Some(&0xF7));

    // Active replay toward host arrives on host inbox.
    let replay_cmd = to_json_str(&ClientCmd::ReplayWire {
        dir: WireDir::DevToHost,
        hex: StrBuf::from("F0 7E 01 06 02 F7"),
    })
    .unwrap();
    sink.send(WsMsg::Text(replay_cmd.into())).await.unwrap();
    let host_pkt = tokio::time::timeout(Duration::from_millis(200), host_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(host_pkt, vec![0xF0, 0x7E, 0x01, 0x06, 0x02, 0xF7]);

    handle.shutdown();
}

#[test]
fn wasmi_plugin_host_roundtrips_real_wasm_module() {
    let host = WasmiPluginHost::new();
    let wasm = minimal_xor_wasm_module();
    host.register_wasm(42, &wasm).unwrap();
    let packed = host.pack_hook(42, &[0x12, 0x34]).unwrap();
    assert_eq!(packed, vec![0x12 ^ 0x55, 0x34]);
    let unpacked = host.unpack_hook(42, &packed).unwrap();
    assert_eq!(unpacked, vec![0x12, 0x34]);
}

#[tokio::test]
async fn ws_port_controls_and_live_pcap_pipe_stream() {
    let backend = Arc::new(LoopbackMitmBackend::new());
    let cfg = BridgeCfg {
        bind_addr: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        auth_token: StrBuf::from("pipe-tok"),
        allowed_origins: vec![StrBuf::from("http://127.0.0.1:5173")],
    };
    let backend_dyn: Arc<dyn MidiPortBackend> = backend.clone();
    let handle = start_bridge_server(cfg, Arc::clone(&backend_dyn))
        .await
        .unwrap();
    let addr = handle.local_addr();

    let mut req = format!("ws://{addr}/?token=pipe-tok")
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert("Origin", HdrVal::from_static("http://127.0.0.1:5173"));
    let (ws, _resp) = connect_async(req).await.unwrap();
    let (mut sink, mut source) = ws.split();

    // ListPorts and ConnectPorts roundtrip.
    sink.send(WsMsg::Text(
        to_json_str(&ClientCmd::ListPorts).unwrap().into(),
    ))
    .await
    .unwrap();
    let txt1 = match source.next().await.unwrap().unwrap() {
        WsMsg::Text(txt) => txt,
        other => panic!("expected text port list, got {other:?}"),
    };
    let evt1: ServerEvt = serde_json::from_str(&txt1).unwrap();
    assert!(matches!(evt1, ServerEvt::PortList(_)));

    let conn_cmd = ClientCmd::ConnectPorts {
        cfg: PortConnectCfg {
            hw_in: Some(StrBuf::from("loopback-hw-in")),
            hw_out: Some(StrBuf::from("loopback-hw-out")),
            host_in: None,
            host_out: None,
        },
    };
    sink.send(WsMsg::Text(to_json_str(&conn_cmd).unwrap().into()))
        .await
        .unwrap();
    let txt2 = match source.next().await.unwrap().unwrap() {
        WsMsg::Text(txt) => txt,
        other => panic!("expected text port list, got {other:?}"),
    };
    assert!(txt2.contains("loopback-hw-in"));

    // Stream a USBPCAP capture in small chunks over duplex pipe and observe live binary WS frame.
    let (mut writer, reader) = tokio::io::duplex(64);
    let sd_rx = handle.subscribe_shutdown();
    let pump_task = tokio::spawn(pump_pcap_stream(reader, backend_dyn, sd_rx));

    let pcap: [u8; 75] = [
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 249, 0, 0, 0,
        1, 0, 0, 0, 250, 0, 0, 0, 35, 0, 0, 0, 35, 0, 0, 0, 27, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 1, 3, 8, 0, 0, 0, 0x04, 0xf0, 0x7e, 0x7f, 0x07, 0x06, 0x01, 0xf7,
    ];
    for chunk in pcap.chunks(11) {
        writer.write_all(chunk).await.unwrap();
    }
    drop(writer);
    let pumped_cnt = pump_task.await.unwrap().unwrap();
    assert_eq!(pumped_cnt, 1);

    let bin = tokio::time::timeout(Duration::from_millis(200), source.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let WsMsg::Binary(raw) = bin else {
        panic!("expected binary WS frame from live pcap pipe");
    };
    let parsed = decode_bin_ws_frame(&raw).unwrap();
    assert_eq!(parsed.dir, WireDir::HostToDev);
    assert_eq!(parsed.midi, vec![0xF0, 0x7E, 0x7F, 0x06, 0x01, 0xF7]);

    handle.shutdown();
}

#[tokio::test]
async fn static_web_server_serves_index_and_blocks_traversal() {
    let tmp_dir = std::env::temp_dir().join(format!("midi_adapter_web_{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    std::fs::write(tmp_dir.join("index.html"), b"<html>ok</html>").unwrap();

    let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
    // Reject non-loopback bind.
    let bad = start_static_web_server(
        "0.0.0.0:0".parse::<SocketAddr>().unwrap(),
        tmp_dir.clone(),
        sd_rx.clone(),
    )
    .await;
    assert!(matches!(bad, Err(BridgeError::NonLoopbackBind(_))));

    let addr = start_static_web_server(
        "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        tmp_dir.clone(),
        sd_rx,
    )
    .await
    .unwrap();

    // Valid GET / returns 200 OK.
    let mut s1 = TcpStream::connect(addr).await.unwrap();
    s1.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut resp1 = Vec::new();
    s1.read_to_end(&mut resp1).await.unwrap();
    let text1 = StrBuf::from_utf8_lossy(&resp1);
    assert!(text1.starts_with("HTTP/1.1 200 OK"));
    assert!(text1.contains("<html>ok</html>"));

    // Traversal GET /../Cargo.toml returns 403 Forbidden.
    let mut s2 = TcpStream::connect(addr).await.unwrap();
    s2.write_all(b"GET /../Cargo.toml HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut resp2 = Vec::new();
    s2.read_to_end(&mut resp2).await.unwrap();
    let text2 = StrBuf::from_utf8_lossy(&resp2);
    assert!(text2.starts_with("HTTP/1.1 403 Forbidden"));

    let _ = sd_tx.send(true);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn finds_usbpcap_dynamically_in_search_dirs() {
    let base = std::env::temp_dir().join(format!("midi_adapter_usbpcap_{}", std::process::id()));
    let empty_dir = base.join("empty");
    let hit_dir = base.join("custom_drive").join("USBPcap");
    std::fs::create_dir_all(&empty_dir).unwrap();
    std::fs::create_dir_all(&hit_dir).unwrap();
    let fake_bin = hit_dir.join("USBPcapCMD.exe");
    std::fs::write(&fake_bin, b"stub").unwrap();

    assert_eq!(find_usbpcap_in_dirs(std::slice::from_ref(&empty_dir)), None);
    assert_eq!(find_usbpcap_in_dirs(&[empty_dir, hit_dir]), Some(fake_bin));
    assert_eq!(
        build_usbpcap_args(r"\\.\USBPcap1"),
        ["-d", r"\\.\USBPcap1", "-A", "-o", "-"]
    );
    assert_eq!(normalize_usbpcap_target(""), "auto");
    assert_eq!(normalize_usbpcap_target("AUTO"), "auto");
    assert_eq!(normalize_usbpcap_target("2"), r"\\.\USBPcap2");
    assert_eq!(normalize_usbpcap_target("USBPcap3"), r"\\.\USBPcap3");
    assert_eq!(normalize_usbpcap_target(r"\\.\USBPcap4"), r"\\.\USBPcap4");

    let extcap_out = "\
extcap {version=1.5.4.0}\n\
interface {value=\\\\.\\USBPcap1}{display=USBPcap1}\n\
interface {value=\\\\.\\USBPcap2}{display=USBPcap2}\n";
    assert_eq!(
        parse_usbpcap_interfaces(extcap_out),
        vec![
            UsbpcapIf {
                path: StrBuf::from(r"\\.\USBPcap1"),
                desc: StrBuf::from("USBPcap1"),
            },
            UsbpcapIf {
                path: StrBuf::from(r"\\.\USBPcap2"),
                desc: StrBuf::from("USBPcap2"),
            },
        ]
    );
    assert!(parse_usbpcap_interfaces("").is_empty());

    let extcap_cfg = "\
value {arg=99}{value=3}{display=[3] USB Composite Device}{enabled=true}\n\
value {arg=99}{value=3_1}{display=Voclas MIDI}{parent=3}{enabled=true}\n\
value {arg=99}{value=5}{display=[5] USB Optical Mouse}{enabled=true}\n";
    let parsed_devs = parse_usbpcap_extcap_devs(r"\\.\USBPcap1", extcap_cfg);
    assert_eq!(
        parsed_devs,
        vec![
            UsbpcapDev {
                hub: StrBuf::from(r"\\.\USBPcap1"),
                dev_addr: 3,
                label: StrBuf::from("[3] USB Composite Device / Voclas MIDI"),
            },
            UsbpcapDev {
                hub: StrBuf::from(r"\\.\USBPcap1"),
                dev_addr: 5,
                label: StrBuf::from("[5] USB Optical Mouse"),
            },
        ]
    );
    assert_eq!(
        build_usbpcap_args_filtered(r"\\.\USBPcap1", Some(3)),
        vec!["-d", r"\\.\USBPcap1", "--devices", "3", "-o", "-"]
    );
    assert_eq!(
        build_usbpcap_args_filtered(r"\\.\USBPcap1", None),
        vec!["-d", r"\\.\USBPcap1", "-A", "-o", "-"]
    );

    let bin = encode_bin_ws_frame(WireDir::DevToHost, 1, 2, 7, 123_456, &[0xF0, 0x7E, 0xF7]);
    let decoded = decode_bin_ws_frame(&bin).unwrap();
    assert_eq!(decoded.dir, WireDir::DevToHost);
    assert_eq!(decoded.cable, 1);
    assert_eq!(decoded.bus, 2);
    assert_eq!(decoded.dev_addr, 7);
    assert_eq!(decoded.ts_us, 123_456);
    assert_eq!(decoded.midi, vec![0xF0, 0x7E, 0xF7]);

    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn bounded_jsonl_recorder_captures_and_enforces_size_cap() {
    let backend = Arc::new(LoopbackMitmBackend::new());
    let backend_dyn: Arc<dyn MidiPortBackend> = backend.clone();
    let rec_path =
        std::env::temp_dir().join(format!("midi_adapter_rec_{}.jsonl", std::process::id()));
    let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);

    // Cap at 220 bytes so only 1-2 lines fit before clean truncation.
    let task = tokio::spawn(record_tap_jsonl(
        rec_path.clone(),
        220,
        Arc::clone(&backend_dyn),
        sd_rx,
    ));
    tokio::time::sleep(Duration::from_millis(20)).await;

    for idx in 0..5u8 {
        backend.emit_tap(TapEvt {
            dir: if idx % 2 == 0 {
                WireDir::HostToDev
            } else {
                WireDir::DevToHost
            },
            cable: 0,
            bus: 1,
            dev_addr: 3,
            ts_us: u64::from(idx) * 1000,
            bytes: vec![0xF0, 0x21, 0x25, 0x7F, idx, 0xF7],
        });
    }
    let stats = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let _ = sd_tx.send(true);
    assert!(stats.cap_reached);
    assert!(stats.frames_written >= 1 && stats.frames_written < 5);
    assert!(stats.bytes_written <= 220);

    let raw_rec = std::fs::read(&rec_path).unwrap();
    let text = StrBuf::from_utf8_lossy(&raw_rec);
    assert!(text.contains("F0 21 25 7F 00 F7"));
    let _ = std::fs::remove_file(&rec_path);
}

#[tokio::test]
async fn recorder_autoroll_avoids_overwrite_and_append_keeps_history() {
    let backend = Arc::new(LoopbackMitmBackend::new());
    let backend_dyn: Arc<dyn MidiPortBackend> = backend.clone();
    let base_dir = std::env::temp_dir().join(format!("midi_adapter_roll_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base_dir);
    std::fs::create_dir_all(&base_dir).unwrap();
    let orig_path = base_dir.join("fw-capture.jsonl");

    // First capture creates fw-capture.jsonl with 1 record.
    let (tx1, rx1) = tokio::sync::watch::channel(false);
    let cnt1 = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let t1 = prepare_record_target(&orig_path, RecordMode::AutoRoll)
        .await
        .unwrap();
    assert_eq!(t1.actual_path, orig_path);
    let task1 = tokio::spawn(record_tap_prepared(
        t1,
        0,
        RecordFilter {
            bus: None,
            dev_addr: None,
            ignore_realtime: false,
        },
        cnt1,
        Arc::clone(&backend_dyn),
        rx1,
    ));
    tokio::time::sleep(Duration::from_millis(20)).await;
    backend.emit_tap(TapEvt {
        dir: WireDir::HostToDev,
        cable: 0,
        bus: 1,
        dev_addr: 2,
        ts_us: 1000,
        bytes: vec![0xF0, 0x21, 0x01, 0xF7],
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    let _ = tx1.send(true);
    let s1 = task1.await.unwrap().unwrap();
    assert_eq!(s1.frames_written, 1);

    // Second AutoRoll capture targets the same name but MUST NOT overwrite orig_path.
    let (tx2, rx2) = tokio::sync::watch::channel(false);
    let cnt2 = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let t2 = prepare_record_target(&orig_path, RecordMode::AutoRoll)
        .await
        .unwrap();
    assert_ne!(t2.actual_path, orig_path);
    let rolled_path = t2.actual_path.clone();
    let task2 = tokio::spawn(record_tap_prepared(
        t2,
        0,
        RecordFilter {
            bus: None,
            dev_addr: None,
            ignore_realtime: false,
        },
        cnt2,
        Arc::clone(&backend_dyn),
        rx2,
    ));
    tokio::time::sleep(Duration::from_millis(20)).await;
    backend.emit_tap(TapEvt {
        dir: WireDir::DevToHost,
        cable: 0,
        bus: 1,
        dev_addr: 2,
        ts_us: 2000,
        bytes: vec![0xF0, 0x21, 0x02, 0xF7],
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    let _ = tx2.send(true);
    let s2 = task2.await.unwrap().unwrap();
    assert_eq!(s2.frames_written, 1);

    let orig_after_roll = StrBuf::from_utf8_lossy(&std::fs::read(&orig_path).unwrap()).into_owned();
    let rolled_text = StrBuf::from_utf8_lossy(&std::fs::read(&rolled_path).unwrap()).into_owned();
    assert!(orig_after_roll.contains("F0 21 01 F7"));
    assert!(!orig_after_roll.contains("F0 21 02 F7"));
    assert!(rolled_text.contains("F0 21 02 F7"));

    // Append mode preserves original line and continues seq from 2.
    let (tx3, rx3) = tokio::sync::watch::channel(false);
    let cnt3 = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let t3 = prepare_record_target(&orig_path, RecordMode::Append)
        .await
        .unwrap();
    assert_eq!(t3.init_seq, 1);
    let task3 = tokio::spawn(record_tap_prepared(
        t3,
        0,
        RecordFilter {
            bus: None,
            dev_addr: None,
            ignore_realtime: false,
        },
        cnt3,
        Arc::clone(&backend_dyn),
        rx3,
    ));
    tokio::time::sleep(Duration::from_millis(20)).await;
    backend.emit_tap(TapEvt {
        dir: WireDir::HostToDev,
        cable: 0,
        bus: 1,
        dev_addr: 2,
        ts_us: 3000,
        bytes: vec![0xF0, 0x21, 0x03, 0xF7],
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    let _ = tx3.send(true);
    let s3 = task3.await.unwrap().unwrap();
    assert_eq!(s3.frames_written, 1);

    let appended = StrBuf::from_utf8_lossy(&std::fs::read(&orig_path).unwrap()).into_owned();
    let lines: Vec<&str> = appended.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("F0 21 01 F7"));
    assert!(lines[1].contains("\"seq\":2"));
    assert!(lines[1].contains("F0 21 03 F7"));

    let _ = std::fs::remove_dir_all(&base_dir);
}

#[tokio::test]
async fn ws_notifies_when_usb_dev_reenumerates_to_new_addr() {
    let backend = Arc::new(LoopbackMitmBackend::new());
    let cfg = BridgeCfg {
        bind_addr: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        auth_token: StrBuf::from("reenum-tok"),
        allowed_origins: vec![StrBuf::from("http://127.0.0.1:5173")],
    };
    let handle = start_bridge_server(cfg, Arc::clone(&backend) as Arc<dyn MidiPortBackend>)
        .await
        .unwrap();
    let addr = handle.local_addr();

    let mut req = format!("ws://{addr}/?token=reenum-tok")
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert("Origin", HdrVal::from_static("http://127.0.0.1:5173"));
    let (ws, _resp) = connect_async(req).await.unwrap();
    let (_sink, mut source) = ws.split();

    backend.emit_tap(TapEvt {
        dir: WireDir::HostToDev,
        cable: 0,
        bus: 1,
        dev_addr: 3,
        ts_us: 1000,
        bytes: vec![0xF0, 0x21, 0x25, 0x01, 0x7E, 0x01, 0xF7],
    });
    backend.emit_tap(TapEvt {
        dir: WireDir::HostToDev,
        cable: 0,
        bus: 1,
        dev_addr: 4,
        ts_us: 1_900_000,
        bytes: vec![0xF0, 0x21, 0x25, 0x7F, 0x11, 0xF7],
    });

    let mut saw_notice = false;
    for _ in 0..4 {
        let msg = tokio::time::timeout(Duration::from_millis(500), source.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let WsMsg::Text(txt) = msg
            && txt.contains("1:4")
            && txt.contains("usbpcap_state")
        {
            saw_notice = true;
            break;
        }
    }
    assert!(saw_notice, "expected WS UsbpcapState re-enumeration notice");
    handle.shutdown();
}
