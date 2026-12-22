use std::net::SocketAddr;
use std::string::String as StrBuf;
use std::sync::Arc;
use std::time::Duration;

use adapter_bridge::{
    BridgeCfg, BridgeError, ClientCmd, LoopbackMitmBackend, MidiPortBackend, ServerEvt,
    WasmiPluginHost, WireDir, decode_bin_ws_frame, start_bridge_server,
};
use adapter_core::PluginHost;
use futures_util::{SinkExt, StreamExt};
use serde_json::to_string as to_json_str;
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
