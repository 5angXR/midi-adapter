use adapter_wasm::WasmWorkbench;
use serde_json::to_string as to_json_str;

const AMP_TOML: &str = r#"
schema_version = 1

[device]
id = "amp-wasm"
name = "WASM Amp"
min_frame_interval_ms = 8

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
id = "amp.drive"
label = "Drive"
group = "Amp"
scale = { kind = "Linear", raw_min = 0, raw_max = 1000, phys_min = 0.0, phys_max = 10.0, unit = "" }

[parameters.binding]
kind = "sys_ex"
write_envelope = "param_write"
write_template_unpacked = "01 04 00 00"
write_lens = { bit_offset = 16, bit_width = 16, signed = false, endian = "Little" }
"#;

#[test]
fn wasm_workbench_executes_load_coalesce_and_poll() {
    let mut wb = WasmWorkbench::new();
    let load_req = serde_json::json!({ "op": "load_spec", "toml": AMP_TOML });
    let load_resp = wb.exec_json_str(&to_json_str(&load_req).unwrap());
    assert!(load_resp.contains("\"status\":\"spec_loaded\""));

    for val in 0..50i64 {
        let req = serde_json::json!({
            "op": "set_param",
            "dev_id": "amp-wasm",
            "param_id": "amp.drive",
            "raw_val": val * 20
        });
        let resp = wb.exec_json_str(&to_json_str(&req).unwrap());
        assert!(resp.contains("\"pending_cnt\":1"));
    }

    let poll_req = serde_json::json!({ "op": "poll_outbound", "now_ms": 0 });
    let poll_resp = wb.exec_json_str(&to_json_str(&poll_req).unwrap());
    assert!(poll_resp.contains("\"status\":\"outbound\""));
    assert!(poll_resp.contains("\"pending_cnt\":0"));
}
