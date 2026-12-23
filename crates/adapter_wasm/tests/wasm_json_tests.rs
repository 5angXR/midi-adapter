use adapter_wasm::WasmWorkbench;
use serde_json::{Value as JsonVal, to_string as to_json_str};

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

    // Verify merge_learned_param accumulates two parameters cleanly.
    let sample = [
        0xF0u8, 0x00, 0x21, 0x45, 0x12, 0x00, 0x01, 0x04, 0x00, 0x00, 0x13, 0xF7,
    ];
    let merge1 = serde_json::json!({
        "op": "merge_learned_param",
        "existing_toml": null,
        "dev_id": "learn-dev",
        "dev_name": "Learned Dev",
        "sample_frame": sample,
        "payload_span": { "start_from_head": 5, "end_from_tail": 2 },
        "integrity": {
            "domain": "wire",
            "input_span": { "start_from_head": 1, "end_from_tail": 2 },
            "target_span": { "start_from_head": 10, "end_from_tail": 1 },
            "codec": "u7_be",
            "alg": { "kind": "ModSum", "modulus": 128, "init": 0, "twos_complement": true, "out_mask": 127 }
        },
        "param_id": "amp.gain",
        "param_label": "Gain",
        "param_group": "Amp",
        "scale": { "kind": "Linear", "raw_min": 0, "raw_max": 255, "phys_min": 0.0, "phys_max": 10.0, "unit": "" },
        "inferred": {
            "transform": { "kind": "MsbBlockPack", "data_bytes_per_block": 7, "bit_order": "LsbFirst", "msb_at_head": true },
            "lens": { "bit_offset": 16, "bit_width": 8, "signed": false, "endian": "Little" },
            "min_val": 0,
            "max_val": 255,
            "score": 110.0
        },
        "is_snapshot": false
    });
    let resp1 = wb.exec_json_str(&to_json_str(&merge1).unwrap());
    assert!(resp1.contains("\"status\":\"spec_exported\""));
    let parsed1: JsonVal = serde_json::from_str(&resp1).unwrap();
    let toml1 = parsed1["toml"].as_str().unwrap();

    let merge2 = serde_json::json!({
        "op": "merge_learned_param",
        "existing_toml": toml1,
        "dev_id": "learn-dev",
        "dev_name": "Learned Dev",
        "sample_frame": sample,
        "payload_span": { "start_from_head": 5, "end_from_tail": 2 },
        "integrity": {
            "domain": "wire",
            "input_span": { "start_from_head": 1, "end_from_tail": 2 },
            "target_span": { "start_from_head": 10, "end_from_tail": 1 },
            "codec": "u7_be",
            "alg": { "kind": "ModSum", "modulus": 128, "init": 0, "twos_complement": true, "out_mask": 127 }
        },
        "param_id": "amp.boost",
        "param_label": "Boost",
        "param_group": "Amp",
        "scale": { "kind": "Toggle", "off_raw": 0, "on_raw": 1 },
        "inferred": {
            "transform": { "kind": "MsbBlockPack", "data_bytes_per_block": 7, "bit_order": "LsbFirst", "msb_at_head": true },
            "lens": { "bit_offset": 24, "bit_width": 1, "signed": false, "endian": "Little" },
            "min_val": 0,
            "max_val": 1,
            "score": 99.0
        },
        "is_snapshot": false
    });
    let resp2 = wb.exec_json_str(&to_json_str(&merge2).unwrap());
    assert!(resp2.contains("amp.gain"));
    assert!(resp2.contains("amp.boost"));
}
