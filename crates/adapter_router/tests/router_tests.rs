use std::string::String as StrBuf;

use adapter_core::spec::assemble_envelope;
use adapter_core::{LogicalFrame, MidiSpec, NoopPluginHost};
use adapter_router::{RouteRule, RouterEngine};

const AMP_SPEC_TOML: &str = r#"
schema_version = 1

[device]
id = "amp-v1"
name = "Generic Amp"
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

[envelopes.patch_dump]
prefix = "F0 00 21 45 20"
suffix = "F7"
request_frame = "F0 00 21 45 11 00 F7"
payload_span = { start_from_head = 5, end_from_tail = 3 }
transforms = [
  { kind = "MsbBlockPack", data_bytes_per_block = 7, bit_order = "LsbFirst", msb_at_head = true }
]

[envelopes.patch_dump.integrity]
domain = "wire"
input_span = { start_from_head = 5, end_from_tail = 3 }
target_span = { start_from_head = 13, end_from_tail = 1 }
codec = "u7_be"
alg = { kind = "PolyCrc", width_bits = 14, in_bits_per_byte = 7, poly = 0x2757, init = 0, xor_out = 0, reflect = false }

[[parameters]]
id = "amp.drive"
label = "Amp Drive"
group = "Amp"
scale = { kind = "Linear", raw_min = 0, raw_max = 2047, phys_min = 0.0, phys_max = 10.0, unit = "" }

[parameters.binding]
kind = "sys_ex"
write_envelope = "param_write"
write_template_unpacked = "01 04 00 00"
write_lens = { bit_offset = 16, bit_width = 16, signed = false, endian = "Little" }
snapshot_envelope = "patch_dump"
snapshot_lens = { bit_offset = 13, bit_width = 11, signed = false, endian = "Little" }

[[parameters]]
id = "amp.cab_idx"
label = "Cab Index"
group = "Cab"
scale = { kind = "Linear", raw_min = 0, raw_max = 15, phys_min = 0.0, phys_max = 15.0, unit = "" }

[parameters.binding]
kind = "sys_ex"
snapshot_envelope = "patch_dump"
snapshot_lens = { bit_offset = 4, bit_width = 4, signed = false, endian = "Little" }
"#;

const PEDAL_SPEC_TOML: &str = r#"
schema_version = 1

[device]
id = "pedal-v1"
name = "Foot Pedal"
min_frame_interval_ms = 4

[envelopes]

[[parameters]]
id = "exp.one"
label = "Expression 1"
group = "Pedal"
scale = { kind = "Linear", raw_min = 0, raw_max = 127, phys_min = 0.0, phys_max = 100.0, unit = "%" }

[parameters.binding]
kind = "cc7"
ch = 0
cc = 11
"#;

#[test]
fn coalescing_merges_burst_and_paces_distinct_params() {
    let host = NoopPluginHost;
    let amp = MidiSpec::from_toml(AMP_SPEC_TOML).unwrap();
    let mut router = RouterEngine::new();
    router.register_dev(amp);

    // Fire 120 rapid updates for the same parameter at t=0.
    for val in 0..120i64 {
        router
            .set_param_raw("amp-v1", "amp.drive", val * 10, &host)
            .unwrap();
    }
    assert_eq!(router.pending_cnt(), 1);
    let emitted = router.poll_outbound(0);
    assert_eq!(emitted.len(), 1);
    assert_eq!(router.pending_cnt(), 0);

    // Verify the single emitted frame carries the latest value (1190).
    let decoded = router
        .dev_spec("amp-v1")
        .unwrap()
        .decode_inbound(&LogicalFrame::SysEx(emitted[0].1.clone()), &host)
        .unwrap();
    assert_eq!(decoded[0].1, 1190);

    // Seed snapshot dump so snapshot-only parameter amp.cab_idx can perform RMW.
    let dump_env = router
        .dev_spec("amp-v1")
        .unwrap()
        .envelopes
        .get("patch_dump")
        .unwrap()
        .clone();
    let raw_dump = [0xA0u8, 0x55, 0xC3, 0x3C, 0xF0, 0x0F, 0x99];
    let wire_dump = assemble_envelope(&dump_env, &raw_dump, &host).unwrap();
    router
        .on_inbound_frame("amp-v1", &LogicalFrame::SysEx(wire_dump), &host)
        .unwrap();

    // Queue two distinct params at t=8ms; only 1 emits at t=8ms and the 2nd emits at t=16ms.
    router
        .set_param_raw("amp-v1", "amp.drive", 500, &host)
        .unwrap();
    router
        .set_param_raw("amp-v1", "amp.cab_idx", 7, &host)
        .unwrap();
    assert_eq!(router.pending_cnt(), 2);
    assert_eq!(router.poll_outbound(8).len(), 1);
    assert_eq!(router.poll_outbound(12).len(), 0);
    assert_eq!(router.poll_outbound(16).len(), 1);
    assert_eq!(router.pending_cnt(), 0);
}

#[test]
fn any_to_any_route_and_pc_snapshot_resync() {
    let host = NoopPluginHost;
    let mut router = RouterEngine::new();
    router.register_dev(MidiSpec::from_toml(AMP_SPEC_TOML).unwrap());
    router.register_dev(MidiSpec::from_toml(PEDAL_SPEC_TOML).unwrap());
    router
        .add_route(RouteRule {
            src_dev_id: StrBuf::from("pedal-v1"),
            src_param_id: StrBuf::from("exp.one"),
            dst_dev_id: StrBuf::from("amp-v1"),
            dst_param_id: StrBuf::from("amp.drive"),
            invert: false,
        })
        .unwrap();

    // Pedal CC7 = 127 routes directly to amp.drive = 2047 SysEx write frame.
    let cc_frame = LogicalFrame::Cc7 {
        ch: 0,
        cc: 11,
        val: 127,
    };
    router
        .on_inbound_frame("pedal-v1", &cc_frame, &host)
        .unwrap();
    let out = router.poll_outbound(0);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0, "amp-v1");
    let decoded = router
        .dev_spec("amp-v1")
        .unwrap()
        .decode_inbound(&LogicalFrame::SysEx(out[0].1.clone()), &host)
        .unwrap();
    assert_eq!(decoded[0].1, 2047);

    // Program Change triggers urgent patch_dump.request_frame ahead of normal queue.
    let pc = LogicalFrame::Pc { ch: 0, prog: 5 };
    router.on_inbound_frame("amp-v1", &pc, &host).unwrap();
    let req_out = router.poll_outbound(10);
    assert_eq!(req_out.len(), 1);
    assert_eq!(req_out[0].1, vec![0xF0, 0x00, 0x21, 0x45, 0x11, 0x00, 0xF7]);

    assert!(router.remove_route(0));
    assert!(router.routes().is_empty());
    assert!(router.remove_dev("pedal-v1"));
    assert!(router.dev_spec("pedal-v1").is_none());
}
