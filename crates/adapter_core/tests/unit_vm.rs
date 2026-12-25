use std::collections::BTreeMap;
use std::string::String as StrBuf;

use adapter_core::spec::{assemble_envelope, verify_and_unpack};
use adapter_core::{
    AutoAckSpec, BitLens, BitOrder, CoreError, DevMeta, Endian, EnumOpt, EnvelopeSpec, FrameSpan,
    IntegrityAlgebra, IntegrityCodec, IntegrityDomain, IntegritySpec, LogicalFrame, MidiSpec,
    MidiStreamParser, NoopPluginHost, OnConnectStep, ParserCfg, PluginHost, ScaleSpec, SessionFsm,
    SessionSpec, StreamTransform, StreamingPcapReader, TransactionRunner, TransactionSpec, TxEvt,
    TxRunMode, TxRunnerState, TxStepSpec, UsbDir, WireIntCodec, decode_integrity_bytes,
    encode_integrity_bytes, encode_logical_frame, eval_integrity, parse_pcap_usb_midi, phys_to_raw,
    plan_transaction, raw_to_phys, unpack_chain, unpack_group_split, unpack_msb_block,
    verify_dry_run,
};

struct XorPluginHost;

impl PluginHost for XorPluginHost {
    fn pack_hook(&self, plugin_id: u16, raw: &[u8]) -> Result<Vec<u8>, CoreError> {
        if plugin_id != 7 {
            return Err(CoreError::PluginUnavailable { plugin_id });
        }
        Ok(raw.iter().map(|&byte| (byte ^ 0x55) & 0x7F).collect())
    }

    fn unpack_hook(&self, plugin_id: u16, src: &[u8]) -> Result<Vec<u8>, CoreError> {
        if plugin_id != 7 {
            return Err(CoreError::PluginUnavailable { plugin_id });
        }
        Ok(src.iter().map(|&byte| (byte ^ 0x55) & 0x7F).collect())
    }
}

#[test]
fn strict_unpack_rejects_malformed_inputs() {
    let err_tail = unpack_msb_block(&[0x00], 7, BitOrder::LsbFirst, true);
    assert_eq!(err_tail, Err(CoreError::MalformedPayload));

    let err_msb = unpack_msb_block(&[0x80, 0x01], 7, BitOrder::LsbFirst, true);
    assert_eq!(err_msb, Err(CoreError::MalformedPayload));

    let err_odd_nibble = unpack_group_split(&[0x01, 0x02, 0x03], 4, Endian::Big);
    assert_eq!(err_odd_nibble, Err(CoreError::MalformedPayload));

    let err_nibble_range = unpack_group_split(&[0x10, 0x00], 4, Endian::Big);
    assert_eq!(err_nibble_range, Err(CoreError::MalformedPayload));

    // Non-zero trailing pad bit for 7-bit stream encoding of 1 byte (2 chunks = 14 bits, 6 pad bits).
    let err_pad = unpack_group_split(&[0x7F, 0x02], 7, Endian::Little);
    assert_eq!(err_pad, Err(CoreError::MalformedPayload));
}

#[test]
fn integrity_codecs_and_algebras_work() {
    for codec in [
        IntegrityCodec::U7Be,
        IntegrityCodec::U7Le,
        IntegrityCodec::NibbleBe,
        IntegrityCodec::NibbleLe,
    ] {
        let len = match codec {
            IntegrityCodec::U7Be | IntegrityCodec::U7Le => 2,
            IntegrityCodec::NibbleBe | IntegrityCodec::NibbleLe => 4,
        };
        let encoded = encode_integrity_bytes(0x3A5B, len, codec).unwrap();
        let decoded = decode_integrity_bytes(&encoded, codec).unwrap();
        assert_eq!(decoded, 0x3A5B);
    }
    assert_eq!(
        decode_integrity_bytes(&[0x80, 0x01], IntegrityCodec::U7Be),
        Err(CoreError::MalformedPayload)
    );
    assert_eq!(
        decode_integrity_bytes(&[0x10, 0x01], IntegrityCodec::NibbleBe),
        Err(CoreError::MalformedPayload)
    );

    let mod_sum = eval_integrity(
        IntegrityAlgebra::ModSum {
            modulus: 128,
            init: 0,
            twos_complement: true,
            out_mask: 0x7F,
        },
        &[0x41, 0x10, 0x01],
    )
    .unwrap();
    assert_eq!(mod_sum, 46);

    let xor = eval_integrity(
        IntegrityAlgebra::BitXor {
            init: 0x00,
            out_mask: 0x7F,
        },
        &[0x12, 0x34, 0x56],
    )
    .unwrap();
    assert_eq!(xor, 0x12 ^ 0x34 ^ 0x56);
}

#[test]
fn plugin_host_noop_and_custom() {
    let noop = NoopPluginHost;
    let chain = [StreamTransform::WasmHook { plugin_id: 7 }];
    assert_eq!(
        unpack_chain(&chain, &[0x11], &noop),
        Err(CoreError::PluginUnavailable { plugin_id: 7 })
    );
    let custom = XorPluginHost;
    let out = unpack_chain(&chain, &[0x11, 0x22], &custom).unwrap();
    assert_eq!(out, vec![0x44, 0x77]);
}

#[test]
fn scale_specs_roundtrip() {
    let linear = ScaleSpec::Linear {
        raw_min: 0,
        raw_max: 1000,
        phys_min: 0.0,
        phys_max: 10.0,
        unit: StrBuf::from(""),
    };
    assert_eq!(phys_to_raw(&linear, 5.0).unwrap(), 500);
    assert!((raw_to_phys(&linear, 500).unwrap() - 5.0).abs() < 1e-9);

    let log_scale = ScaleSpec::Log {
        raw_min: 0,
        raw_max: 100,
        phys_min: 20.0,
        phys_max: 20_000.0,
        unit: StrBuf::from("Hz"),
    };
    let mid_raw = phys_to_raw(&log_scale, 632.455_532_033_675_9).unwrap();
    assert_eq!(mid_raw, 50);

    let toggle = ScaleSpec::Toggle {
        off_raw: 0,
        on_raw: 1,
    };
    assert_eq!(phys_to_raw(&toggle, 1.0).unwrap(), 1);
    assert_eq!(raw_to_phys(&toggle, 0).unwrap(), 0.0);

    let enum_scale = ScaleSpec::Enum {
        options: vec![
            EnumOpt {
                raw: 10,
                label: StrBuf::from("Off"),
            },
            EnumOpt {
                raw: 20,
                label: StrBuf::from("Hall"),
            },
        ],
    };
    assert_eq!(phys_to_raw(&enum_scale, 1.0).unwrap(), 20);
    assert_eq!(raw_to_phys(&enum_scale, 20).unwrap(), 1.0);
}

#[test]
fn stream_parser_normalizes_sysex_cc_nrpn_pc() {
    let mut parser = MidiStreamParser::new(ParserCfg {
        cc14_msb_mask: 1u32 << 1,
        enable_nrpn: true,
        nrpn_14bit: true,
        chunk_rules: vec![],
    });

    // Interleaved realtime 0xF8 inside SysEx must not break the frame.
    let frames = parser.feed(&[0xF0, 0x7E, 0xF8, 0x7F, 0x06, 0x01, 0xF7]);
    assert_eq!(
        frames,
        vec![LogicalFrame::SysEx(vec![
            0xF0, 0x7E, 0x7F, 0x06, 0x01, 0xF7
        ])]
    );

    // Running status CC14 + CC7 + NRPN 14-bit + PC.
    let frames = parser.feed(&[
        0xB0, 1, 0x40, 33, 0x20, 7, 100, 99, 0x01, 98, 0x02, 6, 0x03, 38, 0x04, 0xC2, 12,
    ]);
    assert_eq!(
        frames,
        vec![
            LogicalFrame::Cc14 {
                ch: 0,
                msb_cc: 1,
                val: (0x40 << 7) | 0x20,
            },
            LogicalFrame::Cc7 {
                ch: 0,
                cc: 7,
                val: 100,
            },
            LogicalFrame::Nrpn {
                ch: 0,
                addr: (0x01 << 7) | 0x02,
                val: (0x03 << 7) | 0x04,
                is_14bit: true,
            },
            LogicalFrame::Pc { ch: 2, prog: 12 },
        ]
    );
}

#[test]
fn session_fsm_handshake_heartbeat_ack() {
    let spec = SessionSpec {
        on_connect: vec![OnConnectStep {
            send_template: StrBuf::from("F0 7E 7F 06 01 F7"),
            expect_reply_mask: Some(StrBuf::from("F0 7E ?? 06 02 00 21 45 F7")),
        }],
        heartbeat_interval_ms: Some(1000),
        heartbeat_template: Some(StrBuf::from("F0 00 21 45 01 $seq_u7 F7")),
        auto_acks: vec![AutoAckSpec {
            match_mask: StrBuf::from("F0 00 21 45 30 $chunk_seq F7"),
            reply_template: StrBuf::from("F0 00 21 45 31 $chunk_seq F7"),
        }],
    };
    let mut fsm = SessionFsm::from_spec(&spec).unwrap();
    assert_eq!(
        fsm.next_connect_frame().unwrap(),
        Some(vec![0xF0, 0x7E, 0x7F, 0x06, 0x01, 0xF7])
    );
    assert!(!fsm.is_connected());
    assert_eq!(fsm.next_connect_frame().unwrap(), None);

    let ack = fsm
        .on_inbound(&[0xF0, 0x7E, 0x01, 0x06, 0x02, 0x00, 0x21, 0x45, 0xF7])
        .unwrap();
    assert_eq!(ack, None);
    assert!(fsm.is_connected());

    let chunk_ack = fsm
        .on_inbound(&[0xF0, 0x00, 0x21, 0x45, 0x30, 0x05, 0xF7])
        .unwrap();
    assert_eq!(
        chunk_ack,
        Some(vec![0xF0, 0x00, 0x21, 0x45, 0x31, 0x05, 0xF7])
    );

    let hb1 = fsm.poll_heartbeat(0).unwrap().unwrap();
    assert_eq!(hb1[..5], [0xF0, 0x00, 0x21, 0x45, 0x01]);
    assert_eq!(fsm.poll_heartbeat(500).unwrap(), None);
    let hb2 = fsm.poll_heartbeat(1000).unwrap().unwrap();
    assert_eq!(hb2[5], (hb1[5] + 1) & 0x7F);
}

#[test]
fn midispec_roundtrip_and_non_destructive_rmw() {
    let toml_doc = r#"
schema_version = 1

[device]
id = "generic-amp-v1"
name = "Generic Amp"
identity_reply_mask = "F0 7E ?? 06 02 00 21 45 F7"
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
domain = "unpacked"
input_span = { start_from_head = 0, end_from_tail = 0 }
target_span = { start_from_head = 13, end_from_tail = 1 }
codec = "u7_be"
alg = { kind = "PolyCrc", width_bits = 14, in_bits_per_byte = 8, poly = 0x2757, init = 0, xor_out = 0, reflect = false }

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
id = "master.vol"
label = "Master Volume"
group = "Output"
scale = { kind = "Linear", raw_min = 0, raw_max = 127, phys_min = 0.0, phys_max = 100.0, unit = "%" }

[parameters.binding]
kind = "cc7"
ch = 0
cc = 7
"#;

    let spec = MidiSpec::from_toml(toml_doc).unwrap();
    let host = NoopPluginHost;
    let frame = spec.encode_param_write("amp.drive", 1234, &host).unwrap();
    let decoded = spec
        .decode_inbound(&LogicalFrame::SysEx(frame), &host)
        .unwrap();
    assert_eq!(decoded, vec![(StrBuf::from("amp.drive"), 1234)]);

    // Build a 7-byte patch dump with unknown surrounding bits set.
    let raw_dump = [0xA5u8, 0x5A, 0xC3, 0x3C, 0xF0, 0x0F, 0x99];
    let dump_env = spec.envelopes.get("patch_dump").unwrap();
    let wire_dump = adapter_core::spec::assemble_envelope(dump_env, &raw_dump, &host).unwrap();
    let patched_wire = spec
        .patch_dump_rmw("patch_dump", &wire_dump, &[("amp.drive", 1500)], &host)
        .unwrap();
    let patched_raw =
        adapter_core::spec::verify_and_unpack(dump_env, &patched_wire, &host).unwrap();
    let lens = BitLens {
        bit_offset: 13,
        bit_width: 11,
        signed: false,
        endian: Endian::Little,
    };
    assert_eq!(adapter_core::read_bits(&patched_raw, lens).unwrap(), 1500);
    // Confirm every unknown bit outside 13..24 matches raw_dump exactly.
    for abs_bit in 0..(raw_dump.len() * 8) {
        if !(13..24).contains(&abs_bit) {
            let a = (patched_raw[abs_bit / 8] >> (abs_bit % 8)) & 1;
            let b = (raw_dump[abs_bit / 8] >> (abs_bit % 8)) & 1;
            assert_eq!(a, b);
        }
    }
}

#[test]
fn pcap_usbpcap_and_usbmon_parse() {
    // Classic PCAP with LINKTYPE_USBPCAP (249) containing a 5-byte SysEx Host->Dev.
    let mut pcap = Vec::new();
    pcap.extend_from_slice(&0xA1B2_C3D4u32.to_le_bytes());
    pcap.extend_from_slice(&2u16.to_le_bytes());
    pcap.extend_from_slice(&4u16.to_le_bytes());
    pcap.extend_from_slice(&0u32.to_le_bytes());
    pcap.extend_from_slice(&0u32.to_le_bytes());
    pcap.extend_from_slice(&65535u32.to_le_bytes());
    pcap.extend_from_slice(&249u32.to_le_bytes());

    let mut urb = vec![0u8; 27];
    urb[0..2].copy_from_slice(&27u16.to_le_bytes());
    urb[17..19].copy_from_slice(&1u16.to_le_bytes()); // bus = 1
    urb[19..21].copy_from_slice(&4u16.to_le_bytes()); // dev_addr = 4
    urb[21] = 0x01; // OUT endpoint
    urb[22] = 0x03; // Bulk transfer
    urb[23..27].copy_from_slice(&8u32.to_le_bytes());
    // Two 4-byte USB-MIDI packets for F0 7E 7F 06 01 F7.
    urb.extend_from_slice(&[0x04, 0xF0, 0x7E, 0x7F, 0x07, 0x06, 0x01, 0xF7]);

    pcap.extend_from_slice(&1u32.to_le_bytes());
    pcap.extend_from_slice(&250u32.to_le_bytes());
    pcap.extend_from_slice(&(urb.len() as u32).to_le_bytes());
    pcap.extend_from_slice(&(urb.len() as u32).to_le_bytes());
    pcap.extend_from_slice(&urb);

    // Append a mouse/HID Interrupt URB and a non-MIDI Bulk URB to ensure both are rejected.
    let mut mouse_urb = vec![0u8; 27];
    mouse_urb[0..2].copy_from_slice(&27u16.to_le_bytes());
    mouse_urb[16] = 0x01; // PDO->FDO
    mouse_urb[21] = 0x82; // IN endpoint
    mouse_urb[22] = 0x01; // Interrupt transfer (HID mouse)
    mouse_urb[23..27].copy_from_slice(&4u32.to_le_bytes());
    mouse_urb.extend_from_slice(&[0x0B, 0xB0, 0x07, 0x40]);
    pcap.extend_from_slice(&2u32.to_le_bytes());
    pcap.extend_from_slice(&0u32.to_le_bytes());
    pcap.extend_from_slice(&(mouse_urb.len() as u32).to_le_bytes());
    pcap.extend_from_slice(&(mouse_urb.len() as u32).to_le_bytes());
    pcap.extend_from_slice(&mouse_urb);

    let mut bogus_bulk = vec![0u8; 27];
    bogus_bulk[0..2].copy_from_slice(&27u16.to_le_bytes());
    bogus_bulk[21] = 0x02; // OUT endpoint
    bogus_bulk[22] = 0x03; // Bulk transfer (non-MIDI device)
    bogus_bulk[23..27].copy_from_slice(&4u32.to_le_bytes());
    bogus_bulk.extend_from_slice(&[0x0B, 0xFF, 0xAA, 0x99]);
    pcap.extend_from_slice(&3u32.to_le_bytes());
    pcap.extend_from_slice(&0u32.to_le_bytes());
    pcap.extend_from_slice(&(bogus_bulk.len() as u32).to_le_bytes());
    pcap.extend_from_slice(&(bogus_bulk.len() as u32).to_le_bytes());
    pcap.extend_from_slice(&bogus_bulk);

    let (_fmt, evts) = parse_pcap_usb_midi(&pcap).unwrap();
    assert_eq!(evts.len(), 1);
    assert_eq!(evts[0].dir, UsbDir::HostToDev);
    assert_eq!(evts[0].bus, 1);
    assert_eq!(evts[0].dev_addr, 4);
    assert_eq!(evts[0].ts_us, 1_000_250);
    assert_eq!(evts[0].bytes, vec![0xF0, 0x7E, 0x7F, 0x06, 0x01, 0xF7]);

    // PCAPNG with LINKTYPE_USB_LINUX_MMAPPED (220) containing Dev->Host IN completion.
    let mut ng = Vec::new();
    // SHB
    ng.extend_from_slice(&0x0A0D_0D0Au32.to_le_bytes());
    ng.extend_from_slice(&28u32.to_le_bytes());
    ng.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes());
    ng.extend_from_slice(&1u16.to_le_bytes());
    ng.extend_from_slice(&0u16.to_le_bytes());
    ng.extend_from_slice(&(-1i64).to_le_bytes());
    ng.extend_from_slice(&28u32.to_le_bytes());
    // IDB
    ng.extend_from_slice(&1u32.to_le_bytes());
    ng.extend_from_slice(&20u32.to_le_bytes());
    ng.extend_from_slice(&220u16.to_le_bytes());
    ng.extend_from_slice(&0u16.to_le_bytes());
    ng.extend_from_slice(&65535u32.to_le_bytes());
    ng.extend_from_slice(&20u32.to_le_bytes());
    // EPB with 64-byte mon_bin_hdr + 4-byte SysEx end? Send CC 0xB0 0x07 0x40.
    let mut mon = vec![0u8; 64];
    mon[8] = b'C'; // Complete
    mon[9] = 3; // Bulk
    mon[10] = 0x81; // IN endpoint
    mon[36..40].copy_from_slice(&4u32.to_le_bytes());
    mon.extend_from_slice(&[0x0B, 0xB0, 0x07, 0x40]);
    let epb_len = 12 + 20 + mon.len();
    ng.extend_from_slice(&6u32.to_le_bytes());
    ng.extend_from_slice(&(epb_len as u32).to_le_bytes());
    ng.extend_from_slice(&0u32.to_le_bytes());
    ng.extend_from_slice(&0u32.to_le_bytes());
    ng.extend_from_slice(&500u32.to_le_bytes());
    ng.extend_from_slice(&(mon.len() as u32).to_le_bytes());
    ng.extend_from_slice(&(mon.len() as u32).to_le_bytes());
    ng.extend_from_slice(&mon);
    ng.extend_from_slice(&(epb_len as u32).to_le_bytes());

    let (_fmt2, evts2) = parse_pcap_usb_midi(&ng).unwrap();
    assert_eq!(evts2.len(), 1);
    assert_eq!(evts2[0].dir, UsbDir::DevToHost);
    assert_eq!(evts2[0].ts_us, 500);
    assert_eq!(evts2[0].bytes, vec![0xB0, 0x07, 0x40]);

    // Streaming incremental reader yields exact same frames when fed 1 byte at a time.
    let mut stream_classic = StreamingPcapReader::new();
    let mut streamed_evts = Vec::new();
    for byte in &pcap {
        streamed_evts.extend(stream_classic.push(&[*byte]).unwrap());
    }
    assert_eq!(streamed_evts, evts);

    let mut stream_ng = StreamingPcapReader::new();
    let mut streamed_ng_evts = Vec::new();
    for chunk in ng.chunks(7) {
        streamed_ng_evts.extend(stream_ng.push(chunk).unwrap());
    }
    assert_eq!(streamed_ng_evts, evts2);
}

#[test]
fn multi_dev_sysex_reassembly_is_isolated() {
    let mut reasm = adapter_core::UsbMidiReassembler::new();
    let mut out = Vec::new();
    // Interleave two SysEx frames on cable 0 from different USB dev_addrs (3 and 5).
    reasm.push_usb_urb(
        UsbDir::HostToDev,
        1,
        3,
        10,
        &[0x04, 0xF0, 0x21, 0x25],
        &mut out,
    );
    reasm.push_usb_urb(
        UsbDir::HostToDev,
        1,
        5,
        11,
        &[0x04, 0xF0, 0x7E, 0x7F],
        &mut out,
    );
    reasm.push_usb_urb(
        UsbDir::HostToDev,
        1,
        3,
        12,
        &[0x07, 0x01, 0x02, 0xF7],
        &mut out,
    );
    reasm.push_usb_urb(
        UsbDir::HostToDev,
        1,
        5,
        13,
        &[0x06, 0x06, 0xF7, 0x00],
        &mut out,
    );

    assert_eq!(out.len(), 2);
    assert_eq!(out[0].bus, 1);
    assert_eq!(out[0].dev_addr, 3);
    assert_eq!(out[0].bytes, vec![0xF0, 0x21, 0x25, 0x01, 0x02, 0xF7]);
    assert_eq!(out[1].bus, 1);
    assert_eq!(out[1].dev_addr, 5);
    assert_eq!(out[1].bytes, vec![0xF0, 0x7E, 0x7F, 0x06, 0xF7]);
}

#[test]
fn encode_logical_frame_roundtrips() {
    let mut parser = MidiStreamParser::new(ParserCfg {
        cc14_msb_mask: 1u32 << 1,
        enable_nrpn: true,
        nrpn_14bit: true,
        chunk_rules: vec![],
    });
    let frames = [
        LogicalFrame::SysEx(vec![0xF0, 0x7E, 0x7F, 0x06, 0x01, 0xF7]),
        LogicalFrame::Cc7 {
            ch: 2,
            cc: 7,
            val: 99,
        },
        LogicalFrame::Cc14 {
            ch: 1,
            msb_cc: 1,
            val: 12_345,
        },
        LogicalFrame::Nrpn {
            ch: 0,
            addr: 513,
            val: 9_876,
            is_14bit: true,
        },
        LogicalFrame::Pc { ch: 3, prog: 42 },
    ];
    for frame in &frames {
        let bytes = encode_logical_frame(frame);
        let parsed = parser.feed(&bytes);
        assert_eq!(parsed, vec![frame.clone()]);
    }
}

#[test]
fn transaction_plan_dry_run_step_continuous_and_timeout_breaker() {
    let mut envelopes = BTreeMap::new();
    envelopes.insert(
        StrBuf::from("fw_chunk"),
        EnvelopeSpec {
            prefix: StrBuf::from("F0 21 25 7F 56 45 01 2C 12"),
            suffix: StrBuf::from("F7"),
            request_frame: None,
            payload_span: FrameSpan::new(9, 2),
            integrity: Some(IntegritySpec {
                domain: IntegrityDomain::Wire,
                input_span: FrameSpan::new(1, 2),
                target_span: FrameSpan::new(17, 1),
                codec: IntegrityCodec::U7Be,
                alg: IntegrityAlgebra::ModSum {
                    modulus: 128,
                    init: 0,
                    twos_complement: true,
                    out_mask: 0x7F,
                },
            }),
            transforms: vec![StreamTransform::Identity],
            chunking: None,
        },
    );
    let spec = MidiSpec {
        schema_version: 1,
        dev: DevMeta {
            id: StrBuf::from("ve-boot"),
            name: StrBuf::from("VE Bootloader"),
            identity_reply_mask: None,
            min_frame_interval_ms: 8,
        },
        session: None,
        envelopes,
        parameters: Vec::new(),
        transactions: vec![TransactionSpec {
            id: StrBuf::from("fw_update"),
            name: StrBuf::from("Firmware Update"),
            steps: vec![
                TxStepSpec::SendAndExpect {
                    label: StrBuf::from("Query Bootloader"),
                    send_hex: StrBuf::from("F0 21 25 7F 56 45 01 2C 11 00 00 38 00 0E 02 F7"),
                    expect_mask: Some(StrBuf::from(
                        "F0 21 25 7F 56 45 01 2C 12 00 00 38 00 ?? ?? ?? ?? F7",
                    )),
                    timeout_ms: 500,
                    retries: 1,
                },
                TxStepSpec::ChunkedTransfer {
                    label: StrBuf::from("Write Chunk"),
                    envelope: StrBuf::from("fw_chunk"),
                    header_template_unpacked: StrBuf::from("00 00 00 00"),
                    chunk_size: 4,
                    seq_lens: Some(BitLens {
                        bit_offset: 0,
                        bit_width: 7,
                        signed: false,
                        endian: Endian::Big,
                    }),
                    seq_codec: WireIntCodec::RawBits,
                    seq_start: 1,
                    seq_mod: 128,
                    addr_lens: Some(BitLens {
                        bit_offset: 24,
                        bit_width: 7,
                        signed: false,
                        endian: Endian::Big,
                    }),
                    addr_codec: WireIntCodec::RawBits,
                    addr_start: 0,
                    addr_stride: 4,
                    pad_byte: Some(0x00),
                    ack_mask: Some(StrBuf::from("F0 21 25 7F 56 45 01 2C 13 $seq F7")),
                    timeout_ms: 500,
                    retries: 1,
                },
            ],
        }],
    };

    // Roundtrip TOML serialization of MidiSpec with [[transactions]].
    let toml_text = spec.to_toml().unwrap();
    let reparsed = MidiSpec::from_toml(&toml_text).unwrap();
    assert_eq!(reparsed.transactions.len(), 1);

    let host = NoopPluginHost;
    let payload = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66];
    let planned = plan_transaction(&reparsed, "fw_update", &payload, &host).unwrap();
    assert_eq!(planned.len(), 3);

    // Dry-run exact byte-for-byte match check.
    let recorded: Vec<Vec<u8>> = planned.iter().map(|f| f.send_bytes.clone()).collect();
    let diff_ok = verify_dry_run(&planned, &recorded);
    assert_eq!(diff_ok.matched_cnt, 3);
    assert_eq!(diff_ok.first_mismatch_idx, None);

    // Step mode: pauses after each ACK until advance_step() is explicitly called.
    let mut step_runner =
        TransactionRunner::new(StrBuf::from("fw_update"), planned.clone(), TxRunMode::Step);
    assert!(matches!(
        step_runner.advance_step(0),
        TxEvt::SendFrame { idx: 0, .. }
    ));
    let hs_reply = [
        0xF0, 0x21, 0x25, 0x7F, 0x56, 0x45, 0x01, 0x2C, 0x12, 0x00, 0x00, 0x38, 0x00, 0, 0, 0, 0,
        0xF7,
    ];
    assert_eq!(
        step_runner.on_inbound(&hs_reply, 10),
        TxEvt::StepAcked { idx: 0 }
    );
    assert!(matches!(
        step_runner.snapshot().status,
        TxRunnerState::PausedReady { next_idx: 1 }
    ));

    // Continuous mode: auto-advances on ACK, enforces $seq match, and trips breaker on wrong seq.
    let mut cont_runner = TransactionRunner::new(
        StrBuf::from("fw_update"),
        planned.clone(),
        TxRunMode::Continuous,
    );
    assert!(matches!(
        cont_runner.advance_step(0),
        TxEvt::SendFrame { idx: 0, .. }
    ));
    assert!(matches!(
        cont_runner.on_inbound(&hs_reply, 5),
        TxEvt::SendFrame { idx: 1, .. }
    ));
    let bad_ack = [
        0xF0, 0x21, 0x25, 0x7F, 0x56, 0x45, 0x01, 0x2C, 0x13, 99, 0xF7,
    ];
    assert!(matches!(
        cont_runner.on_inbound(&bad_ack, 10),
        TxEvt::Aborted { idx: 1, .. }
    ));

    // Timeout retries once, then trips circuit breaker.
    let mut to_runner =
        TransactionRunner::new(StrBuf::from("fw_update"), planned, TxRunMode::Continuous);
    let _ = to_runner.advance_step(100);
    assert_eq!(to_runner.poll_timeout(599), TxEvt::None);
    assert!(matches!(
        to_runner.poll_timeout(600),
        TxEvt::SendFrame { idx: 0, .. }
    ));
    assert!(matches!(
        to_runner.poll_timeout(1100),
        TxEvt::Aborted { idx: 0, .. }
    ));
}

#[test]
fn tail_anchored_frame_span_roundtrips_varlen_envelopes() {
    let env = EnvelopeSpec {
        prefix: StrBuf::from("F0 00 21 45 12"),
        suffix: StrBuf::from("F7"),
        request_frame: None,
        payload_span: FrameSpan::new(5, 2),
        integrity: Some(IntegritySpec {
            domain: IntegrityDomain::Wire,
            input_span: FrameSpan::new(1, 2),
            target_span: FrameSpan::from_tail(2, 1),
            codec: IntegrityCodec::U7Be,
            alg: IntegrityAlgebra::ModSum {
                modulus: 128,
                init: 7,
                twos_complement: true,
                out_mask: 0x7F,
            },
        }),
        transforms: vec![StreamTransform::Identity],
        chunking: None,
    };
    let host = NoopPluginHost;
    for payload in [vec![0x01u8, 0x02, 0x03, 0x04], vec![0x10u8; 19]] {
        let wire = assemble_envelope(&env, &payload, &host).unwrap();
        let unpacked = verify_and_unpack(&env, &wire, &host).unwrap();
        assert_eq!(unpacked, payload);
    }

    // Backward compatibility: FrameSpan::new omits `start_from_tail` when serialized.
    let head_spec = MidiSpec {
        schema_version: 1,
        dev: DevMeta {
            id: StrBuf::from("compat"),
            name: StrBuf::from("Compat"),
            identity_reply_mask: None,
            min_frame_interval_ms: 8,
        },
        session: None,
        envelopes: {
            let mut m = BTreeMap::new();
            m.insert(
                StrBuf::from("write"),
                EnvelopeSpec {
                    payload_span: FrameSpan::new(5, 2),
                    integrity: None,
                    ..env
                },
            );
            m
        },
        parameters: Vec::new(),
        transactions: Vec::new(),
    };
    let toml_out = head_spec.to_toml().unwrap();
    assert!(!toml_out.contains("start_from_tail"));
    let reparsed = MidiSpec::from_toml(&toml_out).unwrap();
    assert_eq!(reparsed, head_spec);
}
