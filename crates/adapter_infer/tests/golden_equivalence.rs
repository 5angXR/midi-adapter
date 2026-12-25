use adapter_core::UsbDir;
use adapter_infer::{
    AnnotationScope, BitSlice, DirectedFrame, FieldAnnotation, FieldCodec, FieldConstraint,
    FieldRole, LearnerCtx, LearnerRegistry, UserAnnotations, dissect_capture, inspect_frames,
};

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn modsum7(slice: &[u8]) -> u8 {
    let sum: u32 = slice.iter().map(|&b| u32::from(b)).sum();
    (sum & 0x7F) as u8
}

fn encode_nibble_be(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() * 2);
    for &b in raw {
        out.push((b >> 4) & 0x0F);
        out.push(b & 0x0F);
    }
    out
}

fn build_synthetic_capture() -> (Vec<DirectedFrame>, UserAnnotations) {
    let mut frames: Vec<DirectedFrame> = Vec::new();
    let mut seq = 1u64;
    let mut ts = 100u64;

    let mut push = |dir: UsbDir, bus: u16, addr: u16, dt: u64, bytes: Vec<u8>| {
        ts += dt;
        frames.push(DirectedFrame::with_usb(seq, ts, dir, bus, addr, bytes));
        seq += 1;
    };

    // Phase 1: Normal mode (USB 1:2) with header root F0 7D 41 42 01 02.
    // Unsolicited device boot banner containing ASCII tag "SYN".
    push(
        UsbDir::DevToHost,
        1,
        2,
        10,
        vec![
            0xF0, 0x7D, 0x41, 0x42, 0x01, 0x02, 0x10, 0x53, 0x59, 0x4E, 0x00, 0xF7,
        ],
    );
    // 1-byte MIDI realtime heartbeat noise.
    push(UsbDir::DevToHost, 1, 2, 5, vec![0xF8]);
    // Handshake request/reply pair with echoed parameter bytes.
    push(
        UsbDir::HostToDev,
        1,
        2,
        20,
        vec![
            0xF0, 0x7D, 0x41, 0x42, 0x01, 0x02, 0x20, 0x03, 0x05, 0x00, 0xF7,
        ],
    );
    push(
        UsbDir::DevToHost,
        1,
        2,
        12,
        vec![
            0xF0, 0x7D, 0x41, 0x42, 0x01, 0x02, 0x20, 0x03, 0x05, 0x01, 0xF7,
        ],
    );
    // Handshake request with retry (identical Host->Dev frame).
    let retry_req = vec![0xF0, 0x7D, 0x41, 0x42, 0x01, 0x02, 0x21, 0x04, 0x02, 0xF7];
    push(UsbDir::HostToDev, 1, 2, 30, retry_req.clone());
    push(UsbDir::HostToDev, 1, 2, 25, retry_req);
    push(
        UsbDir::DevToHost,
        1,
        2,
        15,
        vec![0xF0, 0x7D, 0x41, 0x42, 0x01, 0x02, 0x21, 0x04, 0x00, 0xF7],
    );
    // Non-SysEx capture glitch.
    push(UsbDir::DevToHost, 1, 2, 10, vec![0xB0, 0x07, 0x40]);
    // Reboot command triggering USB re-enumeration (1-to-2 reply burst).
    push(
        UsbDir::HostToDev,
        1,
        2,
        20,
        vec![0xF0, 0x7D, 0x41, 0x42, 0x01, 0x02, 0x2F, 0x01, 0xF7],
    );
    push(
        UsbDir::DevToHost,
        1,
        2,
        10,
        vec![0xF0, 0x7D, 0x41, 0x42, 0x01, 0x02, 0x2F, 0x01, 0x00, 0xF7],
    );
    push(
        UsbDir::DevToHost,
        1,
        2,
        15,
        vec![0xF0, 0x7D, 0x41, 0x42, 0x01, 0x02, 0x2F, 0x01, 0x02, 0xF7],
    );

    // Phase 2: Bootloader mode (USB 1:5) with distinct header root F0 7E 55 4C 00 03.
    // Unsolicited bootloader ready notification.
    push(
        UsbDir::DevToHost,
        1,
        5,
        600,
        vec![
            0xF0, 0x7E, 0x55, 0x4C, 0x00, 0x03, 0x01, 0x42, 0x4F, 0x4F, 0x54, 0xF7,
        ],
    );

    // Section metadata frame carrying nibble-encoded u32_be chunk count = 6.
    let mut meta = vec![0xF0, 0x7E, 0x55, 0x4C, 0x00, 0x03, 0x30];
    meta.extend(encode_nibble_be(&[0x00, 0x00, 0x00, 0x06]));
    meta.extend(encode_nibble_be(&[0x00, 0x00, 0x00, 0x60]));
    meta.push(0xF7);
    push(UsbDir::HostToDev, 1, 5, 40, meta);
    push(
        UsbDir::DevToHost,
        1,
        5,
        12,
        vec![0xF0, 0x7E, 0x55, 0x4C, 0x00, 0x03, 0x30, 0x00, 0xF7],
    );

    // Bulk chunk stream (6 logical chunks, 1 retry triggered by NACK=0x01).
    // Layout: [F0, 7E, 55, 4C, 00, 03, 0x40, seq, addr_hi, addr_lo, 32 nibble payload bytes (16B), ck, F7]
    let build_chunk = |pkt_seq: u8, addr: u16, fill_base: u8, raw_len: usize| -> Vec<u8> {
        let mut raw = Vec::with_capacity(raw_len);
        for idx in 0..raw_len {
            let b = if (12..15).contains(&idx) && raw_len == 16 {
                0x00
            } else {
                fill_base.wrapping_add((idx as u8).wrapping_mul(3))
            };
            raw.push(b);
        }
        let mut frame = vec![
            0xF0,
            0x7E,
            0x55,
            0x4C,
            0x00,
            0x03,
            0x40,
            pkt_seq,
            ((addr >> 7) & 0x7F) as u8,
            (addr & 0x7F) as u8,
        ];
        frame.extend(encode_nibble_be(&raw));
        let ck = modsum7(&frame[7..]);
        frame.push(ck);
        frame.push(0xF7);
        frame
    };

    for idx in 0u8..6 {
        let addr = u16::from(idx) * 16;
        let chunk = build_chunk(idx, addr, 0x10 + idx * 7, 16);
        push(UsbDir::HostToDev, 1, 5, 18, chunk.clone());
        if idx == 2 {
            // Simulate NACK (0x01) followed by identical retry and ACK (0x00).
            push(
                UsbDir::DevToHost,
                1,
                5,
                8,
                vec![0xF0, 0x7E, 0x55, 0x4C, 0x00, 0x03, 0x41, idx, 0x01, 0xF7],
            );
            push(UsbDir::HostToDev, 1, 5, 16, chunk);
        }
        push(
            UsbDir::DevToHost,
            1,
            5,
            8,
            vec![0xF0, 0x7E, 0x55, 0x4C, 0x00, 0x03, 0x41, idx, 0x00, 0xF7],
        );
    }

    // Short tail chunk carrying final 8B payload.
    let tail_chunk = build_chunk(6, 96, 0x60, 8);
    push(UsbDir::HostToDev, 1, 5, 20, tail_chunk);
    push(
        UsbDir::DevToHost,
        1,
        5,
        9,
        vec![0xF0, 0x7E, 0x55, 0x4C, 0x00, 0x03, 0x41, 6, 0x00, 0xF7],
    );

    // Finalize handshake pair.
    push(
        UsbDir::HostToDev,
        1,
        5,
        30,
        vec![0xF0, 0x7E, 0x55, 0x4C, 0x00, 0x03, 0x50, 0x01, 0xF7],
    );
    push(
        UsbDir::DevToHost,
        1,
        5,
        22,
        vec![0xF0, 0x7E, 0x55, 0x4C, 0x00, 0x03, 0x50, 0x01, 0x00, 0xF7],
    );

    // One-way command without reply.
    push(
        UsbDir::HostToDev,
        1,
        5,
        25,
        vec![0xF0, 0x7E, 0x55, 0x4C, 0x00, 0x03, 0x5F, 0x7F, 0xF7],
    );

    // Scoped annotations covering bootloader chunk frames, handshake echo, and nested detail.
    let boot_scope = AnnotationScope {
        dir: None,
        exact_len: None,
        match_col: Some(0),
        match_bytes: vec![0xF0, 0x7E, 0x55, 0x4C, 0x00, 0x03],
    };
    let chunk_scope = AnnotationScope {
        dir: Some(UsbDir::HostToDev),
        exact_len: None,
        match_col: Some(6),
        match_bytes: vec![0x40],
    };
    let ack_scope = AnnotationScope {
        dir: Some(UsbDir::DevToHost),
        exact_len: Some(10),
        match_col: Some(6),
        match_bytes: vec![0x41],
    };

    let mut hdr_ann = FieldAnnotation::simple(1, 6, FieldRole::Header, "Boot Header");
    hdr_ann.scope = boot_scope.clone();

    let mut ascii_ann = FieldAnnotation::simple(2, 4, FieldRole::ModelId, "Tag UL");
    ascii_ann.codec = FieldCodec::Ascii;
    ascii_ann.scope = boot_scope.clone();

    let mut op_ann = FieldAnnotation::simple(6, 7, FieldRole::Opcode, "Boot Op");
    op_ann.codec = FieldCodec::U8;
    op_ann.scope = boot_scope;

    let mut seq_ann = FieldAnnotation::simple(7, 8, FieldRole::SeqCtr, "Seq");
    seq_ann.codec = FieldCodec::MidiU7Be;
    seq_ann.constraint = FieldConstraint::Increment {
        stride: 1,
        modulo: 128,
    };
    seq_ann.scope = chunk_scope.clone();
    seq_ann.bit_slice = Some(BitSlice {
        bit_offset: 1,
        bit_width: 7,
    });

    let mut addr_ann = FieldAnnotation::simple(8, 10, FieldRole::Address, "Offset");
    addr_ann.codec = FieldCodec::MidiU7Be;
    addr_ann.constraint = FieldConstraint::Increment {
        stride: 16,
        modulo: 0,
    };
    addr_ann.scope = chunk_scope.clone();

    let mut pay_ann = FieldAnnotation::simple(10, 42, FieldRole::Payload, "Chunk Data");
    pay_ann.codec = FieldCodec::NibbleBe;
    pay_ann.scope = AnnotationScope {
        exact_len: Some(44),
        ..chunk_scope.clone()
    };

    let mut ck_ann = FieldAnnotation::simple(42, 43, FieldRole::Checksum, "ModSum7");
    ck_ann.codec = FieldCodec::MidiU7Be;
    ck_ann.scope = AnnotationScope {
        exact_len: Some(44),
        ..chunk_scope
    };

    let mut ack_seq_ann = FieldAnnotation::simple(7, 8, FieldRole::SeqCtr, "Ack Seq");
    ack_seq_ann.constraint = FieldConstraint::EchoReq;
    ack_seq_ann.scope = ack_scope.clone();

    let mut ack_st_ann = FieldAnnotation::simple(8, 9, FieldRole::StatusAck, "ACK/NACK");
    ack_st_ann.codec = FieldCodec::U8;
    ack_st_ann.constraint = FieldConstraint::WildcardAny;
    ack_st_ann.scope = ack_scope;

    let mut normal_echo = FieldAnnotation::simple(7, 9, FieldRole::Address, "Echo Param");
    normal_echo.constraint = FieldConstraint::EchoReq;
    normal_echo.scope = AnnotationScope {
        dir: None,
        exact_len: None,
        match_col: Some(0),
        match_bytes: vec![0xF0, 0x7D, 0x41, 0x42, 0x01, 0x02, 0x20],
    };

    let ann = UserAnnotations {
        fields: vec![
            hdr_ann,
            ascii_ann,
            op_ann,
            seq_ann,
            addr_ann,
            pay_ann,
            ck_ann,
            ack_seq_ann,
            ack_st_ann,
            normal_echo,
        ],
    };

    (frames, ann)
}

#[test]
fn golden_equivalence_hashes() {
    let (frames, ann) = build_synthetic_capture();
    let assist_report = inspect_frames(&frames, &ann);
    let ctx = LearnerCtx {
        frames: &frames,
        annotations: &ann,
    };
    let findings = LearnerRegistry::with_defaults().run_all(&ctx);
    let dissect_report = dissect_capture(&frames, &ann, &findings);

    let assist_json = serde_json::to_vec(&assist_report).expect("serialize assist report");
    let findings_json = serde_json::to_vec(&findings).expect("serialize findings");
    let dissect_json = serde_json::to_vec(&dissect_report).expect("serialize dissect report");

    let assist_hash = fnv1a_64(&assist_json);
    let findings_hash = fnv1a_64(&findings_json);
    let dissect_hash = fnv1a_64(&dissect_json);

    eprintln!(
        "GOLDEN_ASSIST len={} hash=0x{assist_hash:016X}",
        assist_json.len()
    );
    eprintln!(
        "GOLDEN_FINDINGS len={} hash=0x{findings_hash:016X}",
        findings_json.len()
    );
    eprintln!(
        "GOLDEN_DISSECT len={} hash=0x{dissect_hash:016X}",
        dissect_json.len()
    );

    assert_eq!(assist_json.len(), 103_917, "assist JSON byte len drifted");
    assert_eq!(
        assist_hash, 0xD5BE_50A4_08FA_4976,
        "assist JSON FNV-1a hash drifted"
    );
    assert_eq!(findings_json.len(), 5_202, "findings JSON byte len drifted");
    assert_eq!(
        findings_hash, 0xC555_AFB3_5B8C_18BB,
        "findings JSON FNV-1a hash drifted"
    );
    assert_eq!(dissect_json.len(), 25_161, "dissect JSON byte len drifted");
    assert_eq!(
        dissect_hash, 0xCA41_E0A7_92E3_4D97,
        "dissect JSON FNV-1a hash drifted"
    );
}
