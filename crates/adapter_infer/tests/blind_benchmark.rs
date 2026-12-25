use std::string::String as StrBuf;

use adapter_core::spec::{assemble_envelope, verify_and_unpack};
use adapter_core::{
    BitLens, BitOrder, Endian, EnvelopeSpec, FrameSpan, IntegrityAlgebra, IntegrityCodec,
    IntegrityDomain, IntegritySpec, LogicalFrame, MidiSpec, NoopPluginHost, ParamBinding,
    ScaleSpec, StreamTransform, UsbDir, encode_integrity_bytes, eval_integrity, pack_msb_block,
    plan_transaction, verify_dry_run, write_bits,
};
use adapter_infer::{
    AnnotationScope, ColRole, DirectedFrame, FieldAnnotation, FieldCodec, FieldConstraint,
    FieldRole, FrameDissectStatus, InferredParam, LearnerCtx, LearnerFinding, LearnerRegistry,
    MergeParamArgs, ProtocolLearner, SuggestionLayer, SynthSpecArgs, TimestampedFrame,
    UserAnnotations, build_midpoint_replay, cluster_active_frames, dissect_capture,
    infer_monotonic_sweep, infer_snapshot_diff, infer_switch_toggle, inspect_frames,
    learn_quiet_mask, merge_learned_param, profile_cluster, solve_integrity, synthesize_midispec,
    synthesize_tx_spec,
};

struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    fn gen_range(&mut self, max_excl: u64) -> u64 {
        self.next_u64() % max_excl
    }
}

fn build_wire_frame(
    prefix: &[u8],
    raw: &[u8],
    transform: StreamTransform,
    crc_alg: IntegrityAlgebra,
    ck_len: usize,
    codec: IntegrityCodec,
) -> Vec<u8> {
    let StreamTransform::MsbBlockPack {
        data_bytes_per_block,
        bit_order,
        msb_at_head,
    } = transform
    else {
        unreachable!("benchmark uses MsbBlockPack");
    };
    let wire_payload = pack_msb_block(raw, data_bytes_per_block, bit_order, msb_at_head).unwrap();
    let mut frame = Vec::new();
    frame.extend_from_slice(prefix);
    frame.extend_from_slice(&wire_payload);
    let ck = eval_integrity(crc_alg, &frame[1..]).unwrap();
    let ck_bytes = encode_integrity_bytes(ck, ck_len, codec).unwrap();
    frame.extend_from_slice(&ck_bytes);
    frame.push(0xF7);
    frame
}

#[test]
fn blind_reverse_benchmark_32_trials() {
    let mut rng = XorShift64::new(0xC0DE_5EED_CAFE_BABEu64);
    let prefix = [0xF0u8, 0x00, 0x21, 0x45, 0x12];

    let cfgs: &[(u8, usize, IntegrityCodec)] = &[
        (7, 1, IntegrityCodec::U7Be),
        (8, 2, IntegrityCodec::U7Be),
        (14, 2, IntegrityCodec::U7Be),
        (14, 2, IntegrityCodec::U7Le),
    ];
    let bit_orders = [BitOrder::LsbFirst, BitOrder::MsbFirst];
    let mut trial = 0usize;

    for &(width_bits, ck_len, codec) in cfgs {
        for in_bits in [7u8, 8u8] {
            for reflect in [false, true] {
                for &bit_order in &bit_orders {
                    let msb_at_head = trial.is_multiple_of(2);
                    trial += 1;

                    let poly_mask = (1u32 << width_bits) - 1;
                    // Odd non-zero polynomial covering high terms for realistic CRC avalanche.
                    let poly =
                        ((rng.next_u64() as u32) | 1u32 | (1u32 << (width_bits - 1))) & poly_mask;
                    let init = (rng.next_u64() as u32) & poly_mask;
                    let xor_out = (rng.next_u64() as u32) & poly_mask;
                    let crc_alg = IntegrityAlgebra::PolyCrc {
                        width_bits,
                        in_bits_per_byte: in_bits,
                        poly,
                        init,
                        xor_out,
                        reflect,
                    };
                    let transform = StreamTransform::MsbBlockPack {
                        data_bytes_per_block: 7,
                        bit_order,
                        msb_at_head,
                    };
                    let endian = if trial.is_multiple_of(2) {
                        Endian::Little
                    } else {
                        Endian::Big
                    };
                    // Pick a cross-byte 11-bit lens inside a 6-byte raw payload.
                    let raw_len = 6usize;
                    let bit_offset = 1 + (rng.gen_range(28) as usize);
                    let true_offset = if bit_offset.is_multiple_of(8) {
                        bit_offset + 3
                    } else {
                        bit_offset
                    };
                    let lens = BitLens {
                        bit_offset: true_offset,
                        bit_width: 11,
                        signed: false,
                        endian,
                    };
                    let mut base_raw = vec![0u8; raw_len];
                    for byte in &mut base_raw {
                        *byte = rng.next_u64() as u8;
                    }

                    // Interleave rolling-counter background heartbeats to test Stage 1 filter.
                    let quiet: Vec<TimestampedFrame> = (0..5u64)
                        .map(|idx| TimestampedFrame {
                            ts_ms: idx * 1000,
                            bytes: vec![0xF0, 0x00, 0x21, 0x45, 0x01, idx as u8, 0xF7],
                        })
                        .collect();
                    let bg_mask = learn_quiet_mask(&quiet, 3);

                    let mut captured = Vec::new();
                    for step in 0..16i64 {
                        if step % 3 == 0 {
                            captured.push(vec![
                                0xF0,
                                0x00,
                                0x21,
                                0x45,
                                0x01,
                                ((step + 10) as u8) & 0x7F,
                                0xF7,
                            ]);
                        }
                        let val = (step * 2047) / 15;
                        let raw = write_bits(&base_raw, lens, val).unwrap();
                        captured.push(build_wire_frame(
                            &prefix, &raw, transform, crc_alg, ck_len, codec,
                        ));
                    }

                    let clusters = cluster_active_frames(&captured, &bg_mask);
                    assert_eq!(
                        clusters.len(),
                        1,
                        "trial {trial}: expected 1 active cluster"
                    );
                    let cluster = &clusters[0];
                    assert_eq!(
                        cluster.frames.len(),
                        16,
                        "trial {trial}: missing sweep frames"
                    );

                    // Stage 2 profiling sanity check.
                    let profiles = profile_cluster(&cluster.frames);
                    assert_eq!(profiles.last().map(|p| p.role), Some(ColRole::Eox));

                    // Stage 3 GF(2) CRC blind recovery.
                    let solved = solve_integrity(&cluster.frames).unwrap_or_else(|err| {
                        panic!("trial {trial} failed solve_integrity: {err}")
                    });
                    assert!(
                        solved.is_canonical_crc,
                        "trial {trial}: expected canonical CRC"
                    );
                    match solved.spec.alg {
                        IntegrityAlgebra::PolyCrc {
                            width_bits: s_w,
                            in_bits_per_byte: s_in,
                            poly: s_poly,
                            init: s_init,
                            reflect: s_ref,
                            ..
                        } => {
                            assert_eq!(s_w, width_bits, "trial {trial}: width mismatch");
                            assert_eq!(s_in, in_bits, "trial {trial}: in_bits mismatch");
                            assert_eq!(s_poly, poly, "trial {trial}: poly mismatch");
                            assert_eq!(s_init, 0, "trial {trial}: expected canonical init=0");
                            assert_eq!(s_ref, reflect, "trial {trial}: reflect mismatch");
                        }
                        other => panic!("trial {trial}: expected PolyCrc, got {other:?}"),
                    }

                    // Functional equivalence check on 32 freshly generated unseen random payloads.
                    let start = solved.spec.input_span.start_from_head;
                    let end_tail = solved.spec.input_span.end_from_tail;
                    for _ in 0..32 {
                        let unseen_raw: Vec<u8> =
                            (0..raw_len).map(|_| rng.next_u64() as u8).collect();
                        let unseen_frame = build_wire_frame(
                            &prefix,
                            &unseen_raw,
                            transform,
                            crc_alg,
                            ck_len,
                            codec,
                        );
                        let expected_ck = eval_integrity(
                            crc_alg,
                            &unseen_frame[1..unseen_frame.len() - 1 - ck_len],
                        )
                        .unwrap();
                        let actual_ck = eval_integrity(
                            solved.spec.alg,
                            &unseen_frame[start..unseen_frame.len() - end_tail],
                        )
                        .unwrap();
                        assert_eq!(actual_ck, expected_ck, "trial {trial}: unseen CRC mismatch");
                    }

                    // Stage 4 blind transform + cross-byte 11-bit lens recovery.
                    let payload_span = FrameSpan::new(prefix.len(), 1 + ck_len);
                    let payloads: Vec<Vec<u8>> = cluster
                        .frames
                        .iter()
                        .map(|frame| {
                            frame[payload_span.start_from_head
                                ..(frame.len() - payload_span.end_from_tail)]
                                .to_vec()
                        })
                        .collect();
                    let inferred = infer_monotonic_sweep(&payloads).unwrap_or_else(|err| {
                        panic!("trial {trial} failed infer_monotonic_sweep: {err}")
                    });
                    let best = &inferred[0];
                    assert_eq!(
                        best.transform, transform,
                        "trial {trial}: transform mismatch (got {:?}, expected {:?})",
                        best.transform, transform
                    );
                    assert_eq!(
                        best.lens, lens,
                        "trial {trial}: lens mismatch (got {:?}, expected {:?})",
                        best.lens, lens
                    );

                    // Verify synthesized `.midispec.toml` parses cleanly and roundtrips midpoint replay.
                    let spec = synthesize_midispec(SynthSpecArgs {
                        dev_id: "blind-dev",
                        dev_name: "Blind Dev",
                        sample_frame: &cluster.frames[0],
                        payload_span,
                        integrity: solved.spec,
                        param_id: "knob.drive",
                        inferred: best,
                    })
                    .unwrap();
                    let toml_text = spec.to_toml().unwrap();
                    let reparsed = MidiSpec::from_toml(&toml_text).unwrap();
                    let replay = build_midpoint_replay(&reparsed, "knob.drive", 0, 2047).unwrap();
                    let host = NoopPluginHost;
                    let decoded = reparsed
                        .decode_inbound(&LogicalFrame::SysEx(replay), &host)
                        .unwrap();
                    assert_eq!(decoded, vec![(StrBuf::from("knob.drive"), 1023)]);
                }
            }
        }
    }
    assert_eq!(trial, 32);
}

#[test]
fn modsum_bitxor_toggle_and_snapshot_diff() {
    // ModSum cluster.
    let mut mod_frames = Vec::new();
    for val in [0u8, 17, 42, 88, 120] {
        let mut frame = vec![0xF0, 0x00, 0x21, 0x45, 0x02, val];
        let ck = eval_integrity(
            IntegrityAlgebra::ModSum {
                modulus: 128,
                init: 0,
                twos_complement: true,
                out_mask: 0x7F,
            },
            &frame[1..],
        )
        .unwrap() as u8;
        frame.push(ck);
        frame.push(0xF7);
        mod_frames.push(frame);
    }
    let solved_mod = solve_integrity(&mod_frames).unwrap();
    assert!(!solved_mod.is_canonical_crc);
    assert!(matches!(
        solved_mod.spec.alg,
        IntegrityAlgebra::ModSum {
            modulus: 128,
            twos_complement: true,
            ..
        }
    ));

    // BitXor cluster.
    let mut xor_frames = Vec::new();
    for val in [1u8, 19, 63, 99, 125] {
        let mut frame = vec![0xF0, 0x00, 0x21, 0x45, 0x03, val];
        let ck = eval_integrity(
            IntegrityAlgebra::BitXor {
                init: 0x15,
                out_mask: 0x7F,
            },
            &frame[1..],
        )
        .unwrap() as u8;
        frame.push(ck);
        frame.push(0xF7);
        xor_frames.push(frame);
    }
    let solved_xor = solve_integrity(&xor_frames).unwrap();
    assert!(matches!(
        solved_xor.spec.alg,
        IntegrityAlgebra::BitXor { .. }
    ));

    // Switch toggle causal inference.
    let states = [false, true, false, true];
    let toggle_payloads: Vec<Vec<u8>> = states
        .iter()
        .map(|&on| {
            let raw = [0x12u8, if on { 0x48 } else { 0x40 }, 0x99];
            pack_msb_block(&raw, 7, BitOrder::LsbFirst, true).unwrap()
        })
        .collect();
    let toggle_hits = infer_switch_toggle(&toggle_payloads, &states).unwrap();
    assert_eq!(toggle_hits[0].lens.bit_width, 1);
    assert_eq!(toggle_hits[0].min_val, 0);
    assert_eq!(toggle_hits[0].max_val, 1);

    // Snapshot XOR diff.
    let base_dump = [0xAAu8, 0x55, 0x00, 0xFF, 0x11];
    let tweaked_lens = BitLens {
        bit_offset: 13,
        bit_width: 11,
        signed: false,
        endian: Endian::Little,
    };
    let tweaked_dump = write_bits(&base_dump, tweaked_lens, 0x7FF).unwrap();
    let tx = StreamTransform::MsbBlockPack {
        data_bytes_per_block: 7,
        bit_order: BitOrder::MsbFirst,
        msb_at_head: false,
    };
    let p0 = pack_msb_block(&base_dump, 7, BitOrder::MsbFirst, false).unwrap();
    let p1 = pack_msb_block(&tweaked_dump, 7, BitOrder::MsbFirst, false).unwrap();
    let diff_lens = infer_snapshot_diff(&p0, &p1, &[tx], Endian::Little).unwrap();
    // Base bits may already match some bits of 0x7FF; ensure changed range sits inside 13..24.
    assert!(diff_lens.bit_offset >= 13);
    assert!(diff_lens.bit_offset + usize::from(diff_lens.bit_width) <= 24);
    let flipped = write_bits(&base_dump, tweaked_lens, 0x7FF).unwrap();
    let full_diff = {
        let b0 = write_bits(&base_dump, tweaked_lens, 0).unwrap();
        let p_a = pack_msb_block(&b0, 7, BitOrder::MsbFirst, false).unwrap();
        let p_b = pack_msb_block(&flipped, 7, BitOrder::MsbFirst, false).unwrap();
        infer_snapshot_diff(&p_a, &p_b, &[tx], Endian::Little).unwrap()
    };
    assert_eq!(full_diff, tweaked_lens);

    // Keep unused IntegrityDomain / IntegritySpec import clean check.
    let _ = (
        IntegrityDomain::Wire,
        IntegritySpec {
            domain: IntegrityDomain::Wire,
            input_span: FrameSpan::new(1, 2),
            target_span: FrameSpan::new(6, 1),
            codec: IntegrityCodec::U7Be,
            alg: solved_mod.spec.alg,
        },
    );
}

#[test]
fn merge_learned_param_accumulates_multiple_params_and_snapshot() {
    let integrity = IntegritySpec {
        domain: IntegrityDomain::Wire,
        input_span: FrameSpan::new(1, 2),
        target_span: FrameSpan::new(10, 1),
        codec: IntegrityCodec::U7Be,
        alg: IntegrityAlgebra::ModSum {
            modulus: 128,
            init: 0,
            twos_complement: true,
            out_mask: 0x7F,
        },
    };
    let transform = StreamTransform::MsbBlockPack {
        data_bytes_per_block: 7,
        bit_order: BitOrder::LsbFirst,
        msb_at_head: true,
    };
    let sample_write = build_wire_frame(
        &[0xF0, 0x00, 0x21, 0x45, 0x12],
        &[0x01, 0x04, 0x00, 0x00],
        transform,
        integrity.alg,
        1,
        IntegrityCodec::U7Be,
    );
    let drive_inf = InferredParam {
        transform,
        lens: BitLens {
            bit_offset: 16,
            bit_width: 12,
            signed: false,
            endian: Endian::Little,
        },
        min_val: 0,
        max_val: 4095,
        score: 120.0,
    };
    let spec1 = merge_learned_param(
        None,
        MergeParamArgs {
            dev_id: "my-amp",
            dev_name: "My Amp",
            sample_frame: &sample_write,
            payload_span: FrameSpan::new(5, 2),
            integrity: Some(integrity),
            param_id: "amp.drive",
            param_label: "Drive",
            param_group: "Amp",
            scale: ScaleSpec::Linear {
                raw_min: 0,
                raw_max: 4095,
                phys_min: 0.0,
                phys_max: 10.0,
                unit: StrBuf::from(""),
            },
            inferred: &drive_inf,
            is_snapshot: false,
        },
    )
    .unwrap();

    let bypass_inf = InferredParam {
        transform,
        lens: BitLens {
            bit_offset: 28,
            bit_width: 1,
            signed: false,
            endian: Endian::Little,
        },
        min_val: 0,
        max_val: 1,
        score: 99.0,
    };
    let spec2 = merge_learned_param(
        Some(&spec1),
        MergeParamArgs {
            dev_id: "my-amp",
            dev_name: "My Amp",
            sample_frame: &sample_write,
            payload_span: FrameSpan::new(5, 2),
            integrity: Some(integrity),
            param_id: "amp.bypass",
            param_label: "Bypass",
            param_group: "Amp",
            scale: ScaleSpec::Toggle {
                off_raw: 0,
                on_raw: 1,
            },
            inferred: &bypass_inf,
            is_snapshot: false,
        },
    )
    .unwrap();
    assert_eq!(spec2.envelopes.len(), 1);
    assert_eq!(spec2.parameters.len(), 2);

    let sample_dump = build_wire_frame(
        &[0xF0, 0x00, 0x21, 0x45, 0x20],
        &[0x11, 0x22, 0x33, 0x44],
        transform,
        integrity.alg,
        1,
        IntegrityCodec::U7Be,
    );
    let spec3 = merge_learned_param(
        Some(&spec2),
        MergeParamArgs {
            dev_id: "my-amp",
            dev_name: "My Amp",
            sample_frame: &sample_dump,
            payload_span: FrameSpan::new(5, 2),
            integrity: Some(integrity),
            param_id: "amp.drive",
            param_label: "Drive",
            param_group: "Amp",
            scale: ScaleSpec::Linear {
                raw_min: 0,
                raw_max: 4095,
                phys_min: 0.0,
                phys_max: 10.0,
                unit: StrBuf::from(""),
            },
            inferred: &drive_inf,
            is_snapshot: true,
        },
    )
    .unwrap();
    assert_eq!(spec3.envelopes.len(), 2);
    assert_eq!(spec3.parameters.len(), 2);
    let drive = spec3.find_param("amp.drive").unwrap();
    let ParamBinding::SysEx(sysex) = &drive.binding else {
        panic!("expected SysEx binding");
    };
    assert_eq!(sysex.write_envelope.as_deref(), Some("param_write"));
    assert_eq!(sysex.snapshot_envelope.as_deref(), Some("patch_dump"));

    // Verify checksum-free (`integrity: None`) devices merge and roundtrip cleanly.
    let no_ck_sample = [0xF0u8, 0x00, 0x21, 0x45, 0x10, 0x00, 0x40, 0xF7];
    let no_ck_inf = InferredParam {
        transform: StreamTransform::Identity,
        lens: BitLens {
            bit_offset: 8,
            bit_width: 7,
            signed: false,
            endian: Endian::Little,
        },
        min_val: 0,
        max_val: 127,
        score: 100.0,
    };
    let no_ck_spec = merge_learned_param(
        None,
        MergeParamArgs {
            dev_id: "simple-dev",
            dev_name: "Simple Dev",
            sample_frame: &no_ck_sample,
            payload_span: FrameSpan::new(5, 1),
            integrity: None,
            param_id: "vol",
            param_label: "Volume",
            param_group: "Main",
            scale: ScaleSpec::Linear {
                raw_min: 0,
                raw_max: 127,
                phys_min: 0.0,
                phys_max: 100.0,
                unit: StrBuf::from("%"),
            },
            inferred: &no_ck_inf,
            is_snapshot: false,
        },
    )
    .unwrap();
    let replay = build_midpoint_replay(&no_ck_spec, "vol", 0, 127).unwrap();
    assert_eq!(replay, vec![0xF0, 0x00, 0x21, 0x45, 0x10, 0x00, 63, 0xF7]);
}

struct CustomTagLearner;

impl ProtocolLearner for CustomTagLearner {
    fn id(&self) -> &str {
        "custom_tag"
    }

    fn desc(&self) -> &str {
        "Custom test learner verifying registry extensibility"
    }

    fn analyze(&self, ctx: &LearnerCtx<'_>) -> Vec<LearnerFinding> {
        if ctx.frames.is_empty() {
            return Vec::new();
        }
        vec![LearnerFinding {
            learner_id: StrBuf::from(self.id()),
            kind: StrBuf::from("custom_marker"),
            title: StrBuf::from("Custom Marker"),
            confidence: 1.0,
            first_seq: 9999,
            frame_cnt: 1,
            source_seqs: Vec::new(),
            retry_cnt: 0,
            extra_reply_masks: Vec::new(),
            steps: Vec::new(),
            envelopes: std::collections::BTreeMap::new(),
            summary: StrBuf::from("custom registered learner fired"),
        }]
    }
}

#[test]
fn registry_learns_annotated_firmware_update_transaction_and_replays_exact_bytes() {
    let mut frames = Vec::new();
    let mut seq = 1u64;
    let hs_req = vec![
        0xF0, 0x21, 0x25, 0x7F, 0x56, 0x45, 0x01, 0x2C, 0x11, 0x00, 0x00, 0x38, 0x00, 0x0E, 0x02,
        0xF7,
    ];
    let hs_rep = vec![
        0xF0, 0x21, 0x25, 0x7F, 0x56, 0x45, 0x01, 0x2C, 0x12, 0x00, 0x00, 0x38, 0x00, 0x00, 0x00,
        0x00, 0x00, 0xF7,
    ];
    frames.push(DirectedFrame::new(
        seq,
        100,
        UsbDir::HostToDev,
        hs_req.clone(),
    ));
    seq += 1;
    frames.push(DirectedFrame::new(seq, 101, UsbDir::DevToHost, hs_rep));
    seq += 1;

    let firmware_bytes: Vec<u8> = (0u8..16).map(|i| (i * 5) & 0x7F).collect();
    let mut recorded_host = vec![hs_req];
    for (idx, chunk) in firmware_bytes.chunks(4).enumerate() {
        let mut frame = vec![
            0xF0,
            0x21,
            0x25,
            0x7F,
            0x56,
            0x45,
            0x01,
            0x2C,
            0x20,
            idx as u8,
            0x00,
            (idx * 4) as u8,
        ];
        frame.extend_from_slice(chunk);
        frame.push(0xF7);
        recorded_host.push(frame.clone());
        frames.push(DirectedFrame::new(
            seq,
            200 + (idx as u64) * 10,
            UsbDir::HostToDev,
            frame,
        ));
        seq += 1;
        frames.push(DirectedFrame::new(
            seq,
            202 + (idx as u64) * 10,
            UsbDir::DevToHost,
            vec![
                0xF0, 0x21, 0x25, 0x7F, 0x56, 0x45, 0x01, 0x2C, 0x21, idx as u8, 0x00, 0xF7,
            ],
        ));
        seq += 1;
    }

    let fin_req = vec![
        0xF0, 0x21, 0x25, 0x7F, 0x56, 0x45, 0x01, 0x2C, 0x2F, 0x01, 0xF7,
    ];
    recorded_host.push(fin_req.clone());
    frames.push(DirectedFrame::new(seq, 300, UsbDir::HostToDev, fin_req));

    let ann = UserAnnotations {
        fields: vec![
            FieldAnnotation::simple(1, 8, FieldRole::Header, "VE Header"),
            FieldAnnotation::simple(8, 9, FieldRole::Opcode, "Opcode"),
            FieldAnnotation::simple(9, 10, FieldRole::SeqCtr, "Chunk Seq"),
            FieldAnnotation::simple(10, 12, FieldRole::Address, "Offset"),
            FieldAnnotation::simple(12, 16, FieldRole::Payload, "Firmware Data"),
        ],
    };

    let mut registry = LearnerRegistry::with_defaults();
    registry.register(Box::new(CustomTagLearner));
    assert_eq!(registry.list_learners().len(), 5);

    let findings = registry.run_all(&LearnerCtx {
        frames: &frames,
        annotations: &ann,
    });
    assert!(findings.iter().any(|f| f.learner_id == "handshake_pair"));
    assert!(findings.iter().any(|f| f.learner_id == "chunk_stream"));
    assert!(findings.iter().any(|f| f.learner_id == "custom_tag"));

    let tx_findings: Vec<LearnerFinding> = findings
        .into_iter()
        .filter(|f| !f.steps.is_empty())
        .collect();
    let spec = synthesize_tx_spec(
        None,
        "ve-fw",
        "VE Firmware",
        "fw_update",
        "Firmware Update",
        &tx_findings,
    )
    .unwrap();

    let host = NoopPluginHost;
    let planned = plan_transaction(&spec, "fw_update", &firmware_bytes, &host).unwrap();
    let diff = verify_dry_run(&planned, &recorded_host);
    assert_eq!(
        diff.first_mismatch_idx, None,
        "dry-run diff: {}",
        diff.detail
    );
    assert_eq!(diff.matched_cnt, recorded_host.len());
}

#[test]
fn assist_auto_suggests_header_ascii_opcode_and_echo_on_two_voclas_frames() {
    let hs_req = vec![
        0xF0, 0x21, 0x25, 0x7F, 0x56, 0x45, 0x01, 0x2C, 0x11, 0x00, 0x00, 0x38, 0x00, 0x0E, 0x02,
        0xF7,
    ];
    let hs_rep = vec![
        0xF0, 0x21, 0x25, 0x7F, 0x56, 0x45, 0x01, 0x2C, 0x12, 0x00, 0x00, 0x38, 0x00, 0x00, 0x00,
        0x00, 0x00, 0xF7,
    ];
    let frames = vec![
        DirectedFrame::new(1, 100, UsbDir::HostToDev, hs_req.clone()),
        DirectedFrame::new(2, 101, UsbDir::DevToHost, hs_rep),
    ];
    let report = inspect_frames(&frames, &UserAnnotations::default());
    assert_eq!(report.shared_prefix_len, 8);
    assert_eq!(report.opcode_col, Some(8));
    assert_eq!(report.families.len(), 2);
    assert!(
        report
            .families
            .iter()
            .all(|fam| fam.paired_family_id.is_some())
    );
    assert!(report.suggestions.iter().any(|s| {
        s.layer == SuggestionLayer::Primary
            && s.annotation.role == FieldRole::Header
            && s.annotation.start_col == 1
            && s.annotation.end_col == 8
    }));
    assert!(report.suggestions.iter().any(|s| {
        s.layer == SuggestionLayer::Detail
            && s.annotation.role == FieldRole::ModelId
            && s.annotation.start_col == 4
            && s.annotation.end_col == 6
            && s.annotation.codec == FieldCodec::Ascii
    }));
    assert!(report.suggestions.iter().any(|s| {
        s.layer == SuggestionLayer::Primary
            && s.annotation.role == FieldRole::Opcode
            && s.annotation.start_col == 8
            && s.annotation.end_col == 9
    }));
    assert!(report.suggestions.iter().any(|s| {
        s.layer == SuggestionLayer::Primary
            && s.annotation.role == FieldRole::Address
            && s.annotation.start_col == 9
            && s.annotation.end_col == 13
            && s.annotation.scope.match_col == Some(8)
            && s.annotation.scope.match_bytes == vec![0x12]
            && s.annotation.scope.dir.is_none()
            && s.annotation.scope.exact_len.is_none()
            && s.annotation.constraint == FieldConstraint::EchoReq
    }));

    let primary_ann = UserAnnotations {
        fields: report
            .suggestions
            .iter()
            .filter(|s| s.layer == SuggestionLayer::Primary)
            .map(|s| s.annotation.clone())
            .collect(),
    };
    let registry = LearnerRegistry::with_defaults();
    let findings = registry.run_all(&LearnerCtx {
        frames: &frames,
        annotations: &primary_ann,
    });
    assert_eq!(findings.len(), 1);
    let adapter_core::TxStepSpec::SendAndExpect { expect_mask, .. } = &findings[0].steps[0] else {
        panic!("expected SendAndExpect");
    };
    assert_eq!(
        expect_mask.as_deref(),
        Some("F0 21 25 7F 56 45 01 2C 12 00 00 38 00 ?? ?? ?? ?? F7")
    );
}

#[test]
fn scoped_annotations_and_midi_u7_address_replay_exact_firmware_stream() {
    let mut frames = Vec::new();
    let mut recorded_host = Vec::new();
    let mut seq = 1u64;

    let hs_req = vec![
        0xF0, 0x21, 0x25, 0x7F, 0x56, 0x45, 0x01, 0x2C, 0x11, 0x00, 0x00, 0x38, 0x00, 0x0E, 0x02,
        0xF7,
    ];
    let hs_rep = vec![
        0xF0, 0x21, 0x25, 0x7F, 0x56, 0x45, 0x01, 0x2C, 0x12, 0x00, 0x00, 0x38, 0x00, 0x00, 0x00,
        0x00, 0x00, 0xF7,
    ];
    recorded_host.push(hs_req.clone());
    frames.push(DirectedFrame::new(seq, 100, UsbDir::HostToDev, hs_req));
    seq += 1;
    frames.push(DirectedFrame::new(seq, 101, UsbDir::DevToHost, hs_rep));
    seq += 1;

    // 4 chunks x 64B payload with 14-bit MidiU7Be address stride +64 (00 00 -> 00 40 -> 01 00 -> 01 40).
    let fw_bytes: Vec<u8> = (0usize..256).map(|i| (i * 3) as u8 & 0x7F).collect();
    for (idx, chunk) in fw_bytes.chunks(64).enumerate() {
        let addr = (idx * 64) as u16;
        let addr_hi = ((addr >> 7) & 0x7F) as u8;
        let addr_lo = (addr & 0x7F) as u8;
        let mut frame = vec![
            0xF0, 0x21, 0x25, 0x7F, 0x56, 0x45, 0x01, 0x2C, 0x20, idx as u8, addr_hi, addr_lo,
        ];
        frame.extend_from_slice(chunk);
        frame.push(0xF7);
        recorded_host.push(frame.clone());
        frames.push(DirectedFrame::new(
            seq,
            200 + (idx as u64) * 10,
            UsbDir::HostToDev,
            frame,
        ));
        seq += 1;
        // ACK includes a varying status byte at col 10 marked WildcardAny.
        frames.push(DirectedFrame::new(
            seq,
            202 + (idx as u64) * 10,
            UsbDir::DevToHost,
            vec![
                0xF0,
                0x21,
                0x25,
                0x7F,
                0x56,
                0x45,
                0x01,
                0x2C,
                0x21,
                idx as u8,
                (0x10 + idx) as u8,
                0xF7,
            ],
        ));
        seq += 1;
    }

    let fin_req = vec![
        0xF0, 0x21, 0x25, 0x7F, 0x56, 0x45, 0x01, 0x2C, 0x2F, 0x01, 0xF7,
    ];
    recorded_host.push(fin_req.clone());
    frames.push(DirectedFrame::new(seq, 300, UsbDir::HostToDev, fin_req));

    let scope_data = AnnotationScope {
        dir: Some(UsbDir::HostToDev),
        exact_len: Some(77),
        match_col: Some(8),
        match_bytes: vec![0x20],
    };
    let scope_ack = AnnotationScope {
        dir: Some(UsbDir::DevToHost),
        exact_len: Some(12),
        match_col: Some(8),
        match_bytes: vec![0x21],
    };
    let mut seq_ann = FieldAnnotation::simple(9, 10, FieldRole::SeqCtr, "Seq");
    seq_ann.codec = FieldCodec::MidiU7Be;
    seq_ann.scope = scope_data.clone();
    let mut addr_ann = FieldAnnotation::simple(10, 12, FieldRole::Address, "Offset");
    addr_ann.codec = FieldCodec::MidiU7Be;
    addr_ann.constraint = FieldConstraint::Increment {
        stride: 64,
        modulo: 0,
    };
    addr_ann.scope = scope_data.clone();
    let mut pay_ann = FieldAnnotation::simple(12, 76, FieldRole::Payload, "FW Data");
    pay_ann.scope = scope_data;
    let mut ack_wild = FieldAnnotation::simple(10, 11, FieldRole::StatusAck, "Jitter");
    ack_wild.constraint = FieldConstraint::WildcardAny;
    ack_wild.scope = scope_ack;

    let ann = UserAnnotations {
        fields: vec![
            FieldAnnotation::simple(1, 8, FieldRole::Header, "VE Header"),
            FieldAnnotation::simple(8, 9, FieldRole::Opcode, "Opcode"),
            seq_ann,
            addr_ann,
            pay_ann,
            ack_wild,
        ],
    };
    let findings = LearnerRegistry::with_defaults().run_all(&LearnerCtx {
        frames: &frames,
        annotations: &ann,
    });
    let chunk_finding = findings
        .iter()
        .find(|f| f.kind == "chunk_stream")
        .expect("chunk stream finding");
    let adapter_core::TxStepSpec::ChunkedTransfer {
        addr_codec,
        addr_stride,
        ack_mask,
        ..
    } = &chunk_finding.steps[0]
    else {
        panic!("expected ChunkedTransfer");
    };
    assert_eq!(*addr_codec, adapter_core::WireIntCodec::MidiU7Be);
    assert_eq!(*addr_stride, 64);
    assert_eq!(
        ack_mask.as_deref(),
        Some("F0 21 25 7F 56 45 01 2C 21 $seq ?? F7")
    );

    let spec = synthesize_tx_spec(
        None,
        "ve-fw-u7",
        "VE FW U7",
        "fw_update",
        "Firmware Update",
        &findings,
    )
    .unwrap();
    let planned = plan_transaction(&spec, "fw_update", &fw_bytes, &NoopPluginHost).unwrap();
    let diff = verify_dry_run(&planned, &recorded_host);
    assert_eq!(diff.first_mismatch_idx, None, "diff: {}", diff.detail);
    assert_eq!(diff.matched_cnt, recorded_host.len());
}

#[test]
fn cross_reboot_dual_mode_handshake_and_upgrade_replays_cleanly() {
    // Phase 1: Normal mode at USB 1:3 (header F0 21 25 01, opcode at col 4).
    let norm_req = vec![0xF0, 0x21, 0x25, 0x01, 0x01, 0x00, 0xF7];
    let norm_rep = vec![0xF0, 0x21, 0x25, 0x01, 0x02, 0x01, 0xF7];
    let reboot_cmd = vec![0xF0, 0x21, 0x25, 0x01, 0x7E, 0x01, 0xF7];
    // Phase 2: Bootloader mode re-enumerates at USB 1:4 after 1800ms (header F0 21 25 7F 56 45 01 2C, opcode at col 8).
    let dfu_req = vec![
        0xF0, 0x21, 0x25, 0x7F, 0x56, 0x45, 0x01, 0x2C, 0x11, 0x00, 0x00, 0x38, 0x00, 0x0E, 0x02,
        0xF7,
    ];
    let dfu_rep = vec![
        0xF0, 0x21, 0x25, 0x7F, 0x56, 0x45, 0x01, 0x2C, 0x12, 0x00, 0x00, 0x38, 0x00, 0x00, 0x00,
        0x00, 0x00, 0xF7,
    ];

    let frames = vec![
        DirectedFrame::with_usb(1, 100, UsbDir::HostToDev, 1, 3, norm_req.clone()),
        DirectedFrame::with_usb(2, 105, UsbDir::DevToHost, 1, 3, norm_rep.clone()),
        DirectedFrame::with_usb(3, 120, UsbDir::HostToDev, 1, 3, reboot_cmd.clone()),
        DirectedFrame::with_usb(4, 1920, UsbDir::HostToDev, 1, 4, dfu_req.clone()),
        DirectedFrame::with_usb(5, 1925, UsbDir::DevToHost, 1, 4, dfu_rep.clone()),
    ];
    let recorded_host = vec![norm_req.clone(), reboot_cmd.clone(), dfu_req.clone()];

    let report = inspect_frames(&frames, &UserAnnotations::default());
    assert_eq!(report.phases.len(), 2);
    assert_eq!(report.phases[0].dev_addr, 3);
    assert_eq!(report.phases[1].dev_addr, 4);
    // Multi-header isolation preserves opcode col 4 for normal mode AND opcode col 8 for DFU mode.
    assert!(report.suggestions.iter().any(|s| {
        s.layer == SuggestionLayer::Primary
            && s.annotation.role == FieldRole::Opcode
            && s.annotation.start_col == 4
    }));
    assert!(report.suggestions.iter().any(|s| {
        s.layer == SuggestionLayer::Primary
            && s.annotation.role == FieldRole::Opcode
            && s.annotation.start_col == 8
    }));

    let primary_ann = UserAnnotations {
        fields: report
            .suggestions
            .iter()
            .filter(|s| s.layer == SuggestionLayer::Primary)
            .map(|s| s.annotation.clone())
            .collect(),
    };
    let findings = LearnerRegistry::with_defaults().run_all(&LearnerCtx {
        frames: &frames,
        annotations: &primary_ann,
    });
    // Order: normal handshake -> reboot cmd -> WaitReconnect -> DFU handshake.
    assert_eq!(findings.len(), 4);
    assert_eq!(findings[2].kind, "usb_reconnect");

    let spec = synthesize_tx_spec(
        None,
        "ve-dual",
        "VE Dual Mode",
        "full_upgrade",
        "Full Upgrade",
        &findings,
    )
    .unwrap();
    let planned = plan_transaction(&spec, "full_upgrade", &[], &NoopPluginHost).unwrap();
    let diff = verify_dry_run(&planned, &recorded_host);
    assert_eq!(diff.first_mismatch_idx, None, "diff: {}", diff.detail);
    assert_eq!(diff.matched_cnt, 3);

    // Run continuous state machine across WaitReconnect barrier.
    let mut runner = adapter_core::TransactionRunner::new(
        StrBuf::from("full_upgrade"),
        planned,
        adapter_core::TxRunMode::Continuous,
    );
    let e0 = runner.advance_step(0);
    assert!(matches!(e0, adapter_core::TxEvt::SendFrame { idx: 0, .. }));
    let e1 = runner.on_inbound(&norm_rep, 10);
    assert!(matches!(e1, adapter_core::TxEvt::SendFrame { idx: 1, .. }));
    let e2 = runner.advance_step(20);
    let adapter_core::TxEvt::WaitingReconnect { settle_ms, .. } = e2 else {
        panic!("expected WaitingReconnect, got {e2:?}");
    };
    assert!(settle_ms >= 1500);
    assert_eq!(runner.poll_timeout(20 + 500), adapter_core::TxEvt::None);
    let e3 = runner.poll_timeout(20 + settle_ms);
    assert!(matches!(e3, adapter_core::TxEvt::SendFrame { idx: 3, .. }));
    let e4 = runner.on_inbound(&dfu_rep, 20 + settle_ms + 5);
    assert_eq!(e4, adapter_core::TxEvt::Completed);
}

#[test]
fn dynamic_prefix_tree_multi_reply_retry_dedup_and_dissect_coverage() {
    // Two modes share 5 identical prefix bytes (F0 21 25 7F 56), forking at col 5!
    let mode_a_req1 = vec![0xF0, 0x21, 0x25, 0x7F, 0x56, 0x10, 0x01, 0x02, 0x01, 0xF7];
    let mode_a_rep1 = vec![0xF0, 0x21, 0x25, 0x7F, 0x56, 0x10, 0x01, 0x02, 0x02, 0xF7];
    let mode_a_rep2 = vec![0xF0, 0x21, 0x25, 0x7F, 0x56, 0x10, 0x01, 0x02, 0x03, 0xF7];

    let mode_b_req1 = vec![
        0xF0, 0x21, 0x25, 0x7F, 0x56, 0x45, 0x01, 0x2C, 0x11, 0x00, 0xF7,
    ];
    let mode_b_rep1 = vec![
        0xF0, 0x21, 0x25, 0x7F, 0x56, 0x45, 0x01, 0x2C, 0x12, 0x00, 0xF7,
    ];

    let frames = vec![
        DirectedFrame::new(1, 100, UsbDir::HostToDev, mode_a_req1.clone()),
        DirectedFrame::new(2, 105, UsbDir::DevToHost, vec![0xF8]), // realtime noise skipped
        DirectedFrame::new(3, 110, UsbDir::DevToHost, mode_a_rep1),
        DirectedFrame::new(4, 120, UsbDir::DevToHost, mode_a_rep2),
        DirectedFrame::new(5, 200, UsbDir::HostToDev, mode_b_req1.clone()),
        DirectedFrame::new(6, 205, UsbDir::HostToDev, mode_b_req1), // duplicate retry
        DirectedFrame::new(7, 210, UsbDir::DevToHost, mode_b_rep1),
    ];

    let report = inspect_frames(&frames, &UserAnnotations::default());
    // Dynamic prefix tree splits at col 5 instead of collapsing to 5 bytes!
    assert!(report.suggestions.iter().any(|s| {
        s.layer == SuggestionLayer::Primary
            && s.annotation.role == FieldRole::Header
            && s.annotation.end_col == 8
    }));

    let primary_ann = UserAnnotations {
        fields: report
            .suggestions
            .iter()
            .filter(|s| s.layer == SuggestionLayer::Primary)
            .map(|s| s.annotation.clone())
            .collect(),
    };
    let findings = LearnerRegistry::with_defaults().run_all(&LearnerCtx {
        frames: &frames,
        annotations: &primary_ann,
    });
    assert_eq!(findings.len(), 2);
    // First handshake captured 1-to-2 replies while skipping 0xF8.
    assert_eq!(findings[0].extra_reply_masks.len(), 1);
    assert!(findings[0].source_seqs.contains(&3));
    assert!(findings[0].source_seqs.contains(&4));
    // Second request deduplicated retry cleanly.
    assert_eq!(findings[1].retry_cnt, 1);

    // Reverse dissector classifies all covered frames cleanly.
    let dissected = dissect_capture(&frames, &primary_ann, &findings);
    assert_eq!(dissected.total_frames, 7);
    assert!(dissected.explained_cnt >= 5);
    assert_eq!(dissected.frames[1].status, FrameDissectStatus::Unmatched); // lone 0xF8 realtime
}

#[test]
fn dissect_deduplicates_nests_subfields_and_catches_real_conflicts() {
    let req = vec![
        0xF0, 0x21, 0x25, 0x7F, 0x56, 0x45, 0x01, 0x2C, 0x11, 0x00, 0xF7,
    ];
    let frames = vec![DirectedFrame::new(1, 100, UsbDir::HostToDev, req.clone())];

    // Parent [4..8) = 56 45 01 2C with nested children: [4..6) ASCII "VE" and [6..8) U16 BE 300.
    // Plus a duplicate global Header [1..4) overridden by a scoped Header [1..4).
    let mut scoped_hdr = FieldAnnotation::simple(1, 4, FieldRole::Header, "Scoped Hdr");
    scoped_hdr.scope = AnnotationScope {
        dir: Some(UsbDir::HostToDev),
        exact_len: Some(req.len()),
        match_col: None,
        match_bytes: Vec::new(),
    };
    let mut asc = FieldAnnotation::simple(4, 6, FieldRole::ModelId, "Model");
    asc.codec = FieldCodec::Ascii;
    let mut ver = FieldAnnotation::simple(6, 8, FieldRole::Custom, "ProductId");
    ver.codec = FieldCodec::U16Be;

    let ann = UserAnnotations {
        fields: vec![
            FieldAnnotation::simple(1, 4, FieldRole::Header, "Global Hdr"),
            scoped_hdr,
            FieldAnnotation::simple(4, 8, FieldRole::Header, "VE Info"),
            asc,
            ver,
            FieldAnnotation::simple(8, 9, FieldRole::Opcode, "Op"),
            FieldAnnotation::simple(9, 10, FieldRole::Payload, "Arg"),
        ],
    };
    let rep = dissect_capture(&frames, &ann, &[]);
    let f0 = &rep.frames[0];
    assert_eq!(f0.status, FrameDissectStatus::Explained);
    // Scoped Hdr cleanly replaced Global Hdr -> no duplicate root node for [1..4).
    let hdr_1_4_cnt = f0
        .fields
        .iter()
        .filter(|n| n.start_col == 1 && n.end_col == 4)
        .fold(0usize, |acc, _| acc + 1);
    assert_eq!(hdr_1_4_cnt, 1);
    assert_eq!(f0.fields[0].label, "Scoped Hdr");
    // [4..8) nests [4..6) "VE" and [6..8) 300 (0x12C).
    let ve_node = f0
        .fields
        .iter()
        .find(|n| n.start_col == 4 && n.end_col == 8)
        .expect("parent [4..8) node");
    assert_eq!(ve_node.children.len(), 2);
    assert_eq!(ve_node.children[0].decoded_val, "\"VE\"");
    assert_eq!(ve_node.children[1].decoded_val, "300 (0x12C)");

    // Partial-overlap crossing annotations must be flagged Partial (NOT Explained!).
    let cross_ann = UserAnnotations {
        fields: vec![
            FieldAnnotation::simple(1, 6, FieldRole::Header, "A"),
            FieldAnnotation::simple(4, 10, FieldRole::Payload, "B"),
        ],
    };
    let cross_rep = dissect_capture(&frames, &cross_ann, &[]);
    assert_eq!(cross_rep.frames[0].status, FrameDissectStatus::Partial);
    assert!(cross_rep.frames[0].fields.iter().any(|n| n.is_conflict));

    // Ignore-only coverage must NOT be marked Explained.
    let ign_ann = UserAnnotations {
        fields: vec![FieldAnnotation::simple(1, 10, FieldRole::Ignore, "Skip")],
    };
    let ign_rep = dissect_capture(&frames, &ign_ann, &[]);
    assert_eq!(ign_rep.frames[0].status, FrameDissectStatus::Partial);
}

#[test]
fn assist_solves_nibble_bulk_checksum_retry_seq_ack_nack_and_minimal_scopes() {
    let build_chunk = |seq: u8, payload: &[u8]| -> Vec<u8> {
        let mut f = vec![0xF0, 0x7E, 0x33, 0x04, seq & 0x7F];
        let mut sum: u16 = 0;
        for &b in payload {
            let hi = b >> 4;
            let lo = b & 0x0F;
            f.push(hi);
            f.push(lo);
            sum = (sum + u16::from(hi) + u16::from(lo)) & 0xFF;
        }
        f.push((sum >> 4) as u8);
        f.push((sum & 0x0F) as u8);
        f.push(0xF7);
        f
    };
    let build_meta = |total_bytes: u32, chunk_cnt: u32| -> Vec<u8> {
        let mut f = vec![0xF0, 0x7E, 0x33, 0x02];
        for b in total_bytes
            .to_be_bytes()
            .into_iter()
            .chain(chunk_cnt.to_be_bytes())
        {
            f.push(b >> 4);
            f.push(b & 0x0F);
        }
        f.push(0xF7);
        f
    };

    // Synthetic dual-mode stream: normal vendor query/reply + singleton reboot + DFU transfer.
    let mut frames: Vec<DirectedFrame> = vec![
        DirectedFrame::with_usb(
            1,
            10,
            UsbDir::HostToDev,
            1,
            5,
            vec![
                0xF0, 0x20, 0x30, 0x7F, 0x41, 0x42, 0x01, 0x2C, 0x11, 0x00, 0x01, 0xF7,
            ],
        ),
        DirectedFrame::with_usb(
            2,
            11,
            UsbDir::DevToHost,
            1,
            5,
            vec![
                0xF0, 0x20, 0x30, 0x7F, 0x41, 0x42, 0x01, 0x2C, 0x12, 0x00, 0x01, 0x01, 0xF7,
            ],
        ),
        DirectedFrame::with_usb(
            3,
            12,
            UsbDir::HostToDev,
            1,
            5,
            vec![
                0xF0, 0x20, 0x30, 0x41, 0x42, 0x00, 0x00, 0x0D, 0x99, 0x00, 0xF7,
            ],
        ),
        DirectedFrame::with_usb(
            4,
            500,
            UsbDir::DevToHost,
            1,
            6,
            vec![
                0xF0, 0x7E, 0x33, 0x01, b'A', b'B', b'3', b'0', b'0', 0x00, 0x00, 0x00, 0x00, 0xF7,
            ],
        ),
        DirectedFrame::with_usb(5, 510, UsbDir::HostToDev, 1, 6, build_meta(96, 6)),
    ];

    let mut next_seq = 6u64;
    let mut next_ts = 520u64;
    // 6 chunks of 16 decoded bytes (32 nibble bytes) with one NACK/retransmission on chunk 2.
    let seq_plan: &[(u8, u8)] = &[
        (0, 0x7F),
        (1, 0x7F),
        (2, 0x7E),
        (2, 0x7F),
        (3, 0x7F),
        (4, 0x7F),
        (5, 0x7F),
    ];
    for &(pkt_seq, ack_byte) in seq_plan {
        let payload: Vec<u8> = (0u8..16u8)
            .map(|i| pkt_seq.wrapping_mul(17).wrapping_add(i))
            .collect();
        frames.push(DirectedFrame::with_usb(
            next_seq,
            next_ts,
            UsbDir::HostToDev,
            1,
            6,
            build_chunk(pkt_seq, &payload),
        ));
        next_seq += 1;
        next_ts += 2;
        frames.push(DirectedFrame::with_usb(
            next_seq,
            next_ts,
            UsbDir::DevToHost,
            1,
            6,
            vec![0xF0, 0x7E, 0x33, 0x03, ack_byte, 0xF7],
        ));
        next_seq += 1;
        next_ts += 2;
    }

    // Identical constant end-marker frames must NOT produce a false-positive checksum.
    for _ in 0..4 {
        frames.push(DirectedFrame::with_usb(
            next_seq,
            next_ts,
            UsbDir::HostToDev,
            1,
            6,
            vec![0xF0, 0x7E, 0x33, 0x05, 0x7B, 0xF7],
        ));
        next_seq += 1;
        next_ts += 2;
    }

    // Echoed session select H->D and D->H sharing the exact same minimal dir-agnostic scope.
    frames.push(DirectedFrame::with_usb(
        next_seq,
        next_ts,
        UsbDir::HostToDev,
        1,
        6,
        vec![0xF0, 0x7E, 0x33, 0x7F, 0x00, 0xF7],
    ));
    frames.push(DirectedFrame::with_usb(
        next_seq + 1,
        next_ts + 1,
        UsbDir::DevToHost,
        1,
        6,
        vec![0xF0, 0x7E, 0x33, 0x7F, 0x00, 0xF7],
    ));

    let report = inspect_frames(&frames, &UserAnnotations::default());
    // Normal header with singleton outlier still keeps opcode_col = 8 (`0x11` / `0x12`).
    assert!(report.suggestions.iter().any(|s| {
        s.annotation.role == FieldRole::Header
            && s.annotation.start_col == 1
            && s.annotation.end_col == 8
    }));
    // Bulk nibble ModSum checksum solved after varying SeqCtr byte.
    assert!(report.suggestions.iter().any(|s| {
        s.annotation.role == FieldRole::Checksum
            && s.annotation.codec == FieldCodec::NibbleBe
            && s.annotation.start_col == 37
            && s.annotation.end_col == 39
            && s.annotation.scope.dir.is_none()
            && s.annotation.scope.exact_len.is_none()
    }));
    // Resilient SeqCtr survives retransmission on chunk 2.
    assert!(report.suggestions.iter().any(|s| {
        s.annotation.role == FieldRole::SeqCtr
            && s.annotation.start_col == 4
            && s.annotation.end_col == 5
            && s.reason.contains("1 次重传")
    }));
    // ACK/NACK flow byte correlated from retry behavior.
    assert!(report.suggestions.iter().any(|s| {
        s.annotation.role == FieldRole::StatusAck
            && s.annotation.start_col == 4
            && s.reason.contains("ACK=0x7F")
            && s.reason.contains("NACK=0x7E")
    }));
    // Body ASCII and zero padding detected inside info reply.
    assert!(report.suggestions.iter().any(|s| {
        s.layer == SuggestionLayer::Detail
            && s.annotation.role == FieldRole::ModelId
            && s.annotation.codec == FieldCodec::Ascii
            && s.reason.contains("AB300")
    }));
    assert!(report.suggestions.iter().any(|s| {
        s.layer == SuggestionLayer::Detail && s.annotation.role == FieldRole::Padding
    }));
    // Constant end-marker (0x05) has NO false-positive checksum.
    assert!(!report.suggestions.iter().any(|s| {
        s.annotation.role == FieldRole::Checksum
            && s.annotation.scope.match_bytes == vec![0xF0, 0x7E, 0x33, 0x05]
    }));
    // Cross-family metadata correlation links control frame total size & chunk count.
    assert!(report.suggestions.iter().any(|s| {
        s.annotation.role == FieldRole::Len && s.annotation.label == "数据总字节数"
    }));
    assert!(
        report.suggestions.iter().any(|s| {
            s.annotation.role == FieldRole::Len && s.annotation.label == "分块数量"
        })
    );
    // Echoed 0x7F opcode deduplicated into a single dir-agnostic primary suggestion.
    let op7f_cnt = report
        .suggestions
        .iter()
        .filter(|s| {
            s.layer == SuggestionLayer::Primary
                && s.annotation.scope.match_bytes == vec![0xF0, 0x7E, 0x33, 0x7F]
                && s.annotation.start_col == 4
        })
        .fold(0usize, |acc, _| acc + 1);
    assert_eq!(op7f_cnt, 1);

    // Timeline summarizes USB reconnect, unsolicited device_notify, folded chunk_run with retry.
    assert!(report.timeline.iter().any(|t| t.kind == "usb_reconnect"));
    assert!(
        report
            .timeline
            .iter()
            .any(|t| t.kind == "unsolicited" && t.note.contains("AB300"))
    );
    assert!(
        report
            .timeline
            .iter()
            .any(|t| t.kind == "chunk_run" && t.repeat_cnt == 6 && t.retry_cnt == 1)
    );

    // Registry now retains repeated non-chunk commands (0x05, 0x7F, 0x02) as handshake_pair
    // and captures unsolicited D->H info (0x01) as device_notify.
    let primary_ann = UserAnnotations {
        fields: report
            .suggestions
            .iter()
            .filter(|s| s.layer == SuggestionLayer::Primary)
            .map(|s| s.annotation.clone())
            .collect(),
    };
    let findings = LearnerRegistry::with_defaults().run_all(&LearnerCtx {
        frames: &frames,
        annotations: &primary_ann,
    });
    assert!(findings.iter().any(|f| f.kind == "device_notify"));
    assert_eq!(
        findings
            .iter()
            .filter(|f| f.kind == "chunk_stream")
            .fold(0usize, |acc, _| acc + 1),
        1
    );
    assert!(findings.iter().any(|f| {
        f.kind == "handshake_pair"
            && f.steps.iter().any(|st| {
                matches!(st, adapter_core::TxStepSpec::SendAndExpect { send_hex, .. } if send_hex.starts_with("F0 7E 33 05"))
            })
    }));
}

fn build_varlen_wire_frame(
    prefix: &[u8],
    payload: &[u8],
    alg: IntegrityAlgebra,
    ck_len: usize,
    codec: IntegrityCodec,
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(prefix.len() + payload.len() + ck_len + 1);
    frame.extend_from_slice(prefix);
    frame.extend_from_slice(payload);
    let ck = eval_integrity(alg, &frame[1..]).unwrap();
    let ck_bytes = encode_integrity_bytes(ck, ck_len, codec).unwrap();
    frame.extend_from_slice(&ck_bytes);
    frame.push(0xF7);
    frame
}

#[test]
fn blind_varlen_reverse_benchmark_32_trials_with_holdout() {
    let mut rng = XorShift64::new(0xBADA_55EE_1234_5678u64);
    let prefix = [0xF0u8, 0x00, 0x21, 0x45, 0x12];
    let base_train_lens = [7usize, 11, 16, 22, 29, 35, 43, 51];
    let host = NoopPluginHost;

    // 8 randomized simple checksum cases (ModSum / BitXor over U7Be and Nibble).
    let mut cases: Vec<(IntegrityAlgebra, usize, IntegrityCodec)> = vec![
        (
            IntegrityAlgebra::ModSum {
                modulus: 128,
                init: 19,
                twos_complement: true,
                out_mask: 0x7F,
            },
            1,
            IntegrityCodec::U7Be,
        ),
        (
            IntegrityAlgebra::ModSum {
                modulus: 128,
                init: 77,
                twos_complement: false,
                out_mask: 0x7F,
            },
            1,
            IntegrityCodec::U7Be,
        ),
        (
            IntegrityAlgebra::BitXor {
                init: 0x3A,
                out_mask: 0x7F,
            },
            1,
            IntegrityCodec::U7Be,
        ),
        (
            IntegrityAlgebra::ModSum {
                modulus: 256,
                init: 0,
                twos_complement: true,
                out_mask: 0xFF,
            },
            2,
            IntegrityCodec::NibbleBe,
        ),
        (
            IntegrityAlgebra::ModSum {
                modulus: 256,
                init: 43,
                twos_complement: false,
                out_mask: 0xFF,
            },
            2,
            IntegrityCodec::NibbleLe,
        ),
        (
            IntegrityAlgebra::BitXor {
                init: 0x5C,
                out_mask: 0xFF,
            },
            2,
            IntegrityCodec::NibbleBe,
        ),
        (
            IntegrityAlgebra::BitXor {
                init: 0,
                out_mask: 0xFF,
            },
            2,
            IntegrityCodec::NibbleLe,
        ),
        (
            IntegrityAlgebra::ModSum {
                modulus: 256,
                init: 185,
                twos_complement: true,
                out_mask: 0xFF,
            },
            2,
            IntegrityCodec::NibbleBe,
        ),
    ];

    // 24 randomized PolyCrc cases with guaranteed non-zero init and random xor_out.
    let crc_cfgs: &[(u8, usize, IntegrityCodec)] = &[
        (7, 1, IntegrityCodec::U7Be),
        (8, 2, IntegrityCodec::U7Be),
        (8, 2, IntegrityCodec::NibbleBe),
        (14, 2, IntegrityCodec::U7Be),
        (14, 2, IntegrityCodec::U7Le),
        (16, 4, IntegrityCodec::NibbleBe),
    ];
    for &(width_bits, ck_len, codec) in crc_cfgs {
        let mask = (1u32 << width_bits) - 1;
        for in_bits in [7u8, 8u8] {
            for reflect in [false, true] {
                let poly = ((rng.next_u64() as u32) | 1u32 | (1u32 << (width_bits - 1))) & mask;
                let init = ((rng.next_u64() as u32) & mask).max(1);
                let xor_out = (rng.next_u64() as u32) & mask;
                cases.push((
                    IntegrityAlgebra::PolyCrc {
                        width_bits,
                        in_bits_per_byte: in_bits,
                        poly,
                        init,
                        xor_out,
                        reflect,
                    },
                    ck_len,
                    codec,
                ));
            }
        }
    }
    assert_eq!(cases.len(), 32);

    let mut holdout_ok = 0usize;
    for (trial, &(alg, ck_len, codec)) in cases.iter().enumerate() {
        let mut train_frames = Vec::with_capacity(base_train_lens.len());
        for &base_len in &base_train_lens {
            let pay_len = base_len + (rng.gen_range(3) as usize);
            let payload: Vec<u8> = (0..pay_len)
                .map(|_| (rng.next_u64() & 0x7F) as u8)
                .collect();
            train_frames.push(build_varlen_wire_frame(
                &prefix, &payload, alg, ck_len, codec,
            ));
        }
        let solved = solve_integrity(&train_frames).unwrap_or_else(|err| {
            panic!("varlen trial {trial} failed solve_integrity ({alg:?}): {err}")
        });
        assert_eq!(
            solved.spec.target_span.start_from_tail,
            Some(1 + ck_len),
            "varlen trial {trial}: expected tail-anchored target_span"
        );
        let env = EnvelopeSpec {
            prefix: StrBuf::from("F0 00 21 45 12"),
            suffix: StrBuf::from("F7"),
            request_frame: None,
            payload_span: FrameSpan::new(prefix.len(), 1 + ck_len),
            integrity: Some(solved.spec),
            transforms: vec![StreamTransform::Identity],
            chunking: None,
        };
        for h_idx in 0..20usize {
            let hold_len = 5 + (rng.gen_range(156) as usize);
            let payload: Vec<u8> = (0..hold_len)
                .map(|_| (rng.next_u64() & 0x7F) as u8)
                .collect();
            let true_wire = build_varlen_wire_frame(&prefix, &payload, alg, ck_len, codec);
            let pred_wire = assemble_envelope(&env, &payload, &host).unwrap_or_else(|err| {
                panic!("varlen trial {trial} holdout {h_idx} assemble failed: {err}")
            });
            assert_eq!(
                pred_wire, true_wire,
                "varlen trial {trial} holdout {h_idx} (len={hold_len}) checksum mismatch"
            );
            let unpacked = verify_and_unpack(&env, &true_wire, &host).unwrap();
            assert_eq!(unpacked, payload);
            holdout_ok += 1;
        }
    }
    assert_eq!(holdout_ok, 640);
}

#[test]
fn varlen_integrity_solver_zero_false_positives_on_50_noise_clusters() {
    let mut rng = XorShift64::new(0xDEAD_BEEF_9988_7766u64);
    let prefix = [0xF0u8, 0x00, 0x21, 0x45, 0x19];
    let mut false_pos = 0usize;

    for cluster_idx in 0..50usize {
        let frame_cnt = 6 + (rng.gen_range(11) as usize);
        let mut cluster = Vec::with_capacity(frame_cnt);
        let mode = cluster_idx % 3;
        for seq in 0..frame_cnt {
            let pay_len = 8 + (rng.gen_range(57) as usize);
            let mut frame = Vec::with_capacity(prefix.len() + pay_len + 2);
            frame.extend_from_slice(&prefix);
            for _ in 0..pay_len {
                frame.push((rng.next_u64() & 0x7F) as u8);
            }
            match mode {
                0 => {
                    // Pure random 7-bit trailer bytes.
                    frame.push((rng.next_u64() & 0x7F) as u8);
                }
                1 => {
                    // Trailing monotonic sequence counter (not a checksum).
                    frame.push((seq as u8) & 0x7F);
                }
                _ => {
                    // Constant trailer byte.
                    frame.push(0x55);
                }
            }
            frame.push(0xF7);
            cluster.push(frame);
        }
        if solve_integrity(&cluster).is_ok() {
            false_pos += 1;
        }
    }
    assert_eq!(
        false_pos, 0,
        "expected 0 false positives across 50 noise clusters"
    );
}

#[test]
fn short_tail_firmware_stream_learns_and_replays_integrity() {
    let prefix = [0xF0u8, 0x21, 0x33, 0x7F, 0x42];
    let ack_frame = [0xF0u8, 0x21, 0x33, 0x7F, 0x43, 0x00, 0xF7];
    let ck_alg = IntegrityAlgebra::ModSum {
        modulus: 128,
        init: 0,
        twos_complement: true,
        out_mask: 0x7F,
    };

    let mut frames = Vec::new();
    let mut host_reqs = Vec::new();
    let mut seq = 1u64;
    let mut ts = 100u64;
    // 5 full 8-byte chunks + 1 short 3-byte final tail chunk.
    let payloads: Vec<Vec<u8>> = vec![
        vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
        vec![0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18],
        vec![0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28],
        vec![0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38],
        vec![0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48],
        vec![0x51, 0x52, 0x53],
    ];
    let mut raw_firmware = Vec::new();
    for (idx, chunk) in payloads.iter().enumerate() {
        raw_firmware.extend_from_slice(chunk);
        let mut body = vec![idx as u8];
        body.extend_from_slice(chunk);
        let wire = build_varlen_wire_frame(&prefix, &body, ck_alg, 1, IntegrityCodec::U7Be);
        host_reqs.push(wire.clone());
        frames.push(DirectedFrame::new(seq, ts, UsbDir::HostToDev, wire));
        seq += 1;
        ts += 10;
        frames.push(DirectedFrame::new(
            seq,
            ts,
            UsbDir::DevToHost,
            ack_frame.to_vec(),
        ));
        seq += 1;
        ts += 10;
    }

    let ann = UserAnnotations {
        fields: vec![
            FieldAnnotation::simple(4, 5, FieldRole::Opcode, "Op"),
            FieldAnnotation::simple(5, 6, FieldRole::SeqCtr, "Seq"),
        ],
    };
    let findings = LearnerRegistry::with_defaults().run_all(&LearnerCtx {
        frames: &frames,
        annotations: &ann,
    });
    let chunk_finding = findings
        .iter()
        .find(|f| f.kind == "chunk_stream")
        .expect("expected chunk_stream finding");
    let (_, env) = chunk_finding.envelopes.iter().next().unwrap();
    let ck = env.integrity.expect("expected solved integrity");
    assert_eq!(ck.target_span.start_from_tail, Some(2));

    let spec = synthesize_tx_spec(
        None,
        "short-tail-dev",
        "Short Tail Dev",
        "fw_short_tail",
        "FW Short Tail",
        &findings,
    )
    .unwrap();
    let planned = plan_transaction(&spec, "fw_short_tail", &raw_firmware, &NoopPluginHost).unwrap();
    assert_eq!(planned.len(), 6);
    let diff = verify_dry_run(&planned, &host_reqs);
    assert_eq!(diff.matched_cnt, 6);
    assert_eq!(diff.first_mismatch_idx, None);
}
