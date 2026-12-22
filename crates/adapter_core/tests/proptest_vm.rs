use adapter_core::{
    BitLens, BitOrder, Endian, NoopPluginHost, StreamTransform, pack_chain, pack_group_split,
    pack_msb_block, read_bits, unpack_chain, unpack_group_split, unpack_msb_block, write_bits,
};
use proptest::collection::vec as prop_vec;
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestCfg, TestRunner};

// ast-grep-ignore: rust-naming-value
fn bit_order_strat() -> impl Strategy<Value = BitOrder> {
    prop_oneof![Just(BitOrder::LsbFirst), Just(BitOrder::MsbFirst)]
}

// ast-grep-ignore: rust-naming-value
fn endian_strat() -> impl Strategy<Value = Endian> {
    prop_oneof![Just(Endian::Little), Just(Endian::Big)]
}

// ast-grep-ignore: rust-naming-value
fn transform_strat() -> impl Strategy<Value = StreamTransform> {
    prop_oneof![
        Just(StreamTransform::Identity),
        (1u8..=7u8, endian_strat()).prop_map(|(chunk_bits, endian)| {
            StreamTransform::GroupSplit { chunk_bits, endian }
        }),
        (1u8..=7u8, bit_order_strat(), any::<bool>()).prop_map(
            |(data_bytes_per_block, bit_order, msb_at_head)| StreamTransform::MsbBlockPack {
                data_bytes_per_block,
                bit_order,
                msb_at_head,
            }
        ),
    ]
}

fn get_bit(buf: &[u8], abs_bit: usize, endian: Endian) -> u8 {
    let byte = buf[abs_bit / 8];
    let pos = match endian {
        Endian::Big => 7 - (abs_bit % 8),
        Endian::Little => abs_bit % 8,
    };
    (byte >> pos) & 1
}

#[test]
fn msb_block_pack_roundtrip_10k() {
    let mut runner = TestRunner::new(ProptestCfg::with_cases(10_000));
    let strat = (
        prop_vec(any::<u8>(), 0..96),
        1u8..=7u8,
        bit_order_strat(),
        any::<bool>(),
    );
    let res = runner.run(&strat, |(raw, blk_data, bit_order, msb_at_head)| {
        let packed = pack_msb_block(&raw, blk_data, bit_order, msb_at_head)
            .map_err(|err| TestCaseError::fail(format!("{err}")))?;
        prop_assert!(packed.iter().all(|&byte| byte < 0x80));
        let unpacked = unpack_msb_block(&packed, blk_data, bit_order, msb_at_head)
            .map_err(|err| TestCaseError::fail(format!("{err}")))?;
        prop_assert_eq!(unpacked, raw);
        Ok(())
    });
    assert!(res.is_ok(), "msb_block_pack_roundtrip_10k failed: {res:?}");
}

#[test]
fn group_split_roundtrip_10k() {
    let mut runner = TestRunner::new(ProptestCfg::with_cases(10_000));
    let strat = (prop_vec(any::<u8>(), 0..96), 1u8..=7u8, endian_strat());
    let res = runner.run(&strat, |(raw, chunk_bits, endian)| {
        let packed = pack_group_split(&raw, chunk_bits, endian)
            .map_err(|err| TestCaseError::fail(format!("{err}")))?;
        let limit = 1u8 << chunk_bits;
        prop_assert!(packed.iter().all(|&byte| byte < limit));
        let unpacked = unpack_group_split(&packed, chunk_bits, endian)
            .map_err(|err| TestCaseError::fail(format!("{err}")))?;
        prop_assert_eq!(unpacked, raw);
        Ok(())
    });
    assert!(res.is_ok(), "group_split_roundtrip_10k failed: {res:?}");
}

#[test]
fn transform_chain_roundtrip_10k() {
    let mut runner = TestRunner::new(ProptestCfg::with_cases(10_000));
    let host = NoopPluginHost;
    let strat = (
        prop_vec(any::<u8>(), 0..32),
        prop_vec(transform_strat(), 0..=3),
    );
    let res = runner.run(&strat, |(raw, chain)| {
        let packed =
            pack_chain(&chain, &raw, &host).map_err(|err| TestCaseError::fail(format!("{err}")))?;
        let has_7bit_outer = chain
            .iter()
            .any(|step| !matches!(step, StreamTransform::Identity));
        if has_7bit_outer {
            prop_assert!(packed.iter().all(|&byte| byte < 0x80));
        }
        let unpacked = unpack_chain(&chain, &packed, &host)
            .map_err(|err| TestCaseError::fail(format!("{err}")))?;
        prop_assert_eq!(unpacked, raw);
        Ok(())
    });
    assert!(res.is_ok(), "transform_chain_roundtrip_10k failed: {res:?}");
}

#[test]
fn bit_lens_non_destructive_rmw_10k() {
    let mut runner = TestRunner::new(ProptestCfg::with_cases(10_000));
    let strat = (
        prop_vec(any::<u8>(), 1..=64),
        1u8..=64u8,
        any::<usize>(),
        any::<bool>(),
        endian_strat(),
        any::<i64>(),
    );
    let res = runner.run(
        &strat,
        |(buf, bit_width, offset_seed, signed, endian, val)| {
            let total_bits = buf.len() * 8;
            let width = usize::from(bit_width);
            if width > total_bits {
                return Ok(());
            }
            let max_offset = total_bits - width;
            let bit_offset = offset_seed % (max_offset + 1);
            let lens = BitLens {
                bit_offset,
                bit_width,
                signed,
                endian,
            };
            let written =
                write_bits(&buf, lens, val).map_err(|err| TestCaseError::fail(format!("{err}")))?;
            prop_assert_eq!(written.len(), buf.len());

            // Verify every bit outside [bit_offset .. bit_offset + bit_width) is untouched.
            for abs_bit in 0..total_bits {
                if abs_bit < bit_offset || abs_bit >= bit_offset + width {
                    prop_assert_eq!(
                        get_bit(&written, abs_bit, endian),
                        get_bit(&buf, abs_bit, endian),
                        "bit {} mutated outside lens ({}..{})",
                        abs_bit,
                        bit_offset,
                        bit_offset + width
                    );
                }
            }

            let read_back =
                read_bits(&written, lens).map_err(|err| TestCaseError::fail(format!("{err}")))?;
            let expected = if bit_width == 64 {
                val
            } else {
                let raw = (val as u64) & ((1u64 << bit_width) - 1);
                if signed {
                    let sign_bit = 1u64 << (bit_width - 1);
                    if (raw & sign_bit) != 0 {
                        (raw | !((1u64 << bit_width) - 1)) as i64
                    } else {
                        raw as i64
                    }
                } else {
                    raw as i64
                }
            };
            prop_assert_eq!(read_back, expected);
            Ok(())
        },
    );
    assert!(
        res.is_ok(),
        "bit_lens_non_destructive_rmw_10k failed: {res:?}"
    );
}
