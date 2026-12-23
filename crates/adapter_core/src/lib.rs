#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod algebra;
pub mod error;
pub mod framing;
pub mod lens;
pub mod pcap;
pub mod spec;
pub mod transaction;
pub mod transform;

pub use algebra::{
    BitOrder, Endian, FrameSpan, IntegrityAlgebra, IntegrityCodec, IntegrityDomain, IntegritySpec,
    decode_integrity_bytes, encode_integrity_bytes, eval_integrity, resolve_span,
};
pub use error::CoreError;
pub use framing::{
    AutoAckSpec, ChunkRule, HexMask, LogicalFrame, MidiStreamParser, OnConnectStep, ParserCfg,
    SessionFsm, SessionSpec, encode_logical_frame, parse_hex_bytes,
};
pub use lens::{BitLens, EnumOpt, ScaleSpec, phys_to_raw, raw_to_phys, read_bits, write_bits};
pub use pcap::{
    CapturedMidiEvt, PcapFormat, StreamingPcapReader, UsbDir, UsbMidiReassembler,
    parse_pcap_usb_midi,
};
pub use spec::{
    ChunkingSpec, DevMeta, EnvelopeSpec, MidiSpec, ParamBinding, ParamSpec, SysExBinding,
};
pub use transaction::{
    DryRunDiff, PlannedTxFrame, TransactionRunner, TransactionSpec, TxEvt, TxProgressSnap,
    TxRunMode, TxRunnerState, TxStepSpec, WireIntCodec, plan_transaction, read_wire_int,
    verify_dry_run, write_wire_int,
};
pub use transform::{
    NoopPluginHost, PluginHost, StreamTransform, pack_chain, pack_group_split, pack_msb_block,
    unpack_chain, unpack_group_split, unpack_msb_block,
};
