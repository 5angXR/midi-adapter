use alloc::collections::BTreeMap;
use alloc::string::String as StrBuf;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::error::CoreError;

const LINKTYPE_USB_LINUX_MMAPPED: u32 = 220;
const LINKTYPE_USBPCAP: u32 = 249;

const PCAP_MAGIC_USEC_LE: u32 = 0xA1B2_C3D4;
const PCAP_MAGIC_USEC_BE: u32 = 0xD4C3_B2A1;
const PCAP_MAGIC_NSEC_LE: u32 = 0xA1B2_3C4D;
const PCAP_MAGIC_NSEC_BE: u32 = 0x4D3C_B2A1;

const PCAPNG_SHB: u32 = 0x0A0D_0D0A;
const PCAPNG_IDB: u32 = 0x0000_0001;
const PCAPNG_SPB: u32 = 0x0000_0003;
const PCAPNG_EPB: u32 = 0x0000_0006;

/// Direction of a captured USB-MIDI packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsbDir {
    HostToDev,
    DevToHost,
}

/// Supported capture container formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PcapFormat {
    ClassicPcap,
    PcapNg,
}

/// Reassembled MIDI message recovered from USB-MIDI 4-byte event packets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedMidiEvt {
    pub dir: UsbDir,
    pub bus: u16,
    pub dev_addr: u16,
    pub ts_us: u64,
    pub cable: u8,
    pub bytes: Vec<u8>,
}

/// Endpoint identity used to isolate interleaved USB-MIDI SysEx transfers across devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct UsbEpKey {
    dir: UsbDir,
    bus: u16,
    dev_addr: u16,
    cable: u8,
}

/// Stateful USB-MIDI 4-byte Event Packet reassembler (`#![no_std]`).
#[derive(Debug, Clone, Default)]
pub struct UsbMidiReassembler {
    sysex_bufs: BTreeMap<UsbEpKey, Vec<u8>>,
}

struct UrbSlice<'a> {
    dir: UsbDir,
    bus: u16,
    dev_addr: u16,
    payload: &'a [u8],
}

impl UsbMidiReassembler {
    /// Creates an empty reassembler.
    pub fn new() -> Self {
        Self {
            sysex_bufs: BTreeMap::new(),
        }
    }

    /// Consumes a raw USB transfer payload without explicit USB bus/address metadata.
    pub fn push_usb_payload(
        &mut self,
        dir: UsbDir,
        ts_us: u64,
        payload: &[u8],
        out: &mut Vec<CapturedMidiEvt>,
    ) {
        self.push_usb_urb(dir, 0, 0, ts_us, payload, out);
    }

    /// Consumes a raw USB transfer payload of 4-byte USB-MIDI Event Packets scoped to `(bus, dev_addr)`.
    /// Rejects transfers whose length or packet invariants do not conform to USB-MIDI 1.0,
    /// preventing non-MIDI USB bulk devices from polluting captures.
    pub fn push_usb_urb(
        &mut self,
        dir: UsbDir,
        bus: u16,
        dev_addr: u16,
        ts_us: u64,
        payload: &[u8],
        out: &mut Vec<CapturedMidiEvt>,
    ) {
        if payload.is_empty() || !payload.len().is_multiple_of(4) {
            return;
        }
        let chunks = payload.as_chunks::<4>().0;
        if !chunks.iter().all(is_valid_usb_midi_pkt) {
            return;
        }
        for pkt in chunks {
            let cable = (pkt[0] >> 4) & 0x0F;
            let cin = pkt[0] & 0x0F;
            let key = UsbEpKey {
                dir,
                bus,
                dev_addr,
                cable,
            };
            match cin {
                0x04 => {
                    let buf = self.sysex_bufs.entry(key).or_default();
                    if pkt[1] == 0xF0 {
                        buf.clear();
                    }
                    buf.extend_from_slice(&pkt[1..4]);
                }
                0x05 => {
                    if pkt[1] == 0xF7 {
                        self.finish_sysex(key, ts_us, &[pkt[1]], out);
                    } else {
                        out.push(CapturedMidiEvt {
                            dir,
                            bus,
                            dev_addr,
                            ts_us,
                            cable,
                            bytes: pkt[1..2].to_vec(),
                        });
                    }
                }
                0x06 => self.finish_sysex(key, ts_us, &pkt[1..3], out),
                0x07 => self.finish_sysex(key, ts_us, &pkt[1..4], out),
                0x02 | 0x0C | 0x0D => out.push(CapturedMidiEvt {
                    dir,
                    bus,
                    dev_addr,
                    ts_us,
                    cable,
                    bytes: pkt[1..3].to_vec(),
                }),
                0x03 | 0x08 | 0x09 | 0x0A | 0x0B | 0x0E => out.push(CapturedMidiEvt {
                    dir,
                    bus,
                    dev_addr,
                    ts_us,
                    cable,
                    bytes: pkt[1..4].to_vec(),
                }),
                0x0F => out.push(CapturedMidiEvt {
                    dir,
                    bus,
                    dev_addr,
                    ts_us,
                    cable,
                    bytes: pkt[1..2].to_vec(),
                }),
                _ => {}
            }
        }
    }

    fn finish_sysex(
        &mut self,
        key: UsbEpKey,
        ts_us: u64,
        tail: &[u8],
        out: &mut Vec<CapturedMidiEvt>,
    ) {
        let mut msg = self.sysex_bufs.remove(&key).unwrap_or_default();
        msg.extend_from_slice(tail);
        if msg.first() == Some(&0xF0) && msg.last() == Some(&0xF7) {
            out.push(CapturedMidiEvt {
                dir: key.dir,
                bus: key.bus,
                dev_addr: key.dev_addr,
                ts_us,
                cable: key.cable,
                bytes: msg,
            });
        }
    }
}

/// Parses a `pcap` or `pcapng` capture containing `USBPCAP` or `USB_LINUX_MMAPPED` URB records.
pub fn parse_pcap_usb_midi(data: &[u8]) -> Result<(PcapFormat, Vec<CapturedMidiEvt>), CoreError> {
    if data.len() < 4 {
        return Err(CoreError::PcapParseErr(StrBuf::from("capture too short")));
    }
    let magic = read_u32_le(data, 0)?;
    if magic == PCAPNG_SHB {
        let evts = parse_pcapng(data)?;
        return Ok((PcapFormat::PcapNg, evts));
    }
    let evts = parse_classic_pcap(data)?;
    Ok((PcapFormat::ClassicPcap, evts))
}

fn parse_classic_pcap(data: &[u8]) -> Result<Vec<CapturedMidiEvt>, CoreError> {
    if data.len() < 24 {
        return Err(CoreError::PcapParseErr(StrBuf::from(
            "pcap global header truncated",
        )));
    }
    let magic = read_u32_le(data, 0)?;
    let (is_le, is_nsec) = match magic {
        PCAP_MAGIC_USEC_LE => (true, false),
        PCAP_MAGIC_USEC_BE => (false, false),
        PCAP_MAGIC_NSEC_LE => (true, true),
        PCAP_MAGIC_NSEC_BE => (false, true),
        _ => {
            return Err(CoreError::PcapParseErr(StrBuf::from(
                "unrecognized pcap magic",
            )));
        }
    };
    let linktype = read_u32(data, 20, is_le)?;
    let mut off: usize = 24;
    let mut reasm = UsbMidiReassembler::new();
    let mut out = Vec::new();
    while off < data.len() {
        if off + 16 > data.len() {
            return Err(CoreError::PcapParseErr(StrBuf::from(
                "pcap record header truncated",
            )));
        }
        let ts_sec = u64::from(read_u32(data, off, is_le)?);
        let ts_frac = u64::from(read_u32(data, off + 4, is_le)?);
        let incl_len = usize::try_from(read_u32(data, off + 8, is_le)?)
            .map_err(|_| CoreError::PcapParseErr(StrBuf::from("record overflow")))?;
        off += 16;
        let end = off
            .checked_add(incl_len)
            .ok_or_else(|| CoreError::PcapParseErr(StrBuf::from("record overflow")))?;
        if end > data.len() {
            return Err(CoreError::PcapParseErr(StrBuf::from(
                "pcap record payload truncated",
            )));
        }
        let ts_us = if is_nsec {
            ts_sec.saturating_mul(1_000_000) + ts_frac / 1_000
        } else {
            ts_sec.saturating_mul(1_000_000) + ts_frac
        };
        if let Some(urb) = extract_urb_payload(linktype, &data[off..end]) {
            reasm.push_usb_urb(urb.dir, urb.bus, urb.dev_addr, ts_us, urb.payload, &mut out);
        }
        off = end;
    }
    Ok(out)
}

fn parse_pcapng(data: &[u8]) -> Result<Vec<CapturedMidiEvt>, CoreError> {
    let mut off: usize = 0;
    let mut is_le = true;
    let mut linktypes: Vec<u32> = Vec::new();
    let mut reasm = UsbMidiReassembler::new();
    let mut out = Vec::new();

    while off < data.len() {
        if off + 12 > data.len() {
            return Err(CoreError::PcapParseErr(StrBuf::from(
                "pcapng block header truncated",
            )));
        }
        let block_type = read_u32(data, off, is_le)?;
        if block_type == PCAPNG_SHB {
            let bom = read_u32_le(data, off + 8)?;
            is_le = bom == 0x1A2B_3C4D;
            if !is_le && bom != 0x4D3C_2B1A {
                return Err(CoreError::PcapParseErr(StrBuf::from(
                    "invalid pcapng byte-order magic",
                )));
            }
            linktypes.clear();
        }
        let block_len = usize::try_from(read_u32(data, off + 4, is_le)?)
            .map_err(|_| CoreError::PcapParseErr(StrBuf::from("block overflow")))?;
        if block_len < 12 || off + block_len > data.len() {
            return Err(CoreError::PcapParseErr(StrBuf::from(
                "invalid pcapng block size",
            )));
        }
        let body = &data[off + 8..off + block_len - 4];
        handle_pcapng_block(
            block_type,
            is_le,
            body,
            &mut linktypes,
            &mut reasm,
            &mut out,
        )?;
        off += block_len;
    }
    Ok(out)
}

fn handle_pcapng_block(
    block_type: u32,
    is_le: bool,
    body: &[u8],
    linktypes: &mut Vec<u32>,
    reasm: &mut UsbMidiReassembler,
    out: &mut Vec<CapturedMidiEvt>,
) -> Result<(), CoreError> {
    match block_type {
        PCAPNG_IDB => {
            if body.len() < 8 {
                return Err(CoreError::PcapParseErr(StrBuf::from(
                    "pcapng IDB body truncated",
                )));
            }
            let lt = u32::from(read_u16(body, 0, is_le)?);
            linktypes.push(lt);
        }
        PCAPNG_EPB => {
            if body.len() < 20 {
                return Err(CoreError::PcapParseErr(StrBuf::from(
                    "pcapng EPB body truncated",
                )));
            }
            let iface_id = usize::try_from(read_u32(body, 0, is_le)?)
                .map_err(|_| CoreError::PcapParseErr(StrBuf::from("interface id overflow")))?;
            let ts_hi = u64::from(read_u32(body, 4, is_le)?);
            let ts_lo = u64::from(read_u32(body, 8, is_le)?);
            let ts_us = (ts_hi << 32) | ts_lo;
            let cap_len = usize::try_from(read_u32(body, 12, is_le)?)
                .map_err(|_| CoreError::PcapParseErr(StrBuf::from("EPB cap overflow")))?;
            if 20 + cap_len > body.len() {
                return Err(CoreError::PcapParseErr(StrBuf::from(
                    "pcapng EPB packet truncated",
                )));
            }
            if let Some(&linktype) = linktypes.get(iface_id)
                && let Some(urb) = extract_urb_payload(linktype, &body[20..20 + cap_len])
            {
                reasm.push_usb_urb(urb.dir, urb.bus, urb.dev_addr, ts_us, urb.payload, out);
            }
        }
        PCAPNG_SPB => {
            if body.len() < 4 {
                return Err(CoreError::PcapParseErr(StrBuf::from(
                    "pcapng SPB body truncated",
                )));
            }
            let pkt_len = usize::try_from(read_u32(body, 0, is_le)?)
                .map_err(|_| CoreError::PcapParseErr(StrBuf::from("SPB overflow")))?;
            let avail = pkt_len.min(body.len() - 4);
            if let Some(&linktype) = linktypes.first()
                && let Some(urb) = extract_urb_payload(linktype, &body[4..4 + avail])
            {
                reasm.push_usb_urb(urb.dir, urb.bus, urb.dev_addr, 0, urb.payload, out);
            }
        }
        _ => {}
    }
    Ok(())
}

fn extract_urb_payload(linktype: u32, pkt: &[u8]) -> Option<UrbSlice<'_>> {
    match linktype {
        LINKTYPE_USBPCAP => extract_usbpcap(pkt),
        LINKTYPE_USB_LINUX_MMAPPED => extract_usbmon_mmap(pkt),
        _ => None,
    }
}

fn is_valid_usb_midi_pkt(pkt: &[u8; 4]) -> bool {
    let cin = pkt[0] & 0x0F;
    let b1 = pkt[1];
    let b2 = pkt[2];
    let b3 = pkt[3];
    match cin {
        0x00 => b1 == 0 && b2 == 0 && b3 == 0,
        0x02 => (b1 == 0xF1 || b1 == 0xF3) && b2 < 0x80 && b3 == 0,
        0x03 => b1 == 0xF2 && b2 < 0x80 && b3 < 0x80,
        0x04 => (b1 == 0xF0 || b1 < 0x80) && b2 < 0x80 && b3 < 0x80,
        0x05 => (b1 == 0xF7 || b1 == 0xF6) && b2 == 0 && b3 == 0,
        0x06 => (b1 == 0xF0 || b1 < 0x80) && b2 == 0xF7 && b3 == 0,
        0x07 => (b1 == 0xF0 || b1 < 0x80) && b2 < 0x80 && b3 == 0xF7,
        0x08 | 0x09 | 0x0A | 0x0B | 0x0E => (b1 >> 4) == cin && b2 < 0x80 && b3 < 0x80,
        0x0C | 0x0D => (b1 >> 4) == cin && b2 < 0x80 && b3 == 0,
        0x0F => b1 >= 0xF8 && b2 == 0 && b3 == 0,
        _ => false,
    }
}

fn extract_usbpcap(pkt: &[u8]) -> Option<UrbSlice<'_>> {
    if pkt.len() < 27 {
        return None;
    }
    let hdr_len = usize::from(u16::from_le_bytes([pkt[0], pkt[1]]));
    if hdr_len < 27 || hdr_len >= pkt.len() {
        return None;
    }
    // USB-MIDI 1.0 streams use Bulk (3) endpoints; exclude HID/mouse/keyboard Interrupt (1).
    let transfer = pkt[22];
    if transfer != 3 {
        return None;
    }
    let info = pkt[16];
    let bus = u16::from_le_bytes([pkt[17], pkt[18]]);
    let dev_addr = u16::from_le_bytes([pkt[19], pkt[20]]);
    let endpoint = pkt[21];
    let is_in = (endpoint & 0x80) != 0;
    let is_pdo_to_fdo = (info & 0x01) != 0;
    // Keep only payload-carrying phase: OUT Host->Dev (FDO->PDO) and IN Dev->Host (PDO->FDO).
    let dir = match (is_in, is_pdo_to_fdo) {
        (false, false) => UsbDir::HostToDev,
        (true, true) => UsbDir::DevToHost,
        _ => return None,
    };
    let data_len =
        usize::try_from(u32::from_le_bytes([pkt[23], pkt[24], pkt[25], pkt[26]])).ok()?;
    let end = hdr_len.checked_add(data_len)?.min(pkt.len());
    if end <= hdr_len {
        return None;
    }
    Some(UrbSlice {
        dir,
        bus,
        dev_addr,
        payload: &pkt[hdr_len..end],
    })
}

fn extract_usbmon_mmap(pkt: &[u8]) -> Option<UrbSlice<'_>> {
    if pkt.len() <= 64 {
        return None;
    }
    let evt_type = pkt[8];
    let xfer_type = pkt[9];
    let epnum = pkt[10];
    if xfer_type != 1 && xfer_type != 3 {
        return None;
    }
    let dev_addr = u16::from(pkt[11]);
    let bus = u16::from_le_bytes([pkt[12], pkt[13]]);
    let is_in = (epnum & 0x80) != 0;
    // Keep only payload-carrying URB events: OUT submit ('S') and IN complete ('C').
    let dir = match (is_in, evt_type) {
        (false, b'S') => UsbDir::HostToDev,
        (true, b'C') => UsbDir::DevToHost,
        _ => return None,
    };
    let len_cap = usize::try_from(u32::from_le_bytes([pkt[36], pkt[37], pkt[38], pkt[39]])).ok()?;
    let end = 64usize.checked_add(len_cap)?.min(pkt.len());
    if end <= 64 {
        return None;
    }
    Some(UrbSlice {
        dir,
        bus,
        dev_addr,
        payload: &pkt[64..end],
    })
}

/// Incremental `#![no_std]` streaming parser for live `USBPcapCMD` / `usbmon` pipes.
#[derive(Debug, Clone)]
pub struct StreamingPcapReader {
    buf: Vec<u8>,
    mode: StreamMode,
    reasm: UsbMidiReassembler,
}

#[derive(Debug, Clone)]
enum StreamMode {
    Detect,
    Classic {
        is_le: bool,
        is_nsec: bool,
        linktype: u32,
    },
    Ng {
        is_le: bool,
        linktypes: Vec<u32>,
    },
}

impl StreamingPcapReader {
    /// Creates an empty incremental capture stream reader.
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            mode: StreamMode::Detect,
            reasm: UsbMidiReassembler::new(),
        }
    }

    /// Feeds an arbitrary chunk from a live capture pipe and emits ready MIDI frames.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<CapturedMidiEvt>, CoreError> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        if matches!(self.mode, StreamMode::Detect) {
            if self.buf.len() < 4 {
                return Ok(out);
            }
            let magic = read_u32_le(&self.buf, 0)?;
            if magic == PCAPNG_SHB {
                self.mode = StreamMode::Ng {
                    is_le: true,
                    linktypes: Vec::new(),
                };
            } else {
                if self.buf.len() < 24 {
                    return Ok(out);
                }
                let (is_le, is_nsec) = match magic {
                    PCAP_MAGIC_USEC_LE => (true, false),
                    PCAP_MAGIC_USEC_BE => (false, false),
                    PCAP_MAGIC_NSEC_LE => (true, true),
                    PCAP_MAGIC_NSEC_BE => (false, true),
                    _ => {
                        return Err(CoreError::PcapParseErr(StrBuf::from(
                            "unrecognized pcap magic",
                        )));
                    }
                };
                let linktype = read_u32(&self.buf, 20, is_le)?;
                self.buf.drain(..24);
                self.mode = StreamMode::Classic {
                    is_le,
                    is_nsec,
                    linktype,
                };
            }
        }
        match &mut self.mode {
            StreamMode::Classic {
                is_le,
                is_nsec,
                linktype,
            } => drain_classic(
                &mut self.buf,
                *is_le,
                *is_nsec,
                *linktype,
                &mut self.reasm,
                &mut out,
            )?,
            StreamMode::Ng { is_le, linktypes } => {
                drain_pcapng(&mut self.buf, is_le, linktypes, &mut self.reasm, &mut out)?
            }
            StreamMode::Detect => {}
        }
        Ok(out)
    }
}

impl Default for StreamingPcapReader {
    fn default() -> Self {
        Self::new()
    }
}

fn drain_classic(
    buf: &mut Vec<u8>,
    is_le: bool,
    is_nsec: bool,
    linktype: u32,
    reasm: &mut UsbMidiReassembler,
    out: &mut Vec<CapturedMidiEvt>,
) -> Result<(), CoreError> {
    let mut off = 0usize;
    while buf.len().saturating_sub(off) >= 16 {
        let ts_sec = u64::from(read_u32(buf, off, is_le)?);
        let ts_frac = u64::from(read_u32(buf, off + 4, is_le)?);
        let incl_len = usize::try_from(read_u32(buf, off + 8, is_le)?)
            .map_err(|_| CoreError::PcapParseErr(StrBuf::from("record overflow")))?;
        let end = off
            .checked_add(16)
            .and_then(|val| val.checked_add(incl_len))
            .ok_or_else(|| CoreError::PcapParseErr(StrBuf::from("record overflow")))?;
        if end > buf.len() {
            break;
        }
        let ts_us = if is_nsec {
            ts_sec.saturating_mul(1_000_000) + ts_frac / 1_000
        } else {
            ts_sec.saturating_mul(1_000_000) + ts_frac
        };
        if let Some(urb) = extract_urb_payload(linktype, &buf[off + 16..end]) {
            reasm.push_usb_urb(urb.dir, urb.bus, urb.dev_addr, ts_us, urb.payload, out);
        }
        off = end;
    }
    if off > 0 {
        buf.drain(..off);
    }
    Ok(())
}

fn drain_pcapng(
    buf: &mut Vec<u8>,
    is_le: &mut bool,
    linktypes: &mut Vec<u32>,
    reasm: &mut UsbMidiReassembler,
    out: &mut Vec<CapturedMidiEvt>,
) -> Result<(), CoreError> {
    let mut off = 0usize;
    while buf.len().saturating_sub(off) >= 12 {
        let block_type = read_u32(buf, off, *is_le)?;
        if block_type == PCAPNG_SHB {
            let bom = read_u32_le(buf, off + 8)?;
            *is_le = bom == 0x1A2B_3C4D;
            if !*is_le && bom != 0x4D3C_2B1A {
                return Err(CoreError::PcapParseErr(StrBuf::from(
                    "invalid pcapng byte-order magic",
                )));
            }
            linktypes.clear();
        }
        let block_len = usize::try_from(read_u32(buf, off + 4, *is_le)?)
            .map_err(|_| CoreError::PcapParseErr(StrBuf::from("block overflow")))?;
        if block_len < 12 {
            return Err(CoreError::PcapParseErr(StrBuf::from(
                "invalid pcapng block size",
            )));
        }
        let end = off
            .checked_add(block_len)
            .ok_or_else(|| CoreError::PcapParseErr(StrBuf::from("block overflow")))?;
        if end > buf.len() {
            break;
        }
        let body = &buf[off + 8..end - 4];
        handle_pcapng_block(block_type, *is_le, body, linktypes, reasm, out)?;
        off = end;
    }
    if off > 0 {
        buf.drain(..off);
    }
    Ok(())
}

fn read_u16(data: &[u8], off: usize, is_le: bool) -> Result<u16, CoreError> {
    let slice = data
        .get(off..off + 2)
        .ok_or_else(|| CoreError::PcapParseErr(StrBuf::from("u16 out of bounds")))?;
    let arr = [slice[0], slice[1]];
    Ok(if is_le {
        u16::from_le_bytes(arr)
    } else {
        u16::from_be_bytes(arr)
    })
}

fn read_u32_le(data: &[u8], off: usize) -> Result<u32, CoreError> {
    read_u32(data, off, true)
}

fn read_u32(data: &[u8], off: usize, is_le: bool) -> Result<u32, CoreError> {
    let slice = data
        .get(off..off + 4)
        .ok_or_else(|| CoreError::PcapParseErr(StrBuf::from("u32 out of bounds")))?;
    let arr = [slice[0], slice[1], slice[2], slice[3]];
    Ok(if is_le {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    })
}
