use std::string::String as StrBuf;
use std::vec::Vec;

use adapter_core::CoreError;
use adapter_router::{DevSnap, RouteRule};
use serde::{Deserialize, Serialize};

use crate::error::BridgeError;
use crate::mitm::{MidiPortList, PortConnectCfg};
use crate::pcap_pipe::{UsbpcapDev, UsbpcapIf};
use crate::recorder::RecordMode;

/// Binary WebSocket header length: `[dir: u8, cable: u8, bus_be: u16, dev_addr_be: u16, ts_us_be: u64]`.
pub const BIN_WS_HDR_LEN: usize = 14;

/// Direction tag for binary WebSocket MIDI stream frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum WireDir {
    HostToDev = 0,
    DevToHost = 1,
    RouterOut = 2,
}

impl WireDir {
    /// Converts a wire tag byte into a `WireDir`.
    pub fn from_u8(tag: u8) -> Result<Self, BridgeError> {
        match tag {
            0 => Ok(Self::HostToDev),
            1 => Ok(Self::DevToHost),
            2 => Ok(Self::RouterOut),
            _ => Err(BridgeError::Core(CoreError::MalformedPayload)),
        }
    }
}

/// Decoded binary WebSocket MIDI stream frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinWsFrame {
    pub dir: WireDir,
    pub cable: u8,
    pub bus: u16,
    pub dev_addr: u16,
    pub ts_us: u64,
    pub midi: Vec<u8>,
}

/// Encodes a directional MIDI frame with a 14-byte big-endian header including USB `(bus, dev_addr)`.
pub fn encode_bin_ws_frame(
    dir: WireDir,
    cable: u8,
    bus: u16,
    dev_addr: u16,
    ts_us: u64,
    midi: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(BIN_WS_HDR_LEN + midi.len());
    out.push(dir as u8);
    out.push(cable);
    out.extend_from_slice(&bus.to_be_bytes());
    out.extend_from_slice(&dev_addr.to_be_bytes());
    out.extend_from_slice(&ts_us.to_be_bytes());
    out.extend_from_slice(midi);
    out
}

/// Decodes a binary WebSocket MIDI stream frame strictly.
pub fn decode_bin_ws_frame(raw: &[u8]) -> Result<BinWsFrame, BridgeError> {
    if raw.len() < BIN_WS_HDR_LEN {
        return Err(BridgeError::Core(CoreError::MalformedPayload));
    }
    let dir = WireDir::from_u8(raw[0])?;
    let cable = raw[1];
    let bus_bytes: [u8; 2] = raw[2..4]
        .try_into()
        .map_err(|_| BridgeError::Core(CoreError::MalformedPayload))?;
    let dev_bytes: [u8; 2] = raw[4..6]
        .try_into()
        .map_err(|_| BridgeError::Core(CoreError::MalformedPayload))?;
    let ts_bytes: [u8; 8] = raw[6..14]
        .try_into()
        .map_err(|_| BridgeError::Core(CoreError::MalformedPayload))?;
    Ok(BinWsFrame {
        dir,
        cable,
        bus: u16::from_be_bytes(bus_bytes),
        dev_addr: u16::from_be_bytes(dev_bytes),
        ts_us: u64::from_be_bytes(ts_bytes),
        midi: raw[BIN_WS_HDR_LEN..].to_vec(),
    })
}

/// Snapshot of bridge USBPcap discovery and active live capture/recording status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbpcapStateEvt {
    pub bridge_ver: StrBuf,
    pub available: bool,
    pub exe_path: StrBuf,
    pub hubs: Vec<UsbpcapIf>,
    pub devs: Vec<UsbpcapDev>,
    pub active_desc: StrBuf,
    pub record_path: Option<StrBuf>,
    pub recorded_frames: u64,
    pub note: StrBuf,
}

/// Control commands sent as JSON text frames from Web workbench to `adapter_bridge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientCmd {
    Ping,
    GetState,
    ListPorts,
    ConnectPorts {
        #[serde(flatten)]
        cfg: PortConnectCfg,
    },
    DisconnectPorts,
    ListUsbpcap,
    StartUsbpcap {
        hub: StrBuf,
        dev_addr: Option<u16>,
        record_path: Option<StrBuf>,
        ignore_realtime: bool,
        #[serde(default)]
        record_mode: RecordMode,
        #[serde(default)]
        record_max_mb: Option<u64>,
    },
    StopUsbpcap,
    LoadSpec {
        toml: StrBuf,
    },
    SetParam {
        dev_id: StrBuf,
        param_id: StrBuf,
        raw_val: i64,
    },
    AddRoute {
        src_dev_id: StrBuf,
        src_param_id: StrBuf,
        dst_dev_id: StrBuf,
        dst_param_id: StrBuf,
        invert: bool,
    },
    RemoveRoute {
        idx: usize,
    },
    ReplayWire {
        dir: WireDir,
        hex: StrBuf,
    },
    IngestPcapHex {
        hex: StrBuf,
    },
}

/// Control events emitted as JSON text frames from `adapter_bridge` to Web clients.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerEvt {
    Pong,
    PortList(MidiPortList),
    UsbpcapState(UsbpcapStateEvt),
    StateSnap {
        devs: Vec<DevSnap>,
        routes: Vec<RouteRule>,
    },
    ParamChanged {
        dev_id: StrBuf,
        param_id: StrBuf,
        raw_val: i64,
    },
    PcapIngested {
        frame_cnt: usize,
    },
    ErrEvt {
        detail: StrBuf,
    },
}
