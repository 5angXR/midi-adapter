pub mod error;
pub mod http_static;
pub mod mitm;
pub mod pcap_pipe;
pub mod protocol;
pub mod recorder;
pub mod wasm_host;
pub mod ws_server;

pub use error::BridgeError;
pub use http_static::start_static_web_server;
pub use mitm::{
    LoopbackMitmBackend, MidiPortBackend, MidiPortList, MidirBackend, PortConnectCfg, TapEvt,
};
pub use pcap_pipe::{
    UsbpcapIf, build_usbpcap_args, find_usbpcap_cmd, find_usbpcap_in_dirs, list_usbpcap_interfaces,
    normalize_usbpcap_target, parse_usbpcap_interfaces, pump_pcap_stream, spawn_usbpcap_stream,
    start_usbpcap_capture,
};
pub use protocol::{ClientCmd, ServerEvt, WireDir, decode_bin_ws_frame, encode_bin_ws_frame};
pub use recorder::{DEFAULT_RECORD_MAX_BYTES, RecordStats, record_tap_jsonl};
pub use wasm_host::WasmiPluginHost;
pub use ws_server::{BridgeCfg, BridgeHandle, start_bridge_server};
