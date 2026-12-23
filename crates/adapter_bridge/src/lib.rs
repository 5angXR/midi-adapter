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
    LoopbackMitmBackend, MidiPortBackend, MidiPortList, MidirBackend, PortConnectCfg, TAP_CHAN_CAP,
    TapEvt,
};
pub use pcap_pipe::{
    UsbpcapDev, UsbpcapIf, build_usbpcap_args, build_usbpcap_args_filtered, find_usbpcap_cmd,
    find_usbpcap_in_dirs, list_usbpcap_devs, list_usbpcap_interfaces, normalize_usbpcap_target,
    parse_usbpcap_extcap_devs, parse_usbpcap_interfaces, pump_pcap_stream,
    pump_pcap_stream_filtered, spawn_usbpcap_stream, spawn_usbpcap_stream_filtered,
    start_usbpcap_capture, start_usbpcap_capture_filtered,
};
pub use protocol::{
    ClientCmd, ServerEvt, UsbpcapStateEvt, WireDir, decode_bin_ws_frame, encode_bin_ws_frame,
};
pub use recorder::{
    DEFAULT_RECORD_MAX_BYTES, PreparedRecordTarget, RecordFilter, RecordMode, RecordStats,
    prepare_record_target, record_tap_jsonl, record_tap_jsonl_filtered, record_tap_prepared,
};
pub use wasm_host::WasmiPluginHost;
pub use ws_server::{BridgeCfg, BridgeHandle, start_bridge_server};
