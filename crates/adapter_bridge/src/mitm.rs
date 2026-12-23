use std::string::String as StrBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use std::vec::Vec;

use midir::{MidiInput, MidiInputConnection, MidiOutput, MidiOutputConnection};
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, mpsc};

use crate::error::BridgeError;
use crate::protocol::WireDir;

/// Broadcast tap channel slot capacity covering high-throughput firmware bursts.
pub const TAP_CHAN_CAP: usize = 65_536;

/// Captured directional MIDI traffic tapped by a MITM or hardware backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TapEvt {
    pub dir: WireDir,
    pub cable: u8,
    pub bus: u16,
    pub dev_addr: u16,
    pub ts_us: u64,
    pub bytes: Vec<u8>,
}

/// Snapshot of system MIDI input/output port names and active wiring status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MidiPortList {
    pub inputs: Vec<StrBuf>,
    pub outputs: Vec<StrBuf>,
    pub active_desc: StrBuf,
}

/// Port selection for Direct hardware mode or Windows `loopMIDI` port-pair MITM mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortConnectCfg {
    pub hw_in: Option<StrBuf>,
    pub hw_out: Option<StrBuf>,
    pub host_in: Option<StrBuf>,
    pub host_out: Option<StrBuf>,
}

/// Platform-agnostic bidirectional MIDI port backend for `adapter_bridge`.
pub trait MidiPortBackend: Send + Sync {
    fn list_ports(&self) -> MidiPortList;
    fn connect_ports(&self, cfg: &PortConnectCfg) -> Result<MidiPortList, BridgeError>;
    fn disconnect_ports(&self) -> Result<MidiPortList, BridgeError>;
    fn subscribe_taps(&self) -> broadcast::Receiver<TapEvt>;
    fn emit_tap(&self, evt: TapEvt);
    fn send_to_dev(&self, dev_id: &str, bytes: &[u8]) -> Result<(), BridgeError>;
    fn send_to_host(&self, bytes: &[u8]) -> Result<(), BridgeError>;
}

type DevInboxRx = mpsc::UnboundedReceiver<(StrBuf, Vec<u8>)>;

/// Deterministic in-memory MITM loopback backend for automated E2E tests.
pub struct LoopbackMitmBackend {
    tap_tx: broadcast::Sender<TapEvt>,
    dev_tx: mpsc::UnboundedSender<(StrBuf, Vec<u8>)>,
    host_tx: mpsc::UnboundedSender<Vec<u8>>,
    dev_rx: Mutex<Option<DevInboxRx>>,
    host_rx: Mutex<Option<mpsc::UnboundedReceiver<Vec<u8>>>>,
    active_desc: Mutex<StrBuf>,
}

impl LoopbackMitmBackend {
    /// Creates a new loopback MITM proxy backend.
    pub fn new() -> Self {
        let (tap_tx, _) = broadcast::channel(TAP_CHAN_CAP);
        let (dev_tx, dev_rx) = mpsc::unbounded_channel();
        let (host_tx, host_rx) = mpsc::unbounded_channel();
        Self {
            tap_tx,
            dev_tx,
            host_tx,
            dev_rx: Mutex::new(Some(dev_rx)),
            host_rx: Mutex::new(Some(host_rx)),
            active_desc: Mutex::new(StrBuf::from("loopback-ready")),
        }
    }

    /// Takes the receiver delivering frames forwarded toward the simulated hardware device.
    pub fn take_dev_inbox(&self) -> Option<DevInboxRx> {
        self.dev_rx.lock().ok().and_then(|mut slot| slot.take())
    }

    /// Takes the receiver delivering frames forwarded toward the simulated vendor host editor.
    pub fn take_host_inbox(&self) -> Option<mpsc::UnboundedReceiver<Vec<u8>>> {
        self.host_rx.lock().ok().and_then(|mut slot| slot.take())
    }

    /// Simulates vendor host software transmitting MIDI bytes toward the device.
    pub fn simulate_host_tx(&self, dev_id: &str, bytes: &[u8]) -> Result<(), BridgeError> {
        self.emit_tap(TapEvt {
            dir: WireDir::HostToDev,
            cable: 0,
            bus: 0,
            dev_addr: 0,
            ts_us: now_us(),
            bytes: bytes.to_vec(),
        });
        self.dev_tx
            .send((StrBuf::from(dev_id), bytes.to_vec()))
            .map_err(|err| BridgeError::Midi(format!("{err}")))
    }

    /// Simulates hardware device transmitting MIDI bytes toward the host software.
    pub fn simulate_dev_tx(&self, bytes: &[u8]) -> Result<(), BridgeError> {
        self.emit_tap(TapEvt {
            dir: WireDir::DevToHost,
            cable: 0,
            bus: 0,
            dev_addr: 0,
            ts_us: now_us(),
            bytes: bytes.to_vec(),
        });
        self.host_tx
            .send(bytes.to_vec())
            .map_err(|err| BridgeError::Midi(format!("{err}")))
    }
}

impl Default for LoopbackMitmBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MidiPortBackend for LoopbackMitmBackend {
    fn list_ports(&self) -> MidiPortList {
        let desc = self
            .active_desc
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_else(|_| StrBuf::from("loopback"));
        MidiPortList {
            inputs: vec![
                StrBuf::from("loopback-hw-in"),
                StrBuf::from("loopback-host-in"),
            ],
            outputs: vec![
                StrBuf::from("loopback-hw-out"),
                StrBuf::from("loopback-host-out"),
            ],
            active_desc: desc,
        }
    }

    fn connect_ports(&self, cfg: &PortConnectCfg) -> Result<MidiPortList, BridgeError> {
        if let Ok(mut guard) = self.active_desc.lock() {
            *guard = format!(
                "connected(hw_in={:?}, hw_out={:?}, host_in={:?}, host_out={:?})",
                cfg.hw_in, cfg.hw_out, cfg.host_in, cfg.host_out
            );
        }
        Ok(self.list_ports())
    }

    fn disconnect_ports(&self) -> Result<MidiPortList, BridgeError> {
        if let Ok(mut guard) = self.active_desc.lock() {
            *guard = StrBuf::from("disconnected");
        }
        Ok(self.list_ports())
    }

    fn subscribe_taps(&self) -> broadcast::Receiver<TapEvt> {
        self.tap_tx.subscribe()
    }

    fn emit_tap(&self, evt: TapEvt) {
        let _ = self.tap_tx.send(evt);
    }

    fn send_to_dev(&self, dev_id: &str, bytes: &[u8]) -> Result<(), BridgeError> {
        self.dev_tx
            .send((StrBuf::from(dev_id), bytes.to_vec()))
            .map_err(|err| BridgeError::Midi(format!("{err}")))
    }

    fn send_to_host(&self, bytes: &[u8]) -> Result<(), BridgeError> {
        self.host_tx
            .send(bytes.to_vec())
            .map_err(|err| BridgeError::Midi(format!("{err}")))
    }
}

/// Native cross-platform `midir` backend supporting direct hardware, Windows `loopMIDI`
/// port-pair MITM, and Unix virtual MITM ports.
pub struct MidirBackend {
    tap_tx: broadcast::Sender<TapEvt>,
    dev_in: Mutex<Option<MidiInputConnection<()>>>,
    host_in: Mutex<Option<MidiInputConnection<()>>>,
    dev_out: Arc<Mutex<Option<MidiOutputConnection>>>,
    host_out: Arc<Mutex<Option<MidiOutputConnection>>>,
    active_desc: Mutex<StrBuf>,
}

impl MidirBackend {
    /// Creates an unconnected `midir` backend ready for port enumeration or live wiring.
    pub fn new() -> Self {
        let (tap_tx, _) = broadcast::channel(TAP_CHAN_CAP);
        Self {
            tap_tx,
            dev_in: Mutex::new(None),
            host_in: Mutex::new(None),
            dev_out: Arc::new(Mutex::new(None)),
            host_out: Arc::new(Mutex::new(None)),
            active_desc: Mutex::new(StrBuf::from("unconnected")),
        }
    }

    /// Creates Unix ALSA/CoreMIDI virtual input/output ports and keeps them alive in `self`.
    #[cfg(unix)]
    pub fn start_virtual_mitm(&self, port_prefix: &str) -> Result<MidiPortList, BridgeError> {
        use midir::os::unix::{VirtualInput, VirtualOutput};

        let _ = self.disconnect_ports();
        let out_dev_name = format!("{port_prefix}-to-dev");
        let out_host_name = format!("{port_prefix}-to-host");
        let dev_conn = MidiOutput::new(&out_dev_name)
            .map_err(|err| BridgeError::Midi(format!("{err}")))?
            .create_virtual(&out_dev_name)
            .map_err(|err| BridgeError::Midi(format!("{err}")))?;
        let host_conn = MidiOutput::new(&out_host_name)
            .map_err(|err| BridgeError::Midi(format!("{err}")))?
            .create_virtual(&out_host_name)
            .map_err(|err| BridgeError::Midi(format!("{err}")))?;

        store_slot(&self.dev_out, Some(dev_conn))?;
        store_slot(&self.host_out, Some(host_conn))?;

        let in_host_name = format!("{port_prefix}-from-host");
        let in_dev_name = format!("{port_prefix}-from-dev");
        let tap_h = self.tap_tx.clone();
        let dev_out_ref = Arc::clone(&self.dev_out);
        let conn_host = MidiInput::new(&in_host_name)
            .map_err(|err| BridgeError::Midi(format!("{err}")))?
            .create_virtual(
                &in_host_name,
                move |ts_us, bytes, ()| {
                    forward_and_tap(&tap_h, &dev_out_ref, WireDir::HostToDev, ts_us, bytes);
                },
                (),
            )
            .map_err(|err| BridgeError::Midi(format!("{err}")))?;

        let tap_d = self.tap_tx.clone();
        let host_out_ref = Arc::clone(&self.host_out);
        let conn_dev = MidiInput::new(&in_dev_name)
            .map_err(|err| BridgeError::Midi(format!("{err}")))?
            .create_virtual(
                &in_dev_name,
                move |ts_us, bytes, ()| {
                    forward_and_tap(&tap_d, &host_out_ref, WireDir::DevToHost, ts_us, bytes);
                },
                (),
            )
            .map_err(|err| BridgeError::Midi(format!("{err}")))?;

        store_slot(&self.host_in, Some(conn_host))?;
        store_slot(&self.dev_in, Some(conn_dev))?;
        set_desc(&self.active_desc, format!("virtual-mitm:{port_prefix}"));
        Ok(self.list_ports())
    }
}

impl Default for MidirBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MidiPortBackend for MidirBackend {
    fn list_ports(&self) -> MidiPortList {
        let mut inputs = Vec::new();
        if let Ok(midi_in) = MidiInput::new("adapter_bridge_scan_in") {
            for port in midi_in.ports() {
                if let Ok(name) = midi_in.port_name(&port) {
                    inputs.push(name);
                }
            }
        }
        let mut outputs = Vec::new();
        if let Ok(midi_out) = MidiOutput::new("adapter_bridge_scan_out") {
            for port in midi_out.ports() {
                if let Ok(name) = midi_out.port_name(&port) {
                    outputs.push(name);
                }
            }
        }
        let active_desc = self
            .active_desc
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_else(|_| StrBuf::from("unconnected"));
        MidiPortList {
            inputs,
            outputs,
            active_desc,
        }
    }

    fn connect_ports(&self, cfg: &PortConnectCfg) -> Result<MidiPortList, BridgeError> {
        let _ = self.disconnect_ports();
        let mut labels = Vec::new();

        if let Some(pat) = non_empty(cfg.hw_out.as_deref()) {
            let (name, conn) = open_output_matching("adapter_bridge_hw_out", pat)?;
            store_slot(&self.dev_out, Some(conn))?;
            labels.push(format!("hw_out={name}"));
        }
        if let Some(pat) = non_empty(cfg.host_out.as_deref()) {
            let (name, conn) = open_output_matching("adapter_bridge_host_out", pat)?;
            store_slot(&self.host_out, Some(conn))?;
            labels.push(format!("host_out={name}"));
        }
        if let Some(pat) = non_empty(cfg.hw_in.as_deref()) {
            let tap = self.tap_tx.clone();
            let host_out = Arc::clone(&self.host_out);
            let (name, conn) =
                open_input_matching("adapter_bridge_hw_in", pat, move |ts, bytes| {
                    forward_and_tap(&tap, &host_out, WireDir::DevToHost, ts, bytes);
                })?;
            store_slot(&self.dev_in, Some(conn))?;
            labels.push(format!("hw_in={name}"));
        }
        if let Some(pat) = non_empty(cfg.host_in.as_deref()) {
            let tap = self.tap_tx.clone();
            let dev_out = Arc::clone(&self.dev_out);
            let (name, conn) =
                open_input_matching("adapter_bridge_host_in", pat, move |ts, bytes| {
                    forward_and_tap(&tap, &dev_out, WireDir::HostToDev, ts, bytes);
                })?;
            store_slot(&self.host_in, Some(conn))?;
            labels.push(format!("host_in={name}"));
        }

        let summary = if labels.is_empty() {
            StrBuf::from("unconnected")
        } else {
            labels.join(", ")
        };
        set_desc(&self.active_desc, summary);
        Ok(self.list_ports())
    }

    fn disconnect_ports(&self) -> Result<MidiPortList, BridgeError> {
        store_slot(&self.dev_in, None)?;
        store_slot(&self.host_in, None)?;
        store_slot(&self.dev_out, None)?;
        store_slot(&self.host_out, None)?;
        set_desc(&self.active_desc, StrBuf::from("unconnected"));
        Ok(self.list_ports())
    }

    fn subscribe_taps(&self) -> broadcast::Receiver<TapEvt> {
        self.tap_tx.subscribe()
    }

    fn emit_tap(&self, evt: TapEvt) {
        let _ = self.tap_tx.send(evt);
    }

    fn send_to_dev(&self, _dev_id: &str, bytes: &[u8]) -> Result<(), BridgeError> {
        let mut guard = self
            .dev_out
            .lock()
            .map_err(|_| BridgeError::Midi(StrBuf::from("dev output mutex poisoned")))?;
        if let Some(conn) = guard.as_mut() {
            conn.send(bytes)
                .map_err(|err| BridgeError::Midi(format!("{err}")))?;
        }
        Ok(())
    }

    fn send_to_host(&self, bytes: &[u8]) -> Result<(), BridgeError> {
        let mut guard = self
            .host_out
            .lock()
            .map_err(|_| BridgeError::Midi(StrBuf::from("host output mutex poisoned")))?;
        if let Some(conn) = guard.as_mut() {
            conn.send(bytes)
                .map_err(|err| BridgeError::Midi(format!("{err}")))?;
        }
        Ok(())
    }
}

fn non_empty(opt: Option<&str>) -> Option<&str> {
    opt.map(str::trim).filter(|val| !val.is_empty())
}

fn store_slot<T>(slot: &Mutex<Option<T>>, val: Option<T>) -> Result<(), BridgeError> {
    let mut guard = slot
        .lock()
        .map_err(|_| BridgeError::Midi(StrBuf::from("midi connection mutex poisoned")))?;
    *guard = val;
    Ok(())
}

fn set_desc(slot: &Mutex<StrBuf>, desc: StrBuf) {
    if let Ok(mut guard) = slot.lock() {
        *guard = desc;
    }
}

fn forward_and_tap(
    tap_tx: &broadcast::Sender<TapEvt>,
    fwd_out: &Arc<Mutex<Option<MidiOutputConnection>>>,
    dir: WireDir,
    ts_us: u64,
    bytes: &[u8],
) {
    let _ = tap_tx.send(TapEvt {
        dir,
        cable: 0,
        bus: 0,
        dev_addr: 0,
        ts_us,
        bytes: bytes.to_vec(),
    });
    if let Ok(mut guard) = fwd_out.lock()
        && let Some(conn) = guard.as_mut()
    {
        let _ = conn.send(bytes);
    }
}

fn open_output_matching(
    client_name: &str,
    pat: &str,
) -> Result<(StrBuf, MidiOutputConnection), BridgeError> {
    let midi_out =
        MidiOutput::new(client_name).map_err(|err| BridgeError::Midi(format!("{err}")))?;
    let pat_low = pat.to_lowercase();
    let ports = midi_out.ports();
    for port in &ports {
        if let Ok(name) = midi_out.port_name(port)
            && (name == pat || name.to_lowercase().contains(&pat_low))
        {
            let conn = midi_out
                .connect(port, client_name)
                .map_err(|err| BridgeError::Midi(format!("{err}")))?;
            return Ok((name, conn));
        }
    }
    Err(BridgeError::Midi(format!(
        "no MIDI output port matching '{pat}'"
    )))
}

fn open_input_matching<F>(
    client_name: &str,
    pat: &str,
    mut on_bytes: F,
) -> Result<(StrBuf, MidiInputConnection<()>), BridgeError>
where
    F: FnMut(u64, &[u8]) + Send + 'static,
{
    let midi_in = MidiInput::new(client_name).map_err(|err| BridgeError::Midi(format!("{err}")))?;
    let pat_low = pat.to_lowercase();
    let ports = midi_in.ports();
    for port in &ports {
        if let Ok(name) = midi_in.port_name(port)
            && (name == pat || name.to_lowercase().contains(&pat_low))
        {
            let conn = midi_in
                .connect(
                    port,
                    client_name,
                    move |ts_us, bytes, ()| {
                        on_bytes(ts_us, bytes);
                    },
                    (),
                )
                .map_err(|err| BridgeError::Midi(format!("{err}")))?;
            return Ok((name, conn));
        }
    }
    Err(BridgeError::Midi(format!(
        "no MIDI input port matching '{pat}'"
    )))
}

/// Current UNIX timestamp in microseconds.
pub fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|dur| dur.as_micros() as u64)
        .unwrap_or(0)
}
