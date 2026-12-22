use std::string::String as StrBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use std::vec::Vec;

use midir::{MidiInput, MidiOutput, MidiOutputConnection};
use tokio::sync::{broadcast, mpsc};

use crate::error::BridgeError;
use crate::protocol::WireDir;

/// Captured directional MIDI traffic tapped by a MITM backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TapEvt {
    pub dir: WireDir,
    pub cable: u8,
    pub ts_us: u64,
    pub bytes: Vec<u8>,
}

/// Platform-agnostic bidirectional MIDI port backend for `adapter_bridge`.
pub trait MidiPortBackend: Send + Sync {
    fn port_names(&self) -> Vec<StrBuf>;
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
}

impl LoopbackMitmBackend {
    /// Creates a new loopback MITM proxy backend.
    pub fn new() -> Self {
        let (tap_tx, _) = broadcast::channel(512);
        let (dev_tx, dev_rx) = mpsc::unbounded_channel();
        let (host_tx, host_rx) = mpsc::unbounded_channel();
        Self {
            tap_tx,
            dev_tx,
            host_tx,
            dev_rx: Mutex::new(Some(dev_rx)),
            host_rx: Mutex::new(Some(host_rx)),
        }
    }

    /// Takes the receiver delivering frames forwarded toward the simulated hardware device.
    pub fn take_dev_inbox(&self) -> Option<mpsc::UnboundedReceiver<(StrBuf, Vec<u8>)>> {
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
    fn port_names(&self) -> Vec<StrBuf> {
        vec![StrBuf::from("loopback-dev"), StrBuf::from("loopback-host")]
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

/// Native `midir` backend supporting hardware enumeration and Unix virtual MITM ports.
pub struct MidirBackend {
    tap_tx: broadcast::Sender<TapEvt>,
    dev_out: Arc<Mutex<Option<MidiOutputConnection>>>,
    host_out: Arc<Mutex<Option<MidiOutputConnection>>>,
}

impl MidirBackend {
    /// Creates an unconnected `midir` backend ready for port enumeration or virtual MITM setup.
    pub fn new() -> Self {
        let (tap_tx, _) = broadcast::channel(512);
        Self {
            tap_tx,
            dev_out: Arc::new(Mutex::new(None)),
            host_out: Arc::new(Mutex::new(None)),
        }
    }

    /// Creates Unix ALSA/CoreMIDI virtual input/output ports to intercept vendor software traffic.
    #[cfg(unix)]
    pub fn start_virtual_mitm(
        &self,
        port_prefix: &str,
    ) -> Result<
        (
            midir::MidiInputConnection<()>,
            midir::MidiInputConnection<()>,
        ),
        BridgeError,
    > {
        use midir::os::unix::{VirtualInput, VirtualOutput};

        let out_dev_name = format!("{port_prefix}-to-dev");
        let out_host_name = format!("{port_prefix}-to-host");
        let dev_midi_out =
            MidiOutput::new(&out_dev_name).map_err(|err| BridgeError::Midi(format!("{err}")))?;
        let host_midi_out =
            MidiOutput::new(&out_host_name).map_err(|err| BridgeError::Midi(format!("{err}")))?;
        let dev_conn = dev_midi_out
            .create_virtual(&out_dev_name)
            .map_err(|err| BridgeError::Midi(format!("{err}")))?;
        let host_conn = host_midi_out
            .create_virtual(&out_host_name)
            .map_err(|err| BridgeError::Midi(format!("{err}")))?;

        if let Ok(mut guard) = self.dev_out.lock() {
            *guard = Some(dev_conn);
        }
        if let Ok(mut guard) = self.host_out.lock() {
            *guard = Some(host_conn);
        }

        let in_host_name = format!("{port_prefix}-from-host");
        let in_dev_name = format!("{port_prefix}-from-dev");
        let from_host =
            MidiInput::new(&in_host_name).map_err(|err| BridgeError::Midi(format!("{err}")))?;
        let from_dev =
            MidiInput::new(&in_dev_name).map_err(|err| BridgeError::Midi(format!("{err}")))?;

        let tap_h = self.tap_tx.clone();
        let dev_out_ref = Arc::clone(&self.dev_out);
        let conn_host = from_host
            .create_virtual(
                &in_host_name,
                move |ts_us, bytes, ()| {
                    let _ = tap_h.send(TapEvt {
                        dir: WireDir::HostToDev,
                        cable: 0,
                        ts_us,
                        bytes: bytes.to_vec(),
                    });
                    if let Ok(mut guard) = dev_out_ref.lock()
                        && let Some(conn) = guard.as_mut()
                    {
                        let _ = conn.send(bytes);
                    }
                },
                (),
            )
            .map_err(|err| BridgeError::Midi(format!("{err}")))?;

        let tap_d = self.tap_tx.clone();
        let host_out_ref = Arc::clone(&self.host_out);
        let conn_dev = from_dev
            .create_virtual(
                &in_dev_name,
                move |ts_us, bytes, ()| {
                    let _ = tap_d.send(TapEvt {
                        dir: WireDir::DevToHost,
                        cable: 0,
                        ts_us,
                        bytes: bytes.to_vec(),
                    });
                    if let Ok(mut guard) = host_out_ref.lock()
                        && let Some(conn) = guard.as_mut()
                    {
                        let _ = conn.send(bytes);
                    }
                },
                (),
            )
            .map_err(|err| BridgeError::Midi(format!("{err}")))?;

        Ok((conn_host, conn_dev))
    }
}

impl Default for MidirBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MidiPortBackend for MidirBackend {
    fn port_names(&self) -> Vec<StrBuf> {
        let mut names = Vec::new();
        if let Ok(midi_in) = MidiInput::new("adapter_bridge_scan_in") {
            for port in midi_in.ports() {
                if let Ok(name) = midi_in.port_name(&port) {
                    names.push(format!("in:{name}"));
                }
            }
        }
        if let Ok(midi_out) = MidiOutput::new("adapter_bridge_scan_out") {
            for port in midi_out.ports() {
                if let Ok(name) = midi_out.port_name(&port) {
                    names.push(format!("out:{name}"));
                }
            }
        }
        names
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

/// Current UNIX timestamp in microseconds.
pub fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|dur| dur.as_micros() as u64)
        .unwrap_or(0)
}
