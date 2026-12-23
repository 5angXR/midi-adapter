use std::sync::Arc;

use adapter_core::{StreamingPcapReader, UsbDir};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::watch;

use crate::error::BridgeError;
use crate::mitm::{MidiPortBackend, TapEvt};
use crate::protocol::WireDir;

/// Continuously reads a live `USBPcapCMD -o -` / `dumpcap -w -` stream and emits tapped MIDI frames.
pub async fn pump_pcap_stream<R: AsyncRead + Unpin>(
    mut reader: R,
    backend: Arc<dyn MidiPortBackend>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<usize, BridgeError> {
    let mut parser = StreamingPcapReader::new();
    let mut buf = [0u8; 4096];
    let mut total_cnt = 0usize;

    loop {
        tokio::select! {
            read_res = reader.read(&mut buf) => {
                let n = read_res?;
                if n == 0 {
                    break;
                }
                let evts = parser.push(&buf[..n])?;
                for evt in evts {
                    let dir = match evt.dir {
                        UsbDir::HostToDev => WireDir::HostToDev,
                        UsbDir::DevToHost => WireDir::DevToHost,
                    };
                    backend.emit_tap(TapEvt {
                        dir,
                        cable: evt.cable,
                        ts_us: evt.ts_us,
                        bytes: evt.bytes,
                    });
                    total_cnt += 1;
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }
    Ok(total_cnt)
}
