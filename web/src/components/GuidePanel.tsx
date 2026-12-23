import type { ReactElement } from "react";

import { ActionBtn } from "./FormPrimitives";

export interface GuidePanelProps {
  onGoLearn: () => void;
  onGoConsole: () => void;
}

export function GuidePanel(props: GuidePanelProps): ReactElement {
  return (
    <section className="panel-grid">
      <div className="card">
        <div className="card-head">
          <h2>Quick Start Guide</h2>
          <div className="row-gap">
            <ActionBtn
              className="btn btn-primary"
              label="Open Protocol Learning"
              title="Go to Protocol Learning tab"
              onClick={props.onGoLearn}
            />
            <ActionBtn
              className="btn btn-secondary"
              label="Open Console & Router"
              title="Go to Console and Router tab"
              onClick={props.onGoConsole}
            />
          </div>
        </div>

        <div className="guide-grid top-gap">
          <div className="guide-step">
            <h3>1. Choose Your Mode</h3>
            <p className="muted">
              <strong>Pure Web (No exe needed):</strong> Daily control with learned{" "}
              <code>.midispec.toml</code> files, WebMIDI / BLE-MIDI hardware, Any-to-Any controller
              routing, and offline Wireshark <code>.pcap/.pcapng</code> protocol learning.
            </p>
            <p className="muted top-gap">
              <strong>Optional adapter_bridge:</strong> Only needed on Windows when a vendor app
              locks the MIDI port (live <code>USBPcap</code> or <code>loopMIDI</code> MITM), or when
              routing to a local DAW via virtual MIDI ports.
            </p>
          </div>

          <div className="guide-step">
            <h3>2. Connect Hardware</h3>
            <p className="muted">
              Click <strong>WebMIDI</strong> (grant SysEx access in Chrome/Edge) or{" "}
              <strong>BLE-MIDI</strong> in the top bar. Pick <strong>Dev In / Dev Out</strong> for
              your target hardware and optional <strong>Ctrl In</strong> for an external MIDI
              controller.
            </p>
            <p className="muted top-gap">
              Tip: On Windows, close the vendor app before using WebMIDI directly, because WinMM
              ports are single-client.
            </p>
          </div>

          <div className="guide-step">
            <h3>3. Learn a Device Protocol</h3>
            <p className="muted">
              In <strong>Protocol Learning</strong>, either record live (1. click{" "}
              <strong>Record Quiet 3s</strong> without touching the device, 2. click{" "}
              <strong>Record Knob / Switch</strong> and sweep one control 0-100%) or click{" "}
              <strong>Import .pcap / .pcapng</strong> from Wireshark.
            </p>
            <p className="muted top-gap">
              Select a cluster, click <strong>Add Learned Param to Draft</strong> to accumulate
              parameters into one <code>.midispec.toml</code>, verify with{" "}
              <strong>Replay 50% Midpoint</strong>, then <strong>Save to Library</strong> or{" "}
              <strong>Export .midispec.toml</strong>.
            </p>
          </div>

          <div className="guide-step">
            <h3>4. Control & Route Any-to-Any</h3>
            <p className="muted">
              In <strong>Console &amp; Router</strong>, load any saved or imported{" "}
              <code>.midispec.toml</code>. Use generated sliders/switches, click{" "}
              <strong>Sync Snapshot</strong> to pull device state, and add routing rules to map any
              controller parameter to any learned SysEx/CC parameter.
            </p>
            <p className="muted top-gap">
              Tip: Click your browser address bar <strong>Install App</strong> icon to use this
              workbench offline as a standalone PWA.
            </p>
          </div>
        </div>
      </div>

      <div className="card">
        <h3>Optional Local Bridge Commands (Windows / Linux / macOS)</h3>
        <div className="hex-log top-gap">
          <div className="hex-line"># List OS MIDI ports: adapter_bridge.exe --list-ports</div>
          <div className="hex-line">
            # Live Windows USBPcap (auto-detects USBPcapCMD and all USB hubs): adapter_bridge.exe
            --usbpcap auto
          </div>
          <div className="hex-line">
            # Check installed USBPcap driver and hubs: adapter_bridge.exe --usbpcap-list
          </div>
          <div className="hex-line">
            # Windows loopMIDI MITM: adapter_bridge.exe --hw-in MyDev --hw-out MyDev --host-in
            MA-FromApp --host-out MA-ToApp
          </div>
          <div className="hex-line">
            # Linux/macOS virtual MIDI ports: ./adapter_bridge --virtual-mitm midi_adapter
          </div>
        </div>
      </div>
    </section>
  );
}
