# midi_adapter

A cross-platform universal MIDI/SysEx **protocol learning** workbench, declarative device adapter, and Any-to-Any real-time routing gateway built for personal self-use on a shared `#![no_std] + alloc` Rust core.

## Core Architectural Guarantees

1. **Zero Vendor Hardcoding**: No vendor names or device model enums exist in Rust core crates. All device protocol rules are represented via orthogonal mathematical operators and declarative `.midispec.toml` files that you learn, export, and reuse locally.
2. **Invertible 4-Layer Protocol VM**: A single `.midispec.toml` definition drives both encoding and decoding symmetrically (`LogicalFrame` / `SessionFsm` <-> `IntegrityAlgebra` <-> `StreamTransform` / `PluginHost` <-> non-destructive `BitLens` & `ScaleSpec`).
3. **Non-Destructive Bit-Level RMW**: Modifying partially learned patch dumps via `patch_dump_rmw` writes strictly into `[bit_offset .. bit_offset + bit_width]`, preserving 100% of surrounding bits before re-packing and recomputing checksums.
4. **95% Declarative IR + 5% Sandboxed `.wasm` Escape Hatch**: Pure TOML specs handle standard framing, checksums, and 7-bit stream packing; custom byte transforms plug in via `StreamTransform::WasmHook { plugin_id }` (`WasmiPluginHost` on native, `WebAssembly.Instance` host bridge in the browser).

## System Topology

```text
+-------------------------------------------------------------------------+
|               Web Workbench (React 19 + TypeScript + Vite)              |
|  [Protocol Learning]   |   [Adaptive Console]   |   [Routing Matrix]    |
+--------------------+----------------------------------+-----------------+
                     | Mode A: Pure Browser Direct      | Mode B: Local Bridge
+--------------------v--------------------+ +-----------v-----------------+
|   adapter_wasm (wasm32-unknown-unknown) | | adapter_bridge (Native)     |
| WebMIDI ({ sysex: true }) | BLE-MIDI    | | Built-in static Web UI      |
| Offline .pcap/.pcapng USB-MIDI import   | | midir HW / loopMIDI MITM    |
| localStorage library & .midispec.toml   | | Live USBPcap stdin pipe     |
+--------------------+--------------------+ +-----------+-----------------+
                     |                                  |
                     +----------------+-----------------+
                                      v
+-------------------------------------------------------------------------+
|             Shared Pure Rust Engine (#![no_std] + alloc)                |
| [adapter_core: Protocol VM] [adapter_infer: Learning] [adapter_router]  |
+-------------------------------------------------------------------------+
```

- **Mode A (Pure Browser Direct)**: Zero backend installation. Loads `adapter_wasm.wasm` directly in Chrome/Edge to drive WebMIDI (`{ sysex: true }`) with selectable Device In/Out and Controller In ports, WebBluetooth (BLE-MIDI), and offline `.pcap` / `.pcapng` USB-MIDI learning.
- **Mode B (All-in-One Local Bridge)**: `adapter_bridge` serves the built-in static Web Workbench on `127.0.0.1:5173`, enforces loopback-only Origin + constant-time token WebSocket auth on `127.0.0.1:17440`, connects directly to OS MIDI ports (or Windows `loopMIDI` port pairs / Unix virtual ports), and can stream live USB-MIDI packets straight from `USBPcapCMD` or `dumpcap`.

## Windows Out-of-the-Box Quickstart

### 1. Build a Self-Contained Bundle

Run once on Windows (requires Rust toolchain + Node.js):

```powershell
.\scripts\build-release.ps1
```

This creates `dist-bundle\` containing `adapter_bridge.exe` and `web\`. You can copy `dist-bundle\` anywhere and run it without Node.js or Vite.

### 2. Launch the Local Workbench

```powershell
.\dist-bundle\adapter_bridge.exe
```

`adapter_bridge.exe` prints an auto-connect URL such as:

```text
Open Web Workbench (auto-connect):
  http://127.0.0.1:5173/?bridge=127.0.0.1:17440&token=...
```

Open that URL in Chrome or Edge. The browser connects to `adapter_bridge.exe` automatically, lists your Windows MIDI ports in the top bar, and lets you bind ports from dropdowns with one click.

### 3. Optional: Learn Protocols Live via USBPcap or loopMIDI

- **List connected MIDI ports**:
  ```powershell
  .\dist-bundle\adapter_bridge.exe --list-ports
  ```
- **Direct hardware binding on startup**:
  ```powershell
  .\dist-bundle\adapter_bridge.exe --hw-in "MySynth" --hw-out "MySynth"
  ```
- **Windows `loopMIDI` MITM pair** (create two virtual ports in Tobias Erichsen's `loopMIDI`, e.g. `MA-ToApp` and `MA-FromApp`, point the vendor app at them, and bridge them to hardware):
  ```powershell
  .\dist-bundle\adapter_bridge.exe --hw-in "MySynth" --hw-out "MySynth" --host-in "MA-FromApp" --host-out "MA-ToApp"
  ```
- **Live USB-MIDI capture pipe from Wireshark / USBPcap** (streams directly into the Protocol Learning tab without saving a file):
  ```powershell
  & "C:\Program Files\USBPcap\USBPcapCMD.exe" -d \\.\USBPcap1 -o - | .\dist-bundle\adapter_bridge.exe --pcap-stdin
  ```
- **Offline `.pcap` / `.pcapng` import**: Open the **Protocol Learning** tab and drag/select any Wireshark capture file directly in the browser, or pass `--pcap-file capture.pcapng` to `adapter_bridge.exe`.

### 4. Save, Export, and Reuse Learned `.midispec.toml` Files

1. In **Protocol Learning**, run the guided 3-second Quiet Baseline capture, then record a knob sweep, switch toggle, or snapshot pair.
2. Click **Add Learned Param to Draft** for each parameter you want to accumulate into a single multi-parameter `.midispec.toml`.
3. Click **Replay 50% Midpoint** to verify hardware response immediately.
4. Click **Save to Library** (persisted in browser `localStorage`) or **Export .midispec.toml** to save the portable TOML file to disk.
5. In **Console & Router**, import any `.midispec.toml`, control every learned parameter with auto-generated sliders/toggles, click **Sync Snapshot** to pull live device state, and add Any-to-Any routing rules between controllers and hardware.

## Linux / macOS Out-of-the-Box Bundle

```sh
./scripts/build-release.sh
./dist-bundle/adapter_bridge --virtual-mitm midi_adapter
```

On Linux and macOS, `--virtual-mitm <PREFIX>` creates virtual OS MIDI ports automatically via `midir::os::unix`.

## Workspace Layout

| Crate / Dir | Target / Constraints | Responsibility |
| :--- | :--- | :--- |
| `crates/adapter_core` | `#![no_std]` + `alloc` | 4-layer invertible VM: `LogicalFrame` & `SessionFsm`, `ModSum`/`BitXor`/`PolyCrc` (`wire` & `unpacked` domains, `u7_be`/`u7_le`/`nibble_be`/`nibble_le`), strict `GroupSplit`/`MsbBlockPack`/`WasmHook` transforms, non-destructive `BitLens` & `ScaleSpec`, `#![no_std]` batch & `StreamingPcapReader` (`pcap`/`pcapng`, `USBPCAP`/`USB_LINUX_MMAPPED`), `.midispec.toml` v1 parser & executor |
| `crates/adapter_infer` | `#![no_std]` + `alloc` | 4-stage protocol learning engine: quiet-window heartbeat filter (including rolling 7-bit sequence counters) & frame clustering, Shannon entropy & avalanche profiler, `ModSum`/`BitXor` & exact GF(2) differential polynomial-GCD `PolyCrc` solver, guided switch toggle / 1..16-bit monotonic sweep / snapshot XOR diff solver, incremental multi-param `.midispec.toml` builder (`merge_learned_param`), and 50% midpoint replay |
| `crates/adapter_router` | `#![no_std]` + `alloc` | `CoalescingScheduler` (latest-wins in-place slot overwrite + per-device `min_frame_interval_ms` pacing + urgent queue), normalized capability graph, Any-to-Any `RouteRule` add/remove propagation, and `Program Change` auto-resync triggering `request_frame` |
| `crates/adapter_wasm` | `wasm32-unknown-unknown` | C-ABI JSON-RPC workbench exporting `wasm_prepare_in`, `wasm_exec_json`, `wasm_out_ptr`, and `wasm_prepare_plugin_out`, plus `JsBridgePluginHost` invoking JS-hosted `.wasm` plugins via `env.host_plugin_xform` |
| `crates/adapter_bridge` | Native (`std` + `tokio`) | Built-in loopback static web server (`http_static`), `midir` cross-platform hardware & `loopMIDI` / Unix virtual MITM port manager, live `pcap`/`pcapng` stdin/file streamer (`pcap_pipe`), `WasmiPluginHost` sandboxed plugin runner, and loopback-only Origin+Token authenticated WebSocket server |
| `web/` | React 19 + TS + Vite | Dual-view UI (**Protocol Learning** & **Console & Router**), WebMIDI multi-port dropdowns + Bridge MIDI port dropdowns, `localStorage` saved device library + `.midispec.toml` import/export, WebMIDI/BLE-MIDI/Bridge WS transports, and Vitest integration suite against compiled `adapter_wasm.wasm` |

## `adapter_bridge` CLI Reference

| Flag | Default / Env | Description |
| :--- | :--- | :--- |
| `--list-ports` | - | Print available OS MIDI input/output ports and exit |
| `--addr <HOST:PORT>` | `127.0.0.1:17440` (`ADAPTER_BRIDGE_ADDR`) | Loopback WebSocket bind address (non-loopback rejected) |
| `--token <SECRET>` | ephemeral (`ADAPTER_BRIDGE_TOKEN`) | Pairing token for WebSocket auth |
| `--origins <CSV>` | `http://127.0.0.1:5173,...` (`ADAPTER_BRIDGE_ORIGINS`) | Comma-separated allowed browser `Origin` headers |
| `--web-dir <DIR>` | auto (`./web` or `./web/dist`) | Directory to serve built Web Workbench static assets |
| `--web-port <PORT>` | `5173` | Loopback HTTP port for the built-in Web Workbench |
| `--no-web` | off | Disable the built-in static web server |
| `--hw-in <SUBSTR>` | none | Connect hardware MIDI input matching substring |
| `--hw-out <SUBSTR>` | none | Connect hardware MIDI output matching substring |
| `--host-in <SUBSTR>` | none | Connect virtual/loopMIDI host input (for Windows MITM) |
| `--host-out <SUBSTR>` | none | Connect virtual/loopMIDI host output (for Windows MITM) |
| `--virtual-mitm <PREFIX>` | none | Create Unix virtual MIDI ports with prefix (Linux/macOS only) |
| `--pcap-stdin` | off | Stream live `pcap` / `pcapng` USB-MIDI traffic from `stdin` |
| `--pcap-file <PATH>` | none | Replay a `.pcap` / `.pcapng` file into the live WebSocket stream |

## Declarative `.midispec.toml` v1 Example

```toml
schema_version = 1

[device]
id = "generic-amp-v1"
name = "Generic Amp Modeler"
identity_reply_mask = "F0 7E ?? 06 02 00 21 45 F7"
min_frame_interval_ms = 8

[envelopes.param_write]
prefix = "F0 00 21 45 12"
suffix = "F7"
payload_span = { start_from_head = 5, end_from_tail = 2 }
transforms = [
  { kind = "MsbBlockPack", data_bytes_per_block = 7, bit_order = "LsbFirst", msb_at_head = true }
]

[envelopes.param_write.integrity]
domain = "wire"
input_span = { start_from_head = 5, end_from_tail = 2 }
target_span = { start_from_head = 10, end_from_tail = 1 }
codec = "u7_be"
alg = { kind = "ModSum", modulus = 128, init = 0, twos_complement = true, out_mask = 127 }

[envelopes.patch_dump]
prefix = "F0 00 21 45 20"
suffix = "F7"
request_frame = "F0 00 21 45 11 00 F7"
payload_span = { start_from_head = 5, end_from_tail = 3 }
transforms = [
  { kind = "MsbBlockPack", data_bytes_per_block = 7, bit_order = "LsbFirst", msb_at_head = true }
]

[envelopes.patch_dump.integrity]
domain = "wire"
input_span = { start_from_head = 5, end_from_tail = 3 }
target_span = { start_from_head = 13, end_from_tail = 1 }
codec = "u7_be"
alg = { kind = "PolyCrc", width_bits = 14, in_bits_per_byte = 7, poly = 0x2757, init = 0, xor_out = 0, reflect = false }

[[parameters]]
id = "amp.drive"
label = "Amp Drive"
group = "Amp"
scale = { kind = "Linear", raw_min = 0, raw_max = 2047, phys_min = 0.0, phys_max = 10.0, unit = "" }

[parameters.binding]
kind = "sys_ex"
write_envelope = "param_write"
write_template_unpacked = "01 04 00 00"
write_lens = { bit_offset = 16, bit_width = 16, signed = false, endian = "Little" }
snapshot_envelope = "patch_dump"
snapshot_lens = { bit_offset = 13, bit_width = 11, signed = false, endian = "Little" }

[[parameters]]
id = "master.vol"
label = "Master Volume"
group = "Output"
scale = { kind = "Linear", raw_min = 0, raw_max = 127, phys_min = 0.0, phys_max = 100.0, unit = "%" }

[parameters.binding]
kind = "cc7"
ch = 0
cc = 7
```

## Development & Quality Gates (`coding-standard` v0.2.0)

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --target wasm32-unknown-unknown --release -p adapter_wasm
cp target/wasm32-unknown-unknown/release/adapter_wasm.wasm web/public/adapter_wasm.wasm
npm --prefix web exec biome -- ci --config-path ../biome.json src
npm --prefix web exec tsc -- -p ../tsconfig.json --noEmit
npm --prefix web exec tsc -- -p tsconfig.json --noEmit
npm --prefix web test
npm --prefix web run build
ast-grep scan --error
punct-converter --dry-run -r .
python3 /path/to/coding-standard/scripts/check.py --target .
```

## License

MIT
