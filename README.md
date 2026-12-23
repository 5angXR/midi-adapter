# midi_adapter

A cross-platform universal MIDI/SysEx **protocol learning** workbench, declarative device adapter, and Any-to-Any real-time routing gateway built for personal self-use on a shared `#![no_std] + alloc` Rust core.

- **Online Web App (PWA, zero install)**: https://5angxr.github.io/midi-adapter/
- **Prebuilt Releases (optional local bridge)**: https://github.com/5angXR/midi-adapter/releases
- **Complete User Guide (Chinese / 中文实战使用说明)**: [docs/USAGE.md](docs/USAGE.md)

## Core Architectural Guarantees

1. **Zero Vendor Hardcoding**: No vendor names or device model enums exist in Rust core crates. All device protocol rules are represented via orthogonal mathematical operators and declarative `.midispec.toml` files that you learn, export, and reuse locally.
2. **Invertible 4-Layer Protocol VM**: A single `.midispec.toml` definition drives both encoding and decoding symmetrically (`LogicalFrame` / `SessionFsm` <-> `IntegrityAlgebra` <-> `StreamTransform` / `PluginHost` <-> non-destructive `BitLens` & `ScaleSpec`).
3. **Non-Destructive Bit-Level RMW**: Modifying partially learned patch dumps via `patch_dump_rmw` writes strictly into `[bit_offset .. bit_offset + bit_width]`, preserving 100% of surrounding bits before re-packing and recomputing checksums.
4. **95% Declarative IR + 5% Sandboxed `.wasm` Escape Hatch**: Pure TOML specs handle standard framing, checksums, and 7-bit stream packing; custom byte transforms plug in via `StreamTransform::WasmHook { plugin_id }` (`WasmiPluginHost` on native, `WebAssembly.Instance` host bridge in the browser).

## System Topology

```text
+-------------------------------------------------------------------------+
|        Web Workbench PWA (React 19 + TypeScript + Web Worker Clock)     |
|  [Protocol Learning]   |   [Adaptive Console]   |   [Routing Matrix]    |
+--------------------+----------------------------------+-----------------+
                     | Mode A: Pure Web (Default)       | Mode B: Optional Bridge
+--------------------v--------------------+ +-----------v-----------------+
|   adapter_wasm (wasm32-unknown-unknown) | | adapter_bridge (Optional)   |
| WebMIDI ({ sysex: true }) | BLE-MIDI    | | Built-in static Web UI      |
| Offline .pcap/.pcapng USB-MIDI import   | | midir HW / loopMIDI MITM    |
| PWA offline cache + localStorage specs  | | Dynamic USBPcap live stream |
+--------------------+--------------------+ +-----------+-----------------+
                     |                                  |
                     +----------------+-----------------+
                                      v
+-------------------------------------------------------------------------+
|             Shared Pure Rust Engine (#![no_std] + alloc)                |
| [adapter_core: Protocol VM] [adapter_infer: Learning] [adapter_router]  |
+-------------------------------------------------------------------------+
```

## Quickstart: Mode A - Pure Web / PWA (Zero Install, No `.exe` Needed)

For everyday use (applying learned `.midispec.toml` files to control hardware, Any-to-Any controller routing, BLE-MIDI, and offline Wireshark `.pcap`/`.pcapng` protocol learning), **you do not need `adapter_bridge.exe` or any local Rust/Node toolchain**:

1. **Auto-Deployed Web App (GitHub Pages)**: Push to `main` automatically runs [deploy-pages.yml](.github/workflows/deploy-pages.yml) and publishes the static Web Workbench (with `adapter_wasm.wasm` and offline Service Worker PWA support).
2. Open the deployed URL in Chrome or Edge (or click **Install App** in the address bar to use it offline like a desktop app).
3. Click **WebMIDI** or **BLE-MIDI**, select your Device In/Out and optional Controller In ports, and start controlling or learning immediately.
4. **Save, Export, and Reuse `.midispec.toml`**:
   - In **Protocol Learning**, capture a 3-second Quiet Baseline + knob sweep / switch toggle / snapshot pair, or drag in any offline Wireshark `.pcap` / `.pcapng` file.
   - Click **Add Learned Param to Draft** repeatedly to accumulate multiple parameters into one device `.midispec.toml`.
   - Click **Replay 50% Midpoint** to verify hardware response, then **Save to Library** (`localStorage`) or **Export .midispec.toml**.
   - In **Console & Router**, import any `.midispec.toml`, control parameters, click **Sync Snapshot**, and configure Any-to-Any routing rules (driven by a Web Worker 4ms clock to resist background tab throttling).

## Quickstart: Mode B - Optional Native Bridge (`adapter_bridge`)

You only need `adapter_bridge` when browser sandboxing cannot reach an OS-level resource:
- **Live learning while a vendor app holds a Windows MIDI port** (MITM via `loopMIDI` or live `USBPcap` root-hub capture);
- **Bridging to a local DAW** via virtual OS MIDI ports or running headless in the background.

### Option 1: Download Prebuilt Release (Zero Local Build Tools)

Tagging `v*` (or manually triggering [release.yml](.github/workflows/release.yml)) automatically builds self-contained bundles in GitHub Actions:
- `midi-adapter-windows-x64.zip`
- `midi-adapter-linux-x64.tar.gz`
- `midi-adapter-macos-arm64.tar.gz`

Extract the archive and run `adapter_bridge.exe` (or `./adapter_bridge`). It serves the bundled Web UI locally and prints an auto-connect URL:

```text
Open Web Workbench: http://127.0.0.1:5173/?bridge=127.0.0.1:17440&token=...
```

### Option 2: Useful `adapter_bridge` Commands

- **List connected OS MIDI ports**:
  ```powershell
  .\adapter_bridge.exe --list-ports
  ```
- **Direct hardware binding on startup**:
  ```powershell
  .\adapter_bridge.exe --hw-in "MySynth" --hw-out "MySynth"
  ```
- **Windows `loopMIDI` MITM pair** (point the vendor app at two `loopMIDI` virtual ports and bridge them to hardware):
  ```powershell
  .\adapter_bridge.exe --hw-in "MySynth" --hw-out "MySynth" --host-in "MA-FromApp" --host-out "MA-ToApp"
  ```
- **Live Windows `USBPcap` capture (dynamic auto-discovery, no hardcoded install path or hub path)**:
  `adapter_bridge.exe` automatically searches `USBPCAP_CMD`, `PATH`, `%ProgramFiles%`, `%ProgramFiles(x86)%`, `%LOCALAPPDATA%`, and the Windows Registry (`HKLM\SOFTWARE\USBPcap`), and `--usbpcap auto` captures all detected USB root hubs simultaneously (or use `--usbpcap 1` / `--usbpcap-list`):
  ```powershell
  .\adapter_bridge.exe --usbpcap auto
  ```
- **Pipe any external capture tool over stdin (`USBPcapCMD` / `dumpcap`)**:
  ```sh
  dumpcap -i usbmon1 -w - | ./adapter_bridge --pcap-stdin
  ```
- **Linux / macOS virtual OS MIDI ports**:
  ```sh
  ./adapter_bridge --virtual-mitm midi_adapter
  ```

### Option 3: Build a Local Bundle from Source

- **Windows**: `.\scripts\build-release.ps1` -> outputs `dist-bundle\`
- **Linux / macOS**: `./scripts/build-release.sh` -> outputs `dist-bundle/`

## Workspace Layout

| Crate / Dir | Target / Constraints | Responsibility |
| :--- | :--- | :--- |
| `crates/adapter_core` | `#![no_std]` + `alloc` | 4-layer invertible VM: `LogicalFrame` & `SessionFsm`, `ModSum`/`BitXor`/`PolyCrc` (`wire` & `unpacked` domains, `u7_be`/`u7_le`/`nibble_be`/`nibble_le`), strict `GroupSplit`/`MsbBlockPack`/`WasmHook` transforms, non-destructive `BitLens` & `ScaleSpec`, `#![no_std]` batch & `StreamingPcapReader` (`pcap`/`pcapng`, `USBPCAP`/`USB_LINUX_MMAPPED`), `.midispec.toml` v1 parser & executor |
| `crates/adapter_infer` | `#![no_std]` + `alloc` | 4-stage protocol learning engine: quiet-window heartbeat filter (including rolling 7-bit sequence counters) & frame clustering, Shannon entropy & avalanche profiler, `ModSum`/`BitXor` & exact GF(2) differential polynomial-GCD `PolyCrc` solver, guided switch toggle / 1..16-bit monotonic sweep / snapshot XOR diff solver, incremental multi-param `.midispec.toml` builder (`merge_learned_param`), and 50% midpoint replay |
| `crates/adapter_router` | `#![no_std]` + `alloc` | `CoalescingScheduler` (latest-wins in-place slot overwrite + per-device `min_frame_interval_ms` pacing + urgent queue), normalized capability graph, Any-to-Any `RouteRule` add/remove propagation, and `Program Change` auto-resync triggering `request_frame` |
| `crates/adapter_wasm` | `wasm32-unknown-unknown` | C-ABI JSON-RPC workbench exporting `wasm_prepare_in`, `wasm_exec_json`, `wasm_out_ptr`, and `wasm_prepare_plugin_out`, plus `JsBridgePluginHost` invoking JS-hosted `.wasm` plugins via `env.host_plugin_xform` |
| `crates/adapter_bridge` | Native (`std` + `tokio`) | Built-in loopback static web server (`http_static`), `midir` cross-platform hardware & `loopMIDI` / Unix virtual MITM port manager, dynamic `USBPcapCMD` discovery & live `pcap`/`pcapng` streamer (`pcap_pipe`), `WasmiPluginHost` sandboxed plugin runner, and loopback-only Origin+Token authenticated WebSocket server |
| `web/` | React 19 + TS + Vite PWA | Offline-capable PWA (**Protocol Learning** & **Console & Router**), Web Worker 4ms routing clock, WebMIDI multi-port dropdowns + Bridge MIDI port dropdowns, `localStorage` saved device library + `.midispec.toml` import/export, WebMIDI/BLE-MIDI/Bridge WS transports, and Vitest integration suite against compiled `adapter_wasm.wasm` |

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
| `--usbpcap-list` | - | Print detected `USBPcap` root-hub interfaces and exit |
| `--usbpcap [TARGET]` | none | Auto-locate `USBPcapCMD` and stream all hubs (`auto`), a hub number (`1`), or full path |
| `--record <PATH>` | none | Record all bidirectional MIDI/SysEx traffic to a bounded JSONL file |
| `--record-max-mb <MB>` | `64` | Maximum size in MiB for `--record` capture output |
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
npm --prefix web exec biome -- ci --config-path biome.json web/src
npm --prefix web exec tsc -- -p tsconfig.json --noEmit
npm --prefix web exec tsc -- -p web/tsconfig.json --noEmit
npm --prefix web test
npm --prefix web run build
ast-grep scan --error
punct-converter --dry-run -r .
python3 /path/to/coding-standard/scripts/check.py --target .
```

## License

MIT
