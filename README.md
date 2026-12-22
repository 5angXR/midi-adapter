# midi_adapter

A cross-platform universal MIDI/SysEx protocol reverse-engineering workbench, declarative device adapter, and Any-to-Any real-time routing gateway built on a shared `#![no_std] + alloc` Rust core.

## Core Architectural Guarantees

1. **Zero Vendor Hardcoding**: No vendor names or device model enums exist in Rust core crates. All proprietary protocol traits are expressed via orthogonal mathematical operators and declarative `.midispec.toml` files.
2. **Invertible 4-Layer Protocol VM**: A single protocol definition drives both encoding and decoding symmetrically (`LogicalFrame` / `SessionFsm` <-> `IntegrityAlgebra` <-> `StreamTransform` / `PluginHost` <-> non-destructive `BitLens` & `ScaleSpec`).
3. **Non-Destructive Bit-Level RMW**: Modifying partially reverse-engineered patch dumps via `patch_dump_rmw` writes strictly into `[bit_offset .. bit_offset + bit_width]`, preserving 100% of surrounding unknown bits before re-packing and recomputing checksums.
4. **95% Declarative IR + 5% Sandboxed `.wasm` Escape Hatch**: Pure TOML specs handle standard framing, checksums, and 7-bit stream packing; custom encryption or compression plugs in via `StreamTransform::WasmHook { plugin_id }` (`WasmiPluginHost` on native, `WebAssembly.Instance` host bridge in the browser).

## System Topology

```text
+-------------------------------------------------------------------------+
|               Web Workbench (React 19 + TypeScript + Vite)              |
|    [APRE Reverse Workbench]  |  [Adaptive Console]  |  [Routing Matrix] |
+--------------------+----------------------------------+-----------------+
                     | Mode A: Pure Browser Direct      | Mode B: Local MITM (WS)
+--------------------v--------------------+ +-----------v-----------------+
|   adapter_wasm (wasm32-unknown-unknown) | | adapter_bridge (Native)     |
| WebMIDI ({ sysex: true }) | BLE-MIDI    | | midir MITM | wasmi plugins  |
| Offline .pcap/.pcapng USB-MIDI import   | | 127.0.0.1 WS (Origin+Token) |
+--------------------+--------------------+ +-----------+-----------------+
                     |                                  |
                     +----------------+-----------------+
                                      v
+-------------------------------------------------------------------------+
|             Shared Pure Rust Engine (#![no_std] + alloc)                |
|  [adapter_core: Protocol VM] [adapter_infer: APRE] [adapter_router]     |
+-------------------------------------------------------------------------+
```

- **Mode A (Pure Browser Direct)**: Zero backend installation. Loads `adapter_wasm.wasm` directly in the browser to drive WebMIDI (`{ sysex: true }`), WebBluetooth (BLE-MIDI), and offline `.pcap` / `.pcapng` USB-MIDI reverse engineering.
- **Mode B (Local MITM & Sniffing Daemon)**: `adapter_bridge` strictly binds to `127.0.0.1`, enforces an `Origin` allowlist (`403 Forbidden`) and constant-time pairing token validation (`401 Unauthorized`), carries control commands over typed JSON text frames, and streams bidirectional MIDI traffic over 10-byte-header binary WebSocket frames (`[dir: u8, cable: u8, ts_us_be: u64, ...midi]`).

## Workspace Layout

| Crate / Dir | Target / Constraints | Responsibility |
| :--- | :--- | :--- |
| `crates/adapter_core` | `#![no_std]` + `alloc` | 4-layer invertible VM: `LogicalFrame` & `SessionFsm`, `ModSum`/`BitXor`/`PolyCrc` (`wire` & `unpacked` domains, `u7_be`/`u7_le`/`nibble_be`/`nibble_le`), strict `GroupSplit`/`MsbBlockPack`/`WasmHook` transforms, non-destructive `BitLens` & `ScaleSpec`, `#![no_std]` `pcap`/`pcapng` USB-MIDI (`USBPCAP` / `USB_LINUX_MMAPPED`) reassembler, `.midispec.toml` v1 parser & executor |
| `crates/adapter_infer` | `#![no_std]` + `alloc` | 4-stage APRE engine: quiet-window heartbeat filter (including rolling 7-bit sequence counters) & frame clustering, Shannon entropy & avalanche profiler, `ModSum`/`BitXor` & exact GF(2) differential polynomial-GCD `PolyCrc` solver (canonicalized to `init = 0, xor_out = K`), guided switch toggle / 1..16-bit monotonic sweep / snapshot XOR diff solver, `.midispec.toml` synthesis & 50% midpoint replay |
| `crates/adapter_router` | `#![no_std]` + `alloc` | `CoalescingScheduler` (latest-wins in-place slot overwrite + per-device `min_frame_interval_ms` pacing + urgent queue), normalized capability graph, Any-to-Any `RouteRule` propagation, and `Program Change` auto-resync triggering `request_frame` |
| `crates/adapter_wasm` | `wasm32-unknown-unknown` | C-ABI JSON-RPC workbench exporting `wasm_prepare_in`, `wasm_exec_json`, `wasm_out_ptr`, and `wasm_prepare_plugin_out`, plus `JsBridgePluginHost` invoking JS-hosted `.wasm` plugins via `env.host_plugin_xform` |
| `crates/adapter_bridge` | Native (`std` + `tokio`) | `midir` virtual MITM port proxy (`LoopbackMitmBackend` for E2E tests), `WasmiPluginHost` sandboxed plugin runner, and loopback-only Origin+Token authenticated WebSocket server |
| `web/` | React 19 + TS + Vite | Dual-view UI (APRE Reverse Workbench & Adaptive Parameter Console/Router), strict TypeScript + Biome, WebMIDI/BLE-MIDI/Bridge WS transports, and Vitest integration suite against compiled `adapter_wasm.wasm` |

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

## Build, Run, and Test

### Rust Workspace & WASM Binary

```sh
# Run all unit, 10k proptest, 32-trial blind reverse benchmark, router, bridge E2E, and WASM tests
cargo test --workspace

# Build release WASM artifact for the web workbench
cargo build --target wasm32-unknown-unknown --release -p adapter_wasm
cp target/wasm32-unknown-unknown/release/adapter_wasm.wasm web/public/adapter_wasm.wasm

# Start the local MITM WebSocket daemon (defaults to 127.0.0.1:17440 with ephemeral token)
cargo run -p adapter_bridge
```

Optional environment variables for `adapter_bridge`:
- `ADAPTER_BRIDGE_ADDR`: loopback bind address (default `127.0.0.1:17440`; non-loopback addresses are rejected)
- `ADAPTER_BRIDGE_TOKEN`: pairing token (generated ephemerally if unset)
- `ADAPTER_BRIDGE_ORIGINS`: comma-separated allowed `Origin` headers (default `http://127.0.0.1:5173,http://localhost:5173`)

### Web Workbench (`web/`)

```sh
npm --prefix web install
npm --prefix web run dev     # Vite dev server on http://127.0.0.1:5173
npm --prefix web test        # Vitest integration suite against real adapter_wasm.wasm
npm --prefix web run build   # Production bundle in web/dist/
```

## Quality Gates (`coding-standard` v0.2.0)

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
npm --prefix web exec biome -- ci --config-path ../biome.json src
npm --prefix web exec tsc -- -p ../tsconfig.json --noEmit
npm --prefix web exec tsc -- -p tsconfig.json --noEmit
ast-grep scan --error
punct-converter --dry-run -r .
python3 /path/to/coding-standard/scripts/check.py --target .
```

## License

MIT
