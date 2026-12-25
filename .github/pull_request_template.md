## Summary

- What changed and why:
- Related issue / agreed plan (for non-trivial changes):

## Scope

- [ ] `crates/adapter_core`
- [ ] `crates/adapter_infer`
- [ ] `crates/adapter_router` / `crates/adapter_wasm`
- [ ] `crates/adapter_bridge`
- [ ] `web/`
- [ ] Docs / Tooling

## Pre-PR Checklist

- [ ] Local checks passed (`cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test --workspace`, `biome`, `tsc`, `vitest`, `punct-converter`, `ast-grep`)
- [ ] If Rust DTOs or WASM commands changed: synced `web/src/types/protocol.ts` and rebuilt `web/public/adapter_wasm.wasm` before running `vitest`
- [ ] No version bump included (`Cargo.toml`, `web/src/App.tsx`, `web/public/sw.js` are bumped only in release commits)
- [ ] No real device captures, dumps, or firmware binaries committed (`*.jsonl`, `*.pcap*`, `*.bin`, `*.syx`)
- [ ] Synthetic unit / regression tests added for critical protocol or inference logic
