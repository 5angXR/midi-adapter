#!/usr/bin/env bash
set -euo pipefail

echo "[setup-dev] Checking Rust toolchain and wasm32 target..."
rustup target add wasm32-unknown-unknown
rustup component add rustfmt clippy

if ! command -v punct-converter >/dev/null 2>&1; then
  echo "[setup-dev] Installing punct-converter..."
  cargo install punct-converter --locked
fi

if ! command -v ast-grep >/dev/null 2>&1; then
  echo "[setup-dev] Warning: ast-grep not found in PATH."
  echo "  Install with: cargo install ast-grep --locked (or brew/npm/system package)."
fi

echo "[setup-dev] Installing web dependencies..."
npm --prefix web ci

echo "[setup-dev] Building adapter_wasm.wasm for local dev and vitest..."
cargo build -p adapter_wasm --target wasm32-unknown-unknown --release
mkdir -p web/public
cp target/wasm32-unknown-unknown/release/adapter_wasm.wasm web/public/adapter_wasm.wasm

echo "[setup-dev] Done. Run checks listed in CONTRIBUTING.md before opening a PR."
