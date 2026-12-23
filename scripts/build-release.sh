#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "[1/4] Building adapter_wasm (wasm32-unknown-unknown)..."
rustup target add wasm32-unknown-unknown >/dev/null
cargo build --target wasm32-unknown-unknown --release -p adapter_wasm
mkdir -p web/public
cp target/wasm32-unknown-unknown/release/adapter_wasm.wasm web/public/adapter_wasm.wasm

echo "[2/4] Building Web Workbench static bundle..."
if [ ! -d web/node_modules ]; then
  npm --prefix web ci
fi
npm --prefix web run build

echo "[3/4] Building native adapter_bridge..."
cargo build --release -p adapter_bridge

echo "[4/4] Assembling self-contained dist-bundle/..."
rm -rf dist-bundle
mkdir -p dist-bundle/web
cp target/release/adapter_bridge dist-bundle/adapter_bridge
cp -R web/dist/. dist-bundle/web/

echo ""
echo "Build complete! Launch out of the box with:"
echo "  ./dist-bundle/adapter_bridge"
echo ""
echo "Or list system MIDI ports first:"
echo "  ./dist-bundle/adapter_bridge --list-ports"
