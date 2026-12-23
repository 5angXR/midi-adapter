#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
Push-Location $RootDir

try {
    Write-Host "[1/4] Building adapter_wasm (wasm32-unknown-unknown)..."
    rustup target add wasm32-unknown-unknown | Out-Null
    cargo build --target wasm32-unknown-unknown --release -p adapter_wasm
    $WasmSrc = Join-Path $RootDir "target\wasm32-unknown-unknown\release\adapter_wasm.wasm"
    $WasmDst = Join-Path $RootDir "web\public\adapter_wasm.wasm"
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $WasmDst) | Out-Null
    Copy-Item -Force $WasmSrc $WasmDst

    Write-Host "[2/4] Building Web Workbench static bundle..."
    Push-Location (Join-Path $RootDir "web")
    try {
        if (-not (Test-Path "node_modules")) {
            npm ci
        }
        npm run build
    } finally {
        Pop-Location
    }

    Write-Host "[3/4] Building native adapter_bridge.exe..."
    cargo build --release -p adapter_bridge

    Write-Host "[4/4] Assembling self-contained dist-bundle/..."
    $BundleDir = Join-Path $RootDir "dist-bundle"
    if (Test-Path $BundleDir) {
        Remove-Item -Recurse -Force $BundleDir
    }
    New-Item -ItemType Directory -Force -Path (Join-Path $BundleDir "web") | Out-Null
    Copy-Item -Force (Join-Path $RootDir "target\release\adapter_bridge.exe") (Join-Path $BundleDir "adapter_bridge.exe")
    Copy-Item -Recurse -Force (Join-Path $RootDir "web\dist\*") (Join-Path $BundleDir "web\")

    Write-Host ""
    Write-Host "Build complete! Launch out of the box with:"
    Write-Host "  .\dist-bundle\adapter_bridge.exe"
    Write-Host ""
    Write-Host "Or list connected Windows MIDI ports first:"
    Write-Host "  .\dist-bundle\adapter_bridge.exe --list-ports"
    Write-Host ""
    Write-Host "Or pipe live USBPcap traffic while running the workbench:"
    Write-Host "  & 'C:\Program Files\USBPcap\USBPcapCMD.exe' -d \\.\USBPcap1 -o - | .\dist-bundle\adapter_bridge.exe --pcap-stdin"
} finally {
    Pop-Location
}
