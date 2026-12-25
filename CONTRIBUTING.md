# Contributing to midi-adapter

欢迎协作! 本仓库是 Rust + WebAssembly + TypeScript (React/Vite) 混合工程, 并接入了 `coding-standard` (v0.2.0) 强门禁. 首次 `git clone` 后请按以下步骤初始化, 5 分钟即可跑通全套本地检查.

## 1. 环境准备

- **Rust**: stable toolchain (`rustup`), 并安装 WASM 目标:
  ```bash
  rustup target add wasm32-unknown-unknown
  rustup component add rustfmt clippy
  ```
- **Linux 系统依赖** (`midir` / ALSA):
  ```bash
  sudo apt-get update && sudo apt-get install -y libasound2-dev pkg-config
  ```
- **Node.js**: Node 22+
- **规范检查工具** (与 CI 完全一致):
  - `cargo install punct-converter --locked`
  - 安装 `ast-grep` (`cargo install ast-grep --locked` 或系统包管理器)

Linux / macOS 可直接运行一键脚本完成依赖安装与初始 WASM 构建:

```bash
./scripts/setup-dev.sh
```

> **为什么必须先编 `adapter_wasm.wasm`?**
> `web/public/*.wasm` 被 `.gitignore` 忽略 (由 CI 实时编译). 本地运行 `npm --prefix web test` 前, 必须先生成 `web/public/adapter_wasm.wasm`.

## 2. 分支与提交流程

- `main` 分支受保护: 禁止直推, 所有改动走分支 + PR (`Squash and merge`), 合并后自动删除远端分支.
- 分支命名: `feat/<module>-<short-desc>`, `fix/<module>-<short-desc>`, `docs/<short-desc>`.
- 提交前建议阅读 [REVIEW.md](REVIEW.md); 跨 Rust/TS 协议改动先对齐 schema 再实现.
- **不要在普通 PR 中修改版本号** (`Cargo.toml`, `web/src/App.tsx`, `web/public/sw.js`) 或推送 `v*` tag; 发版由仓库管理员统一执行.
- **严禁提交真实抓包与固件** (`*.jsonl`, `*.pcap*`, `*.bin`, `*.hex`, `*.syx`), 回归测试请使用合成数据.

## 3. Pre-PR 本地全量自检命令

提 PR 前请确保以下命令全部通过 (与 `.github/workflows/ci.yml` 对齐):

```bash
# 1. Rust 格式, Lint 与全部测试
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 2. 编译 WASM 并同步到 web/public/
cargo build -p adapter_wasm --target wasm32-unknown-unknown --release
cp target/wasm32-unknown-unknown/release/adapter_wasm.wasm web/public/adapter_wasm.wasm

# 3. 前端格式, 严格类型, 测试与构建
npm --prefix web exec biome -- ci --config-path biome.json web/src
npm --prefix web exec tsc -- -p tsconfig.json --noEmit
npm --prefix web exec tsc -- -p web/tsconfig.json --noEmit
npm --prefix web test
npm --prefix web run build

# 4. Coding Standard 检查 (AST 命名与中文半角标点)
ast-grep scan --error
punct-converter --dry-run -r .
```
