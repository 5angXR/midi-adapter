# Code Review Guide

本仓库采用"确定性检查交机器, 人工聚焦高风险与协议正确性"的审查原则. 本文件同时面向人工审阅者与 AI 编程助手; 审阅 PR 时一律以 `main` 分支上的本文件为准.

## 1. Plan First

- 涉及协议边界 (`adapter_core` / `adapter_wasm` / `web/src/types/protocol.ts`), 新增推断算法或跨模块重构时, 先用 5-10 行文字在 Issue 或聊天中对齐方案与数据结构, 再开始写代码.
- 单个 PR 只解决一个清晰目标, 避免顺手混入无关重构.

## 2. Hard Red Lines (Blocking)

以下任一问题直接打回:

1. **泄露真实抓包或固件**: 严禁提交真实设备抓包 (`*.jsonl`, `*.pcap`, `*.pcapng`), 固件镜像 (`*.bin`, `*.hex`, `*.syx`) 或含设备敏感信息的日志. 回归测试必须使用合成数据.
2. **协议契约失步**: 修改 Rust 序列化 DTO 或 `adapter_wasm` JSON 协议时, 必须同步更新 `web/src/types/protocol.ts`, 重编 `web/public/adapter_wasm.wasm`, 并通过 `npm --prefix web test`.
3. **静默吞错或绕过安全边界**: 禁止静默忽略错误, 禁止绕过 `adapter_bridge` 的 loopback / Origin / token 校验, 禁止在 `Cargo.toml` 解除 `unsafe_code = "forbid"`.
4. **PR 中混入版本号改动**: `Cargo.toml`, `web/src/App.tsx` (`APP_VER`), `web/public/sw.js` (`CACHE_NAME`) 仅在发版提交统一升级, 普通功能/修复 PR 不要改动.
5. **削弱门禁规则**: 不得在功能 PR 中放宽 `.coding-standard.toml`, `.github/workflows/`, `ast-grep` 或 `clippy` 规则.

## 3. Risk-Tiered Attention

- **High Risk (必须逐行深审)**:
  - `crates/adapter_core/`: 字节编解码, 位域 RMW, 校验代数, 事务回放状态机
  - `crates/adapter_bridge/`: 本地端口绑定, WebSocket 鉴权, USBPcap 子进程与文件录制
  - `.github/` & `scripts/`: CI, Pages 部署与 Release 自动化
- **Medium Risk (重点看算法泛化与边界测试)**:
  - `crates/adapter_infer/`: 禁止针对单一设备写死魔数或特征字节, 必须可泛化并附合成单测
  - `web/src/engine/` & `web/src/transport/`: WASM 通信, WebMIDI / BLE-MIDI / Bridge WS 状态同步
- **Low Risk (信任 CI 门禁, 快速确认交互逻辑)**:
  - 格式, 命名缩写, 中文半角标点, TypeScript 严格类型全部由 CI 自动兜底, 人工无需纠结排版细节.
