# midi_adapter 使用说明

本工具用于**个人自用**的 MIDI / SysEx 设备协议学习, 声明式 `.midispec.toml` 配置生成, 以及任意控制器到任意硬件设备的实时路由控制.

- **在线零安装版 (PWA, 推荐日常使用)**: https://5angxr.github.io/midi-adapter/
- **本地桥接成品下载 (可选, 仅实时抓包 / DAW 虚拟端口需要)**: https://github.com/5angXR/midi-adapter/releases

---

## 1. 先选对模式 (90% 场景不需要 exe)

| 你要做什么 | 推荐模式 | 需要安装什么 |
| :--- | :--- | :--- |
| 用已学好的 `.midispec.toml` 控硬件 / 做跨设备路由 | **纯 Web (在线版或 PWA)** | 只需 Chrome / Edge, 无需 exe |
| 连接蓝牙 BLE-MIDI 硬件 | **纯 Web (在线版或 PWA)** | 只需 Chrome / Edge |
| 直接拧硬件旋钮学协议 (硬件主动上报 MIDI/SysEx) | **纯 Web (在线版或 PWA)** | 只需 Chrome / Edge |
| 用 Wireshark 录好 `.pcapng` 后离线分析学习 | **纯 Web (在线版或 PWA)** | 只需 Chrome / Edge + Wireshark |
| 边开官方上位机边**实时**看抓包流学协议 (Windows) | **可选 `adapter_bridge.exe`** | 下载 Release zip + USBPcap / loopMIDI |
| 把转译后的控制信号喂给本地 DAW 或后台常驻 | **可选 `adapter_bridge.exe`** | 下载 Release zip (+ Windows 需 loopMIDI) |

---

## 2. 纯 Web 快速上手 (日常控制与离线使用)

1. 用 **Chrome** 或 **Edge** 打开: https://5angxr.github.io/midi-adapter/
2. (可选, 强烈建议) 点击浏览器地址栏右侧的 **安装应用 (Install App)** 图标. 安装后会自动缓存 `adapter_wasm.wasm`, 以后断网也能像桌面软件一样双击启动.
3. 点击顶部 **WebMIDI** (允许浏览器访问 MIDI 与 SysEx 权限) 或 **BLE-MIDI**.
4. 在出现的 **WebMIDI Ports** 栏中绑定端口:
   - `Dev In`: 目标硬件的 MIDI 输入口 (接收硬件发回的状态/快照).
   - `Dev Out`: 目标硬件的 MIDI 输出口 (向硬件发送控制指令).
   - `Ctrl In` (可选): 外接物理控制器 (踏板 / 旋钮盒 / 键盘), 用于路由控制目标硬件.
   - 右侧两个下拉框分别选择 `Dev` 和 `Ctrl` 对应的设备 `.midispec.toml` 规格 ID.

---

## 3. 完整协议学习流程 (生成可复用的 `.midispec.toml`)

切换到顶部 **Protocol Learning** 标签页.

### 方式 A: 直接通过 WebMIDI 实时录制 (适合硬件拧旋钮会主动吐帧)

1. **录 3 秒静默基线 (过滤心跳)**
   - 双手离开硬件和上位机, 点击 **1. Record Quiet 3s**, 等待 3 秒自动结束.
   - 系统会记住硬件的周期心跳包 (包含带递增序列号的心跳), 后续自动过滤.
2. **录单个参数变化**
   - 点击 **2. Record Knob / Switch** 开始录制.
   - **旋钮/推子类**: 把目标旋钮从最小值匀速拧到最大值 (采到 5 帧以上最稳).
   - **开关/模式类**: 来回切换 2-4 次 (例如 关 -> 开 -> 关).
   - **全量快照类**: 保持某个参数在 A 状态触发一次快照 dump, 再切到 B 状态触发一次快照 dump.
   - 再次点击按钮停止录制, 下方实时十六进制监视器会显示最近收到的帧.
3. **自动分析协议**
   - 点击 **Analyze Capture**, 引擎会自动完成: 心跳过滤 -> 按前缀/长度聚类 -> 熵值/雪崩检测 -> 校验和求解 (`ModSum` / `BitXor` / GF(2) `PolyCrc`).
   - 在 Cluster 列表里点击你要学习的帧簇.
4. **参数位域求解并合并进草稿**
   - 填写:
     - `Device ID` / `Device Name`: 设备标识和显示名 (同一台设备学多个参数时保持不变).
     - `Param ID`: 建议用分组点分格式, 如 `amp.gain` / `delay.mix`.
     - `Label` / `Group`: 控制台显示名称与分组.
     - `Solver Mode`: 选择 `Knob Sweep` (单调扫描) / `Switch Toggle` (开关翻转) / `Snapshot XOR Diff` (快照差分).
   - 点击 **Add Learned Param to Draft**: 该参数会自动写入右侧 `.midispec.toml` 草稿; **同一台设备的后续参数会不断累积合并进同一份文件**, 不会覆盖之前学好的参数.
5. **50% 中点真机回放验证**
   - 每次合并完参数, 系统会自动生成一条 **50% 中点值** 测试帧 (自动重算校验和与 7-bit 打包).
   - 点击 **Replay 50% Midpoint**: 观察真机屏幕或旋钮是否立刻跳到 50% 位置. 如果对了, 说明协议与校验和 100% 准确!
6. **保存与导出**
   - 重复第 2-5 步把需要的参数全部学完.
   - 点击 **Save to Library** (存入浏览器 `localStorage` 本地库) 或 **Export .midispec.toml** (下载 TOML 文件备份或分享给另一台电脑).
   - 点击 **Load to Console** 立即跳到控制台测试滑块/开关.

### 方式 B: 抓取 Windows "官方上位机 <-> 硬件" 通信

很多硬件只有被官方上位机控制时才会发 SysEx, 此时可用以下任一方法:

#### 方法 B1: Wireshark 离线抓包 (最简单, 无需 exe)

1. 安装 Wireshark (安装时勾选附带的 **USBPcap**).
2. 打开 Wireshark, 选择连接你硬件的 `USBPcapX` 接口开始抓包.
3. 操作官方上位机 (先静置 3 秒, 再把某个旋钮从 0% 拉到 100%).
4. 停止抓包并保存为 `.pcapng` 文件.
5. 打开网页 **Protocol Learning** -> 点击 **Import .pcap / .pcapng** 选中刚保存的文件 -> 后续步骤与方式 A 第 3-6 步完全相同.

#### 方法 B2: `adapter_bridge.exe` 实时 USBPcap 流 (边调官方软件边实时看帧)

1. 确保系统已安装 USBPcap 内核驱动 (`winget install --id desowin.USBPcap`, 装完**需重启一次 Windows**).
2. 从 [Releases](https://github.com/5angXR/midi-adapter/releases) 下载 `midi-adapter-windows-x64.zip` 并解压.
3. 以管理员权限打开终端, 先检查可用接口或直接一键全监听:
   ```powershell
   # 可选: 检查 USBPcap 驱动和可用根集线器
   .\adapter_bridge.exe --usbpcap-list

   # 推荐: 自动监听所有 USB 根集线器 (无需手动填 \\.\USBPcap1, 也支持 --usbpcap 1)
   .\adapter_bridge.exe --usbpcap auto

   # 大固件升级建议同时落盘录成 JSONL (默认上限 64MB, 覆盖常规嵌入式固件全流程)
   .\adapter_bridge.exe --usbpcap auto --record fw-update.jsonl --record-max-mb 64
   ```
   - `adapter_bridge.exe` 会自动定位 `USBPcapCMD.exe` (支持 `USBPCAP_CMD`, `PATH`, `%ProgramFiles%`, 注册表) 并自动附加 `-A` 参数直连二进制流, 彻底绕开 PowerShell 5.1 管道编码问题.
   - 录完的 `fw-update.jsonl` 可在 **Protocol Learning** 页点 **Import .jsonl** 导入, 随后切到 **Transactions & FW** 页标注字段 (`Opcode` / `Address` / `SeqCtr` / `Payload`), 运行注册式学习器生成 `[[transactions]]` 规格并用 Dry-Run 字节核对 / 单步执行 / 带超时熔断的连续执行安全回放.
4. 终端会打印一条自动连接链接:
   ```text
   Open Web Workbench: http://127.0.0.1:5173/?bridge=127.0.0.1:17440&token=...
   ```
   用 Chrome/Edge 打开该链接即可自动连上桥接, 操作官方软件时网页会实时收到每一帧 USB-MIDI 数据.

#### 方法 B3: Windows `loopMIDI` 双端口 MITM (适合官方软件支持选 MIDI 口)

如果官方软件允许你手动选择 MIDI 端口:
1. 打开 Tobias Erichsen 的 `loopMIDI`, 创建两个虚拟口: `MA-ToApp` 和 `MA-FromApp`.
2. 先列出系统所有端口名:
   ```powershell
   .\adapter_bridge.exe --list-ports
   ```
3. 启动桥接转发 (端口名支持子串匹配):
   ```powershell
   .\adapter_bridge.exe --hw-in "MyDevice" --hw-out "MyDevice" --host-in "MA-FromApp" --host-out "MA-ToApp"
   ```
4. 在官方上位机里把 MIDI 输入设为 `MA-ToApp`, MIDI 输出设为 `MA-FromApp` (注意不要把两个口接反形成死循环).
5. 打开终端打印的 Web 链接即可实时监听与注入测试帧.

---

## 4. 日常控制与 Any-to-Any 跨设备路由

切换到顶部 **Console & Router** 标签页:

1. **加载与管理设备库**
   - 左侧 **Saved Device Library** 列出 `localStorage` 里保存的所有设备规格, 可一键加载或删除.
   - 支持点击 **Import .midispec.toml** 导入本地文件, 或在编辑器中微调 TOML 后点击 **Load TOML** / **Save to Library** / **Export .midispec.toml**.
2. **动态参数控制台**
   - 加载任意 `.midispec.toml` 后, 自动按 `group` 分组生成滑块 (`Linear` / `Log` / `Table`) 与开关/枚举控件 (`Enum`).
   - 拖拽滑块时, 底层 `CoalescingScheduler` 会按设备的 `min_frame_interval_ms` 自动合并高频抖动并节流下发, 防止老硬件缓冲区溢出.
   - 如果设备配置了快照请求帧 (`request_frame`), 点击卡片右上角 **Sync Snapshot** 可主动拉取硬件当前全量参数并同步界面.
3. **Any-to-Any 实时路由矩阵**
   - 场景示例: 用一台只会发普通 `CC7 #11` 的廉价 MIDI 表情踏板 (`foot-pedal-v1`), 实时控制另一台只认私有 SysEx + CRC14 的吉他效果器增益 (`generic-amp-v1.amp.drive`).
   - 在 **Routing Matrix** 中选好 `Source Dev / Param` -> `Target Dev / Param` (可选 `Invert` 反转方向), 点击 **Add Route** 立即生效; 不需要时点击对应行的 **Remove** 删除.
   - 路由时钟运行在独立 Web Worker (4ms), 切到其他标签页时也能保持稳定转发.

---

## 5. 常见问题排错 (FAQ)

- **Q: 浏览器点 WebMIDI 没反应或报错?**
  - 请使用 Chrome / Edge (Firefox/Safari 对 WebMIDI + SysEx 支持不完整).
  - 确保通过 `https://` (GitHub Pages) 或 `http://127.0.0.1` 访问, 不要直接双击本地 `file://.../index.html`.
  - 首次弹窗必须允许 **SysEx** 权限; 若误点拒绝, 点地址栏左侧锁图标重置站点权限后刷新.
- **Q: Windows 上 WebMIDI 打不开硬件端口, 或发数据硬件没反应?**
  - 经典 WinMM 驱动同一时间只允许一个程序占用端口. 请先彻底退出官方上位机和 DAW 再连 WebMIDI.
  - 如果必须和官方软件同时打开, 请使用上面的 **方法 B3 (`loopMIDI`)** 或 **方法 B2 (`USBPcap`)**.
- **Q: 怎么知道硬件挂在 `USBPcap1` 还是 `USBPcap2`?**
  - 打开 Wireshark 首页看接口列表, 每个 `USBPcapX` 右侧都会列出挂载在它下面的 USB 设备名称; 或直接运行 `USBPcapCMD.exe` 查看编号列表.
- **Q: 为什么学出来的校验和显示 `unsolved`?**
  - 确保抓到的动作帧至少有 4-6 帧以上且帧长一致.
  - 检查是否在动作期间混入了其他不相干的帧 (先做好 3 秒 Quiet Baseline 录制).
  - 若设备使用了非标准加密/混淆字节流, 可在 `.midispec.toml` 中通过 `StreamTransform::WasmHook { plugin_id }` 挂载自定义沙盒 `.wasm` 转换模块.
- **Q: 学好的配置换台电脑怎么迁移?**
  - 在网页里点 **Export .midispec.toml** 导出纯文本文件, 到新电脑打开在线版点 **Import .midispec.toml** -> **Save to Library** 即可, 零环境依赖.
