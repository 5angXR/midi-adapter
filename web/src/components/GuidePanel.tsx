import type { ReactElement } from "react";

import { ActionBtn } from "./FormPrimitives";

export function GuidePanel(props: {
  onGoCapture: () => void;
  onGoLearn: () => void;
  onGoConsole: () => void;
}): ReactElement {
  return (
    <section className="panel-grid">
      <div className="card">
        <div className="card-head">
          <h2>快速上手指引 (3 步完成协议学习与复用)</h2>
          <div className="row-gap">
            <ActionBtn
              className="btn btn-primary"
              label="开始第 1 步: 抓包与过滤"
              title="跳转到抓包与过滤页面"
              onClick={props.onGoCapture}
            />
            <ActionBtn
              className="btn btn-secondary"
              label="第 2 步: 协议学习"
              title="跳转到协议学习页面"
              onClick={props.onGoLearn}
            />
            <ActionBtn
              className="btn btn-secondary"
              label="第 3 步: 控制与回放"
              title="跳转到控制与回放页面"
              onClick={props.onGoConsole}
            />
          </div>
        </div>

        <div className="guide-grid top-gap">
          <div className="guide-step">
            <h3>第 1 步: 抓包与设备过滤</h3>
            <p className="muted">
              <strong>想偷听官方上位机:</strong> 运行 <code>adapter_bridge.exe</code>{" "}
              打开自动连接地址, 在 [1. 抓包与过滤] 里从下拉框选择<strong>目标 USB 设备</strong>{" "}
              (驱动级仅抓该设备, 不会混入其他外设), 点 <strong>[开始 USB 抓包并录制]</strong> 即可.
              切记此时不要绑定桥接 MIDI 端口以免抢占独占口.
            </p>
            <p className="muted top-gap">
              <strong>只用网页:</strong> 可直接点 <strong>WebMIDI</strong> 连硬件, 或导入 Wireshark{" "}
              <code>.pcapng</code> / <code>.jsonl</code>. 下方过滤器支持按设备源, 方向, 消息类型和
              SysEx 协议头精准筛选, 并默认屏蔽 <code>F8/FE</code> 心跳噪音.
            </p>
          </div>

          <div className="guide-step">
            <h3>第 2 步: 协议学习 (双模式)</h3>
            <p className="muted">
              <strong>模式 A (固件升级 / 多步事务):</strong> 点击字节方块框选起止列, 用不同颜色标注{" "}
              <code>指令码 Opcode</code> / <code>地址 Address</code> / <code>包序号 SeqCtr</code> /{" "}
              <code>数据载荷 Payload</code>, 再点 [运行注册式学习器], 自动识别握手问答和分块流.
            </p>
            <p className="muted top-gap">
              <strong>模式 B (旋钮 / 开关参数):</strong> 聚类分析并自动解出校验和 (支持无校验和),
              求解参数位域后不断累积合并到同一份 <code>.midispec.toml</code>.
            </p>
          </div>

          <div className="guide-step">
            <h3>第 3 步: 控制与安全回放</h3>
            <p className="muted">
              先关闭官方软件, 在顶栏 <strong>[连接设置]</strong> 里选上 WebMIDI 或桥接 MIDI 端口.
            </p>
            <p className="muted top-gap">
              固件/事务回放请严格按三阶防护执行: <strong>1. 离线模拟核对 (Dry-Run)</strong> -&gt;{" "}
              <strong>2. 单步安全执行</strong> -&gt;{" "}
              <strong>3. 连续自动执行 (ACK 超时/错序立即熔断)</strong>.
            </p>
          </div>
        </div>
      </div>

      <div className="card">
        <h3>常用命令行速查 (可选, 仅 Windows 旁路抓包需要)</h3>
        <div className="hex-log top-gap">
          <div className="hex-line"># 查看版本号: adapter_bridge.exe --version</div>
          <div className="hex-line">
            # 直接启动 (在网页下拉框选择 USB 设备抓包): adapter_bridge.exe
          </div>
          <div className="hex-line">
            # 列出所有 USBPcap 集线器与设备地址: adapter_bridge.exe --usbpcap-list
          </div>
          <div className="hex-line">
            # 命令行直接按单设备抓包并落盘: adapter_bridge.exe --usbpcap 1 --usbpcap-dev 3 --record
            fw.jsonl
          </div>
        </div>
      </div>
    </section>
  );
}
