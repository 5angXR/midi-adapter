import type { ReactElement } from "react";
import { useMemo, useState } from "react";

import type { WasmClient } from "../engine/wasmClient";
import type {
  CapturedLogEntry,
  CaptureFilterCfg,
  MidiPortListDto,
  RecordModeWire,
  UsbpcapStateDto,
} from "../types/protocol";
import {
  formatCaptureJsonChunks,
  formatCaptureJsonlChunks,
  formatCaptureTxtChunks,
  parseCaptureImportText,
} from "../utils/captureFormat";
import {
  arrLen,
  bytesToHex,
  downloadTextChunks,
  errToText,
  readFileAsBytes,
  readFileAsText,
} from "../utils/platform";
import {
  ActionBtn,
  CheckToggle,
  FieldBox,
  FilePickBtn,
  SelectInput,
  TextInput,
} from "./FormPrimitives";

function collectSources(entries: readonly CapturedLogEntry[]): readonly {
  label: string;
  cnt: number;
}[] {
  const cntMap = new Map<string, number>();
  for (const entry of entries) {
    const prev = cntMap.get(entry.src_label) ?? 0;
    cntMap.set(entry.src_label, prev + 1);
  }
  return Array.from(cntMap.entries()).map(([label, cnt]) => ({ label, cnt }));
}

function collectSysexPrefixes(entries: readonly CapturedLogEntry[]): readonly {
  prefix: string;
  cnt: number;
}[] {
  const cntMap = new Map<string, number>();
  for (const entry of entries) {
    if (entry.bytes[0] === 0xf0 && arrLen(entry.bytes) >= 3) {
      const head = bytesToHex(new Uint8Array(entry.bytes.slice(0, 3)));
      const prev = cntMap.get(head) ?? 0;
      cntMap.set(head, prev + 1);
    }
  }
  return Array.from(cntMap.entries())
    .map(([prefix, cnt]) => ({ prefix, cnt }))
    .sort((a, b) => b.cnt - a.cnt)
    .slice(0, 8);
}

export function CapturePanel(props: {
  wasm: WasmClient;
  bridgeConnected: boolean;
  bridgePorts: MidiPortListDto | null;
  usbpcapState: UsbpcapStateDto | null;
  captureLog: readonly CapturedLogEntry[];
  filteredLog: readonly CapturedLogEntry[];
  maxCaptureFrames: number;
  onMaxCaptureFramesChange: (nextCap: number) => void;
  capturePhase: "idle" | "quiet" | "action";
  filterCfg: CaptureFilterCfg;
  onFilterChange: (next: CaptureFilterCfg) => void;
  onStartQuiet: () => void;
  onToggleAction: () => void;
  onClearCapture: () => void;
  onImportLog: (entries: readonly CapturedLogEntry[], note: string) => void;
  onConnectWebMidi: () => void;
  onConnectBleMidi: () => void;
  onDisconnectBridgePorts: () => void;
  onRefreshUsbpcap: () => void;
  onStartUsbpcap: (args: {
    hub: string;
    devAddr: number | null;
    recordPath: string | null;
    ignoreRealtime: boolean;
    recordMode: RecordModeWire;
    recordMaxMb: number;
  }) => void;
  onStopUsbpcap: () => void;
  onReplayWire: (bytes: Uint8Array) => void;
  onGoLearnTx: () => void;
  onGoLearnParam: () => void;
}): ReactElement {
  const [targetChoice, setTargetChoice] = useState<string>("auto");
  const [saveDisk, setSaveDisk] = useState<boolean>(true);
  const [recFile, setRecFile] = useState<string>("fw-capture.jsonl");
  const [recMode, setRecMode] = useState<RecordModeWire>("auto_roll");
  const [recMaxMbStr, setRecMaxMbStr] = useState<string>("512");
  const [logPage, setLogPage] = useState<number>(0);
  const [statusNote, setStatusNote] = useState<string>(
    "请先选择抓包方式: 偷听官方软件选 USB 旁路抓包, 直接连硬件选 WebMIDI, 或直接导入 .pcapng / .jsonl.",
  );

  const sources = useMemo(() => collectSources(props.captureLog), [props.captureLog]);
  const sysexPrefixes = useMemo(() => collectSysexPrefixes(props.captureLog), [props.captureLog]);
  const bridgePortsActive =
    props.bridgePorts !== null &&
    props.bridgePorts.active_desc !== "unconnected" &&
    props.bridgePorts.active_desc !== "disconnected";
  const usbCapturing = props.usbpcapState !== null && props.usbpcapState.active_desc !== "idle";

  const targetOpts = [
    {
      val: "auto",
      label:
        "持续跟踪全部 USB 集线器 (推荐: 支持下位机重启切固件升级模式 / USB 地址变化, 自动过滤键鼠)",
    },
    ...(props.usbpcapState?.devs ?? []).map((dev) => ({
      val: `dev:${dev.hub}|${dev.dev_addr}`,
      label: `[驱动级仅锁此地址] ${dev.hub} #${dev.dev_addr} - ${dev.label}`,
    })),
    ...(props.usbpcapState?.hubs ?? []).map((hub) => ({
      val: `hub:${hub.path}`,
      label: `仅此 USB 集线器: ${hub.path}`,
    })),
  ];

  const handleStartUsb = (): void => {
    let hub = "auto";
    let devAddr: number | null = null;
    if (targetChoice.startsWith("dev:")) {
      const body = targetChoice.slice(4);
      const sep = body.indexOf("|");
      if (sep > 0) {
        hub = body.slice(0, sep);
        const parsed = parseInt(body.slice(sep + 1), 10);
        if (parsed >= 0) {
          devAddr = parsed;
        }
      }
    } else if (targetChoice.startsWith("hub:")) {
      hub = targetChoice.slice(4);
    }
    props.onStartUsbpcap({
      hub,
      devAddr,
      recordPath: saveDisk && recFile.trim() !== "" ? recFile.trim() : null,
      ignoreRealtime: props.filterCfg.hide_realtime,
      recordMode: recMode,
      recordMaxMb: Math.max(0, parseInt(recMaxMbStr, 10) || 0),
    });
    setStatusNote(
      devAddr !== null
        ? `已启动 USB 驱动级单设备抓包 (${hub} #${devAddr}), 并自动开启录制.`
        : "已启动 USB 旁路抓包并自动开启录制. 现在打开官方软件操作即可.",
    );
  };

  const handlePcapUpload = async (file: File): Promise<void> => {
    try {
      const raw = await readFileAsBytes(file);
      const parsed = props.wasm.parsePcap(raw);
      if (parsed.status === "pcap_parsed") {
        const entries: CapturedLogEntry[] = parsed.evts.map((evt, idx) => ({
          seq: idx + 1,
          ts_ms: Math.floor(evt.ts_us / 1000),
          bus: evt.bus,
          dev_addr: evt.dev_addr,
          src_label: evt.dev_addr > 0 ? `USB ${evt.bus}:${evt.dev_addr}` : "PCAP",
          dir: evt.dir === "host_to_dev" ? "Host -> Dev" : "Dev -> Host",
          phase: "action",
          bytes: evt.bytes,
        }));
        props.onImportLog(entries, `已从 ${file.name} 导入 ${arrLen(entries)} 帧 MIDI.`);
        setLogPage(0);
        setStatusNote(`已从 ${file.name} 导入 ${arrLen(entries)} 帧 (${parsed.format}).`);
      } else if (parsed.status === "err") {
        setStatusNote(`解析抓包失败: ${parsed.detail}`);
      }
    } catch (err) {
      setStatusNote(`读取文件失败: ${errToText(err)}`);
    }
  };

  const handleJsonlUpload = async (file: File): Promise<void> => {
    try {
      const text = await readFileAsText(file);
      const entries = parseCaptureImportText(text);
      props.onImportLog(entries, `已从 ${file.name} 导入 ${arrLen(entries)} 帧.`);
      setLogPage(0);
      setStatusNote(`已从 ${file.name} 导入 ${arrLen(entries)} 帧.`);
    } catch (err) {
      setStatusNote(`抓包文件导入失败: ${errToText(err)}`);
    }
  };

  const pageSize = 100;
  const totalPages = Math.max(1, Math.ceil(arrLen(props.filteredLog) / pageSize));
  const safePage = Math.min(logPage, totalPages - 1);
  const startIdx = safePage * pageSize;
  const pageRows = props.filteredLog.slice(startIdx, startIdx + pageSize).map((entry, offset) => {
    const absIdx = startIdx + offset;
    const prev = absIdx > 0 ? props.filteredLog[absIdx - 1] : undefined;
    const dtMs = prev === undefined ? 0 : Math.max(0, entry.ts_ms - prev.ts_ms);
    const reenumFrom =
      prev !== undefined &&
      prev.dev_addr > 0 &&
      entry.dev_addr > 0 &&
      (prev.bus !== entry.bus || prev.dev_addr !== entry.dev_addr)
        ? `USB ${prev.bus}:${prev.dev_addr}`
        : null;
    return {
      rowKey: `cap-${entry.seq}-${entry.src_label}`,
      dtMs,
      reenumFrom,
      entry,
      hex: bytesToHex(new Uint8Array(entry.bytes)),
    };
  });

  return (
    <section className="panel-grid">
      <div className="card guide-banner">
        <div className="scenario-grid">
          <div className="scenario-box">
            <strong>场景 A: 偷听 "官方软件 &lt;-&gt; 下位机" 通信</strong>
            <p className="muted">
              适用于学固件升级或官方调参. 无需关闭官方软件, 通过本地桥接的 USB 旁路抓包即可无感录制,
              且<strong>不要</strong>绑定桥接 MIDI 端口以免抢占独占口.
            </p>
          </div>
          <div className="scenario-box">
            <strong>场景 B: 直接连硬件 / 导入离线文件</strong>
            <p className="muted">
              适用于硬件旋钮主动吐帧, 或已有 Wireshark <code>.pcapng</code> / <code>.jsonl</code>{" "}
              抓包. 若直连硬件, 请先退出官方软件再点下方 WebMIDI.
            </p>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-head">
          <h2>抓包源与设备过滤</h2>
          <span className={usbCapturing ? "badge badge-live" : "badge"}>
            {props.capturePhase === "action"
              ? "录制中 (实时写入)"
              : props.capturePhase === "quiet"
                ? "静默基线录制中 (3s)"
                : "已暂停/锁定 (防新包覆盖)"}
          </span>
        </div>

        {props.bridgeConnected && bridgePortsActive && (
          <div className="warn-bar top-gap">
            <span>
              提示: 当前桥接已绑定 MIDI 端口 ({props.bridgePorts?.active_desc}).
              如果要打开官方上位机并走 USB 抓包, 请先释放端口占用.
            </span>
            <ActionBtn
              className="btn btn-secondary btn-xs"
              label="断开 MIDI 端口占用"
              title="释放硬件 MIDI 独占端口"
              onClick={props.onDisconnectBridgePorts}
            />
          </div>
        )}

        {props.bridgeConnected && targetChoice.startsWith("dev:") && (
          <div className="warn-bar top-gap">
            <span>
              提示: 驱动级锁死单个 USB 地址后, 一旦下位机重启进入固件升级模式并分配到新 USB 地址,
              后续升级数据包将无法被抓取! 抓跨重启升级流程请改选第一项 "持续跟踪全部 USB 集线器".
            </span>
            <ActionBtn
              className="btn btn-secondary btn-xs"
              label="一键切回持续跟踪模式"
              title="切换为 auto 模式以持续捕获重启重枚举后的新 USB 地址"
              onClick={(): void => setTargetChoice("auto")}
            />
          </div>
        )}

        {props.bridgeConnected ? (
          <div className="top-gap">
            <div className="form-grid">
              <FieldBox
                label="目标 USB 设备 (驱动级过滤)"
                hint={
                  props.usbpcapState?.available === true
                    ? `已就绪: ${props.usbpcapState.exe_path}`
                    : props.usbpcapState?.note || "未检测到 USBPcap 驱动 (如刚装完请重启 Windows)"
                }
              >
                <SelectInput
                  currVal={targetChoice}
                  opts={targetOpts}
                  onValChange={setTargetChoice}
                />
              </FieldBox>
              <FieldBox
                label="同步落盘文件名 (.jsonl)"
                hint="紧凑单行 hex 格式, 默认自动加时间戳防覆盖"
              >
                <TextInput
                  currVal={recFile}
                  placeholder="fw-capture.jsonl"
                  onValChange={setRecFile}
                />
              </FieldBox>
              <FieldBox label="同名文件保护策略">
                <SelectInput
                  currVal={recMode}
                  opts={[
                    { val: "auto_roll", label: "自动新建时间戳文件 (防覆盖, 推荐)" },
                    { val: "append", label: "追加写入同名文件 (Append)" },
                    { val: "overwrite", label: "覆盖同名文件 (Overwrite)" },
                  ]}
                  onValChange={(val): void => setRecMode(val as RecordModeWire)}
                />
              </FieldBox>
              <FieldBox label="单文件落盘上限">
                <SelectInput
                  currVal={recMaxMbStr}
                  opts={[
                    { val: "512", label: "512 MB (默认)" },
                    { val: "2048", label: "2048 MB (2 GB)" },
                    { val: "0", label: "不限大小 (Unlimited)" },
                  ]}
                  onValChange={setRecMaxMbStr}
                />
              </FieldBox>
            </div>
            <div className="row-gap top-gap">
              <CheckToggle
                checked={saveDisk}
                label="边抓边自动写入本地 JSONL 文件"
                onToggle={setSaveDisk}
              />
              {!usbCapturing ? (
                <ActionBtn
                  className="btn btn-primary"
                  label="开始 USB 抓包并录制"
                  title="启动 USBPcap 并自动开启页面录制"
                  onClick={handleStartUsb}
                />
              ) : (
                <ActionBtn
                  className="btn btn-danger"
                  label="停止 USB 抓包"
                  title="停止 USBPcap 与磁盘录制"
                  onClick={props.onStopUsbpcap}
                />
              )}
              <ActionBtn
                className="btn btn-secondary"
                label="刷新 USB 设备列表"
                title="重新扫描 USBPcap 接口与挂接设备"
                onClick={props.onRefreshUsbpcap}
              />
              {props.usbpcapState?.record_path !== null &&
                props.usbpcapState?.record_path !== undefined && (
                  <span className="muted">
                    磁盘已存: {props.usbpcapState.recorded_frames} 帧 -&gt;{" "}
                    {props.usbpcapState.record_path}
                  </span>
                )}
            </div>
          </div>
        ) : (
          <p className="muted top-gap">
            当前为纯网页模式. 若需偷听 Windows 官方软件通信, 请运行 <code>adapter_bridge.exe</code>{" "}
            并打开终端打印的自动连接链接; 若直连硬件或导入离线抓包, 直接点下方按钮即可.
          </p>
        )}

        <div className="row-gap top-gap">
          <ActionBtn
            className="btn btn-secondary"
            label="连接 WebMIDI 直连硬件"
            title="申请浏览器 WebMIDI 与 SysEx 权限"
            onClick={props.onConnectWebMidi}
          />
          <ActionBtn
            className="btn btn-secondary"
            label="连接蓝牙 BLE-MIDI"
            title="连接蓝牙低功耗 MIDI 设备"
            onClick={props.onConnectBleMidi}
          />
          <FilePickBtn
            accept=".pcap,.pcapng"
            label="导入 .pcap / .pcapng"
            onFile={(file): void => {
              void handlePcapUpload(file);
            }}
          />
          <FilePickBtn
            accept=".jsonl,.json"
            label="导入 .jsonl / .json"
            onFile={(file): void => {
              void handleJsonlUpload(file);
            }}
          />
          <ActionBtn
            className={props.capturePhase === "quiet" ? "btn btn-accent" : "btn btn-secondary"}
            label={
              props.capturePhase === "quiet" ? "静默基线录制中..." : "录 3s 静默基线 (可选, 去心跳)"
            }
            title="双手不动录制 3 秒用于过滤周期性心跳"
            onClick={props.onStartQuiet}
          />
          <ActionBtn
            className={props.capturePhase === "action" ? "btn btn-accent" : "btn btn-primary"}
            label={
              props.capturePhase === "action" ? "暂停并锁定记录 (防覆盖)" : "开始 / 继续手动录制"
            }
            title="仅在录制态写入页面列表, 暂停后锁住方便查看"
            onClick={props.onToggleAction}
          />
        </div>
        <p className="muted top-gap">{statusNote}</p>
      </div>

      <div className="card">
        <div className="card-head">
          <h3>
            多维过滤器 (只留目标下位机数据) -- 显示 {arrLen(props.filteredLog)} /{" "}
            {arrLen(props.captureLog)} 帧
          </h3>
          <CheckToggle
            checked={props.filterCfg.hide_realtime}
            label="屏蔽实时时钟/心跳 (F8 / FE)"
            onToggle={(next): void =>
              props.onFilterChange({ ...props.filterCfg, hide_realtime: next })
            }
          />
        </div>

        <div className="form-grid top-gap">
          <FieldBox label="按设备源过滤">
            <SelectInput
              currVal={props.filterCfg.src_label}
              opts={[
                { val: "", label: `全部来源 (${arrLen(props.captureLog)} 帧)` },
                ...sources.map((src) => ({
                  val: src.label,
                  label: `${src.label} (${src.cnt} 帧)`,
                })),
              ]}
              onValChange={(val): void => {
                props.onFilterChange({ ...props.filterCfg, src_label: val });
                setLogPage(0);
              }}
            />
          </FieldBox>
          <FieldBox label="按传输方向过滤">
            <SelectInput
              currVal={props.filterCfg.dir}
              opts={[
                { val: "all", label: "双向全部" },
                { val: "h2d", label: "仅看 上位机 -&gt; 下位机" },
                { val: "d2h", label: "仅看 下位机 -&gt; 上位机" },
              ]}
              onValChange={(val): void => {
                const nextDir = val === "h2d" ? "h2d" : val === "d2h" ? "d2h" : "all";
                props.onFilterChange({ ...props.filterCfg, dir: nextDir });
                setLogPage(0);
              }}
            />
          </FieldBox>
          <FieldBox label="按消息类型过滤">
            <SelectInput
              currVal={props.filterCfg.msg_kind}
              opts={[
                { val: "all", label: "全部 MIDI 消息" },
                { val: "sysex", label: "仅看 SysEx (F0..F7)" },
                { val: "channel", label: "仅看 CC / PC / Note" },
              ]}
              onValChange={(val): void => {
                const nextKind = val === "sysex" ? "sysex" : val === "channel" ? "channel" : "all";
                props.onFilterChange({ ...props.filterCfg, msg_kind: nextKind });
                setLogPage(0);
              }}
            />
          </FieldBox>
          <FieldBox label="按 SysEx 头部过滤 (留空不过滤)" hint="例如: F0 21 25">
            <TextInput
              currVal={props.filterCfg.sysex_prefix}
              placeholder="F0 21 25"
              onValChange={(val): void => {
                props.onFilterChange({ ...props.filterCfg, sysex_prefix: val });
                setLogPage(0);
              }}
            />
          </FieldBox>
        </div>

        {arrLen(sources) > 0 && (
          <div className="cluster-list top-gap">
            <span className="muted">
              已捕获设备源 (默认全部纳入以防重启换地址漏包, 点击某项可静音排除):
            </span>
            {sources.map((src) => {
              const isMuted = props.filterCfg.muted_srcs.includes(src.label);
              return (
                <ActionBtn
                  key={`src-${src.label}`}
                  className={isMuted ? "cluster-chip" : "cluster-chip active"}
                  label={`${src.label} (${src.cnt} 帧)${isMuted ? " [已屏蔽]" : ""}`}
                  title={isMuted ? "点击恢复显示此设备源" : "点击屏蔽此无关设备源"}
                  onClick={(): void => {
                    const nextMuted = isMuted
                      ? props.filterCfg.muted_srcs.filter((item) => item !== src.label)
                      : [...props.filterCfg.muted_srcs, src.label];
                    props.onFilterChange({ ...props.filterCfg, muted_srcs: nextMuted });
                    setLogPage(0);
                  }}
                />
              );
            })}
          </div>
        )}

        {arrLen(sysexPrefixes) > 0 && (
          <div className="cluster-list top-gap">
            <span className="muted">点击快速锁定某个 SysEx 协议头:</span>
            <ActionBtn
              className={
                props.filterCfg.sysex_prefix === "" ? "cluster-chip active" : "cluster-chip"
              }
              label="全部协议头"
              title="清除 SysEx 头部过滤"
              onClick={(): void => {
                props.onFilterChange({ ...props.filterCfg, sysex_prefix: "" });
                setLogPage(0);
              }}
            />
            {sysexPrefixes.map((item) => (
              <ActionBtn
                key={item.prefix}
                className={
                  props.filterCfg.sysex_prefix.trim().toUpperCase() === item.prefix
                    ? "cluster-chip active"
                    : "cluster-chip"
                }
                label={`${item.prefix} (${item.cnt} 帧)`}
                title="仅保留此协议头开头的帧"
                onClick={(): void => {
                  props.onFilterChange({ ...props.filterCfg, sysex_prefix: item.prefix });
                  setLogPage(0);
                }}
              />
            ))}
          </div>
        )}
      </div>

      <div className="card">
        <div className="card-head">
          <h3>
            抓包记录表 (当前上限:{" "}
            {props.maxCaptureFrames === 0 ? "不限" : `${props.maxCaptureFrames} 帧`}, 超限自动保留前
            64 帧握手)
          </h3>
          <div className="row-gap">
            <div style={{ width: "160px" }}>
              <SelectInput
                currVal={`${props.maxCaptureFrames}`}
                opts={[
                  { val: "200000", label: "内存上限: 20 万帧" },
                  { val: "500000", label: "内存上限: 50 万帧" },
                  { val: "1000000", label: "内存上限: 100 万帧" },
                  { val: "0", label: "内存上限: 不限" },
                ]}
                onValChange={(val): void => {
                  props.onMaxCaptureFramesChange(Math.max(0, parseInt(val, 10) || 0));
                }}
              />
            </div>
            <ActionBtn
              className="btn btn-primary btn-xs"
              label="导出过滤后 JSONL (推荐)"
              title="每帧独立一行紧凑 hex JSON, 大文件不卡编辑器且可直接回导"
              onClick={(): void =>
                downloadTextChunks(
                  "midi-capture-filtered.jsonl",
                  formatCaptureJsonlChunks(props.filteredLog),
                )
              }
            />
            <ActionBtn
              className="btn btn-secondary btn-xs"
              label="导出过滤后 JSON"
              title="标准多行 JSON (每帧一行, 含 hex 与 dt_ms, 编辑器友好)"
              onClick={(): void =>
                downloadTextChunks(
                  "midi-capture-filtered.json",
                  formatCaptureJsonChunks(props.filteredLog),
                )
              }
            />
            <ActionBtn
              className="btn btn-secondary btn-xs"
              label="导出过滤后 TXT"
              title="下载当前过滤后的可读文本日志"
              onClick={(): void =>
                downloadTextChunks(
                  "midi-capture-filtered.txt",
                  formatCaptureTxtChunks(props.filteredLog),
                )
              }
            />
            <ActionBtn
              className="btn btn-danger btn-xs"
              label="清空记录"
              title="清空内存中的所有抓包帧"
              onClick={props.onClearCapture}
            />
          </div>
        </div>

        {arrLen(pageRows) === 0 ? (
          <div className="empty-box top-gap">
            暂无符合条件的帧. 请先点上方 [开始 USB 抓包并录制] / [连接 WebMIDI] 或
            [导入离线抓包文件].
          </div>
        ) : (
          <>
            <div className="hex-log top-gap">
              <div className="log-head-row">
                <span>#序号 / 间隔</span>
                <span>来源 / 方向 / 长度 / 十六进制</span>
                <span>操作</span>
              </div>
              {pageRows.map((row) => (
                <div key={row.rowKey}>
                  {row.reenumFrom !== null && (
                    <div className="warn-bar" style={{ margin: "6px 0" }}>
                      <span>
                        [USB 设备重枚举 / 模式切换] {row.reenumFrom} -&gt; {row.entry.src_label}{" "}
                        (间隔 +{row.dtMs}ms, 持续捕获已无缝衔接)
                      </span>
                    </div>
                  )}
                  <div className="hex-row">
                    <span className="hex-meta">
                      #{row.entry.seq} +{row.dtMs}ms
                    </span>
                    <span className="hex-line">
                      <span className="tag-src">{row.entry.src_label}</span>{" "}
                      <span className={row.entry.dir === "Host -> Dev" ? "tag-h2d" : "tag-d2h"}>
                        {row.entry.dir === "Host -> Dev" ? "上位机->下位机" : "下位机->上位机"}
                      </span>{" "}
                      ({arrLen(row.entry.bytes)}B): {row.hex}
                    </span>
                    <ActionBtn
                      className="btn btn-secondary btn-xs"
                      label="重发"
                      title="直接向已连接的硬件重发这一帧"
                      onClick={(): void => props.onReplayWire(new Uint8Array(row.entry.bytes))}
                    />
                  </div>
                </div>
              ))}
            </div>

            {totalPages > 1 && (
              <div className="row-gap top-gap">
                <ActionBtn
                  className="btn btn-secondary btn-xs"
                  label="上一页"
                  title="查看上一页 100 帧"
                  onClick={(): void => setLogPage(Math.max(0, safePage - 1))}
                />
                <span className="muted">
                  第 {safePage + 1} / {totalPages} 页
                </span>
                <ActionBtn
                  className="btn btn-secondary btn-xs"
                  label="下一页"
                  title="查看下一页 100 帧"
                  onClick={(): void => setLogPage(Math.min(totalPages - 1, safePage + 1))}
                />
                <ActionBtn
                  className="btn btn-secondary btn-xs"
                  label="跳到最新"
                  title="查看最新抓到的帧"
                  onClick={(): void => setLogPage(totalPages - 1)}
                />
              </div>
            )}
          </>
        )}

        <div className="next-step-bar top-gap">
          <ActionBtn
            className="btn btn-primary"
            label={`下一步: 学习固件升级 / 多步通信事务 (${arrLen(props.filteredLog)} 帧) ->`}
            title="带着过滤后的纯净数据进入事务学习器"
            onClick={props.onGoLearnTx}
          />
          <ActionBtn
            className="btn btn-secondary"
            label={`下一步: 学习旋钮 / 开关控制参数 (${arrLen(props.filteredLog)} 帧) ->`}
            title="带着过滤后的纯净数据进入旋钮/开关参数学习器"
            onClick={props.onGoLearnParam}
          />
        </div>
      </div>
    </section>
  );
}
