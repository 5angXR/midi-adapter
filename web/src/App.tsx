import type { ReactElement } from "react";
import { useEffect, useRef, useState } from "react";

import { CapturePanel } from "./components/CapturePanel";
import { ConnDrawer } from "./components/ConnDrawer";
import { ConsoleAndRouter } from "./components/ConsoleAndRouter";
import { ActionBtn } from "./components/FormPrimitives";
import { GuidePanel } from "./components/GuidePanel";
import { LearningWorkbench } from "./components/LearningWorkbench";
import { TransactionWorkbench } from "./components/TransactionWorkbench";
import { useCaptureBuf } from "./hooks/useCaptureBuf";
import type { InboundFrameEvt } from "./hooks/useTransportHub";
import { useTransportHub } from "./hooks/useTransportHub";
import { useWasmEngine } from "./hooks/useWasmEngine";
import type { DevSnap, RouteRule } from "./types/protocol";
import { getSpecDev } from "./types/protocol";
import {
  arrLen,
  deleteSpecFromStorage,
  loadSavedSpecs,
  mapEntries,
  readRef,
  saveSpecToStorage,
  writeRef,
} from "./utils/platform";

const APP_VER = "0.3.4";

export function App(): ReactElement {
  const [savedSpecs, setSavedSpecs] = useState<Record<string, string>>(() => loadSavedSpecs());
  const [activeTab, setActiveTab] = useState<"capture" | "learn" | "console" | "guide">(() =>
    arrLen(mapEntries(loadSavedSpecs())) > 0 ? "console" : "capture",
  );
  const [learnMode, setLearnMode] = useState<"tx" | "param">("tx");
  const [showConn, setShowConn] = useState<boolean>(false);

  const inboundCbRef = useRef<(evt: InboundFrameEvt) => void>((): void => {
    // Populated once WASM engine mounts.
  });
  const snapCbRef = useRef<(devs: readonly DevSnap[], routes: readonly RouteRule[]) => void>(
    (): void => {
      // Populated once WASM engine mounts.
    },
  );

  const capture = useCaptureBuf();

  const transport = useTransportHub({
    onInbound: (evt): void => readRef(inboundCbRef)(evt),
    onBridgeConnected: (): void => setShowConn(false),
    onBridgeStateSnap: (nextDevs, nextRoutes): void => readRef(snapCbRef)(nextDevs, nextRoutes),
    onWebMidiConnected: (): void => setShowConn(true),
  });

  const engine = useWasmEngine({
    connStatus: transport.connStatus,
    sendWireFrame: transport.sendWireFrame,
    dispatchClockFrame: transport.dispatchClockFrame,
    connectBridge: transport.connectBridge,
    getActiveOutTarget: transport.getActiveOutTarget,
    sendBridgeCmd: transport.sendBridgeCmd,
    removeBridgeRoute: transport.removeBridgeRoute,
    enqueueCapture: capture.enqueueCapture,
  });

  useEffect((): void => {
    writeRef(inboundCbRef, engine.recordInboundFrame);
    writeRef(snapCbRef, engine.applyBridgeStateSnap);
  }, [engine.recordInboundFrame, engine.applyBridgeStateSnap]);

  const handleSaveAndOpenConsole = (devId: string, toml: string): void => {
    setSavedSpecs(saveSpecToStorage(devId, toml));
    engine.setTomlDraft(toml);
    engine.handleLoadToml(toml);
    setActiveTab("console");
  };

  const specIdOpts = engine.specs.map((spec) => {
    const id = getSpecDev(spec).id;
    return { val: id, label: id };
  });

  const connLabel =
    engine.wasmErr !== ""
      ? `wasm err: ${engine.wasmErr}`
      : transport.connStatus === "connected"
        ? `本地桥接已连接${transport.usbpcapState !== null ? ` (bridge v${transport.usbpcapState.bridge_ver})` : ""}`
        : transport.connStatus === "standalone"
          ? "纯网页模式"
          : transport.connStatus;

  return (
    <div className="app-shell">
      <header className="top-bar">
        <div className="brand-box">
          <h1>midi_adapter</h1>
          <span className="ver-pill">v{APP_VER}</span>
          <span className={transport.connStatus === "connected" ? "conn-pill live" : "conn-pill"}>
            {connLabel}
          </span>
        </div>

        <nav className="step-tabs">
          <ActionBtn
            className={activeTab === "capture" ? "btn btn-primary" : "btn btn-secondary"}
            label="1. 抓包与过滤"
            title="连接设备, USB 旁路抓包, 按设备过滤"
            onClick={(): void => setActiveTab("capture")}
          />
          <ActionBtn
            className={activeTab === "learn" ? "btn btn-primary" : "btn btn-secondary"}
            label="2. 协议学习"
            title="标注字段并运行学习器生成 .midispec.toml"
            onClick={(): void => setActiveTab("learn")}
          />
          <ActionBtn
            className={activeTab === "console" ? "btn btn-primary" : "btn btn-secondary"}
            label="3. 控制与回放"
            title="加载配置, 控制参数, Dry-Run/单步/连续安全执行"
            onClick={(): void => setActiveTab("console")}
          />
        </nav>

        <div className="row-gap">
          <ActionBtn
            className={showConn ? "btn btn-accent" : "btn btn-secondary"}
            label="连接设置"
            title="展开或收起 WebMIDI 与本地桥接设置"
            onClick={(): void => setShowConn(!showConn)}
          />
          <ActionBtn
            className={activeTab === "guide" ? "btn btn-primary" : "btn btn-secondary"}
            label="? 使用指引"
            title="查看 3 步快速上手说明"
            onClick={(): void => setActiveTab("guide")}
          />
        </div>
      </header>

      <ConnDrawer
        open={showConn}
        outMode={transport.outMode}
        webPorts={transport.webPorts}
        selDevIn={transport.selDevIn}
        selDevOut={transport.selDevOut}
        selCtrlIn={transport.selCtrlIn}
        specIdOpts={specIdOpts}
        boundDevId={engine.boundDevId}
        boundCtrlId={engine.boundCtrlId}
        bridgePorts={transport.bridgePorts}
        onOutModeChange={transport.setOutMode}
        onConnectBridge={transport.connectBridge}
        onConnectWebMidi={(): void => void transport.handleConnectWebMidi()}
        onConnectBleMidi={(): void => void transport.handleConnectBleMidi()}
        onSelectDevIn={transport.selectDevIn}
        onSelectDevOut={transport.selectDevOut}
        onSelectCtrlIn={transport.selectCtrlIn}
        onBoundDevIdChange={engine.setBoundDevId}
        onBoundCtrlIdChange={engine.setBoundCtrlId}
        onConnectBridgePorts={transport.connectBridgePorts}
        onDisconnectBridgePorts={transport.disconnectBridgePorts}
        onRefreshBridgePorts={transport.listBridgePorts}
      />

      <main className="main-area">
        {engine.wasm === null ? (
          <div className="card">正在加载本地 Rust/WASM 核心引擎 (adapter_wasm.wasm)...</div>
        ) : activeTab === "capture" ? (
          <CapturePanel
            wasm={engine.wasm}
            bridgeConnected={transport.connStatus === "connected"}
            bridgePorts={transport.bridgePorts}
            usbpcapState={transport.usbpcapState}
            captureLog={capture.captureLog}
            filteredLog={capture.filteredCaptureLog}
            maxCaptureFrames={capture.maxCaptureFrames}
            onMaxCaptureFramesChange={capture.handleMaxFramesChange}
            capturePhase={capture.capturePhase}
            filterCfg={capture.filterCfg}
            onFilterChange={capture.setFilterCfg}
            onStartQuiet={capture.handleStartQuiet}
            onToggleAction={capture.handleToggleAction}
            onClearCapture={capture.handleClearCapture}
            onImportLog={capture.handleImportLog}
            onConnectWebMidi={(): void => void transport.handleConnectWebMidi()}
            onConnectBleMidi={(): void => void transport.handleConnectBleMidi()}
            onDisconnectBridgePorts={transport.disconnectBridgePorts}
            onRefreshUsbpcap={transport.listUsbpcap}
            onStartUsbpcap={(args): void => {
              capture.setCapturePhase("action");
              transport.startUsbpcap(args);
            }}
            onStopUsbpcap={(): void => {
              capture.flushPendingCapture();
              transport.stopUsbpcap();
              capture.setCapturePhase("idle");
            }}
            onReplayWire={transport.sendWireFrame}
            onGoLearnTx={(): void => {
              setLearnMode("tx");
              setActiveTab("learn");
            }}
            onGoLearnParam={(): void => {
              setLearnMode("param");
              setActiveTab("learn");
            }}
          />
        ) : activeTab === "learn" ? (
          <div className="panel-grid">
            {learnMode === "tx" ? (
              <>
                <TransactionWorkbench
                  wasm={engine.wasm}
                  captureLog={capture.filteredCaptureLog}
                  specs={engine.specs}
                  onReplayWire={transport.sendWireFrame}
                  onSaveAndOpenConsole={handleSaveAndOpenConsole}
                />
                <div className="next-step-bar">
                  <ActionBtn
                    className="btn btn-secondary btn-xs"
                    label="扩展: 切换到旋钮 / 开关 / 快照参数学习 ->"
                    title="用于生成滑块与开关控制台"
                    onClick={(): void => setLearnMode("param")}
                  />
                </div>
              </>
            ) : (
              <>
                <div className="row-gap">
                  <ActionBtn
                    className="btn btn-secondary btn-xs"
                    label="<- 返回协议工作台 (固件升级 / 多步事务)"
                    title="回到三栏协议学习工作台"
                    onClick={(): void => setLearnMode("tx")}
                  />
                </div>
                <LearningWorkbench
                  wasm={engine.wasm}
                  captureLog={capture.filteredCaptureLog}
                  onReplayWire={transport.sendWireFrame}
                  onSaveAndOpenConsole={handleSaveAndOpenConsole}
                />
              </>
            )}
          </div>
        ) : activeTab === "guide" ? (
          <GuidePanel
            onGoCapture={(): void => setActiveTab("capture")}
            onGoLearn={(): void => setActiveTab("learn")}
            onGoConsole={(): void => setActiveTab("console")}
          />
        ) : (
          <ConsoleAndRouter
            wasm={engine.wasm}
            specs={engine.specs}
            snaps={engine.snaps}
            routes={engine.routes}
            savedSpecs={savedSpecs}
            pendingCnt={engine.pendingCnt}
            tomlDraft={engine.tomlDraft}
            captureLog={capture.filteredCaptureLog}
            txSnap={engine.txSnap}
            txStatusNote={engine.txStatusNote}
            onTomlDraftChange={engine.setTomlDraft}
            onLoadToml={engine.handleLoadToml}
            onSaveSpec={(devId, toml): void => setSavedSpecs(saveSpecToStorage(devId, toml))}
            onDeleteSavedSpec={(devId): void => setSavedSpecs(deleteSpecFromStorage(devId))}
            onRequestSnapshot={engine.handleRequestSnapshot}
            onParamChange={engine.handleParamChange}
            onAddRoute={engine.handleAddRoute}
            onRemoveRoute={engine.handleRemoveRoute}
            onStartTx={engine.handleStartTx}
            onStepTx={engine.handleStepTx}
            onAbortTx={engine.handleAbortTx}
            onGoCapture={(): void => setActiveTab("capture")}
          />
        )}
      </main>
    </div>
  );
}
