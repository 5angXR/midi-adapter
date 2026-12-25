import type { ReactElement } from "react";
import { useState } from "react";

import type { OutTargetMode } from "../transport/outRouter";
import type { WebMidiPorts } from "../transport/webMidi";
import type { MidiPortListDto, PortConnectCfg } from "../types/protocol";
import { parseOutMode } from "../utils/captureFilter";
import { arrLen, readUrlParam } from "../utils/platform";
import type { SelectOpt } from "./FormPrimitives";
import { ActionBtn, FieldBox, SelectInput, TextInput } from "./FormPrimitives";

export interface ConnDrawerProps {
  open: boolean;
  outMode: OutTargetMode;
  webPorts: WebMidiPorts | null;
  selDevIn: string;
  selDevOut: string;
  selCtrlIn: string;
  specIdOpts: readonly SelectOpt[];
  boundDevId: string;
  boundCtrlId: string;
  bridgePorts: MidiPortListDto | null;
  onOutModeChange: (mode: OutTargetMode) => void;
  onConnectBridge: (addr: string, token: string) => void;
  onConnectWebMidi: () => void;
  onConnectBleMidi: () => void;
  onSelectDevIn: (val: string) => void;
  onSelectDevOut: (val: string) => void;
  onSelectCtrlIn: (val: string) => void;
  onBoundDevIdChange: (val: string) => void;
  onBoundCtrlIdChange: (val: string) => void;
  onConnectBridgePorts: (cfg: PortConnectCfg) => void;
  onDisconnectBridgePorts: () => void;
  onRefreshBridgePorts: () => void;
}

export function ConnDrawer(props: ConnDrawerProps): ReactElement | null {
  const [bridgeAddr, setBridgeAddr] = useState<string>(
    () => readUrlParam("bridge") || "127.0.0.1:17440",
  );
  const [bridgeToken, setBridgeToken] = useState<string>(() => readUrlParam("token"));
  const [brHwIn, setBrHwIn] = useState<string>("");
  const [brHwOut, setBrHwOut] = useState<string>("");
  const [brHostIn, setBrHostIn] = useState<string>("");
  const [brHostOut, setBrHostOut] = useState<string>("");

  if (!props.open) {
    return null;
  }

  return (
    <section className="conn-drawer">
      <div className="form-grid">
        <FieldBox label="本地桥接地址 (WebSocket)">
          <TextInput
            currVal={bridgeAddr}
            placeholder="127.0.0.1:17440"
            onValChange={setBridgeAddr}
          />
        </FieldBox>
        <FieldBox label="桥接认证 Token">
          <TextInput
            currVal={bridgeToken}
            placeholder="从终端打印的 URL 自动填入"
            onValChange={setBridgeToken}
          />
        </FieldBox>
        <FieldBox label="输出通道策略 (防双发)">
          <SelectInput
            currVal={props.outMode}
            opts={[
              { val: "auto", label: "自动单路 (WebMIDI > BLE > 桥接)" },
              { val: "webmidi", label: "仅 WebMIDI" },
              { val: "ble", label: "仅 BLE-MIDI" },
              { val: "bridge", label: "仅 本地桥接" },
            ]}
            onValChange={(val): void => props.onOutModeChange(parseOutMode(val))}
          />
        </FieldBox>
      </div>
      <div className="row-gap top-gap">
        <ActionBtn
          className="btn btn-accent"
          label="连接本地桥接"
          title="连接本地 adapter_bridge 守护进程"
          onClick={(): void => props.onConnectBridge(bridgeAddr, bridgeToken)}
        />
        <ActionBtn
          className="btn btn-secondary"
          label="连接 WebMIDI"
          title="开启浏览器 WebMIDI (SysEx)"
          onClick={props.onConnectWebMidi}
        />
        <ActionBtn
          className="btn btn-secondary"
          label="连接 BLE-MIDI"
          title="连接蓝牙低功耗 MIDI"
          onClick={props.onConnectBleMidi}
        />
      </div>

      {props.webPorts !== null && (
        <div className="form-grid top-gap">
          <FieldBox label="WebMIDI 硬件输入 (Dev In)">
            <SelectInput
              currVal={props.selDevIn}
              opts={[
                { val: "", label: "未选择" },
                ...props.webPorts.inputs.map((p) => ({ val: p.id, label: p.name })),
              ]}
              onValChange={props.onSelectDevIn}
            />
          </FieldBox>
          <FieldBox label="WebMIDI 硬件输出 (Dev Out)">
            <SelectInput
              currVal={props.selDevOut}
              opts={[
                { val: "", label: "未选择" },
                ...props.webPorts.outputs.map((p) => ({ val: p.id, label: p.name })),
              ]}
              onValChange={props.onSelectDevOut}
            />
          </FieldBox>
          <FieldBox label="外接控制器输入 (可选)">
            <SelectInput
              currVal={props.selCtrlIn}
              opts={[
                { val: "", label: "未选择" },
                ...props.webPorts.inputs.map((p) => ({ val: p.id, label: p.name })),
              ]}
              onValChange={props.onSelectCtrlIn}
            />
          </FieldBox>
          {arrLen(props.specIdOpts) > 0 && (
            <>
              <FieldBox label="绑定设备规格">
                <SelectInput
                  currVal={props.boundDevId}
                  opts={props.specIdOpts}
                  onValChange={props.onBoundDevIdChange}
                />
              </FieldBox>
              <FieldBox label="绑定控制器规格">
                <SelectInput
                  currVal={props.boundCtrlId}
                  opts={props.specIdOpts}
                  onValChange={props.onBoundCtrlIdChange}
                />
              </FieldBox>
            </>
          )}
        </div>
      )}

      {props.bridgePorts !== null && (
        <div className="top-gap">
          <p className="muted">
            桥接 MIDI 端口状态: {props.bridgePorts.active_desc} (提示: 用 USB
            旁路偷听官方软件时请保持 unconnected)
          </p>
          <div className="form-grid top-gap">
            <FieldBox label="硬件 MIDI 输入 (HW In)">
              <SelectInput
                currVal={brHwIn}
                opts={[
                  { val: "", label: "未选择" },
                  ...props.bridgePorts.inputs.map((name) => ({ val: name, label: name })),
                ]}
                onValChange={setBrHwIn}
              />
            </FieldBox>
            <FieldBox label="硬件 MIDI 输出 (HW Out)">
              <SelectInput
                currVal={brHwOut}
                opts={[
                  { val: "", label: "未选择" },
                  ...props.bridgePorts.outputs.map((name) => ({ val: name, label: name })),
                ]}
                onValChange={setBrHwOut}
              />
            </FieldBox>
            <FieldBox label="loopMIDI 上位机输入 (可选)">
              <SelectInput
                currVal={brHostIn}
                opts={[
                  { val: "", label: "未选择" },
                  ...props.bridgePorts.inputs.map((name) => ({ val: name, label: name })),
                ]}
                onValChange={setBrHostIn}
              />
            </FieldBox>
            <FieldBox label="loopMIDI 上位机输出 (可选)">
              <SelectInput
                currVal={brHostOut}
                opts={[
                  { val: "", label: "未选择" },
                  ...props.bridgePorts.outputs.map((name) => ({ val: name, label: name })),
                ]}
                onValChange={setBrHostOut}
              />
            </FieldBox>
          </div>
          <div className="row-gap top-gap">
            <ActionBtn
              className="btn btn-primary"
              label="绑定桥接 MIDI 端口"
              title="仅在回放/日常控制或 loopMIDI 转发时绑定"
              onClick={(): void =>
                props.onConnectBridgePorts({
                  hw_in: brHwIn === "" ? null : brHwIn,
                  hw_out: brHwOut === "" ? null : brHwOut,
                  host_in: brHostIn === "" ? null : brHostIn,
                  host_out: brHostOut === "" ? null : brHostOut,
                })
              }
            />
            <ActionBtn
              className="btn btn-danger"
              label="断开桥接 MIDI 占用"
              title="释放独占端口供官方上位机使用"
              onClick={props.onDisconnectBridgePorts}
            />
            <ActionBtn
              className="btn btn-secondary"
              label="刷新端口列表"
              title="重新枚举系统 MIDI 端口"
              onClick={props.onRefreshBridgePorts}
            />
          </div>
        </div>
      )}
    </section>
  );
}
