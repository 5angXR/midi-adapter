import type { ReactElement } from "react";
import { useState } from "react";

import type { WasmClient } from "../engine/wasmClient";
import { DEMO_AMP_SPEC_TOML, DEMO_PEDAL_SPEC_TOML } from "../presets/demoSpec";
import type { DevSnap, MidiSpec, ParamSpec, RouteRule } from "../types/protocol";
import { getSpecDev } from "../types/protocol";
import { arrLen, downloadTextFile, mapEntries, readFileAsText } from "../utils/platform";
import { ActionBtn, FilePickBtn, RangeInput, SelectInput, TextAreaInput } from "./FormPrimitives";

function paramBounds(param: ParamSpec): { min: number; max: number } {
  const scale = param.scale;
  if (scale.kind === "Linear" || scale.kind === "Log") {
    return { min: scale.raw_min, max: scale.raw_max };
  }
  if (scale.kind === "Toggle") {
    return { min: scale.off_raw, max: scale.on_raw };
  }
  const last = scale.options[arrLen(scale.options) - 1];
  return { min: 0, max: last === undefined ? 0 : last.raw };
}

function formatParamReadout(param: ParamSpec, rawVal: number, physVal: number | undefined): string {
  const scale = param.scale;
  if (scale.kind === "Toggle") {
    return rawVal === scale.on_raw ? "ON" : "OFF";
  }
  if (scale.kind === "Enum") {
    const opt = scale.options.find((item) => item.raw === rawVal);
    return opt === undefined ? `${rawVal}` : opt.label;
  }
  if (physVal === undefined) {
    return `${rawVal}`;
  }
  const suffix = scale.unit === "" ? "" : ` ${scale.unit}`;
  return `${physVal.toFixed(1)}${suffix} (${rawVal})`;
}

export function ConsoleAndRouter(props: {
  wasm: WasmClient;
  specs: readonly MidiSpec[];
  snaps: readonly DevSnap[];
  routes: readonly RouteRule[];
  savedSpecs: Record<string, string>;
  pendingCnt: number;
  tomlDraft: string;
  onTomlDraftChange: (toml: string) => void;
  onLoadToml: (toml: string) => void;
  onSaveSpec: (devId: string, toml: string) => void;
  onDeleteSavedSpec: (devId: string) => void;
  onRequestSnapshot: (devId: string) => void;
  onParamChange: (devId: string, paramId: string, rawVal: number) => void;
  onAddRoute: (rule: RouteRule) => void;
  onRemoveRoute: (idx: number) => void;
}): ReactElement {
  const [srcDevId, setSrcDevId] = useState<string>("foot-pedal-v1");
  const [srcParamId, setSrcParamId] = useState<string>("pedal.exp1");
  const [dstDevId, setDstDevId] = useState<string>("generic-amp-v1");
  const [dstParamId, setDstParamId] = useState<string>("amp.drive");
  const [invertRoute, setInvertRoute] = useState<boolean>(false);

  const findSnap = (devId: string): DevSnap | undefined =>
    props.snaps.find((item) => item.dev_id === devId);

  const savedEntries = mapEntries(props.savedSpecs);

  return (
    <section className="panel-grid">
      <div className="card">
        <div className="card-head">
          <h2>Adaptive Parameter Console</h2>
          <span className="badge">Pending Slots: {props.pendingCnt}</span>
        </div>
        <div className="row-gap">
          <FilePickBtn
            accept=".toml,.txt"
            label="Import .midispec.toml"
            onFile={(file): void => {
              void readFileAsText(file).then((text): void => {
                props.onTomlDraftChange(text);
                props.onLoadToml(text);
              });
            }}
          />
          <ActionBtn
            className="btn btn-primary"
            label="Load TOML Below"
            title="Parse and register TOML editor text"
            onClick={(): void => props.onLoadToml(props.tomlDraft)}
          />
          <ActionBtn
            className="btn btn-secondary"
            label="Save Draft to Library"
            title="Save TOML editor text in browser storage"
            onClick={(): void => {
              const firstSpec = props.specs[0];
              const id = firstSpec === undefined ? "custom-dev" : getSpecDev(firstSpec).id;
              props.onSaveSpec(id, props.tomlDraft);
            }}
          />
          <ActionBtn
            className="btn btn-secondary"
            label="Download TOML"
            title="Download active TOML draft"
            onClick={(): void => downloadTextFile("device.midispec.toml", props.tomlDraft)}
          />
          <ActionBtn
            className="btn btn-secondary"
            label="Load Demo Amp + Pedal"
            title="Load built-in demo specifications"
            onClick={(): void => {
              props.onLoadToml(DEMO_AMP_SPEC_TOML);
              props.onLoadToml(DEMO_PEDAL_SPEC_TOML);
            }}
          />
        </div>

        {arrLen(savedEntries) > 0 && (
          <div className="cluster-list">
            {savedEntries.map(([devId, toml]) => (
              <div key={devId} className="saved-chip">
                <ActionBtn
                  className="btn btn-secondary"
                  label={`Load: ${devId}`}
                  title="Load saved spec from local library"
                  onClick={(): void => {
                    props.onTomlDraftChange(toml);
                    props.onLoadToml(toml);
                  }}
                />
                <ActionBtn
                  className="btn btn-danger"
                  label="x"
                  title="Delete from local library"
                  onClick={(): void => props.onDeleteSavedSpec(devId)}
                />
              </div>
            ))}
          </div>
        )}

        <div className="top-gap">
          <TextAreaInput
            currVal={props.tomlDraft}
            rows={5}
            placeholder="Paste .midispec.toml here"
            onValChange={props.onTomlDraftChange}
          />
        </div>
      </div>

      {props.specs.map((spec) => {
        const dev = getSpecDev(spec);
        const snap = findSnap(dev.id);
        const groups: Record<string, ParamSpec[]> = {};
        for (const param of spec.parameters) {
          const list = groups[param.group] ?? [];
          list.push(param);
          groups[param.group] = list;
        }
        return (
          <div key={dev.id} className="card">
            <div className="card-head">
              <div>
                <h3>{dev.name}</h3>
                <span className="muted">
                  {dev.id} | pacing {dev.min_frame_interval_ms} ms
                </span>
              </div>
              <ActionBtn
                className="btn btn-secondary"
                label="Sync Patch Snapshot"
                title="Send configured patch dump request frame to hardware"
                onClick={(): void => props.onRequestSnapshot(dev.id)}
              />
            </div>
            {mapEntries(groups).map(([grpName, list]) => (
              <div key={grpName} className="param-group">
                <h4>{grpName}</h4>
                <div className="param-grid">
                  {list.map((param) => {
                    const currRaw = snap?.param_raw[param.id] ?? 0;
                    const currPhys = snap?.param_phys[param.id];
                    const bounds = paramBounds(param);
                    return (
                      <div key={param.id} className="param-card">
                        <div className="param-label">
                          <span>{param.label}</span>
                          <span className="mono">
                            {formatParamReadout(param, currRaw, currPhys)}
                          </span>
                        </div>
                        {param.scale.kind === "Toggle" ? (
                          <ActionBtn
                            className={
                              currRaw === param.scale.on_raw
                                ? "btn btn-accent"
                                : "btn btn-secondary"
                            }
                            label={currRaw === param.scale.on_raw ? "ON" : "OFF"}
                            title="Toggle parameter state"
                            onClick={(): void => {
                              const next =
                                param.scale.kind === "Toggle"
                                  ? currRaw === param.scale.on_raw
                                    ? param.scale.off_raw
                                    : param.scale.on_raw
                                  : 0;
                              props.onParamChange(dev.id, param.id, next);
                            }}
                          />
                        ) : param.scale.kind === "Enum" ? (
                          <SelectInput
                            currVal={`${currRaw}`}
                            opts={param.scale.options.map((opt) => ({
                              val: `${opt.raw}`,
                              label: opt.label,
                            }))}
                            onValChange={(val): void => {
                              props.onParamChange(dev.id, param.id, parseInt(val, 10));
                            }}
                          />
                        ) : (
                          <RangeInput
                            min={bounds.min}
                            max={bounds.max}
                            step={1}
                            currVal={currRaw}
                            disabled={false}
                            onValChange={(val): void => {
                              props.onParamChange(dev.id, param.id, Math.round(val));
                            }}
                          />
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            ))}
          </div>
        );
      })}

      <div className="card">
        <h3>Any-to-Any Routing Matrix</h3>
        <div className="row-gap">
          <SelectInput
            currVal={srcDevId}
            opts={props.specs.map((spec) => {
              const id = getSpecDev(spec).id;
              return { val: id, label: id };
            })}
            onValChange={setSrcDevId}
          />
          <SelectInput
            currVal={srcParamId}
            opts={(props.specs.find((s) => getSpecDev(s).id === srcDevId)?.parameters ?? []).map(
              (p) => ({
                val: p.id,
                label: p.id,
              }),
            )}
            onValChange={setSrcParamId}
          />
          <span className="muted">-&gt;</span>
          <SelectInput
            currVal={dstDevId}
            opts={props.specs.map((spec) => {
              const id = getSpecDev(spec).id;
              return { val: id, label: id };
            })}
            onValChange={setDstDevId}
          />
          <SelectInput
            currVal={dstParamId}
            opts={(props.specs.find((s) => getSpecDev(s).id === dstDevId)?.parameters ?? []).map(
              (p) => ({
                val: p.id,
                label: p.id,
              }),
            )}
            onValChange={setDstParamId}
          />
          <ActionBtn
            className={invertRoute ? "btn btn-accent" : "btn btn-secondary"}
            label={invertRoute ? "Inverted" : "Normal"}
            title="Invert route polarity"
            onClick={(): void => setInvertRoute(!invertRoute)}
          />
          <ActionBtn
            className="btn btn-primary"
            label="Add Route"
            title="Add cross-device mapping rule"
            onClick={(): void =>
              props.onAddRoute({
                src_dev_id: srcDevId,
                src_param_id: srcParamId,
                dst_dev_id: dstDevId,
                dst_param_id: dstParamId,
                invert: invertRoute,
              })
            }
          />
        </div>
        <div className="top-gap">
          {props.routes.map((rule, idx) => (
            <div
              key={`${rule.src_dev_id}:${rule.src_param_id}->${rule.dst_dev_id}:${rule.dst_param_id}:${rule.invert ? "inv" : "dir"}`}
              className="route-row"
            >
              <span>
                {rule.src_dev_id}.{rule.src_param_id} -&gt; {rule.dst_dev_id}.{rule.dst_param_id}{" "}
                {rule.invert ? "(inv)" : ""}
              </span>
              <ActionBtn
                className="btn btn-danger"
                label="Remove"
                title="Delete route"
                onClick={(): void => props.onRemoveRoute(idx)}
              />
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}
