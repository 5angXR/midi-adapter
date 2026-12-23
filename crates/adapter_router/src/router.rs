use alloc::collections::BTreeMap;
use alloc::string::String as StrBuf;
use alloc::vec::Vec;

use adapter_core::spec::verify_and_unpack;
use adapter_core::{
    LogicalFrame, MidiSpec, ParamBinding, PluginHost, ScaleSpec, encode_logical_frame,
    parse_hex_bytes, raw_to_phys,
};
use serde::{Deserialize, Serialize};

use crate::error::RouterError;
use crate::scheduler::CoalescingScheduler;

/// Declarative cross-device parameter routing rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteRule {
    pub src_dev_id: StrBuf,
    pub src_param_id: StrBuf,
    pub dst_dev_id: StrBuf,
    pub dst_param_id: StrBuf,
    pub invert: bool,
}

/// Serializable snapshot of a registered device's current parameter state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DevSnap {
    pub dev_id: StrBuf,
    pub dev_name: StrBuf,
    pub param_raw: BTreeMap<StrBuf, i64>,
    pub param_phys: BTreeMap<StrBuf, f64>,
}

#[derive(Debug, Clone)]
struct DevNode {
    spec: MidiSpec,
    param_raw: BTreeMap<StrBuf, i64>,
    param_phys: BTreeMap<StrBuf, f64>,
    snapshot_cache: BTreeMap<StrBuf, Vec<u8>>,
}

/// Pure `#![no_std]` device capability graph, Any-to-Any router, and coalescing pump.
#[derive(Debug, Clone, Default)]
pub struct RouterEngine {
    devs: BTreeMap<StrBuf, DevNode>,
    routes: Vec<RouteRule>,
    scheduler: CoalescingScheduler,
}

impl RouterEngine {
    /// Creates an empty router engine.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or replaces a device spec and configures its outbound pacing interval.
    pub fn register_dev(&mut self, spec: MidiSpec) {
        let dev_id = spec.dev.id.clone();
        self.scheduler
            .set_dev_pacing(&dev_id, spec.dev.min_frame_interval_ms);
        self.devs.insert(
            dev_id,
            DevNode {
                spec,
                param_raw: BTreeMap::new(),
                param_phys: BTreeMap::new(),
                snapshot_cache: BTreeMap::new(),
            },
        );
    }

    /// Adds a validated Any-to-Any routing rule between two registered parameters.
    pub fn add_route(&mut self, rule: RouteRule) -> Result<(), RouterError> {
        let src = self
            .devs
            .get(&rule.src_dev_id)
            .ok_or_else(|| RouterError::UnknownDev(rule.src_dev_id.clone()))?;
        let _ = src.spec.find_param(&rule.src_param_id)?;
        let dst = self
            .devs
            .get(&rule.dst_dev_id)
            .ok_or_else(|| RouterError::UnknownDev(rule.dst_dev_id.clone()))?;
        let _ = dst.spec.find_param(&rule.dst_param_id)?;
        self.routes.push(rule);
        Ok(())
    }

    /// Removes a routing rule by index, returning `true` if removed.
    pub fn remove_route(&mut self, idx: usize) -> bool {
        if idx < self.routes.len() {
            self.routes.remove(idx);
            true
        } else {
            false
        }
    }

    /// Removes a registered device and any routes referencing it.
    pub fn remove_dev(&mut self, dev_id: &str) -> bool {
        let removed = self.devs.remove(dev_id).is_some();
        if removed {
            self.routes
                .retain(|rule| rule.src_dev_id != dev_id && rule.dst_dev_id != dev_id);
        }
        removed
    }

    /// Returns all currently registered routing rules.
    pub fn routes(&self) -> &[RouteRule] {
        &self.routes
    }

    /// Returns a serializable snapshot of all registered devices and parameter states.
    pub fn snapshots(&self) -> Vec<DevSnap> {
        self.devs
            // ast-grep-ignore: rust-naming-value
            .values()
            .map(|node| DevSnap {
                dev_id: node.spec.dev.id.clone(),
                dev_name: node.spec.dev.name.clone(),
                param_raw: node.param_raw.clone(),
                param_phys: node.param_phys.clone(),
            })
            .collect()
    }

    /// Looks up a registered device spec by identifier.
    pub fn dev_spec(&self, dev_id: &str) -> Option<&MidiSpec> {
        self.devs.get(dev_id).map(|node| &node.spec)
    }

    /// Sets a parameter raw value, updates state graph, and enqueues coalesced wire bytes.
    pub fn set_param_raw(
        &mut self,
        dev_id: &str,
        param_id: &str,
        raw_val: i64,
        host: &dyn PluginHost,
    ) -> Result<(), RouterError> {
        let node = self
            .devs
            .get_mut(dev_id)
            .ok_or_else(|| RouterError::UnknownDev(StrBuf::from(dev_id)))?;
        let param = node.spec.find_param(param_id)?;
        let phys_val = raw_to_phys(&param.scale, raw_val).unwrap_or(raw_val as f64);

        let wire_bytes = match &param.binding {
            ParamBinding::SysEx(sysex)
                if sysex.write_envelope.is_none() && sysex.snapshot_envelope.is_some() =>
            {
                let env_name = sysex.snapshot_envelope.as_deref().unwrap_or("");
                let cached = node.snapshot_cache.get(env_name).ok_or_else(|| {
                    adapter_core::CoreError::UnknownEnvelope(StrBuf::from(env_name))
                })?;
                let patched =
                    node.spec
                        .patch_dump_rmw(env_name, cached, &[(param_id, raw_val)], host)?;
                node.snapshot_cache
                    .insert(StrBuf::from(env_name), patched.clone());
                patched
            }
            _ => {
                let frame = node.spec.encode_param_frame(param_id, raw_val, host)?;
                encode_logical_frame(&frame)
            }
        };

        node.param_raw.insert(StrBuf::from(param_id), raw_val);
        node.param_phys.insert(StrBuf::from(param_id), phys_val);
        self.scheduler.enqueue_param(dev_id, param_id, wire_bytes);
        Ok(())
    }

    /// Processes an inbound `LogicalFrame`, updates state, triggers PC snapshot resyncs,
    /// and propagates matching Any-to-Any routes.
    pub fn on_inbound_frame(
        &mut self,
        dev_id: &str,
        frame: &LogicalFrame,
        host: &dyn PluginHost,
    ) -> Result<Vec<(StrBuf, i64)>, RouterError> {
        let (updates, urgent_reqs) = {
            let node = self
                .devs
                .get_mut(dev_id)
                .ok_or_else(|| RouterError::UnknownDev(StrBuf::from(dev_id)))?;
            let mut urgent = Vec::new();
            if matches!(frame, LogicalFrame::Pc { .. }) {
                // ast-grep-ignore: rust-naming-value
                for env in node.spec.envelopes.values() {
                    if let Some(req_hex) = &env.request_frame {
                        urgent.push(parse_hex_bytes(req_hex)?);
                    }
                }
            }
            if let LogicalFrame::SysEx(wire) = frame {
                cache_matching_snapshot(node, wire, host);
            }
            let decoded = node.spec.decode_inbound(frame, host)?;
            for (param_id, raw_val) in &decoded {
                let phys_val = node
                    .spec
                    .find_param(param_id)
                    .ok()
                    .and_then(|param| raw_to_phys(&param.scale, *raw_val).ok())
                    .unwrap_or(*raw_val as f64);
                node.param_raw.insert(param_id.clone(), *raw_val);
                node.param_phys.insert(param_id.clone(), phys_val);
            }
            (decoded, urgent)
        };

        for req in urgent_reqs {
            self.scheduler.enqueue_urgent(dev_id, req);
        }

        // Propagate Any-to-Any routing rules across normalized 0..=1 domain.
        let mut routed_calls = Vec::new();
        for (src_param_id, src_raw) in &updates {
            for rule in &self.routes {
                if rule.src_dev_id == dev_id
                    && &rule.src_param_id == src_param_id
                    && let Some(dst_raw) = map_route_raw(&self.devs, rule, *src_raw)
                {
                    routed_calls.push((
                        rule.dst_dev_id.clone(),
                        rule.dst_param_id.clone(),
                        dst_raw,
                    ));
                }
            }
        }
        for (dst_dev, dst_param, dst_raw) in routed_calls {
            self.set_param_raw(&dst_dev, &dst_param, dst_raw, host)?;
        }

        Ok(updates)
    }

    /// Emits ready outbound frames honoring per-device coalescing and pacing intervals.
    pub fn poll_outbound(&mut self, now_ms: u64) -> Vec<(StrBuf, Vec<u8>)> {
        self.scheduler.poll_ready(now_ms)
    }

    /// Returns count of frames currently waiting in the scheduler.
    pub fn pending_cnt(&self) -> usize {
        self.scheduler.pending_cnt()
    }
}

fn cache_matching_snapshot(node: &mut DevNode, wire: &[u8], host: &dyn PluginHost) {
    for (env_name, env) in &node.spec.envelopes {
        let is_snapshot = node.spec.parameters.iter().any(|param| {
            matches!(
                &param.binding,
                ParamBinding::SysEx(sysex) if sysex.snapshot_envelope.as_deref() == Some(env_name.as_str())
            )
        });
        if is_snapshot && verify_and_unpack(env, wire, host).is_ok() {
            node.snapshot_cache.insert(env_name.clone(), wire.to_vec());
        }
    }
}

fn map_route_raw(devs: &BTreeMap<StrBuf, DevNode>, rule: &RouteRule, src_raw: i64) -> Option<i64> {
    let src_scale = &devs
        .get(&rule.src_dev_id)?
        .spec
        .find_param(&rule.src_param_id)
        .ok()?
        .scale;
    let dst_scale = &devs
        .get(&rule.dst_dev_id)?
        .spec
        .find_param(&rule.dst_param_id)
        .ok()?
        .scale;
    let norm = raw_to_norm(src_scale, src_raw)?;
    let shaped = if rule.invert { 1.0 - norm } else { norm };
    Some(norm_to_raw(dst_scale, shaped))
}

fn raw_to_norm(scale: &ScaleSpec, raw: i64) -> Option<f64> {
    match scale {
        ScaleSpec::Linear {
            raw_min, raw_max, ..
        }
        | ScaleSpec::Log {
            raw_min, raw_max, ..
        } => {
            if raw_max == raw_min {
                return None;
            }
            Some(((raw - raw_min) as f64 / (raw_max - raw_min) as f64).clamp(0.0, 1.0))
        }
        ScaleSpec::Toggle { off_raw, on_raw } => {
            if raw == *on_raw {
                Some(1.0)
            } else if raw == *off_raw {
                Some(0.0)
            } else {
                None
            }
        }
        ScaleSpec::Enum { options } => {
            if options.len() <= 1 {
                return Some(0.0);
            }
            let pos = options.iter().position(|opt| opt.raw == raw)?;
            Some(pos as f64 / (options.len() - 1) as f64)
        }
    }
}

fn norm_to_raw(scale: &ScaleSpec, norm: f64) -> i64 {
    let clamped = norm.clamp(0.0, 1.0);
    match scale {
        ScaleSpec::Linear {
            raw_min, raw_max, ..
        }
        | ScaleSpec::Log {
            raw_min, raw_max, ..
        } => {
            let span = (*raw_max - *raw_min) as f64;
            (*raw_min as f64 + clamped * span + 0.5) as i64
        }
        ScaleSpec::Toggle { off_raw, on_raw } => {
            if clamped >= 0.5 {
                *on_raw
            } else {
                *off_raw
            }
        }
        ScaleSpec::Enum { options } => {
            if options.is_empty() {
                return 0;
            }
            let idx = (clamped * (options.len() - 1) as f64 + 0.5) as usize;
            options[idx.min(options.len() - 1)].raw
        }
    }
}
