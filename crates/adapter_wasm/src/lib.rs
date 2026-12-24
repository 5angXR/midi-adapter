use std::cell::RefCell;
use std::collections::BTreeMap;
use std::string::String as StrBuf;
use std::vec::Vec;

use adapter_core::framing::format_hex_bytes;
use adapter_core::{
    CoreError, DryRunDiff, Endian, FrameSpan, IntegritySpec, MidiSpec, MidiStreamParser,
    ParamBinding, ParserCfg, PluginHost, ScaleSpec, StreamTransform, TransactionRunner, TxEvt,
    TxProgressSnap, TxRunMode, UsbDir, parse_hex_bytes, parse_pcap_usb_midi, plan_transaction,
    raw_to_phys, verify_dry_run,
};
use adapter_infer::{
    ColProfile, ColRole, DirectedFrame, DissectReport, FrameAssistReport, InferredParam,
    LearnerCtx, LearnerFinding, LearnerRegistry, MergeParamArgs, SynthSpecArgs, TimestampedFrame,
    UserAnnotations, build_midpoint_replay, cluster_active_frames, dissect_capture,
    infer_monotonic_sweep, infer_snapshot_diff, infer_switch_toggle, inspect_frames,
    learn_quiet_mask, merge_learned_param, profile_cluster, solve_integrity, synthesize_midispec,
    synthesize_tx_spec,
};
use adapter_router::{DevSnap, RouteRule, RouterEngine};
use serde::{Deserialize, Serialize};

thread_local! {
    static WASM_IN_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static WASM_OUT_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static WASM_PLUGIN_OUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static WASM_ENGINE: RefCell<WasmWorkbench> = RefCell::new(WasmWorkbench::new());
}

#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
#[link(wasm_import_module = "env")]
unsafe extern "C" {
    fn host_plugin_xform(plugin_id: u32, is_pack: u32, ptr: *const u8, len: usize) -> i32;
}

/// Plugin host delegating `WasmHook` transforms synchronously to the JS host runner on `wasm32`.
#[derive(Debug, Clone, Copy, Default)]
pub struct JsBridgePluginHost;

impl PluginHost for JsBridgePluginHost {
    fn pack_hook(&self, plugin_id: u16, raw: &[u8]) -> Result<Vec<u8>, CoreError> {
        invoke_js_plugin(plugin_id, 1, raw)
    }

    fn unpack_hook(&self, plugin_id: u16, src: &[u8]) -> Result<Vec<u8>, CoreError> {
        invoke_js_plugin(plugin_id, 0, src)
    }
}

#[cfg(target_arch = "wasm32")]
fn invoke_js_plugin(plugin_id: u16, is_pack: u32, data: &[u8]) -> Result<Vec<u8>, CoreError> {
    // SAFETY: `data.as_ptr()` and `data.len()` refer to a valid immutable slice for the duration
    // of the synchronous JS host import call, which reads input bytes and writes output bytes into
    // `WASM_PLUGIN_OUT` via `wasm_prepare_plugin_out` without retaining the input pointer.
    #[allow(unsafe_code)]
    let ok = unsafe { host_plugin_xform(u32::from(plugin_id), is_pack, data.as_ptr(), data.len()) };
    if ok != 1 {
        return Err(CoreError::PluginUnavailable { plugin_id });
    }
    Ok(WASM_PLUGIN_OUT.with(|cell| cell.borrow().clone()))
}

#[cfg(not(target_arch = "wasm32"))]
fn invoke_js_plugin(plugin_id: u16, _is_pack: u32, _data: &[u8]) -> Result<Vec<u8>, CoreError> {
    Err(CoreError::PluginUnavailable { plugin_id })
}

/// JSON-RPC request envelope handled by `adapter_wasm`.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WasmReq {
    LoadSpec {
        toml: StrBuf,
    },
    SetParam {
        dev_id: StrBuf,
        param_id: StrBuf,
        raw_val: i64,
    },
    AddRoute {
        src_dev_id: StrBuf,
        src_param_id: StrBuf,
        dst_dev_id: StrBuf,
        dst_param_id: StrBuf,
        invert: bool,
    },
    FeedInbound {
        dev_id: StrBuf,
        bytes: Vec<u8>,
    },
    PollOutbound {
        now_ms: u64,
    },
    ParsePcap {
        bytes: Vec<u8>,
    },
    AnalyzeCapture {
        quiet_frames: Vec<QuietFrameDto>,
        active_frames: Vec<Vec<u8>>,
    },
    InferCausal {
        mode: StrBuf,
        payloads: Vec<Vec<u8>>,
        toggle_states: Option<Vec<bool>>,
        base_dump: Option<Vec<u8>>,
        tweaked_dump: Option<Vec<u8>>,
        transforms: Option<Vec<StreamTransform>>,
        endian: Option<Endian>,
    },
    ExportSpec {
        dev_id: StrBuf,
        dev_name: StrBuf,
        sample_frame: Vec<u8>,
        payload_span: FrameSpan,
        integrity: IntegritySpec,
        param_id: StrBuf,
        inferred: InferredParamDto,
        min_val: i64,
        max_val: i64,
    },
    MergeLearnedParam {
        existing_toml: Option<StrBuf>,
        dev_id: StrBuf,
        dev_name: StrBuf,
        sample_frame: Vec<u8>,
        payload_span: FrameSpan,
        integrity: Option<IntegritySpec>,
        param_id: StrBuf,
        param_label: StrBuf,
        param_group: StrBuf,
        scale: ScaleSpec,
        inferred: InferredParamDto,
        is_snapshot: bool,
    },
    RemoveRoute {
        idx: usize,
    },
    RequestSnapshot {
        dev_id: StrBuf,
    },
    LearnTransactions {
        frames: Vec<DirectedFrame>,
        annotations: UserAnnotations,
    },
    InspectFrames {
        frames: Vec<DirectedFrame>,
        annotations: UserAnnotations,
    },
    DissectCapture {
        frames: Vec<DirectedFrame>,
        annotations: UserAnnotations,
        findings: Vec<LearnerFinding>,
    },
    SynthesizeTxSpec {
        existing_toml: Option<StrBuf>,
        dev_id: StrBuf,
        dev_name: StrBuf,
        tx_id: StrBuf,
        tx_name: StrBuf,
        findings: Vec<LearnerFinding>,
    },
    PlanTransaction {
        toml: StrBuf,
        tx_id: StrBuf,
        payload: Vec<u8>,
        recorded_host_frames: Vec<Vec<u8>>,
    },
    TxStart {
        toml: StrBuf,
        tx_id: StrBuf,
        payload: Vec<u8>,
        mode: TxRunMode,
        now_ms: u64,
    },
    TxStep {
        now_ms: u64,
    },
    TxInbound {
        bytes: Vec<u8>,
        now_ms: u64,
    },
    TxPollTimeout {
        now_ms: u64,
    },
    TxAbort {
        reason: StrBuf,
    },
    GetState,
}

#[derive(Debug, Clone, Serialize)]
pub struct LearnerInfoDto {
    pub id: StrBuf,
    pub desc: StrBuf,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlannedFrameDto {
    pub idx: usize,
    pub label: StrBuf,
    pub send_hex: StrBuf,
    pub send_bytes: Vec<u8>,
    pub expect_mask: Option<StrBuf>,
    pub timeout_ms: u64,
    pub retries: u8,
    pub wait_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuietFrameDto {
    pub ts_ms: u64,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InferredParamDto {
    pub transform: StreamTransform,
    pub lens: adapter_core::BitLens,
    pub min_val: i64,
    pub max_val: i64,
    pub score: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WireFrameDto {
    pub dev_id: StrBuf,
    pub bytes: Vec<u8>,
    pub hex: StrBuf,
}

#[derive(Debug, Clone, Serialize)]
pub struct PcapEvtDto {
    pub dir: StrBuf,
    pub bus: u16,
    pub dev_addr: u16,
    pub ts_us: u64,
    pub cable: u8,
    pub bytes: Vec<u8>,
    pub hex: StrBuf,
}

#[derive(Debug, Clone, Serialize)]
pub struct ColProfileDto {
    pub col: usize,
    pub entropy_bits: f64,
    pub avalanche_ratio: f64,
    pub role: StrBuf,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClusterAnalysisDto {
    pub frame_len: usize,
    pub frame_cnt: usize,
    pub static_prefix: Vec<u8>,
    pub frames: Vec<Vec<u8>>,
    pub profiles: Vec<ColProfileDto>,
    pub integrity: Option<IntegritySpec>,
    pub is_canonical_crc: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ParamUpdateDto {
    pub param_id: StrBuf,
    pub raw_val: i64,
    pub phys_val: f64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum WasmResp {
    SpecLoaded {
        spec: MidiSpec,
        devs: Vec<DevSnap>,
        routes: Vec<RouteRule>,
    },
    State {
        devs: Vec<DevSnap>,
        routes: Vec<RouteRule>,
        pending_cnt: usize,
    },
    Outbound {
        frames: Vec<WireFrameDto>,
        pending_cnt: usize,
    },
    Inbound {
        updates: Vec<ParamUpdateDto>,
        pending_cnt: usize,
    },
    PcapParsed {
        format: StrBuf,
        evts: Vec<PcapEvtDto>,
    },
    CaptureAnalyzed {
        bg_pattern_cnt: usize,
        clusters: Vec<ClusterAnalysisDto>,
    },
    CausalResult {
        candidates: Vec<InferredParamDto>,
        snapshot_lens: Option<adapter_core::BitLens>,
    },
    SpecExported {
        toml: StrBuf,
        replay_bytes: Vec<u8>,
        replay_hex: StrBuf,
    },
    TxLearned {
        learners: Vec<LearnerInfoDto>,
        findings: Vec<LearnerFinding>,
    },
    FramesInspected {
        report: FrameAssistReport,
    },
    CaptureDissected {
        report: DissectReport,
    },
    TxPlanned {
        frames: Vec<PlannedFrameDto>,
        diff: Option<DryRunDiff>,
    },
    TxRunnerEvt {
        snap: TxProgressSnap,
        evt_kind: StrBuf,
        send_bytes: Option<Vec<u8>>,
        send_hex: StrBuf,
        detail: StrBuf,
    },
    Err {
        detail: StrBuf,
    },
}

/// Self-contained browser/native WASM workbench wrapping core, infer, and router crates.
pub struct WasmWorkbench {
    router: RouterEngine,
    parsers: BTreeMap<StrBuf, MidiStreamParser>,
    registry: LearnerRegistry,
    tx_runner: Option<TransactionRunner>,
}

impl WasmWorkbench {
    /// Creates an empty workbench instance.
    pub fn new() -> Self {
        Self {
            router: RouterEngine::new(),
            parsers: BTreeMap::new(),
            registry: LearnerRegistry::with_defaults(),
            tx_runner: None,
        }
    }

    /// Executes a single JSON request string and returns a JSON response string.
    pub fn exec_json_str(&mut self, req_json: &str) -> StrBuf {
        let req: WasmReq = match serde_json::from_str(req_json) {
            Ok(parsed) => parsed,
            Err(err) => {
                return serialize_resp(&WasmResp::Err {
                    detail: format!("{err}"),
                });
            }
        };
        let resp = self.dispatch(req);
        serialize_resp(&resp)
    }

    fn dispatch(&mut self, req: WasmReq) -> WasmResp {
        let host = JsBridgePluginHost;
        match req {
            WasmReq::LoadSpec { toml } => self.handle_load_spec(&toml),
            WasmReq::SetParam {
                dev_id,
                param_id,
                raw_val,
            } => match self
                .router
                .set_param_raw(&dev_id, &param_id, raw_val, &host)
            {
                Ok(()) => self.state_resp(),
                Err(err) => WasmResp::Err {
                    detail: format!("{err}"),
                },
            },
            WasmReq::AddRoute {
                src_dev_id,
                src_param_id,
                dst_dev_id,
                dst_param_id,
                invert,
            } => self.handle_add_route(RouteRule {
                src_dev_id,
                src_param_id,
                dst_dev_id,
                dst_param_id,
                invert,
            }),
            WasmReq::FeedInbound { dev_id, bytes } => self.handle_feed_inbound(&dev_id, &bytes),
            WasmReq::PollOutbound { now_ms } => {
                let frames = self
                    .router
                    .poll_outbound(now_ms)
                    .into_iter()
                    .map(|(dev_id, bytes)| WireFrameDto {
                        hex: format_hex_bytes(&bytes),
                        dev_id,
                        bytes,
                    })
                    .collect();
                WasmResp::Outbound {
                    frames,
                    pending_cnt: self.router.pending_cnt(),
                }
            }
            WasmReq::ParsePcap { bytes } => handle_parse_pcap(&bytes),
            WasmReq::AnalyzeCapture {
                quiet_frames,
                active_frames,
            } => handle_analyze_capture(&quiet_frames, &active_frames),
            WasmReq::InferCausal {
                mode,
                payloads,
                toggle_states,
                base_dump,
                tweaked_dump,
                transforms,
                endian,
            } => handle_infer_causal(
                &mode,
                &payloads,
                toggle_states.as_deref(),
                base_dump.as_deref(),
                tweaked_dump.as_deref(),
                transforms.as_deref(),
                endian.unwrap_or(Endian::Little),
            ),
            WasmReq::ExportSpec {
                dev_id,
                dev_name,
                sample_frame,
                payload_span,
                integrity,
                param_id,
                inferred,
                min_val,
                max_val,
            } => handle_export_spec(ExportSpecArgs {
                dev_id: &dev_id,
                dev_name: &dev_name,
                sample_frame: &sample_frame,
                payload_span,
                integrity,
                param_id: &param_id,
                inferred: &inferred,
                min_val,
                max_val,
            }),
            WasmReq::MergeLearnedParam {
                existing_toml,
                dev_id,
                dev_name,
                sample_frame,
                payload_span,
                integrity,
                param_id,
                param_label,
                param_group,
                scale,
                inferred,
                is_snapshot,
            } => handle_merge_param(MergeReqArgs {
                existing_toml: existing_toml.as_deref(),
                dev_id: &dev_id,
                dev_name: &dev_name,
                sample_frame: &sample_frame,
                payload_span,
                integrity,
                param_id: &param_id,
                param_label: &param_label,
                param_group: &param_group,
                scale,
                inferred: &inferred,
                is_snapshot,
            }),
            WasmReq::RemoveRoute { idx } => {
                let _ = self.router.remove_route(idx);
                self.state_resp()
            }
            WasmReq::RequestSnapshot { dev_id } => self.handle_request_snapshot(&dev_id),
            WasmReq::LearnTransactions {
                frames,
                annotations,
            } => {
                let learners = self
                    .registry
                    .list_learners()
                    .into_iter()
                    .map(|(id, desc)| LearnerInfoDto { id, desc })
                    .collect();
                let findings = self.registry.run_all(&LearnerCtx {
                    frames: &frames,
                    annotations: &annotations,
                });
                WasmResp::TxLearned { learners, findings }
            }
            WasmReq::InspectFrames {
                frames,
                annotations,
            } => WasmResp::FramesInspected {
                report: inspect_frames(&frames, &annotations),
            },
            WasmReq::DissectCapture {
                frames,
                annotations,
                findings,
            } => WasmResp::CaptureDissected {
                report: dissect_capture(&frames, &annotations, &findings),
            },
            WasmReq::SynthesizeTxSpec {
                existing_toml,
                dev_id,
                dev_name,
                tx_id,
                tx_name,
                findings,
            } => handle_synthesize_tx(
                existing_toml.as_deref(),
                &dev_id,
                &dev_name,
                &tx_id,
                &tx_name,
                &findings,
            ),
            WasmReq::PlanTransaction {
                toml,
                tx_id,
                payload,
                recorded_host_frames,
            } => handle_plan_tx(&toml, &tx_id, &payload, &recorded_host_frames, &host),
            WasmReq::TxStart {
                toml,
                tx_id,
                payload,
                mode,
                now_ms,
            } => self.handle_tx_start(&toml, &tx_id, &payload, mode, now_ms, &host),
            WasmReq::TxStep { now_ms } => self.handle_tx_step(now_ms),
            WasmReq::TxInbound { bytes, now_ms } => self.handle_tx_inbound(&bytes, now_ms),
            WasmReq::TxPollTimeout { now_ms } => self.handle_tx_timeout(now_ms),
            WasmReq::TxAbort { reason } => self.handle_tx_abort(&reason),
            WasmReq::GetState => self.state_resp(),
        }
    }

    fn handle_tx_start(
        &mut self,
        toml: &str,
        tx_id: &str,
        payload: &[u8],
        mode: TxRunMode,
        now_ms: u64,
        host: &dyn PluginHost,
    ) -> WasmResp {
        let spec = match MidiSpec::from_toml(toml) {
            Ok(parsed) => parsed,
            Err(err) => {
                return WasmResp::Err {
                    detail: format!("{err}"),
                };
            }
        };
        let planned = match plan_transaction(&spec, tx_id, payload, host) {
            Ok(list) => list,
            Err(err) => {
                return WasmResp::Err {
                    detail: format!("{err}"),
                };
            }
        };
        let mut runner = TransactionRunner::new(StrBuf::from(tx_id), planned, mode);
        let evt = match mode {
            TxRunMode::Continuous => runner.advance_step(now_ms),
            TxRunMode::Step => TxEvt::None,
        };
        let resp = map_tx_evt(&runner, evt);
        self.tx_runner = Some(runner);
        resp
    }

    fn handle_tx_step(&mut self, now_ms: u64) -> WasmResp {
        let Some(runner) = &mut self.tx_runner else {
            return WasmResp::Err {
                detail: StrBuf::from("no active transaction runner"),
            };
        };
        let evt = runner.advance_step(now_ms);
        map_tx_evt(runner, evt)
    }

    fn handle_tx_inbound(&mut self, bytes: &[u8], now_ms: u64) -> WasmResp {
        let Some(runner) = &mut self.tx_runner else {
            return WasmResp::Err {
                detail: StrBuf::from("no active transaction runner"),
            };
        };
        let evt = runner.on_inbound(bytes, now_ms);
        map_tx_evt(runner, evt)
    }

    fn handle_tx_timeout(&mut self, now_ms: u64) -> WasmResp {
        let Some(runner) = &mut self.tx_runner else {
            return WasmResp::Err {
                detail: StrBuf::from("no active transaction runner"),
            };
        };
        let evt = runner.poll_timeout(now_ms);
        map_tx_evt(runner, evt)
    }

    fn handle_tx_abort(&mut self, reason: &str) -> WasmResp {
        let Some(runner) = &mut self.tx_runner else {
            return WasmResp::Err {
                detail: StrBuf::from("no active transaction runner"),
            };
        };
        let evt = runner.abort(reason);
        map_tx_evt(runner, evt)
    }

    fn handle_load_spec(&mut self, toml: &str) -> WasmResp {
        let spec = match MidiSpec::from_toml(toml) {
            Ok(parsed) => parsed,
            Err(err) => {
                return WasmResp::Err {
                    detail: format!("{err}"),
                };
            }
        };
        let dev_id = spec.dev.id.clone();
        let cc14_msb_mask = spec
            .parameters
            .iter()
            .fold(0u32, |mask, param| match param.binding {
                ParamBinding::Cc14 { msb_cc, .. } if msb_cc < 32 => mask | (1u32 << msb_cc),
                _ => mask,
            });
        let nrpn_14bit = spec
            .parameters
            .iter()
            .any(|param| matches!(param.binding, ParamBinding::Nrpn { is_14bit: true, .. }));
        self.parsers.insert(
            dev_id,
            MidiStreamParser::new(ParserCfg {
                cc14_msb_mask,
                enable_nrpn: true,
                nrpn_14bit,
                chunk_rules: Vec::new(),
            }),
        );
        self.router.register_dev(spec.clone());
        WasmResp::SpecLoaded {
            spec,
            devs: self.router.snapshots(),
            routes: self.router.routes().to_vec(),
        }
    }

    fn handle_add_route(&mut self, rule: RouteRule) -> WasmResp {
        match self.router.add_route(rule) {
            Ok(()) => self.state_resp(),
            Err(err) => WasmResp::Err {
                detail: format!("{err}"),
            },
        }
    }

    fn handle_feed_inbound(&mut self, dev_id: &str, bytes: &[u8]) -> WasmResp {
        let host = JsBridgePluginHost;
        let parser = self.parsers.entry(StrBuf::from(dev_id)).or_insert_with(|| {
            MidiStreamParser::new(ParserCfg {
                cc14_msb_mask: 0,
                enable_nrpn: true,
                nrpn_14bit: true,
                chunk_rules: Vec::new(),
            })
        });
        let frames = parser.feed(bytes);
        let mut updates = Vec::new();
        for frame in &frames {
            let decoded = match self.router.on_inbound_frame(dev_id, frame, &host) {
                Ok(list) => list,
                Err(err) => {
                    return WasmResp::Err {
                        detail: format!("{err}"),
                    };
                }
            };
            for (param_id, raw_val) in decoded {
                let phys_val = self
                    .router
                    .dev_spec(dev_id)
                    .and_then(|spec| spec.find_param(&param_id).ok())
                    .and_then(|param| raw_to_phys(&param.scale, raw_val).ok())
                    .unwrap_or(raw_val as f64);
                updates.push(ParamUpdateDto {
                    param_id,
                    raw_val,
                    phys_val,
                });
            }
        }
        WasmResp::Inbound {
            updates,
            pending_cnt: self.router.pending_cnt(),
        }
    }

    fn handle_request_snapshot(&self, dev_id: &str) -> WasmResp {
        let Some(spec) = self.router.dev_spec(dev_id) else {
            return WasmResp::Err {
                detail: format!("unknown device: {dev_id}"),
            };
        };
        let mut frames = Vec::new();
        // ast-grep-ignore: rust-naming-value
        for env in spec.envelopes.values() {
            if let Some(req_hex) = &env.request_frame {
                match parse_hex_bytes(req_hex) {
                    Ok(bytes) => frames.push(WireFrameDto {
                        dev_id: StrBuf::from(dev_id),
                        hex: format_hex_bytes(&bytes),
                        bytes,
                    }),
                    Err(err) => {
                        return WasmResp::Err {
                            detail: format!("{err}"),
                        };
                    }
                }
            }
        }
        WasmResp::Outbound {
            frames,
            pending_cnt: self.router.pending_cnt(),
        }
    }

    fn state_resp(&self) -> WasmResp {
        WasmResp::State {
            devs: self.router.snapshots(),
            routes: self.router.routes().to_vec(),
            pending_cnt: self.router.pending_cnt(),
        }
    }
}

impl Default for WasmWorkbench {
    fn default() -> Self {
        Self::new()
    }
}

fn handle_parse_pcap(bytes: &[u8]) -> WasmResp {
    let (fmt, evts) = match parse_pcap_usb_midi(bytes) {
        Ok(res) => res,
        Err(err) => {
            return WasmResp::Err {
                detail: format!("{err}"),
            };
        }
    };
    let fmt_name = match fmt {
        adapter_core::PcapFormat::ClassicPcap => "pcap",
        adapter_core::PcapFormat::PcapNg => "pcapng",
    };
    let mapped = evts
        .into_iter()
        .map(|evt| PcapEvtDto {
            dir: match evt.dir {
                UsbDir::HostToDev => StrBuf::from("host_to_dev"),
                UsbDir::DevToHost => StrBuf::from("dev_to_host"),
            },
            bus: evt.bus,
            dev_addr: evt.dev_addr,
            ts_us: evt.ts_us,
            cable: evt.cable,
            hex: format_hex_bytes(&evt.bytes),
            bytes: evt.bytes,
        })
        .collect();
    WasmResp::PcapParsed {
        format: StrBuf::from(fmt_name),
        evts: mapped,
    }
}

fn handle_analyze_capture(quiet_frames: &[QuietFrameDto], active_frames: &[Vec<u8>]) -> WasmResp {
    let quiet: Vec<TimestampedFrame> = quiet_frames
        .iter()
        .map(|item| TimestampedFrame {
            ts_ms: item.ts_ms,
            bytes: item.bytes.clone(),
        })
        .collect();
    let mask = learn_quiet_mask(&quiet, 2);
    let clusters = cluster_active_frames(active_frames, &mask);
    let dtos = clusters
        .into_iter()
        .map(|cluster| {
            let profiles = profile_cluster(&cluster.frames)
                .into_iter()
                .map(map_col_profile)
                .collect();
            let (integrity, is_canonical_crc) = match solve_integrity(&cluster.frames) {
                Ok(solved) => (Some(solved.spec), solved.is_canonical_crc),
                Err(_) => (None, false),
            };
            ClusterAnalysisDto {
                frame_len: cluster.frame_len,
                frame_cnt: cluster.frames.len(),
                static_prefix: cluster.static_prefix,
                frames: cluster.frames,
                profiles,
                integrity,
                is_canonical_crc,
            }
        })
        .collect();
    WasmResp::CaptureAnalyzed {
        bg_pattern_cnt: mask.patterns.len(),
        clusters: dtos,
    }
}

fn handle_infer_causal(
    mode: &str,
    payloads: &[Vec<u8>],
    toggle_states: Option<&[bool]>,
    base_dump: Option<&[u8]>,
    tweaked_dump: Option<&[u8]>,
    transforms: Option<&[StreamTransform]>,
    endian: Endian,
) -> WasmResp {
    match mode {
        "sweep" => match infer_monotonic_sweep(payloads) {
            Ok(list) => WasmResp::CausalResult {
                candidates: list.into_iter().map(map_inferred).collect(),
                snapshot_lens: None,
            },
            Err(err) => WasmResp::Err {
                detail: format!("{err}"),
            },
        },
        "toggle" => {
            let Some(states) = toggle_states else {
                return WasmResp::Err {
                    detail: StrBuf::from("missing toggle_states"),
                };
            };
            match infer_switch_toggle(payloads, states) {
                Ok(list) => WasmResp::CausalResult {
                    candidates: list.into_iter().map(map_inferred).collect(),
                    snapshot_lens: None,
                },
                Err(err) => WasmResp::Err {
                    detail: format!("{err}"),
                },
            }
        }
        "snapshot" => {
            let (Some(base), Some(tweaked)) = (base_dump, tweaked_dump) else {
                return WasmResp::Err {
                    detail: StrBuf::from("missing base_dump or tweaked_dump"),
                };
            };
            let txs = transforms.unwrap_or(&[]);
            match infer_snapshot_diff(base, tweaked, txs, endian) {
                Ok(lens) => WasmResp::CausalResult {
                    candidates: Vec::new(),
                    snapshot_lens: Some(lens),
                },
                Err(err) => WasmResp::Err {
                    detail: format!("{err}"),
                },
            }
        }
        other => WasmResp::Err {
            detail: format!("unknown causal mode: {other}"),
        },
    }
}

struct ExportSpecArgs<'a> {
    dev_id: &'a str,
    dev_name: &'a str,
    sample_frame: &'a [u8],
    payload_span: FrameSpan,
    integrity: IntegritySpec,
    param_id: &'a str,
    inferred: &'a InferredParamDto,
    min_val: i64,
    max_val: i64,
}

fn handle_export_spec(args: ExportSpecArgs<'_>) -> WasmResp {
    let inf = InferredParam {
        transform: args.inferred.transform,
        lens: args.inferred.lens,
        min_val: args.inferred.min_val,
        max_val: args.inferred.max_val,
        score: args.inferred.score,
    };
    let spec = match synthesize_midispec(SynthSpecArgs {
        dev_id: args.dev_id,
        dev_name: args.dev_name,
        sample_frame: args.sample_frame,
        payload_span: args.payload_span,
        integrity: args.integrity,
        param_id: args.param_id,
        inferred: &inf,
    }) {
        Ok(res) => res,
        Err(err) => {
            return WasmResp::Err {
                detail: format!("{err}"),
            };
        }
    };
    let toml = match spec.to_toml() {
        Ok(text) => text,
        Err(err) => {
            return WasmResp::Err {
                detail: format!("{err}"),
            };
        }
    };
    let replay_bytes = match build_midpoint_replay(&spec, args.param_id, args.min_val, args.max_val)
    {
        Ok(bytes) => bytes,
        Err(err) => {
            return WasmResp::Err {
                detail: format!("{err}"),
            };
        }
    };
    WasmResp::SpecExported {
        toml,
        replay_hex: format_hex_bytes(&replay_bytes),
        replay_bytes,
    }
}

struct MergeReqArgs<'a> {
    existing_toml: Option<&'a str>,
    dev_id: &'a str,
    dev_name: &'a str,
    sample_frame: &'a [u8],
    payload_span: FrameSpan,
    integrity: Option<IntegritySpec>,
    param_id: &'a str,
    param_label: &'a str,
    param_group: &'a str,
    scale: ScaleSpec,
    inferred: &'a InferredParamDto,
    is_snapshot: bool,
}

fn handle_merge_param(args: MergeReqArgs<'_>) -> WasmResp {
    let existing = match args.existing_toml {
        Some(text) if !text.trim().is_empty() => match MidiSpec::from_toml(text) {
            Ok(parsed) => Some(parsed),
            Err(err) => {
                return WasmResp::Err {
                    detail: format!("{err}"),
                };
            }
        },
        _ => None,
    };
    let inf = InferredParam {
        transform: args.inferred.transform,
        lens: args.inferred.lens,
        min_val: args.inferred.min_val,
        max_val: args.inferred.max_val,
        score: args.inferred.score,
    };
    let spec = match merge_learned_param(
        existing.as_ref(),
        MergeParamArgs {
            dev_id: args.dev_id,
            dev_name: args.dev_name,
            sample_frame: args.sample_frame,
            payload_span: args.payload_span,
            integrity: args.integrity,
            param_id: args.param_id,
            param_label: args.param_label,
            param_group: args.param_group,
            scale: args.scale,
            inferred: &inf,
            is_snapshot: args.is_snapshot,
        },
    ) {
        Ok(res) => res,
        Err(err) => {
            return WasmResp::Err {
                detail: format!("{err}"),
            };
        }
    };
    let toml = match spec.to_toml() {
        Ok(text) => text,
        Err(err) => {
            return WasmResp::Err {
                detail: format!("{err}"),
            };
        }
    };
    let replay_bytes = if args.is_snapshot {
        Vec::new()
    } else {
        build_midpoint_replay(&spec, args.param_id, inf.min_val, inf.max_val).unwrap_or_default()
    };
    WasmResp::SpecExported {
        toml,
        replay_hex: format_hex_bytes(&replay_bytes),
        replay_bytes,
    }
}

fn map_col_profile(prof: ColProfile) -> ColProfileDto {
    let role = match prof.role {
        ColRole::StaticHdr => "static_hdr",
        ColRole::SeqCtr => "seq_ctr",
        ColRole::Payload => "payload",
        ColRole::IntegrityCand => "integrity_cand",
        ColRole::Eox => "eox",
    };
    ColProfileDto {
        col: prof.col,
        entropy_bits: prof.entropy_bits,
        avalanche_ratio: prof.avalanche_ratio,
        role: StrBuf::from(role),
    }
}

fn map_inferred(item: InferredParam) -> InferredParamDto {
    InferredParamDto {
        transform: item.transform,
        lens: item.lens,
        min_val: item.min_val,
        max_val: item.max_val,
        score: item.score,
    }
}

fn serialize_resp(resp: &WasmResp) -> StrBuf {
    // ast-grep-ignore: rust-naming-string
    serde_json::to_string(resp)
        .unwrap_or_else(|err| format!("{{\"status\":\"err\",\"detail\":\"{err}\"}}"))
}

// SAFETY: Unique C-ABI export symbol for WASM host input staging; operates on a thread-local Vec.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn wasm_prepare_in(len: usize) -> *mut u8 {
    WASM_IN_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        buf.clear();
        buf.resize(len, 0);
        buf.as_mut_ptr()
    })
}

// SAFETY: Unique C-ABI export symbol executing staged UTF-8 JSON inside thread-local workbench.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn wasm_exec_json() -> usize {
    let out_bytes = WASM_IN_BUF.with(|in_cell| {
        let in_buf = in_cell.borrow();
        let req_str = core::str::from_utf8(&in_buf).unwrap_or("");
        WASM_ENGINE.with(|eng_cell| {
            let mut eng = eng_cell.borrow_mut();
            eng.exec_json_str(req_str).into_bytes()
        })
    });
    WASM_OUT_BUF.with(|out_cell| {
        let mut out_buf = out_cell.borrow_mut();
        *out_buf = out_bytes;
        out_buf.len()
    })
}

// SAFETY: Unique C-ABI export symbol exposing the thread-local response buffer pointer.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn wasm_out_ptr() -> *const u8 {
    WASM_OUT_BUF.with(|cell| cell.borrow().as_ptr())
}

fn handle_synthesize_tx(
    existing_toml: Option<&str>,
    dev_id: &str,
    dev_name: &str,
    tx_id: &str,
    tx_name: &str,
    findings: &[LearnerFinding],
) -> WasmResp {
    let existing = match existing_toml {
        Some(text) if !text.trim().is_empty() => match MidiSpec::from_toml(text) {
            Ok(parsed) => Some(parsed),
            Err(err) => {
                return WasmResp::Err {
                    detail: format!("{err}"),
                };
            }
        },
        _ => None,
    };
    let spec = match synthesize_tx_spec(
        existing.as_ref(),
        dev_id,
        dev_name,
        tx_id,
        tx_name,
        findings,
    ) {
        Ok(res) => res,
        Err(err) => {
            return WasmResp::Err {
                detail: format!("{err}"),
            };
        }
    };
    match spec.to_toml() {
        Ok(toml) => WasmResp::SpecExported {
            toml,
            replay_bytes: Vec::new(),
            replay_hex: StrBuf::new(),
        },
        Err(err) => WasmResp::Err {
            detail: format!("{err}"),
        },
    }
}

fn handle_plan_tx(
    toml: &str,
    tx_id: &str,
    payload: &[u8],
    recorded_host_frames: &[Vec<u8>],
    host: &dyn PluginHost,
) -> WasmResp {
    let spec = match MidiSpec::from_toml(toml) {
        Ok(parsed) => parsed,
        Err(err) => {
            return WasmResp::Err {
                detail: format!("{err}"),
            };
        }
    };
    let planned = match plan_transaction(&spec, tx_id, payload, host) {
        Ok(list) => list,
        Err(err) => {
            return WasmResp::Err {
                detail: format!("{err}"),
            };
        }
    };
    let diff = if recorded_host_frames.is_empty() {
        None
    } else {
        Some(verify_dry_run(&planned, recorded_host_frames))
    };
    let frames = planned
        .into_iter()
        .map(|item| PlannedFrameDto {
            idx: item.idx,
            label: item.label,
            send_hex: format_hex_bytes(&item.send_bytes),
            send_bytes: item.send_bytes,
            expect_mask: item.expect_mask,
            timeout_ms: item.timeout_ms,
            retries: item.retries,
            wait_ms: item.wait_ms,
        })
        .collect();
    WasmResp::TxPlanned { frames, diff }
}

fn map_tx_evt(runner: &TransactionRunner, evt: TxEvt) -> WasmResp {
    let (evt_kind, send_bytes, detail) = match evt {
        TxEvt::None => (StrBuf::from("none"), None, StrBuf::new()),
        TxEvt::SendFrame { idx, bytes } => (
            StrBuf::from("send_frame"),
            Some(bytes),
            format!("Dispatching frame #{idx}"),
        ),
        TxEvt::WaitingReconnect { idx, settle_ms } => (
            StrBuf::from("waiting_reconnect"),
            None,
            format!("Waiting {settle_ms}ms for USB re-enumeration at step #{idx}"),
        ),
        TxEvt::StepAcked { idx } => (
            StrBuf::from("step_acked"),
            None,
            format!("Frame #{idx} acknowledged (paused in step mode)"),
        ),
        TxEvt::Completed => (
            StrBuf::from("completed"),
            None,
            StrBuf::from("Transaction completed cleanly"),
        ),
        TxEvt::Aborted { idx, reason } => (
            StrBuf::from("aborted"),
            None,
            format!("Circuit breaker tripped at frame #{idx}: {reason}"),
        ),
    };
    let send_hex = send_bytes
        .as_deref()
        .map(format_hex_bytes)
        .unwrap_or_default();
    WasmResp::TxRunnerEvt {
        snap: runner.snapshot(),
        evt_kind,
        send_bytes,
        send_hex,
        detail,
    }
}

// SAFETY: Unique C-ABI export symbol allowing JS host plugin runner to stage output bytes.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn wasm_prepare_plugin_out(len: usize) -> *mut u8 {
    WASM_PLUGIN_OUT.with(|cell| {
        let mut buf = cell.borrow_mut();
        buf.clear();
        buf.resize(len, 0);
        buf.as_mut_ptr()
    })
}
