export type BitOrder = "LsbFirst" | "MsbFirst";
export type Endian = "Little" | "Big";
export type IntegrityDomain = "wire" | "unpacked";
export type IntegrityCodec = "u7_be" | "u7_le" | "nibble_be" | "nibble_le";

export interface FrameSpan {
  start_from_head: number;
  end_from_tail: number;
  start_from_tail?: number | null;
}

export type IntegrityAlgebra =
  | {
      kind: "ModSum";
      modulus: number;
      init: number;
      twos_complement: boolean;
      out_mask: number;
    }
  | {
      kind: "BitXor";
      init: number;
      out_mask: number;
    }
  | {
      kind: "PolyCrc";
      width_bits: number;
      in_bits_per_byte: number;
      poly: number;
      init: number;
      xor_out: number;
      reflect: boolean;
    };

export interface IntegritySpec {
  domain: IntegrityDomain;
  input_span: FrameSpan;
  target_span: FrameSpan;
  codec: IntegrityCodec;
  alg: IntegrityAlgebra;
}

export type StreamTransform =
  | { kind: "Identity" }
  | {
      kind: "GroupSplit";
      data_bits: number;
      groups_per_word: number;
      order: BitOrder;
    }
  | {
      kind: "MsbBlockPack";
      data_bytes_per_block: number;
      bit_order: BitOrder;
      msb_at_head: boolean;
    }
  | {
      kind: "WasmHook";
      plugin_id: number;
    };

export interface BitLens {
  bit_offset: number;
  bit_width: number;
  signed: boolean;
  endian: Endian;
}

export interface EnumOpt {
  raw: number;
  label: string;
}

export type ScaleSpec =
  | {
      kind: "Linear";
      raw_min: number;
      raw_max: number;
      phys_min: number;
      phys_max: number;
      unit: string;
    }
  | {
      kind: "Log";
      raw_min: number;
      raw_max: number;
      phys_min: number;
      phys_max: number;
      unit: string;
    }
  | {
      kind: "Toggle";
      off_raw: number;
      on_raw: number;
    }
  | {
      kind: "Enum";
      options: readonly EnumOpt[];
    };

export interface SysExBinding {
  write_envelope: string | null;
  write_template_unpacked: string | null;
  write_lens: BitLens | null;
  snapshot_envelope: string | null;
  snapshot_lens: BitLens | null;
}

export type ParamBinding =
  | ({ kind: "sys_ex" } & SysExBinding)
  | { kind: "cc7"; ch: number; cc: number }
  | { kind: "cc14"; ch: number; msb_cc: number }
  | { kind: "nrpn"; ch: number; addr: number; is_14bit: boolean }
  | { kind: "pc"; ch: number };

export interface ParamSpec {
  id: string;
  label: string;
  group: string;
  scale: ScaleSpec;
  binding: ParamBinding;
}

export interface DevMeta {
  id: string;
  name: string;
  identity_reply_mask: string | null;
  min_frame_interval_ms: number;
}

export interface EnvelopeSpec {
  prefix: string;
  suffix: string;
  request_frame: string | null;
  payload_span: FrameSpan;
  integrity: IntegritySpec | null;
  transforms: readonly StreamTransform[];
}

export interface TransactionSpecDto {
  id: string;
  name: string;
  steps: readonly Record<string, unknown>[];
}

export interface MidiSpec {
  schema_version: number;
  // ast-grep-ignore: typescript-naming-device
  device: DevMeta;
  envelopes: Record<string, EnvelopeSpec>;
  parameters: readonly ParamSpec[];
  transactions?: readonly TransactionSpecDto[];
}

export function getSpecDev(spec: MidiSpec): DevMeta {
  // ast-grep-ignore: typescript-naming-device
  return spec.device;
}

export interface RouteRule {
  src_dev_id: string;
  src_param_id: string;
  dst_dev_id: string;
  dst_param_id: string;
  invert: boolean;
}

export interface DevSnap {
  dev_id: string;
  dev_name: string;
  param_raw: Record<string, number>;
  param_phys: Record<string, number>;
}

export interface WireFrameDto {
  dev_id: string;
  bytes: readonly number[];
  hex: string;
}

export interface PcapEvtDto {
  dir: string;
  bus: number;
  dev_addr: number;
  ts_us: number;
  cable: number;
  bytes: readonly number[];
  hex: string;
}

export interface ColProfileDto {
  col: number;
  entropy_bits: number;
  avalanche_ratio: number;
  role: string;
}

export interface ClusterAnalysisDto {
  frame_len: number;
  frame_cnt: number;
  static_prefix: readonly number[];
  frames: readonly (readonly number[])[];
  profiles: readonly ColProfileDto[];
  integrity: IntegritySpec | null;
  is_canonical_crc: boolean;
}

export interface InferredParamDto {
  transform: StreamTransform;
  lens: BitLens;
  min_val: number;
  max_val: number;
  score: number;
}

export interface ParamUpdateDto {
  param_id: string;
  raw_val: number;
  phys_val: number;
}

export interface QuietFrameDto {
  ts_ms: number;
  bytes: readonly number[];
}

export interface CapturedLogEntry {
  seq: number;
  ts_ms: number;
  bus: number;
  dev_addr: number;
  src_label: string;
  dir: "Host -> Dev" | "Dev -> Host";
  phase: "quiet" | "action";
  bytes: readonly number[];
}

export interface CaptureFilterCfg {
  src_label: string;
  muted_srcs: readonly string[];
  dir: "all" | "h2d" | "d2h";
  msg_kind: "all" | "sysex" | "channel";
  sysex_prefix: string;
  hide_realtime: boolean;
}

export type FieldRole =
  | "header"
  | "model_id"
  | "opcode"
  | "sub_opcode"
  | "address"
  | "seq_ctr"
  | "total_cnt"
  | "len"
  | "status_ack"
  | "payload"
  | "padding"
  | "checksum"
  | "custom"
  | "ignore";

export type FieldCodec =
  | "auto"
  | "raw_bytes"
  | "ascii"
  | "u8"
  | "u16_be"
  | "u16_le"
  | "u24_be"
  | "u24_le"
  | "u32_be"
  | "u32_le"
  | "midi_u7_be"
  | "midi_u7_le"
  | "nibble_be"
  | "nibble_le";

export type FieldConstraint =
  | { kind: "auto" }
  | { kind: "fixed_const" }
  | { kind: "wildcard_any" }
  | { kind: "echo_req" }
  | { kind: "increment"; stride: number; modulo: number };

export interface BitSlice {
  bit_offset: number;
  bit_width: number;
}

export type UsbDirWire = "HostToDev" | "DevToHost";

export interface AnnotationScope {
  dir: UsbDirWire | null;
  exact_len: number | null;
  match_col: number | null;
  match_bytes: readonly number[];
}

export interface FieldAnnotation {
  start_col: number;
  end_col: number;
  role: FieldRole;
  label: string;
  custom_key: string | null;
  codec: FieldCodec;
  constraint: FieldConstraint;
  scope: AnnotationScope;
  bit_slice: BitSlice | null;
}

export type ColBehaviorKind =
  | "sysex_framing"
  | "const"
  | "ascii_const"
  | "echo_peer"
  | "seq_inc"
  | "addr_stride"
  | "len_match"
  | "checksum"
  | "high_entropy"
  | "varying";

export interface ColBehaviorDto {
  col: number;
  kind: ColBehaviorKind;
  min_byte: number;
  max_byte: number;
  distinct_cnt: number;
  ascii_char: string | null;
  hint: string;
}

export interface FrameFamilyDto {
  family_id: string;
  label: string;
  dir: UsbDirWire;
  frame_len: number;
  frame_cnt: number;
  sample_indices: readonly number[];
  sample_frames: readonly (readonly number[])[];
  paired_family_id: string | null;
  paired_sample: readonly number[] | null;
  scope: AnnotationScope;
  col_behaviors: readonly ColBehaviorDto[];
}

export type SuggestionLayer = "primary" | "detail";

export interface AnnotationSuggestionDto {
  id: string;
  layer: SuggestionLayer;
  family_id: string | null;
  confidence: number;
  reason: string;
  annotation: FieldAnnotation;
}

export interface UsbPhaseDto {
  phase_idx: number;
  bus: number;
  dev_addr: number;
  label: string;
  start_idx: number;
  end_idx: number;
  frame_cnt: number;
}

export interface TimelineEntryDto {
  idx: number;
  kind: string;
  bus: number;
  dev_addr: number;
  label: string;
  start_seq: number;
  end_seq: number;
  start_ts_ms: number;
  end_ts_ms: number;
  dt_from_prev_ms: number;
  repeat_cnt: number;
  retry_cnt: number;
  sample_req_hex: string;
  sample_rep_hex: string;
  note: string;
}

export interface FrameAssistReport {
  shared_prefix_len: number;
  opcode_col: number | null;
  phases: readonly UsbPhaseDto[];
  families: readonly FrameFamilyDto[];
  suggestions: readonly AnnotationSuggestionDto[];
  timeline?: readonly TimelineEntryDto[];
}

export interface UserAnnotations {
  fields: readonly FieldAnnotation[];
}

export interface DirectedFrameDto {
  seq: number;
  ts_ms: number;
  dir: "host_to_dev" | "dev_to_host";
  bus: number;
  dev_addr: number;
  bytes: readonly number[];
}

export interface LearnerInfoDto {
  id: string;
  desc: string;
}

export interface LearnerFindingDto {
  learner_id: string;
  kind: string;
  title: string;
  confidence: number;
  first_seq: number;
  frame_cnt: number;
  source_seqs?: readonly number[];
  retry_cnt?: number;
  extra_reply_masks?: readonly string[];
  steps: readonly Record<string, unknown>[];
  envelopes: Record<string, EnvelopeSpec>;
  summary: string;
}

export type FrameDissectStatus = "explained" | "partial" | "unmatched";

export interface DissectedFieldDto {
  start_col: number;
  end_col: number;
  role: FieldRole;
  codec: FieldCodec;
  label: string;
  hex: string;
  decoded_val: string;
  is_conflict: boolean;
  children: readonly DissectedFieldDto[];
}

export interface FrameDissectDto {
  seq: number;
  dir: UsbDirWire;
  bus: number;
  dev_addr: number;
  status: FrameDissectStatus;
  covered_bytes: number;
  interior_bytes: number;
  finding_idx: number | null;
  finding_title: string | null;
  fields: readonly DissectedFieldDto[];
  note: string;
}

export interface DissectReport {
  total_frames: number;
  explained_cnt: number;
  partial_cnt: number;
  unmatched_cnt: number;
  coverage_pct: number;
  frames: readonly FrameDissectDto[];
}

export interface PlannedFrameDto {
  idx: number;
  label: string;
  send_hex: string;
  send_bytes: readonly number[];
  expect_mask: string | null;
  timeout_ms: number;
  retries: number;
  wait_ms: number;
}

export interface DryRunDiffDto {
  planned_cnt: number;
  recorded_cnt: number;
  matched_cnt: number;
  first_mismatch_idx: number | null;
  detail: string;
}

export type TxRunMode = "step" | "continuous";

export type TxRunnerState =
  | { state: "idle" }
  | { state: "waiting_ack"; frame_idx: number; sent_at_ms: number; attempts: number }
  | { state: "waiting_reconnect"; frame_idx: number; until_ms: number }
  | { state: "paused_ready"; next_idx: number }
  | { state: "completed" }
  | { state: "aborted"; reason: string; failed_idx: number };

export interface TxProgressSnap {
  tx_id: string;
  mode: TxRunMode;
  total_frames: number;
  completed_frames: number;
  curr_label: string;
  status: TxRunnerState;
}

export type WasmResp =
  | {
      status: "spec_loaded";
      spec: MidiSpec;
      devs: readonly DevSnap[];
      routes: readonly RouteRule[];
    }
  | {
      status: "state";
      devs: readonly DevSnap[];
      routes: readonly RouteRule[];
      pending_cnt: number;
    }
  | {
      status: "outbound";
      frames: readonly WireFrameDto[];
      pending_cnt: number;
    }
  | {
      status: "inbound";
      updates: readonly ParamUpdateDto[];
      pending_cnt: number;
    }
  | {
      status: "pcap_parsed";
      format: string;
      evts: readonly PcapEvtDto[];
    }
  | {
      status: "capture_analyzed";
      bg_pattern_cnt: number;
      clusters: readonly ClusterAnalysisDto[];
    }
  | {
      status: "causal_result";
      candidates: readonly InferredParamDto[];
      snapshot_lens: BitLens | null;
    }
  | {
      status: "spec_exported";
      toml: string;
      replay_bytes: readonly number[];
      replay_hex: string;
    }
  | {
      status: "tx_learned";
      learners: readonly LearnerInfoDto[];
      findings: readonly LearnerFindingDto[];
    }
  | {
      status: "frames_inspected";
      report: FrameAssistReport;
    }
  | {
      status: "capture_dissected";
      report: DissectReport;
    }
  | {
      status: "tx_planned";
      frames: readonly PlannedFrameDto[];
      diff: DryRunDiffDto | null;
    }
  | {
      status: "tx_runner_evt";
      snap: TxProgressSnap;
      evt_kind: string;
      send_bytes: readonly number[] | null;
      send_hex: string;
      detail: string;
    }
  | {
      status: "err";
      detail: string;
    };

export type WireDir = "HostToDev" | "DevToHost" | "RouterOut";
export type RecordModeWire = "auto_roll" | "append" | "overwrite";

export interface BinWsEvt {
  dir: WireDir;
  cable: number;
  bus: number;
  devAddr: number;
  tsUs: number;
  bytes: Uint8Array;
}

export interface MidiPortListDto {
  inputs: readonly string[];
  outputs: readonly string[];
  active_desc: string;
}

export interface UsbpcapIfDto {
  path: string;
  desc: string;
}

export interface UsbpcapDevDto {
  hub: string;
  dev_addr: number;
  label: string;
}

export interface UsbpcapStateDto {
  bridge_ver: string;
  available: boolean;
  exe_path: string;
  hubs: readonly UsbpcapIfDto[];
  devs: readonly UsbpcapDevDto[];
  active_desc: string;
  record_path: string | null;
  recorded_frames: number;
  note: string;
}

export interface PortConnectCfg {
  hw_in: string | null;
  hw_out: string | null;
  host_in: string | null;
  host_out: string | null;
}

export type BridgeServerEvt =
  | { type: "pong" }
  | ({ type: "port_list" } & MidiPortListDto)
  | ({ type: "usbpcap_state" } & UsbpcapStateDto)
  | { type: "state_snap"; devs: readonly DevSnap[]; routes: readonly RouteRule[] }
  | { type: "param_changed"; dev_id: string; param_id: string; raw_val: number }
  | { type: "pcap_ingested"; frame_cnt: number }
  | { type: "err_evt"; detail: string };
