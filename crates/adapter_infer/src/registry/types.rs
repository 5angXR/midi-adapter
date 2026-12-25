use alloc::collections::BTreeMap;
use alloc::string::String as StrBuf;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use adapter_core::{Endian, EnvelopeSpec, TxStepSpec, UsbDir, WireIntCodec};

/// Captured directional MIDI frame fed into registered protocol learners.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectedFrame {
    pub seq: u64,
    pub ts_ms: u64,
    pub dir: UsbDir,
    #[serde(default)]
    pub bus: u16,
    #[serde(default)]
    pub dev_addr: u16,
    pub bytes: Vec<u8>,
}

impl DirectedFrame {
    /// Creates a frame without USB endpoint metadata.
    pub fn new(seq: u64, ts_ms: u64, dir: UsbDir, bytes: Vec<u8>) -> Self {
        Self {
            seq,
            ts_ms,
            dir,
            bus: 0,
            dev_addr: 0,
            bytes,
        }
    }

    /// Creates a frame tagged with its observed USB `(bus, dev_addr)` endpoint.
    pub fn with_usb(
        seq: u64,
        ts_ms: u64,
        dir: UsbDir,
        bus: u16,
        dev_addr: u16,
        bytes: Vec<u8>,
    ) -> Self {
        Self {
            seq,
            ts_ms,
            dir,
            bus,
            dev_addr,
            bytes,
        }
    }

    /// Returns `true` unless both frames carry distinct non-zero USB `(bus, dev_addr)` endpoints.
    pub fn same_usb_ep(&self, other: &Self) -> bool {
        let a_zero = self.bus == 0 && self.dev_addr == 0;
        let b_zero = other.bus == 0 && other.dev_addr == 0;
        a_zero || b_zero || (self.bus == other.bus && self.dev_addr == other.dev_addr)
    }
}

/// Semantic role annotated by a human operator onto a byte column range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldRole {
    Header,
    ModelId,
    Opcode,
    SubOpcode,
    Address,
    SeqCtr,
    TotalCnt,
    Len,
    StatusAck,
    Payload,
    Padding,
    Checksum,
    Custom,
    Ignore,
}

/// Explicit encoding hint attached to an annotated byte span.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldCodec {
    #[default]
    Auto,
    RawBytes,
    Ascii,
    U8,
    U16Be,
    U16Le,
    U24Be,
    U24Le,
    U32Be,
    U32Le,
    MidiU7Be,
    MidiU7Le,
    NibbleBe,
    NibbleLe,
}

impl FieldCodec {
    /// Maps a field codec into `(WireIntCodec, Endian)` when integer decoding applies.
    pub fn as_wire_int(self) -> Option<(WireIntCodec, Endian)> {
        match self {
            Self::U8 | Self::U16Be | Self::U24Be | Self::U32Be => {
                Some((WireIntCodec::RawBits, Endian::Big))
            }
            Self::U16Le | Self::U24Le | Self::U32Le => {
                Some((WireIntCodec::RawBits, Endian::Little))
            }
            Self::MidiU7Be => Some((WireIntCodec::MidiU7Be, Endian::Big)),
            Self::MidiU7Le => Some((WireIntCodec::MidiU7Le, Endian::Little)),
            Self::NibbleBe => Some((WireIntCodec::NibbleBe, Endian::Big)),
            Self::NibbleLe => Some((WireIntCodec::NibbleLe, Endian::Little)),
            Self::Auto | Self::RawBytes | Self::Ascii => None,
        }
    }
}

/// Optional matching or generation constraint guiding transaction learners.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FieldConstraint {
    #[default]
    Auto,
    FixedConst,
    WildcardAny,
    EchoReq,
    Increment {
        stride: i64,
        modulo: u32,
    },
}

/// Optional sub-byte bit slice relative to the annotated byte span.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitSlice {
    pub bit_offset: usize,
    pub bit_width: u8,
}

/// Scoping rule deciding which frames inherit a `FieldAnnotation`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AnnotationScope {
    pub dir: Option<UsbDir>,
    pub exact_len: Option<usize>,
    pub match_col: Option<usize>,
    pub match_bytes: Vec<u8>,
}

impl AnnotationScope {
    /// Returns `true` when this scope matches the given frame direction and bytes.
    pub fn matches(&self, dir: UsbDir, bytes: &[u8]) -> bool {
        if let Some(req_dir) = self.dir
            && req_dir != dir
        {
            return false;
        }
        if let Some(req_len) = self.exact_len
            && bytes.len() != req_len
        {
            return false;
        }
        if let Some(col) = self.match_col
            && !self.match_bytes.is_empty()
        {
            let Some(end) = col.checked_add(self.match_bytes.len()) else {
                return false;
            };
            if end > bytes.len() || bytes[col..end] != self.match_bytes[..] {
                return false;
            }
        }
        true
    }

    /// Specificity weight used so narrower frame-family scopes override global rules.
    pub fn specificity(&self) -> u8 {
        let mut score = 0u8;
        if self.dir.is_some() {
            score += 1;
        }
        if self.match_col.is_some() && !self.match_bytes.is_empty() {
            score += 2;
        }
        if self.exact_len.is_some() {
            score += 4;
        }
        score
    }
}

/// User-supplied annotation covering `[start_col .. end_col)` within matching frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldAnnotation {
    pub start_col: usize,
    pub end_col: usize,
    pub role: FieldRole,
    pub label: StrBuf,
    #[serde(default)]
    pub custom_key: Option<StrBuf>,
    #[serde(default)]
    pub codec: FieldCodec,
    #[serde(default)]
    pub constraint: FieldConstraint,
    #[serde(default)]
    pub scope: AnnotationScope,
    #[serde(default)]
    pub bit_slice: Option<BitSlice>,
}

impl FieldAnnotation {
    /// Constructs a global annotation with default codec and auto constraint.
    pub fn simple(start_col: usize, end_col: usize, role: FieldRole, label: &str) -> Self {
        Self {
            start_col,
            end_col,
            role,
            label: StrBuf::from(label),
            custom_key: None,
            codec: FieldCodec::Auto,
            constraint: FieldConstraint::Auto,
            scope: AnnotationScope::default(),
            bit_slice: None,
        }
    }
}

/// Collection of user-supplied protocol field annotations guiding learners.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UserAnnotations {
    pub fields: Vec<FieldAnnotation>,
}

impl UserAnnotations {
    /// Returns valid annotations applicable to `(dir, bytes)`, ordered by descending specificity.
    pub fn applicable_to(&self, dir: UsbDir, bytes: &[u8]) -> Vec<&FieldAnnotation> {
        let mut out: Vec<&FieldAnnotation> = self
            .fields
            .iter()
            .filter(|item| item.start_col < item.end_col && item.scope.matches(dir, bytes))
            .collect();
        out.sort_by_key(|a| core::cmp::Reverse(a.scope.specificity()));
        out
    }

    /// Returns the most specific annotation matching `role` for the given frame.
    pub fn find_role_for(
        &self,
        role: FieldRole,
        dir: UsbDir,
        bytes: &[u8],
    ) -> Option<&FieldAnnotation> {
        self.applicable_to(dir, bytes)
            .into_iter()
            .find(|item| item.role == role)
    }

    /// Returns all applicable annotations matching `role` ordered by descending specificity.
    pub fn all_of_role_for(
        &self,
        role: FieldRole,
        dir: UsbDir,
        bytes: &[u8],
    ) -> Vec<&FieldAnnotation> {
        self.applicable_to(dir, bytes)
            .into_iter()
            .filter(|item| item.role == role)
            .collect()
    }

    /// Returns the most specific annotation covering byte column `col` for the given frame.
    pub fn col_ann_for(&self, col: usize, dir: UsbDir, bytes: &[u8]) -> Option<&FieldAnnotation> {
        self.applicable_to(dir, bytes)
            .into_iter()
            .find(|item| col >= item.start_col && col < item.end_col)
    }

    /// Returns the first annotation matching `role` regardless of scope.
    pub fn find_role(&self, role: FieldRole) -> Option<&FieldAnnotation> {
        self.fields
            .iter()
            .find(|item| item.role == role && item.start_col < item.end_col)
    }

    /// Returns all valid annotations matching `role` regardless of scope.
    pub fn all_of_role(&self, role: FieldRole) -> Vec<&FieldAnnotation> {
        self.fields
            .iter()
            .filter(|item| item.role == role && item.start_col < item.end_col)
            .collect()
    }
}

/// Immutable context passed to every registered `ProtocolLearner`.
pub struct LearnerCtx<'a> {
    pub frames: &'a [DirectedFrame],
    pub annotations: &'a UserAnnotations,
}

/// Structured protocol proposal emitted by a registered `ProtocolLearner`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LearnerFinding {
    pub learner_id: StrBuf,
    pub kind: StrBuf,
    pub title: StrBuf,
    pub confidence: f64,
    pub first_seq: u64,
    pub frame_cnt: usize,
    #[serde(default)]
    pub source_seqs: Vec<u64>,
    #[serde(default)]
    pub retry_cnt: u32,
    #[serde(default)]
    pub extra_reply_masks: Vec<StrBuf>,
    pub steps: Vec<TxStepSpec>,
    pub envelopes: BTreeMap<StrBuf, EnvelopeSpec>,
    pub summary: StrBuf,
}

/// Extensible trait implemented by all pluggable protocol learners.
pub trait ProtocolLearner: Send + Sync {
    /// Unique stable identifier for this learner.
    fn id(&self) -> &str;

    /// Human-readable description of what protocol pattern this learner detects.
    fn desc(&self) -> &str;

    /// Inspects directional capture frames and user annotations to emit structured proposals.
    fn analyze(&self, ctx: &LearnerCtx<'_>) -> Vec<LearnerFinding>;
}
