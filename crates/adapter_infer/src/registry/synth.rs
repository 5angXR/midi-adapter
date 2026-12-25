use alloc::collections::BTreeMap;
use alloc::string::String as StrBuf;
use alloc::vec::Vec;

use adapter_core::{DevMeta, MidiSpec, TransactionSpec};

use crate::error::InferError;

use super::types::LearnerFinding;

/// Synthesizes or merges learned transaction findings into a declarative `MidiSpec`.
pub fn synthesize_tx_spec(
    existing: Option<&MidiSpec>,
    dev_id: &str,
    dev_name: &str,
    tx_id: &str,
    tx_name: &str,
    findings: &[LearnerFinding],
) -> Result<MidiSpec, InferError> {
    if findings.is_empty() {
        return Err(InferError::InsufficientSamples);
    }
    let mut spec = match existing {
        Some(prev) => prev.clone(),
        None => MidiSpec {
            schema_version: 1,
            dev: DevMeta {
                id: StrBuf::from(dev_id),
                name: StrBuf::from(dev_name),
                identity_reply_mask: None,
                min_frame_interval_ms: 8,
            },
            session: None,
            envelopes: BTreeMap::new(),
            parameters: Vec::new(),
            transactions: Vec::new(),
        },
    };
    let mut steps = Vec::new();
    for finding in findings {
        for (env_k, env_v) in &finding.envelopes {
            spec.envelopes.insert(env_k.clone(), env_v.clone());
        }
        steps.extend(finding.steps.clone());
    }
    let tx = TransactionSpec {
        id: StrBuf::from(tx_id),
        name: StrBuf::from(tx_name),
        steps,
    };
    if let Some(slot) = spec.transactions.iter_mut().find(|item| item.id == tx_id) {
        *slot = tx;
    } else {
        spec.transactions.push(tx);
    }
    Ok(spec)
}
