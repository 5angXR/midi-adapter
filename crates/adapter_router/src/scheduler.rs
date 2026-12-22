use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String as StrBuf;
use alloc::vec::Vec;

/// Composite slot key ensuring latest-wins coalescing per `(dev_id, param_id)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlotKey {
    pub dev_id: StrBuf,
    pub param_id: StrBuf,
}

/// Coalescing and rate-pacing outbound MIDI scheduler (`#![no_std]`).
#[derive(Debug, Clone, Default)]
pub struct CoalescingScheduler {
    order: VecDeque<SlotKey>,
    slots: BTreeMap<SlotKey, Vec<u8>>,
    urgent: VecDeque<(StrBuf, Vec<u8>)>,
    min_interval_ms: BTreeMap<StrBuf, u64>,
    last_sent_ms: BTreeMap<StrBuf, u64>,
}

impl CoalescingScheduler {
    /// Creates an empty scheduler.
    pub fn new() -> Self {
        Self::default()
    }

    /// Configures the minimum interval between consecutive outbound frames for `dev_id`.
    pub fn set_dev_pacing(&mut self, dev_id: &str, min_interval_ms: u64) {
        self.min_interval_ms
            .insert(StrBuf::from(dev_id), min_interval_ms);
    }

    /// Enqueues a parameter update, overwriting any pending frame for the same slot in-place.
    pub fn enqueue_param(&mut self, dev_id: &str, param_id: &str, wire_bytes: Vec<u8>) {
        let key = SlotKey {
            dev_id: StrBuf::from(dev_id),
            param_id: StrBuf::from(param_id),
        };
        if let Some(existing) = self.slots.get_mut(&key) {
            // Overwrite latest value in-place without growing queue depth.
            *existing = wire_bytes;
        } else {
            self.order.push_back(key.clone());
            self.slots.insert(key, wire_bytes);
        }
    }

    /// Enqueues a high-priority frame (handshake, auto-ACK, or patch dump request).
    pub fn enqueue_urgent(&mut self, dev_id: &str, wire_bytes: Vec<u8>) {
        self.urgent.push_back((StrBuf::from(dev_id), wire_bytes));
    }

    /// Returns total pending frames across urgent and coalescing slots.
    pub fn pending_cnt(&self) -> usize {
        self.urgent.len() + self.slots.len()
    }

    /// Pops at most one ready frame per device that satisfies its pacing interval at `now_ms`.
    pub fn poll_ready(&mut self, now_ms: u64) -> Vec<(StrBuf, Vec<u8>)> {
        let mut emitted = Vec::new();
        let mut sent_devs: Vec<StrBuf> = Vec::new();

        // Urgent frames run first per device.
        let urgent_len = self.urgent.len();
        for _ in 0..urgent_len {
            let Some((dev_id, bytes)) = self.urgent.pop_front() else {
                break;
            };
            if !sent_devs.contains(&dev_id) && self.is_dev_ready(&dev_id, now_ms) {
                self.last_sent_ms.insert(dev_id.clone(), now_ms);
                sent_devs.push(dev_id.clone());
                emitted.push((dev_id, bytes));
            } else {
                self.urgent.push_back((dev_id, bytes));
            }
        }

        // Drain at most one coalesced parameter frame per remaining ready device.
        let order_len = self.order.len();
        for _ in 0..order_len {
            let Some(key) = self.order.pop_front() else {
                break;
            };
            if !sent_devs.contains(&key.dev_id) && self.is_dev_ready(&key.dev_id, now_ms) {
                if let Some(bytes) = self.slots.remove(&key) {
                    self.last_sent_ms.insert(key.dev_id.clone(), now_ms);
                    sent_devs.push(key.dev_id.clone());
                    emitted.push((key.dev_id, bytes));
                }
            } else {
                self.order.push_back(key);
            }
        }

        emitted
    }

    fn is_dev_ready(&self, dev_id: &str, now_ms: u64) -> bool {
        let interval = self.min_interval_ms.get(dev_id).copied().unwrap_or(0);
        match self.last_sent_ms.get(dev_id) {
            None => true,
            Some(&prev_ms) => now_ms.saturating_sub(prev_ms) >= interval,
        }
    }
}
