use alloc::format;
use alloc::vec::Vec;

use crate::registry::DirectedFrame;

use super::UsbPhaseDto;

/// Builds contiguous USB communication phases so cross-reboot mode switches can be isolated cleanly.
pub fn build_usb_phases(frames: &[DirectedFrame]) -> Vec<UsbPhaseDto> {
    let mut phases: Vec<UsbPhaseDto> = Vec::new();
    let mut curr_ep: Option<(u16, u16)> = None;
    let mut start_idx = 0usize;

    for (idx, frame) in frames.iter().enumerate() {
        let ep = (frame.bus, frame.dev_addr);
        if ep == (0, 0) {
            continue;
        }
        match curr_ep {
            None => {
                curr_ep = Some(ep);
                start_idx = idx;
            }
            Some(prev) if prev != ep => {
                let phase_idx = phases.len();
                let end_idx = idx;
                let frame_cnt = end_idx.saturating_sub(start_idx);
                phases.push(UsbPhaseDto {
                    phase_idx,
                    bus: prev.0,
                    dev_addr: prev.1,
                    label: format!(
                        "阶段 #{} [USB {}:{}] (帧 #{}..#{}, {} 帧)",
                        phase_idx + 1,
                        prev.0,
                        prev.1,
                        frames[start_idx].seq,
                        frames[end_idx.saturating_sub(1)].seq,
                        frame_cnt
                    ),
                    start_idx,
                    end_idx,
                    frame_cnt,
                });
                curr_ep = Some(ep);
                start_idx = idx;
            }
            Some(_) => {}
        }
    }
    if let Some(last) = curr_ep {
        let phase_idx = phases.len();
        let end_idx = frames.len();
        let frame_cnt = end_idx.saturating_sub(start_idx);
        phases.push(UsbPhaseDto {
            phase_idx,
            bus: last.0,
            dev_addr: last.1,
            label: format!(
                "阶段 #{} [USB {}:{}] (帧 #{}..#{}, {} 帧)",
                phase_idx + 1,
                last.0,
                last.1,
                frames[start_idx].seq,
                frames[end_idx.saturating_sub(1)].seq,
                frame_cnt
            ),
            start_idx,
            end_idx,
            frame_cnt,
        });
    }
    phases
}
