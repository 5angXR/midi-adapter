#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod error;
pub mod router;
pub mod scheduler;

pub use error::RouterError;
pub use router::{DevSnap, RouteRule, RouterEngine};
pub use scheduler::{CoalescingScheduler, SlotKey};
