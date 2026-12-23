//! Shared vocabulary for the kernel, the runtime, and every service.
//!
//! Nothing in this crate touches hardware, so all of it is testable on the host.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

#[cfg(feature = "strand")]
extern crate alloc;

pub mod actor;
pub mod address;
pub mod autopsy;
pub mod benchmark;
pub mod cause;
pub mod configuration;
pub mod device_memory;
pub mod device_tree;
pub mod farewell;
pub mod frame_bitmap;
/// Bounded physical memory, reservation, and CPU discovery from firmware.
pub mod hardware_description;
pub mod message_layout;
pub mod name;
pub mod node_identifier;
pub mod page_table_entry;
/// Physical frame ownership and reserved-memory planning for early bootstrap.
pub mod physical_memory;
pub mod remote_spawn;
pub mod resource_budget;
pub mod scroll;
/// Cooperative tasks and supervision inside one actor. Needs a global allocator.
#[cfg(feature = "strand")]
pub mod strand;
pub mod stress;
pub mod supervision;
pub mod system_call;
pub mod system_call_status;
pub mod tag;
pub mod time;
mod wire_bytes;

/// Register and record conventions for local actor messaging.
pub mod messaging;

pub mod observation;
pub mod user_land;
