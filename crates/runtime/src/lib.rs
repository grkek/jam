//! Library linked into every actor.

#![no_std]

pub mod allocator;
pub mod device;
pub mod execution;
pub mod heap;
pub mod inbox;
pub mod lifecycle;
pub mod panic_handler;
pub mod system_call_wrappers;
pub mod typed_message;

pub mod observation;
pub mod registry;
pub mod routing;
