//! Lightweight strands that live inside one actor, and the stewards that supervise them.
//!
//! An actor is the unit of hardware isolation and costs tens of kilobytes. A strand is the
//! unit of concurrency *inside* an actor: a cooperatively scheduled task with its own
//! mailbox that costs a few hundred bytes. Together they give two levels of one
//! supervision tree. Edges between actors are enforced by the kernel; edges between
//! strands are enforced by this crate. A per-actor steward that gives up ends its host
//! actor, and the top-level steward then sees an ordinary farewell.
//!
//! The crate is pure `no_std` plus `alloc`, contains no `unsafe`, and never calls the
//! kernel, so every line of it is testable on the host. The host actor's main loop owns
//! the glue:
//!
//! 1. Drain the kernel inbox and hand each message to [`executor::Executor::deliver`].
//! 2. Call [`supervised::pump`] with the current monotonic time and a poll budget.
//! 3. Send anything in [`executor::Executor::next_outbound`] with the runtime's
//!    `tell_actor`.
//! 4. Wait on the kernel inbox until the next deadline [`executor::Slice::Idle`] reports.
//!
//! # What a strand can and cannot survive
//!
//! A strand can fail by returning a [`executor::Failure`], by being terminated, or by
//! overflowing its mailbox, and its steward can restart it. A panic or a memory fault
//! still ends the whole actor, because strands share one address space and the workspace
//! builds with `panic = "abort"`. The actor remains the memory-safety fault domain.
//!
//! # Awaiting
//!
//! Strands may await only the futures this crate hands out: receive, sleep and yield.
//! The executor drives them itself and never installs a real waker, so a foreign future
//! that returns pending would never be polled again.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod address;
pub mod channel;
pub mod executor;
pub mod mailbox;
pub mod steward;
pub mod supervised;
