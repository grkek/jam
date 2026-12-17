//! Supervised EL0 actor wrapping the [`mule`] filesystem core.
//!
//! Runs as a permanent child role under `Genesis` using two cooperative strands:
//! - A foreground request strand serving `WRITE`, `READ`, `DELETE`, `STAT`, `LIST`,
//!   `COMMIT`, `SCRUB`, and `COMPACT` messages over JAM IPC.
//! - A background maintenance strand running incremental compaction and checksum scrubbing
//!   when the service is idle.
//!
//! Until a `virtio-blk` backend is wired in, the actor uses a compact in-memory
//! [`Memory`] sized to fit cleanly inside the default actor memory budget.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod disk;
pub mod protocol;
pub mod raft;
pub mod service;

use alloc::{collections::VecDeque, rc::Rc};
use core::cell::RefCell;

use foundation::{
    address::LocalAddress, messaging::MAXIMUM_RECORD_BYTE_COUNT,
    system_call_status::SystemCallStatus, tag::Tag,
};
use mule::{CompressionPolicy, Memory, Mule, MuleConfiguration};
use runtime::{
    execution::{monotonic_nanoseconds, yield_execution},
    inbox::{self, MessageSelector},
};
use strand::{
    address::{Envelope, StrandAddress},
    executor::{Executor, ExecutorConfiguration, Slice, StrandOptions},
    mailbox::Selector,
};

pub use service::{Reply, Service};

/// Block size in bytes for the default in-memory backing disk.
pub const DEFAULT_BLOCK_SIZE: usize = 512;

/// Number of blocks per segment for the default in-memory backing disk.
pub const DEFAULT_SEGMENT_BLOCKS: u32 = 16;

/// Number of segments for the default in-memory backing disk (`~129 KiB` total).
pub const DEFAULT_SEGMENT_COUNT: u64 = 16;

/// Interval between automatic idle maintenance passes (10 seconds).
const MAINTENANCE_INTERVAL_NANOSECONDS: u64 = 10_000_000_000;

/// Internal strand tag used to trigger idle maintenance ticks.
const MAINTENANCE_TICK_TAG: Tag = Tag::new(protocol::PROTOCOL, 0xf0);

/// Number of cooperative strands inside the Mule actor.
const STRAND_LIMIT: usize = 2;

/// Maximum queued outbound IPC frames.
const OUTBOX_CAPACITY: usize = 16;

/// Per-tick cooperative poll budget for the strand executor.
const STRAND_POLL_BUDGET: usize = 64;

fn default_service() -> Option<Service<Memory>> {
    let total_blocks =
        2_u64.checked_add(u64::from(DEFAULT_SEGMENT_BLOCKS).checked_mul(DEFAULT_SEGMENT_COUNT)?)?;
    let disk = Memory::new(DEFAULT_BLOCK_SIZE, total_blocks).ok()?;
    let store = Mule::format(
        disk,
        MuleConfiguration {
            segment_blocks: DEFAULT_SEGMENT_BLOCKS,
            chunk_size: 2048,
            compression_policy: CompressionPolicy::CompressDefault,
        },
    )
    .ok()?;
    Some(Service::new(store))
}

fn require<Value, Error>(result: Result<Value, Error>, on_fail: fn() -> !) -> Value {
    result.unwrap_or_else(|_| on_fail())
}

fn drain_outbound(executor: &mut Executor) {
    while let Some(outbound) = executor.next_outbound() {
        let _ = inbox::tell_actor(outbound.actor, outbound.tag, 0, &outbound.payload);
    }
}

/// Runs the supervised Mule EL0 actor event loop until termination.
///
/// The caller supplies `on_fail` (matching `genesis`'s `fail()` trap handler) so this
/// crate stays completely `#![forbid(unsafe_code)]`.
pub fn run(on_fail: fn() -> !) -> ! {
    let Some(service) = default_service() else {
        on_fail()
    };
    let shared_service = Rc::new(RefCell::new(service));
    let maintenance_service = Rc::clone(&shared_service);
    let pending_replies: Rc<RefCell<VecDeque<(LocalAddress, u64)>>> =
        Rc::new(RefCell::new(VecDeque::new()));

    let mut executor = Executor::new(ExecutorConfiguration {
        strand_limit: STRAND_LIMIT,
        outbox_limit: OUTBOX_CAPACITY,
    });

    // Strand 1: foreground request handler for Mule IPC messages.
    let request_replies = Rc::clone(&pending_replies);
    let request_strand = require(
        executor.spawn(StrandOptions::default(), move |context| async move {
            loop {
                let message = context.receive(Selector::ANY).await;
                let target = request_replies.borrow_mut().pop_front();
                let reply = shared_service
                    .borrow_mut()
                    .handle(message.tag, &message.payload);
                if let Some((caller, correlation)) = target {
                    let _ = inbox::tell_actor(caller, reply.tag, correlation, &reply.payload);
                }
            }
        }),
        on_fail,
    );

    // Strand 2: background maintenance steward (incremental compaction + scrubbing).
    let maintenance_strand = require(
        executor.spawn(StrandOptions::default(), move |context| async move {
            loop {
                let _tick = context
                    .receive(Selector::tagged(MAINTENANCE_TICK_TAG))
                    .await;
                let _ = maintenance_service.borrow_mut().maintain_once();
            }
        }),
        on_fail,
    );

    let mut record_buffer = [0_u8; MAXIMUM_RECORD_BYTE_COUNT];
    let selector = MessageSelector::default();
    let mut next_maintenance =
        require(monotonic_nanoseconds(), on_fail).saturating_add(MAINTENANCE_INTERVAL_NANOSECONDS);

    loop {
        match inbox::receive_message(selector, &mut record_buffer) {
            Ok(received) => {
                if received.tag.protocol() == protocol::PROTOCOL {
                    pending_replies
                        .borrow_mut()
                        .push_back((received.sender, received.correlation));
                    if executor
                        .deliver(
                            Envelope {
                                destination: request_strand,
                                sender: StrandAddress::NONE,
                            },
                            received.tag,
                            received.payload,
                        )
                        .is_err()
                    {
                        let _ = pending_replies.borrow_mut().pop_back();
                    }
                }
            }
            Err(error) if error.status == SystemCallStatus::WouldBlock => {
                let now = require(monotonic_nanoseconds(), on_fail);
                if now >= next_maintenance {
                    let _ = executor.deliver(
                        Envelope {
                            destination: maintenance_strand,
                            sender: StrandAddress::NONE,
                        },
                        MAINTENANCE_TICK_TAG,
                        &[],
                    );
                    next_maintenance = now.saturating_add(MAINTENANCE_INTERVAL_NANOSECONDS);
                }
                let _ = yield_execution();
            }
            Err(_) => on_fail(),
        }

        let now = require(monotonic_nanoseconds(), on_fail);
        let slice = executor.run(now, STRAND_POLL_BUDGET);
        drain_outbound(&mut executor);
        if !matches!(slice, Slice::Busy) {
            let _ = yield_execution();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{default_service, protocol};

    #[test]
    fn write_commit_read_stat_list_scrub_compact_round_trip() {
        let mut service = default_service().unwrap();

        let text = b"Hello Mule from EL0! ".repeat(20);
        let mut write_payload = alloc::vec![u8::try_from("hello.txt".len()).unwrap()];
        write_payload.extend_from_slice(b"hello.txt");
        write_payload.extend_from_slice(&text);

        let write_reply = service.handle(protocol::WRITE, &write_payload);
        assert_eq!(write_reply.tag, protocol::RESULT);
        assert_eq!(write_reply.payload[0], protocol::STATUS_OKAY);

        let commit_reply = service.handle(protocol::COMMIT, &[]);
        assert_eq!(commit_reply.tag, protocol::RESULT);
        assert_eq!(commit_reply.payload[0], protocol::STATUS_OKAY);

        let read_reply = service.handle(protocol::READ, b"hello.txt");
        assert_eq!(read_reply.tag, protocol::DATA);
        assert_eq!(read_reply.payload[0], protocol::STATUS_OKAY);
        assert_eq!(&read_reply.payload[1..], text.as_slice());

        let stat_reply = service.handle(protocol::STAT, b"hello.txt");
        assert_eq!(stat_reply.tag, protocol::INFO);
        assert_eq!(stat_reply.payload[0], protocol::STATUS_OKAY);

        let list_reply = service.handle(protocol::LIST, &[]);
        assert_eq!(list_reply.tag, protocol::LIST_RESULT);
        assert_eq!(list_reply.payload[0], protocol::STATUS_OKAY);

        let scrub_reply = service.handle(protocol::SCRUB, &[]);
        assert_eq!(scrub_reply.tag, protocol::SCRUB_RESULT);
        assert_eq!(scrub_reply.payload[0], protocol::STATUS_OKAY);
        let corrupt = u32::from_le_bytes(scrub_reply.payload[5..9].try_into().unwrap());
        assert_eq!(corrupt, 0);

        let snap_reply = service.handle(protocol::SNAPSHOT, b"snap1");
        assert_eq!(snap_reply.tag, protocol::RESULT);
        assert_eq!(snap_reply.payload[0], protocol::STATUS_OKAY);

        let snaps_reply = service.handle(protocol::LIST_SNAPSHOTS, &[]);
        assert_eq!(snaps_reply.tag, protocol::LIST_RESULT);
        assert_eq!(snaps_reply.payload[0], protocol::STATUS_OKAY);

        let prefix_reply = service.handle(protocol::LIST_PREFIX, b"hel");
        assert_eq!(prefix_reply.tag, protocol::LIST_RESULT);
        assert_eq!(prefix_reply.payload[0], protocol::STATUS_OKAY);

        let manifest_reply = service.handle(protocol::MANIFEST, &[]);
        assert_eq!(manifest_reply.tag, protocol::MANIFEST_RESULT);
        assert_eq!(manifest_reply.payload[0], protocol::STATUS_OKAY);

        let restore_reply = service.handle(protocol::RESTORE_SNAPSHOT, b"snap1");
        assert_eq!(restore_reply.tag, protocol::RESULT);
        assert_eq!(restore_reply.payload[0], protocol::STATUS_OKAY);

        let del_snap_reply = service.handle(protocol::DELETE_SNAPSHOT, b"snap1");
        assert_eq!(del_snap_reply.tag, protocol::RESULT);
        assert_eq!(del_snap_reply.payload[0], protocol::STATUS_OKAY);

        let (_reclaimed, healthy, corrupt_count) = service.maintain_once();
        assert!(healthy >= 1);
        assert_eq!(corrupt_count, 0);
    }
}
