//! Exercise the kernel queue, lease handling, pool and spin lock on the host.
//! Only the privileged interrupt-mask instructions are replaced.
#![allow(dead_code)]

mod architecture {
    pub mod aarch64 {
        pub mod processor {
            pub fn mask_interrupts() -> u64 {
                0
            }
            pub fn restore_interrupts(_: u64) {}
        }
    }
}

#[path = "../../crates/kernel/src/synchronization/spin_lock.rs"]
pub mod spin_lock;
mod synchronization {
    pub use super::spin_lock;
}

#[path = "../../crates/kernel/src/actors/inbox.rs"]
mod inbox;
#[path = "../../crates/kernel/src/actors/message_pool.rs"]
mod message_pool;

use foundation::{
    address::LocalAddress,
    farewell::{FAREWELL_TAG, KERNEL_ADDRESS},
    resource_budget::{MAXIMUM_INBOX_MESSAGE_COUNT, MAXIMUM_POOL_MESSAGE_COUNT},
    supervision::INBOX_FAREWELL_RESERVE,
    tag::Tag,
};
use inbox::{
    CancelResult, CompleteResult, Envelope, Inbox, MessageMetadata, ReceiveResult, ReceiveSelector,
    SendEffect, SendError,
};
use message_pool::{MessageHandle, MessagePool};
use std::sync::Mutex;

// Like the kernel, use exactly one pool for the shared descriptor array.
// Serialize fixtures so the same pool indices never name unrelated handles.
static POOL: Mutex<Pool> = Mutex::new(MessagePool::new());
type Pool = MessagePool<(), MAXIMUM_POOL_MESSAGE_COUNT, 8, 0>;
const OWNER: LocalAddress = LocalAddress::new(7, 1);

fn ordinary(
    pool: &mut Pool,
    owner: LocalAddress,
    correlation: u64,
) -> Envelope<MessageHandle, LocalAddress> {
    let (handle, charge) = pool.allocate::<LocalAddress>(owner, &[], []).unwrap();
    Envelope::new(
        MessageMetadata {
            sender: OWNER,
            tag: Tag::new(1, 2),
            correlation,
        },
        handle,
        charge,
    )
}

fn drain<const N: usize>(pool: &mut Pool, inbox: &mut Inbox<N>) -> Vec<u64> {
    inbox.close();
    let mut messages = Vec::new();
    while let Some(envelope) = inbox.drain_closed() {
        messages.push(envelope.metadata.correlation);
        let _ = pool.release(envelope.descriptor).unwrap();
    }
    messages
}

#[test]
fn actor_storage_does_not_scale_with_capacity() {
    assert_eq!(size_of::<Inbox<1>>(), size_of::<Inbox<4096>>());
}

#[test]
fn cancelling_a_lease_restores_order_even_after_appends() {
    let mut pool = POOL.lock().unwrap();
    for correlation in 1..=3 {
        let mut inbox = Inbox::<8>::new(OWNER, usize::MAX);
        for id in 1..=3 {
            assert_eq!(
                inbox.send(ordinary(&mut pool, OWNER, id)),
                Ok(SendEffect::Enqueued)
            );
        }
        let selector = ReceiveSelector {
            correlation: Some(correlation),
            ..ReceiveSelector::any()
        };
        let ReceiveResult::Leased(lease) = inbox.receive_or_arm(selector) else {
            panic!()
        };
        let cursor = lease.cursor();
        assert_eq!(
            inbox.send(ordinary(&mut pool, OWNER, 4)),
            Ok(SendEffect::Enqueued)
        );
        assert_eq!(inbox.message_count(), 4);
        assert_eq!(inbox.count_matching(|_| true), 3);
        assert_eq!(inbox.cancel_receive(lease), Ok(CancelResult::Restored));
        let ReceiveResult::Leased(next) =
            inbox.receive_or_arm_after(ReceiveSelector::any(), Some(cursor))
        else {
            panic!()
        };
        assert_eq!(next.envelope().metadata.correlation, correlation + 1);
        assert_eq!(inbox.cancel_receive(next), Ok(CancelResult::Restored));
        assert_eq!(drain(&mut pool, &mut inbox), [1, 2, 3, 4]);
        assert!(inbox.can_recycle());
        assert_eq!(pool.allocated_count(), 0);
    }
}

#[test]
fn closing_during_copy_out_preserves_charge_until_resolution() {
    let mut pool = POOL.lock().unwrap();
    for cancel in [false, true] {
        let mut inbox = Inbox::<8>::new(OWNER, usize::MAX);
        for id in 1..=3 {
            let _ = inbox.send(ordinary(&mut pool, OWNER, id)).unwrap();
        }
        let selector = ReceiveSelector {
            correlation: Some(2),
            ..ReceiveSelector::any()
        };
        let ReceiveResult::Leased(lease) = inbox.receive_or_arm(selector) else {
            panic!()
        };
        assert_eq!(drain(&mut pool, &mut inbox), [1, 3]);
        assert!(!inbox.can_recycle());
        assert_eq!(inbox.resident_bytes(), lease.envelope().charge.bytes());
        let discarded = if cancel {
            let CancelResult::Discard(envelope) = inbox.cancel_receive(lease).unwrap() else {
                panic!()
            };
            envelope
        } else {
            let CompleteResult::Discard(envelope) = inbox.complete_receive(lease).unwrap() else {
                panic!()
            };
            envelope
        };
        let _ = pool.release(discarded.descriptor).unwrap();
        assert!(inbox.can_recycle());
        assert_eq!(inbox.resident_bytes(), 0);
        assert_eq!(pool.allocated_count(), 0);
    }
}

#[test]
fn reserved_farewell_survives_ordinary_and_global_saturation() {
    let mut pool = POOL.lock().unwrap();
    const CAPACITY: usize = MAXIMUM_INBOX_MESSAGE_COUNT + INBOX_FAREWELL_RESERVE + 1;
    let mut inbox = Inbox::<CAPACITY>::new(OWNER, 0);
    let limit =
        MAXIMUM_INBOX_MESSAGE_COUNT.min(MAXIMUM_POOL_MESSAGE_COUNT - INBOX_FAREWELL_RESERVE);
    let charge = Pool::message_charge::<LocalAddress>().unwrap().bytes();
    inbox.reopen(OWNER, limit * charge, limit, FAREWELL_TAG);
    for id in 0..limit {
        let _ = inbox.send(ordinary(&mut pool, OWNER, id as u64)).unwrap();
    }
    let (error, rejected) = inbox.send(ordinary(&mut pool, OWNER, 0)).unwrap_err();
    assert_eq!(error, SendError::Full);
    let _ = pool.release(rejected.descriptor).unwrap();
    for _ in 0..INBOX_FAREWELL_RESERVE {
        assert!(pool.reserve());
    }
    // Other actors exhaust all unreserved payload capacity during a copy-out.
    let ReceiveResult::Leased(lease) = inbox.receive_or_arm(ReceiveSelector::any()) else {
        panic!()
    };
    let mut others = Vec::new();
    while let Ok((handle, _)) = pool.allocate::<LocalAddress>(LocalAddress::new(8, 1), &[], []) {
        others.push(handle);
    }
    for id in limit..limit + INBOX_FAREWELL_RESERVE {
        let (handle, charge) = pool
            .allocate_reserved::<LocalAddress>(OWNER, &[], [])
            .unwrap();
        let metadata = MessageMetadata {
            sender: KERNEL_ADDRESS,
            tag: FAREWELL_TAG,
            correlation: id as u64,
        };
        let _ = inbox
            .send_priority(Envelope::new(metadata, handle, charge))
            .unwrap();
    }
    assert_eq!(pool.allocated_count(), MAXIMUM_POOL_MESSAGE_COUNT);
    assert_eq!(inbox.cancel_receive(lease), Ok(CancelResult::Restored));
    let expected = (0..(limit + INBOX_FAREWELL_RESERVE) as u64).collect::<Vec<_>>();
    assert_eq!(drain(&mut pool, &mut inbox), expected);
    for handle in others {
        let _ = pool.release(handle).unwrap();
    }
    assert_eq!(pool.allocated_count(), 0);
    assert_eq!(pool.reserved_count(), 0);
}

#[test]
fn recycled_pool_index_does_not_link_two_actors() {
    let mut pool = POOL.lock().unwrap();
    let other = LocalAddress::new(8, 2);
    let mut first = Inbox::<8>::new(OWNER, usize::MAX);
    let mut second = Inbox::<8>::new(other, usize::MAX);
    let _ = first.send(ordinary(&mut pool, OWNER, 1)).unwrap();
    let _ = second.send(ordinary(&mut pool, other, 2)).unwrap();
    let _ = first.send(ordinary(&mut pool, OWNER, 3)).unwrap();
    let ReceiveResult::Leased(lease) = first.receive_or_arm(ReceiveSelector::any()) else {
        panic!()
    };
    let cursor = lease.cursor();
    let (_, lease) = second.complete_receive(lease).unwrap_err();
    let CompleteResult::Delivered(delivered) = first.complete_receive(lease).unwrap() else {
        panic!()
    };
    let index = delivered.descriptor.slot_index();
    let _ = pool.release(delivered.descriptor).unwrap();
    let replacement = ordinary(&mut pool, other, 4);
    assert_eq!(replacement.descriptor.slot_index(), index);
    let _ = second.send(replacement).unwrap();
    assert_eq!(drain(&mut pool, &mut first), [3]);
    assert_eq!(drain(&mut pool, &mut second), [2, 4]);
    first.reopen(LocalAddress::new(7, 2), usize::MAX, 7, FAREWELL_TAG);
    assert_eq!(
        first.receive_or_arm_after(ReceiveSelector::any(), Some(cursor)),
        ReceiveResult::InvalidCursor
    );
    assert_eq!(pool.allocated_count(), 0);
}

#[test]
fn indexed_collisions_preserve_filters_cursors_and_cancelled_leases() {
    let mut pool = POOL.lock().unwrap();
    let mut inbox = Inbox::<16>::new(OWNER, usize::MAX);
    let other = LocalAddress::new(8, 1);
    let tag = Tag::new(2, 3);
    // 1, 33 and 65 share a bucket. Interleave other buckets and exact duplicates.
    for (index, id) in [1, 2, 33, 33, 33, 3, 65].into_iter().enumerate() {
        let mut message = ordinary(&mut pool, OWNER, id);
        if index >= 3 {
            message.metadata.sender = other;
        }
        if index >= 4 {
            message.metadata.tag = tag;
        }
        assert_eq!(inbox.send(message), Ok(SendEffect::Enqueued));
    }
    let selector = ReceiveSelector {
        sender: Some(other),
        tag: Some(tag),
        correlation: Some(33),
    };
    assert_eq!(
        inbox.await_matching(selector),
        inbox::InboxWaitResult::Ready
    );
    let ReceiveResult::Leased(first) = inbox.receive_or_arm(selector) else {
        panic!()
    };
    let cursor = first.cursor();
    let original = first.envelope().descriptor.slot_index();
    let mut added = ordinary(&mut pool, OWNER, 33);
    added.metadata.sender = other;
    added.metadata.tag = tag;
    let appended = added.descriptor.slot_index();
    assert_eq!(inbox.send(added), Ok(SendEffect::Enqueued));
    assert_eq!(inbox.cancel_receive(first), Ok(CancelResult::Restored));
    let ReceiveResult::Leased(second) = inbox.receive_or_arm_after(selector, Some(cursor)) else {
        panic!()
    };
    assert_eq!(second.envelope().descriptor.slot_index(), appended);
    let CompleteResult::Delivered(done) = inbox.complete_receive(second).unwrap() else {
        panic!()
    };
    let _ = pool.release(done.descriptor).unwrap();
    let ReceiveResult::Leased(restored) = inbox.receive_or_arm(selector) else {
        panic!()
    };
    assert_eq!(restored.envelope().descriptor.slot_index(), original);
    assert_eq!(inbox.cancel_receive(restored), Ok(CancelResult::Restored));
    assert_eq!(drain(&mut pool, &mut inbox), [1, 2, 33, 33, 33, 3, 65]);
    assert_eq!(pool.allocated_count(), 0);
}

#[test]
fn inline_boundary_and_recycling_keep_charges_and_copy_semantics() {
    let mut pool = MessagePool::<(), 1, 64, 0>::new();
    for length in [0, 1, 8, 9, 64, 8, 0] {
        let data = [0xa5; 64];
        let payload = &data[..length];
        let (handle, charge) = pool.allocate::<LocalAddress>(OWNER, payload, []).unwrap();
        assert_eq!(handle.inline_payload(), (length <= 8).then_some(payload));
        assert_eq!(pool.payload_length(&handle), Ok(length));
        assert_eq!(pool.statistics().charged_bytes, charge.bytes());
        assert!(pool.allocate::<LocalAddress>(OWNER, &[], []).is_err());
        let mut output = [0; 64];
        if length > 0 {
            assert_eq!(
                pool.copy_payload(&handle, &mut output[..length - 1]),
                Err(message_pool::PoolError::BufferTooSmall)
            );
            assert_eq!(output, [0; 64]);
        }
        assert_eq!(pool.copy_payload(&handle, &mut output), Ok(length));
        assert_eq!(&output[..length], payload);
        assert_eq!(pool.release(handle).unwrap().payload_length, length);
        assert_eq!(pool.statistics().charged_bytes, 0);
    }
}

#[test]
fn indexed_receive_agrees_with_a_fifo_model_during_churn() {
    let mut pool = POOL.lock().unwrap();
    let mut inbox = Inbox::<32>::new(OWNER, usize::MAX);
    let mut model = Vec::new();
    let mut seed = 17u64;
    for step in 0..4096 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let id = (seed >> 32) % 80;
        if model.is_empty() || (model.len() < 32 && seed & 1 == 0) {
            let message = ordinary(&mut pool, OWNER, id);
            model.push((id, message.descriptor.slot_index()));
            assert_eq!(inbox.send(message), Ok(SendEffect::Enqueued));
            continue;
        }
        let index = ((seed >> 16) as usize) % model.len();
        let correlation = (step % 5 != 0).then_some(model[index].0);
        let selector = ReceiveSelector {
            correlation,
            ..ReceiveSelector::any()
        };
        let expected = model
            .iter()
            .position(|(id, _)| correlation.is_none_or(|c| c == *id))
            .unwrap();
        let ReceiveResult::Leased(lease) = inbox.receive_or_arm(selector) else {
            panic!()
        };
        assert_eq!(lease.envelope().descriptor.slot_index(), model[expected].1);
        if step % 7 == 0 {
            assert_eq!(inbox.cancel_receive(lease), Ok(CancelResult::Restored));
        } else {
            model.remove(expected);
            let CompleteResult::Delivered(done) = inbox.complete_receive(lease).unwrap() else {
                panic!()
            };
            let _ = pool.release(done.descriptor).unwrap();
        }
    }
    assert_eq!(
        drain(&mut pool, &mut inbox),
        model.into_iter().map(|m| m.0).collect::<Vec<_>>()
    );
    assert_eq!(pool.allocated_count(), 0);
}
