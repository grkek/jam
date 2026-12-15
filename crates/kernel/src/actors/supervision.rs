//! The kernel's half of supervision: telling watchers, applying tethers, ending children, and
//! asking an actor to end.
//!
//! The rules themselves live in `foundation::supervision`, where they are tested on the host. This
//! module applies them to the actor table.
//!
//! # Ending another actor
//!
//! An actor can only be ended safely by its own core: only that core knows its kernel stack is
//! idle and its address space is not active. So "terminate" never reaches into another actor.
//! It leaves a **termination request** on the target and makes sure the target reaches a
//! scheduling point, and the target then ends itself through the same path as any other ending:
//!
//! * A parked actor is woken, and is ended when the scheduler dispatches it.
//! * A runnable actor is ended when the scheduler dispatches it.
//! * A running actor is interrupted, and is ended at the interrupt.
//! * Any system call a requested actor makes ends it first, so it cannot slip into a wait.
//!
//! Nothing here recurses. A parent that ends marks its children, each child ends when it is
//! next scheduled, and marks its own children in turn. A deep tree costs time, never stack.
//!
//! # Locking
//!
//! Every function here takes one actor's lock at a time and never holds it across a call that
//! takes another, so there is no lock order to get wrong. All of them run with interrupts masked.

use core::sync::atomic::{AtomicU64, Ordering};

use foundation::{
    address::{Address, LocalAddress},
    cause::Cause,
    configuration::{Lineage, Survival},
    farewell::FarewellNotice,
    supervision::{ChildFate, ParentReaction, child_fate, parent_reaction},
};

use super::{
    control_block::State, divider::system_limit, inbox::SendEffect, table::with_control_block,
};
use crate::{
    actors::message_storage::MESSAGE_POOL,
    architecture::aarch64::interrupt_controller::request_reschedule,
    messaging::delivery::tell_farewell,
    scheduling::scheduler::wake_inbox_actor,
    system_calls::actor_calls::{pack_local_address, unpack_local_address},
};

/// The packed address of Genesis, or zero before one is designated. Real addresses never pack to
/// zero because generations start at one.
static GENESIS: AtomicU64 = AtomicU64::new(0);

/// Records which actor is Genesis: the supervisor that adopts detached actors.
pub fn designate_genesis(address: LocalAddress) {
    GENESIS.store(pack_local_address(address), Ordering::Release);
}

/// The actor designated as Genesis, if any. A boot that starts none, such as a stress plan, has
/// no actor with that authority.
#[must_use]
pub fn genesis_address() -> Option<LocalAddress> {
    match GENESIS.load(Ordering::Acquire) {
        0 => None,
        packed => Some(unpack_local_address(packed)),
    }
}

/// Takes the termination request left on the actor in `slot_index`, if there is one.
///
/// Whoever takes it must end the actor, or the request is lost.
#[must_use]
pub fn take_termination_request(slot_index: usize) -> Option<Cause> {
    with_control_block(slot_index, |actor| actor.termination_request.take()).flatten()
}

/// What requesting a termination found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestOutcome {
    /// The actor is gone, or already ending. There is nothing left to do.
    AlreadyGone,
    /// The request is in place and the actor will end at its next scheduling point.
    Requested,
}

/// Asks the actor at `target` to end with `cause`.
///
/// The first request wins: an actor already asked to end keeps the cause it was first given.
pub fn request_termination(target: LocalAddress, cause: Cause) -> RequestOutcome {
    let slot_index = target.slot_index() as usize;

    let result = with_control_block(slot_index, |actor| {
        if actor.generation_counter != target.generation_counter()
            || matches!(actor.state, State::Free | State::Exiting)
        {
            return (RequestOutcome::AlreadyGone, None);
        }
        if actor.termination_request.is_none() {
            actor.termination_request = Some(cause);
        }
        let mut interrupt_core = None;
        match actor.state {
            State::Waiting => {
                // Wake it as a matching message would, so the scheduler dispatches it and
                // finds the request. It never resumes the wait.
                if let Some(inbox) = actor.inbox.as_mut() {
                    if let SendEffect::Wake(token) = inbox.signal_wait() {
                        wake_inbox_actor(actor, token);
                    }
                }
            }
            State::Running => interrupt_core = actor.last_core_index,
            // Runnable actors are ended when dispatched; nothing else can be running them.
            _ => {}
        }
        (RequestOutcome::Requested, interrupt_core)
    });

    let Some((outcome, interrupt_core)) = result else {
        return RequestOutcome::AlreadyGone;
    };
    if let Some(core_index) = interrupt_core {
        request_reschedule(core_index);
    }
    outcome
}

/// What an ending actor leaves behind for the rest of the system to act on.
struct Legacy {
    watchers: [Option<LocalAddress>; foundation::supervision::MAXIMUM_WATCHERS],
    parent: Option<LocalAddress>,
    lineage: Lineage,
    has_children: bool,
    /// Pending relationships the actor still held, each with a pool slot set aside for it.
    commitments: usize,
}

/// Tells everyone an actor's ending concerns: its watchers, its parent, and its children.
///
/// Call once, after the actor's `exit_cause` is set and before its slot is reclaimed, because
/// reclaiming forgets everything this needs.
pub fn announce_exit(address: LocalAddress, cause: Cause) {
    let slot_index = address.slot_index() as usize;
    let legacy = with_control_block(slot_index, |actor| {
        if actor.generation_counter != address.generation_counter() {
            return None;
        }
        Some(Legacy {
            // Taking the list means no watcher can be told twice.
            watchers: core::mem::take(&mut actor.watchers),
            parent: actor.parent_address,
            lineage: actor
                .configuration
                .as_ref()
                .map_or(Lineage::Untethered, |configuration| configuration.lineage),
            has_children: actor.child_count > 0,
            // Taken, so a farewell racing this ending cannot claim one that is returned below.
            commitments: core::mem::take(&mut actor.farewell_commitments),
        })
    })
    .flatten();
    let Some(legacy) = legacy else {
        return;
    };

    // The ending actor will never receive the farewells those slots were set aside for.
    MESSAGE_POOL.lock().unreserve(legacy.commitments);

    // Revoke the old incarnation before its watcher can start a replacement.
    if genesis_address() == Some(address) {
        let _ = GENESIS.compare_exchange(
            pack_local_address(address),
            0,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
    let notice = FarewellNotice {
        actor: address,
        cause,
    };

    for watcher in legacy.watchers.into_iter().flatten() {
        // The watch is spent whether or not the watcher is still alive to read the farewell.
        let _ = tell_farewell(watcher, notice);
    }

    if let Some(parent) = legacy.parent {
        settle_with_parent(address, parent, legacy.lineage, cause);
    }

    if legacy.has_children {
        release_children(address);
    }
}

/// Tells a parent its child has ended, applying the tether.
fn settle_with_parent(child: LocalAddress, parent: LocalAddress, lineage: Lineage, cause: Cause) {
    // One locked step reads whether the parent is a guardian and forgets this child.
    let is_guardian = with_control_block(parent.slot_index() as usize, |actor| {
        if actor.generation_counter != parent.generation_counter() {
            return None;
        }
        actor.child_count = actor.child_count.saturating_sub(1);
        Some(actor.is_guardian)
    })
    .flatten();
    let tethered = lineage == Lineage::Tethered;

    let Some(is_guardian) = is_guardian else {
        return;
    };

    let reaction = parent_reaction(lineage, cause, is_guardian);
    match reaction {
        ParentReaction::Notify => {
            // A guardian learns of the failure instead of falling with it. The tether is spent
            // as the farewell is sent, so its slot in the reserve is released with it.
            let notice = FarewellNotice {
                actor: child,
                cause,
            };
            let _ = tell_farewell(parent, notice);
        }
        ParentReaction::Nothing | ParentReaction::Fall => {
            if tethered {
                release_commitment(parent);
            }
            if reaction == ParentReaction::Fall {
                request_termination(
                    parent,
                    Cause::Tethered {
                        origin_address: Address::Local(child),
                    },
                );
            }
        }
    }
}

/// Gives back one of an actor's reserved farewell slots without sending anything.
///
/// The pool slot is returned only if a commitment was actually released, so a commitment that a
/// farewell or the actor's own ending already settled cannot be returned twice.
pub fn release_commitment(address: LocalAddress) {
    let released = with_control_block(address.slot_index() as usize, |actor| {
        if actor.generation_counter == address.generation_counter()
            && actor.farewell_commitments > 0
        {
            actor.farewell_commitments -= 1;
            true
        } else {
            false
        }
    })
    .unwrap_or(false);
    if released {
        MESSAGE_POOL.lock().unreserve(1);
    }
}

/// Applies a parent's ending to every one of its children.
///
/// Children that cascade are asked to end. Detached children are adopted by Genesis.
fn release_children(parent: LocalAddress) {
    let genesis = genesis_address().filter(|genesis| *genesis != parent);
    let slot_count = system_limit().maximum_actors;

    for slot_index in 0..slot_count {
        let child = with_control_block(slot_index, |actor| {
            if actor.parent_address != Some(parent)
                || matches!(actor.state, State::Free | State::Exiting)
            {
                return None;
            }
            let survival = actor
                .configuration
                .as_ref()
                .map_or(Survival::CascadesWithParent, |configuration| {
                    configuration.survival
                });
            let slot_number = u32::try_from(slot_index).ok()?;
            let child = LocalAddress::new(slot_number, actor.generation_counter);
            if child_fate(survival) == ChildFate::Adopted {
                actor.parent_address = genesis;
            }
            Some((child, survival))
        })
        .flatten();

        let Some((child, survival)) = child else {
            continue;
        };
        match child_fate(survival) {
            ChildFate::EndsWithParent => {
                request_termination(child, Cause::ParentDeparted);
            }
            ChildFate::Adopted => {
                if let Some(genesis) = genesis {
                    let _ = with_control_block(genesis.slot_index() as usize, |actor| {
                        if actor.generation_counter == genesis.generation_counter() {
                            actor.child_count = actor.child_count.saturating_add(1);
                        }
                    });
                }
            }
        }
    }
}
