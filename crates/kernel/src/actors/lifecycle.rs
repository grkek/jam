//! Actor termination, message cleanup, and safe actor-slot recycling.
//!
//! A finishing actor first becomes `Exiting`, which closes message admission.
//! Its kernel-owned messages and retained references are reclaimed, then its
//! address space is destroyed. The table slot is published as `Free` only when
//! the actor is no longer current on any core and the cleanup has completed.
//!
//! An unsuccessful cleanup leaves the actor quarantined in `Exiting` rather
//! than allowing unsafe slot reuse. This module currently handles self-exit;
//! forcibly terminating actors running on other cores requires an additional
//! scheduler stop/quiescence protocol.

use core::fmt::Write;

use foundation::{address::LocalAddress, cause::Cause, name::Name, supervision::MAXIMUM_WATCHERS};

use super::{
    control_block::State,
    message_cleanup::{begin_actor_message_exit, finish_actor_message_cleanup},
    message_storage::MESSAGE_POOL,
    supervision::announce_exit,
    table::with_control_block,
};
use crate::{
    architecture::aarch64::{
        early_console::EarlyConsole,
        memory_management_unit::{deactivate_lower_half, invalidate_address_space_identifier},
        processor::interrupts_enabled,
    },
    error, information,
    memory::frame_allocator::with_frame_allocator,
    scheduling::{
        core_local::{CORE_COUNT, CoreLocal, NO_ACTOR, core_locals, current_core_local},
        scheduler::pick_next_after_finish,
    },
};

/// Pattern used to estimate maximum reclamation-stack usage.
const RECLAMATION_STACK_PATTERN: u8 = 0xA5;

/// Size of the unmapped guard beneath each reclamation stack.
const RECLAMATION_GUARD_BYTE_COUNT: usize = 4096;

unsafe extern "C" {
    static __reclamation_stacks_bottom: u8;
    static __reclamation_stacks_top: u8;
}

core::arch::global_asm!(
    r#"
    .text
    .balign 4
    .global jam_execute_on_reclamation_stack
jam_execute_on_reclamation_stack:
    stp x19, x30, [sp, #-16]!
    mov x19, sp

    mov sp, x0
    mov x0, x2
    blr x1

    mov sp, x19
    ldp x19, x30, [sp], #16
    ret
"#
);

unsafe extern "C" {
    fn jam_execute_on_reclamation_stack(
        stack_top: usize,
        callback: extern "C" fn(usize),
        argument: usize,
    );
}

/// Reclaims an actor while executing on the dedicated stack.
extern "C" fn reclaim_callback(argument: usize) {
    // SAFETY: The caller keeps the LocalAddress alive until this returns.
    let address = unsafe { (argument as *const LocalAddress).read() };

    reclaim_exiting_actor(address);
}

/// Runs reclamation without consuming the interrupt stack.
fn reclaim_on_dedicated_stack(address: LocalAddress, core_index: usize) {
    assert!(core_index < CORE_COUNT);
    assert!(!interrupts_enabled());

    let base = &raw const __reclamation_stacks_bottom as usize;
    let end = &raw const __reclamation_stacks_top as usize;
    let stride = (end - base) / CORE_COUNT;
    let stack_top = base + (core_index + 1) * stride;

    // SAFETY: The stack is permanent, 16-byte aligned, and exclusively
    // owned by this core while interrupts are masked.
    unsafe {
        jam_execute_on_reclamation_stack(
            stack_top,
            reclaim_callback,
            &address as *const LocalAddress as usize,
        );
    }
}

/// Initializes unused reclamation-stack memory for watermark tracking.
///
/// Call once after the guarded kernel mappings are active and before
/// any actor can execute reclamation.
pub fn initialise_reclamation_stack_tracking() {
    let bottom = &raw const __reclamation_stacks_bottom as usize;
    let top = &raw const __reclamation_stacks_top as usize;

    assert!(top > bottom);
    assert_eq!((top - bottom) % CORE_COUNT, 0);

    let stride = (top - bottom) / CORE_COUNT;
    assert!(stride > RECLAMATION_GUARD_BYTE_COUNT);

    for core_index in 0..CORE_COUNT {
        let stack_bottom = bottom + core_index * stride + RECLAMATION_GUARD_BYTE_COUNT;

        // SAFETY: These usable stacks are linker-reserved, mapped writable,
        // and not yet in use. Their guard pages are intentionally excluded.
        unsafe {
            core::ptr::write_bytes(
                stack_bottom as *mut u8,
                RECLAMATION_STACK_PATTERN,
                stride - RECLAMATION_GUARD_BYTE_COUNT,
            );
        }
    }
}

/// Returns the approximate peak reclamation-stack usage and usable capacity.
///
/// Call only after reclamation has returned on the measured core.
pub fn reclamation_stack_high_water_bytes(core_index: usize) -> (usize, usize) {
    assert!(core_index < CORE_COUNT);

    let bottom = &raw const __reclamation_stacks_bottom as usize;
    let top = &raw const __reclamation_stacks_top as usize;

    let stride = (top - bottom) / CORE_COUNT;
    let capacity = stride - RECLAMATION_GUARD_BYTE_COUNT;
    let stack_bottom = bottom + core_index * stride + RECLAMATION_GUARD_BYTE_COUNT;
    let stack_top = stack_bottom + capacity;

    let mut cursor = stack_bottom;

    while cursor < stack_top {
        // SAFETY: The cursor remains within this core's mapped stack.
        let value = unsafe { core::ptr::read_volatile(cursor as *const u8) };

        if value != RECLAMATION_STACK_PATTERN {
            break;
        }

        cursor += 1;
    }

    (stack_top - cursor, capacity)
}

/// Reclaims the finishing actor's messages and, if safe, its address space and slot.
///
/// The caller must have stopped running user code and relinquished the core's
/// current actor before calling this function. On failure, resources remain
/// quarantined in `Exiting` and must be handled by a future reaper.
fn reclaim_exiting_actor(address: LocalAddress) {
    let _ = begin_actor_message_exit(address);

    let complete = match finish_actor_message_cleanup(address, &MESSAGE_POOL, |released| {
        // MAX_REFERENCES is currently zero; after Scroll integration this
        // callback must release every retained capability explicitly.
        drop(released);
    }) {
        Ok(complete) => complete,
        Err(error) => {
            let _ = writeln!(EarlyConsole, "Actor {address} cleanup failed: {error:?}");
            false
        }
    };
    if !complete {
        return;
    }

    let slot_index = address.slot_index() as usize;
    if core_locals()
        .iter()
        .any(|core| core.current_slot_index() == slot_index)
    {
        // No other core is allowed to run this incarnation. Fail closed if
        // an invariant is violated; do not destroy potentially active memory.
        return;
    }

    let detached = with_control_block(slot_index, |actor| {
        if actor.state != State::Exiting
            || actor.generation_counter != address.generation_counter()
            || actor.inbox.is_some()
            || actor.pending_message_releases != 0
            || actor.queued
        {
            return None;
        }
        // Keep both owners in the slot if either is unexpectedly absent.
        actor.address_space.as_ref()?;
        actor.kernel_stack.as_ref()?;
        let saved_frame = core::mem::take(&mut actor.saved_frame_address);
        Some((
            actor.address_space.take()?,
            actor.kernel_stack.take()?,
            actor.address_space_identifier,
            saved_frame,
        ))
    })
    .flatten();

    let Some((address_space, kernel_stack, address_space_identifier, saved_frame)) = detached
    else {
        return;
    };

    // Both vectors switch to a permanent interrupt stack before entering Rust.
    // Self-exit reclaims here on the per-core reclamation stack. Termination of
    // a parked actor has separately verified that no core is using its stack.
    invalidate_address_space_identifier(address_space_identifier);
    let mut outstanding = Some((address_space, kernel_stack));
    let released = with_frame_allocator(|allocator| {
        if let Some((space, stack)) = outstanding.take() {
            space.destroy(allocator);
            stack.release(allocator);
        }
    });
    if released.is_none() {
        let _ = with_control_block(slot_index, |actor| {
            if actor.state == State::Exiting
                && actor.generation_counter == address.generation_counter()
            {
                if let Some((space, stack)) = outstanding {
                    actor.address_space = Some(space);
                    actor.kernel_stack = Some(stack);
                    actor.saved_frame_address = saved_frame;
                }
            }
        });
        information!(
            EarlyConsole,
            "Actor {address}: allocator unavailable during exit"
        );
        return;
    }

    let _ = with_control_block(slot_index, |actor| {
        if actor.state != State::Exiting
            || actor.generation_counter != address.generation_counter()
            || actor.inbox.is_some()
            || actor.pending_message_releases != 0
            || actor.queued
        {
            return;
        }

        actor.generation_counter = actor.generation_counter.wrapping_add(1);
        actor.parent_address = None;
        actor.name = Name::UNNAMED;
        actor.configuration = None;
        actor.saved_frame_address = 0;
        actor.address_space_identifier = 0;
        actor.exit_cause = None;
        actor.dynamic_memory_page_count = 0;
        actor.watchers = [None; MAXIMUM_WATCHERS];
        actor.farewell_commitments = 0;
        // Senders with an old address will release their own payloads on generation mismatch.
        actor.farewells_in_flight = 0;
        actor.child_count = 0;
        actor.is_guardian = false;
        actor.termination_request = None;
        actor.transition_to(State::Free);
    });
}

/// Ends the actor running on this core and returns the next runnable or idle frame.
///
/// The actor leaves `Running` permanently, closes its inbox, and releases
/// all queued messages before its address space and table slot are reclaimed.
/// An incomplete cleanup retains `Exiting` and cannot result in slot reuse.
///
/// Returns `None` only if the current core has no running actor. The caller
/// must never resume the original actor after a successful termination.
#[must_use]
pub fn end_current_actor(cause: Cause) -> Option<usize> {
    let core_local = current_core_local()?;
    if !end_current_actor_without_dispatch(core_local, cause) {
        return None;
    }
    Some(pick_next_after_finish(core_local))
}

/// Ends the actor running on this core, without choosing what runs next.
///
/// This is [`end_current_actor`] without its last step. The scheduler's dispatch loop uses it to
/// end an actor that was asked to end and then keep looking for work in a loop, which is what
/// keeps a cascade of terminations from recursing. Returns whether an actor was ended.
pub fn end_current_actor_without_dispatch(core_local: &CoreLocal, cause: Cause) -> bool {
    let core_index = core_local.core_index();

    // The residency test has no intentional actor faults. A failed EL0
    // assertion must never masquerade as a successful cleanup stress test.
    #[cfg(feature = "residency")]
    if cause != Cause::Completed {
        error!(
            EarlyConsole,
            "Residency actor faulted on core {core_index}: {cause:?}"
        );
        crate::architecture::aarch64::power_interface::halt_machine();
    }

    let slot_index = core_local.current_slot_index();
    if slot_index == NO_ACTOR {
        error!(
            EarlyConsole,
            "end_current_actor: core {core_index} has no current slot"
        );
        return false;
    }

    let Ok(slot_number) = u32::try_from(slot_index) else {
        error!(
            EarlyConsole,
            "end_current_actor: core {core_index} slot {slot_index} does not fit u32"
        );
        return false;
    };

    let snapshot = with_control_block(slot_index, |actor| {
        (actor.state, actor.generation_counter, actor.queued)
    });
    let Some((state, generation, queued)) = snapshot else {
        error!(
            EarlyConsole,
            "end_current_actor: core {core_index} invalid slot {slot_index}"
        );
        return false;
    };
    if state != State::Running {
        error!(
            EarlyConsole,
            "end_current_actor: core {core_index} slot {slot_index} gen {generation} state {state:?} queued {queued} (expected Running)"
        );
        return false;
    }
    let address = LocalAddress::new(slot_number, generation);

    assert!(
        !interrupts_enabled(),
        "end_current_actor requires IRQs masked"
    );
    if let Err(error) = begin_actor_message_exit(address) {
        panic!("end_current_actor: core {core_index} {address} begin exit failed: {error:?}");
    }

    let _ = with_control_block(slot_index, |actor| {
        if actor.state == State::Exiting && actor.generation_counter == address.generation_counter()
        {
            actor.exit_cause = Some(cause);
        }
    });

    information!(EarlyConsole, "Actor {address} ended");

    // Tell the watchers, the parent and the children before the slot is reclaimed, because
    // reclaiming forgets all of them.
    announce_exit(address, cause);

    deactivate_lower_half();
    core_local.set_current_slot_index(NO_ACTOR);

    reclaim_on_dedicated_stack(address, core_index);

    let pool_statistics = {
        let message_pool = MESSAGE_POOL.lock();
        message_pool.statistics()
    };

    information!(
        EarlyConsole,
        "Message pool after reclaiming {address}: {} allocated, {} charged bytes",
        pool_statistics.allocated,
        pool_statistics.charged_bytes,
    );

    if address.generation_counter() == 1 {
        let (_used, _capacity) = reclamation_stack_high_water_bytes(core_index);
    }

    true
}

/// Why a kernel-requested termination of a parked actor was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitingTerminationError {
    /// The table slot does not exist, is free, or has a different generation.
    InvalidAddress,
    /// The actor is not parked or still owns a runnable queue entry.
    NotWaiting,
    /// A core still reports this actor as current, or cleanup is already in flight.
    NotQuiescent,
    /// The actor lacks its required inbox.
    MissingInbox,
    /// Cleanup could not safely finish; the actor remains quarantined in `Exiting`.
    ReclamationIncomplete,
}

/// Terminates an exact generation of a safely parked local actor.
///
/// Closing the inbox and changing `Waiting` to `Exiting` happen under the same
/// actor lock used for message admission and wakeups. A concurrent sender
/// therefore either wakes the actor first (termination is rejected), or sees
/// a closed inbox (termination wins). Running and queued actors are untouched.
///
/// This is kernel-internal machinery, not an EL0 permission or system-call
/// interface. Kernel-initiated exits use [`Cause::KernelTerminated`].
///
/// # Errors
///
/// Fails for stale addresses, non-waiting actors, unavailable inboxes, or
/// incomplete reclamation. Incomplete cleanup never recycles the actor slot.
pub fn terminate_waiting_actor(address: LocalAddress) -> Result<(), WaitingTerminationError> {
    // Lock acquisition and reclamation must not be interrupted by a local
    // scheduler tick. Preserve the caller's previous interrupt-mask state.
    let previous_interrupt_mask = crate::architecture::aarch64::processor::mask_interrupts();
    let result = terminate_waiting_actor_with_interrupts_masked(address);
    crate::architecture::aarch64::processor::restore_interrupts(previous_interrupt_mask);
    result
}

/// Performs parked-actor termination while this core's IRQs are masked.
fn terminate_waiting_actor_with_interrupts_masked(
    address: LocalAddress,
) -> Result<(), WaitingTerminationError> {
    let slot_index = address.slot_index() as usize;
    let marked_exiting = with_control_block(slot_index, |actor| {
        if actor.state == State::Free || actor.generation_counter != address.generation_counter() {
            return Err(WaitingTerminationError::InvalidAddress);
        }
        if actor.state != State::Waiting || actor.queued {
            return Err(WaitingTerminationError::NotWaiting);
        }
        if actor.pending_message_releases != 0
            || core_locals()
                .iter()
                .any(|core| core.current_slot_index() == slot_index)
        {
            return Err(WaitingTerminationError::NotQuiescent);
        }
        let inbox = actor
            .inbox
            .as_mut()
            .ok_or(WaitingTerminationError::MissingInbox)?;
        inbox.close();
        actor.exit_cause = Some(Cause::KernelTerminated);
        actor.transition_to(State::Exiting);
        Ok(())
    })
    .ok_or(WaitingTerminationError::InvalidAddress)?;
    marked_exiting?;

    announce_exit(address, Cause::KernelTerminated);

    // The parked actor cannot resume. Reclaim its stack along with its mappings and messages.
    reclaim_exiting_actor(address);

    let recycled = with_control_block(slot_index, |actor| {
        actor.state == State::Free
            && actor.generation_counter == address.generation_counter().wrapping_add(1)
    })
    .unwrap_or(false);
    if recycled {
        Ok(())
    } else {
        Err(WaitingTerminationError::ReclamationIncomplete)
    }
}
