//! Local message admission using the existing inbox and shared payload pool.
//!
//! Pool and actor locks are never nested. A failed admission returns ownership
//! to this module for release; dead incarnations silently discard messages.

use crate::{
    actors::{
        control_block::State,
        inbox::{Envelope, MessageMetadata, SendEffect, SendError},
        message_pool::MessageHandle,
        message_storage::MESSAGE_POOL,
        table::with_control_block,
    },
    architecture::aarch64::{
        early_console::EarlyConsole, memory_management_unit::actor_slot_ceiling,
        power_interface::halt_machine,
    },
    scheduling::scheduler::{notify_polling_actor, wake_inbox_actor},
    warning,
};
use foundation::{
    address::LocalAddress,
    farewell::{FAREWELL_TAG, FarewellNotice, KERNEL_ADDRESS},
    system_call_status::SystemCallStatus,
};

/// Releases a message outside actor locks; pool corruption stops execution.
pub fn release_message(handle: MessageHandle) {
    if MESSAGE_POOL.lock().release(handle).is_err() {
        halt_machine();
    }
}

/// Delivers an already copied local payload with kernel-authenticated metadata.
///
/// # Errors
/// Reports malformed destinations or exhausted storage/admission budgets.
pub fn tell_actor(
    destination: LocalAddress,
    metadata: MessageMetadata<LocalAddress>,
    payload: &[u8],
) -> Result<(), SystemCallStatus> {
    let slot_index = destination.slot_index() as usize;
    if slot_index >= actor_slot_ceiling() {
        return Err(SystemCallStatus::MalformedAddress);
    }

    let live = with_control_block(slot_index, |actor| {
        actor.generation_counter == destination.generation_counter()
            && !matches!(actor.state, State::Free | State::Exiting)
    })
    .unwrap_or(false);

    if !live {
        return Err(SystemCallStatus::MalformedAddress);
    }

    let allocation = MESSAGE_POOL
        .lock()
        .allocate::<LocalAddress>(destination, payload, []);

    let (handle, charge) = allocation.map_err(|_| SystemCallStatus::BudgetExhausted)?;
    let mut outstanding = Some(Envelope::new(metadata, handle, charge));

    let result = with_control_block(slot_index, |actor| {
        if actor.generation_counter != destination.generation_counter()
            || matches!(actor.state, State::Free | State::Exiting)
        {
            return Err(SystemCallStatus::MalformedAddress);
        }

        let Some(inbox) = actor.inbox.as_mut() else {
            halt_machine();
        };

        let Some(envelope) = outstanding.take() else {
            halt_machine();
        };

        match inbox.send(envelope) {
            Ok(SendEffect::Enqueued) => {
                notify_polling_actor(actor);
                Ok(())
            }
            Ok(SendEffect::Wake(token)) => {
                wake_inbox_actor(actor, token);
                Ok(())
            }
            Err((error, envelope)) => {
                outstanding = Some(envelope);
                if error == SendError::Closed {
                    Ok(())
                } else {
                    Err(SystemCallStatus::BudgetExhausted)
                }
            }
        }
    })
    .unwrap_or(Ok(()));

    if let Some(envelope) = outstanding {
        release_message(envelope.descriptor);
    }

    result
}

/// Delivers a farewell from the kernel, using space promised to it in advance.
///
/// A farewell is only ever sent for a **commitment** the destination holds: a watch it placed or a
/// tethered child it spawned. Making the commitment set aside a slot in the shared pool and a place
/// in the destination's inbox, so a farewell can always be stored and always be admitted, however
/// busy the system is. This spends that commitment.
///
/// The steps are ordered so every commitment meets exactly one end, whichever way the destination's
/// own ending races this call. The counter in the destination's control block decides who gets
/// there first:
///
/// 1. Claim the commitment under the destination's lock. If the destination is gone or holds none,
///    its ending has already given the reserved slot back, and nothing is sent.
/// 2. Spend the pool reservation to store the message. The pool lock is never held with an actor's.
/// 3. Admit the message through the inbox's priority lane, or free it if the destination ended in
///    between.
///
/// # Errors
/// Reports a destination that is not a live actor holding a commitment.
pub fn tell_farewell(
    destination: LocalAddress,
    notice: FarewellNotice,
) -> Result<(), SystemCallStatus> {
    let Some(payload) = notice.to_wire_bytes() else {
        return Err(SystemCallStatus::InvalidArgument);
    };
    let slot_index = destination.slot_index() as usize;
    if slot_index >= actor_slot_ceiling() {
        return Err(SystemCallStatus::MalformedAddress);
    }

    let claimed = with_control_block(slot_index, |actor| {
        if actor.generation_counter != destination.generation_counter()
            || matches!(actor.state, State::Free | State::Exiting)
            || actor.farewell_commitments == 0
        {
            return false;
        }
        actor.farewell_commitments -= 1;
        true
    })
    .unwrap_or(false);
    if !claimed {
        return Err(SystemCallStatus::MalformedAddress);
    }

    let allocation =
        MESSAGE_POOL
            .lock()
            .allocate_reserved::<LocalAddress>(destination, &payload, []);
    let (handle, charge) = match allocation {
        Ok(allocated) => allocated,
        Err(_) => {
            // The reservation was not there to spend, which the accounting should make
            // impossible. Give back the one this commitment still holds.
            MESSAGE_POOL.lock().unreserve(1);
            return Err(SystemCallStatus::BudgetExhausted);
        }
    };
    let metadata = MessageMetadata {
        sender: KERNEL_ADDRESS,
        tag: FAREWELL_TAG,
        correlation: 0,
    };
    let mut outstanding = Some(Envelope::new(metadata, handle, charge));

    let result = with_control_block(slot_index, |actor| {
        if actor.generation_counter != destination.generation_counter()
            || matches!(actor.state, State::Free | State::Exiting)
        {
            return Err(SystemCallStatus::MalformedAddress);
        }
        let Some(inbox) = actor.inbox.as_mut() else {
            halt_machine();
        };
        let Some(envelope) = outstanding.take() else {
            halt_machine();
        };
        match inbox.send_priority(envelope) {
            Ok(SendEffect::Enqueued) => {
                notify_polling_actor(actor);
                Ok(())
            }
            Ok(SendEffect::Wake(token)) => {
                wake_inbox_actor(actor, token);
                Ok(())
            }
            Err((error, envelope)) => {
                outstanding = Some(envelope);
                if error == SendError::Closed {
                    Ok(())
                } else {
                    Err(SystemCallStatus::BudgetExhausted)
                }
            }
        }
    })
    .unwrap_or(Ok(()));

    if let Some(envelope) = outstanding {
        release_message(envelope.descriptor);
    }
    // A farewell that was promised and could not be stored breaks supervision, so say so loudly.
    if result == Err(SystemCallStatus::BudgetExhausted) {
        warning!(
            EarlyConsole,
            "Farewell to {destination} for {} was promised but could not be admitted",
            notice.actor
        );
    }
    result
}
