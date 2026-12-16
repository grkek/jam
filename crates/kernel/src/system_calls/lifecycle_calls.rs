//! Calls that create, end and watch actors.
//!
//! Spawn and watch put the kernel's promise to deliver a farewell into effect, so they account
//! for the reserve first and only then change anything, and undo the accounting if they fail.

use foundation::{
    actor::{Actor, Image},
    address::{Address, LocalAddress},
    cause::Cause,
    configuration::{Configuration, Lineage, OverflowPolicy},
    farewell::{FAREWELL_TAG, FarewellNotice, KERNEL_ADDRESS},
    name::Name,
    supervision::{admits_commitment, child_budget, decode_spawn_flags, may_terminate},
    system_call_status::SystemCallStatus,
    user_land::{KERNEL_STEWARD, SYSTEM_STEWARD},
};

use super::messaging_calls::{answer, arguments, caller, local_address, with_caller};
use crate::{
    actors::{
        control_block::{ControlBlock, State},
        divider::system_limit,
        lifecycle,
        message_storage::MESSAGE_POOL,
        supervision::{
            RequestOutcome, designate_genesis, genesis_address, release_commitment,
            request_termination,
        },
        table::{self, with_control_block},
    },
    architecture::aarch64::exceptions::TrapFrame,
    messaging::delivery::tell_farewell,
    programs::program_image,
    system_calls::actor_calls::pack_local_address,
};

/// Farewells already sitting unreceived in the actor's inbox. Only the kernel can send them, and
/// the kernel authenticates the sender, so an actor cannot inflate this for another.
fn queued_farewells(actor: &ControlBlock) -> usize {
    actor.inbox.as_ref().map_or(0, |inbox| {
        inbox.count_matching(|metadata| {
            metadata.tag == FAREWELL_TAG && metadata.sender == KERNEL_ADDRESS
        })
    })
}

/// Whether the caller can take on one more relationship that will produce a farewell.
fn has_farewell_room(actor: &ControlBlock) -> bool {
    // A concurrent sender has already claimed its pool reservation but still needs
    // a place in this inbox. Do not promise its place to another relationship.
    admits_commitment(
        actor
            .farewell_commitments
            .saturating_add(actor.farewells_in_flight),
        queued_farewells(actor),
    )
}

/// `SpawnActor`: program in `x0`, memory budget in pages in `x1` (zero for the default), spawn
/// flags in `x2`. Returns the child's packed address in `x1`.
pub fn spawn_actor(trap_frame: *mut TrapFrame) -> *mut TrapFrame {
    let [program, requested_memory, flags, ..] = arguments(trap_frame);
    match spawn(program, requested_memory, flags) {
        Ok(child) => answer(
            trap_frame,
            SystemCallStatus::Accepted,
            pack_local_address(child),
        ),
        Err(status) => answer(trap_frame, status, 0),
    }
    trap_frame
}

fn spawn(
    program: u64,
    requested_memory: u64,
    flags: u64,
) -> Result<LocalAddress, SystemCallStatus> {
    let image = program_image(program).ok_or(SystemCallStatus::InvalidArgument)?;
    let (lineage, survival) = decode_spawn_flags(flags).ok_or(SystemCallStatus::InvalidArgument)?;
    let parent = caller()?;
    let limit = system_limit();
    // Only the kernel-created system steward can start the authority-bearing
    // incarnation. Other copies of the same executable are ordinary actors.
    let genesis = with_caller(parent, |actor| actor.name == SYSTEM_STEWARD);
    if genesis && (genesis_address().is_some() || flags != 0 || requested_memory != 0) {
        return Err(SystemCallStatus::PermissionDenied);
    }
    let name = if genesis {
        Name::GENESIS
    } else {
        Name::UNNAMED
    };

    // A tether promises the parent a farewell, so a pool slot is set aside for it up front. The
    // slot goes back below if anything after this fails.
    let tethered = lineage == Lineage::Tethered;
    if tethered && !MESSAGE_POOL.lock().reserve() {
        return Err(SystemCallStatus::BudgetExhausted);
    }

    // Decide what the child may have, and reserve its place in the parent's books, in one step.
    // Reserving before the child exists means a child that ends at once finds the books ready.
    let reservation = with_caller(parent, |actor| {
        let parent_budget = actor
            .configuration
            .as_ref()
            .ok_or(SystemCallStatus::InvalidArgument)?
            .resource_budget;
        let budget = if genesis {
            parent_budget
        } else {
            child_budget(parent_budget, limit.budget, requested_memory)
                .ok_or(SystemCallStatus::InvalidArgument)?
        };
        limit
            .check_grant(Some(parent_budget), budget)
            .map_err(|_| SystemCallStatus::BudgetExhausted)?;

        if tethered && !has_farewell_room(actor) {
            return Err(SystemCallStatus::BudgetExhausted);
        }
        actor.child_count = actor.child_count.saturating_add(1);
        if tethered {
            actor.farewell_commitments = actor.farewell_commitments.saturating_add(1);
        }
        Ok(Configuration {
            resource_budget: budget,
            overflow_policy: OverflowPolicy::EndActor,
            lineage,
            survival,
        })
    });
    let configuration = match reservation {
        Ok(configuration) => configuration,
        Err(status) => {
            if tethered {
                MESSAGE_POOL.lock().unreserve(1);
            }
            return Err(status);
        }
    };

    match table::enqueue(Actor::new(name, configuration, Image::Elf(image)).with_parent(parent)) {
        Ok(child) => {
            if genesis {
                designate_genesis(child);
            }
            Ok(child)
        }
        Err(_) => {
            // The child never existed, so give back what was reserved for it.
            let _ = with_control_block(parent.slot_index() as usize, |actor| {
                if actor.generation_counter == parent.generation_counter() {
                    actor.child_count = actor.child_count.saturating_sub(1);
                }
            });
            if tethered {
                release_commitment(parent);
            }
            Err(SystemCallStatus::BudgetExhausted)
        }
    }
}

/// `TerminateActor`: target address in `x0`. Allowed for the target's parent and for Genesis.
///
/// The target ends no later than its next scheduling point, which is within one timer tick even
/// when it is running on another core. Ending oneself is allowed and is immediate.
pub fn terminate_actor(trap_frame: *mut TrapFrame) -> *mut TrapFrame {
    let [packed, ..] = arguments(trap_frame);
    let outcome = (|| {
        let requester = caller()?;
        let target = local_address(packed)?;

        let parent = with_control_block(target.slot_index() as usize, |actor| {
            if actor.generation_counter != target.generation_counter()
                || matches!(actor.state, State::Free | State::Exiting)
            {
                return Err(SystemCallStatus::ActorNotFound);
            }
            if matches!(actor.name, KERNEL_STEWARD | SYSTEM_STEWARD) {
                return Err(SystemCallStatus::PermissionDenied);
            }
            Ok(actor.parent_address)
        })
        .ok_or(SystemCallStatus::MalformedAddress)??;

        if !may_terminate(requester, parent, genesis_address()) {
            return Err(SystemCallStatus::PermissionDenied);
        }
        Ok((requester, target))
    })();

    let (requester, target) = match outcome {
        Ok(pair) => pair,
        Err(status) => {
            answer(trap_frame, status, 0);
            return trap_frame;
        }
    };
    let cause = Cause::Terminated {
        requester_address: Address::Local(requester),
    };

    if requester == target {
        // An actor ending itself never returns to its caller.
        return lifecycle::end_current_actor(cause)
            .expect("TerminateActor invoked without a running actor")
            as *mut TrapFrame;
    }

    let status = match request_termination(target, cause) {
        RequestOutcome::Requested => SystemCallStatus::Accepted,
        RequestOutcome::AlreadyGone => SystemCallStatus::ActorNotFound,
    };
    answer(trap_frame, status, 0);
    trap_frame
}

/// `WatchActor`: target address in `x0`. The caller receives one farewell when the target ends.
///
/// Watching an actor that is already gone delivers a farewell at once, with the cause
/// `NoSuchActor`, so a watcher never waits for something that cannot happen.
pub fn watch_actor(trap_frame: *mut TrapFrame) -> *mut TrapFrame {
    let [packed, ..] = arguments(trap_frame);
    let status = match watch(packed) {
        Ok(()) => SystemCallStatus::Accepted,
        Err(status) => status,
    };
    answer(trap_frame, status, 0);
    trap_frame
}

fn watch(packed: u64) -> Result<(), SystemCallStatus> {
    let watcher = caller()?;
    let target = local_address(packed)?;
    if target == watcher {
        return Err(SystemCallStatus::InvalidArgument);
    }

    // Reserve the farewell's place, in the pool and in the inbox's books, before registering, so
    // registration cannot outrun them.
    if !MESSAGE_POOL.lock().reserve() {
        return Err(SystemCallStatus::BudgetExhausted);
    }
    let reserved = with_caller(watcher, |actor| {
        if !has_farewell_room(actor) {
            return Err(SystemCallStatus::BudgetExhausted);
        }
        actor.farewell_commitments = actor.farewell_commitments.saturating_add(1);
        Ok(())
    });
    if let Err(status) = reserved {
        MESSAGE_POOL.lock().unreserve(1);
        return Err(status);
    }

    enum Registration {
        Registered,
        AlreadyWatching,
        Full,
        Gone,
    }
    let registration = with_control_block(target.slot_index() as usize, |actor| {
        if actor.generation_counter != target.generation_counter()
            || matches!(actor.state, State::Free | State::Exiting)
        {
            return Registration::Gone;
        }
        if actor.watchers.contains(&Some(watcher)) {
            return Registration::AlreadyWatching;
        }
        match actor.watchers.iter_mut().find(|slot| slot.is_none()) {
            Some(slot) => {
                *slot = Some(watcher);
                Registration::Registered
            }
            None => Registration::Full,
        }
    })
    .unwrap_or(Registration::Gone);

    match registration {
        Registration::Registered => Ok(()),
        Registration::AlreadyWatching | Registration::Full => {
            // Nothing will fire for this attempt, so give its reservation back.
            release_commitment(watcher);
            if matches!(registration, Registration::Full) {
                Err(SystemCallStatus::BudgetExhausted)
            } else {
                Ok(())
            }
        }
        Registration::Gone => {
            // Tell the watcher now, spending the reservation made above.
            let notice = FarewellNotice {
                actor: target,
                cause: Cause::NoSuchActor,
            };
            let _ = tell_farewell(watcher, notice);
            Ok(())
        }
    }
}

/// `UnwatchActor`: target address in `x0`. Stops a watch that has not fired. Always succeeds for a
/// well-formed address, because there is nothing to undo once a watch has fired or never existed.
pub fn unwatch_actor(trap_frame: *mut TrapFrame) -> *mut TrapFrame {
    let [packed, ..] = arguments(trap_frame);
    let result = (|| {
        let watcher = caller()?;
        let target = local_address(packed)?;
        let removed = with_control_block(target.slot_index() as usize, |actor| {
            if actor.generation_counter != target.generation_counter() {
                return false;
            }
            match actor
                .watchers
                .iter_mut()
                .find(|slot| **slot == Some(watcher))
            {
                Some(slot) => {
                    *slot = None;
                    true
                }
                None => false,
            }
        })
        .unwrap_or(false);
        if removed {
            release_commitment(watcher);
        }
        Ok::<(), SystemCallStatus>(())
    })();
    answer(
        trap_frame,
        result.err().unwrap_or(SystemCallStatus::Accepted),
        0,
    );
    trap_frame
}

/// `BecomeGuardian`: no arguments. From now on a tethered child's failure reaches the caller as a
/// farewell instead of bringing the caller down.
pub fn become_guardian(trap_frame: *mut TrapFrame) -> *mut TrapFrame {
    let status = match caller() {
        Ok(address) => {
            with_caller(address, |actor| actor.is_guardian = true);
            SystemCallStatus::Accepted
        }
        Err(status) => status,
    };
    answer(trap_frame, status, 0);
    trap_frame
}
