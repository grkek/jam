//! Creating, ending and watching other actors.
//!
//! These wrap the lifecycle calls. An actor that supervises others typically starts them with
//! [`spawn_actor`], watches them, and waits for [`await_farewell`] to learn how each one ended.

use foundation::{
    address::LocalAddress,
    farewell::{FAREWELL_TAG, FarewellNotice, KERNEL_ADDRESS},
    supervision::{GENESIS_PROGRAM, PING_PROGRAM, SPAWN_DETACHED, SPAWN_TETHERED},
    system_call::SystemCall,
    system_call_status::SystemCallStatus,
};

use crate::{
    inbox::{self, MessageSelector, MessagingError},
    system_call_wrappers::{invoke, status_of},
};

/// The program that starts a new Genesis.
pub const GENESIS: u64 = GENESIS_PROGRAM;

/// The program that starts a new Ping actor.
pub const PING: u64 = PING_PROGRAM;

/// How a child relates to its parent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpawnOptions {
    /// Memory budget in pages. Zero means the default, lowered to the parent's own budget if that
    /// is smaller. A parent can grant at most what it holds itself.
    pub memory_pages: u64,
    /// A failure of the child travels to the parent and brings it down, unless the parent is a
    /// guardian, which is told instead.
    pub tethered: bool,
    /// The child outlives its parent. Otherwise it ends when its parent ends.
    pub detached: bool,
}

impl SpawnOptions {
    fn flags(self) -> u64 {
        let tethered = if self.tethered { SPAWN_TETHERED } else { 0 };
        let detached = if self.detached { SPAWN_DETACHED } else { 0 };
        tethered | detached
    }
}

fn accepted(status: u64, value: u64) -> Result<u64, SystemCallStatus> {
    match status_of(status) {
        SystemCallStatus::Accepted => Ok(value),
        rejection => Err(rejection),
    }
}

/// Starts `program` as a child of the caller.
///
/// # Errors
/// `InvalidArgument` for an unknown program or flags, and `BudgetExhausted` when the requested
/// budget exceeds the caller's, the caller has no room for another farewell, or no actor slot is free.
pub fn spawn_actor(program: u64, options: SpawnOptions) -> Result<LocalAddress, SystemCallStatus> {
    // SAFETY: The call takes no pointers; it only reads its three arguments.
    let (status, value) = unsafe {
        invoke(
            SystemCall::SpawnActor.number(),
            [program, options.memory_pages, options.flags(), 0, 0, 0],
        )
    };
    accepted(status, value).map(LocalAddress::from_packed)
}

/// Asks the kernel to end `target`. Only its parent and Genesis may.
///
/// The target ends no later than its next scheduling point. This returns when the request is in
/// place, not when the target is gone; a watcher learns when it is.
///
/// # Errors
/// `PermissionDenied` for anyone else, and `ActorNotFound` when the target is already gone.
pub fn terminate_actor(target: LocalAddress) -> Result<(), SystemCallStatus> {
    // SAFETY: The call takes no pointers.
    let (status, value) = unsafe {
        invoke(
            SystemCall::TerminateActor.number(),
            [target.to_packed(), 0, 0, 0, 0, 0],
        )
    };
    accepted(status, value).map(|_| ())
}

/// Asks to be sent one farewell when `target` ends.
///
/// Watching an actor that is already gone delivers a farewell at once, with the cause
/// `NoSuchActor`, so a watcher never waits for something that cannot happen.
///
/// # Errors
/// `BudgetExhausted` when the caller already has as many pending farewells as it may, or the
/// target already has as many watchers as it may.
pub fn watch_actor(target: LocalAddress) -> Result<(), SystemCallStatus> {
    // SAFETY: The call takes no pointers.
    let (status, value) = unsafe {
        invoke(
            SystemCall::WatchActor.number(),
            [target.to_packed(), 0, 0, 0, 0, 0],
        )
    };
    accepted(status, value).map(|_| ())
}

/// Cancels a watch that has not fired. Harmless when there is nothing to cancel.
///
/// # Errors
/// `MalformedAddress` for an address that cannot exist.
pub fn unwatch_actor(target: LocalAddress) -> Result<(), SystemCallStatus> {
    // SAFETY: The call takes no pointers.
    let (status, value) = unsafe {
        invoke(
            SystemCall::UnwatchActor.number(),
            [target.to_packed(), 0, 0, 0, 0, 0],
        )
    };
    accepted(status, value).map(|_| ())
}

/// From now on, a tethered child's failure reaches the caller as a farewell instead of bringing
/// the caller down. This is what lets a supervisor outlive the actors it supervises.
///
/// # Errors
/// Only an unsupported kernel rejects this.
pub fn become_guardian() -> Result<(), SystemCallStatus> {
    // SAFETY: The call takes no pointers.
    let (status, value) = unsafe { invoke(SystemCall::BecomeGuardian.number(), [0; 6]) };
    accepted(status, value).map(|_| ())
}

/// Why waiting for a farewell failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FarewellError {
    /// The kernel rejected the receive.
    Messaging(MessagingError),
    /// A message wore the farewell tag but was not from the kernel or was malformed.
    ///
    /// Any actor can put the farewell tag on a message, so a farewell counts only when the
    /// kernel-authenticated sender is the kernel. The forged message has been consumed.
    Forged,
}

/// Waits for the next farewell and returns it.
///
/// `record` is scratch space for the received message and must be large enough for it.
///
/// # Errors
/// Reports a receive failure, or a forged farewell, which it consumes and refuses.
pub fn await_farewell(record: &mut [u8]) -> Result<FarewellNotice, FarewellError> {
    let selector = MessageSelector {
        tag: Some(FAREWELL_TAG),
        ..MessageSelector::default()
    };
    let message = inbox::await_matching(selector, record).map_err(FarewellError::Messaging)?;
    if message.sender != KERNEL_ADDRESS {
        return Err(FarewellError::Forged);
    }
    FarewellNotice::from_wire_bytes(message.payload).map_err(|_| FarewellError::Forged)
}

/// Send a catalog request to a resolved remote spawner. Retry with the
/// same request number and a new correlation if the result is lost.
///
/// # Errors
/// Returns the local routing error or rejects a zero request number.
#[cfg(feature = "remote")]
pub fn request_remote_spawn(
    spawner: foundation::address::RemoteAddress,
    request: foundation::remote_spawn::Request,
    correlation: u64,
) -> Result<(), SystemCallStatus> {
    if request.number == 0 {
        return Err(SystemCallStatus::InvalidArgument);
    }
    crate::routing::tell_address(
        foundation::address::Address::Remote(spawner),
        foundation::remote_spawn::REQUEST,
        correlation,
        &request.encode(),
    )
}
