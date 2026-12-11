//! The calling actor's own execution: its clock and its turn on the core.

use foundation::{system_call::SystemCall, system_call_status::SystemCallStatus};

use crate::system_call_wrappers::{invoke, status_of};

/// Reads the node's monotonic clock, in nanoseconds since the node booted.
///
/// The origin is node-local, so a value from one node means nothing on another. The clock only
/// moves forward, and reads on different cores agree about order.
///
/// # Errors
/// Returns the kernel's rejection, which only an unsupported kernel produces.
pub fn monotonic_nanoseconds() -> Result<u64, SystemCallStatus> {
    // SAFETY: The call takes no pointers and only writes the two result registers.
    let (status, nanoseconds) = unsafe { invoke(SystemCall::ReadMonotonicTime.number(), [0; 6]) };
    match status_of(status) {
        SystemCallStatus::Accepted => Ok(nanoseconds),
        rejection => Err(rejection),
    }
}

/// Gives every other runnable actor a turn before this one continues.
///
/// This is not a wait: when nothing else can run the caller resumes at once.
///
/// # Errors
/// Returns the kernel's rejection, which only an unsupported kernel produces.
pub fn yield_execution() -> Result<(), SystemCallStatus> {
    // SAFETY: The call takes no pointers and only writes the two result registers.
    let (status, _) = unsafe { invoke(SystemCall::YieldExecution.number(), [0; 6]) };
    match status_of(status) {
        SystemCallStatus::Accepted => Ok(()),
        rejection => Err(rejection),
    }
}
