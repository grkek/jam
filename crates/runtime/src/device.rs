//! Mapping the device registers this actor has been granted.

use foundation::{system_call::SystemCall, system_call_status::SystemCallStatus};

use crate::system_call_wrappers::invoke;

fn call(number: SystemCall, argument: u64) -> Result<u64, SystemCallStatus> {
    // SAFETY: Both calls take one scalar and the kernel validates it against this actor's grants.
    let (status, value) = unsafe { invoke(number.number(), [argument, 0, 0, 0, 0, 0]) };
    match SystemCallStatus::try_from(status).unwrap_or(SystemCallStatus::UnknownSystemCall) {
        SystemCallStatus::Accepted => Ok(value),
        status => Err(status),
    }
}

/// Maps the granted region `index` and returns its address. Access it with volatile operations.
///
/// # Errors
/// Fails if the grant does not exist, is already mapped, or no page table can be allocated.
pub fn map_device(index: usize) -> Result<usize, SystemCallStatus> {
    let address = call(SystemCall::MapDeviceMemory, index as u64)?;
    usize::try_from(address).map_err(|_| SystemCallStatus::InvalidArgument)
}

/// Removes the mapping that starts at `address`.
///
/// # Safety
/// No pointer or reference into the mapping may be used afterwards.
///
/// # Errors
/// Fails if this actor has no device mapping starting there.
pub unsafe fn unmap_device(address: usize) -> Result<(), SystemCallStatus> {
    call(SystemCall::UnmapDeviceMemory, address as u64).map(|_| ())
}
