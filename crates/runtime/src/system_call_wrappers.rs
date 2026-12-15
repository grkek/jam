//! Register-level system-call entry used by the typed runtime operations.

/// Invokes a call while declaring both result registers as clobbered.
///
/// # Safety
/// Any pointer encoded in `arguments` must remain valid for the operation and
/// have the access permissions and lifetime required by the call's ABI.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn invoke(number: u64, arguments: [u64; 6]) -> (u64, u64) {
    let [
        mut status,
        mut value,
        argument_two,
        argument_three,
        argument_four,
        argument_five,
    ] = arguments;
    // SAFETY: The caller upholds pointer validity. No `nomem` or `readonly`
    // promise is made: the kernel can read or write the caller's buffers.
    unsafe {
        core::arch::asm!("svc #0",
            in("x8") number,
            inout("x0") status,
            inout("x1") value,
            in("x2") argument_two,
            in("x3") argument_three,
            in("x4") argument_four,
            in("x5") argument_five,
            options(nostack));
    }
    (status, value)
}

/// Host builds cannot issue JAM's `AArch64` supervisor calls.
///
/// # Safety
/// Same pointer contract as the target implementation; no pointers are used here.
#[cfg(not(target_arch = "aarch64"))]
pub(crate) unsafe fn invoke(_number: u64, _arguments: [u64; 6]) -> (u64, u64) {
    (
        foundation::system_call_status::SystemCallStatus::UnsupportedOperation.number(),
        0,
    )
}

/// Decodes a status register without ever mistaking an unknown value for success.
///
/// A number the runtime does not know becomes `UnknownSystemCall`, so a newer kernel cannot
/// make an older actor believe a rejected call was accepted.
pub(crate) fn status_of(raw: u64) -> foundation::system_call_status::SystemCallStatus {
    use foundation::system_call_status::SystemCallStatus;
    SystemCallStatus::try_from(raw).unwrap_or(SystemCallStatus::UnknownSystemCall)
}

#[cfg(test)]
mod tests {
    use foundation::system_call_status::SystemCallStatus;

    use super::status_of;

    #[test]
    fn every_status_the_kernel_can_send_decodes_to_itself() {
        for status in SystemCallStatus::ALL {
            assert_eq!(status_of(status.number()), status);
        }
    }

    #[test]
    fn a_status_nobody_defined_is_never_mistaken_for_success() {
        assert_eq!(status_of(9_999), SystemCallStatus::UnknownSystemCall);
        assert_eq!(status_of(u64::MAX), SystemCallStatus::UnknownSystemCall);
    }

    #[test]
    fn actor_not_found_reaches_the_actor_intact() {
        // Regression: this once decoded as UnknownSystemCall.
        assert_eq!(
            status_of(SystemCallStatus::ActorNotFound.number()),
            SystemCallStatus::ActorNotFound
        );
    }
}
