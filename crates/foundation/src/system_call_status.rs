//! What the kernel answers after a system call.
//!
//! The status returns in `x0`. A call that produces a value, such as `CurrentAddress`,
//! returns it in `x1`.

/// Outcome of a system call.
///
/// Sending to, terminating, or watching an actor that has already ended is not an error:
/// those calls are accepted silently so callers cannot probe whether an actor is alive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum SystemCallStatus {
    /// The call was carried out.
    Accepted = 0,
    /// The call number does not name a system call.
    UnknownSystemCall = 1,
    /// The caller lacks the authority, for example terminating an actor it did not spawn.
    PermissionDenied = 2,
    /// The call would exceed the caller's resource budget.
    BudgetExhausted = 3,
    /// An address argument is not a valid address, which is different from an actor being dead.
    MalformedAddress = 4,
    /// Another argument is out of range or inconsistent.
    InvalidArgument = 5,
    /// A wait ended because its timeout passed.
    TimedOut = 6,
    /// A scroll reference is stale, forged, or in the wrong state for this call.
    InvalidScrollReference = 7,
    /// No matching message is currently available.
    WouldBlock = 8,
    /// The receive buffer is too small; x1 reports the required record size.
    BufferTooSmall = 9,
    /// A user buffer is unmapped, outside EL0, or lacks required permissions.
    InvalidUserMemory = 10,
    /// The requested option is defined but not implemented.
    UnsupportedOperation = 11,
    /// No live actor is registered under the requested name.
    ActorNotFound = 12,
}

/// A status number the caller did not expect from the kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnknownSystemCallStatus {
    /// The number that was received.
    pub requested_number: u64,
}

impl SystemCallStatus {
    /// Every status, in numeric order.
    pub const ALL: [Self; 13] = [
        Self::Accepted,
        Self::UnknownSystemCall,
        Self::PermissionDenied,
        Self::BudgetExhausted,
        Self::MalformedAddress,
        Self::InvalidArgument,
        Self::TimedOut,
        Self::InvalidScrollReference,
        Self::WouldBlock,
        Self::BufferTooSmall,
        Self::InvalidUserMemory,
        Self::UnsupportedOperation,
        Self::ActorNotFound,
    ];

    /// The number placed in the status register.
    #[must_use]
    pub const fn number(self) -> u64 {
        self as u64
    }
}

impl TryFrom<u64> for SystemCallStatus {
    type Error = UnknownSystemCallStatus;

    fn try_from(requested_number: u64) -> Result<Self, Self::Error> {
        Self::ALL
            .iter()
            .copied()
            .find(|status| status.number() == requested_number)
            .ok_or(UnknownSystemCallStatus { requested_number })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fails to compile when a status is added without being listed here, which is how
    /// `ALL` once came to miss `ActorNotFound` and made it decode as an unknown call.
    const fn is_listed(status: SystemCallStatus) -> bool {
        match status {
            SystemCallStatus::Accepted
            | SystemCallStatus::UnknownSystemCall
            | SystemCallStatus::PermissionDenied
            | SystemCallStatus::BudgetExhausted
            | SystemCallStatus::MalformedAddress
            | SystemCallStatus::InvalidArgument
            | SystemCallStatus::TimedOut
            | SystemCallStatus::InvalidScrollReference
            | SystemCallStatus::WouldBlock
            | SystemCallStatus::BufferTooSmall
            | SystemCallStatus::InvalidUserMemory
            | SystemCallStatus::UnsupportedOperation
            | SystemCallStatus::ActorNotFound => true,
        }
    }

    #[test]
    fn all_lists_every_status_exactly_once_in_numeric_order() {
        for (index, status) in SystemCallStatus::ALL.iter().enumerate() {
            assert!(is_listed(*status));
            assert_eq!(status.number(), index as u64, "{status:?} is out of order");
        }
        // The first number past the table must not decode.
        let past_the_end = SystemCallStatus::ALL.len() as u64;
        assert!(SystemCallStatus::try_from(past_the_end).is_err());
    }

    #[test]
    fn actor_not_found_survives_the_round_trip() {
        let number = SystemCallStatus::ActorNotFound.number();
        assert_eq!(
            SystemCallStatus::try_from(number),
            Ok(SystemCallStatus::ActorNotFound)
        );
    }

    #[test]
    fn accepted_is_zero() {
        assert_eq!(SystemCallStatus::Accepted.number(), 0);
    }

    #[test]
    fn every_status_round_trips_through_its_number() {
        for status in SystemCallStatus::ALL {
            assert_eq!(SystemCallStatus::try_from(status.number()), Ok(status));
        }
    }

    #[test]
    fn numbers_are_contiguous_and_match_their_position() {
        for (position, status) in SystemCallStatus::ALL.iter().enumerate() {
            assert_eq!(status.number(), u64::try_from(position).unwrap());
        }
    }

    #[test]
    fn unknown_numbers_are_rejected() {
        assert_eq!(
            SystemCallStatus::try_from(9999),
            Err(UnknownSystemCallStatus {
                requested_number: 9999
            })
        );
    }
}
