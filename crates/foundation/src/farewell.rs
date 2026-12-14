//! What a watcher receives when an actor ends.

use crate::{
    address::{Address, LocalAddress},
    cause::Cause,
    tag::Tag,
};

/// Largest testimony the kernel will carry, regardless of an actor's resource budget.
pub const TESTIMONY_BYTE_MAXIMUM: usize = 1024;

/// An actor's own last words: bounded, opaque to the kernel, and authored by the actor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Testimony {
    length: usize,
    bytes: [u8; TESTIMONY_BYTE_MAXIMUM],
}

impl Testimony {
    /// Testimony with nothing in it.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            length: 0,
            bytes: [0; TESTIMONY_BYTE_MAXIMUM],
        }
    }

    /// Copies as much of `source_bytes` as fits, discarding the rest.
    #[must_use]
    pub fn from_bytes(source_bytes: &[u8]) -> Self {
        let mut bytes = [0_u8; TESTIMONY_BYTE_MAXIMUM];
        let mut length = 0;
        for (destination, source) in bytes.iter_mut().zip(source_bytes) {
            *destination = *source;
            length += 1;
        }
        Self { length, bytes }
    }

    /// The bytes the actor left behind.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.length).unwrap_or(&[])
    }
}

impl Default for Testimony {
    fn default() -> Self {
        Self::empty()
    }
}

/// Delivered to every watcher when an actor ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Farewell {
    /// Address of the actor that ended.
    pub address: Address,
    /// Why it ended, as established by the kernel.
    pub cause: Cause,
    /// What the actor said about itself, if anything.
    pub testimony: Testimony,
}

/// Protocol number reserved for messages the kernel itself sends.
///
/// Anyone can put this number in a tag, so a receiver must also check that the sender is
/// [`KERNEL_ADDRESS`], which no actor can have.
pub const KERNEL_PROTOCOL: u16 = 0xFFFF;

/// Tag of the message that tells a watcher an actor has ended.
pub const FAREWELL_TAG: Tag = Tag::new(KERNEL_PROTOCOL, 1);

/// The sender of kernel-originated messages.
///
/// Its slot is past every real slot, so no actor ever holds it, and the kernel authenticates the
/// sender of every message, so no actor can send as it.
pub const KERNEL_ADDRESS: LocalAddress = LocalAddress::new(u32::MAX, u32::MAX);

/// Bytes a farewell occupies as a message payload.
pub const FAREWELL_WIRE_BYTE_COUNT: usize = 8 + 1 + 8;

/// What the kernel tells a watcher: which actor ended and why.
///
/// This is the part of a [`Farewell`] that fits a fixed, node-local record. It carries no
/// testimony, because no call yet lets an actor leave any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FarewellNotice {
    /// The actor that ended.
    pub actor: LocalAddress,
    /// Why it ended.
    pub cause: Cause,
}

/// Why bytes could not be read as a [`FarewellNotice`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FarewellWireError {
    /// The payload is not exactly [`FAREWELL_WIRE_BYTE_COUNT`] bytes.
    WrongLength,
    /// The cause code is not one this version knows.
    UnknownCause,
    /// A field that must be empty for this cause is not.
    NonCanonical,
}

/// Packs an address as the kernel does for registers: slot in the low half, generation above.
const fn pack(address: LocalAddress) -> u64 {
    address.slot_index() as u64 | ((address.generation_counter() as u64) << 32)
}

/// Reads an address packed by [`pack`].
fn unpack(packed: u64) -> LocalAddress {
    let [s0, s1, s2, s3, g0, g1, g2, g3] = packed.to_le_bytes();
    LocalAddress::new(
        u32::from_le_bytes([s0, s1, s2, s3]),
        u32::from_le_bytes([g0, g1, g2, g3]),
    )
}

impl FarewellNotice {
    /// Writes the notice as a message payload.
    ///
    /// Returns `None` for a cause that cannot travel in a node-local record: one that names a
    /// remote actor or a node. The kernel never produces those today.
    #[must_use]
    pub fn to_wire_bytes(&self) -> Option<[u8; FAREWELL_WIRE_BYTE_COUNT]> {
        let (code, related) = match self.cause {
            Cause::Completed => (0_u8, None),
            Cause::Terminated { requester_address } => (1, Some(local_of(requester_address)?)),
            Cause::KernelTerminated => (2, None),
            Cause::Tethered { origin_address } => (3, Some(local_of(origin_address)?)),
            Cause::Panicked => (4, None),
            Cause::Faulted => (5, None),
            Cause::MemoryBudgetExhausted => (6, None),
            Cause::InboxBudgetExhausted => (7, None),
            Cause::ParentDeparted => (8, None),
            Cause::NoSuchActor => (10, None),
            Cause::ConnectionSevered { .. } => return None,
        };
        let mut bytes = [0_u8; FAREWELL_WIRE_BYTE_COUNT];
        let (subject, rest) = bytes.split_at_mut(8);
        subject.copy_from_slice(&pack(self.actor).to_le_bytes());
        let (code_byte, related_bytes) = rest.split_at_mut(1);
        code_byte.copy_from_slice(&[code]);
        related_bytes.copy_from_slice(&related.map_or(0, pack).to_le_bytes());
        Some(bytes)
    }

    /// Reads a payload written by [`Self::to_wire_bytes`].
    ///
    /// # Errors
    /// Returns a [`FarewellWireError`] for a payload of the wrong size, an unknown cause, or a
    /// related-actor field that should be empty and is not.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, FarewellWireError> {
        let bytes: &[u8; FAREWELL_WIRE_BYTE_COUNT] = bytes
            .try_into()
            .map_err(|_| FarewellWireError::WrongLength)?;
        let (subject, rest) = bytes.split_at(8);
        let (code, related) = rest.split_at(1);
        let subject = unpack(u64::from_le_bytes(
            subject
                .try_into()
                .map_err(|_| FarewellWireError::WrongLength)?,
        ));
        let related = u64::from_le_bytes(
            related
                .try_into()
                .map_err(|_| FarewellWireError::WrongLength)?,
        );
        let code = *code.first().ok_or(FarewellWireError::WrongLength)?;

        let needs_related = matches!(code, 1 | 3);
        if !needs_related && related != 0 {
            return Err(FarewellWireError::NonCanonical);
        }
        let related_address = Address::Local(unpack(related));
        let cause = match code {
            0 => Cause::Completed,
            1 => Cause::Terminated {
                requester_address: related_address,
            },
            2 => Cause::KernelTerminated,
            3 => Cause::Tethered {
                origin_address: related_address,
            },
            4 => Cause::Panicked,
            5 => Cause::Faulted,
            6 => Cause::MemoryBudgetExhausted,
            7 => Cause::InboxBudgetExhausted,
            8 => Cause::ParentDeparted,
            10 => Cause::NoSuchActor,
            _ => return Err(FarewellWireError::UnknownCause),
        };
        Ok(Self {
            actor: subject,
            cause,
        })
    }
}

fn local_of(address: Address) -> Option<LocalAddress> {
    match address {
        Address::Local(local) => Some(local),
        Address::Remote(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::LocalAddress;

    #[test]
    fn short_testimony_is_kept_whole() {
        let testimony = Testimony::from_bytes(b"out of cheese");
        assert_eq!(testimony.as_bytes(), b"out of cheese");
    }

    #[test]
    fn oversized_testimony_is_truncated_to_the_maximum() {
        let oversized = [7_u8; TESTIMONY_BYTE_MAXIMUM * 2];
        let testimony = Testimony::from_bytes(&oversized);
        assert_eq!(testimony.as_bytes().len(), TESTIMONY_BYTE_MAXIMUM);
    }

    #[test]
    fn empty_testimony_has_no_bytes() {
        assert!(Testimony::default().as_bytes().is_empty());
    }

    #[test]
    fn farewell_carries_actor_cause_and_testimony() {
        let address = Address::Local(LocalAddress::new(2, 5));
        let farewell = Farewell {
            address,
            cause: Cause::Panicked,
            testimony: Testimony::from_bytes(b"index out of range"),
        };
        assert_eq!(farewell.address, address);
        assert_eq!(farewell.cause, Cause::Panicked);
        assert_eq!(farewell.testimony.as_bytes(), b"index out of range");
    }
    fn everyone() -> [Cause; 10] {
        let someone = Address::Local(LocalAddress::new(4, 9));
        [
            Cause::Completed,
            Cause::Terminated {
                requester_address: someone,
            },
            Cause::KernelTerminated,
            Cause::Tethered {
                origin_address: someone,
            },
            Cause::Panicked,
            Cause::Faulted,
            Cause::MemoryBudgetExhausted,
            Cause::InboxBudgetExhausted,
            Cause::ParentDeparted,
            Cause::NoSuchActor,
        ]
    }

    #[test]
    fn every_cause_round_trips_through_the_wire() {
        for cause in everyone() {
            let notice = FarewellNotice {
                actor: LocalAddress::new(1234, 5678),
                cause,
            };
            let bytes = notice.to_wire_bytes().unwrap();
            assert_eq!(FarewellNotice::from_wire_bytes(&bytes), Ok(notice));
        }
    }

    #[test]
    fn a_cause_naming_a_node_cannot_travel_in_a_local_record() {
        let notice = FarewellNotice {
            actor: LocalAddress::new(1, 1),
            cause: Cause::ConnectionSevered {
                node_identifier: crate::node_identifier::NodeIdentifier::from_ed25519_public_key(
                    &[7; 32],
                ),
            },
        };
        assert!(notice.to_wire_bytes().is_none());
    }

    #[test]
    fn the_wrong_length_is_refused_at_every_size() {
        let bytes = FarewellNotice {
            actor: LocalAddress::new(1, 1),
            cause: Cause::Completed,
        }
        .to_wire_bytes()
        .unwrap();
        for length in 0..=FAREWELL_WIRE_BYTE_COUNT + 2 {
            if length == FAREWELL_WIRE_BYTE_COUNT {
                continue;
            }
            let mut padded = [0_u8; FAREWELL_WIRE_BYTE_COUNT + 2];
            padded[..FAREWELL_WIRE_BYTE_COUNT].copy_from_slice(&bytes);
            assert_eq!(
                FarewellNotice::from_wire_bytes(&padded[..length]),
                Err(FarewellWireError::WrongLength)
            );
        }
    }

    #[test]
    fn an_unknown_or_unsupported_cause_code_is_refused() {
        let mut bytes = [0_u8; FAREWELL_WIRE_BYTE_COUNT];
        for code in [9_u8, 11, 12, 255] {
            bytes[8] = code;
            assert_eq!(
                FarewellNotice::from_wire_bytes(&bytes),
                Err(FarewellWireError::UnknownCause),
                "code {code}"
            );
        }
    }

    #[test]
    fn a_related_actor_where_none_belongs_is_not_canonical() {
        let mut bytes = FarewellNotice {
            actor: LocalAddress::new(1, 1),
            cause: Cause::Completed,
        }
        .to_wire_bytes()
        .unwrap();
        bytes[9] = 1;
        assert_eq!(
            FarewellNotice::from_wire_bytes(&bytes),
            Err(FarewellWireError::NonCanonical)
        );
    }

    #[test]
    fn the_kernel_address_is_not_a_slot_any_actor_can_have() {
        // Slot numbers come from a table far smaller than this.
        assert_eq!(KERNEL_ADDRESS.slot_index(), u32::MAX);
        assert_eq!(FAREWELL_TAG.protocol(), KERNEL_PROTOCOL);
    }
}
