//! Addresses of strands, and the envelope that carries them across actors.
//!
//! The kernel only ever sees an actor's address. It never parses a payload, so the strand
//! a message is meant for travels in a small envelope at the front of the payload. A
//! strand address has the same shape as the kernel's own: a slot index plus a generation
//! that changes whenever the slot is reused, so a stale address reaches no one.

use alloc::vec::Vec;

/// Bytes a strand address occupies on the wire.
pub const STRAND_ADDRESS_WIRE_BYTE_COUNT: usize = 8;

/// Bytes the envelope occupies at the front of a payload.
pub const ENVELOPE_BYTE_COUNT: usize = 2 * STRAND_ADDRESS_WIRE_BYTE_COUNT;

/// Names one strand inside one actor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StrandAddress {
    index: u32,
    generation: u32,
}

impl StrandAddress {
    /// Names no strand. Real strands start at generation 1, so this never matches one.
    pub const NONE: Self = Self {
        index: u32::MAX,
        generation: 0,
    };

    /// Builds an address from a slot index and generation.
    #[must_use]
    pub const fn new(index: u32, generation: u32) -> Self {
        Self { index, generation }
    }

    /// The slot this strand occupies.
    #[must_use]
    pub const fn index(self) -> u32 {
        self.index
    }

    /// Changes every time the slot is reused.
    #[must_use]
    pub const fn generation(self) -> u32 {
        self.generation
    }

    /// Whether this is [`Self::NONE`].
    #[must_use]
    pub const fn is_none(self) -> bool {
        self.generation == 0
    }

    /// Little-endian bytes: index, then generation.
    #[must_use]
    pub fn to_wire_bytes(self) -> [u8; STRAND_ADDRESS_WIRE_BYTE_COUNT] {
        let [i0, i1, i2, i3] = self.index.to_le_bytes();
        let [g0, g1, g2, g3] = self.generation.to_le_bytes();
        [i0, i1, i2, i3, g0, g1, g2, g3]
    }

    /// Reads an address written by [`Self::to_wire_bytes`]. Any bytes are a valid address.
    #[must_use]
    pub fn from_wire_bytes(wire_bytes: [u8; STRAND_ADDRESS_WIRE_BYTE_COUNT]) -> Self {
        let [i0, i1, i2, i3, g0, g1, g2, g3] = wire_bytes;
        Self {
            index: u32::from_le_bytes([i0, i1, i2, i3]),
            generation: u32::from_le_bytes([g0, g1, g2, g3]),
        }
    }
}

/// Who a message is for and who sent it, inside the receiving and sending actors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Envelope {
    /// The strand that should receive the message.
    pub destination: StrandAddress,
    /// The strand that sent it, or [`StrandAddress::NONE`] when the sender is not a strand.
    pub sender: StrandAddress,
}

impl Envelope {
    /// Appends the envelope and then `payload` to `buffer`.
    pub fn write_to(&self, payload: &[u8], buffer: &mut Vec<u8>) {
        buffer.reserve(ENVELOPE_BYTE_COUNT.saturating_add(payload.len()));
        buffer.extend_from_slice(&self.destination.to_wire_bytes());
        buffer.extend_from_slice(&self.sender.to_wire_bytes());
        buffer.extend_from_slice(payload);
    }

    /// Splits a received payload into its envelope and the application bytes.
    ///
    /// Returns `None` when fewer than [`ENVELOPE_BYTE_COUNT`] bytes arrived.
    #[must_use]
    pub fn split(bytes: &[u8]) -> Option<(Self, &[u8])> {
        let (head, payload) = bytes.split_at_checked(ENVELOPE_BYTE_COUNT)?;
        let (destination, sender) = head.split_at_checked(STRAND_ADDRESS_WIRE_BYTE_COUNT)?;
        let destination = StrandAddress::from_wire_bytes(destination.try_into().ok()?);
        let sender = StrandAddress::from_wire_bytes(sender.try_into().ok()?);
        Some((
            Self {
                destination,
                sender,
            },
            payload,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_round_trips_through_wire_bytes() {
        for address in [
            StrandAddress::new(0, 1),
            StrandAddress::new(7, 99),
            StrandAddress::new(u32::MAX, u32::MAX),
            StrandAddress::NONE,
        ] {
            assert_eq!(
                StrandAddress::from_wire_bytes(address.to_wire_bytes()),
                address
            );
        }
    }

    #[test]
    fn none_is_recognised_and_real_addresses_are_not() {
        assert!(StrandAddress::NONE.is_none());
        assert!(!StrandAddress::new(0, 1).is_none());
    }

    #[test]
    fn envelope_round_trips_with_its_payload() {
        let envelope = Envelope {
            destination: StrandAddress::new(3, 4),
            sender: StrandAddress::new(5, 6),
        };
        let mut buffer = Vec::new();
        envelope.write_to(b"hello", &mut buffer);

        assert_eq!(buffer.len(), ENVELOPE_BYTE_COUNT + 5);
        let (decoded, payload) = Envelope::split(&buffer).unwrap();
        assert_eq!(decoded, envelope);
        assert_eq!(payload, b"hello");
    }

    #[test]
    fn envelope_with_empty_payload_is_valid() {
        let envelope = Envelope {
            destination: StrandAddress::new(1, 1),
            sender: StrandAddress::NONE,
        };
        let mut buffer = Vec::new();
        envelope.write_to(&[], &mut buffer);

        let (decoded, payload) = Envelope::split(&buffer).unwrap();
        assert_eq!(decoded, envelope);
        assert!(payload.is_empty());
    }

    #[test]
    fn truncated_envelopes_are_rejected() {
        let buffer = [0_u8; ENVELOPE_BYTE_COUNT];
        for length in 0..ENVELOPE_BYTE_COUNT {
            assert!(Envelope::split(&buffer[..length]).is_none());
        }
        assert!(Envelope::split(&buffer).is_some());
    }
}
