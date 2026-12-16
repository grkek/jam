//! Transport-independent discovery of a peer's local Registry.
//! Announcements identify candidates only. They do not prove key ownership.
#![no_std]
extern crate alloc;
pub mod raft;

use foundation::{
    address::{Address, LocalAddress, RemoteAddress},
    farewell::KERNEL_ADDRESS,
    node_identifier::{NODE_IDENTIFIER_WIRE_BYTE_COUNT, NodeIdentifier},
};

const MAGIC: &[u8; 4] = b"JAM\x01";
/// Magic and version, node identifier, boot counter, sequence and packed Registry.
pub const ANNOUNCEMENT_BYTES: usize = MAGIC.len() + NODE_IDENTIFIER_WIRE_BYTE_COUNT + 24;

/// A single snapshot of the sender's Registry endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Announcement {
    node: NodeIdentifier,
    boot: u64,
    sequence: u64,
    registry: LocalAddress,
}

/// Rejection leaves the previous peer record unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoveryError {
    /// Invalid encoding, unsupported version, or invalid counter or endpoint.
    Invalid,
    /// An announcement from this node.
    SelfAnnouncement,
    /// An older boot, a repeated sequence or a reordered announcement.
    Stale,
    /// No empty or expired slot remains.
    Full,
}

impl Announcement {
    /// Construct an announcement using increasing boot and sequence numbers.
    ///
    /// # Errors
    /// Rejects zero counters, invalid generations and the kernel sender sentinel.
    pub fn new(
        node: NodeIdentifier,
        boot: u64,
        sequence: u64,
        registry: LocalAddress,
    ) -> Result<Self, DiscoveryError> {
        if boot == 0
            || sequence == 0
            || registry.generation_counter() == 0
            || registry == KERNEL_ADDRESS
        {
            return Err(DiscoveryError::Invalid);
        }
        Ok(Self {
            node,
            boot,
            sequence,
            registry,
        })
    }

    /// Encode the fixed-width version 1 record. Integers are little endian.
    #[must_use]
    pub fn encode(self) -> [u8; ANNOUNCEMENT_BYTES] {
        let mut bytes = [0; ANNOUNCEMENT_BYTES];
        let (magic, rest) = bytes.split_at_mut(MAGIC.len());
        magic.copy_from_slice(MAGIC);
        let (node, fields) = rest.split_at_mut(NODE_IDENTIFIER_WIRE_BYTE_COUNT);
        node.copy_from_slice(&self.node.to_wire_bytes());
        for (field, value) in
            fields
                .chunks_exact_mut(8)
                .zip([self.boot, self.sequence, self.registry.to_packed()])
        {
            field.copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }

    /// Parse exactly one announcement without accepting trailing data.
    ///
    /// # Errors
    /// Rejects malformed packets and unrecognised identity schemes.
    pub fn decode(bytes: &[u8]) -> Result<Self, DiscoveryError> {
        let invalid = DiscoveryError::Invalid;
        if bytes.len() != ANNOUNCEMENT_BYTES {
            return Err(invalid);
        }
        let data = bytes.strip_prefix(MAGIC).ok_or(invalid)?;
        let (node, fields) = data.split_at(NODE_IDENTIFIER_WIRE_BYTE_COUNT);
        let node = NodeIdentifier::from_wire_bytes(node.try_into().map_err(|_| invalid)?)
            .map_err(|_| invalid)?;
        let mut words = fields.chunks_exact(8);
        let mut next = || {
            Ok(u64::from_le_bytes(
                words
                    .next()
                    .ok_or(invalid)?
                    .try_into()
                    .map_err(|_| invalid)?,
            ))
        };
        Self::new(node, next()?, next()?, LocalAddress::from_packed(next()?))
    }

    /// The advertised node identity.
    #[must_use]
    pub const fn node(self) -> NodeIdentifier {
        self.node
    }
}

#[derive(Clone, Copy)]
struct Peer {
    announcement: Announcement,
    expires: u64,
}

/// A fixed-capacity table. Only local monotonic time determines expiry.
pub struct Peers<const CAPACITY: usize> {
    own: NodeIdentifier,
    entries: [Option<Peer>; CAPACITY],
}

impl<const CAPACITY: usize> Peers<CAPACITY> {
    /// Start an empty table for one local identity.
    #[must_use]
    pub const fn new(own: NodeIdentifier) -> Self {
        Self {
            own,
            entries: [None; CAPACITY],
        }
    }

    /// Accept a fresh announcement. Duplicate packets never extend the lease.
    /// Expired entries keep their counters until another identity reuses the slot.
    ///
    /// # Errors
    /// Rejects self, stale counters, invalid lease lengths and a full table.
    pub fn observe(
        &mut self,
        incoming: Announcement,
        now: u64,
        lifetime: u64,
    ) -> Result<(), DiscoveryError> {
        if incoming.node == self.own {
            return Err(DiscoveryError::SelfAnnouncement);
        }
        let expires = now
            .checked_add(lifetime)
            .filter(|end| *end > now)
            .ok_or(DiscoveryError::Invalid)?;
        let existing = self
            .entries
            .iter()
            .position(|slot| slot.is_some_and(|peer| peer.announcement.node == incoming.node));
        let slot = if let Some(index) = existing {
            let slot = self.entries.get_mut(index).ok_or(DiscoveryError::Full)?;
            if let Some(peer) = slot {
                let old = peer.announcement;
                if (incoming.boot, incoming.sequence) <= (old.boot, old.sequence) {
                    return Err(DiscoveryError::Stale);
                }
            }
            slot
        } else {
            self.entries
                .iter_mut()
                .find(|slot| slot.is_none_or(|peer| peer.expires <= now))
                .ok_or(DiscoveryError::Full)?
        };
        *slot = Some(Peer {
            announcement: incoming,
            expires,
        });
        Ok(())
    }

    /// A remote Registry candidate, never a local slot, even for identical slot numbers.
    #[must_use]
    pub fn registry(&self, node: NodeIdentifier, now: u64) -> Option<Address> {
        self.entries
            .iter()
            .flatten()
            .find(|peer| peer.announcement.node == node && now < peer.expires)
            .map(|peer| Address::Remote(RemoteAddress::new(node, peer.announcement.registry)))
    }
}
#[cfg(feature = "hybrid-identity")]
pub mod identity;
pub mod remote;

impl Announcement {
    /// Boot or membership incarnation for this announcement.
    #[must_use]
    pub const fn incarnation(self) -> u64 {
        self.boot
    }
    /// Registry endpoint carried in the announcement.
    #[must_use]
    pub const fn registry(self) -> LocalAddress {
        self.registry
    }
}

pub mod admission;
pub mod pressure;
pub mod scaling;
/// Three-station authenticated membership drill.
pub mod swim;

#[cfg(feature = "secure-session")]
pub mod session;
