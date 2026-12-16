//! Two-guest drill. The fixture harness supplies a public key and boot counter.
//! The same EL0 protocol runs in both guests.
use super::{LocalAddress, check, monotonic_nanoseconds, require, send};
use distribution::{Announcement, Peers};
use foundation::{node_identifier::NodeIdentifier, user_land::DISCOVERY_LINK};

pub(super) struct Discovery {
    registry: Option<LocalAddress>,
    peers: Option<Peers<8>>,
}

impl Discovery {
    pub(super) const fn new() -> Self {
        Self {
            registry: None,
            peers: None,
        }
    }

    pub(super) fn ready(&mut self, registry: LocalAddress) {
        self.registry = Some(registry);
    }

    pub(super) fn receive(&mut self, parent: LocalAddress, bytes: &[u8]) {
        let Some(registry) = self.registry else {
            return;
        };
        if let Some(peers) = &mut self.peers {
            let Ok(announcement) = Announcement::decode(bytes) else {
                return;
            };
            let now = require(monotonic_nanoseconds());
            if peers.observe(announcement, now, 30_000_000_000).is_err() {
                return;
            }
            if let Some(address) = peers.registry(announcement.node(), now) {
                send(parent, DISCOVERY_LINK, 2, &address.to_wire_bytes());
            }
        } else {
            check(bytes.len() == 40);
            let (public_key, counter) = bytes.split_at(32);
            let own = NodeIdentifier::from_ed25519_public_key(require(public_key.try_into()));
            let boot = u64::from_le_bytes(require(counter.try_into()));
            let announcement = require(Announcement::new(own, boot, 1, registry));
            self.peers = Some(Peers::new(own));
            send(parent, DISCOVERY_LINK, 1, &announcement.encode());
        }
    }
}
