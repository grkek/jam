//! Experimental fixed-suite datagram sessions for two provisioned peers.
//! All wire encodings are independent of Ethernet and the actor ABI.
mod handshake;
pub use handshake::{CONFIGURATION_BYTES, Handshake};

use crate::remote::LIMIT;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::AeadInPlace};
use foundation::node_identifier::NodeIdentifier;
use hkdf::Hkdf;
use sha2::Sha384;
use zeroize::Zeroizing;

const RECORD: &[u8; 7] = b"JAM-AE\x01";
const OVERHEAD: usize = 32;
const RECORDS_PER_KEY: u64 = 1 << 16;

/// Authenticated record purpose. A directory cannot be delivered as actor data.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Purpose {
    /// Encrypted Registry and exports.
    Directory = 1,
    /// Routed actor envelope.
    Message = 2,
    /// Encrypted SWIM probe, gossip or routed message.
    Membership = 3,
    /// Authenticated hop carrying an opaque end-to-end record or handshake.
    Transit = 4,
    /// Link-state advertisement or measured one-hop acknowledgement.
    Routing = 5,
}

struct Direction {
    root: Zeroizing<[u8; 32]>,
    sequence: u64,
}

impl Direction {
    fn derive(master: &Hkdf<Sha384>, label: &[u8]) -> Option<Self> {
        let mut root = Zeroizing::new([0; 32]);
        master.expand(label, root.as_mut()).ok()?;
        Some(Self { root, sequence: 0 })
    }

    fn cipher(&self, sequence: u64) -> Option<ChaCha20Poly1305> {
        let epoch = (sequence.checked_sub(1)? / RECORDS_PER_KEY).to_be_bytes();
        let mut key = Zeroizing::new([0; 32]);
        Hkdf::<Sha384>::new(Some(b"JAM/record/v1"), self.root.as_ref())
            .expand(&epoch, key.as_mut())
            .ok()?;
        Some(ChaCha20Poly1305::new((&*key).into()))
    }
}

fn nonce(sequence: u64) -> [u8; 12] {
    let mut bytes = [0; 12];
    bytes
        .split_at_mut(4)
        .1
        .copy_from_slice(&sequence.to_be_bytes());
    bytes
}

/// Available only after both peer signatures pass. Reboot with fresh provisioning.
pub struct Session {
    own: NodeIdentifier,
    peer: NodeIdentifier,
    send: Direction,
    receive: Direction,
}

impl Session {
    fn derive(
        own: NodeIdentifier,
        peer: NodeIdentifier,
        digest: &[u8; 48],
        secret: &[u8; 64],
    ) -> Option<Self> {
        let master = Hkdf::<Sha384>::new(Some(digest), secret);
        let forward = Direction::derive(&master, b"JAM/client/v1")?;
        let reverse = Direction::derive(&master, b"JAM/server/v1")?;
        let (send, receive) = if own.to_wire_bytes() < peer.to_wire_bytes() {
            (forward, reverse)
        } else {
            (reverse, forward)
        };
        Some(Self {
            own,
            peer,
            send,
            receive,
        })
    }

    /// Local hybrid identifier.
    #[must_use]
    pub const fn own(&self) -> NodeIdentifier {
        self.own
    }
    /// Pinned, authenticated remote identifier.
    #[must_use]
    pub const fn peer(&self) -> NodeIdentifier {
        self.peer
    }

    /// Encrypt one complete record, failing closed at sequence exhaustion.
    pub fn seal<'a>(
        &mut self,
        purpose: Purpose,
        body: &[u8],
        output: &'a mut [u8; LIMIT],
    ) -> Option<&'a [u8]> {
        let sequence = self.send.sequence.checked_add(1)?;
        let packet = output.get_mut(..OVERHEAD.checked_add(body.len())?)?;
        let (header, rest) = packet.split_at_mut(16);
        let (prefix, counter) = header.split_at_mut(8);
        let (kind, magic) = prefix.split_last_mut()?;
        magic.copy_from_slice(RECORD);
        *kind = purpose as u8;
        counter.copy_from_slice(&sequence.to_be_bytes());
        let (payload, tag) = rest.split_at_mut(body.len());
        payload.copy_from_slice(body);
        let authenticator = self
            .send
            .cipher(sequence)?
            .encrypt_in_place_detached(&nonce(sequence).into(), header, payload)
            .ok()?;
        tag.copy_from_slice(&authenticator);
        self.send.sequence = sequence;
        Some(packet)
    }

    /// Enforce increasing counters. Unauthenticated records cannot consume a sequence.
    pub fn open<'a>(
        &mut self,
        purpose: Purpose,
        packet: &[u8],
        output: &'a mut [u8; LIMIT],
    ) -> Option<&'a [u8]> {
        if packet.len() > LIMIT {
            return None;
        }
        let (header, rest) = packet.split_at_checked(16)?;
        let sequence = u64::from_be_bytes(
            header
                .strip_prefix(RECORD)?
                .strip_prefix(&[purpose as u8])?
                .try_into()
                .ok()?,
        );
        if sequence <= self.receive.sequence {
            return None;
        }
        let (ciphertext, tag) = rest.split_last_chunk::<16>()?;
        let body = output.get_mut(..ciphertext.len())?;
        body.copy_from_slice(ciphertext);
        self.receive
            .cipher(sequence)?
            .decrypt_in_place_detached(&nonce(sequence).into(), header, body, tag.into())
            .ok()?;
        self.receive.sequence = sequence;
        Some(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traffic_key_boundary_and_exhaustion() -> Result<(), &'static str> {
        let a = NodeIdentifier::from_hybrid_public_keys(&[1; 32], &[2; 1952]);
        let b = NodeIdentifier::from_hybrid_public_keys(&[3; 32], &[4; 1952]);
        let mut sender = Session::derive(a, b, &[5; 48], &[6; 64]).ok_or("sender")?;
        let mut receiver = Session::derive(b, a, &[5; 48], &[6; 64]).ok_or("receiver")?;
        let mut packet = [0; LIMIT];
        let mut output = [0; LIMIT];
        for sequence in [RECORDS_PER_KEY, RECORDS_PER_KEY + 1, u64::MAX] {
            sender.send.sequence = sequence - 1;
            let bytes = sender
                .seal(Purpose::Message, b"test", &mut packet)
                .ok_or("seal")?;
            assert_eq!(
                receiver.open(Purpose::Message, bytes, &mut output),
                Some(b"test".as_slice())
            );
        }
        assert!(
            sender
                .seal(Purpose::Message, b"test", &mut packet)
                .is_none()
        );
        Ok(())
    }
}
