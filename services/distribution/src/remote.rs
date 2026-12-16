//! One pair of pinned peers per boot. The launch channel must supply a fresh
//! session identifier before either node uses a signing key.
use crate::{ANNOUNCEMENT_BYTES, Announcement};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use foundation::{
    address::LocalAddress, farewell::KERNEL_ADDRESS, name::Name, node_identifier::NodeIdentifier,
};

/// Ethernet payload limit.
pub const LIMIT: usize = 1500;
const DOMAIN: &[u8] = b"JAM-SIGNED\x01";

/// Signing state never travels on the network.
pub struct Channel {
    signer: SigningKey,
    peer: VerifyingKey,
    session: [u8; 16],
    sent: u64,
    received: u64,
}

/// Derive the pinned public key from a private launch seed.
#[must_use]
pub fn public_key(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// Identity used by discovery and remote addresses.
#[must_use]
pub fn identity(key: &[u8; 32]) -> NodeIdentifier {
    NodeIdentifier::from_ed25519_public_key(key)
}

impl Channel {
    /// Trusted provisioning only. Reject malformed, weak or reflected peer keys.
    #[must_use]
    pub fn new(config: &[u8]) -> Option<Self> {
        let (seed, rest) = config.split_first_chunk()?;
        let (pin, rest) = rest.split_first_chunk()?;
        Self::from_parts(seed, pin, rest.try_into().ok()?)
    }

    /// Borrow the provisioning seed directly when building a set of links.
    pub(crate) fn from_parts(seed: &[u8; 32], pin: &[u8; 32], session: [u8; 16]) -> Option<Self> {
        let signer = SigningKey::from_bytes(seed);
        let peer = VerifyingKey::from_bytes(pin).ok()?;
        if peer.is_weak() || peer == signer.verifying_key() {
            return None;
        }
        Some(Self {
            signer,
            peer,
            session,
            sent: 0,
            received: 0,
        })
    }

    /// The trusted launcher supplies a fresh session on peer replacement.
    pub(crate) fn rotate(&mut self, session: [u8; 16]) -> Option<()> {
        if self.session == session {
            return None;
        }
        self.session = session;
        self.sent = 0;
        self.received = 0;
        Some(())
    }

    /// Local signing identity.
    #[must_use]
    pub fn own(&self) -> NodeIdentifier {
        identity(self.signer.verifying_key().as_bytes())
    }
    /// Only this pinned identity may advertise services.
    #[must_use]
    pub fn peer(&self) -> NodeIdentifier {
        identity(self.peer.as_bytes())
    }

    /// Sign the recipient, boot session, sequence and complete body.
    pub fn seal<'a>(&mut self, body: &[u8], output: &'a mut [u8; LIMIT]) -> Option<&'a [u8]> {
        let next = self.sent.checked_add(1)?;
        let mut offset = 0usize;
        for part in [
            DOMAIN,
            &self.session,
            self.peer.as_bytes(),
            &next.to_le_bytes(),
            body,
        ] {
            let end = offset.checked_add(part.len())?;
            output.get_mut(offset..end)?.copy_from_slice(part);
            offset = end;
        }
        let (signed, tail) = output.split_at_mut(offset);
        tail.get_mut(..64)?
            .copy_from_slice(&self.signer.sign(signed).to_bytes());
        self.sent = next;
        output.get(..offset + 64)
    }

    /// Accept a valid sequence once. Lost packets may leave gaps.
    pub fn open<'a>(&mut self, frame: &'a [u8]) -> Option<&'a [u8]> {
        let (sequence, body) = verify(
            self.peer.as_bytes(),
            self.signer.verifying_key().as_bytes(),
            &self.session,
            frame,
        )?;
        if sequence <= self.received {
            return None;
        }
        self.received = sequence;
        Some(body)
    }
}

/// Verify a captured frame without access to either private key. Live receivers
/// additionally enforce monotonic sequence numbers in `Channel::open`.
#[must_use]
pub fn verify<'a>(
    source: &[u8; 32],
    recipient: &[u8; 32],
    session: &[u8; 16],
    frame: &'a [u8],
) -> Option<(u64, &'a [u8])> {
    if frame.len() > LIMIT || source == recipient {
        return None;
    }
    let (signed, signature) = frame.split_last_chunk()?;
    let (sequence, body) = signed
        .strip_prefix(DOMAIN)?
        .strip_prefix(session)?
        .strip_prefix(recipient)?
        .split_first_chunk()?;
    let sequence = u64::from_le_bytes(*sequence);
    if sequence == 0 {
        return None;
    }
    VerifyingKey::from_bytes(source)
        .ok()?
        .verify_strict(signed, &Signature::from_bytes(signature))
        .ok()?;
    Some((sequence, body))
}

/// A bounded directory carried inside the signed announcement.
#[derive(Default, Clone, Copy)]
pub struct Exports {
    bindings: [Option<(Name, LocalAddress)>; foundation::user_land::EXPORT_LIMIT],
    /// Advisory pressure authenticated alongside these exact bindings.
    pub pressure: Option<crate::pressure::Pressure>,
}

impl Exports {
    /// Iterate the actors in wire order for generation-checked sampling.
    pub fn targets(&self) -> impl Iterator<Item = LocalAddress> + '_ {
        self.bindings.iter().flatten().map(|(_, actor)| *actor)
    }

    /// Return the exact service's measured pressure and placement cost.
    #[must_use]
    pub fn load(&self, name: &[u8]) -> Option<(u8, u32)> {
        let sample = self.pressure?;
        let index = self
            .bindings
            .iter()
            .flatten()
            .position(|(key, _)| key.as_str().as_bytes() == name)?;
        Some((*sample.inboxes.get(index)?, sample.penalty(index)))
    }

    /// Local names used to build routing hints. A hint cannot authorize a binding.
    #[cfg(feature = "secure-session")]
    pub(crate) fn names(&self) -> impl Iterator<Item = &[u8]> {
        self.bindings
            .iter()
            .flatten()
            .map(|(name, _)| name.as_str().as_bytes())
    }
    /// Publish only explicit services.
    pub fn insert(&mut self, name: Name, actor: LocalAddress) -> Option<()> {
        if name.is_unnamed() || self.lookup(name.as_str().as_bytes()).is_some() || !valid(actor) {
            return None;
        }
        *self.bindings.iter_mut().find(|slot| slot.is_none())? = Some((name, actor));
        Some(())
    }
    /// Resolve an exact, case-sensitive name.
    #[must_use]
    pub fn lookup(&self, name: &[u8]) -> Option<LocalAddress> {
        self.bindings
            .iter()
            .flatten()
            .find(|(key, _)| key.as_str().as_bytes() == name)
            .map(|(_, actor)| *actor)
    }
    /// Does this generation have a public binding?
    #[must_use]
    pub fn contains(&self, actor: LocalAddress) -> bool {
        self.bindings
            .iter()
            .flatten()
            .any(|(_, target)| *target == actor)
    }
    /// Append length-prefixed service bindings to a discovery record.
    pub fn encode<'a>(&self, announcement: Announcement, output: &'a mut [u8]) -> Option<&'a [u8]> {
        output
            .get_mut(..ANNOUNCEMENT_BYTES)?
            .copy_from_slice(&announcement.encode());
        // A zero-length name is illegal in the original directory format.
        let mut offset = ANNOUNCEMENT_BYTES;
        if let Some(sample) = self.pressure {
            let (marker, data) = output.get_mut(offset..)?.split_first_chunk_mut::<2>()?;
            *marker = [0, 1];
            sample.encode(data.get_mut(..crate::pressure::WIDTH)?)?;
            offset += 2 + crate::pressure::WIDTH;
        }
        let size = self.encode_bindings(output.get_mut(offset..)?)?.len();
        output.get(..offset + size)
    }
    /// Encode one complete snapshot for local Registry IPC or an announcement.
    pub fn encode_bindings<'a>(&self, output: &'a mut [u8]) -> Option<&'a [u8]> {
        let mut offset = 0;
        for (name, actor) in self.bindings.iter().flatten() {
            let key = name.as_str().as_bytes();
            for part in [
                &[u8::try_from(key.len()).ok()?][..],
                key,
                &actor.to_packed().to_le_bytes(),
            ] {
                let end = offset + part.len();
                output.get_mut(offset..end)?.copy_from_slice(part);
                offset = end;
            }
        }
        output.get(..offset)
    }
    /// Require the announcement identity to match the authenticated signer.
    #[must_use]
    pub fn decode(input: &[u8], peer: NodeIdentifier) -> Option<(Announcement, Self)> {
        let (head, rest) = input.split_at_checked(ANNOUNCEMENT_BYTES)?;
        let announcement = Announcement::decode(head).ok()?;
        if announcement.node() != peer {
            return None;
        }
        let (pressure, rest) = if let Some(extension) = rest.strip_prefix(&[0, 1]) {
            let (bytes, tail) = extension.split_at_checked(crate::pressure::WIDTH)?;
            (Some(crate::pressure::Pressure::decode(bytes)?), tail)
        } else {
            (None, rest)
        };
        let mut exports = Self::decode_bindings(rest)?;
        exports.pressure = pressure;
        Some((announcement, exports))
    }
    /// Reject a malformed snapshot atomically, including duplicate keys.
    #[must_use]
    pub fn decode_bindings(mut rest: &[u8]) -> Option<Self> {
        let mut exports = Self::default();
        while let Some((&length, tail)) = rest.split_first() {
            let (name, tail) = tail.split_at_checked(usize::from(length))?;
            let (actor, tail) = tail.split_first_chunk()?;
            exports.insert(
                Name::new(core::str::from_utf8(name).ok()?).ok()?,
                LocalAddress::from_packed(u64::from_le_bytes(*actor)),
            )?;
            rest = tail;
        }
        Some(exports)
    }
}

/// Reject synthetic kernel identities and vacant generations.
#[must_use]
pub fn valid(actor: LocalAddress) -> bool {
    actor != KERNEL_ADDRESS && actor.generation_counter() != 0
}
