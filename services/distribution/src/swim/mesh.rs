//! Pairwise hybrid sessions for the bounded QEMU membership drill.
mod graph;
pub mod network;
use super::{
    COUNT, EMPTY, Entry, Incoming, LIMIT, Link, MINIMUM, Membership, NodeIdentifier, Purpose, State,
};
use crate::{
    identity::Identity,
    session::{CONFIGURATION_BYTES, Handshake, Session},
};
use alloc::vec::Vec;
use foundation::node_identifier::IdentityScheme;
use hkdf::Hkdf;
use sha2::{Digest, Sha256, Sha384};
use zeroize::Zeroizing;

fn signing_seeds(root: &[u8; 32]) -> Option<Zeroizing<[u8; 64]>> {
    let mut seeds = Zeroizing::new([0; 64]);
    Hkdf::<Sha384>::new(None, root)
        .expand(b"JAM/SWIM/identity/v1", seeds.as_mut())
        .ok()?;
    Some(seeds)
}

/// Derive a persistent hybrid pin without modifying existing station storage.
#[must_use]
pub fn station_pin(root: &[u8; 32]) -> Option<NodeIdentifier> {
    let seeds = signing_seeds(root)?;
    let (ed, lattice) = seeds.split_first_chunk()?;
    Some(
        Identity::from_seeds(ed, lattice.try_into().ok()?)
            .credential()
            .identifier(),
    )
}

/// Fingerprint of the transmitted ciphertext, used only by the drill observer.
#[must_use]
pub fn fingerprint(packet: &[u8]) -> [u8; 32] {
    Sha256::digest(packet).into()
}

// Private diagnostic metadata. Never copy an actor payload into the report.
pub(super) fn receipt(to: usize, body: &[u8], packet: &[u8]) -> Option<[u8; 50]> {
    let mut bytes = [0; 50];
    let (station, tail) = bytes.split_first_mut()?;
    *station = u8::try_from(to).ok()?;
    let (fields, digest) = tail.split_at_mut(17);
    digest.copy_from_slice(&fingerprint(packet));
    let (kind, rest) = fields.split_first_mut()?;
    let (subject, number) = rest.split_at_mut(8);
    if let Some(control) = body.strip_prefix(b"SWM\x03") {
        let (&[operation, station], payload) = control.split_first_chunk::<2>()?;
        *kind = operation;
        subject.copy_from_slice(&u64::from(station).to_le_bytes());
        number.copy_from_slice(payload.get(..8)?);
    } else if let Some(raft) = body
        .get(20..)
        .and_then(|data| data.strip_prefix(crate::raft::MAGIC))
    {
        *kind = 255;
        number.copy_from_slice(raft.get(..8)?);
    } else {
        subject.copy_from_slice(body.get(40..48)?);
        number.copy_from_slice(body.get(48..56)?);
    }
    Some(bytes)
}

impl Membership {
    /// Take the latest private QEMU receipt after a successful send.
    pub fn take_receipt(&mut self) -> Option<[u8; 50]> {
        self.receipt.take()
    }

    /// Authenticate and decrypt before parsing any membership or actor fields.
    pub fn ingest_encrypted<'a, 'b>(
        &mut self,
        from: usize,
        frame: &[u8],
        now: u64,
        clear: &'a mut [u8; LIMIT],
        out: &'b mut [u8; LIMIT],
    ) -> Option<Incoming<'a, 'b>> {
        if self.leaving.is_some() {
            return None;
        }
        let Link::Encrypted(session) = self.links.get_mut(from)?.as_mut()? else {
            return None;
        };
        let body = session.open(Purpose::Membership, frame, clear)?;
        self.accept(from, body, now, out)
    }
}

const RETRY: u64 = 600_000_000;
const MAX_RETRIES: u8 = 40;
struct Attempt {
    exchange: Vec<Handshake>,
    initiator: bool,
    expected: u8,
    previous: Option<[u8; 32]>,
    cached: Vec<u8>,
    size: usize,
    retry_at: u64,
    remaining: u8,
}

impl Attempt {
    fn new(config: &[u8]) -> Option<Self> {
        let exchange = Handshake::new(config)?;
        let mut cached = super::table(LIMIT, || 0)?;
        let size = exchange
            .start(cached.as_mut_slice().try_into().ok()?)
            .map_or(0, <[u8]>::len);
        Some(Self {
            exchange: {
                let mut active = Vec::new();
                active.try_reserve_exact(1).ok()?;
                active.push(exchange);
                active
            },
            initiator: size != 0,
            expected: 0,
            previous: None,
            cached,
            size,
            retry_at: 0,
            remaining: MAX_RETRIES,
        })
    }
    fn retry(&mut self, now: u64) -> Option<&[u8]> {
        if !self.initiator || self.exchange.is_empty() || self.remaining == 0 || now < self.retry_at
        {
            return None;
        }
        self.remaining -= 1;
        self.retry_at = now.saturating_add(RETRY);
        self.cached.get(..self.size)
    }
    fn process(&mut self, packet: &[u8], now: u64) -> Option<(usize, Option<Session>)> {
        let digest = fingerprint(packet);
        // The responder retains the final reply until renewal in case it was lost.
        if self.previous == Some(digest) && !self.initiator && self.remaining != 0 {
            self.remaining -= 1;
            return Some((self.size, None));
        }
        if !packet.starts_with(b"JAM-HS\x01")
            || packet.get(7..9)? != [u8::from(!self.initiator), self.expected]
        {
            return None;
        }
        let (size, session) = self
            .exchange
            .first_mut()?
            .advance(packet, self.cached.as_mut_slice().try_into().ok()?)?;
        self.size = size;
        self.expected += 1;
        self.previous = Some(digest);
        self.remaining = MAX_RETRIES;
        self.retry_at = now.saturating_add(RETRY);
        if session.is_some() {
            self.exchange = Vec::new();
        }
        Some((size, session))
    }
}

/// One bounded exchange per peer. No network packet can allocate a new peer.
pub struct Mesh {
    seeds: Zeroizing<[u8; 64]>,
    entropy: Zeroizing<[u8; 32]>,
    graph: Option<graph::Graph>,
    pins: Vec<Option<NodeIdentifier>>,
    own: usize,
    clock: u64,
    attempts: Vec<Option<Attempt>>,
    epoch: u32,
    cursor: usize,
    renewals: Vec<u32>,
}

impl Mesh {
    /// Parse the private launch record and bind every exchange to its ordered pin.
    #[must_use]
    pub fn boot(config: &[u8], entropy: [u8; 32]) -> Option<(Self, Membership)> {
        let (&mode, config) = config.strip_prefix(b"JM\x03")?.split_first()?;
        let sparse = match mode {
            0 => false,
            2 => true,
            _ => return None,
        };
        let (epoch, rest) = config.split_first_chunk()?;
        let epoch = u32::from_le_bytes(*epoch);
        let (&station, rest) = rest.split_first()?;
        let own = usize::from(station);
        let (root, keys) = rest.split_first_chunk()?;
        let count = if sparse {
            let [size] = keys else {
                return None;
            };
            usize::from(*size)
        } else {
            keys.len() / 33
        };
        if epoch == 0
            || entropy == [0; 32]
            || !(MINIMUM..=COUNT).contains(&count)
            || (!sparse && keys.len() % 33 != 0)
            || own >= count
        {
            return None;
        }
        let mut pins = super::table(count, || None)?;
        if sparse {
            *pins.get_mut(own)? = Some(station_pin(root)?);
        }
        for (index, key) in keys.chunks_exact(33).enumerate() {
            let pin = NodeIdentifier::from_wire_bytes(key.try_into().ok()?).ok()?;
            if pin.scheme() != IdentityScheme::Ed25519MlDsa65Sha256 || pins.contains(&Some(pin)) {
                return None;
            }
            *pins.get_mut(index)? = Some(pin);
        }
        if *pins.get(own)? != Some(station_pin(root)?) {
            return None;
        }
        let mut entries = super::table(count, || EMPTY)?;
        *entries.get_mut(own)? = Entry {
            version: (u64::from(epoch) << 32) | 1,
            state: State::Alive,
        };
        let random = u64::from_le_bytes(*fingerprint(&entropy).first_chunk()?);
        let mut membership =
            Membership::assemble(own, count, random, super::table(count, || None)?, entries)?;
        membership.routed = sparse;
        let mut mesh = Self {
            seeds: signing_seeds(root)?,
            entropy: Zeroizing::new(entropy),
            graph: if sparse {
                Some(graph::Graph::new(own, count)?)
            } else {
                None
            },
            own,
            clock: 0,
            pins,
            attempts: super::table(count, || None)?,
            epoch,
            cursor: 0,
            renewals: super::table(count, || 0)?,
        };
        for index in 0..count {
            if index != own && !sparse && mesh.has_room() {
                mesh.begin(index, epoch, 0)?;
            }
        }
        Some((mesh, membership))
    }

    // Limit simultaneous lattice workspaces even when all peers join together.
    fn has_room(&self) -> bool {
        self.attempts
            .iter()
            .flatten()
            .filter(|a| !a.exchange.is_empty())
            .count()
            < 12
    }

    /// Admit a new identity from the trusted management channel only.
    pub fn admit(&mut self, index: usize, wire: &[u8]) -> Option<()> {
        self.graph.as_ref()?;
        let pin = NodeIdentifier::from_wire_bytes(wire.try_into().ok()?).ok()?;
        if pin.scheme() != IdentityScheme::Ed25519MlDsa65Sha256
            || self.pins.contains(&Some(pin))
            || self.pins.get(index)?.is_some()
        {
            return None;
        }
        *self.pins.get_mut(index)? = Some(pin);
        Some(())
    }

    #[inline(never)]
    fn begin(&mut self, index: usize, epoch: u32, generation: u32) -> Option<()> {
        if !self.has_room() {
            return None;
        }
        let pin = self.pins.get(index)?.as_ref()?.to_wire_bytes();
        let mut config = Zeroizing::new([0; CONFIGURATION_BYTES]);
        let (identity, tail) = config.split_at_mut(64);
        identity.copy_from_slice(self.seeds.as_ref());
        let (random, recipient) = tail.split_at_mut(128);
        recipient.copy_from_slice(&pin);
        Hkdf::<Sha384>::new(Some(b"JAM/SWIM/ephemeral/v1"), self.entropy.as_ref())
            .expand_multi_info(
                &[
                    &self.epoch.to_be_bytes(),
                    &epoch.to_be_bytes(),
                    &generation.to_be_bytes(),
                    &pin,
                ],
                random,
            )
            .ok()?;
        *self.attempts.get_mut(index)? = Some(Attempt::new(config.as_ref())?);
        Some(())
    }

    /// Start a fresh exchange on an existing link under trusted control.
    /// Keep the old channel until the replacement authenticates.
    pub fn renew(&mut self, membership: &Membership, index: usize, generation: u32) -> Option<()> {
        if membership.peer(index) != *self.pins.get(index)?
            || membership.peer(index).is_none()
            || !self.attempts.get(index)?.as_ref()?.exchange.is_empty()
            || generation <= *self.renewals.get(index)?
        {
            return None;
        }
        self.begin(
            index,
            self.epoch.max(*membership.boots.get(index)?),
            generation,
        )?;
        *self.renewals.get_mut(index)? = generation;
        Some(())
    }

    /// Retire only the rebooted peer. Epoch monotonicity prevents key reuse.
    pub fn replace(&mut self, membership: &mut Membership, index: usize, epoch: u32) -> Option<()> {
        if index == membership.own
            || index >= membership.count
            || epoch <= self.epoch
            || epoch <= *membership.boots.get(index)?
            || u64::from(epoch) <= membership.entries.get(index)?.version >> 32
        {
            return None;
        }
        self.begin(index, epoch, 0)?;
        *self.renewals.get_mut(index)? = 0;
        membership.retire(index, epoch)?;
        *membership.links.get_mut(index)? = None;
        Some(())
    }

    /// Schedule one outbound offer or retransmission per timer turn.
    pub fn tick<'a>(&mut self, now: u64, out: &'a mut [u8; LIMIT]) -> Option<(usize, &'a [u8])> {
        if self.graph.is_none() && self.has_room() {
            if let Some(i) = (0..self.attempts.len())
                .find(|&i| i != self.own && self.attempts.get(i).is_some_and(Option::is_none))
            {
                self.begin(i, self.epoch, 0)?;
            }
        }
        for _ in 0..self.attempts.len() {
            let index = self.cursor;
            self.cursor = (self.cursor + 1) % self.attempts.len();
            if let Some(packet) = self
                .attempts
                .get_mut(index)?
                .as_mut()
                .and_then(|a| a.retry(now))
            {
                let target = out.get_mut(..packet.len())?;
                target.copy_from_slice(packet);
                return Some((index, target));
            }
        }
        None
    }

    /// Handle handshake fragments only. A completed link releases no secret to the launcher.
    pub fn receive<'a>(
        &mut self,
        membership: &mut Membership,
        from: usize,
        packet: &[u8],
        now: u64,
        out: &'a mut [u8; LIMIT],
    ) -> Option<(&'a [u8], bool)> {
        let attempt = self.attempts.get_mut(from)?.as_mut()?;
        let (size, session) = attempt.process(packet, now)?;
        let complete = session.is_some();
        if let Some(session) = session {
            if Some(session.peer()) != *self.pins.get(from)?
                || Some(session.own()) != *self.pins.get(membership.own)?
            {
                return None;
            }
            *membership.links.get_mut(from)? = Some(Link::Encrypted(session));
        }
        let target = out.get_mut(..size)?;
        target.copy_from_slice(attempt.cached.get(..size)?);
        Some((target, complete))
    }
}
