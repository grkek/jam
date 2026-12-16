//! Bounded SWIM failure detector for the multi-station virtual link.
//! Each station probes each peer once per shuffled round. All time is receiver-local.
//! Gossip never resurrects a failed incarnation.
use crate::{
    Announcement,
    remote::{Channel, Exports, LIMIT, public_key},
};
use alloc::vec::Vec;
use foundation::{
    address::{LocalAddress, RemoteAddress},
    node_identifier::NodeIdentifier,
};

/// Maximum number of pinned stations, including the local one.
pub const COUNT: usize = foundation::user_land::STATION_LIMIT;
/// At least one indirect helper is required.
pub const MINIMUM: usize = 3;
/// A verified inbound frame is either an application message or a probe reply to send.
pub enum Incoming<'a, 'b> {
    /// Authentication and both endpoint incarnations matched.
    Application(NodeIdentifier, &'a [u8]),
    /// Station and authenticated probe response.
    Reply(usize, &'b [u8]),
}

const GOSSIP_LIMIT: usize = 16;
const PERIOD: u64 = 900_000_000;
const DIRECT: u64 = 250_000_000;
const INDIRECT: u64 = 550_000_000;
const SUSPICION: u64 = 3_000_000_000;
const PING: u8 = 1;
const ACK: u8 = 2;
const REQUEST: u8 = 3;
const FORWARD: u8 = 4;
const RESPONSE: u8 = 5;
const RELAY: u8 = 6;
const LEAVE: u8 = 7;
/// Detector counters and timings in receiver-local nanoseconds.
#[derive(Default, Clone, Copy, Debug)]
pub struct Statistics {
    /// Probes initiated.
    pub probes: u64,
    /// Probes escalated to a helper.
    pub indirect: u64,
    /// Requests unanswered after both deadlines.
    pub missed: u64,
    /// Timely direct acknowledgements.
    pub direct: u64,
    /// Local scheduling stalls.
    pub stalls: u64,
    /// Local degradation score, bounded at four.
    pub health: u64,
    /// Smoothed direct round trip.
    pub latency: u64,
    /// Smoothed absolute deviation.
    pub deviation: u64,
}
impl Statistics {
    /// Adaptive direct deadline interval, including local health backoff.
    #[must_use]
    pub fn timeout(self) -> u64 {
        (self
            .latency
            .saturating_add(self.deviation.saturating_mul(4)))
        .clamp(DIRECT, 1_000_000_000)
        .saturating_mul(1 + self.health.min(4))
    }
    fn slow(&mut self) {
        self.health = (self.health + 1).min(4);
    }
    fn success(&mut self, sample: Option<u64>) {
        self.health = self.health.saturating_sub(1);
        if let Some(elapsed) = sample {
            let elapsed = elapsed.min(5_000_000_000);
            if self.latency == 0 {
                self.latency = elapsed;
                self.deviation = elapsed / 2;
            } else {
                self.deviation = (3 * self.deviation + self.latency.abs_diff(elapsed)) / 4;
                self.latency = (7 * self.latency + elapsed) / 8;
            }
        }
    }
}

/// Membership precedence within a single incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(u8)]
pub enum State {
    /// No authenticated information yet.
    Unknown,
    /// Reachable or announced by a member.
    Alive,
    /// A probe failed. The subject can refute by increasing its incarnation.
    Suspect,
    /// The suspicion timer expired.
    Dead,
    /// Explicit withdrawal until a new boot.
    Left,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Entry {
    version: u64,
    state: State,
}
const EMPTY: Entry = Entry {
    version: 0,
    state: State::Unknown,
};
struct Probe {
    started: u64,
    paused: bool,
    retries: u8,
    target: usize,
    number: u64,
    deadline: u64,
    helper: Option<usize>,
    version: u64,
}

#[cfg(feature = "secure-session")]
pub mod mesh;

#[cfg(feature = "secure-session")]
use crate::session::{Purpose, Session};

#[allow(clippy::large_enum_variant)] // Fixed, allocation-free per-peer storage on EL0.
enum Link {
    Signed(Channel),
    #[cfg(feature = "secure-session")]
    Encrypted(Session),
}
impl Link {
    fn peer(&self) -> NodeIdentifier {
        match self {
            Self::Signed(channel) => channel.peer(),
            #[cfg(feature = "secure-session")]
            Self::Encrypted(session) => session.peer(),
        }
    }
    fn own(&self) -> NodeIdentifier {
        match self {
            Self::Signed(channel) => channel.own(),
            #[cfg(feature = "secure-session")]
            Self::Encrypted(session) => session.own(),
        }
    }
    fn seal<'a>(&mut self, body: &[u8], out: &'a mut [u8; LIMIT]) -> Option<&'a [u8]> {
        match self {
            Self::Signed(channel) => channel.seal(body, out),
            #[cfg(feature = "secure-session")]
            Self::Encrypted(session) => session.seal(Purpose::Membership, body, out),
        }
    }
}

/// Holds pin-bound channels, membership, and at most one outstanding probe.
pub type Membership = Cluster<COUNT>;

/// Allocate peer tables according to the trusted roster, up to the configured bound.
pub struct Cluster<const N: usize> {
    statistics: Statistics,
    leaving: Option<usize>,
    last_tick: Option<u64>,
    boots: Vec<u32>,
    own: usize,
    count: usize,
    random: u64,
    order: Vec<usize>,
    cursor: usize,
    repair: usize,
    repeats: Vec<u8>,
    local: Option<(LocalAddress, Exports)>,
    directories: Vec<Option<(u64, Exports, u64)>>,
    links: Vec<Option<Link>>,
    #[cfg(feature = "secure-session")]
    receipt: Option<[u8; 50]>,
    entries: Vec<Entry>,
    expiry: Vec<u64>,
    pending: Option<Probe>,
    next: u64,
    number: u64,
    indirect_successes: u64,
    routed: bool,
}

fn table<T>(count: usize, create: impl FnMut() -> T) -> Option<Vec<T>> {
    let mut values = Vec::new();
    values.try_reserve_exact(count).ok()?;
    values.resize_with(count, create);
    Some(values)
}

impl<const N: usize> Cluster<N> {
    /// Allocated detector bytes, excluding the launcher's simulated link.
    #[must_use]
    pub fn resident_bytes(&self) -> usize {
        core::mem::size_of::<Self>()
            + self.boots.capacity() * size_of::<u32>()
            + self.order.capacity() * size_of::<usize>()
            + self.repeats.capacity()
            + self.expiry.capacity() * size_of::<u64>()
            + self.entries.capacity() * core::mem::size_of::<Entry>()
            + self.links.capacity() * core::mem::size_of::<Option<Link>>()
            + self.directories.capacity() * core::mem::size_of::<Option<(u64, Exports, u64)>>()
    }

    /// Provision from the local signing seed, boot session and ordered pins.
    #[must_use]
    pub fn new(config: &[u8]) -> Option<Self> {
        Self::boot(config, 0)
    }
    /// Bind a persistent boot number to the upper half of the incarnation.
    #[must_use]
    pub fn boot(config: &[u8], boot: u32) -> Option<Self> {
        if N > usize::from(u8::MAX) {
            return None;
        }
        let (seed, rest) = config.split_first_chunk::<32>()?;
        let (session, keys) = rest.split_first_chunk::<16>()?;
        let count = keys.len() / 32;
        if !(MINIMUM..=N).contains(&count) || keys.len() % 32 != 0 {
            return None;
        }
        let key = public_key(seed);
        let own = keys.chunks_exact(32).position(|pin| pin == key)?;
        let mut links = table(count, || None)?;
        let mut entries = table(count, || EMPTY)?;
        for (index, pin) in keys.chunks_exact(32).enumerate() {
            if keys
                .chunks_exact(32)
                .take(index)
                .any(|previous| previous == pin)
            {
                return None;
            }
            if index == own {
                *entries.get_mut(index)? = Entry {
                    version: (u64::from(boot) << 32) | 1,
                    state: State::Alive,
                };
            } else {
                *links.get_mut(index)? = Some(Link::Signed(Channel::from_parts(
                    seed,
                    pin.try_into().ok()?,
                    *session,
                )?));
            }
        }
        // The session is fresh per launch. This PRNG is for scheduling only.
        let random =
            u64::from_le_bytes(*session.first_chunk()?) ^ u64::from_le_bytes(*key.first_chunk()?);
        Self::assemble(own, count, random, links, entries)
    }
    fn assemble(
        own: usize,
        count: usize,
        random: u64,
        links: Vec<Option<Link>>,
        entries: Vec<Entry>,
    ) -> Option<Self> {
        Some(Self {
            #[cfg(feature = "secure-session")]
            receipt: None,
            own,
            statistics: Statistics::default(),
            leaving: None,
            last_tick: None,
            boots: table(count, || 0)?,
            count,
            random: random.max(1),
            order: table(count, || 0)?,
            cursor: count,
            repair: own,
            repeats: table(count, || 0)?,
            local: None,
            directories: table(count, || None)?,
            links,
            entries,
            expiry: table(count, || 0)?,
            pending: None,
            next: 0,
            number: 0,
            indirect_successes: 0,
            routed: false,
        })
    }
    /// Read the bounded detector state.
    #[must_use]
    pub const fn statistics(&self) -> Statistics {
        self.statistics
    }

    /// Permanently stop serving this incarnation. Timers fan out authenticated notices.
    pub fn leave(&mut self) {
        if self.leaving.is_some() {
            return;
        }
        if let Some(own) = self.entries.get_mut(self.own) {
            own.state = State::Left;
            self.pending = None;
            self.leaving = Some(0);
        }
    }

    /// Trusted out-of-band reboot notification. Keep the previous tombstone
    /// until an authenticated announcement proves that the replacement is live.
    pub fn replace_peer(&mut self, index: usize, boot: u32, session: [u8; 16]) -> Option<()> {
        if boot <= *self.boots.get(index)?
            || u64::from(boot) <= self.entries.get(index)?.version >> 32
        {
            return None;
        }
        match self.links.get_mut(index)?.as_mut()? {
            Link::Signed(channel) => channel.rotate(session)?,
            #[cfg(feature = "secure-session")]
            Link::Encrypted(_) => return None,
        }
        self.retire(index, boot)
    }
    fn retire(&mut self, index: usize, boot: u32) -> Option<()> {
        *self.boots.get_mut(index)? = boot;
        *self.directories.get_mut(index)? = None;
        self.entries.get_mut(index)?.state = State::Left;
        if self
            .pending
            .as_ref()
            .is_some_and(|probe| probe.target == index || probe.helper == Some(index))
        {
            self.pending = None;
        }
        Some(())
    }

    /// Index assigned by the trusted pin list.
    #[must_use]
    pub const fn station(&self) -> usize {
        self.own
    }
    /// Number of eligible stations including this guest.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }
    /// Advertise the current local bindings on every signed probe.
    pub fn publish(&mut self, registry: LocalAddress, exports: Exports) {
        self.local = Some((registry, exports));
    }
    fn live(&self, index: usize) -> Option<&Link> {
        if self.leaving.is_some() {
            return None;
        }
        let entry = self.entries.get(index)?;
        let (version, _, _) = self.directories.get(index)?.as_ref()?;
        if entry.state != State::Alive || entry.version != *version {
            return None;
        }
        self.links.get(index)?.as_ref()
    }
    /// Only directly authenticated exports from the current live incarnation qualify.
    #[must_use]
    pub fn resolve(&self, name: &[u8]) -> Option<RemoteAddress> {
        (0..self.count).find_map(|index| {
            let peer = self.live(index)?.peer();
            let actor = self.directories.get(index)?.as_ref()?.1.lookup(name)?;
            Some(RemoteAddress::new(peer, actor))
        })
    }
    /// Pinned peer identity for retiring reply permissions on state changes.
    #[must_use]
    pub fn peer(&self, index: usize) -> Option<NodeIdentifier> {
        Some(self.links.get(index)?.as_ref()?.peer())
    }
    /// Check cached addresses again at transmission and bind both incarnations.
    pub fn send<'a>(
        &mut self,
        peer: NodeIdentifier,
        body: &[u8],
        output: &'a mut [u8; LIMIT],
    ) -> Option<(usize, &'a [u8])> {
        let to = (0..self.count).find(|&i| self.live(i).is_some_and(|link| link.peer() == peer))?;
        let mut packet = [0; LIMIT];
        let mut pos = 0;
        for part in [
            b"APP\x01".as_slice(),
            &self.entries.get(self.own)?.version.to_le_bytes(),
            &self.entries.get(to)?.version.to_le_bytes(),
            body,
        ] {
            let end = pos + part.len();
            packet.get_mut(pos..end)?.copy_from_slice(part);
            pos = end;
        }
        self.protect(to, packet.get(..pos)?, output)
    }
    fn protect<'a>(
        &mut self,
        to: usize,
        body: &[u8],
        out: &'a mut [u8; LIMIT],
    ) -> Option<(usize, &'a [u8])> {
        let link = self.links.get_mut(to)?.as_mut()?;
        let packet = link.seal(body, out)?;
        #[cfg(feature = "secure-session")]
        if matches!(link, Link::Encrypted(_)) {
            self.receipt = mesh::receipt(to, body, packet);
        }
        Some((to, packet))
    }
    fn choose(&mut self, bound: usize) -> Option<usize> {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        usize::try_from(self.random % u64::try_from(bound).ok()?).ok()
    }
    fn target(&mut self) -> Option<usize> {
        for _ in 0..2 * self.count {
            let index = self.next_peer()?;
            if self.peer(index).is_some() {
                return Some(index);
            }
        }
        None
    }
    fn next_peer(&mut self) -> Option<usize> {
        if self.cursor >= self.count - 1 {
            for (slot, peer) in self
                .order
                .iter_mut()
                .zip((0..self.count).filter(|i| *i != self.own))
            {
                *slot = peer;
            }
            for i in (1..self.count - 1).rev() {
                let other = self.choose(i + 1)?;
                self.order.swap(i, other);
            }
            self.cursor = 0;
        }
        let index = *self.order.get(self.cursor)?;
        self.cursor += 1;
        Some(index)
    }
    fn helper(&mut self, target: usize) -> Option<usize> {
        let start = self.choose(self.count)?;
        let candidates = (0..self.count)
            .map(|i| (i + start) % self.count)
            .filter(|&i| i != self.own && i != target && self.peer(i).is_some());
        candidates
            .clone()
            .find(|&i| self.entries.get(i).is_some_and(|e| e.state == State::Alive))
            .or_else(|| candidates.into_iter().next())
    }
    /// State and incarnation in station order.
    #[must_use]
    pub fn view(&self) -> [(State, u64); N] {
        core::array::from_fn(|index| {
            self.entries
                .get(index)
                .map_or((State::Unknown, 0), |entry| (entry.state, entry.version))
        })
    }
    /// Count only matching relayed acknowledgements.
    #[must_use]
    pub const fn indirect_successes(&self) -> u64 {
        self.indirect_successes
    }

    fn merge(&mut self, index: usize, incoming: Entry, now: u64) -> Option<()> {
        let current = self.entries.get_mut(index)?;
        if index == self.own {
            // No peer can advance our healthy incarnation on our behalf.
            if incoming.version >= current.version
                && incoming.state >= State::Suspect
                && current.state != State::Left
                && incoming.version >> 32 == current.version >> 32
                && incoming.version & 0xffff_ffff != 0xffff_ffff
            {
                current.version = incoming.version.checked_add(1)?;
                *self.repeats.get_mut(index)? = 3;
            }
        } else if incoming > *current
            && (current.state != State::Left || incoming.version >> 32 > current.version >> 32)
        {
            *current = incoming;
            *self.repeats.get_mut(index)? = 3;
            *self.expiry.get_mut(index)? =
                now.saturating_add(SUSPICION * (1 + self.statistics.health));
        }
        Some(())
    }

    // Always carry the sender and any known target state (including accusations).
    // Reserve two places for cyclic repair even during sustained churn.
    fn gossip(&mut self, to: usize, out: &mut [u8]) -> Option<usize> {
        let mut selected = [false; N];
        *selected.get_mut(self.own)? = true;
        *selected.get_mut(to)? = self.entries.get(to)?.state != State::Unknown;
        let budget = (self.count.div_ceil(2) + 2).clamp(6, GOSSIP_LIMIT);
        let mut remaining = budget - selected.iter().filter(|&&flag| flag).count();
        for (flag, repeats) in selected.iter_mut().zip(self.repeats.iter()) {
            if remaining > 2 && !*flag && *repeats > 0 {
                *flag = true;
                remaining -= 1;
            }
        }
        for _ in 0..self.count {
            if remaining == 0 {
                break;
            }
            let index = self.repair;
            self.repair = (index + 1) % self.count;
            let flag = selected.get_mut(index)?;
            if !*flag && self.entries.get(index)?.state != State::Unknown {
                *flag = true;
                remaining -= 1;
            }
        }
        let (length, records) = out.split_first_mut()?;
        *length = 0;
        for (index, entry) in self.entries.iter().enumerate() {
            if !*selected.get(index)? {
                continue;
            }
            let offset = usize::from(*length) * 10;
            let (station, record) = records.get_mut(offset..offset + 10)?.split_first_mut()?;
            *station = u8::try_from(index).ok()?;
            let (state, version) = record.split_last_mut()?;
            version.copy_from_slice(&entry.version.to_le_bytes());
            *state = entry.state as u8;
            let repeats = self.repeats.get_mut(index)?;
            *repeats = repeats.saturating_sub(1);
            *length += 1;
        }
        Some(1 + usize::from(*length) * 10)
    }

    fn emit<'a>(
        &mut self,
        to: usize,
        kind: u8,
        subject: usize,
        id: u64,
        out: &'a mut [u8; LIMIT],
    ) -> Option<(usize, &'a [u8])> {
        let mut bytes = [0; LIMIT];
        let (magic, tail) = bytes.split_at_mut(4);
        magic.copy_from_slice(b"SWM\x03");
        let (fields, tail) = tail.split_at_mut(2);
        fields.copy_from_slice(&[kind, u8::try_from(subject).ok()?]);
        let (counter, gossip) = tail.split_at_mut(8);
        counter.copy_from_slice(&id.to_le_bytes());
        let mut size = 14 + self.gossip(to, gossip)?;
        if let Some((registry, exports)) = &self.local {
            let own = self.links.get(to)?.as_ref()?.own();
            let announcement =
                Announcement::new(own, self.entries.get(self.own)?.version, id, *registry).ok()?;
            size += exports.encode(announcement, bytes.get_mut(size..)?)?.len();
        }
        self.protect(to, bytes.get(..size)?, out)
    }

    /// Refresh one established endpoint independently of failure detection.
    /// The unique probe number cannot complete an outstanding SWIM probe.
    #[cfg(feature = "secure-session")]
    pub fn refresh_directory<'a>(
        &mut self,
        cursor: &mut usize,
        out: &'a mut [u8; LIMIT],
    ) -> Option<(usize, &'a [u8])> {
        if self.leaving.is_some() || self.local.is_none() {
            return None;
        }
        for _ in 0..self.count {
            let target = *cursor % self.count;
            *cursor = (target + 1) % self.count;
            if self.peer(target).is_some() {
                self.number = self.number.checked_add(1)?;
                return self.emit(target, PING, target, self.number, out);
            }
        }
        None
    }

    /// Advance timers. Return at most one authenticated datagram addressed to a station.
    pub fn tick<'a>(&mut self, now: u64, out: &'a mut [u8; LIMIT]) -> Option<(usize, &'a [u8])> {
        if let Some(mut cursor) = self.leaving {
            // Three passes cope with lost departure notices. Leave gossip also
            // propagates through live peers.
            while cursor < self.count * 3 {
                let target = cursor % self.count;
                cursor += 1;
                self.leaving = Some(cursor);
                if target != self.own {
                    self.number = self.number.checked_add(1)?;
                    return self.emit(target, LEAVE, self.own, self.number, out);
                }
            }
            return None;
        }
        if let Some(last) = self.last_tick.replace(now) {
            let gap = now.saturating_sub(last);
            if gap > 1_000_000_000 && self.pending.is_some() {
                self.statistics.stalls = self.statistics.stalls.saturating_add(1);
                self.statistics.slow();
                if let Some(probe) = self.pending.as_mut() {
                    // Bound grace to one extension. Repeated local stalls must
                    // never postpone a lost probe indefinitely.
                    if !probe.paused {
                        probe.paused = true;
                        probe.deadline = probe.deadline.saturating_add(gap.min(2_000_000_000));
                    }
                }
            }
        }
        for ((entry, deadline), repeats) in self
            .entries
            .iter_mut()
            .zip(self.expiry.iter().copied())
            .zip(&mut self.repeats)
        {
            if entry.state == State::Suspect && now >= deadline {
                entry.state = State::Dead;
                *repeats = 3;
            }
        }
        if let Some(mut probe) = self.pending.take() {
            if now < probe.deadline {
                self.pending = Some(probe);
                return None;
            }
            let target = probe.target;
            // A sparse helper may have no endpoint session to the subject.
            // Retry the probe with a fresh record counter across link repair.
            // An ambiguous acknowledgement must never update the RTT estimate.
            if self.routed && probe.retries < 3 {
                probe.retries += 1;
                probe.deadline = now.saturating_add(self.statistics.timeout().max(700_000_000));
                let number = probe.number;
                self.pending = Some(probe);
                return self.emit(target, PING, target, number, out);
            }
            if let Some(helper) = probe
                .helper
                .is_none()
                .then(|| self.helper(target))
                .flatten()
            {
                probe.helper = Some(helper);
                self.statistics.indirect = self.statistics.indirect.saturating_add(1);
                probe.deadline = now.saturating_add(INDIRECT * (1 + self.statistics.health));
                let number = probe.number;
                self.pending = Some(probe);
                return self.emit(helper, REQUEST, target, number, out);
            }
            self.statistics.missed = self.statistics.missed.saturating_add(1);
            let entry = *self.entries.get(target)?;
            if entry.state == State::Alive && entry.version == probe.version {
                self.merge(
                    target,
                    Entry {
                        state: State::Suspect,
                        ..entry
                    },
                    now,
                )?;
                self.statistics.slow();
            }
        }
        if now < self.next {
            return None;
        }
        let target = self.target()?;
        self.number = self.number.checked_add(1)?;
        self.statistics.probes = self.statistics.probes.saturating_add(1);
        self.next = now.saturating_add(PERIOD * (1 + self.statistics.health));
        self.pending = Some(Probe {
            target,
            number: self.number,
            started: now,
            paused: false,
            retries: 0,
            deadline: now.saturating_add(self.statistics.timeout()),
            helper: None,
            version: self.entries.get(target)?.version,
        });
        self.emit(target, PING, target, self.number, out)
    }

    /// Consume a probe when no application service is attached.
    pub fn receive<'a>(
        &mut self,
        from: usize,
        frame: &[u8],
        now: u64,
        out: &'a mut [u8; LIMIT],
    ) -> Option<(usize, &'a [u8])> {
        match self.ingest(from, frame, now, out)? {
            Incoming::Reply(to, packet) => Some((to, packet)),
            Incoming::Application(..) => None,
        }
    }
    /// Authenticate before merging gossip or handing off application data.
    pub fn ingest<'a, 'b>(
        &mut self,
        from: usize,
        frame: &'a [u8],
        now: u64,
        out: &'b mut [u8; LIMIT],
    ) -> Option<Incoming<'a, 'b>> {
        if self.leaving.is_some() {
            return None;
        }
        let body = match self.links.get_mut(from)?.as_mut()? {
            Link::Signed(channel) => channel.open(frame)?,
            #[cfg(feature = "secure-session")]
            Link::Encrypted(_) => return None,
        };
        self.accept(from, body, now, out)
    }

    fn accept<'a, 'b>(
        &mut self,
        from: usize,
        body: &'a [u8],
        now: u64,
        out: &'b mut [u8; LIMIT],
    ) -> Option<Incoming<'a, 'b>> {
        if let Some(packet) = body.strip_prefix(b"APP\x01") {
            let (source, rest) = packet.split_first_chunk()?;
            let (destination, data) = rest.split_first_chunk()?;
            let peer = self.live(from)?.peer();
            if u64::from_le_bytes(*source) != self.entries.get(from)?.version
                || u64::from_le_bytes(*destination) != self.entries.get(self.own)?.version
            {
                return None;
            }
            return Some(Incoming::Application(peer, data));
        }
        let (to, reply) = self.handle(from, body.strip_prefix(b"SWM\x03")?, now, out)?;
        Some(Incoming::Reply(to, reply))
    }
    fn handle<'a>(
        &mut self,
        from: usize,
        body: &[u8],
        now: u64,
        out: &'a mut [u8; LIMIT],
    ) -> Option<(usize, &'a [u8])> {
        let (&[kind, subject], rest) = body.split_first_chunk::<2>()?;
        let subject = usize::from(subject);
        let (id, gossip) = rest.split_first_chunk()?;
        let id = u64::from_le_bytes(*id);
        if subject >= self.count || id == 0 {
            return None;
        }
        let (&length, records) = gossip.split_first()?;
        if !(1..=GOSSIP_LIMIT).contains(&usize::from(length)) {
            return None;
        }
        let (gossip, directory) = records.split_at_checked(usize::from(length) * 10)?;
        match kind {
            PING if subject == self.own => (),
            ACK | LEAVE if subject == from => (),
            REQUEST | FORWARD | RESPONSE | RELAY if subject != self.own && subject != from => (),
            _ => return None,
        }
        let mut updates = [EMPTY; N];
        for bytes in gossip.chunks_exact(10) {
            let (&index, record) = bytes.split_first()?;
            let entry = updates.get_mut(usize::from(index))?;
            if usize::from(index) >= self.count || entry.state != State::Unknown {
                return None;
            }
            let (version, tail) = record.split_first_chunk()?;
            let version = u64::from_le_bytes(*version);
            let state = match tail {
                [1] if version > 0 => State::Alive,
                [2] if version > 0 => State::Suspect,
                [3] if version > 0 => State::Dead,
                [4] if version > 0 => State::Left,
                _ => return None,
            };
            *entry = Entry { version, state };
        }
        if updates.get(from)?.state
            != if kind == LEAVE {
                State::Left
            } else {
                State::Alive
            }
        {
            return None;
        }
        let version = updates.get(from)?.version;
        if (version >> 32) < u64::from(*self.boots.get(from)?) {
            return None;
        }
        let exports = if directory.is_empty() && self.local.is_none() {
            None
        } else {
            let peer = self.links.get(from)?.as_ref()?.peer();
            let (announcement, exports) = Exports::decode(directory, peer)?;
            if announcement.incarnation() != version {
                return None;
            }
            Some(exports)
        };
        for (index, entry) in updates.into_iter().enumerate() {
            if entry.state != State::Unknown {
                self.merge(index, entry, now)?;
            }
        }
        if self.entries.get(from)?.version == version {
            *self.directories.get_mut(from)? = exports.map(|value| (version, value, now));
        }
        match kind {
            PING => self.emit(from, ACK, self.own, id, out),
            REQUEST => self.emit(subject, FORWARD, from, id, out),
            FORWARD => self.emit(from, RESPONSE, subject, id, out),
            RESPONSE => self.emit(subject, RELAY, from, id, out),
            ACK | RELAY => {
                let probe = self.pending.as_ref()?;
                if probe.target == subject
                    && probe.number == id
                    && now < probe.deadline
                    && (kind == ACK || probe.helper == Some(from))
                {
                    let direct = kind == ACK && probe.helper.is_none();
                    self.statistics.success(
                        (direct && !probe.paused && probe.retries == 0)
                            .then_some(now.saturating_sub(probe.started)),
                    );
                    if direct {
                        self.statistics.direct = self.statistics.direct.saturating_add(1);
                    }
                    if kind == RELAY {
                        self.indirect_successes = self.indirect_successes.saturating_add(1);
                    }
                    self.pending = None;
                }
                None
            }
            _ => None,
        }
    }
}
