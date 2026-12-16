//! Pinned link discovery, encrypted link-state exchange and identity routing.
use super::{LIMIT, Link, Membership, Mesh, Purpose, Session, graph};
const MAGIC: &[u8; 4] = b"JN3\x02";
const HEADER: usize = 72;
const OPEN: &[u8] = b"JAM-OPEN\x01";
const ROUTING: &[u8] = b"JAM-AE\x01\x05";

fn channel(group: &mut Membership, index: usize) -> Option<&mut Session> {
    let Link::Encrypted(session) = group.links.get_mut(index)?.as_mut()? else {
        return None;
    };
    Some(session)
}
fn allowed(frame: &[u8]) -> bool {
    frame.starts_with(b"JAM-HS\x01") || frame.starts_with(b"JAM-AE\x01\x03") || frame == OPEN
}

/// A guest can accept a logical datagram or relay a physical frame.
pub enum Delivery<'a> {
    /// Logical sender, inner bytes and optional final relay and hop count.
    Local(usize, &'a [u8], Option<(usize, u8)>),
    /// Adjacent recipient and sealed datagram.
    Forward(usize, &'a [u8]),
}

/// Periodic traffic on the physical interface.
pub enum Update<'a> {
    /// A link-local hint. Never used as an identity credential.
    Beacon(&'a [u8]),
    /// A protected adjacency update.
    Direct(usize, &'a [u8]),
}

pub use crate::pressure::Provider;

impl Mesh {
    /// Whether dynamic routing is active.
    #[must_use]
    pub const fn sparse(&self) -> bool {
        self.graph.is_some()
    }

    /// Current forwarding decision for an admitted destination.
    #[must_use]
    pub fn next_hop(&self, station: usize) -> Option<usize> {
        self.pins.get(station)?.as_ref()?;
        self.graph.as_ref()?.next(station)
    }

    /// Storage occupied by this mesh and detector, excluding allocator metadata and stack.
    #[must_use]
    pub fn resident_bytes(&self, group: &Membership) -> usize {
        size_of::<Self>()
            + group.resident_bytes()
            + self.pins.capacity() * size_of::<Option<super::NodeIdentifier>>()
            + self.attempts.capacity() * size_of::<Option<super::Attempt>>()
            + self
                .attempts
                .iter()
                .flatten()
                .map(|a| {
                    a.exchange.capacity() * size_of::<super::Handshake>() + a.cached.capacity()
                })
                .sum::<usize>()
            + self.renewals.capacity() * size_of::<u32>()
            + self.graph.as_ref().map_or(0, graph::Graph::bytes)
    }

    fn connect(&mut self, index: usize) -> Option<()> {
        if index == self.own || self.attempts.get(index)?.is_some() {
            return None;
        }
        self.begin(index, self.epoch, 0)
    }

    /// Current path cost and the receiver's fresh pressure estimate for one exact binding.
    #[must_use]
    pub fn provider(&self, group: &Membership, index: usize, name: &[u8]) -> Option<Provider> {
        let peer = group.live(index)?.peer();
        let (_, exports, received) = group.directories.get(index)?.as_ref()?;
        let age = self.clock.saturating_sub(*received);
        let path = if let Some(graph) = &self.graph {
            if age >= 15_000_000_000 {
                return None;
            }
            graph.cost(index)?
        } else {
            1
        };
        let actor = exports.lookup(name)?;
        let load = exports
            .load(name)
            .filter(|_| age < crate::pressure::FRESH_FOR);
        Some(Provider {
            received_at: *received,
            address: foundation::address::RemoteAddress::new(peer, actor),
            path,
            score: path.saturating_add(load.map_or(0, |(_, penalty)| penalty)),
            sample: load.and_then(|(inbox, _)| Some((exports.pressure?.node, inbox))),
        })
    }

    fn best(&self, group: &Membership, name: &[u8]) -> Option<Provider> {
        (0..group.count)
            .filter_map(|index| self.provider(group, index, name))
            .min_by_key(|provider| {
                (
                    provider.score,
                    provider.address.node_identifier().to_wire_bytes(),
                )
            })
    }

    /// Choose the cheapest eligible provider with deterministic ties.
    #[must_use]
    pub fn resolve(
        &self,
        group: &Membership,
        name: &[u8],
    ) -> Option<foundation::address::RemoteAddress> {
        Some(self.best(group, name)?.address)
    }

    /// Override a local hit only when a fresh, generation-matched snapshot
    /// shows a strictly better remote provider. Ties remain local.
    #[must_use]
    pub fn prefer_remote(
        &self,
        group: &Membership,
        name: &[u8],
        local: foundation::address::LocalAddress,
    ) -> Option<foundation::address::RemoteAddress> {
        let (_, exports) = group.local.as_ref()?;
        if exports.lookup(name)? != local {
            return None;
        }
        let (_, cost) = exports.load(name)?;
        let remote = self.best(group, name)?;
        (remote.sample.is_some() && remote.score < cost).then_some(remote.address)
    }

    /// Probe a hint that could beat the current provider. The exact export is checked only
    /// after the normal authenticated directory exchange. Either side may
    /// be the handshake initiator, so send a routed wake-up in both cases.
    pub fn demand<'a>(
        &mut self,
        group: &mut Membership,
        name: &[u8],
        out: &'a mut [u8; LIMIT],
    ) -> Option<(usize, &'a [u8])> {
        let ceiling = self
            .best(group, name)
            .map_or(u32::MAX, |provider| provider.score);
        // A healthy local binding needs no additional sessions. Remote
        // paths have positive cost and ties never displace the local actor.
        let ceiling = if let Some((_, exports)) = group
            .local
            .as_ref()
            .filter(|(_, exports)| exports.lookup(name).is_some())
        {
            let (_, local_cost) = exports.load(name)?;
            ceiling.min(local_cost.checked_sub(1)?)
        } else {
            ceiling
        };
        self.probe_candidate(group, name, ceiling, out)
    }

    /// A busy replica may need a second host beyond the cheapest known catalog.
    pub fn demand_another_host<'a>(
        &mut self,
        group: &mut Membership,
        name: &[u8],
        out: &'a mut [u8; LIMIT],
    ) -> Option<(usize, &'a [u8])> {
        self.probe_candidate(group, name, u32::MAX, out)
    }

    fn probe_candidate<'a>(
        &mut self,
        group: &mut Membership,
        name: &[u8],
        ceiling: u32,
        out: &'a mut [u8; LIMIT],
    ) -> Option<(usize, &'a [u8])> {
        let graph = self.graph.as_ref()?;
        let index = graph.candidate(name, |i| {
            graph.cost(i).is_some_and(|cost| cost <= ceiling)
                && self.pins.get(i).is_some_and(Option::is_some)
                && group.peer(i).is_none()
        })?;
        if self.attempts.get(index)?.is_none() {
            self.connect(index)?;
        }
        self.dispatch(group, index, OPEN, out)
    }

    /// Schedule one advertisement per turn, independently of application traffic.
    pub fn maintain<'a>(
        &mut self,
        group: &mut Membership,
        now: u64,
        out: &'a mut [u8; LIMIT],
    ) -> Option<Update<'a>> {
        self.clock = now;
        let graph = self.graph.as_mut()?;
        let services = group.local.as_ref().map_or(0, |(_, exports)| {
            exports
                .names()
                .fold(0, |bits, name| bits | graph::hint(name))
        });
        graph.refresh(now, services)?;
        if now >= graph.beacon {
            graph.beacon = now.saturating_add(700_000_000);
            let beacon = out.get_mut(..46)?;
            beacon.get_mut(..8)?.copy_from_slice(b"JAM-LINK");
            *beacon.get_mut(8)? = 1;
            beacon
                .get_mut(9..13)?
                .copy_from_slice(&self.epoch.to_le_bytes());
            beacon
                .get_mut(13..)?
                .copy_from_slice(&self.pins.get(self.own)?.as_ref()?.to_wire_bytes());
            return Some(Update::Beacon(beacon));
        }
        let mut body = [0; LIMIT - 32];
        let (prefix, rows) = body.split_at_mut(9);
        let (kind, time) = prefix.split_first_mut()?;
        *kind = 1;
        time.copy_from_slice(&now.to_le_bytes());
        let (peer, size) = graph.advertisement(now, rows, |i| group.peer(i).is_some())?;
        let packet = channel(group, peer)?.seal(Purpose::Routing, body.get(..9 + size)?, out)?;
        Some(Update::Direct(peer, packet))
    }

    fn beacon(&mut self, from: usize, frame: &[u8], now: u64) -> Option<()> {
        let (epoch, key) = frame.strip_prefix(b"JAM-LINK\x01")?.split_first_chunk()?;
        if u32::from_le_bytes(*epoch) != self.epoch
            || self.pins.get(from)?.as_ref()?.to_wire_bytes() != key
        {
            return None;
        }
        self.graph.as_mut()?.observe(from, now)?;
        self.connect(from)
    }

    fn routing<'a>(
        &mut self,
        group: &mut Membership,
        from: usize,
        frame: &[u8],
        now: u64,
        out: &'a mut [u8; LIMIT],
    ) -> Option<Delivery<'a>> {
        let graph = self.graph.as_mut()?;
        if !graph.visible(from, now) {
            return None;
        }
        let session = channel(group, from)?;
        let mut clear = [0; LIMIT];
        let record = session.open(Purpose::Routing, frame, &mut clear)?;
        let (&kind, fields) = record.split_first()?;
        let (stamp, rows) = fields.split_first_chunk()?;
        match kind {
            1 => {
                graph.learn(from, rows, now)?;
                let mut reply = [0; 14];
                *reply.first_mut()? = 2;
                reply.get_mut(1..9)?.copy_from_slice(stamp);
                Some(Delivery::Forward(
                    from,
                    session.seal(Purpose::Routing, &reply, out)?,
                ))
            }
            2 if rows == [0; 5] => {
                graph.acknowledge(from, u64::from_le_bytes(*stamp), now)?;
                None
            }
            _ => None,
        }
    }

    /// Select a fresh next hop for each datagram, including handshake retries.
    pub fn dispatch<'a>(
        &self,
        group: &mut Membership,
        to: usize,
        frame: &'a [u8],
        out: &'a mut [u8; LIMIT],
    ) -> Option<(usize, &'a [u8])> {
        if to >= group.count || to == self.own || !allowed(frame) {
            return None;
        }
        let Some(graph) = self.graph.as_ref() else {
            return Some((to, frame));
        };
        // A new physical adjacency must complete its handshake before it
        // can appear in any authenticated routing advertisement.
        if frame.starts_with(b"JAM-HS") && graph.visible(to, self.clock) {
            return Some((to, frame));
        }
        let next = graph.next(to)?;
        if next == to && frame != OPEN {
            return Some((to, frame));
        }
        let mut bytes = [0; LIMIT];
        let packet = bytes.get_mut(..HEADER.checked_add(frame.len())?)?;
        let (header, payload) = packet.split_at_mut(HEADER);
        header.get_mut(..4)?.copy_from_slice(MAGIC);
        *header.get_mut(4)? = u8::try_from(group.count - 1).ok()?;
        *header.get_mut(5)? = 1;
        header
            .get_mut(6..39)?
            .copy_from_slice(&self.pins.get(self.own)?.as_ref()?.to_wire_bytes());
        header
            .get_mut(39..)?
            .copy_from_slice(&self.pins.get(to)?.as_ref()?.to_wire_bytes());
        payload.copy_from_slice(frame);
        Some((
            next,
            channel(group, next)?.seal(Purpose::Transit, packet, out)?,
        ))
    }

    fn lookup(&self, wire: &[u8]) -> Option<usize> {
        self.pins
            .iter()
            .position(|pin| pin.is_some_and(|id| id.to_wire_bytes() == wire))
    }

    /// Only hop-authenticated packets can reach the forwarding path. The
    /// endpoint still checks the independent inner session and incarnation.
    pub fn accept<'a>(
        &mut self,
        group: &mut Membership,
        from: usize,
        frame: &'a [u8],
        now: u64,
        scratch: &'a mut [u8; LIMIT],
        out: &'a mut [u8; LIMIT],
    ) -> Option<Delivery<'a>> {
        if from >= group.count || from == self.own {
            return None;
        }
        if frame.starts_with(b"JAM-LINK") {
            self.beacon(from, frame, now)?;
            return None;
        }
        if frame.starts_with(ROUTING) {
            return self.routing(group, from, frame, now, out);
        }
        if self.graph.as_ref().is_some_and(|g| !g.visible(from, now)) {
            return None;
        }
        if allowed(frame) && frame != OPEN {
            return Some(Delivery::Local(from, frame, None));
        }
        let graph = self.graph.as_ref()?;
        let packet = channel(group, from)?.open(Purpose::Transit, frame, scratch)?;
        let (header, inner) = packet.split_at_checked(HEADER)?;
        if !header.starts_with(MAGIC) || !allowed(inner) {
            return None;
        }
        let budget = *header.get(4)?;
        let hops = *header.get(5)?;
        let source = self.lookup(header.get(6..39)?)?;
        let destination = self.lookup(header.get(39..)?)?;
        if source == self.own
            || source == destination
            || hops == 0
            || budget == 0
            || usize::from(hops) + usize::from(budget) != group.count
        {
            return None;
        }
        if destination == self.own {
            if inner == OPEN || inner.starts_with(b"JAM-HS") {
                let _ = self.connect(source);
            }
            if inner == OPEN {
                return None;
            }
            return Some(Delivery::Local(source, inner, Some((from, hops))));
        }
        let target = graph.next(destination)?;
        if budget <= 1 || target == from || target == source {
            return None;
        }
        let mut relay = [0; LIMIT];
        let data = relay.get_mut(..packet.len())?;
        data.copy_from_slice(packet);
        *data.get_mut(4)? = budget - 1;
        *data.get_mut(5)? = hops.checked_add(1)?;
        Some(Delivery::Forward(
            target,
            channel(group, target)?.seal(Purpose::Transit, data, out)?,
        ))
    }
}
