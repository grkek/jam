//! EL0 membership and named application traffic share one encrypted channel per peer.
use super::{
    ChildId, LocalAddress, Name, ReceivedMessage, Tag, gateway::Gateway, inbox,
    monotonic_nanoseconds, receive, require, send,
};
use distribution::{
    remote::{Exports, LIMIT},
    swim::{
        COUNT, Incoming, Membership, State,
        mesh::{
            Mesh,
            network::{Delivery, Update},
        },
    },
};
use foundation::{
    address::Address,
    system_call_status::SystemCallStatus,
    userland::{
        DISCOVERY_LINK, OUTBOUND, REMOTE_LOOKUP, REMOTE_RESOLVED, STATION_BASE, SYSTEM_STEWARD,
    },
};
use runtime::routing::{decode_received, tell_address, tell_named_actor};

pub(super) const APPLICATION: ChildId = ChildId(5);
const TRY: Tag = Tag::new(74, 1);
const ECHO: Tag = Tag::new(74, 2);
const REPLY: Tag = Tag::new(74, 3);
const RESULT: Tag = Tag::new(74, 4);
pub(super) const PLACEMENT: Tag = Tag::new(74, 5);
pub(super) const PUBLIC_DIRECTORY: Tag = Tag::new(74, 6);
pub(super) const SERVICE: Name = Name::from_static("Peer.Echo");

pub(super) struct Discovery {
    registry: Option<LocalAddress>,
    application: Option<LocalAddress>,
    provider: bool,
    next_snapshot: u64,
    snapshot_at: u64,
    cursor: usize,
    refresh_at: u64,
    local: Exports,
    gateway: Gateway,
    membership: Option<Membership>,
    mesh: Option<Mesh>,
    entropy: Option<[u8; 32]>,
    active: bool,
    previous: [(State, u64); COUNT],
    indirect: u64,
    next_call: u64,
    received_path: Option<(u64, usize, (usize, u8))>,
    next_report: u64,
}

fn transmit(parent: LocalAddress, station: usize, frame: &[u8]) -> Option<()> {
    inbox::tell_actor(
        parent,
        DISCOVERY_LINK,
        STATION_BASE + 1 + u64::try_from(station).ok()?,
        frame,
    )
    .ok()
}

fn dispatch(
    parent: LocalAddress,
    mesh: &Mesh,
    membership: &mut Membership,
    to: usize,
    frame: &[u8],
) -> Option<()> {
    let mut out = [0; LIMIT];
    let (target, packet) = mesh.dispatch(membership, to, frame, &mut out)?;
    transmit(parent, target, packet)
}

fn encrypted(
    mesh: &Mesh,
    parent: LocalAddress,
    membership: &mut Membership,
    to: usize,
    packet: &[u8],
) -> Option<()> {
    let receipt = membership.take_receipt()?;
    dispatch(parent, mesh, membership, to, packet)?;
    if mesh.sparse() {
        return Some(());
    }
    inbox::tell_actor(parent, DISCOVERY_LINK, 22, &receipt).ok()
}

fn report_statistics(parent: LocalAddress, membership: &Membership) {
    let stats = membership.statistics();
    let mut report = [0; 64];
    for (word, value) in report.chunks_exact_mut(8).zip([
        stats.probes,
        stats.direct,
        stats.indirect,
        stats.missed,
        stats.stalls,
        stats.health,
        stats.latency,
        stats.timeout(),
    ]) {
        word.copy_from_slice(&value.to_le_bytes());
    }
    let _ = inbox::tell_actor(parent, DISCOVERY_LINK, 9, &report);
}
impl Discovery {
    pub(super) fn new() -> Self {
        Self {
            registry: None,
            application: None,
            provider: false,
            next_snapshot: 0,
            snapshot_at: 0,
            cursor: 0,
            refresh_at: 0,
            local: Exports::default(),
            gateway: Gateway::new(),
            membership: None,
            mesh: None,
            entropy: None,
            active: false,
            previous: [(State::Unknown, 0); COUNT],
            indirect: 0,
            next_call: 0,
            received_path: None,
            next_report: 0,
        }
    }
    pub(super) fn export(&mut self, _observer: LocalAddress, application: LocalAddress) {
        self.application = Some(application);
    }
    pub(super) fn ready(&mut self, registry: LocalAddress) {
        self.registry = Some(registry);
        self.local = Exports::default();
        self.next_snapshot = 0;
        self.snapshot_at = 0;
        self.publish();
    }
    fn publish(&mut self) {
        let (Some(group), Some(registry)) = (&mut self.membership, self.registry) else {
            return;
        };
        group.publish(registry, self.local);
        if let Ok(genesis) = inbox::find_actor_by_name(Name::GENESIS.as_str()) {
            let enabled = self.provider;
            let _ = inbox::tell_actor(genesis, PLACEMENT, u64::from(enabled), &[]);
        }
    }
    pub(super) fn route(&mut self, parent: LocalAddress, input: &ReceivedMessage<'_>) -> bool {
        if input.tag == PUBLIC_DIRECTORY {
            if Some(input.sender) == self.registry
                && input.correlation > self.snapshot_at
                && input.correlation < self.next_snapshot
                && require(monotonic_nanoseconds()).saturating_sub(input.correlation)
                    < 2_000_000_000
            {
                if let (Some(group), Some(snapshot)) = (
                    &mut self.membership,
                    Exports::decode_bindings(input.payload),
                ) {
                    self.local = snapshot;
                    self.snapshot_at = input.correlation;
                    group.publish(input.sender, snapshot);
                }
            }
            return true;
        }
        if input.tag == REMOTE_LOOKUP {
            let address = self
                .membership
                .as_ref()
                .and_then(|m| self.mesh.as_ref()?.resolve(m, input.payload))
                .map(|a| Address::Remote(a).to_wire_bytes());
            // A working replica must not prevent discovering a cheaper one.
            if let (Some(mesh), Some(group)) = (&mut self.mesh, &mut self.membership) {
                let mut out = [0; LIMIT];
                if let Some((next, packet)) = mesh.demand(group, input.payload, &mut out) {
                    transmit(parent, next, packet);
                }
            }
            let _ = inbox::tell_actor(
                input.sender,
                REMOTE_RESOLVED,
                input.correlation,
                address.as_ref().map_or(&[], |a| a.as_slice()),
            );
            return true;
        }
        if input.tag == OUTBOUND {
            if let (Some(membership), Some(mesh)) = (&mut self.membership, &mut self.mesh) {
                self.gateway.transmit(&self.local, input, |peer, body| {
                    let mut output = [0; LIMIT];
                    let (station, frame) = membership.send(peer, body, &mut output)?;
                    encrypted(mesh, parent, membership, station, frame)
                });
            }
            return true;
        }
        if input.tag == RESULT && Some(input.sender) == self.application && input.payload.len() == 1
        {
            let mut report = [0; 20];
            let (base, direction) = report.split_at_mut(9);
            let (id, outcome) = base.split_at_mut(8);
            id.copy_from_slice(&input.correlation.to_le_bytes());
            outcome.copy_from_slice(input.payload);
            if input.payload == [1] && self.mesh.as_ref().is_some_and(Mesh::sparse) {
                if let Some((id, provider, (last, hops))) = self.received_path.take() {
                    if id == input.correlation {
                        let (path, rest) = direction.split_at_mut(2);
                        let (time, endpoint) = rest.split_at_mut(8);
                        endpoint.copy_from_slice(&[require(u8::try_from(provider))]);
                        path.copy_from_slice(&[require(u8::try_from(last)), hops]);
                        time.copy_from_slice(
                            &require(monotonic_nanoseconds())
                                .saturating_sub(id)
                                .to_le_bytes(),
                        );
                        send(parent, DISCOVERY_LINK, 8, &report);
                    }
                }
            } else {
                send(parent, DISCOVERY_LINK, 8, base);
            }
            return true;
        }
        false
    }
    #[inline(never)]
    fn provision(&mut self, bytes: &[u8]) {
        let Some(seed) = self.entropy.take() else {
            return;
        };
        let Some((mesh, membership)) = Mesh::boot(bytes, seed) else {
            return;
        };
        self.membership = Some(membership);
        self.mesh = Some(mesh);
        self.publish();
    }
    pub(super) fn receive(&mut self, parent: LocalAddress, event: u64, bytes: &[u8]) {
        if event == 23 && self.membership.is_none() {
            self.entropy = bytes.try_into().ok();
            return;
        }
        if event == 0 && self.membership.is_none() {
            self.provision(bytes);
            return;
        }
        let (Some(membership), Some(mesh)) = (&mut self.membership, &mut self.mesh) else {
            return;
        };
        let mut output = [0; LIMIT];
        let now = require(monotonic_nanoseconds());
        match event {
            24 => self.active = true,
            29 => {
                if let [b'P', enabled @ (0 | 1)] = bytes {
                    self.provider = *enabled == 1;
                    self.publish();
                }
            }
            20 => membership.leave(),
            21 | 26 | 27 => self.control(event, bytes),
            7 => self.timer(parent, now),
            n if n > STATION_BASE && n <= STATION_BASE + COUNT as u64 => {
                let from = require(usize::try_from(event - STATION_BASE - 1));
                let mut scratch = [0; LIMIT];
                let mut relay = [0; LIMIT];
                let (from, bytes, path) =
                    match mesh.accept(membership, from, bytes, now, &mut scratch, &mut relay) {
                        Some(Delivery::Forward(next, frame)) => {
                            transmit(parent, next, frame);
                            return;
                        }
                        Some(Delivery::Local(source, inner, path)) => (source, inner, path),
                        None => return,
                    };
                if bytes.starts_with(b"JAM-HS") {
                    if let Some((reply, complete)) =
                        mesh.receive(membership, from, bytes, now, &mut output)
                    {
                        if !reply.is_empty() {
                            dispatch(parent, mesh, membership, from, reply);
                        }
                        if complete {
                            if let Some(pin) = membership.peer(from) {
                                send(parent, DISCOVERY_LINK, 25, &pin.to_wire_bytes());
                            }
                        }
                    }
                    return;
                }
                if !self.active {
                    return;
                }
                let mut clear = [0; LIMIT];
                match membership.ingest_encrypted(from, bytes, now, &mut clear, &mut output) {
                    Some(Incoming::Reply(to, frame)) => {
                        let _ = encrypted(mesh, parent, membership, to, frame);
                    }
                    Some(Incoming::Application(peer, body)) => {
                        if self.gateway.deliver(&self.local, peer, body).is_some() {
                            // Bind the observed return path to the delivered JAM v3 correlation.
                            self.received_path = path.or(Some((from, 1))).and_then(|route| {
                                let id = u64::from_le_bytes(body.get(28..36)?.try_into().ok()?);
                                Some((id, from, route))
                            });
                        }
                    }
                    None => (),
                }
            }
            _ => return,
        }
        self.report_view(parent);
    }
    fn timer(&mut self, parent: LocalAddress, now: u64) {
        let (Some(membership), Some(mesh)) = (&mut self.membership, &mut self.mesh) else {
            return;
        };
        let mut output = [0; LIMIT];

        if let Some(registry) = self.registry {
            if now >= self.next_snapshot {
                self.next_snapshot = now.saturating_add(250_000_000);
                let _ = inbox::tell_actor(registry, PUBLIC_DIRECTORY, now, &[]);
            }
            // Fail closed if Registry stops answering, even while the network is healthy.
            if now.saturating_sub(self.snapshot_at) >= 2_000_000_000 {
                self.local = Exports::default();
                membership.publish(registry, self.local);
            }
        }
        match mesh.maintain(membership, now, &mut output) {
            Some(Update::Beacon(packet)) => {
                let _ = inbox::tell_actor(parent, DISCOVERY_LINK, 1, packet);
            }
            Some(Update::Direct(next, packet)) => {
                transmit(parent, next, packet);
            }
            None => (),
        }
        if let Some((to, packet)) = mesh.tick(now, &mut output) {
            dispatch(parent, mesh, membership, to, packet);
            return;
        }
        if !self.active {
            return;
        }
        if now >= self.next_report {
            self.next_report = now.saturating_add(1_000_000_000);
            if mesh.sparse() {
                let bytes = mesh.resident_bytes(membership).to_le_bytes();
                let _ = inbox::tell_actor(parent, DISCOVERY_LINK, 28, &bytes);
            } else {
                report_statistics(parent, membership);
            }
        }
        if let Some((to, frame)) = membership.tick(now, &mut output) {
            let _ = encrypted(mesh, parent, membership, to, frame);
        }
        if mesh.sparse() && now >= self.refresh_at {
            let interval = 2_000_000_000 / require(u64::try_from(membership.count()));
            self.refresh_at = now.saturating_add(interval.max(25_000_000));
            if let Some((to, frame)) = membership.refresh_directory(&mut self.cursor, &mut output) {
                let _ = encrypted(mesh, parent, membership, to, frame);
            }
        }
        if membership.station() == 0 && now >= self.next_call {
            self.next_call = now.saturating_add(700_000_000);
            if let Some(application) = self.application {
                send(application, TRY, now, &[]);
            }
        }
    }
    fn control(&mut self, event: u64, bytes: &[u8]) {
        let (Some(membership), Some(mesh)) = (&mut self.membership, &mut self.mesh) else {
            return;
        };
        match event {
            27 => {
                if let [b'A', index, pin @ ..] = bytes {
                    let _ = mesh.admit(usize::from(*index), pin);
                }
            }
            26 => {
                if let Some((&[b'K', index], rest)) = bytes.split_first_chunk::<2>() {
                    let _ = mesh.renew(
                        membership,
                        usize::from(index),
                        u32::from_le_bytes(require(rest.try_into())),
                    );
                }
            }
            21 => {
                if let Some((&[b'R', index], rest)) = bytes.split_first_chunk::<2>() {
                    let index = usize::from(index);
                    if let Some(peer) = membership.peer(index) {
                        self.gateway.invalidate(peer);
                    }
                    let _ = mesh.replace(
                        membership,
                        index,
                        u32::from_le_bytes(require(rest.try_into())),
                    );
                }
            }
            _ => (),
        }
    }
    fn report_view(&mut self, parent: LocalAddress) {
        let Some(membership) = self.membership.as_ref() else {
            return;
        };
        let view = membership.view();
        let indirect = membership.indirect_successes();
        if self.previous != view || indirect != self.indirect {
            for (index, (old, new)) in self.previous.iter().zip(view).enumerate() {
                if *old != new {
                    if index == membership.station() {
                        self.gateway = Gateway::new();
                    } else if let Some(peer) = membership.peer(index) {
                        self.gateway.invalidate(peer);
                    }
                }
            }
            self.previous = view;
            self.indirect = indirect;
            if self.mesh.as_ref().is_some_and(Mesh::sparse) {
                return;
            }
            let mut report = [0; 8 + 9 * COUNT];
            let (counter, entries) = report.split_at_mut(8);
            counter.copy_from_slice(&indirect.to_le_bytes());
            for (record, (state, version)) in entries.chunks_exact_mut(9).zip(view) {
                let (status, incarnation) = record.split_at_mut(1);
                status.copy_from_slice(&[state as u8]);
                incarnation.copy_from_slice(&version.to_le_bytes());
            }
            send(
                parent,
                DISCOVERY_LINK,
                6,
                report.split_at(8 + 9 * membership.count()).0,
            );
        }
    }
}

/// Use ordinary application IPC to prove route withdrawal and restoration.
pub(super) fn application(record: &mut [u8]) -> ! {
    let gateway = require(inbox::find_actor_by_name(SYSTEM_STEWARD.as_str()));
    let mut pending = None;
    loop {
        let input = receive(record);
        let id = input.correlation;
        if input.sender == gateway && input.tag == TRY {
            pending = match tell_named_actor(SERVICE, ECHO, id, &id.to_le_bytes(), 2_000_000_000) {
                Ok(target @ Address::Remote(_)) => Some((target, id)),
                Err(SystemCallStatus::ActorNotFound) => {
                    send(gateway, RESULT, id, &[0]);
                    None
                }
                _ => None,
            };
            continue;
        }
        let Ok(message) = decode_received(&input) else {
            continue;
        };
        if message.tag == ECHO {
            let _ = tell_address(message.sender, REPLY, id, message.payload);
        } else if message.tag == REPLY
            && pending == Some((message.sender, id))
            && message.payload == id.to_le_bytes()
        {
            pending = None;
            send(gateway, RESULT, id, &[1]);
        }
    }
}
