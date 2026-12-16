//! EL0 membership and named application traffic share one encrypted channel per peer.
use super::spawning;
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
    user_land::{
        DISCOVERY_LINK, OUTBOUND, REMOTE_LOOKUP, REMOTE_RESOLVED, STATION_BASE, SYSTEM_STEWARD,
    },
};
use runtime::routing::{decode_received, tell_address, tell_named_actor};

pub(super) const APPLICATION: ChildId = ChildId(5);
const BACKLOG: Tag = Tag::new(74, 7);
const QUEUED: Tag = Tag::new(74, 8);
const TRY: Tag = Tag::new(74, 1);
pub(super) const ECHO: Tag = Tag::new(74, 2);
pub(super) const REPLY: Tag = Tag::new(74, 3);
const RESULT: Tag = Tag::new(74, 4);
pub(super) const PLACEMENT: Tag = Tag::new(74, 5);
pub(super) const PUBLIC_DIRECTORY: Tag = Tag::new(74, 6);
pub(super) const SERVICE: Name = Name::from_static("Peer.Echo");

pub(super) struct Discovery {
    registry: Option<LocalAddress>,
    application: Option<LocalAddress>,
    provider: bool,
    loaded_actor: Option<LocalAddress>,
    scaling: super::scaling::Scaling,
    sampler: super::pressure::Sampler,
    next_snapshot: u64,
    snapshot_at: u64,
    cursor: usize,
    refresh_at: u64,
    local: Exports,
    gateway: Gateway,
    membership: Option<Membership>,
    mesh: Option<Mesh>,
    entropy: Option<[u8; 32]>,
    raft: super::consensus::Driver,
    active: bool,
    previous: [(State, u64); COUNT],
    indirect: u64,
    next_call: u64,
    trial: Option<u8>,
    placement: Option<(u64, [u8; 22])>,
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

fn audit_slots(parent: LocalAddress, bytes: &[u8]) {
    // This audit uses the private launcher link only.
    if let ([b'C', stage], Ok([_, _, _, _, _, _, _, _, occupied, _])) =
        (bytes, runtime::observation::read_statistics())
    {
        let mut report = [*stage; 9];
        report
            .split_at_mut(1)
            .1
            .copy_from_slice(&occupied.to_le_bytes());
        send(parent, DISCOVERY_LINK, 36, &report);
    }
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
            loaded_actor: None,
            scaling: super::scaling::Scaling::default(),
            sampler: super::pressure::Sampler::default(),
            next_snapshot: 0,
            snapshot_at: 0,
            cursor: 0,
            refresh_at: 0,
            local: Exports::default(),
            gateway: Gateway::new(),
            membership: None,
            mesh: None,
            entropy: None,
            raft: super::consensus::Driver::default(),
            active: false,
            previous: [(State::Unknown, 0); COUNT],
            indirect: 0,
            next_call: 0,
            trial: None,
            placement: None,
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
    fn lookup(
        &mut self,
        parent: LocalAddress,
        input: &ReceivedMessage<'_>,
    ) -> Option<[u8; foundation::address::ADDRESS_WIRE_BYTE_COUNT]> {
        let mesh = self.mesh.as_mut()?;
        let group = self.membership.as_mut()?;
        let (name, local) = if input.tag == REMOTE_LOOKUP {
            (input.payload, None)
        } else {
            let (packed, name) = input.payload.split_first_chunk()?;
            (
                name,
                Some(LocalAddress::from_packed(u64::from_le_bytes(*packed))),
            )
        };
        let chosen = match local {
            Some(actor) => mesh.prefer_remote(group, name, actor),
            None => mesh.resolve(group, name),
        };
        // Private drill evidence is sampled at lookup time, before the reply.
        if mesh.sparse()
            && group.station() == 0
            && Some(input.sender) == self.application
            && name == SERVICE.as_str().as_bytes()
        {
            self.placement = None;
            if let (Some(far), Some(near)) =
                (mesh.provider(group, 1, name), mesh.provider(group, 2, name))
            {
                if let (Some(_), Some((node, inbox))) = (far.sample, near.sample) {
                    let mut report = [0; 22];
                    let (metrics, tail) = report.split_at_mut(6);
                    let (values, occupancy) = metrics.split_at_mut(5);
                    values.copy_from_slice(&node);
                    occupancy.copy_from_slice(&[inbox]);
                    for (field, value) in tail
                        .chunks_exact_mut(4)
                        .zip([near.path, far.path, near.score, far.score])
                    {
                        field.copy_from_slice(&value.to_le_bytes());
                    }
                    self.placement = Some((0, report));
                }
            }
        }
        let mut out = [0; LIMIT];
        if let Some((next, packet)) = mesh.demand(group, name, &mut out) {
            transmit(parent, next, packet);
        }
        chosen.map(|a| Address::Remote(a).to_wire_bytes())
    }

    pub(super) fn route(&mut self, parent: LocalAddress, input: &ReceivedMessage<'_>) -> bool {
        if self.scaling.route(parent, input) {
            return true;
        }
        if input.tag == spawning::REPORT && Some(input.sender) == self.application {
            send(parent, DISCOVERY_LINK, 35, input.payload);
            return true;
        }
        if input.tag == PUBLIC_DIRECTORY {
            if Some(input.sender) == self.registry
                && input.correlation > self.snapshot_at
                && input.correlation < self.next_snapshot
                && require(monotonic_nanoseconds()).saturating_sub(input.correlation)
                    < 2_000_000_000
            {
                if let (Some(group), Some(mut snapshot)) = (
                    &mut self.membership,
                    Exports::decode_bindings(input.payload),
                ) {
                    snapshot.pressure = self.sampler.measure(&snapshot);
                    self.local = snapshot;
                    self.snapshot_at = input.correlation;
                    group.publish(input.sender, snapshot);
                }
            }
            return true;
        }
        if input.tag == REMOTE_LOOKUP || input.tag == foundation::user_land::COMPARE_PROVIDER {
            let address = self.lookup(parent, input);
            let _ = inbox::tell_actor(
                input.sender,
                REMOTE_RESOLVED,
                input.correlation,
                address.as_ref().map_or(&[], |a| a.as_slice()),
            );
            return true;
        }
        if input.tag == OUTBOUND {
            // Only the test actor sends the next call after its own name lookup.
            if Some(input.sender) == self.application {
                if let Some((id, _)) = &mut self.placement {
                    if *id == 0 {
                        *id = input.correlation;
                    }
                }
            }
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
            let mut packet = [0; 42];
            let (report, evidence) = packet.split_at_mut(20);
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
                        if let Some((_, sample)) = self.placement.filter(|(call, _)| *call == id) {
                            evidence.copy_from_slice(&sample);
                            send(parent, DISCOVERY_LINK, 8, &packet);
                        } else {
                            send(parent, DISCOVERY_LINK, 8, report);
                        }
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
            40 => self.raft.control(parent, membership.station(), bytes, now),
            36 => audit_slots(parent, bytes),
            37 => self.scaling.configure(bytes),
            32 | 34 => {
                self.scaling.configure(bytes);
                if let Ok(genesis) = inbox::find_actor_by_name(Name::GENESIS.as_str()) {
                    send(genesis, spawning::CONTROL, 0, bytes);
                }
            }
            33 => {
                if let [b'T', stage] = bytes {
                    self.trial = Some(*stage);
                }
            }
            30 => self.workload(bytes),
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
                        if body.starts_with(distribution::raft::MAGIC) {
                            if membership.peer(from) == Some(peer) {
                                self.raft.packet(parent, from, body, now);
                            }
                            return;
                        }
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
    fn workload(&mut self, bytes: &[u8]) {
        let public = self.local.lookup(SERVICE.as_str().as_bytes());
        if let (Some(actor), [b'Q', enabled @ (0 | 1)]) =
            (self.loaded_actor.or(public).or(self.application), bytes)
        {
            send(actor, BACKLOG, u64::from(*enabled), &[]);
            self.loaded_actor = (*enabled == 1).then_some(actor);
        }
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
        for (index, body) in self.raft.tick(parent, now) {
            if let Some((to, frame)) = membership
                .peer(usize::from(index))
                .and_then(|peer| membership.send(peer, &body, &mut output))
            {
                let _ = encrypted(mesh, parent, membership, to, frame);
            }
        }
        // Release deferred work before a withdrawn worker's FIFO drain barrier.
        if let Some(actor) = self
            .loaded_actor
            .filter(|actor| !self.local.contains(*actor))
        {
            if inbox::tell_actor(actor, BACKLOG, 0, &[]).is_ok() {
                self.loaded_actor = None;
            }
        }
        if let Some((next, packet)) = self.scaling.tick(
            now,
            mesh,
            membership,
            &self.local,
            self.snapshot_at,
            &mut output,
        ) {
            transmit(parent, next, packet);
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
        if (membership.station() == 0 || self.trial.is_some()) && now >= self.next_call {
            self.next_call = now.saturating_add(700_000_000);
            if let Some(application) = self.application {
                match self.trial {
                    None => send(application, TRY, now, &[]),
                    Some(0) => (),
                    Some(stage) => send(application, spawning::TRIAL, now, &[stage]),
                }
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

/// Only the private launcher can inject or release this test workload.
#[derive(Default)]
pub(super) struct Workload {
    loaded: bool,
}
impl Workload {
    pub(super) fn receive<'a>(
        &self,
        gateway: LocalAddress,
        record: &'a mut [u8],
    ) -> ReceivedMessage<'a> {
        // During the drill, continue serving the gateway while deferring
        // low-priority work. The backlog consumes real kernel pool slots.
        if self.loaded {
            require(inbox::await_matching(
                inbox::MessageSelector {
                    sender: Some(gateway),
                    ..Default::default()
                },
                record,
            ))
        } else {
            receive(record)
        }
    }
    pub(super) fn handle(&mut self, gateway: LocalAddress, input: &ReceivedMessage<'_>) -> bool {
        let id = input.correlation;
        if input.sender == gateway && input.tag == BACKLOG {
            if id == 1 && !self.loaded {
                let own = require(inbox::current_address());
                let ([_version, _, _, _, _, _, _, capacity], _) = require(
                    runtime::observation::read_census(u64::from(own.slot_index())),
                );
                for sequence in 0..capacity.saturating_mul(3) / 4 {
                    if inbox::tell_actor(own, QUEUED, sequence, &[]).is_err() {
                        break;
                    }
                }
            }
            self.loaded = id == 1;
            return true;
        }
        if input.tag == QUEUED {
            return true;
        }

        false
    }
}

/// Use ordinary application IPC to prove route withdrawal and restoration.
pub(super) fn application(record: &mut [u8]) -> ! {
    let gateway = require(inbox::find_actor_by_name(SYSTEM_STEWARD.as_str()));
    let mut pending = None;
    let mut workload = Workload::default();
    let genesis = require(inbox::find_actor_by_name(Name::GENESIS.as_str()));
    let mut client = spawning::Client::default();
    loop {
        let input = workload.receive(gateway, record);
        if workload.handle(gateway, &input) {
            continue;
        }
        if client.handle(gateway, genesis, &input) {
            continue;
        }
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
