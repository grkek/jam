//! Unified EL0 image for System Steward, Genesis, and userland services.
//!
//! The Kernel Steward spawns this image with `START` (`correlation = SYSTEM`).
//! Every other role (`GENESIS`, `REGISTRY`, `OBSERVATORY`, `MULE`, `APP`,
//! `WORKER`) is spawned and supervised beneath it using native actor messaging.
//!
//! Delete everything else under `services/genesis/src/` so this file is the
//! sole entry point. Test drills, scenarios, stress, and benchmark harnesses
//! are intentionally excluded.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use collar::{protocol as collar_protocol, raft as mule_raft};
use distribution::{
    admission::Authority,
    pressure::{Counters, Pressure},
    raft::{Input as RaftInput, Node as RaftNode, Role as RaftRole},
    remote::{Exports, LIMIT, valid as valid_local},
    scaling::{Action, Controller, Lease, REPLICA_LIMIT, Renewal},
    swim::{
        COUNT, Incoming, Membership, State,
        mesh::{
            Mesh,
            network::{Delivery, Update},
        },
    },
};
use foundation::{
    address::{ADDRESS_WIRE_BYTE_COUNT, Address, LocalAddress, RemoteAddress},
    farewell::{FAREWELL_TAG, FarewellNotice, KERNEL_ADDRESS},
    messaging::MAXIMUM_RECORD_BYTE_COUNT,
    name::Name,
    node_identifier::{IdentityScheme, NodeIdentifier},
    observation::{self, StatisticsRecord},
    remote_spawn::{self as spawn_wire, Request as SpawnRequest},
    system_call_status::SystemCallStatus as Status,
    tag::Tag,
    user_land::{
        self as protocol, BIND, BINDING_RESULT, COMPARE_PROVIDER, DISCOVERY_LINK, INBOUND, LOOKUP,
        MULE, MULE_NAME, OBSERVATORY, OBSERVATORY_NAME, ONLINE, OUTBOUND, READY, REGISTRY,
        REGISTRY_NAME, REMOTE_LOOKUP, REMOTE_RESOLVED, RESOLVED, SNAPSHOT, START, STATION_BASE,
        STATISTICS, STATUS, SYSTEM, SYSTEM_STEWARD, UNBIND,
    },
};
use runtime::{
    execution::monotonic_nanoseconds,
    inbox::{self, MessageSelector, ReceivedMessage},
    lifecycle::{
        self, SpawnOptions, request_remote_spawn, spawn_actor, terminate_actor, watch_actor,
    },
    observation::{read_census, read_core_pressure, read_statistics},
    registry as rt_registry,
    routing::{decode_received, remote, tell_address},
};
use strand::steward::{
    ChildId, ExitKind, Outcome, Restart, RestartPolicy, Spawner, Steward, Strategy,
};

const CHILD_GENESIS: ChildId = ChildId(protocol::GENESIS as u32);
const CHILD_REGISTRY: ChildId = ChildId(protocol::REGISTRY as u32);
const CHILD_OBSERVATORY: ChildId = ChildId(protocol::OBSERVATORY as u32);
const CHILD_APP: ChildId = ChildId(5);
const CHILD_WORKER: ChildId = ChildId(6);
const CHILD_MULE: ChildId = ChildId(protocol::MULE as u32);
const CHILD_PING: ChildId = ChildId(8);

const ROLE_APP: u64 = 5;
const ROLE_WORKER: u64 = 6;

const SERVICE_ECHO: Name = Name::from_static("Peer.Echo");
const SERVICE_PEER_STATS: Name = Name::from_static("Peer.Statistics");

// Internal actor-messaging tags (disjoint from `foundation::user_land` tags).
const TAG_PUBLIC_DIR: Tag = Tag::new(74, 6);
const TAG_PLACEMENT: Tag = Tag::new(74, 5);
const TAG_ECHO: Tag = Tag::new(74, 2);
const TAG_REPLY: Tag = Tag::new(74, 3);
const TAG_FORWARD_SPAWN: Tag = Tag::new(75, 6);
const TAG_RETURN_SPAWN: Tag = Tag::new(75, 7);
const TAG_SPAWN_CONTROL: Tag = Tag::new(75, 3);
const TAG_CLOCK: Tag = Tag::new(76, 1);
const TAG_DRAIN: Tag = Tag::new(76, 2);
const TAG_DRAINED: Tag = Tag::new(76, 3);
const TAG_RETIRED: Tag = Tag::new(76, 4);
const TAG_RAFT_PERSIST: Tag = Tag::new(77, 1);
const TAG_RAFT_PERSISTED: Tag = Tag::new(77, 2);
const TAG_RAFT_RESTORE: Tag = Tag::new(77, 3);
const TAG_RAFT_RESTORED: Tag = Tag::new(77, 4);

const DIRECTORY_REFRESH_NS: u64 = 250_000_000;
const DIRECTORY_STALE_NS: u64 = 2_000_000_000;
const RAFT_REPORT_NS: u64 = 300_000_000;
const STATS_REPORT_NS: u64 = 1_000_000_000;
const SUPERVISION_PERIOD_NS: u64 = 10_000_000_000;

fn fail() -> ! {
    // SAFETY: Intentional illegal instruction raises the actor-local failure path.
    unsafe {
        core::arch::asm!("brk #0", options(noreturn));
    }
}

#[panic_handler]
fn on_panic(_information: &core::panic::PanicInfo<'_>) -> ! {
    fail()
}

#[unsafe(no_mangle)]
/// SAFETY: `_start` is the entry point for the unified EL0 image. It is called by the kernel steward with no arguments and must not return.
pub extern "C" fn _start() -> ! {
    run()
}

fn require<T, E>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|_| fail())
}

fn check(ok: bool) {
    if !ok {
        fail();
    }
}

fn send(to: LocalAddress, tag: Tag, correlation: u64, payload: &[u8]) {
    require(inbox::tell_actor(to, tag, correlation, payload));
}

fn receive(record: &mut [u8]) -> ReceivedMessage<'_> {
    require(inbox::await_matching(MessageSelector::default(), record))
}

fn unpack_address(bytes: &[u8]) -> LocalAddress {
    LocalAddress::from_packed(u64::from_le_bytes(require(bytes.try_into())))
}

fn farewell(message: &ReceivedMessage<'_>) -> Option<FarewellNotice> {
    if message.tag != FAREWELL_TAG || message.sender != KERNEL_ADDRESS {
        return None;
    }
    FarewellNotice::from_wire_bytes(message.payload).ok()
}

struct Children;

impl Spawner for Children {
    type Address = LocalAddress;
    type Error = Status;

    fn spawn(&mut self, id: ChildId) -> Result<LocalAddress, Status> {
        let mut options = SpawnOptions::default();
        if id == CHILD_WORKER {
            options.memory_pages = u64::from(foundation::remote_spawn::WORKER_PAGES);
        }
        let program = match id {
            CHILD_PING => lifecycle::PING,
            _ => lifecycle::GENESIS,
        };
        let child = spawn_actor(program, options)?;
        if let Err(error) = watch_actor(child).and_then(|()| {
            inbox::tell_actor(child, START, u64::from(id.0), &[]).map_err(|e| e.status)
        }) {
            let _ = lifecycle::unwatch_actor(child);
            let _ = terminate_actor(child);
            return Err(error);
        }
        Ok(child)
    }

    fn terminate(&mut self, child: LocalAddress) {
        let _ = terminate_actor(child);
    }
}

type Tree = Steward<LocalAddress>;

fn supervise(children: &[ChildId]) -> Tree {
    let mut tree = Steward::new(RestartPolicy {
        strategy: Strategy::OneForOne,
        intensity: 5,
        period: SUPERVISION_PERIOD_NS,
    });
    for &id in children {
        require(tree.start_child(&mut Children, id, Restart::Permanent));
    }
    tree
}

fn child(tree: &Tree, id: ChildId) -> LocalAddress {
    tree.child_address(id).unwrap_or_else(|| fail())
}

fn restart_child(tree: &mut Tree, notice: FarewellNotice) {
    let kind = if notice.cause.is_abnormal() {
        ExitKind::Abnormal
    } else {
        ExitKind::Normal
    };
    let now = require(monotonic_nanoseconds());
    check(matches!(
        tree.handle_exit(&mut Children, notice.actor, kind, now),
        Outcome::Handled
    ));
}

struct Gateway {
    pending: [Option<(LocalAddress, RemoteAddress, u64)>; 32],
    next: usize,
}

impl Gateway {
    const fn new() -> Self {
        Self {
            pending: [None; 32],
            next: 0,
        }
    }

    fn invalidate(&mut self, peer: NodeIdentifier) {
        for slot in &mut self.pending {
            if slot.is_some_and(|(_, actor, _)| actor.node_identifier() == peer) {
                *slot = None;
            }
        }
    }

    fn transmit(
        &mut self,
        local: &Exports,
        input: &ReceivedMessage<'_>,
        send_fn: impl FnOnce(NodeIdentifier, &[u8]) -> Option<()>,
    ) -> Option<()> {
        let message = remote::decode(input.payload, input.correlation).ok()?;
        let Address::Remote(target) = message.sender else {
            return None;
        };
        if !valid_local(input.sender) {
            return None;
        }
        let mut body = [0; 36 + protocol::REMOTE_PAYLOAD_LIMIT];
        let mut offset = 0;
        for part in [
            b"JAM\x03".as_slice(),
            &input.sender.to_packed().to_le_bytes()[..],
            &target.local_address().to_packed().to_le_bytes(),
            &message.tag.raw().to_le_bytes(),
            &input.correlation.to_le_bytes(),
            message.payload,
        ] {
            let end = offset + part.len();
            body.get_mut(offset..end)?.copy_from_slice(part);
            offset = end;
        }
        send_fn(target.node_identifier(), body.get(..offset)?)?;
        if !local.contains(input.sender) {
            *self.pending.get_mut(self.next)? = Some((input.sender, target, input.correlation));
            self.next = (self.next + 1) % self.pending.len();
        }
        Some(())
    }

    fn deliver(&mut self, local: &Exports, peer: NodeIdentifier, frame: &[u8]) -> Option<()> {
        let body = frame.strip_prefix(b"JAM\x03")?;
        let (source, rest) = body.split_first_chunk::<8>()?;
        let (target, rest) = rest.split_first_chunk::<8>()?;
        let (tag, rest) = rest.split_first_chunk()?;
        let (correlation, payload) = rest.split_first_chunk()?;
        let correlation = u64::from_le_bytes(*correlation);
        let source = unpack_address(source);
        let target = unpack_address(target);
        if !valid_local(source) || !valid_local(target) {
            return None;
        }
        if !local.contains(target) {
            let slot = self.pending.iter_mut().find(|slot| {
                **slot == Some((target, RemoteAddress::new(peer, source), correlation))
            })?;
            *slot = None;
        }
        let mut bytes = [0; remote::LIMIT];
        let envelope = remote::encode(
            Address::Remote(RemoteAddress::new(peer, source)),
            Tag::from_raw(u64::from_le_bytes(*tag)),
            payload,
            &mut bytes,
        )?;
        inbox::tell_actor(target, INBOUND, correlation, envelope).ok()
    }
}

#[derive(Default)]
struct Sampler(Option<Counters>);

impl Sampler {
    fn measure(&mut self, exports: &Exports) -> Option<Pressure> {
        let mut current = Counters::default();
        let mut index = 0;
        loop {
            let ([_, _, online, queued, ticks, _, _, _, _, _, busy], limit) =
                read_core_pressure(index).ok()?;
            if online != 0 {
                current.cores += 1;
                current.ticks = current.ticks.checked_add(ticks)?;
                current.busy = current.busy.checked_add(busy)?;
                current.queued = current.queued.checked_add(queued)?;
            }
            index += 1;
            if index >= limit {
                break;
            }
        }
        let previous = self.0.replace(current)?;
        let mut sample = Pressure::sample(read_statistics().ok()?, previous, current)?;
        for (slot, target) in exports.targets().enumerate() {
            let ([_, packed, state, _, _, messages, _, limit], _) =
                read_census(u64::from(target.slot_index())).ok()?;
            if packed != target.to_packed() || !(1..=3).contains(&state) {
                return None;
            }
            sample.set_inbox(slot, messages, limit)?;
        }
        Some(sample)
    }
}

#[derive(Default)]
struct Scaling {
    controller: Option<Controller>,
    pending: [Option<(Renewal, u64)>; REPLICA_LIMIT],
    host: bool,
    next: u64,
}

impl Scaling {
    fn configure(&mut self, bytes: &[u8]) {
        if bytes.starts_with(b"V") {
            self.host = true;
        }
        if let Some(pin) = bytes
            .strip_prefix(b"H")
            .or_else(|| bytes.strip_prefix(b"J"))
            .and_then(|raw| raw.try_into().ok())
            .and_then(|raw| NodeIdentifier::from_wire_bytes(raw).ok())
        {
            if pin.scheme() == IdentityScheme::Ed25519MlDsa65Sha256 {
                self.controller.get_or_insert_with(|| Controller::new(pin));
            }
        }
    }

    fn route(&mut self, input: &ReceivedMessage<'_>) -> bool {
        if input.tag == TAG_RETIRED {
            return true;
        }
        if input.tag != INBOUND {
            return false;
        }
        if let (Some(controller), Ok(message)) = (&mut self.controller, decode_received(input)) {
            if message.tag != spawn_wire::RESPONSE {
                return true;
            }
            for pending in &mut self.pending {
                let Some((request, id)) = *pending else {
                    continue;
                };
                if message.sender != Address::Remote(request.target) || message.correlation != id {
                    continue;
                }
                *pending = None;
                let now = require(monotonic_nanoseconds());
                match spawn_wire::outcome(message.payload) {
                    Some(Ok(actor)) => controller.confirmed(request, actor),
                    Some(Err(Status::ActorNotFound)) => controller.retired(request, now),
                    Some(Err(
                        Status::PermissionDenied
                        | Status::BudgetExhausted
                        | Status::InvalidArgument,
                    )) => controller.refused(request, now),
                    _ => (),
                }
            }
        }
        true
    }

    fn tick<'a>(
        &mut self,
        now: u64,
        mesh: &mut Mesh,
        group: &mut Membership,
        local: &Exports,
        snapshot: u64,
        output: &'a mut [u8; LIMIT],
    ) -> Option<(usize, &'a [u8])> {
        if now < self.next {
            return None;
        }
        self.next = now.saturating_add(DIRECTORY_REFRESH_NS);
        if self.host {
            if let Ok(genesis) = inbox::find_actor_by_name(Name::GENESIS.as_str()) {
                let public = local
                    .lookup(SERVICE_ECHO.as_str().as_bytes())
                    .map_or(0, LocalAddress::to_packed);
                let _ = inbox::tell_actor(genesis, TAG_CLOCK, snapshot, &public.to_le_bytes());
            }
        }
        let controller = self.controller.as_mut()?;
        let key = spawn_wire::REPLICATOR.as_str().as_bytes();
        let services = (0..group.count())
            .filter_map(|index| mesh.provider(group, index, SERVICE_ECHO.as_str().as_bytes()));
        let primary = services
            .clone()
            .find(|p| p.address.node_identifier() == controller.primary());
        let hosts = (0..group.count()).filter_map(|index| mesh.provider(group, index, key));
        let requests = controller.plan(now, primary.as_ref(), services, hosts);
        for (pending, request) in self.pending.iter_mut().zip(requests) {
            let Some(request) = request else {
                continue;
            };
            let id = now | (1 << 63);
            if request_remote_spawn(request.target, SpawnRequest::echo(request.number), id).is_ok()
            {
                *pending = Some((request, id));
            }
        }
        if controller.needs_another_host() {
            return mesh.demand_another_host(group, key, output);
        }
        mesh.demand(group, key, output)
    }
}

#[derive(Default)]
struct RaftDriver {
    node: Option<RaftNode>,
    station: u8,
    next_report: u64,
    outbound: Vec<(u8, Vec<u8>)>,
}

impl RaftDriver {
    fn boot(&mut self, station: usize, now: u64) {
        if self.node.is_none() {
            if let Ok(id) = u8::try_from(station) {
                self.station = id;
                self.node = RaftNode::new(id, now, now);
            }
        }
    }

    fn control(&mut self, genesis: Option<LocalAddress>, bytes: &[u8], now: u64) {
        match bytes {
            b"ZB" => self.boot(usize::from(self.station), now),
            [b'Z', b'P', owner] => self.step(genesis, now, RaftInput::Assign(*owner)),
            [b'Z', b'A', raw @ ..] => {
                if let (Some(node), Ok(data)) = (&mut self.node, raw.try_into()) {
                    self.outbound
                        .extend(node.persisted(u64::from_le_bytes(data)));
                    self.next_report = 0;
                }
            }
            [b'Z', b'R', image @ ..] => {
                if let Some(node) = RaftNode::restore(self.station, now, now, image) {
                    self.node = Some(node);
                    self.next_report = 0;
                }
            }
            _ => (),
        }
    }

    fn on_persisted(&mut self, generation: u64) {
        if let Some(node) = &mut self.node {
            self.outbound.extend(node.persisted(generation));
            self.next_report = 0;
        }
    }

    fn packet(&mut self, genesis: Option<LocalAddress>, from: usize, body: &[u8], now: u64) {
        if let Ok(index) = u8::try_from(from) {
            self.step(genesis, now, RaftInput::Packet(index, body));
        }
    }

    fn step(&mut self, genesis: Option<LocalAddress>, now: u64, input: RaftInput<'_>) {
        let Some(node) = &mut self.node else {
            return;
        };
        let was_saving = node.saving();
        let packets = node.step(now, input);
        if self.outbound.len() < 8 {
            self.outbound.extend(packets);
        }
        let needs_save = node.saving() && !was_saving;
        if needs_save || now >= self.next_report {
            self.next_report = now.saturating_add(RAFT_REPORT_NS);
            if needs_save {
                if let Some(g) = genesis {
                    let (generation, image) = node.image();
                    let _ = inbox::tell_actor(g, TAG_RAFT_PERSIST, generation, &image);
                }
            }
            let _ = node.view().map(|v| v.role == RaftRole::Leader);
        }
    }

    fn tick(&mut self, genesis: Option<LocalAddress>, now: u64) -> Vec<(u8, Vec<u8>)> {
        self.step(genesis, now, RaftInput::Tick);
        core::mem::take(&mut self.outbound)
    }
}

struct Cluster {
    registry: Option<LocalAddress>,
    genesis: Option<LocalAddress>,
    local: Exports,
    gateway: Gateway,
    membership: Option<Membership>,
    mesh: Option<Mesh>,
    entropy: Option<[u8; 32]>,
    raft: RaftDriver,
    scaling: Scaling,
    sampler: Sampler,
    previous: [(State, u64); COUNT],
    active: bool,
    next_snapshot: u64,
    snapshot_at: u64,
    refresh_at: u64,
    cursor: usize,
    next_report: u64,
}

impl Cluster {
    fn new() -> Self {
        Self {
            registry: None,
            genesis: None,
            local: Exports::default(),
            gateway: Gateway::new(),
            membership: None,
            mesh: None,
            entropy: None,
            raft: RaftDriver::default(),
            scaling: Scaling::default(),
            sampler: Sampler::default(),
            previous: [(State::Unknown, 0); COUNT],
            active: false,
            next_snapshot: 0,
            snapshot_at: 0,
            refresh_at: 0,
            cursor: 0,
            next_report: 0,
        }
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
        Self::transmit(parent, target, packet)
    }

    fn encrypted(
        parent: LocalAddress,
        mesh: &Mesh,
        membership: &mut Membership,
        to: usize,
        packet: &[u8],
    ) -> Option<()> {
        let _receipt = membership.take_receipt()?;
        Self::dispatch(parent, mesh, membership, to, packet)
    }

    fn ready(&mut self, genesis: LocalAddress, registry: LocalAddress) {
        self.genesis = Some(genesis);
        self.registry = Some(registry);
        self.local = Exports::default();
        self.next_snapshot = 0;
        self.snapshot_at = 0;
        if let Some(group) = &mut self.membership {
            group.publish(registry, self.local);
        }
        let _ = inbox::tell_actor(genesis, TAG_PLACE_DEFAULT, 1, &[]);
    }

    fn provision(&mut self, bytes: &[u8], now: u64) {
        let Some(seed) = self.entropy.take() else {
            return;
        };
        let Some((mesh, mut membership)) = Mesh::boot(bytes, seed) else {
            return;
        };
        self.raft.station = u8::try_from(membership.station()).unwrap_or(0);
        self.raft.boot(membership.station(), now);
        if let Some(registry) = self.registry {
            membership.publish(registry, self.local);
        }
        self.membership = Some(membership);
        self.mesh = Some(mesh);
        self.active = true;
    }

    fn route(&mut self, parent: LocalAddress, input: &ReceivedMessage<'_>) -> bool {
        if input.tag == TAG_RAFT_PERSISTED && Some(input.sender) == self.genesis {
            self.raft.on_persisted(input.correlation);
            return true;
        }
        if input.tag == TAG_RAFT_RESTORED && Some(input.sender) == self.genesis {
            let now = require(monotonic_nanoseconds());
            if let Some(node) = RaftNode::restore(self.raft.station, now, now, input.payload) {
                self.raft.node = Some(node);
            }
            return true;
        }
        if self.scaling.route(input) {
            return true;
        }
        if input.tag == TAG_PUBLIC_DIR {
            if Some(input.sender) == self.registry
                && input.correlation > self.snapshot_at
                && input.correlation < self.next_snapshot
                && require(monotonic_nanoseconds()).saturating_sub(input.correlation)
                    < DIRECTORY_STALE_NS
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
        if input.tag == REMOTE_LOOKUP || input.tag == COMPARE_PROVIDER {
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
            if let (Some(membership), Some(mesh)) = (&mut self.membership, &mut self.mesh) {
                self.gateway.transmit(&self.local, input, |peer, body| {
                    let mut output = [0; LIMIT];
                    let (station, frame) = membership.send(peer, body, &mut output)?;
                    Self::encrypted(parent, mesh, membership, station, frame)
                });
            }
            return true;
        }
        false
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
            let (packed, name) = input.payload.split_first_chunk::<8>()?;
            (name, Some(unpack_address(packed)))
        };
        let chosen = match local {
            Some(actor) => mesh.prefer_remote(group, name, actor),
            None => mesh.resolve(group, name),
        };
        let mut out = [0; LIMIT];
        if let Some((next, packet)) = mesh.demand(group, name, &mut out) {
            Self::transmit(parent, next, packet);
        }
        chosen.map(|a| Address::Remote(a).to_wire_bytes())
    }

    fn receive_link(&mut self, parent: LocalAddress, event: u64, bytes: &[u8]) {
        let now = require(monotonic_nanoseconds());
        if event == 23 && self.membership.is_none() {
            self.entropy = bytes.try_into().ok();
            return;
        }
        if event == 0 && self.membership.is_none() {
            self.provision(bytes, now);
            return;
        }
        let (Some(membership), Some(mesh)) = (&mut self.membership, &mut self.mesh) else {
            return;
        };
        let mut output = [0; LIMIT];
        match event {
            7 => self.timer(parent, now),
            20 => membership.leave(),
            24 => self.active = true,
            40 => self.raft.control(self.genesis, bytes, now),
            37 => self.scaling.configure(bytes),
            32 | 34 => {
                self.scaling.configure(bytes);
                if let Some(genesis) = self.genesis {
                    send(genesis, TAG_SPAWN_CONTROL, 0, bytes);
                }
            }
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
            n if n > STATION_BASE && n <= STATION_BASE + COUNT as u64 => {
                let from = require(usize::try_from(n - STATION_BASE - 1));
                let mut scratch = [0; LIMIT];
                let mut relay = [0; LIMIT];
                let (from, inner) =
                    match mesh.accept(membership, from, bytes, now, &mut scratch, &mut relay) {
                        Some(Delivery::Forward(next, frame)) => {
                            Self::transmit(parent, next, frame);
                            return;
                        }
                        Some(Delivery::Local(source, inner, _path)) => (source, inner),
                        None => return,
                    };
                if inner.starts_with(b"JAM-HS") {
                    if let Some((reply, _complete)) =
                        mesh.receive(membership, from, inner, now, &mut output)
                    {
                        if !reply.is_empty() {
                            Self::dispatch(parent, mesh, membership, from, reply);
                        }
                    }
                    return;
                }
                if !self.active {
                    return;
                }
                let mut clear = [0; LIMIT];
                match membership.ingest_encrypted(from, inner, now, &mut clear, &mut output) {
                    Some(Incoming::Reply(to, frame)) => {
                        let _ = Self::encrypted(parent, mesh, membership, to, frame);
                    }
                    Some(Incoming::Application(peer, body)) => {
                        if body.starts_with(distribution::raft::MAGIC) {
                            if membership.peer(from) == Some(peer) {
                                self.raft.packet(self.genesis, from, body, now);
                            }
                            return;
                        }
                        let _ = self.gateway.deliver(&self.local, peer, body);
                    }
                    None => (),
                }
            }
            _ => (),
        }
        self.track_view_changes();
    }

    fn timer(&mut self, parent: LocalAddress, now: u64) {
        let (Some(membership), Some(mesh)) = (&mut self.membership, &mut self.mesh) else {
            return;
        };
        let mut output = [0; LIMIT];
        if let Some(registry) = self.registry {
            if now >= self.next_snapshot {
                self.next_snapshot = now.saturating_add(DIRECTORY_REFRESH_NS);
                let _ = inbox::tell_actor(registry, TAG_PUBLIC_DIR, now, &[]);
            }
            if now.saturating_sub(self.snapshot_at) >= DIRECTORY_STALE_NS {
                self.local = Exports::default();
                membership.publish(registry, self.local);
            }
        }
        match mesh.maintain(membership, now, &mut output) {
            Some(Update::Beacon(packet)) => {
                let _ = inbox::tell_actor(parent, DISCOVERY_LINK, 1, packet);
            }
            Some(Update::Direct(next, packet)) => {
                Self::transmit(parent, next, packet);
            }
            None => (),
        }
        if let Some((to, packet)) = mesh.tick(now, &mut output) {
            Self::dispatch(parent, mesh, membership, to, packet);
            return;
        }
        if !self.active {
            return;
        }
        for (index, body) in self.raft.tick(self.genesis, now) {
            if let Some((to, frame)) = membership
                .peer(usize::from(index))
                .and_then(|peer| membership.send(peer, &body, &mut output))
            {
                let _ = Self::encrypted(parent, mesh, membership, to, frame);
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
            Self::transmit(parent, next, packet);
        }
        if let Some((to, frame)) = membership.tick(now, &mut output) {
            let _ = Self::encrypted(parent, mesh, membership, to, frame);
        }
        if mesh.sparse() && now >= self.refresh_at {
            let interval = DIRECTORY_STALE_NS / require(u64::try_from(membership.count()));
            self.refresh_at = now.saturating_add(interval.max(25_000_000));
            if let Some((to, frame)) = membership.refresh_directory(&mut self.cursor, &mut output) {
                let _ = Self::encrypted(parent, mesh, membership, to, frame);
            }
        }
        if now >= self.next_report {
            self.next_report = now.saturating_add(STATS_REPORT_NS);
        }
    }

    fn track_view_changes(&mut self) {
        let Some(membership) = self.membership.as_ref() else {
            return;
        };
        let view = membership.view();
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
    }
}

const TAG_PLACE_DEFAULT: Tag = TAG_PLACEMENT;

const SPAWN_ENVELOPE_SIZE: usize = ADDRESS_WIRE_BYTE_COUNT + spawn_wire::SIZE;

fn encode_spawn_envelope(
    peer: RemoteAddress,
    body: [u8; spawn_wire::SIZE],
) -> [u8; SPAWN_ENVELOPE_SIZE] {
    let mut bytes = [0; SPAWN_ENVELOPE_SIZE];
    let (addr, payload) = bytes.split_at_mut(ADDRESS_WIRE_BYTE_COUNT);
    addr.copy_from_slice(&Address::Remote(peer).to_wire_bytes());
    payload.copy_from_slice(&body);
    bytes
}

fn decode_spawn_envelope(bytes: &[u8]) -> Option<(RemoteAddress, &[u8])> {
    if bytes.len() != SPAWN_ENVELOPE_SIZE {
        return None;
    }
    let (addr, payload) = bytes.split_at_checked(ADDRESS_WIRE_BYTE_COUNT)?;
    let Address::Remote(peer) = Address::from_wire_bytes(addr).ok()? else {
        return None;
    };
    Some((peer, payload))
}

#[derive(Default)]
struct SpawnSupervisor {
    policy: Authority,
    enabled: bool,
    replica: bool,
    lease: Lease,
    completed: Option<u64>,
    pending: Option<(RemoteAddress, u64)>,
    stopping: bool,
    published_by: Option<LocalAddress>,
}

impl SpawnSupervisor {
    fn worker_name(&self) -> Name {
        if self.replica {
            SERVICE_ECHO
        } else {
            spawn_wire::WORKER
        }
    }

    fn bind_name(tree: &Tree, actor: LocalAddress, name: Name) -> Result<(), Status> {
        inbox::tell_actor(
            child(tree, CHILD_REGISTRY),
            BIND,
            actor.to_packed(),
            name.as_str().as_bytes(),
        )
        .map_err(|e| e.status)
    }

    fn respond(tree: &Tree, peer: RemoteAddress, id: u64, result: Result<LocalAddress, Status>) {
        let _ = inbox::tell_actor(
            child(tree, CHILD_APP),
            TAG_RETURN_SPAWN,
            id,
            &encode_spawn_envelope(peer, spawn_wire::response(result)),
        );
    }

    fn publish(&self, tree: &Tree) {
        if !self.enabled {
            return;
        }
        let service = if self.replica {
            spawn_wire::REPLICATOR
        } else {
            spawn_wire::SERVICE
        };
        let _ = Self::bind_name(tree, child(tree, CHILD_APP), service);
        if let Some(actor) = tree.child_address(CHILD_WORKER).filter(|_| {
            !self.stopping && (!self.replica || matches!(self.lease, Lease::Serving(_)))
        }) {
            let _ = Self::bind_name(tree, actor, self.worker_name());
        }
    }

    fn handle(
        &mut self,
        input: &ReceivedMessage<'_>,
        parent: LocalAddress,
        tree: &mut Tree,
    ) -> bool {
        if input.sender == parent && input.tag == TAG_SPAWN_CONTROL {
            if input.payload == b"D" {
                if let Some(actor) = tree.child_address(CHILD_WORKER) {
                    self.stopping = terminate_actor(actor).is_ok();
                }
            } else if let Some((kind, body)) = input.payload.split_first() {
                if let Some((pin, tail)) = body.split_first_chunk() {
                    if let Ok(preferred) = NodeIdentifier::from_wire_bytes(*pin) {
                        let replica = *kind == b'V';
                        let standby = if tail.is_empty() {
                            None
                        } else {
                            tail.try_into()
                                .ok()
                                .and_then(|raw| NodeIdentifier::from_wire_bytes(raw).ok())
                        };
                        if (*kind == b'S' || replica)
                            && (!self.enabled || self.replica == replica)
                            && self.policy.grant(preferred, standby)
                        {
                            self.replica = replica;
                            self.enabled = true;
                            self.publish(tree);
                        }
                    }
                }
            }
            return true;
        }
        if input.sender == child(tree, CHILD_APP) && input.tag == TAG_FORWARD_SPAWN {
            let Some((peer, bytes)) = decode_spawn_envelope(input.payload) else {
                return true;
            };
            let id = input.correlation;
            let result = SpawnRequest::decode(bytes)
                .ok_or(Status::InvalidArgument)
                .and_then(|req| {
                    self.policy.admit(
                        require(monotonic_nanoseconds()),
                        peer,
                        req,
                        tree.child_address(CHILD_WORKER),
                        || tree.start_child(&mut Children, CHILD_WORKER, Restart::Temporary),
                    )
                });
            match result {
                Err(err) => Self::respond(tree, peer, id, Err(err)),
                Ok(_)
                    if self.stopping
                        || (self.replica
                            && !self.lease.renew(require(monotonic_nanoseconds()))) => {}
                Ok(actor) if self.published_by == Some(child(tree, CHILD_REGISTRY)) => {
                    Self::respond(tree, peer, id, Ok(actor));
                }
                Ok(actor) => {
                    if let Err(err) = Self::bind_name(tree, actor, self.worker_name()) {
                        self.stopping = terminate_actor(actor).is_ok();
                        Self::respond(tree, peer, id, Err(err));
                    } else {
                        self.pending = Some((peer, id));
                    }
                }
            }
            return true;
        }
        let Some(actor) = tree.child_address(CHILD_WORKER) else {
            return false;
        };
        if self.replica && input.sender == parent && input.tag == TAG_CLOCK {
            let visible = input.payload == actor.to_packed().to_le_bytes();
            match self
                .lease
                .tick(require(monotonic_nanoseconds()), input.correlation, visible)
            {
                Action::Wait => (),
                Action::Withdraw => {
                    let _ = inbox::tell_actor(
                        child(tree, CHILD_REGISTRY),
                        UNBIND,
                        actor.to_packed(),
                        SERVICE_ECHO.as_str().as_bytes(),
                    );
                }
                Action::Drain => {
                    let _ = inbox::tell_actor(actor, TAG_DRAIN, 0, &[]);
                }
            }
            return true;
        }
        if input.sender == actor
            && input.tag == TAG_DRAINED
            && matches!(self.lease, Lease::Draining)
        {
            self.completed = Some(input.correlation);
            self.stopping = terminate_actor(actor).is_ok();
            return true;
        }
        if let Some(notice) = farewell(input).filter(|n| n.actor == actor) {
            self.lease = Lease::Empty;
            if let Some(count) = self.completed.take() {
                let mut payload = [0u8; 16];
                let (addr_slot, count_slot) = payload.split_at_mut(8);
                addr_slot.copy_from_slice(&actor.to_packed().to_le_bytes());
                count_slot.copy_from_slice(&count.to_le_bytes());
                let _ = inbox::tell_actor(parent, TAG_RETIRED, 0, &payload);
            }
            restart_child(tree, notice);
            self.stopping = false;
            self.published_by = None;
            if let Some((peer, id)) = self.pending.take() {
                Self::respond(tree, peer, id, Err(Status::ActorNotFound));
            }
            return true;
        }
        if input.sender == child(tree, CHILD_REGISTRY)
            && input.tag == BINDING_RESULT
            && input.correlation == actor.to_packed()
        {
            if !matches!(self.lease, Lease::Withdrawing(_) | Lease::Draining) {
                let status = input
                    .payload
                    .try_into()
                    .ok()
                    .map(u64::from_le_bytes)
                    .and_then(|code| Status::try_from(code).ok())
                    .unwrap_or(Status::InvalidArgument);
                let result = if status != Status::Accepted {
                    self.stopping = terminate_actor(actor).is_ok();
                    Err(status)
                } else if self.stopping {
                    Err(Status::ActorNotFound)
                } else {
                    self.published_by = Some(input.sender);
                    Ok(actor)
                };
                if let Some((peer, id)) = self.pending.take() {
                    Self::respond(tree, peer, id, result);
                }
            }
            return true;
        }
        false
    }
}

fn persist_raft_to_mule(mule: LocalAddress, node_id: u8, generation: u64, image: &[u8]) -> bool {
    let Some(write_payload) = mule_raft::encode_persist_request(node_id, image) else {
        return false;
    };
    if inbox::tell_actor(mule, collar_protocol::WRITE, generation, &write_payload).is_err() {
        return false;
    }
    inbox::tell_actor(mule, collar_protocol::COMMIT, generation, &[]).is_ok()
}

/// EL0 root under the Kernel Steward. Supervises Genesis and runs the
/// distribution cluster fabric (SWIM, sparse mesh, encrypted sessions,
/// Gateway, Raft, pressure sampling, and scaling).
fn run_system(parent: LocalAddress, record: &mut [u8]) -> ! {
    let mut tree = supervise(&[CHILD_GENESIS]);
    let mut cluster = Cluster::new();
    loop {
        let message = receive(record);
        if cluster.route(parent, &message) {
            continue;
        }
        if message.sender == parent && message.tag == DISCOVERY_LINK {
            cluster.receive_link(parent, message.correlation, message.payload);
            continue;
        }
        let current = child(&tree, CHILD_GENESIS);
        if let Some(notice) = farewell(&message) {
            check(notice.actor == current);
            restart_child(&mut tree, notice);
            continue;
        }
        if message.sender != current || message.tag != READY || message.payload.len() != 24 {
            continue;
        }
        check(require(inbox::find_actor_by_name(Name::GENESIS.as_str())) == current);
        let mut report = [0u8; 24];
        let (root_slot, services_slot) = report.split_at_mut(8);
        let (services, _) = message.payload.split_at(16);
        let (registry_bytes, _) = services.split_at(8);
        root_slot.copy_from_slice(&current.to_packed().to_le_bytes());
        services_slot.copy_from_slice(services);
        let registry = unpack_address(registry_bytes);
        cluster.ready(current, registry);
        send(parent, STATUS, ONLINE, &report);
    }
}

/// Starts and supervises all local userland services: Registry, Observatory,
/// Mule, Ping, and the remote-capable App actor. Bridges Raft persistence
/// directly to Mule.
fn run_genesis(parent: LocalAddress, record: &mut [u8]) -> ! {
    let mut tree = supervise(&[
        CHILD_REGISTRY,
        CHILD_OBSERVATORY,
        CHILD_APP,
        CHILD_MULE,
        CHILD_PING,
    ]);
    let mut spawns = SpawnSupervisor::default();
    let mut sequence = 1u64;
    let mut raft_station: u8 = 0;

    let bind_core = |tree: &Tree, seq: u64| {
        let registry = child(tree, CHILD_REGISTRY);
        send(
            registry,
            BIND,
            child(tree, CHILD_OBSERVATORY).to_packed(),
            OBSERVATORY_NAME.as_str().as_bytes(),
        );
        send(
            registry,
            BIND,
            child(tree, CHILD_OBSERVATORY).to_packed(),
            SERVICE_PEER_STATS.as_str().as_bytes(),
        );
        send(
            registry,
            BIND,
            child(tree, CHILD_MULE).to_packed(),
            MULE_NAME.as_str().as_bytes(),
        );
        send(registry, LOOKUP, seq, OBSERVATORY_NAME.as_str().as_bytes());
    };
    bind_core(&tree, sequence);

    loop {
        let message = receive(record);
        let registry = child(&tree, CHILD_REGISTRY);
        let observer = child(&tree, CHILD_OBSERVATORY);
        let mule = child(&tree, CHILD_MULE);

        if spawns.handle(&message, parent, &mut tree) {
            continue;
        }
        if let Some(notice) = farewell(&message) {
            restart_child(&mut tree, notice);
            spawns.publish(&tree);
            sequence = sequence.wrapping_add(1);
            bind_core(&tree, sequence);
            continue;
        }
        if message.sender == parent && message.tag == TAG_PLACE_DEFAULT {
            let _ = inbox::tell_actor(
                registry,
                BIND,
                child(&tree, CHILD_APP).to_packed(),
                SERVICE_ECHO.as_str().as_bytes(),
            );
            continue;
        }
        if message.sender == parent && message.tag == TAG_RAFT_PERSIST {
            let generation = message.correlation;
            if persist_raft_to_mule(mule, raft_station, generation, message.payload) {
                let _ = inbox::tell_actor(parent, TAG_RAFT_PERSISTED, generation, &[]);
            }
            continue;
        }
        if message.sender == parent && message.tag == TAG_RAFT_RESTORE {
            if let Ok(id) = u8::try_from(message.correlation) {
                raft_station = id;
            }
            let read_payload = mule_raft::encode_load_request(raft_station);
            let _ = inbox::tell_actor(
                mule,
                collar_protocol::READ,
                message.correlation,
                &read_payload,
            );
            continue;
        }
        if message.sender == mule && message.tag == collar_protocol::DATA {
            if let Some(image) = message
                .payload
                .strip_prefix(&[collar_protocol::STATUS_OKAY])
            {
                let _ = inbox::tell_actor(parent, TAG_RAFT_RESTORED, message.correlation, image);
            }
            continue;
        }
        if message.tag == LOOKUP && message.payload == REGISTRY_NAME.as_str().as_bytes() {
            let _ = inbox::tell_actor(
                message.sender,
                RESOLVED,
                message.correlation,
                &registry.to_packed().to_le_bytes(),
            );
            continue;
        }
        if message.sender == registry && message.tag == BINDING_RESULT {
            if message.correlation == observer.to_packed() {
                check(
                    message.payload == Status::Accepted.number().to_le_bytes()
                        || message.payload == Status::ActorNotFound.number().to_le_bytes(),
                );
            }
            continue;
        }
        // NOTE: `foundation::user_land::PING` collides with `REMOTE_LOOKUP` (both Tag(0x4a41, 13)).
        // Avoid sending raw `protocol::PING` to `SYSTEM_STEWARD`; keep Ping targeted at `GENESIS`.
        if message.tag == protocol::PING && message.sender == child(&tree, CHILD_PING) {
            let _ = inbox::tell_actor(
                message.sender,
                protocol::PONG,
                message.correlation,
                message.payload,
            );
            continue;
        }
        if message.correlation != sequence {
            continue;
        }
        if message.sender == registry && message.tag == RESOLVED {
            if let Some(found) = require(rt_registry::resolved(&message, registry, sequence)) {
                check(found == observer);
                send(observer, SNAPSHOT, sequence, &[]);
            }
        } else if message.sender == observer && message.tag == STATISTICS {
            let Some(snapshot): Option<StatisticsRecord> = observation::decode(message.payload)
            else {
                fail();
            };
            check(snapshot.get(6).is_some_and(|cores| *cores > 0));
            let mut payload = [0u8; 24];
            let (reg_slot, rest) = payload.split_at_mut(8);
            let (obs_slot, app_slot) = rest.split_at_mut(8);
            reg_slot.copy_from_slice(&registry.to_packed().to_le_bytes());
            obs_slot.copy_from_slice(&observer.to_packed().to_le_bytes());
            app_slot.copy_from_slice(&child(&tree, CHILD_APP).to_packed().to_le_bytes());
            send(parent, READY, sequence, &payload);
        }
    }
}

fn run_registry(parent: LocalAddress, own: LocalAddress, record: &mut [u8]) -> ! {
    let mut service = registry::Registry::default();
    loop {
        let request = receive(record);
        if request.tag == TAG_PUBLIC_DIR {
            if inbox::find_actor_by_name(SYSTEM_STEWARD.as_str()) == Ok(request.sender) {
                let mut exports = Exports::default();
                for (name, actor) in service.public_bindings() {
                    check(exports.insert(name, actor).is_some());
                }
                let mut bytes = [0; LIMIT];
                if let Some(snapshot) = exports.encode_bindings(&mut bytes) {
                    let _ = inbox::tell_actor(
                        request.sender,
                        TAG_PUBLIC_DIR,
                        request.correlation,
                        snapshot,
                    );
                }
            }
            continue;
        }
        service.handle(parent, own, &request);
    }
}

fn run_observatory(record: &mut [u8]) -> ! {
    let mut service = observatory::Observatory::start().unwrap_or_else(|| fail());
    loop {
        let message = receive(record);
        check(service.handle(&message).is_some());
    }
}

fn run_app(record: &mut [u8]) -> ! {
    let genesis = require(inbox::find_actor_by_name(Name::GENESIS.as_str()));
    loop {
        let input = receive(record);
        if input.sender == genesis && input.tag == TAG_RETURN_SPAWN {
            if let Some((peer, body)) = decode_spawn_envelope(input.payload) {
                let _ = tell_address(
                    Address::Remote(peer),
                    spawn_wire::RESPONSE,
                    input.correlation,
                    body,
                );
            }
            continue;
        }
        if input.tag != INBOUND {
            continue;
        }
        let Ok(message) = decode_received(&input) else {
            continue;
        };
        if message.tag == TAG_ECHO {
            let _ = tell_address(
                message.sender,
                TAG_REPLY,
                message.correlation,
                message.payload,
            );
        } else if let Address::Remote(peer) = message.sender {
            if message.tag == spawn_wire::REQUEST {
                if let Ok(body) = message.payload.try_into() {
                    let _ = inbox::tell_actor(
                        genesis,
                        TAG_FORWARD_SPAWN,
                        message.correlation,
                        &encode_spawn_envelope(peer, body),
                    );
                }
            }
        }
    }
}

fn run_worker(parent: LocalAddress, record: &mut [u8]) -> ! {
    let mut completed = 0u64;
    loop {
        let input = receive(record);
        if input.sender == parent && input.tag == TAG_DRAIN {
            let _ = inbox::tell_actor(parent, TAG_DRAINED, completed, &[]);
            continue;
        }
        if let Ok(message) = decode_received(&input) {
            if message.tag == TAG_ECHO {
                if tell_address(
                    message.sender,
                    TAG_REPLY,
                    message.correlation,
                    message.payload,
                )
                .is_ok()
                {
                    completed = completed.saturating_add(1);
                }
            } else if message.tag == Tag::new(75, 8) {
                let _ = tell_address(
                    message.sender,
                    Tag::new(75, 9),
                    message.correlation,
                    message.payload,
                );
            }
        }
    }
}

fn run() -> ! {
    let own = require(inbox::current_address());
    let (census, _) = require(read_census(u64::from(own.slot_index())));
    let [_, packed, _, present, parent, ..] = census;
    check(packed == own.to_packed() && present == 1);
    let parent = LocalAddress::from_packed(parent);
    let mut record = [0; MAXIMUM_RECORD_BYTE_COUNT];
    let role = require(inbox::await_matching(
        MessageSelector {
            sender: Some(parent),
            tag: Some(START),
            correlation: None,
        },
        &mut record,
    ))
    .correlation;

    match role {
        SYSTEM => run_system(parent, &mut record),
        protocol::GENESIS => run_genesis(parent, &mut record),
        REGISTRY => run_registry(parent, own, &mut record),
        OBSERVATORY => run_observatory(&mut record),
        MULE => collar::run(fail),
        ROLE_APP => run_app(&mut record),
        ROLE_WORKER => run_worker(parent, &mut record),
        _ => fail(),
    }
}
