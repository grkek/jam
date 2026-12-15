//! EL0 membership and named application traffic share one encrypted channel per peer.
use super::{
    ChildId, LocalAddress, Name, ReceivedMessage, Tag, gateway::Gateway, inbox,
    monotonic_nanoseconds, receive, require, send,
};
use distribution::{
    remote::{Exports, LIMIT},
    swim::{COUNT, Incoming, Membership, State, mesh::Mesh},
};
use foundation::{
    address::Address,
    system_call_status::SystemCallStatus,
    userland::{DISCOVERY_LINK, OUTBOUND, REMOTE_LOOKUP, REMOTE_RESOLVED, SYSTEM_STEWARD},
};
use runtime::routing::{decode_received, tell_address, tell_named_actor};

pub(super) const APPLICATION: ChildId = ChildId(5);
const TRY: Tag = Tag::new(74, 1);
const ECHO: Tag = Tag::new(74, 2);
const REPLY: Tag = Tag::new(74, 3);
const RESULT: Tag = Tag::new(74, 4);
const SERVICE: Name = Name::from_static("Peer.Echo");

pub(super) struct Discovery {
    registry: Option<LocalAddress>,
    application: Option<LocalAddress>,
    observer: Option<LocalAddress>,
    local: Exports,
    gateway: Gateway,
    membership: Option<Membership>,
    mesh: Option<Mesh>,
    entropy: Option<[u8; 32]>,
    active: bool,
    previous: [(State, u64); COUNT],
    indirect: u64,
    next_call: u64,
    next_report: u64,
}

fn transmit(parent: LocalAddress, station: usize, frame: &[u8]) -> Option<()> {
    inbox::tell_actor(
        parent,
        DISCOVERY_LINK,
        11 + u64::try_from(station).ok()?,
        frame,
    )
    .ok()
}

fn encrypted(
    parent: LocalAddress,
    membership: &mut Membership,
    to: usize,
    packet: &[u8],
) -> Option<()> {
    let receipt = membership.take_receipt()?;
    transmit(parent, to, packet)?;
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
            observer: None,
            local: Exports::default(),
            gateway: Gateway::new(),
            membership: None,
            mesh: None,
            entropy: None,
            active: false,
            previous: [(State::Unknown, 0); COUNT],
            indirect: 0,
            next_call: 0,
            next_report: 0,
        }
    }
    pub(super) fn export(&mut self, observer: LocalAddress, application: LocalAddress) {
        self.application = Some(application);
        self.observer = Some(observer);
    }
    pub(super) fn ready(&mut self, registry: LocalAddress) {
        self.registry = Some(registry);
        self.publish();
    }
    fn publish(&mut self) {
        let (Some(membership), Some(registry), Some(observer), Some(application)) = (
            &mut self.membership,
            self.registry,
            self.observer,
            self.application,
        ) else {
            return;
        };
        self.local = Exports::default();
        let _ = self
            .local
            .insert(Name::from_static("Peer.Statistics"), observer);
        if membership.station() == 1 {
            let _ = self.local.insert(SERVICE, application);
        }
        membership.publish(registry, self.local);
    }
    pub(super) fn route(&mut self, parent: LocalAddress, input: &ReceivedMessage<'_>) -> bool {
        if input.tag == REMOTE_LOOKUP {
            let address = self
                .membership
                .as_ref()
                .and_then(|m| m.resolve(input.payload))
                .map(|a| Address::Remote(a).to_wire_bytes());
            let _ = inbox::tell_actor(
                input.sender,
                REMOTE_RESOLVED,
                input.correlation,
                address.as_ref().map_or(&[], |a| a.as_slice()),
            );
            return true;
        }
        if input.tag == OUTBOUND {
            if let Some(membership) = self.membership.as_mut() {
                self.gateway.transmit(&self.local, input, |peer, body| {
                    let mut output = [0; LIMIT];
                    let (station, frame) = membership.send(peer, body, &mut output)?;
                    encrypted(parent, membership, station, frame)
                });
            }
            return true;
        }
        if input.tag == RESULT && Some(input.sender) == self.application && input.payload.len() == 1
        {
            let mut report = [0; 9];
            let (id, outcome) = report.split_at_mut(8);
            id.copy_from_slice(&input.correlation.to_le_bytes());
            outcome.copy_from_slice(input.payload);
            send(parent, DISCOVERY_LINK, 8, &report);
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
            20 => membership.leave(),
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
            7 => {
                if let Some((to, packet)) = mesh.tick(now, &mut output) {
                    transmit(parent, to, packet);
                    return;
                }
                if !self.active {
                    return;
                }
                if now >= self.next_report {
                    self.next_report = now.saturating_add(1_000_000_000);
                    report_statistics(parent, membership);
                }
                if let Some((to, frame)) = membership.tick(now, &mut output) {
                    let _ = encrypted(parent, membership, to, frame);
                }
                if membership.station() == 0 && now >= self.next_call {
                    self.next_call = now.saturating_add(700_000_000);
                    if let Some(application) = self.application {
                        send(application, TRY, now, &[]);
                    }
                }
            }
            11..=16 => {
                let from = require(usize::try_from(event - 11));
                if bytes.starts_with(b"JAM-HS") {
                    if let Some((reply, complete)) =
                        mesh.receive(membership, from, bytes, now, &mut output)
                    {
                        if !reply.is_empty() {
                            transmit(parent, from, reply);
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
                        let _ = encrypted(parent, membership, to, frame);
                    }
                    Some(Incoming::Application(peer, body)) => {
                        self.gateway.deliver(&self.local, peer, body);
                    }
                    None => (),
                }
            }
            _ => return,
        }
        self.report_view(parent);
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
