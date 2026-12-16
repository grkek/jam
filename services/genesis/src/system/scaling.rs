//! The System Steward makes placement decisions from authenticated directories.
//! Only the receiving Genesis can change the local supervision tree.
use super::{
    LocalAddress, Name, ReceivedMessage, Tag, discovery::SERVICE, inbox, monotonic_nanoseconds,
    protocol, require, send,
};
use distribution::{
    remote::Exports,
    scaling::{Controller, REPLICA_LIMIT, Renewal},
    swim::{Membership, mesh::Mesh},
};
use foundation::{
    address::Address,
    node_identifier::{IdentityScheme, NodeIdentifier},
    remote_spawn as wire,
    system_call_status::SystemCallStatus as Status,
};
use runtime::{lifecycle::request_remote_spawn, routing::decode_received};

pub(super) const FAULT: Tag = Tag::new(76, 5);
pub(super) const CLOCK: Tag = Tag::new(76, 1);
pub(super) const DRAIN: Tag = Tag::new(76, 2);
pub(super) const DRAINED: Tag = Tag::new(76, 3);
pub(super) const RETIRED: Tag = Tag::new(76, 4);

#[derive(Default)]
pub(super) struct Scaling {
    controller: Option<Controller>,
    pending: [Option<(Renewal, u64)>; REPLICA_LIMIT],
    host: bool,
    audit: bool,
    next: u64,
}

impl Scaling {
    pub(super) fn configure(&mut self, bytes: &[u8]) {
        if bytes.starts_with(b"V") {
            self.host = true;
        }
        if let Some(pin) = bytes
            .strip_prefix(b"H")
            .or_else(|| bytes.strip_prefix(b"J"))
            .and_then(|bytes| bytes.try_into().ok())
            .and_then(|pin| NodeIdentifier::from_wire_bytes(pin).ok())
        {
            if pin.scheme() == IdentityScheme::Ed25519MlDsa65Sha256 {
                self.audit = bytes.starts_with(b"J");
                self.controller.get_or_insert_with(|| Controller::new(pin));
            }
        }
    }
    pub(super) fn route(&mut self, parent: LocalAddress, input: &ReceivedMessage<'_>) -> bool {
        if input.tag == RETIRED
            && self.host
            && inbox::find_actor_by_name(Name::GENESIS.as_str()) == Ok(input.sender)
        {
            send(parent, protocol::DISCOVERY_LINK, 38, input.payload);
            return true;
        }
        if input.tag != protocol::INBOUND {
            return false;
        }
        if let (Some(controller), Ok(message)) = (&mut self.controller, decode_received(input)) {
            if message.tag != wire::RESPONSE {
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
                if self.audit && message.payload.len() == wire::SIZE {
                    let mut report = [0u8; 33 + wire::SIZE];
                    let (peer, body) = report.split_at_mut(33);
                    peer.copy_from_slice(&request.target.node_identifier().to_wire_bytes());
                    body.copy_from_slice(message.payload);
                    send(parent, protocol::DISCOVERY_LINK, 39, &report);
                }
                let now = require(monotonic_nanoseconds());
                match wire::outcome(message.payload) {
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

    pub(super) fn tick<'a>(
        &mut self,
        now: u64,
        mesh: &mut Mesh,
        group: &mut Membership,
        local: &Exports,
        snapshot: u64,
        output: &'a mut [u8; distribution::remote::LIMIT],
    ) -> Option<(usize, &'a [u8])> {
        if now < self.next {
            return None;
        }
        self.next = now.saturating_add(250_000_000);
        if self.host {
            if let Ok(genesis) = inbox::find_actor_by_name(Name::GENESIS.as_str()) {
                let public = local
                    .lookup(SERVICE.as_str().as_bytes())
                    .map_or(0, LocalAddress::to_packed);
                let _ = inbox::tell_actor(genesis, CLOCK, snapshot, &public.to_le_bytes());
            }
        }
        let controller = self.controller.as_mut()?;
        let key = wire::REPLICATOR.as_str().as_bytes();
        let services = (0..group.count())
            .filter_map(|index| mesh.provider(group, index, SERVICE.as_str().as_bytes()));
        let primary = services
            .clone()
            .find(|p| p.address.node_identifier() == controller.primary());
        let hosts = (0..group.count()).filter_map(|index| mesh.provider(group, index, key));
        let requests = controller.plan(now, primary.as_ref(), services, hosts);
        for (pending, request) in self.pending.iter_mut().zip(requests) {
            let Some(request) = request else {
                continue;
            };
            // Each target is distinct. Match replies by both endpoint and correlation.
            let id = now | (1 << 63);
            if request_remote_spawn(request.target, wire::Request::echo(request.number), id).is_ok()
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
