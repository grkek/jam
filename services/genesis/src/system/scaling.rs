//! The System Steward makes placement decisions from authenticated directories.
//! Only the receiving Genesis can change the local supervision tree.
use super::{
    LocalAddress, Name, ReceivedMessage, Tag, discovery::SERVICE, inbox, monotonic_nanoseconds,
    protocol, require, send,
};
use distribution::{
    remote::Exports,
    scaling::{Controller, Renewal},
    swim::{Membership, mesh::Mesh},
};
use foundation::{
    address::Address,
    node_identifier::{IdentityScheme, NodeIdentifier},
    remote_spawn as wire,
    system_call_status::SystemCallStatus as Status,
};
use runtime::{lifecycle::request_remote_spawn, routing::decode_received};

pub(super) const CLOCK: Tag = Tag::new(76, 1);
pub(super) const DRAIN: Tag = Tag::new(76, 2);
pub(super) const DRAINED: Tag = Tag::new(76, 3);
pub(super) const RETIRED: Tag = Tag::new(76, 4);

#[derive(Default)]
pub(super) struct Scaling {
    controller: Option<Controller>,
    pending: Option<(Renewal, u64)>,
    host: bool,
    next: u64,
}

impl Scaling {
    pub(super) fn configure(&mut self, bytes: &[u8]) {
        if bytes.starts_with(b"V") {
            self.host = true;
        }
        if let Some(pin) = bytes
            .strip_prefix(b"H")
            .and_then(|bytes| bytes.try_into().ok())
            .and_then(|pin| NodeIdentifier::from_wire_bytes(pin).ok())
        {
            if pin.scheme() == IdentityScheme::Ed25519MlDsa65Sha256 {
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
        if let (Some(controller), Some((request, id)), Ok(message)) =
            (&mut self.controller, self.pending, decode_received(input))
        {
            if message.sender == Address::Remote(request.target)
                && message.tag == wire::RESPONSE
                && message.correlation == id
            {
                self.pending = None;
                let now = require(monotonic_nanoseconds());
                match wire::outcome(message.payload) {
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
        let primary = (0..group.count())
            .filter_map(|index| mesh.provider(group, index, SERVICE.as_str().as_bytes()))
            .find(|p| p.address.node_identifier() == controller.primary());
        let hosts = (0..group.count()).filter_map(|index| mesh.provider(group, index, key));
        if let Some(request) = controller.tick(now, primary.as_ref(), hosts) {
            let id = now | (1 << 63);
            if request_remote_spawn(request.target, wire::Request::echo(request.number), id).is_ok()
            {
                self.pending = Some((request, id));
            }
        }
        mesh.demand(group, key, output)
    }
}
