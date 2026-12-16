//! Local supervision for a single explicitly granted catalog worker.
//! Only the application can relay requests. Control stays on the parent link.
use super::{
    BIND, ChildId, Children, LocalAddress, REGISTRY, ReceivedMessage, Restart, Tag, Tree, child,
    discovery::APPLICATION, farewell, inbox, protocol, restart, terminate_actor,
};
use super::{Name, discovery, monotonic_nanoseconds, require, scaling};
use distribution::{
    admission::Authority,
    scaling::{Action, Lease},
};
use foundation::{
    address::{ADDRESS_WIRE_BYTE_COUNT, Address, RemoteAddress},
    node_identifier::NodeIdentifier,
    remote_spawn::{self as wire, Request},
    system_call_status::SystemCallStatus as Status,
};
use runtime::{
    lifecycle::request_remote_spawn,
    routing::{decode_received, resolve, tell_address, tell_named_actor},
};

pub(super) const CHILD: ChildId = ChildId(6);
pub(super) const CONTROL: Tag = Tag::new(75, 3);
pub(super) const TRIAL: Tag = Tag::new(75, 4);
pub(super) const REPORT: Tag = Tag::new(75, 5);
const FORWARD: Tag = Tag::new(75, 6);
const RETURN: Tag = Tag::new(75, 7);
const WORK: Tag = Tag::new(75, 8);
const ANSWER: Tag = Tag::new(75, 9);
const SIZE: usize = ADDRESS_WIRE_BYTE_COUNT + wire::SIZE;

fn envelope(peer: RemoteAddress, body: [u8; wire::SIZE]) -> [u8; SIZE] {
    let mut bytes = [0; SIZE];
    let (address, payload) = bytes.split_at_mut(ADDRESS_WIRE_BYTE_COUNT);
    address.copy_from_slice(&Address::Remote(peer).to_wire_bytes());
    payload.copy_from_slice(&body);
    bytes
}

fn split(bytes: &[u8]) -> Option<(RemoteAddress, &[u8])> {
    if bytes.len() != SIZE {
        return None;
    }
    let (address, payload) = bytes.split_at_checked(ADDRESS_WIRE_BYTE_COUNT)?;
    let Address::Remote(peer) = Address::from_wire_bytes(address).ok()? else {
        return None;
    };
    Some((peer, payload))
}

#[derive(Default)]
pub(super) struct Supervisor {
    policy: Authority,
    enabled: bool,
    replica: bool,
    lease: Lease,
    completed: Option<u64>,
    pending: Option<(RemoteAddress, u64)>,
    stopping: bool,
    published_by: Option<LocalAddress>,
}

fn bind(tree: &Tree, actor: LocalAddress, name: foundation::name::Name) -> Result<(), Status> {
    inbox::tell_actor(
        child(tree, REGISTRY),
        BIND,
        actor.to_packed(),
        name.as_str().as_bytes(),
    )
    .map_err(|e| e.status)
}

fn respond(tree: &Tree, peer: RemoteAddress, id: u64, result: Result<LocalAddress, Status>) {
    let _ = inbox::tell_actor(
        child(tree, APPLICATION),
        RETURN,
        id,
        &envelope(peer, wire::response(result)),
    );
}

fn grant(bytes: &[u8]) -> Option<(bool, NodeIdentifier, Option<NodeIdentifier>)> {
    let (kind, body) = bytes.split_first()?;
    let (pin, tail) = body.split_first_chunk()?;
    let preferred = NodeIdentifier::from_wire_bytes(*pin).ok()?;
    match (*kind, tail) {
        (b'S', []) => Some((false, preferred, None)),
        (b'V', []) => Some((true, preferred, None)),
        (b'V', other) => Some((
            true,
            preferred,
            Some(NodeIdentifier::from_wire_bytes(other.try_into().ok()?).ok()?),
        )),
        _ => None,
    }
}

impl Supervisor {
    fn worker_name(&self) -> Name {
        if self.replica {
            discovery::SERVICE
        } else {
            wire::WORKER
        }
    }
    fn maintain(&mut self, tree: &Tree, actor: LocalAddress, input: &ReceivedMessage<'_>) {
        let visible = input.payload == actor.to_packed().to_le_bytes();
        match self
            .lease
            .tick(require(monotonic_nanoseconds()), input.correlation, visible)
        {
            Action::Wait => (),
            Action::Withdraw => {
                let _ = inbox::tell_actor(
                    child(tree, REGISTRY),
                    protocol::UNBIND,
                    actor.to_packed(),
                    discovery::SERVICE.as_str().as_bytes(),
                );
            }
            Action::Drain => {
                let _ = inbox::tell_actor(actor, scaling::DRAIN, 0, &[]);
            }
        }
    }
    fn retired(&mut self, parent: LocalAddress, actor: LocalAddress) {
        self.lease = Lease::Empty;
        if let Some(count) = self.completed.take() {
            let mut bytes = [0; 16];
            let (address, calls) = bytes.split_at_mut(8);
            address.copy_from_slice(&actor.to_packed().to_le_bytes());
            calls.copy_from_slice(&count.to_le_bytes());
            let _ = inbox::tell_actor(parent, scaling::RETIRED, 0, &bytes);
        }
    }

    pub(super) fn publish(&self, tree: &Tree) {
        if self.enabled {
            let _ = bind(
                tree,
                child(tree, APPLICATION),
                if self.replica {
                    wire::REPLICATOR
                } else {
                    wire::SERVICE
                },
            );
            if let Some(actor) = tree.child_address(CHILD).filter(|_| {
                !self.stopping && (!self.replica || matches!(self.lease, Lease::Serving(_)))
            }) {
                let _ = bind(tree, actor, self.worker_name());
            }
        }
    }

    fn stop(&mut self, actor: LocalAddress) {
        self.stopping = terminate_actor(actor).is_ok();
    }

    fn control(&mut self, tree: &Tree, bytes: &[u8]) {
        if bytes == b"D" {
            if let Some(actor) = tree.child_address(CHILD) {
                self.stop(actor);
            }
        } else if bytes == b"F" && self.replica {
            if let Some(actor) = tree.child_address(CHILD) {
                let _ = inbox::tell_actor(actor, scaling::FAULT, 0, &[]);
            }
        } else if let Some((replica, preferred, standby)) = grant(bytes) {
            if (!self.enabled || self.replica == replica) && self.policy.grant(preferred, standby) {
                self.replica = replica;
                self.enabled = true;
                self.publish(tree);
            }
        }
    }

    fn request(&mut self, tree: &mut Tree, input: &ReceivedMessage<'_>) {
        let Some((peer, bytes)) = split(input.payload) else {
            return;
        };
        let id = input.correlation;
        let result = Request::decode(bytes)
            .ok_or(Status::InvalidArgument)
            .and_then(|request| {
                self.policy.admit(
                    require(monotonic_nanoseconds()),
                    peer,
                    request,
                    tree.child_address(CHILD),
                    || tree.start_child(&mut Children, CHILD, Restart::Temporary),
                )
            });
        match result {
            Err(error) => respond(tree, peer, id, Err(error)),
            Ok(_)
                if self.stopping
                    || (self.replica && !self.lease.renew(require(monotonic_nanoseconds()))) => {} // Retry once the watched farewell arrives.
            Ok(actor) if self.published_by == Some(child(tree, REGISTRY)) => {
                respond(tree, peer, id, Ok(actor));
            }
            Ok(actor) => {
                // Wait for Registry's watch and binding before returning the address.
                if let Err(error) = bind(tree, actor, self.worker_name()) {
                    self.stop(actor);
                    respond(tree, peer, id, Err(error));
                } else {
                    self.pending = Some((peer, id));
                }
            }
        }
    }

    pub(super) fn handle(
        &mut self,
        input: &ReceivedMessage<'_>,
        parent: LocalAddress,
        tree: &mut Tree,
    ) -> bool {
        if input.sender == parent && input.tag == CONTROL {
            self.control(tree, input.payload);
            return true;
        }
        if input.sender == child(tree, APPLICATION) && input.tag == FORWARD {
            self.request(tree, input);
            return true;
        }
        let Some(actor) = tree.child_address(CHILD) else {
            return false;
        };
        if self.replica && input.sender == parent && input.tag == scaling::CLOCK {
            self.maintain(tree, actor, input);
            return true;
        }
        if input.sender == actor
            && input.tag == scaling::DRAINED
            && matches!(self.lease, Lease::Draining)
        {
            self.completed = Some(input.correlation);
            self.stop(actor);
            return true;
        }
        if let Some(notice) = farewell(input).filter(|n| n.actor == actor) {
            self.retired(parent, actor);
            restart(tree, notice);
            self.stopping = false;
            self.published_by = None;
            if let Some((peer, id)) = self.pending.take() {
                respond(tree, peer, id, Err(Status::ActorNotFound));
            }
            return true;
        }
        if input.sender != child(tree, REGISTRY)
            || input.tag != protocol::BINDING_RESULT
            || input.correlation != actor.to_packed()
        {
            return false;
        }
        if matches!(self.lease, Lease::Withdrawing(_) | Lease::Draining) {
            return true;
        }
        let status = input
            .payload
            .try_into()
            .ok()
            .map(u64::from_le_bytes)
            .and_then(|code| Status::try_from(code).ok())
            .unwrap_or(Status::InvalidArgument);
        let result = if status != Status::Accepted {
            self.stop(actor);
            Err(status)
        } else if self.stopping {
            Err(Status::ActorNotFound)
        } else {
            self.published_by = Some(input.sender);
            Ok(actor)
        };
        if let Some((peer, id)) = self.pending.take() {
            respond(tree, peer, id, result);
        }
        true
    }
}

pub(super) fn worker(parent: LocalAddress, record: &mut [u8]) -> ! {
    let mut completed = 0u64;
    let gateway = require(inbox::find_actor_by_name(protocol::SYSTEM_STEWARD.as_str()));
    let mut workload = discovery::Workload::default();
    loop {
        let input = workload.receive(gateway, record);
        if workload.handle(gateway, &input) {
            continue;
        }
        if input.sender == parent && input.tag == scaling::FAULT {
            super::fail();
        }
        if input.sender == parent && input.tag == scaling::DRAIN {
            let _ = inbox::tell_actor(parent, scaling::DRAINED, completed, &[]);
            continue;
        }
        if let Ok(message) = decode_received(&input) {
            if message.tag == discovery::ECHO {
                if tell_address(
                    message.sender,
                    discovery::REPLY,
                    message.correlation,
                    message.payload,
                )
                .is_ok()
                {
                    completed = completed.saturating_add(1);
                }
            } else if matches!(message.sender, Address::Remote(_))
                && message.tag == WORK
                && message.payload == message.correlation.to_le_bytes()
            {
                let _ = tell_address(message.sender, ANSWER, message.correlation, message.payload);
            }
        }
    }
}

/// The demonstration caller holds one outstanding correlation at a time.
#[derive(Default)]
pub(super) struct Client {
    pending: Option<(u8, RemoteAddress, u64)>,
    worker: Option<RemoteAddress>,
}

impl Client {
    fn attempt(&self, stage: u8, id: u64) -> Option<(u8, RemoteAddress, u64)> {
        let timeout = 2_000_000_000;
        if matches!(stage, 7 | 10) {
            let worker = self.worker?;
            let target =
                tell_named_actor(wire::WORKER, WORK, id, &id.to_le_bytes(), timeout).ok()?;
            return (target == Address::Remote(worker)).then_some((stage, worker, id));
        }
        let Address::Remote(target) = resolve(wire::SERVICE, timeout).ok()? else {
            return None;
        };
        let mut request = Request::echo(if matches!(stage, 6 | 9 | 11) { 2 } else { 1 });
        match stage {
            2 => request.image = u32::MAX,
            3 => request.pages += 1,
            _ => (),
        }
        request_remote_spawn(target, request, id).ok()?;
        Some((stage, target, id))
    }

    pub(super) fn handle(
        &mut self,
        gateway: LocalAddress,
        genesis: LocalAddress,
        input: &ReceivedMessage<'_>,
    ) -> bool {
        let id = input.correlation;
        if input.sender == gateway && input.tag == TRIAL {
            if let [stage] = input.payload {
                self.pending = self.attempt(*stage, id);
            }
            return true;
        }
        if input.sender == genesis && input.tag == RETURN {
            if let Some((peer, body)) = split(input.payload) {
                let _ = tell_address(Address::Remote(peer), wire::RESPONSE, id, body);
            }
            return true;
        }
        if input.tag != protocol::INBOUND {
            return false;
        }
        let Ok(message) = decode_received(input) else {
            return true;
        };
        let Address::Remote(peer) = message.sender else {
            return true;
        };
        if message.tag == wire::REQUEST {
            if let Ok(body) = message.payload.try_into() {
                let _ = inbox::tell_actor(genesis, FORWARD, id, &envelope(peer, body));
            }
            return true;
        }
        let Some((stage, target, correlation)) = self.pending else {
            return false;
        };
        if target != peer || correlation != id {
            return false;
        }
        let result = if matches!(stage, 7 | 10) {
            if message.tag != ANSWER || message.payload != id.to_le_bytes() {
                return false;
            }
            Ok(peer.local_address())
        } else {
            if message.tag != wire::RESPONSE {
                return false;
            }
            let Some(result) = wire::outcome(message.payload) else {
                return true;
            };
            if let Ok(actor) = result {
                self.worker = Some(RemoteAddress::new(peer.node_identifier(), actor));
            }
            result
        };
        self.pending = None;
        let mut report = [stage; SIZE + 1];
        report
            .split_at_mut(1)
            .1
            .copy_from_slice(&envelope(peer, wire::response(result)));
        let _ = inbox::tell_actor(gateway, REPORT, id, &report);
        true
    }
}
