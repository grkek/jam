//! System Steward owns the signing key. Applications see only routed messages.
use super::{
    ChildId, LocalAddress, Name, ReceivedMessage, StatisticsRecord, Tag, check, inbox,
    monotonic_nanoseconds, observation, receive, require, send,
};
use distribution::{
    Announcement,
    remote::{Exports, LIMIT},
    session::{Handshake, Purpose, Session},
};
use foundation::{
    address::{Address, RemoteAddress},
    user_land::{
        DISCOVERY_LINK, OUTBOUND, REMOTE_LOOKUP, REMOTE_RESOLVED, SNAPSHOT, STATISTICS,
        SYSTEM_STEWARD,
    },
};
use runtime::routing::{decode_received, tell_address, tell_named_actor};

pub(super) const APPLICATION: ChildId = ChildId(5);
const BEGIN: Tag = Tag::new(0x4a42, 1);
const COMPLETE: Tag = Tag::new(0x4a42, 2);
const ECHO: Tag = Tag::new(73, 1);
const REPLY: Tag = Tag::new(73, 2);
const METRICS: Name = Name::from_static("Peer.Statistics");
const EXAMPLE: Name = Name::from_static("Peer.Echo");
const LEASE: u64 = 30_000_000_000;

pub(super) struct Discovery {
    registry: Option<LocalAddress>,
    application: Option<LocalAddress>,
    local: Exports,
    channel: Option<Session>,
    handshake: Option<Handshake>,
    exports: Exports,
    expires: u64,
    gateway: super::gateway::Gateway,
}

fn remote_address(
    node: foundation::node_identifier::NodeIdentifier,
    actor: LocalAddress,
) -> Address {
    Address::Remote(RemoteAddress::new(node, actor))
}

impl Discovery {
    pub(super) fn new() -> Self {
        Self {
            registry: None,
            application: None,
            local: Exports::default(),
            channel: None,
            handshake: None,
            exports: Exports::default(),
            expires: 0,
            gateway: super::gateway::Gateway::new(),
        }
    }
    pub(super) fn ready(&mut self, registry: LocalAddress) {
        self.registry = Some(registry);
    }
    pub(super) fn export(&mut self, observer: LocalAddress, application: LocalAddress) {
        self.local = Exports::default();
        self.application = Some(application);
        check(self.local.insert(METRICS, observer).is_some());
    }
    fn provision(&mut self, parent: LocalAddress, bytes: &[u8]) {
        if self.channel.is_some() || self.handshake.is_some() {
            return;
        }
        let Some(handshake) = Handshake::new(bytes) else {
            return;
        };
        send(parent, DISCOVERY_LINK, 5, &[]);
        let mut frame = [0; LIMIT];
        if let Some(offer) = handshake.start(&mut frame) {
            send(parent, DISCOVERY_LINK, 3, offer);
        }
        self.handshake = Some(handshake);
    }

    fn negotiate(&mut self, parent: LocalAddress, bytes: &[u8]) {
        let Some(handshake) = self.handshake.as_mut() else {
            return;
        };
        let mut frame = [0; LIMIT];
        let Some((size, channel)) = handshake.advance(bytes, &mut frame) else {
            self.handshake = None;
            return;
        };
        if size != 0 {
            send(parent, DISCOVERY_LINK, 3, frame.split_at(size).0);
        }
        if let Some(channel) = channel {
            self.handshake = None;
            let client = channel.own().to_wire_bytes() < channel.peer().to_wire_bytes();
            self.channel = Some(channel);
            if client {
                self.announce(parent);
            } else if let Some(application) = self.application {
                check(self.local.insert(EXAMPLE, application).is_some());
            }
        }
    }

    fn announce(&mut self, parent: LocalAddress) {
        let (Some(registry), Some(channel)) = (self.registry, self.channel.as_mut()) else {
            return;
        };
        let announcement = require(Announcement::new(channel.own(), 1, 1, registry));
        let mut body = [0; 512];
        let mut frame = [0; LIMIT];
        if let Some(packet) = self
            .local
            .encode(announcement, &mut body)
            .and_then(|record| channel.seal(Purpose::Directory, record, &mut frame))
        {
            send(parent, DISCOVERY_LINK, 1, packet);
        }
    }

    pub(super) fn receive(&mut self, parent: LocalAddress, bytes: &[u8]) {
        if self.expires != 0 {
            return;
        }
        let Some(channel) = self.channel.as_mut() else {
            return;
        };
        let mut clear = [0; LIMIT];
        let Some((announcement, exports)) = channel
            .open(Purpose::Directory, bytes, &mut clear)
            .and_then(|body| Exports::decode(body, channel.peer()))
        else {
            return;
        };
        self.exports = exports;
        self.expires = require(monotonic_nanoseconds()).saturating_add(LEASE);
        let endpoint = remote_address(channel.peer(), announcement.registry());
        send(parent, DISCOVERY_LINK, 2, &endpoint.to_wire_bytes());
        if channel.own().to_wire_bytes() < channel.peer().to_wire_bytes() {
            if let Some(application) = self.application {
                send(application, BEGIN, 0, &[]);
            }
        } else {
            self.announce(parent);
        }
    }
    pub(super) fn route(&mut self, parent: LocalAddress, input: &ReceivedMessage<'_>) -> bool {
        if input.tag == COMPLETE
            && Some(input.sender) == self.application
            && input.payload.len() == 88
        {
            let mut proof = [0; 96];
            let (sender, record) = proof.split_at_mut(8);
            sender.copy_from_slice(&input.sender.to_packed().to_le_bytes());
            record.copy_from_slice(input.payload);
            send(parent, DISCOVERY_LINK, 4, &proof);
            return true;
        }
        let active = require(monotonic_nanoseconds()) < self.expires;
        if input.tag == REMOTE_LOOKUP {
            let answer = self
                .channel
                .as_ref()
                .filter(|_| active)
                .and_then(|channel| {
                    Some(
                        remote_address(channel.peer(), self.exports.lookup(input.payload)?)
                            .to_wire_bytes(),
                    )
                });
            let _ = inbox::tell_actor(
                input.sender,
                REMOTE_RESOLVED,
                input.correlation,
                answer.as_ref().map_or(&[], |bytes| bytes.as_slice()),
            );
            return true;
        }
        if input.tag == OUTBOUND {
            if active {
                if let Some(channel) = &mut self.channel {
                    self.gateway.transmit(&self.local, input, |peer, body| {
                        if peer != channel.peer() {
                            return None;
                        }
                        let mut frame = [0; LIMIT];
                        inbox::tell_actor(
                            parent,
                            DISCOVERY_LINK,
                            3,
                            channel.seal(Purpose::Message, body, &mut frame)?,
                        )
                        .ok()
                    });
                }
            }
            return true;
        }
        if input.sender == parent && input.tag == DISCOVERY_LINK && input.correlation == 5 {
            self.provision(parent, input.payload);
            return true;
        }
        if input.sender == parent && input.tag == DISCOVERY_LINK && input.correlation == 3 {
            if self.handshake.is_some() {
                self.negotiate(parent, input.payload);
            } else if active {
                if let Some(channel) = &mut self.channel {
                    let mut clear = [0; LIMIT];
                    if let Some(body) = channel.open(Purpose::Message, input.payload, &mut clear) {
                        self.gateway.deliver(&self.local, channel.peer(), body);
                    }
                }
            }
            return true;
        }
        false
    }
}

/// An ordinary supervised actor on both guests. Only the elected client runs
/// the proof. The other actor answers binary requests using the reply address.
pub(super) fn application(record: &mut [u8]) -> ! {
    let gateway = require(inbox::find_actor_by_name(SYSTEM_STEWARD.as_str()));
    loop {
        let input = receive(record);
        if input.sender == gateway && input.tag == BEGIN {
            exercise(gateway, record);
            continue;
        }
        let Ok(message) = decode_received(&input) else {
            continue;
        };
        if message.tag == ECHO {
            let _ = tell_address(message.sender, REPLY, message.correlation, message.payload);
        }
    }
}

fn exercise(gateway: LocalAddress, record: &mut [u8]) {
    const TIMEOUT: u64 = 5_000_000_000;
    let local = require(tell_named_actor(
        Name::from_static("Local.Host.Observatory"),
        SNAPSHOT,
        1,
        &[],
        TIMEOUT,
    ));
    check(local.is_local());
    let reply = require(decode_received(&receive(record)));
    let snapshot: Option<StatisticsRecord> = observation::decode(reply.payload);
    check(
        reply.sender == local
            && reply.tag == STATISTICS
            && reply.correlation == 1
            && snapshot.is_some_and(|s| s.get(6) == Some(&8)),
    );
    check(
        runtime::routing::resolve(Name::from_static("Missing.Service"), TIMEOUT)
            == Err(foundation::system_call_status::SystemCallStatus::ActorNotFound),
    );
    let bytes = [0xa5; foundation::user_land::REMOTE_PAYLOAD_LIMIT];
    let echo = require(tell_named_actor(EXAMPLE, ECHO, 2, &bytes, TIMEOUT));
    let reply = require(decode_received(&receive(record)));
    check(
        !echo.is_local()
            && reply.sender == echo
            && reply.tag == REPLY
            && reply.correlation == 2
            && reply.payload == bytes,
    );
    let target = require(tell_named_actor(METRICS, SNAPSHOT, 3, &[], TIMEOUT));
    let reply = require(decode_received(&receive(record)));
    let snapshot: Option<StatisticsRecord> = observation::decode(reply.payload);
    check(
        !target.is_local()
            && reply.sender == target
            && reply.tag == STATISTICS
            && reply.correlation == 3
            && snapshot.is_some_and(|s| s.get(6) == Some(&4)),
    );
    let mut proof = [0; 88];
    let (id, body) = proof.split_at_mut(8);
    id.copy_from_slice(&reply.correlation.to_le_bytes());
    body.copy_from_slice(reply.payload);
    send(gateway, COMPLETE, 0, &proof);
}
