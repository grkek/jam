//! Permanent EL0 supervisors. The parent installs a watch before releasing
//! a worker from its bootstrap receive. Children cascade when the parent ends.
#[cfg(feature = "swim")]
mod consensus;
#[cfg(all(feature = "discovery", not(any(feature = "remote", feature = "swim"))))]
mod discovery;
#[cfg(feature = "swim")]
#[path = "system/swim.rs"]
mod discovery;
#[cfg(feature = "remote")]
#[path = "system/remote.rs"]
mod discovery;
#[cfg(any(feature = "remote", feature = "swim"))]
mod gateway;
#[cfg(feature = "swim")]
mod pressure;
#[cfg(feature = "swim")]
mod scaling;
#[cfg(feature = "swim")]
mod spawning;
extern crate alloc;
use super::fail;
use foundation::{
    address::LocalAddress,
    farewell::{FAREWELL_TAG, FarewellNotice, KERNEL_ADDRESS},
    messaging::MAXIMUM_RECORD_BYTE_COUNT,
    name::Name,
    observation::{self, StatisticsRecord},
    system_call_status::SystemCallStatus,
    tag::Tag,
    user_land::{
        self as protocol, BIND, LOOKUP, OBSERVATORY_NAME, READY, RESOLVED, SNAPSHOT, START,
        STATISTICS, STATUS,
    },
};
use runtime::{
    execution::monotonic_nanoseconds,
    inbox::{self, MessageSelector, ReceivedMessage},
    lifecycle::{self, SpawnOptions, spawn_actor, terminate_actor, watch_actor},
    observation::read_census,
};
use strand::steward::{
    ChildId, ExitKind, Outcome, Restart, RestartPolicy, Spawner, Steward, Strategy,
};

const GENESIS: ChildId = ChildId(2);
const REGISTRY: ChildId = ChildId(3);
const OBSERVATORY: ChildId = ChildId(4);
const MULE: ChildId = ChildId(7);
const PING: ChildId = ChildId(8);

fn require<T, E>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|_| fail())
}
fn check(ok: bool) {
    if !ok {
        fail()
    }
}
fn send(to: LocalAddress, tag: Tag, correlation: u64, payload: &[u8]) {
    require(inbox::tell_actor(to, tag, correlation, payload));
}

fn smoke_test_mule(mule: LocalAddress, record: &mut [u8]) {
    use mule_service::protocol;

    let name = b"boot.txt";
    let content = b"Mule is alive in EL0! ".repeat(8);
    let mut write_payload = alloc::vec::Vec::with_capacity(1 + name.len() + content.len());
    write_payload.push(u8::try_from(name.len()).unwrap_or_else(|_| fail()));
    write_payload.extend_from_slice(name);
    write_payload.extend_from_slice(&content);

    // 1. Write (verifies compression shrank the payload).
    send(mule, protocol::WRITE, 1, &write_payload);
    let write_reply = require(inbox::await_matching(
        MessageSelector {
            sender: Some(mule),
            tag: Some(protocol::RESULT),
            correlation: Some(1),
        },
        record,
    ));
    check(write_reply.payload.first() == Some(&protocol::STATUS_OK));
    let logical = u32::from_le_bytes(require(
        write_reply.payload.get(1..5).unwrap_or(&[]).try_into(),
    ));
    let stored = u32::from_le_bytes(require(
        write_reply.payload.get(5..9).unwrap_or(&[]).try_into(),
    ));
    check(stored < logical);

    // 2. Commit (verifies superblock flip from generation 1 -> 2).
    send(mule, protocol::COMMIT, 2, &[]);
    let commit_reply = require(inbox::await_matching(
        MessageSelector {
            sender: Some(mule),
            tag: Some(protocol::RESULT),
            correlation: Some(2),
        },
        record,
    ));
    check(commit_reply.payload.first() == Some(&protocol::STATUS_OK));
    let generation = u64::from_le_bytes(require(
        commit_reply.payload.get(1..9).unwrap_or(&[]).try_into(),
    ));
    check(generation >= 2);

    // 3. Read back and verify exact bytes.
    send(mule, protocol::READ, 3, name);
    let read_reply = require(inbox::await_matching(
        MessageSelector {
            sender: Some(mule),
            tag: Some(protocol::DATA),
            correlation: Some(3),
        },
        record,
    ));
    check(read_reply.payload.first() == Some(&protocol::STATUS_OK));
    check(read_reply.payload.get(1..) == Some(content.as_slice()));

    // 4. Scrub (verifies healthy extents and zero bit-rot).
    send(mule, protocol::SCRUB, 4, &[]);
    let scrub_reply = require(inbox::await_matching(
        MessageSelector {
            sender: Some(mule),
            tag: Some(protocol::SCRUB_RESULT),
            correlation: Some(4),
        },
        record,
    ));
    check(scrub_reply.payload.first() == Some(&protocol::STATUS_OK));
    let healthy = u32::from_le_bytes(require(
        scrub_reply.payload.get(1..5).unwrap_or(&[]).try_into(),
    ));
    let corrupt = u32::from_le_bytes(require(
        scrub_reply.payload.get(5..9).unwrap_or(&[]).try_into(),
    ));
    check(healthy >= 1 && corrupt == 0);
}

struct Children;
impl Spawner for Children {
    type Address = LocalAddress;
    type Error = SystemCallStatus;
    fn spawn(&mut self, id: ChildId) -> Result<LocalAddress, SystemCallStatus> {
        let options = SpawnOptions::default();
        #[cfg(feature = "swim")]
        let options = if id == spawning::CHILD {
            SpawnOptions {
                memory_pages: u64::from(foundation::remote_spawn::WORKER_PAGES),
                ..options
            }
        } else {
            options
        };
        let program = match id {
            PING => lifecycle::PING,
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
        period: 10_000_000_000,
    });
    for &id in children {
        require(tree.start_child(&mut Children, id, Restart::Permanent));
    }
    tree
}
fn child(tree: &Tree, id: ChildId) -> LocalAddress {
    tree.child_address(id).unwrap_or_else(|| fail())
}

fn farewell(message: &ReceivedMessage<'_>) -> Option<FarewellNotice> {
    if message.tag != FAREWELL_TAG || message.sender != KERNEL_ADDRESS {
        return None;
    }
    FarewellNotice::from_wire_bytes(message.payload).ok()
}
fn restart(tree: &mut Tree, notice: FarewellNotice) {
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

fn receive(record: &mut [u8]) -> ReceivedMessage<'_> {
    require(inbox::await_matching(MessageSelector::default(), record))
}

#[cfg(any(feature = "recovery", feature = "discovery"))]
fn address(bytes: &[u8]) -> LocalAddress {
    LocalAddress::from_packed(u64::from_le_bytes(require(bytes.try_into())))
}

fn system(parent: LocalAddress, record: &mut [u8]) -> ! {
    let mut tree = supervise(&[GENESIS]);
    #[cfg(feature = "discovery")]
    let mut discovery = discovery::Discovery::new();
    #[cfg(feature = "recovery")]
    let mut drill = Drill::Initial;
    loop {
        let message = receive(record);
        #[cfg(any(feature = "remote", feature = "swim"))]
        if discovery.route(parent, &message) {
            continue;
        }
        #[cfg(feature = "discovery")]
        if message.sender == parent && message.tag == protocol::DISCOVERY_LINK {
            #[cfg(feature = "swim")]
            discovery.receive(parent, message.correlation, message.payload);
            #[cfg(not(feature = "swim"))]
            discovery.receive(parent, message.payload);
            continue;
        }
        let current = child(&tree, GENESIS);
        if let Some(notice) = farewell(&message) {
            check(notice.actor == current);
            #[cfg(feature = "recovery")]
            check(
                matches!(drill, Drill::Rebuilding(_))
                    && notice.cause == foundation::cause::Cause::Faulted,
            );
            restart(&mut tree, notice);
            continue;
        }
        if message.sender != current
            || message.tag != READY
            || message.payload.len()
                != if cfg!(any(feature = "remote", feature = "swim")) {
                    24
                } else {
                    16
                }
        {
            continue;
        }
        check(require(inbox::find_actor_by_name(Name::GENESIS.as_str())) == current);
        let mut report = [0u8; 24];
        let (root, services) = report.split_at_mut(8);
        root.copy_from_slice(&current.to_packed().to_le_bytes());
        services.copy_from_slice(message.payload.split_at(16).0);
        #[cfg(any(feature = "remote", feature = "swim"))]
        discovery.export(
            address(services.split_at(8).1),
            address(message.payload.split_at(16).1),
        );
        #[cfg(feature = "discovery")]
        discovery.ready(address(services.split_at(8).0));
        #[cfg(not(feature = "recovery"))]
        send(parent, STATUS, protocol::ONLINE, &report);
        #[cfg(feature = "recovery")]
        {
            let (left, right) = message.payload.split_at(8);
            let pair = (address(left), address(right));
            verify_directory(record, current, pair);
            match drill {
                Drill::Initial => {
                    send(parent, STATUS, protocol::ONLINE, &report);
                    drill = Drill::Repairing(pair);
                    send(current, protocol::CRASH, protocol::OBSERVATORY, &[]);
                }
                Drill::Repairing((registry, old)) => {
                    check(pair.0 == registry && pair.1 != old);
                    send(parent, STATUS, protocol::REPAIRED, &report);
                    drill = Drill::Rebuilding([current, registry, pair.1, old]);
                    send(current, protocol::CRASH, protocol::GENESIS, &[]);
                }
                Drill::Rebuilding(old) => {
                    wait_for_reclamation(old);
                    send(parent, STATUS, protocol::REBUILT, &report);
                    drill = Drill::Done;
                }
                Drill::Done => fail(),
            }
        }
    }
}

#[cfg(feature = "recovery")]
#[derive(Clone, Copy)]
enum Drill {
    Initial,
    Repairing((LocalAddress, LocalAddress)),
    Rebuilding([LocalAddress; 4]),
    Done,
}

/// A farewell may arrive while the old subtree is still being torn down.
#[cfg(feature = "recovery")]
fn wait_for_reclamation(previous: [LocalAddress; 4]) {
    let start = require(monotonic_nanoseconds());
    for actor in previous {
        loop {
            let ([_, packed, state, ..], _) = require(read_census(u64::from(actor.slot_index())));
            if packed != actor.to_packed() || state == observation::State::Free as u64 {
                break;
            }
            check(require(monotonic_nanoseconds()).saturating_sub(start) < 3_000_000_000);
            require(runtime::execution::yield_execution());
        }
    }
}

#[cfg(feature = "recovery")]
const ALIAS: Name = Name::from_static("Metrics.Primary");

/// Exercise discovery as a client outside the service subtree.
#[cfg(feature = "recovery")]
fn verify_directory(record: &mut [u8], current: LocalAddress, pair: (LocalAddress, LocalAddress)) {
    use foundation::address::Address;
    use runtime::routing::{resolve, tell_named_actor};
    const TIMEOUT: u64 = 3_000_000_000;
    let (registry, observer) = pair;
    check(require(resolve(Name::GENESIS, TIMEOUT)) == Address::Local(current));
    check(require(resolve(protocol::REGISTRY_NAME, TIMEOUT)) == Address::Local(registry));
    check(
        resolve(Name::from_static("Missing.Service"), TIMEOUT)
            == Err(SystemCallStatus::ActorNotFound),
    );

    // Only a direct send can return the snapshot to this supervisor.
    let correlation = observer.to_packed();
    let destination = require(tell_named_actor(ALIAS, SNAPSHOT, correlation, &[], TIMEOUT));
    check(destination == Address::Local(observer));
    let reply = require(inbox::await_matching(
        MessageSelector {
            sender: Some(observer),
            tag: Some(STATISTICS),
            correlation: Some(correlation),
        },
        record,
    ));
    let Some(snapshot): Option<StatisticsRecord> = observation::decode(reply.payload) else {
        fail()
    };
    check(snapshot.get(6).is_some_and(|cores| *cores > 0));
}

fn probe(tree: &Tree, sequence: u64) {
    let registry = child(tree, REGISTRY);
    send(
        registry,
        BIND,
        child(tree, OBSERVATORY).to_packed(),
        OBSERVATORY_NAME.as_str().as_bytes(),
    );
    #[cfg(feature = "recovery")]
    send(
        registry,
        BIND,
        child(tree, OBSERVATORY).to_packed(),
        ALIAS.as_str().as_bytes(),
    );
    #[cfg(feature = "swim")]
    send(
        registry,
        BIND,
        child(tree, OBSERVATORY).to_packed(),
        b"Peer.Statistics",
    );
    send(
        registry,
        LOOKUP,
        sequence,
        OBSERVATORY_NAME.as_str().as_bytes(),
    );
}

#[cfg(feature = "swim")]
fn place_echo(tree: &Tree, registry: LocalAddress, enabled: bool) {
    let action = if enabled { BIND } else { protocol::UNBIND };
    send(
        registry,
        action,
        child(tree, discovery::APPLICATION).to_packed(),
        discovery::SERVICE.as_str().as_bytes(),
    );
}

fn announce(tree: &Tree, parent: LocalAddress, sequence: u64) {
    let registry = child(tree, REGISTRY);
    let observer = child(tree, OBSERVATORY);
    let mut payload = [0; if cfg!(any(feature = "remote", feature = "swim")) {
        24
    } else {
        16
    }];
    let (pair, extra) = payload.split_at_mut(16);
    #[cfg(not(any(feature = "remote", feature = "swim")))]
    let _ = extra;
    #[cfg(any(feature = "remote", feature = "swim"))]
    extra.copy_from_slice(
        &child(tree, discovery::APPLICATION)
            .to_packed()
            .to_le_bytes(),
    );
    let (left, right) = pair.split_at_mut(8);
    left.copy_from_slice(&registry.to_packed().to_le_bytes());
    right.copy_from_slice(&observer.to_packed().to_le_bytes());
    send(parent, READY, sequence, &payload);
}

fn genesis(parent: LocalAddress, record: &mut [u8]) -> ! {
    #[cfg(any(feature = "remote", feature = "swim"))]
    let mut tree = supervise(&[REGISTRY, OBSERVATORY, discovery::APPLICATION]);
    #[cfg(all(
        not(any(feature = "remote", feature = "swim")),
        any(feature = "discovery", feature = "recovery")
    ))]
    let mut tree = supervise(&[REGISTRY, OBSERVATORY]);
    #[cfg(not(any(
        feature = "remote",
        feature = "swim",
        feature = "discovery",
        feature = "recovery"
    )))]
    let mut tree = supervise(&[REGISTRY, OBSERVATORY, MULE, PING]);
    #[cfg(not(any(
        feature = "remote",
        feature = "swim",
        feature = "discovery",
        feature = "recovery"
    )))]
    smoke_test_mule(child(&tree, MULE), record);
    #[cfg(feature = "swim")]
    let mut spawns = spawning::Supervisor::default();
    let mut sequence = 1u64;
    probe(&tree, sequence);
    loop {
        let message = receive(record);
        let registry = child(&tree, REGISTRY);
        let observer = child(&tree, OBSERVATORY);
        #[cfg(feature = "swim")]
        if spawns.handle(&message, parent, &mut tree) {
            continue;
        }
        if let Some(notice) = farewell(&message) {
            #[cfg(feature = "recovery")]
            check(notice.actor == observer && notice.cause == foundation::cause::Cause::Faulted);
            restart(&mut tree, notice);
            #[cfg(feature = "swim")]
            spawns.publish(&tree);
            sequence = sequence.wrapping_add(1);
            #[cfg(feature = "recovery")]
            send(registry, LOOKUP, 0, ALIAS.as_str().as_bytes());
            #[cfg(not(feature = "recovery"))]
            probe(&tree, sequence);
            continue;
        }
        #[cfg(feature = "recovery")]
        if message.sender == parent && message.tag == protocol::CRASH {
            if message.correlation == protocol::GENESIS {
                fail();
            }
            if message.correlation == protocol::OBSERVATORY {
                send(observer, protocol::CRASH, 0, &[]);
            }
            continue;
        }
        #[cfg(feature = "swim")]
        if message.sender == parent && message.tag == discovery::PLACEMENT {
            place_echo(&tree, registry, message.correlation == 1);
            continue;
        }
        if message.tag == LOOKUP && message.payload == protocol::REGISTRY_NAME.as_str().as_bytes() {
            let _ = inbox::tell_actor(
                message.sender,
                RESOLVED,
                message.correlation,
                &registry.to_packed().to_le_bytes(),
            );
            continue;
        }
        if message.sender == registry && message.tag == protocol::BINDING_RESULT {
            if message.correlation == observer.to_packed() {
                // If the child has already ended, its watch will trigger a new probe.
                check(
                    message.payload == SystemCallStatus::Accepted.number().to_le_bytes()
                        || message.payload
                            == SystemCallStatus::ActorNotFound.number().to_le_bytes(),
                );
            }
            continue;
        }
        if message.tag == protocol::PING {
            let _ = inbox::tell_actor(
                message.sender,
                protocol::PONG,
                message.correlation,
                message.payload,
            );
            continue;
        }
        #[cfg(feature = "recovery")]
        if message.sender == registry && message.tag == RESOLVED && message.correlation == 0 {
            check(require(runtime::registry::resolved(&message, registry, 0)).is_none());
            probe(&tree, sequence);
            continue;
        }
        if message.correlation != sequence {
            continue;
        }
        if message.sender == registry && message.tag == RESOLVED {
            let Some(found) = require(runtime::registry::resolved(&message, registry, sequence))
            else {
                // An exit can reach Registry before our own farewell arrives.
                continue;
            };
            check(found == observer);
            send(observer, SNAPSHOT, sequence, &[]);
        } else if message.sender == observer && message.tag == STATISTICS {
            let Some(snapshot): Option<StatisticsRecord> = observation::decode(message.payload)
            else {
                fail()
            };
            check(snapshot.get(6).is_some_and(|cores| *cores > 0));
            announce(&tree, parent, sequence);
        }
    }
}

pub(super) fn run() -> ! {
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
        protocol::SYSTEM => system(parent, &mut record),
        #[cfg(any(feature = "remote", feature = "swim"))]
        5 => discovery::application(&mut record),
        #[cfg(feature = "swim")]
        6 => spawning::worker(parent, &mut record),
        protocol::GENESIS => genesis(parent, &mut record),
        protocol::REGISTRY => {
            let mut registry = registry::Registry::default();
            loop {
                let request = receive(&mut record);
                #[cfg(feature = "swim")]
                if request.tag == discovery::PUBLIC_DIRECTORY {
                    if inbox::find_actor_by_name(protocol::SYSTEM_STEWARD.as_str())
                        == Ok(request.sender)
                    {
                        let mut exports = distribution::remote::Exports::default();
                        for (name, actor) in registry.public_bindings() {
                            check(exports.insert(name, actor).is_some());
                        }
                        let mut bytes = [0; distribution::remote::LIMIT];
                        if let Some(snapshot) = exports.encode_bindings(&mut bytes) {
                            let _ = inbox::tell_actor(
                                request.sender,
                                discovery::PUBLIC_DIRECTORY,
                                request.correlation,
                                snapshot,
                            );
                        }
                    }
                    continue;
                }
                registry.handle(parent, own, &request);
            }
        }
        protocol::OBSERVATORY => {
            let mut service = observatory::Observatory::start().unwrap_or_else(|| fail());
            loop {
                let message = receive(&mut record);
                #[cfg(feature = "recovery")]
                if message.sender == parent && message.tag == protocol::CRASH {
                    fail();
                }
                check(service.handle(&message).is_some());
            }
        }
        protocol::MULE => mule_service::run(fail),
        _ => fail(),
    }
}
