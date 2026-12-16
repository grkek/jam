//! Drive guest membership with a synthetic receiver clock and no QEMU.
use distribution::{
    remote::{LIMIT, public_key},
    swim::{Membership, State},
};

fn configuration(index: usize) -> Vec<u8> {
    let seeds = [[1; 32], [2; 32], [3; 32]];
    let mut bytes = seeds[index].to_vec();
    bytes.extend([9; 16]);
    for seed in seeds {
        bytes.extend(public_key(&seed));
    }
    bytes
}
fn member(index: usize) -> Membership {
    Membership::new(&configuration(index)).unwrap()
}
fn tick(node: &mut Membership, ms: u64) -> Option<(usize, Vec<u8>)> {
    node.tick(ms * 1_000_000, &mut [0; LIMIT])
        .map(|(to, bytes)| (to, bytes.to_vec()))
}
fn accept(node: &mut Membership, from: usize, bytes: &[u8], ms: u64) -> Option<(usize, Vec<u8>)> {
    node.receive(from, bytes, ms * 1_000_000, &mut [0; LIMIT])
        .map(|(to, bytes)| (to, bytes.to_vec()))
}

#[test]
fn requires_three_distinct_pins_including_local_identity() {
    let mut bytes = configuration(0);
    assert!(Membership::new(&bytes[..143]).is_none());
    bytes.copy_within(48..80, 80);
    assert!(Membership::new(&bytes).is_none());
    let mut bytes = configuration(0);
    bytes[..32].fill(7);
    assert!(Membership::new(&bytes).is_none());
}

#[test]
fn wrong_station_corruption_and_replay_never_change_membership() {
    let (to, frame) = tick(&mut member(0), 0).unwrap();
    let mut receiver = member(to);
    let mut invalid = frame.clone();
    invalid[80] ^= 1;
    for (source, bytes) in [(0, &invalid), (2, &frame), (1, &frame), (3, &frame)] {
        assert!(accept(&mut receiver, source, bytes, 1).is_none());
        assert_eq!(receiver.view()[0], (State::Unknown, 0));
    }
    assert_eq!(accept(&mut receiver, 0, &frame, 2).unwrap().0, 0);
    assert_eq!(receiver.view()[0], (State::Alive, 1));
    assert!(accept(&mut receiver, 0, &frame, 3).is_none());
}

#[test]
fn indirect_probe_uses_a_helper_and_consumes_one_reply() {
    let mut a = member(0);
    let target = tick(&mut a, 0).unwrap().0;
    let mut b = member(target);
    assert!(tick(&mut a, 249).is_none());
    let (helper, request) = tick(&mut a, 250).unwrap();
    assert_eq!(helper, 3 - target);
    let mut c = member(helper);
    let (subject, ping) = accept(&mut c, 0, &request, 251).unwrap();
    assert_eq!(subject, target);
    let (via, ack) = accept(&mut b, helper, &ping, 252).unwrap();
    assert_eq!(via, helper);
    let (caller, reply) = accept(&mut c, target, &ack, 253).unwrap();
    assert_eq!(caller, 0);
    for time in [254, 255] {
        assert!(accept(&mut a, helper, &reply, time).is_none());
    }
    assert_eq!(a.indirect_successes(), 1);
    assert!(tick(&mut a, 800).is_none());
    assert_eq!(a.view()[..3], [(State::Alive, 1); 3]);
}

// At most two rounds are needed to reach a particular peer in a three-node group.
fn next_probe(node: &mut Membership, target: usize, mut start: u64) -> (u64, Vec<u8>) {
    for _ in 0..4 {
        let (to, packet) = tick(node, start).unwrap();
        if to == target {
            return (start, packet);
        }
        tick(node, start + 250);
        start += 900;
    }
    panic!("missing target in a complete round")
}

#[test]
fn late_ack_cannot_revive_a_dead_incarnation_but_refutation_can() {
    use distribution::remote::Exports;
    use foundation::{address::LocalAddress, name::Name};
    let (mut a, mut b) = (member(0), member(1));
    let registry = LocalAddress::new(3, 1);
    let service = LocalAddress::new(5, 7);
    let mut exports = Exports::default();
    exports
        .insert(Name::from_static("Test.Echo"), service)
        .unwrap();
    a.publish(registry, Exports::default());
    b.publish(registry, exports);
    let name = b"Test.Echo";
    assert!(a.resolve(name).is_none());
    let (time, first) = next_probe(&mut a, 1, 0);
    let (_, ack) = accept(&mut b, 0, &first, time + 1).unwrap();
    accept(&mut a, 1, &ack, time + 2);
    let endpoint = a.resolve(name).unwrap();
    assert_eq!(endpoint.local_address(), service);
    let peer = endpoint.node_identifier();
    let mut buffer = [0; LIMIT];
    let (_, old) = a.send(peer, b"old", &mut buffer).unwrap();
    let old = old.to_vec();
    let (start, second) = next_probe(&mut a, 1, time + 900);
    let (_, late) = accept(&mut b, 0, &second, start + 1).unwrap();
    tick(&mut a, start + 250);
    tick(&mut a, start + 800);
    assert_eq!(a.view()[1], (State::Suspect, 1));
    assert!(a.resolve(name).is_none());
    assert!(a.send(peer, b"cached", &mut buffer).is_none());
    tick(&mut a, start + 3799);
    assert_eq!(a.view()[1], (State::Suspect, 1));
    tick(&mut a, start + 3800);
    assert_eq!(a.view()[1], (State::Dead, 1));
    accept(&mut a, 1, &late, start + 3801);
    assert_eq!(a.view()[1], (State::Dead, 1));
    assert!(a.resolve(name).is_none());
    // After a miss the local health multiplier changes both the period and
    // the helper deadline. Only direct sends increment the probe counter.
    let (time, probe) = (start + 3825..start + 30000)
        .step_by(25)
        .find_map(|time| {
            let before = a.statistics().probes;
            let (to, frame) = tick(&mut a, time)?;
            (to == 1 && a.statistics().probes > before).then_some((time, frame))
        })
        .expect("direct probe after backoff");
    let (_, reply) = accept(&mut b, 0, &probe, time + 1).unwrap();
    accept(&mut a, 1, &reply, time + 2);
    assert_eq!(a.view()[1], (State::Alive, 2));
    assert_eq!(a.resolve(name), Some(endpoint));
    assert!(b.ingest(0, &old, 0, &mut buffer).is_none());
    let (_, new) = a.send(peer, b"new", &mut buffer).unwrap();
    assert!(matches!(
        b.ingest(0, new, 0, &mut [0; LIMIT]),
        Some(distribution::swim::Incoming::Application(_, b"new"))
    ));
}

#[test]
fn shuffled_rounds_cover_every_eligible_peer_once() {
    for count in 3..=6 {
        let mut orders = std::collections::BTreeSet::new();
        for session in 1..=8 {
            let mut config = vec![1; 32];
            config.extend([session; 16]);
            for key in 1..=count {
                config.extend(public_key(&[key; 32]));
            }
            let mut node = Membership::new(&config).unwrap();
            assert_eq!(node.count(), usize::from(count));
            let mut time = 0;
            for _ in 0..3 {
                let mut round = Vec::new();
                for _ in 1..count {
                    let (to, _) = tick(&mut node, time).unwrap();
                    let (via, _) = tick(&mut node, time + 250).unwrap();
                    assert_ne!(via, to);
                    assert_ne!(via, 0);
                    round.push(to);
                    time += 900;
                }
                orders.insert(round.clone());
                round.sort_unstable();
                assert_eq!(round, (1..usize::from(count)).collect::<Vec<_>>());
            }
        }
        assert!(orders.len() > 1);
    }
}

#[test]
fn gossip_alone_never_publishes_another_peers_services() {
    use distribution::remote::Exports;
    use foundation::{address::LocalAddress, name::Name};
    let (mut a, mut b, mut c) = (member(0), member(1), member(2));
    let registry = LocalAddress::new(3, 1);
    let mut exports = Exports::default();
    exports
        .insert(Name::from_static("Test.Echo"), LocalAddress::new(5, 1))
        .unwrap();
    a.publish(registry, Exports::default());
    b.publish(registry, exports);
    c.publish(registry, Exports::default());
    let (time, probe) = next_probe(&mut c, 1, 0);
    let (_, reply) = accept(&mut b, 2, &probe, time + 1).unwrap();
    accept(&mut c, 1, &reply, time + 2);
    assert!(c.resolve(b"Test.Echo").is_some());
    let (time, probe) = next_probe(&mut c, 0, time + 900);
    accept(&mut a, 2, &probe, time + 1);
    assert_eq!(a.view()[1], (State::Alive, 1));
    assert!(a.resolve(b"Test.Echo").is_none());
}

#[test]
fn provisioning_rejects_out_of_range_and_partial_pin_lists() {
    for count in [0, 1, 2, distribution::swim::COUNT as u8 + 1] {
        let mut bytes = vec![1; 48];
        for key in 1..=count {
            bytes.extend(public_key(&[key; 32]));
        }
        assert!(Membership::new(&bytes).is_none());
    }
    let mut bytes = configuration(0);
    bytes.push(0);
    assert!(Membership::new(&bytes).is_none());
}

#[test]
fn signed_departure_and_new_epoch_require_fresh_channel() {
    let mut a = Membership::boot(&configuration(0), 1).unwrap();
    let mut b = Membership::boot(&configuration(1), 1).unwrap();
    let identity = a.peer(1);
    let (time, ping) = next_probe(&mut a, 1, 0);
    let (_, reply) = accept(&mut b, 0, &ping, time + 1).unwrap();
    accept(&mut a, 1, &reply, time + 2);
    assert_eq!(a.view()[1], (State::Alive, (1 << 32) | 1));
    b.leave();
    b.leave();
    let (to, notice) = tick(&mut b, time + 3).unwrap();
    assert_eq!(to, 0);
    accept(&mut a, 1, &notice, time + 4);
    assert_eq!(a.view()[1].0, State::Left);
    assert!(accept(&mut b, 0, &ping, time + 5).is_none());
    assert!(a.replace_peer(1, 1, [8; 16]).is_none());
    assert!(a.replace_peer(1, 2, [9; 16]).is_none());
    a.replace_peer(1, 2, [8; 16]).unwrap();
    assert!(a.replace_peer(1, 2, [7; 16]).is_none());
    let mut config = configuration(1);
    config[32..48].fill(8);
    let mut restarted = Membership::boot(&config, 2).unwrap();
    let (time, probe) = next_probe(&mut restarted, 0, time + 10);
    assert!(accept(&mut a, 1, &probe, time + 1).is_some());
    assert_eq!(a.peer(1), identity);
    assert_eq!(a.view()[1], (State::Alive, (2 << 32) | 1));
    // The old notice has a sequence greater than the replacement's first ping.
    assert!(accept(&mut a, 1, &notice, time + 2).is_none());
    assert_eq!(a.view()[1], (State::Alive, (2 << 32) | 1));
}

#[test]
fn adaptive_rtt_and_local_stall_backoff_are_bounded_and_recover() {
    let mut a = member(0);
    let (target, first) = tick(&mut a, 0).unwrap();
    let mut b = member(target);
    let (_, reply) = accept(&mut b, 0, &first, 60).unwrap();
    accept(&mut a, target, &reply, 150);
    assert_eq!(a.statistics().latency, 150_000_000);
    assert_eq!(a.statistics().timeout(), 450_000_000);
    let (other, second) = tick(&mut a, 900).unwrap();
    let (_, reply) = accept(&mut member(other), 0, &second, 901).unwrap();
    assert!(tick(&mut a, 2100).is_none());
    assert_eq!(a.statistics().stalls, 1);
    assert_eq!(a.statistics().health, 1);
    assert_eq!(a.statistics().timeout(), 900_000_000);
    accept(&mut a, other, &reply, 2101);
    assert_eq!(a.statistics().health, 0);
    assert_eq!(a.statistics().missed, 0);
    assert_eq!(a.statistics().direct, 2);
    assert_eq!(a.statistics().latency, 150_000_000);
    assert!(a.statistics().timeout() <= 1_000_000_000);
}

#[test]
fn repeated_stalls_cannot_extend_a_probe_forever() {
    let mut node = member(0);
    tick(&mut node, 0);
    for i in 1..=20 {
        tick(&mut node, 1100 * i);
    }
    assert!(node.statistics().missed > 0);
    assert!(node.statistics().probes > 1);
    assert!(node.statistics().health <= 4);
    assert!(node.statistics().timeout() <= 5_000_000_000);
}
