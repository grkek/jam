//! Exercise the real EL0 state machines without a virtual clock or network device.
use super::{config, identity, station_pin};
use distribution::{
    remote::LIMIT,
    swim::{Incoming, Membership, mesh::Mesh},
};

type Station = (Mesh, Membership);

fn configurations(count: usize) -> Vec<Vec<u8>> {
    let mut identity = identity::Identity {
        epoch: 7,
        seeds: [0; distribution::swim::COUNT * 32],
    };
    let keys: Vec<_> = identity
        .seeds
        .chunks_exact_mut(32)
        .take(count)
        .enumerate()
        .map(|(i, root)| {
            root.fill((i + 1) as u8);
            station_pin((&*root).try_into().unwrap())
                .unwrap()
                .to_wire_bytes()
        })
        .collect();
    (0..count)
        .map(|i| config(&identity, i, &keys).to_vec())
        .collect()
}

fn exchange(nodes: &mut [Station], drop_last: bool) -> usize {
    let mut missed = false;
    let mut completed = 0;
    for tick in 0..80u64 {
        let now = tick * 50_000_000;
        for index in 0..nodes.len() {
            let mut out = [0; LIMIT];
            let Some((mut to, first)) = nodes[index].0.tick(now, &mut out) else {
                continue;
            };
            let mut from = index;
            let mut frame = first.to_vec();
            for _ in 0..12 {
                if drop_last && !missed && frame[7..9] == [0, 4] {
                    missed = true;
                    break;
                }
                let (mesh, group) = &mut nodes[to];
                let (reply, done) = mesh.receive(group, from, &frame, now, &mut out).unwrap();
                completed += usize::from(done);
                if reply.is_empty() {
                    break;
                }
                frame = reply.to_vec();
                std::mem::swap(&mut from, &mut to);
            }
        }
    }
    assert_eq!(missed, drop_last);
    completed
}

#[test]
fn dropped_final_reply_recovers_and_renewal_rejects_old_traffic() {
    let configs = configurations(3);
    assert!(Mesh::boot(&configs[0], [0; 32]).is_none());
    let mut corrupt = configs[0].clone();
    corrupt[41] = 1;
    assert!(Mesh::boot(&corrupt, [1; 32]).is_none());
    let mut nodes: Vec<_> = configs
        .iter()
        .enumerate()
        .map(|(i, c)| Mesh::boot(c, [i as u8 + 9; 32]).unwrap())
        .collect();
    assert_eq!(exchange(&mut nodes, true), 6);
    let mut out = [0; LIMIT];
    let (peer, packet) = nodes[0].1.tick(1_000_000_000, &mut out).unwrap();
    let old = packet.to_vec();
    let mut clear = [0; LIMIT];
    let mut altered = old.clone();
    altered[20] ^= 1;
    let target = &mut nodes[peer].1;
    let before = target.view();
    assert!(
        target
            .ingest_encrypted(0, &altered, 1, &mut clear, &mut out)
            .is_none()
    );
    assert_eq!(target.view(), before);
    assert!(matches!(
        target.ingest_encrypted(0, &old, 2, &mut clear, &mut out),
        Some(Incoming::Reply(..))
    ));
    assert!(
        target
            .ingest_encrypted(0, &old, 3, &mut clear, &mut out)
            .is_none()
    );
    for (local, remote) in [(0, peer), (peer, 0)] {
        let (mesh, group) = &mut nodes[local];
        mesh.renew(group, remote, 1).unwrap();
    }
    assert_eq!(exchange(&mut nodes, false), 2);
    let (mesh, group) = &mut nodes[peer];
    assert!(mesh.renew(group, 0, 1).is_none());
    assert!(mesh.replace(group, 0, 7).is_none());
    assert!(
        group
            .ingest_encrypted(0, &old, 4, &mut clear, &mut out)
            .is_none()
    );
}

use distribution::{
    remote::Exports,
    swim::mesh::network::{Delivery, Update},
};
use foundation::{address::LocalAddress, name::Name};

struct Lab {
    nodes: Vec<Station>,
    links: Vec<Vec<bool>>,
    now: u64,
    slow: Option<(usize, usize)>,
}

impl Lab {
    fn new(n: usize, width: usize) -> Self {
        let configs = configurations(n);
        let pins = &configs[0][41..];
        let nodes = configs
            .iter()
            .enumerate()
            .map(|(i, full)| {
                let mut config = full[..41].to_vec();
                config[3] = 2;
                config.push(n as u8);
                let (mut mesh, mut membership) = Mesh::boot(&config, [i as u8 + 1; 32]).unwrap();
                assert!(mesh.admit(n, &pins[..33]).is_none());
                for (j, key) in pins.chunks_exact(33).enumerate() {
                    if i != j {
                        mesh.admit(j, key).unwrap();
                    }
                    assert!(mesh.admit(j, key).is_none());
                }
                let mut exports = Exports::default();
                if i == 1 {
                    exports
                        .insert(Name::from_static("Peer.Echo"), LocalAddress::new(6, 1))
                        .unwrap();
                }
                membership.publish(LocalAddress::new(4, 1), exports);
                (mesh, membership)
            })
            .collect();
        let mut links = vec![vec![false; n]; n];
        for lane in 0..width {
            let mut a = 0;
            for b in (2 + lane..n).step_by(width).chain([1]) {
                links[a][b] = true;
                links[b][a] = true;
                a = b;
            }
        }
        Self {
            nodes,
            links,
            now: 1,
            slow: None,
        }
    }
    fn maintain(&mut self) {
        let now = self.now;
        let mut out = [0; LIMIT];
        let mut scratch = [0; LIMIT];
        for i in 0..self.nodes.len() {
            let (mesh, group) = &mut self.nodes[i];
            let mut wire = [0; LIMIT];
            match mesh.maintain(group, now, &mut wire) {
                Some(Update::Beacon(frame)) => {
                    for (j, node) in self.nodes.iter_mut().enumerate() {
                        if self.links[i][j] {
                            node.0
                                .accept(&mut node.1, i, frame, now, &mut scratch, &mut out);
                        }
                    }
                }
                Some(Update::Direct(j, frame)) if self.links[i][j] => {
                    let (peer, membership) = &mut self.nodes[j];
                    if let Some(Delivery::Forward(target, reply)) =
                        peer.accept(membership, i, frame, now, &mut scratch, &mut out)
                    {
                        assert_eq!(target, i);
                        let (mesh, group) = &mut self.nodes[i];
                        mesh.accept(
                            group,
                            j,
                            reply,
                            now + if self.slow == Some((i, j)) {
                                100_000_000
                            } else {
                                1_000_000
                            },
                            &mut [0; LIMIT],
                            &mut [0; LIMIT],
                        );
                    }
                }
                _ => (),
            }
        }
        self.now += 25_000_000;
    }

    fn settle(&mut self, seconds: usize) {
        for _ in 0..40 * seconds {
            self.maintain();
        }
    }

    fn establish(&mut self) -> u64 {
        self.maintain();
        assert_eq!(
            exchange(&mut self.nodes, false),
            self.links.iter().flatten().filter(|x| **x).count()
        );
        // Wait for every guest to install a route to every other guest.
        let start = self.now;
        while self.nodes.iter().enumerate().any(|(i, (mesh, _))| {
            (0..self.nodes.len()).any(|j| i != j && mesh.next_hop(j).is_none())
        }) {
            self.maintain();
            assert!(
                self.now - start < 120_000_000_000,
                "routing failed to converge"
            );
        }
        let converged = self.now - start;
        let (mesh, group) = &mut self.nodes[0];
        assert!(group.peer(1).is_none());
        let mut out = [0; LIMIT];
        assert!(mesh.demand(group, b"NoSuchService", &mut out).is_none());
        let (hop, wake) = mesh.demand(group, b"Peer.Echo", &mut out).unwrap();
        assert!(self.forward(0, hop, wake).is_none());
        // The wake-up has reached node 1. Relay both handshake directions
        // through the same encrypted data plane used for actor delivery.
        for source in 0..2 {
            let (mesh, _) = &mut self.nodes[source];
            if let Some((dst, packet)) = mesh.tick(self.now, &mut out) {
                let mut frame = packet.to_vec();
                let mut from = source;
                let mut to = dst;
                while !frame.is_empty() {
                    let inner = self.send(from, to, &frame).unwrap();
                    let (peer, membership) = &mut self.nodes[to];
                    frame = peer
                        .receive(membership, from, &inner, self.now, &mut out)
                        .unwrap()
                        .0
                        .to_vec();
                    std::mem::swap(&mut from, &mut to);
                }
            }
        }
        for i in 0..2 {
            assert!(self.nodes[i].1.peer(1 - i).is_some());
        }
        for turn in 1..=self.nodes.len() as u64 {
            let now = self.now + turn * 1_000_000_000;
            if let Some((target, probe)) = self.nodes[0].1.tick(now, &mut out) {
                let received = self.send(0, target, probe).unwrap();
                let mut clear = [0; LIMIT];
                let Some(Incoming::Reply(0, reply)) = self.nodes[target]
                    .1
                    .ingest_encrypted(0, &received, now, &mut clear, &mut out)
                else {
                    panic!("missing acknowledgement")
                };
                let received = self.send(target, 0, reply).unwrap();
                self.nodes[0]
                    .1
                    .ingest_encrypted(target, &received, now, &mut clear, &mut out);
                if target == 1 {
                    break;
                }
            }
        }
        assert!(self.nodes[0].1.resolve(b"Peer.Echo").is_some());
        converged
    }

    fn send(&mut self, source: usize, destination: usize, bytes: &[u8]) -> Option<Vec<u8>> {
        let (mesh, group) = &mut self.nodes[source];
        let mut out = [0; LIMIT];
        let (next, packet) = mesh.dispatch(group, destination, bytes, &mut out)?;
        self.forward(source, next, packet)
    }

    fn forward(&mut self, mut previous: usize, mut next: usize, bytes: &[u8]) -> Option<Vec<u8>> {
        let mut packet = bytes.to_vec();
        for _ in 0..self.nodes.len() {
            if !self.links[previous][next] {
                return None;
            }
            let (mesh, group) = &mut self.nodes[next];
            let mut clear = [0; LIMIT];
            let mut out = [0; LIMIT];
            match mesh.accept(group, previous, &packet, self.now, &mut clear, &mut out)? {
                Delivery::Local(source, inner, _) => {
                    assert_ne!(source, next);
                    return Some(inner.to_vec());
                }
                Delivery::Forward(to, relay) => {
                    previous = next;
                    next = to;
                    packet = relay.to_vec();
                }
            }
        }
        panic!("routing loop");
    }

    fn message(&mut self) {
        let peer = self.nodes[0].1.peer(1).unwrap();
        let mut out = [0; LIMIT];
        let payload = [0x5a; 1024];
        let (_, sealed) = self.nodes[0].1.send(peer, &payload, &mut out).unwrap();
        let received = self.send(0, 1, sealed).unwrap();
        assert_eq!(sealed, received);
        let mut clear = [0; LIMIT];
        let Some(Incoming::Application(_, body)) = self.nodes[1]
            .1
            .ingest_encrypted(0, &received, self.now, &mut clear, &mut out)
        else {
            panic!("delivery failed")
        };
        assert_eq!(body, payload);
    }
}

#[test]
fn late_admission_authenticated_relay_expiry_and_repair() {
    let mut lab = Lab::new(4, 2);
    lab.establish();
    lab.message();
    let mut clear = [0; LIMIT];
    let mut out = [0; LIMIT];
    let (sender, group) = &mut lab.nodes[0];
    assert!(sender.dispatch(group, 1, b"clear", &mut out).is_none());
    let mut large = [0; LIMIT];
    large[..8].copy_from_slice(b"JAM-AE\x01\x03");
    assert!(sender.dispatch(group, 1, &large, &mut out).is_none());
    let (next, packet) = sender.dispatch(group, 1, &large[..80], &mut out).unwrap();
    let packet = packet.to_vec();
    let mut damaged = packet.clone();
    damaged[40] ^= 1;
    let (relay, group) = &mut lab.nodes[next];
    assert!(
        relay
            .accept(group, 0, &damaged, lab.now, &mut clear, &mut out)
            .is_none()
    );
    assert!(matches!(
        relay.accept(group, 0, &packet, lab.now, &mut clear, &mut out),
        Some(Delivery::Forward(1, _))
    ));
    assert!(
        relay
            .accept(group, 0, &packet, lab.now, &mut clear, &mut out)
            .is_none()
    );
    lab.links[0][next] = false;
    lab.links[next][0] = false;
    lab.settle(4);
    lab.message();
    let alternate = 5 - next;
    lab.links[0][alternate] = false;
    lab.links[alternate][0] = false;
    lab.settle(15);
    assert!(
        lab.nodes[0]
            .0
            .resolve(&lab.nodes[0].1, b"Peer.Echo")
            .is_none()
    );
    assert!(lab.send(0, 1, &large[..80]).is_none());
    lab.links[0][next] = true;
    lab.links[next][0] = true;
    lab.settle(5);
    lab.message();
}

#[test]
#[ignore = "cargo xtask mesh-benchmark"]
fn encrypted_topologies() {
    use std::time::Instant;
    for (count, width) in [(8, 2), (24, 3), (48, 4), (100, 5)] {
        let mut lab = Lab::new(count, width);
        let start = Instant::now();
        let converge = lab.establish() / 1_000_000;
        let setup = start.elapsed();
        let memory = lab
            .nodes
            .iter()
            .map(|(mesh, group)| mesh.resident_bytes(group))
            .max()
            .unwrap();
        let measure = Instant::now();
        let mut latencies = Vec::with_capacity(1000);
        for _ in 0..1000 {
            let sent = Instant::now();
            lab.message();
            latencies.push(sent.elapsed().as_nanos());
        }
        let rate = 1000.0 / measure.elapsed().as_secs_f64();
        latencies.sort_unstable();
        assert_ne!(lab.nodes[0].0.next_hop(1), Some(width + 1));
        for i in 2..width + 1 {
            lab.links[0][i] = false;
            lab.links[i][0] = false;
        }
        let before = lab.now;
        while lab.nodes[0].0.next_hop(1) != Some(width + 1) {
            lab.maintain();
            assert!(lab.now - before < 15_000_000_000);
        }
        lab.message();
        println!(
            "{count} encrypted stations, {width} paths, setup {setup:?} host time, {converge} ms simulated convergence, p50 {} ns, p95 {} ns, {rate:.0} verified 1024-byte deliveries/s, {} simultaneous failures, {} ms simulated recovery, {memory} bytes largest settled detector and mesh",
            latencies[499],
            latencies[949],
            width - 1,
            (lab.now - before) / 1_000_000
        );
    }
}

#[test]
fn lower_latency_beats_a_shorter_path() {
    let mut lab = Lab::new(5, 2);
    lab.establish();
    let mut out = [0; LIMIT];
    let first = |station: &mut Station, buffer: &mut [u8; LIMIT]| {
        station
            .0
            .dispatch(&mut station.1, 1, b"JAM-AE\x01\x03route check", buffer)
            .unwrap()
            .0
    };
    assert_eq!(first(&mut lab.nodes[0], &mut out), 3);
    lab.slow = Some((0, 3));
    lab.settle(5);
    assert_eq!(first(&mut lab.nodes[0], &mut out), 2);
    lab.message();
}

#[test]
fn routed_probe_retries_are_bounded_and_do_not_reuse_ciphertext() {
    let mut lab = Lab::new(4, 2);
    lab.maintain();
    assert_eq!(exchange(&mut lab.nodes, false), 8);
    let group = &mut lab.nodes[0].1;
    let mut buffer = [0; LIMIT];
    let (target, packet) = group.tick(0, &mut buffer).unwrap();
    let mut last = packet.to_vec();
    for step in 1..=3 {
        let (to, packet) = group.tick(step * 800_000_000, &mut buffer).unwrap();
        assert_eq!(to, target);
        assert_ne!(packet, last);
        last = packet.to_vec();
    }
    let (helper, _) = group.tick(3_200_000_000, &mut buffer).unwrap();
    assert_ne!(helper, target);
    assert_eq!(group.statistics().indirect, 1);
}

#[test]
fn replica_selection_tracks_cost_generation_withdrawal_and_expiry() {
    let mut lab = Lab::new(4, 2);
    lab.establish();
    let publish = |lab: &mut Lab, source: usize, generation: Option<u32>| {
        let mut exports = Exports::default();
        if let Some(generation) = generation {
            exports
                .insert(
                    Name::from_static("Peer.Image"),
                    LocalAddress::new(7, generation),
                )
                .unwrap();
        }
        let mut out = [0; LIMIT];
        let group = &mut lab.nodes[source].1;
        group.publish(LocalAddress::new(4, 1), exports);
        let mut cursor = 0;
        let (target, packet) = group.refresh_directory(&mut cursor, &mut out).unwrap();
        assert_eq!(target, 0);
        let packet = lab.send(source, 0, packet).unwrap();
        assert!(matches!(
            lab.nodes[0]
                .1
                .ingest_encrypted(source, &packet, lab.now, &mut [0; LIMIT], &mut out),
            Some(Incoming::Reply(..))
        ));
        packet
    };
    let resolve = |lab: &Lab| lab.nodes[0].0.resolve(&lab.nodes[0].1, b"Peer.Image");
    let second = lab.nodes[0].1.peer(2).unwrap();
    let third = lab.nodes[0].1.peer(3).unwrap();
    publish(&mut lab, 2, Some(1));
    let old = publish(&mut lab, 3, Some(1));
    assert_eq!(
        resolve(&lab).unwrap().node_identifier().to_wire_bytes(),
        second.to_wire_bytes().min(third.to_wire_bytes())
    );
    lab.slow = Some((0, 2));
    lab.settle(4);
    assert_eq!(resolve(&lab).unwrap().node_identifier(), third);
    publish(&mut lab, 3, None);
    assert!(
        lab.nodes[0]
            .1
            .ingest_encrypted(3, &old, lab.now, &mut [0; LIMIT], &mut [0; LIMIT])
            .is_none()
    );
    assert_eq!(resolve(&lab).unwrap().node_identifier(), second);
    publish(&mut lab, 3, Some(2));
    assert_eq!(
        resolve(&lab).unwrap().local_address(),
        LocalAddress::new(7, 2)
    );
    lab.settle(16);
    assert!(lab.nodes[0].0.next_hop(3).is_some());
    assert!(resolve(&lab).is_none());
    publish(&mut lab, 2, Some(3));
    assert_eq!(
        resolve(&lab).unwrap().local_address(),
        LocalAddress::new(7, 3)
    );
}

#[test]
fn directory_snapshot_rejects_partial_and_duplicate_bindings() {
    let mut exports = Exports::default();
    exports
        .insert(Name::from_static("Peer.Echo"), LocalAddress::new(5, 1))
        .unwrap();
    let mut bytes = [0; LIMIT];
    let encoded = exports.encode_bindings(&mut bytes).unwrap();
    for length in 1..encoded.len() {
        assert!(Exports::decode_bindings(&encoded[..length]).is_none());
    }
    assert!(Exports::decode_bindings(&[encoded, encoded].concat()).is_none());
    assert_eq!(
        Exports::decode_bindings(encoded)
            .unwrap()
            .lookup(b"Peer.Echo"),
        Some(LocalAddress::new(5, 1))
    );
    assert!(
        Exports::decode_bindings(&[])
            .unwrap()
            .lookup(b"Peer.Echo")
            .is_none()
    );
}

#[test]
fn pressure_percentages_and_wire_bounds() {
    use distribution::{
        ANNOUNCEMENT_BYTES, Announcement,
        pressure::{Counters, Pressure, WIDTH},
    };
    let stats = [1, 1000, 250, 512, 128, 0, 2, 100, 10, 0];
    let old = Counters {
        cores: 2,
        ticks: 100,
        busy: 50,
        queued: 0,
    };
    let current = Counters {
        cores: 2,
        ticks: 200,
        busy: 120,
        queued: 4,
    };
    let mut sample = Pressure::sample(stats, old, current).unwrap();
    assert_eq!(sample.node, [70, 75, 50, 10, 25]);
    assert!(Pressure::sample(stats, current, current).is_none());
    assert!(Pressure::sample(stats, current, old).is_none());
    assert!(Pressure::sample(stats, Counters::default(), current).is_none());
    assert!(sample.set_inbox(0, 1, 0).is_none());
    assert!(sample.set_inbox(0, 513, 512).is_none());
    sample.set_inbox(0, 384, 512).unwrap();
    assert!(sample.penalty(0) > sample.penalty(1));
    for field in 0..5 {
        let mut saturated = Pressure::default();
        saturated.node[field] = 100;
        assert!(saturated.penalty(0) > 0);
    }
    let peer = distribution::remote::identity(&[3; 32]);
    let registry = LocalAddress::new(4, 1);
    let announcement = Announcement::new(peer, 1, 1, registry).unwrap();
    let mut exports = Exports::default();
    exports
        .insert(Name::from_static("Peer.Image"), LocalAddress::new(5, 3))
        .unwrap();
    let mut bytes = [0; LIMIT];
    let original = exports.encode(announcement, &mut bytes).unwrap();
    assert!(
        Exports::decode(original, peer)
            .unwrap()
            .1
            .pressure
            .is_none()
    );
    exports.pressure = Some(sample);
    let mut encoded = exports.encode(announcement, &mut bytes).unwrap().to_vec();
    assert_eq!(
        Exports::decode(&encoded, peer).unwrap().1.pressure,
        Some(sample)
    );
    for size in 1..WIDTH + 2 {
        assert!(Exports::decode(&encoded[..ANNOUNCEMENT_BYTES + size], peer).is_none());
    }
    encoded[ANNOUNCEMENT_BYTES + 2] = 101;
    assert!(Exports::decode(&encoded, peer).is_none());
    encoded[ANNOUNCEMENT_BYTES + 1] = 2;
    assert!(Exports::decode(&encoded, peer).is_none());
}

#[test]
fn overload_is_service_specific_and_ages_before_the_binding() {
    use distribution::pressure::Pressure;
    let mut lab = Lab::new(4, 2);
    lab.establish();
    let registry = LocalAddress::new(4, 1);
    let actor = LocalAddress::new(7, 1);
    let publish = |lab: &mut Lab, index: usize, loaded: bool| {
        let mut exports = Exports::default();
        exports
            .insert(Name::from_static("Peer.Image"), actor)
            .unwrap();
        exports
            .insert(Name::from_static("Peer.Read"), LocalAddress::new(8, 1))
            .unwrap();
        let mut sample = Pressure::default();
        sample
            .set_inbox(0, if loaded { 384 } else { 0 }, 512)
            .unwrap();
        exports.pressure = Some(sample);
        let mut out = [0; LIMIT];
        let group = &mut lab.nodes[index].1;
        group.publish(registry, exports);
        if index == 0 {
            return;
        }
        let (target, packet) = group.refresh_directory(&mut 0, &mut out).unwrap();
        assert_eq!(target, 0);
        let packet = lab.send(index, 0, packet).unwrap();
        assert!(matches!(
            lab.nodes[0]
                .1
                .ingest_encrypted(index, &packet, lab.now, &mut [0; LIMIT], &mut out),
            Some(Incoming::Reply(..))
        ));
    };
    publish(&mut lab, 1, false);
    publish(&mut lab, 2, true);
    publish(&mut lab, 0, true);
    let (mesh, group) = &lab.nodes[0];
    let image = b"Peer.Image";
    assert_eq!(
        mesh.resolve(group, image).unwrap().node_identifier(),
        group.peer(1).unwrap()
    );
    assert_eq!(
        mesh.resolve(group, b"Peer.Read").unwrap().node_identifier(),
        group.peer(2).unwrap()
    );
    assert!(mesh.prefer_remote(group, image, actor).is_some());
    assert!(
        mesh.prefer_remote(group, image, LocalAddress::new(7, 2))
            .is_none()
    );
    publish(&mut lab, 0, false);
    let (mesh, group) = &lab.nodes[0];
    assert!(mesh.prefer_remote(group, image, actor).is_none());
    lab.settle(6);
    let (mesh, group) = &lab.nodes[0];
    assert!(mesh.provider(group, 2, image).unwrap().sample.is_none());
    assert_eq!(
        mesh.resolve(group, image).unwrap().node_identifier(),
        group.peer(2).unwrap()
    );
}
