//! A simulated clock and link around the production signed membership engine.
use distribution::{
    remote::{Exports, LIMIT, public_key},
    swim::{Cluster, State},
};
use foundation::{address::LocalAddress, name::Name};
use std::{collections::VecDeque, mem::size_of};

const N: usize = 100;
type Node = Cluster<N>;

fn simulate() {
    let mut nodes = Vec::with_capacity(N);
    let mut config = vec![0; 48];
    config[32..].fill(19);
    for seed in 1..=100 {
        config.extend(public_key(&[seed; 32]));
    }
    for seed in 1..=100 {
        config[..32].fill(seed);
        let mut node = Node::new(&config).unwrap();
        let mut exports = Exports::default();
        if seed == 100 {
            exports
                .insert(Name::from_static("Load.Echo"), LocalAddress::new(5, 1))
                .unwrap();
        }
        node.publish(LocalAddress::new(3, 1), exports);
        nodes.push(node);
    }
    let mut queue = VecDeque::new();
    let mut output = [0; LIMIT];
    let mut phase = 0;
    let mut frames = 0;
    let mut dropped = 0;
    let mut peak = 0;
    let mut max_bytes = 0;
    let mut since = 0;
    let mut steps = Vec::new();
    for turn in 0..8000 {
        let now = turn * 50_000_000u64;
        // A new packet takes exactly one simulated turn per hop.
        for _ in 0..queue.len() {
            let (source, target, packet): (usize, usize, Vec<u8>) = queue.pop_front().unwrap();
            frames += 1;
            max_bytes = max_bytes.max(packet.len());
            if phase == 1 && (source == 99 || target == 99) {
                dropped += 1;
                continue;
            }
            if let Some((to, reply)) = nodes[target].receive(source, &packet, now, &mut output) {
                queue.push_back((target, to, reply.to_vec()));
            }
        }
        for (index, node) in nodes.iter_mut().enumerate() {
            if let Some((to, packet)) = node.tick(now, &mut output) {
                queue.push_back((index, to, packet.to_vec()));
            }
        }
        peak = peak.max(queue.len());
        assert!(queue.len() <= N * 4);
        if turn % 10 != 0 {
            continue;
        }
        let first = nodes[0].view();
        let complete = first.iter().all(|(state, _)| *state == State::Alive)
            && nodes.iter().all(|node| node.view() == first);
        match phase {
            0 if complete && nodes[0].resolve(b"Load.Echo").is_some() => {
                phase = 1;
                since = turn;
                steps.push(turn);
            }
            1 if nodes[..99].iter().all(|node| {
                node.view()[99].0 == State::Dead && node.resolve(b"Load.Echo").is_none()
            }) =>
            {
                phase = 2;
                steps.push(turn - since);
                since = turn;
            }
            2 if complete && first[99].1 > 1 && nodes[0].resolve(b"Load.Echo").is_some() => {
                steps.push(turn - since);
                assert!(dropped > 0 && max_bytes <= LIMIT);
                println!(
                    "100 signed members converged, isolated one station, withdrew its route and recovered. Simulated join / expiry / recovery (ms) {:?}, {frames} frames, {dropped} dropped, {peak} queued at peak, {max_bytes} bytes largest payload, {} bytes per detector.",
                    steps.iter().map(|turn| turn * 50).collect::<Vec<_>>(),
                    size_of::<Node>()
                );
                return;
            }
            _ => (),
        }
    }
    panic!("convergence failed in phase {phase}, {frames} frames, {dropped} dropped");
}

#[test]
#[ignore = "run with cargo xtask swim-scale"]
fn one_hundred_signed_members() {
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(simulate)
        .unwrap()
        .join()
        .unwrap();
}
