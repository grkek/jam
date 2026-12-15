//! Exercise the real EL0 state machines without a virtual clock or network device.
use super::{config, identity, station_pin};
use distribution::{
    remote::LIMIT,
    swim::{Incoming, Membership, mesh::Mesh},
};

type Station = (Mesh, Membership);

fn configurations() -> Vec<Vec<u8>> {
    let mut identity = identity::Identity {
        epoch: 7,
        seeds: [0; distribution::swim::COUNT * 32],
    };
    let keys: Vec<_> = identity
        .seeds
        .chunks_exact_mut(32)
        .take(3)
        .enumerate()
        .map(|(i, root)| {
            root.fill((i + 1) as u8);
            station_pin((&*root).try_into().unwrap())
                .unwrap()
                .to_wire_bytes()
        })
        .collect();
    (0..3)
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
    let configs = configurations();
    assert!(Mesh::boot(&configs[0], [0; 32]).is_none());
    let mut corrupt = configs[0].clone();
    corrupt[37] = 1;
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
