//! Deterministic discovery checks. Time values are receiver-local ticks.
use distribution::{Announcement, DiscoveryError as Error, Peers};
use foundation::{
    address::{Address, LocalAddress, RemoteAddress},
    farewell::KERNEL_ADDRESS,
    node_identifier::NodeIdentifier,
};

fn node(index: u8) -> NodeIdentifier {
    NodeIdentifier::from_ed25519_public_key(&[index; 32])
}
fn registry(generation: u32) -> LocalAddress {
    LocalAddress::new(3, generation)
}
fn hello(id: u8, boot: u64, sequence: u64, generation: u32) -> Announcement {
    Announcement::new(node(id), boot, sequence, registry(generation)).unwrap()
}

#[test]
fn version_one_has_one_exact_encoding() {
    let announcement = hello(2, 3, 4, 5);
    let wire = announcement.encode();
    assert_eq!(wire.len(), 61);
    assert_eq!(&wire[..4], b"JAM\x01");
    assert_eq!(&wire[4..37], &node(2).to_wire_bytes());
    assert_eq!(&wire[37..45], &3u64.to_le_bytes());
    assert_eq!(&wire[45..53], &4u64.to_le_bytes());
    assert_eq!(&wire[53..], &registry(5).to_packed().to_le_bytes());
    assert_eq!(Announcement::decode(&wire), Ok(announcement));
    for len in 0..wire.len() {
        assert_eq!(Announcement::decode(&wire[..len]), Err(Error::Invalid));
    }
    let mut longer = wire.to_vec();
    longer.push(0);
    assert_eq!(Announcement::decode(&longer), Err(Error::Invalid));
    for offset in [0, 3, 4] {
        let mut bad = wire;
        bad[offset] = 255;
        assert_eq!(Announcement::decode(&bad), Err(Error::Invalid));
    }
}

#[test]
fn reject_impossible_actors_and_counters() {
    for (boot, sequence, target) in [
        (0, 1, registry(1)),
        (1, 0, registry(1)),
        (1, 1, registry(0)),
        (1, 1, KERNEL_ADDRESS),
    ] {
        assert_eq!(
            Announcement::new(node(1), boot, sequence, target),
            Err(Error::Invalid)
        );
    }
}

#[test]
fn replays_do_not_extend_the_lease() {
    let mut peers = Peers::<2>::new(node(1));
    let first = hello(2, 5, 10, 3);
    peers.observe(first, 10, 20).unwrap();
    for older in [first, hello(2, 5, 9, 1), hello(2, 4, 100, 1)] {
        assert_eq!(peers.observe(older, 29, 1000), Err(Error::Stale));
    }
    assert_eq!(
        peers.registry(node(2), 29),
        Some(Address::Remote(RemoteAddress::new(node(2), registry(3))))
    );
    assert_eq!(peers.registry(node(2), 30), None);
    assert_eq!(peers.observe(first, 31, 10), Err(Error::Stale));
}

#[test]
fn service_replacement_and_new_boot_update_the_same_slot() {
    let mut peers = Peers::<1>::new(node(1));
    for (time, boot, sequence, generation) in [(0, 1, 4, 1), (1, 1, 5, 2), (2, 2, 1, 1)] {
        peers
            .observe(hello(2, boot, sequence, generation), time, 10)
            .unwrap();
        assert_eq!(
            peers.registry(node(2), time),
            Some(Address::Remote(RemoteAddress::new(
                node(2),
                registry(generation)
            )))
        );
    }
    assert_eq!(peers.observe(hello(2, 1, 6, 3), 3, 10), Err(Error::Stale));
}

#[test]
fn only_expired_slots_can_be_reused_by_a_different_node() {
    let mut peers = Peers::<1>::new(node(1));
    assert_eq!(
        peers.observe(hello(1, 1, 1, 1), 0, 10),
        Err(Error::SelfAnnouncement)
    );
    peers.observe(hello(2, 1, 1, 1), 0, 10).unwrap();
    assert_eq!(peers.observe(hello(3, 1, 1, 1), 9, 20), Err(Error::Full));
    assert!(peers.registry(node(2), 9).is_some());
    peers.observe(hello(3, 1, 1, 1), 10, 20).unwrap();
    assert!(peers.registry(node(2), 10).is_none());
    assert!(peers.registry(node(3), 10).is_some());
}

#[test]
fn invalid_leases_do_not_commit_a_sequence() {
    let mut peers = Peers::<1>::new(node(1));
    let incoming = hello(2, 1, 1, 1);
    assert_eq!(peers.observe(incoming, 1, 0), Err(Error::Invalid));
    assert_eq!(peers.observe(incoming, u64::MAX, 1), Err(Error::Invalid));
    assert!(peers.registry(node(2), u64::MAX).is_none());
    peers.observe(incoming, u64::MAX - 1, 1).unwrap();
}
