//! Signed transport and export boundaries. Keys below are disposable fixtures.
use distribution::{
    Announcement,
    remote::{Channel, Exports, LIMIT, identity, public_key, verify},
};
use foundation::{address::LocalAddress, farewell::KERNEL_ADDRESS, name::Name};
use virtio_network::{directed, directed_payload};

fn config(own: u8, peer: u8, session: u8) -> Vec<u8> {
    let mut bytes = vec![own; 32];
    bytes.extend(public_key(&[peer; 32]));
    bytes.extend([session; 16]);
    bytes
}

#[test]
fn wrong_pin_reflection_stale_session_and_replay_are_rejected() {
    let mut sender = Channel::new(&config(1, 2, 3)).unwrap();
    let mut receiver = Channel::new(&config(2, 1, 3)).unwrap();
    let mut storage = [0; LIMIT];
    let frame = sender.seal(b"payload", &mut storage).unwrap();
    assert_eq!(sender.own(), receiver.peer());
    assert!(sender.open(frame).is_none());
    for invalid in [config(2, 4, 3), config(4, 1, 3), config(2, 1, 4)] {
        assert!(Channel::new(&invalid).unwrap().open(frame).is_none());
    }
    for end in 0..frame.len() {
        assert!(receiver.open(&frame[..end]).is_none());
    }
    for offset in 0..frame.len() {
        let mut damaged = frame.to_vec();
        damaged[offset] ^= 1;
        assert!(receiver.open(&damaged).is_none());
    }
    assert_eq!(receiver.open(frame), Some(b"payload".as_slice()));
    assert!(receiver.open(frame).is_none());
    assert!(
        verify(
            &public_key(&[1; 32]),
            &public_key(&[2; 32]),
            &[3; 16],
            b"payload"
        )
        .is_none()
    );
}

#[test]
fn gaps_are_allowed_but_reordering_cannot_roll_back_the_sequence() {
    let mut tx = Channel::new(&config(1, 2, 3)).unwrap();
    let mut rx = Channel::new(&config(2, 1, 3)).unwrap();
    let mut storage = [0; LIMIT];
    assert!(tx.seal(&[0; LIMIT], &mut storage).is_none());
    let first = tx.seal(b"first", &mut storage).unwrap().to_vec();
    let second = tx.seal(b"second", &mut storage).unwrap();
    assert_eq!(rx.open(second), Some(b"second".as_slice()));
    assert!(rx.open(&first).is_none());
}

#[test]
fn reject_invalid_provisioning() {
    assert!(Channel::new(&config(1, 1, 3)).is_none());
    assert!(Channel::new(&[0; 80]).is_none());
    for len in [0, 32, 64, 79, 81] {
        assert!(Channel::new(&vec![1; len]).is_none())
    }
}

#[test]
fn directory_binds_the_signer_name_and_generation() {
    let node = identity(&public_key(&[1; 32]));
    let actor = LocalAddress::new(5, 2);
    let name = Name::from_static("Image.Processor");
    let announcement = Announcement::new(node, 1, 1, LocalAddress::new(3, 1)).unwrap();
    let mut exports = Exports::default();
    assert!(exports.insert(name, KERNEL_ADDRESS).is_none());
    assert!(exports.insert(name, LocalAddress::new(5, 0)).is_none());
    exports.insert(name, actor).unwrap();
    assert!(exports.insert(name, actor).is_none());
    let mut buffer = [0; 512];
    let bytes = exports.encode(announcement, &mut buffer).unwrap();
    assert!(Exports::decode(bytes, identity(&public_key(&[2; 32]))).is_none());
    assert!(Exports::decode(&bytes[..bytes.len() - 1], node).is_none());
    let (_, decoded) = Exports::decode(bytes, node).unwrap();
    assert_eq!(decoded.lookup(b"Image.Processor"), Some(actor));
    assert_eq!(decoded.lookup(b"Image.processor"), None);
    assert!(!decoded.contains(LocalAddress::new(5, 1)));
}

#[test]
fn unicast_filters_both_ethernet_endpoints() {
    let left = [2, 1, 2, 3, 4, 5];
    let right = [2, 1, 2, 3, 4, 6];
    let other = [2, 1, 2, 3, 4, 7];
    let mut storage = [0; 512];
    let payload = [7; 94];
    let frame = directed(left, right, &payload, &mut storage).unwrap();
    assert_eq!(
        directed_payload(right, left, frame),
        Some(payload.as_slice())
    );
    assert_eq!(directed_payload(other, left, frame), None);
    assert_eq!(directed_payload(right, other, frame), None);
    assert_eq!(directed_payload(left, right, frame), None);
    assert!(directed(left, left, &payload, &mut storage).is_none());
    assert!(directed(left, [255; 6], &payload, &mut storage).is_none());
}
