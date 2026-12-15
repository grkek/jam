//! Ethernet II framing boundaries for the two-node link.
use virtio_network::{MAX_FRAME, broadcast, discovery_payload};
const LEFT: [u8; 6] = [0x52, 0x54, 0, 0x4a, 0x41, 1];
const RIGHT: [u8; 6] = [0x52, 0x54, 0, 0x4a, 0x41, 2];

#[test]
fn discovery_is_an_untagged_broadcast_with_an_unchanged_payload() {
    let mut bytes = [0; MAX_FRAME];
    let record = [42; 61];
    let frame = broadcast(LEFT, &record, &mut bytes).unwrap();
    assert_eq!(frame.len(), 75);
    assert_eq!(&frame[..6], &[255; 6]);
    assert_eq!(&frame[6..12], &LEFT);
    assert_eq!(&frame[12..14], &[0x88, 0xb5]);
    assert_eq!(discovery_payload(RIGHT, frame), Some(record.as_slice()));
    assert_eq!(discovery_payload(LEFT, frame), None);
}

#[test]
fn invalid_station_addresses_and_other_protocols_are_ignored() {
    let mut bytes = [0; MAX_FRAME];
    for invalid in [[0; 6], [255; 6], [1, 2, 3, 4, 5, 6]] {
        assert!(broadcast(invalid, &[0; 61], &mut bytes).is_none());
    }
    for (offset, value) in [(0, 0), (6, 1), (12, 8), (13, 0)] {
        broadcast(LEFT, &[0; 61], &mut bytes).unwrap();
        bytes[offset] = value;
        assert_eq!(discovery_payload(RIGHT, &bytes[..75]), None);
    }
}

#[test]
fn size_limits_exclude_fcs_and_never_truncate() {
    let mut bytes = [0; MAX_FRAME + 1];
    for size in [46, 1500] {
        let record = vec![3; size];
        let frame = broadcast(LEFT, &record, &mut bytes).unwrap();
        assert_eq!(discovery_payload(RIGHT, frame), Some(record.as_slice()));
    }
    assert!(broadcast(LEFT, &[0; 45], &mut bytes).is_none());
    assert!(broadcast(LEFT, &[0; 1501], &mut bytes).is_none());
    assert!(broadcast(LEFT, &[0; 61], &mut bytes[..74]).is_none());
    assert!(discovery_payload(RIGHT, &bytes).is_none());
    for length in 0..60 {
        assert!(discovery_payload(RIGHT, &bytes[..length]).is_none());
    }
}
