//! Polled modern `VirtIO` network interface for coherent, little-endian `AArch64`.
#![no_std]

#[cfg(target_arch = "aarch64")]
mod mmio;
#[cfg(target_arch = "aarch64")]
pub use mmio::{Interface, boot_entropy};

/// Local experimental `EtherType` used by JAM discovery.
pub const DISCOVERY_TYPE: [u8; 2] = 0x88b5_u16.to_be_bytes();
/// Destination, source and `EtherType` without VLAN tags.
pub const HEADER: usize = 14;
/// Ethernet II maximum without FCS.
pub const MAX_FRAME: usize = HEADER + 1500;
/// One Ethernet address.
pub type Mac = [u8; 6];

/// Whether an address identifies a single station.
#[must_use]
pub fn unicast(address: Mac) -> bool {
    address != [0; 6] && address.first().is_some_and(|byte| byte & 1 == 0)
}

/// Write one discovery broadcast without preamble or FCS. Discovery records
/// exceed the minimum Ethernet payload and need no padding.
///
/// # Errors
/// Rejects invalid source addresses, short buffers and unsupported sizes.
pub fn broadcast<'a>(source: Mac, payload: &[u8], output: &'a mut [u8]) -> Option<&'a [u8]> {
    if !unicast(source) || !(46..=1500).contains(&payload.len()) {
        return None;
    }
    let frame = output.get_mut(..HEADER + payload.len())?;
    let (destination, rest) = frame.split_at_mut(6);
    destination.fill(255);
    let (sender, rest) = rest.split_at_mut(6);
    sender.copy_from_slice(&source);
    let (kind, body) = rest.split_at_mut(2);
    kind.copy_from_slice(&DISCOVERY_TYPE);
    body.copy_from_slice(payload);
    Some(frame)
}

/// Extract a broadcast from another unicast source on this link.
#[must_use]
pub fn discovery_payload(local: Mac, frame: &[u8]) -> Option<&[u8]> {
    if !(60..=MAX_FRAME).contains(&frame.len()) {
        return None;
    }
    let rest = frame.strip_prefix(&[255; 6])?;
    let (sender, rest) = rest.split_at(6);
    let source: Mac = sender.try_into().ok()?;
    if source == local || !unicast(source) {
        return None;
    }
    rest.strip_prefix(&DISCOVERY_TYPE)
}

/// Write a JAM unicast for the discovered station.
pub fn directed<'a>(
    source: Mac,
    destination: Mac,
    payload: &[u8],
    output: &'a mut [u8],
) -> Option<&'a [u8]> {
    if source == destination || !unicast(destination) {
        return None;
    }
    let length = broadcast(source, payload, output)?.len();
    output.get_mut(..6)?.copy_from_slice(&destination);
    output.get(..length)
}

/// Accept only frames addressed to this interface by its selected peer.
#[must_use]
pub fn directed_payload(local: Mac, peer: Mac, frame: &[u8]) -> Option<&[u8]> {
    if !(60..=MAX_FRAME).contains(&frame.len())
        || peer == local
        || !unicast(peer)
        || !unicast(local)
    {
        return None;
    }
    frame
        .strip_prefix(&local)?
        .strip_prefix(&peer)?
        .strip_prefix(&DISCOVERY_TYPE)
}
