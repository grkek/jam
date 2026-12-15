//! Check the QEMU classic PCAP independently of the guest Ethernet codec.
use std::path::Path;

pub(super) struct Proof {
    pub(super) audit: super::secure::Audit,
    pub(super) applications: [u64; 2],
    pub(super) observer: u64,
    pub(super) accepted: Vec<u8>,
}

pub(super) fn verify(
    output: &Path,
    records: &[Vec<u8>; 2],
    proof: Option<&mut Proof>,
) -> Result<(), String> {
    let path = output.join(if proof.is_some() {
        "remote.pcap"
    } else {
        "discovery.pcap"
    });
    let capture = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let packets = check(&capture, records, proof.as_deref())?;
    if let Some(proof) = proof {
        let id = proof.validate(&packets)?;
        println!(
            "Remote snapshot passed: node 0 received node 1 statistics, 4 cores, correlation {id}"
        );
        println!(
            "Verified hybrid handshake (10 frames), encrypted discovery, 1024-byte echo and statistics (6 sealed records) in {}",
            path.display()
        );
    } else {
        println!("Verified both Ethernet broadcasts in {}", path.display());
    }
    Ok(())
}

fn check<'a>(
    bytes: &'a [u8],
    records: &[Vec<u8>; 2],
    proof: Option<&Proof>,
) -> Result<Vec<&'a [u8]>, String> {
    let mut directed = Vec::new();
    let mut handshake = 0;
    let (header, mut packets) = bytes.split_at_checked(24).ok_or("short PCAP header")?;
    let word = match header[..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] => u32::from_le_bytes,
        [0xa1, 0xb2, 0xc3, 0xd4] => u32::from_be_bytes,
        _ => return Err("unknown PCAP format".into()),
    };
    if word(header[20..24].try_into().map_err(|_| "missing link type")?) != 1 {
        return Err("expected Ethernet capture".into());
    }
    let mut seen = [false; 2];
    while !packets.is_empty() {
        let (packet, rest) = packets.split_at_checked(16).ok_or("short packet header")?;
        let captured = word(
            packet[8..12]
                .try_into()
                .map_err(|_| "missing packet length")?,
        ) as usize;
        if packet[8..12] != packet[12..16] || !(60..=1514).contains(&captured) {
            return Err("unexpected or truncated Ethernet frame".into());
        }
        let (frame, tail) = rest.split_at_checked(captured).ok_or("short packet data")?;
        packets = tail;
        if frame[6..11] != [0x52, 0x54, 0, 0x4a, 0x41] || frame[12..14] != [0x88, 0xb5] {
            return Err("unexpected Ethernet header".into());
        }
        let index = match frame[11] {
            1 => 0,
            2 => 1,
            _ => return Err("unknown source MAC".into()),
        };
        if let Some(expected) = proof.and_then(|p| p.audit.frames.get(handshake)) {
            if index != handshake % 2
                || frame[..6] != [0x52, 0x54, 0, 0x4a, 0x41, 2 - index as u8]
                || frame[14..] != **expected
            {
                return Err(format!("unexpected handshake packet {handshake}"));
            }
            handshake += 1;
            continue;
        }
        if proof.is_some()
            && [b"Peer.Echo".as_slice(), b"Peer.Statistics", &[0xa5; 32]]
                .iter()
                .any(|marker| frame.windows(marker.len()).any(|window| window == *marker))
        {
            return Err("plaintext in encrypted capture".into());
        }
        if frame[..6] != [255; 6] {
            let destination = [0x52, 0x54, 0, 0x4a, 0x41, if index == 0 { 2 } else { 1 }];
            if proof.is_none()
                || seen != [true, true]
                || frame[..6] != destination
                || directed.len() % 2 != index
                || directed.len() >= 4
            {
                return Err("unexpected unicast direction or order".into());
            }
            directed.push(&frame[14..]);
            continue;
        }
        if seen[index] || frame[14..] != records[index] {
            return Err(format!(
                "duplicate or mismatched announcement from node {index}"
            ));
        }
        seen[index] = true;
    }
    if seen != [true, true] {
        return Err("missing Ethernet broadcast".into());
    }
    Ok(directed)
}

impl Proof {
    fn validate(&mut self, packets: &[&[u8]]) -> Result<u64, String> {
        if packets.len() != 4 || self.accepted.len() != 88 {
            return Err("incomplete remote exchange".into());
        }
        let id = u64::from_le_bytes(
            self.accepted[..8]
                .try_into()
                .map_err(|_| "bad correlation")?,
        );
        if id != 3 {
            return Err("invalid remote correlation".into());
        }
        let statistics = &self.accepted[8..];
        if statistics[..8] != 1u64.to_le_bytes() || statistics[48..56] != 4u64.to_le_bytes() {
            return Err("expected a version-one snapshot from the four-core guest".into());
        }
        let [client, echo] = self.applications;
        let binary = [0xa5; 1024];
        let operations = [
            (client, echo, (73u64 << 16) | 1, 2u64, binary.as_slice()),
            (echo, client, (73 << 16) | 2, 2, binary.as_slice()),
            (client, self.observer, (0x4a41 << 16) | 5, id, &[]),
            (self.observer, client, (0x4a41 << 16) | 6, id, statistics),
        ];
        for (step, (source, target, operation, correlation, body)) in
            operations.into_iter().enumerate()
        {
            let index = step % 2;
            let mut clear = [0; distribution::remote::LIMIT];
            let message = self.audit.sessions[1 - index]
                .open(
                    distribution::session::Purpose::Message,
                    packets[step],
                    &mut clear,
                )
                .ok_or("invalid unicast authentication tag")?;
            let sequence =
                u64::from_be_bytes(packets[step][8..16].try_into().map_err(|_| "bad counter")?);
            let mut expected = b"JAM\x03".to_vec();
            for word in [source, target, operation, correlation] {
                expected.extend(word.to_le_bytes())
            }
            expected.extend(body);
            if sequence != 2 + (step / 2) as u64 || message != expected {
                return Err(format!("wrong remote packet at step {}", step + 1));
            }
        }
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn requires_both_distinct_complete_announcements() {
        let records = [vec![1; 61], vec![2; 61]];
        let mut capture = vec![0; 24];
        capture[..4].copy_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        capture[20] = 1;
        for source in [2, 1] {
            assert!(check(&capture, &records, None).is_err());
            capture.extend([0; 8]);
            capture.extend([75, 0, 0, 0, 75, 0, 0, 0]);
            capture.extend([255; 6]);
            capture.extend([0x52, 0x54, 0, 0x4a, 0x41, source, 0x88, 0xb5]);
            capture.extend([source; 61]);
        }
        assert!(check(&capture, &records, None).is_ok());
        for length in 0..capture.len() {
            assert!(check(&capture[..length], &records, None).is_err());
        }
        let mut duplicate = capture.clone();
        duplicate.extend(&capture[24..]);
        assert!(check(&duplicate, &records, None).is_err());
        for offset in [20, 32, 36, 40, 46, 51, 52, 54] {
            let mut bad = capture.clone();
            bad[offset] ^= 1;
            assert!(check(&bad, &records, None).is_err());
        }
    }
}
