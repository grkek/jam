//! Reproduce the two deterministic guest exchanges with fresh launch material
//! so the trusted test harness can compare the capture and decrypt the records.
use super::{Child, write};
use distribution::{
    identity::Identity,
    remote::LIMIT,
    session::{CONFIGURATION_BYTES, Handshake, Session},
};
use zeroize::Zeroizing;

type Configuration = [u8; CONFIGURATION_BYTES];
pub(super) struct Audit {
    pub frames: Vec<Vec<u8>>,
    pub sessions: [Session; 2],
}

fn identifier(config: &Configuration) -> [u8; 33] {
    let (ed, rest) = config.split_first_chunk().expect("fixed configuration");
    let (lattice, _) = rest.split_first_chunk().expect("fixed configuration");
    Identity::from_seeds(ed, lattice)
        .credential()
        .identifier()
        .to_wire_bytes()
}

fn configure(configs: &mut [Configuration; 2]) {
    let mut pins = configs.each_ref().map(identifier);
    if pins[0] > pins[1] {
        configs.swap(0, 1);
        pins.swap(0, 1);
    }
    for (i, config) in configs.iter_mut().enumerate() {
        config[192..].copy_from_slice(&pins[1 - i]);
    }
}

pub(super) fn provision(guests: &mut [Child]) -> Result<Audit, String> {
    let mut configs = Zeroizing::new([[0; CONFIGURATION_BYTES]; 2]);
    crate::entropy::fill(configs.as_flattened_mut()).map_err(|e| e.to_string())?;
    configure(&mut configs);
    let audit = simulate(&configs).ok_or("hybrid handshake self-check failed")?;
    for (guest, config) in guests.iter_mut().zip(configs.iter()) {
        write(guest, config)?;
    }
    Ok(audit)
}

fn simulate(configs: &[Configuration; 2]) -> Option<Audit> {
    let mut pair = [Handshake::new(&configs[0])?, Handshake::new(&configs[1])?];
    let mut output = [0; LIMIT];
    let mut frames = vec![pair[0].start(&mut output)?.to_vec()];
    let mut sessions = [None, None];
    for index in 0..10 {
        let recipient = 1 - index % 2;
        let (length, session) = pair[recipient].advance(&frames[index], &mut output)?;
        if length != 0 {
            frames.push(output[..length].to_vec());
        }
        sessions[recipient] = session;
    }
    let [Some(client), Some(server)] = sessions else {
        return None;
    };
    Some(Audit {
        frames,
        sessions: [client, server],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use distribution::session::Purpose::{Directory, Message};

    fn fixture() -> [Configuration; 2] {
        let mut configs = [[11; CONFIGURATION_BYTES], [42; CONFIGURATION_BYTES]];
        configure(&mut configs);
        configs
    }

    #[test]
    fn hybrid_encryption_is_directional_and_authentication_precedes_replay_commit() {
        let configs = fixture();
        let Audit {
            frames,
            sessions: [mut sender, mut receiver],
        } = simulate(&configs).unwrap();
        assert_eq!(frames.len(), 10);
        assert!(frames.iter().all(|frame| frame.len() <= LIMIT));
        let mut output = [0; LIMIT];
        assert!(sender.seal(Message, &[1; LIMIT], &mut output).is_none());
        let packet = sender.seal(Message, &[0xa5; 1024], &mut output).unwrap();
        assert!(!packet.windows(16).any(|w| w == [0xa5; 16]));
        let mut buffer = [0; LIMIT];
        assert!(sender.open(Message, packet, &mut buffer).is_none());
        assert!(receiver.open(Directory, packet, &mut buffer).is_none());
        for offset in [0, 8, 16, packet.len() - 1] {
            let mut damaged = packet.to_vec();
            damaged[offset] ^= 1;
            assert!(receiver.open(Message, &damaged, &mut buffer).is_none());
        }
        assert!(
            receiver
                .open(Message, &packet[..packet.len() - 1], &mut buffer)
                .is_none()
        );
        assert_eq!(
            receiver.open(Message, packet, &mut buffer).unwrap(),
            [0xa5; 1024]
        );
        assert!(receiver.open(Message, packet, &mut buffer).is_none());
        let mut fresh = configs;
        fresh[0][64..160].fill(17);
        let mut other = simulate(&fresh).unwrap();
        assert!(
            other.sessions[1]
                .open(Message, packet, &mut buffer)
                .is_none()
        );
    }

    #[test]
    fn handshake_rejects_wrong_pin_scheme_bad_shares_and_out_of_order_input() {
        let configs = fixture();
        let mut legacy = configs[1];
        legacy[192] = 1;
        assert!(Handshake::new(&legacy).is_none());
        assert!(Handshake::new(&legacy[..224]).is_none());
        let mut buffer = [0; LIMIT];
        let offer = Handshake::new(&configs[0])
            .unwrap()
            .start(&mut buffer)
            .unwrap()
            .to_vec();
        let mut invalid = offer.clone();
        invalid[9..41].fill(0);
        let mut noncanonical = offer.clone();
        noncanonical[41..44].fill(255);
        let mut wrong_step = offer.clone();
        wrong_step[8] = 1;
        for frame in [
            wrong_step,
            noncanonical,
            invalid,
            offer[..offer.len() - 1].to_vec(),
        ] {
            let mut server = Handshake::new(&configs[1]).unwrap();
            assert!(server.advance(&frame, &mut buffer).is_none());
            assert!(server.advance(&offer, &mut buffer).is_none());
        }
    }

    #[test]
    fn altered_transcript_or_either_signature_prevents_session_release() {
        let configs = fixture();
        let audit = simulate(&configs).unwrap();
        // Server to client packets. The third contains the Ed25519 signature.
        for (fragment, offset) in [(1, 41), (3, 10), (5, 9 + 1984 - 1340), (9, 11)] {
            let mut client = Handshake::new(&configs[0]).unwrap();
            let mut buffer = [0; LIMIT];
            assert!(client.start(&mut buffer).is_some());
            for index in (1..10).step_by(2) {
                let mut bytes = audit.frames[index].clone();
                if index == fragment {
                    bytes[offset] ^= 1;
                }
                let result = client.advance(&bytes, &mut buffer);
                if index == 9 {
                    assert!(result.is_none());
                } else {
                    assert!(result.unwrap().1.is_none());
                }
            }
        }
    }
}

/// Host timings include both peers for a full exchange. The record tests
/// use a pre-established session and advance the sequence on every sample.
#[test]
#[ignore = "run through cargo xtask cryptography-benchmark"]
fn benchmark_hybrid_sessions() {
    use distribution::session::Purpose;
    use std::{hint::black_box, time::Instant};
    fn report(name: &str, mut samples: Vec<u128>) {
        samples.sort_unstable();
        let at = |p: usize| samples[(p * samples.len()).div_ceil(100) - 1];
        println!(
            "{name:<28} {:>7} {:>12} {:>12} {:>12}",
            samples.len(),
            at(50),
            at(95),
            at(99)
        );
    }
    let mut handshakes = Vec::new();
    let mut configurations = Zeroizing::new([[0; CONFIGURATION_BYTES]; 2]);
    for trial in 0..105 {
        crate::entropy::fill(configurations.as_flattened_mut()).unwrap();
        configure(&mut configurations);
        let start = Instant::now();
        let result = black_box(simulate(&configurations).unwrap());
        let elapsed = start.elapsed().as_nanos();
        assert_eq!(result.frames.len(), 10);
        if trial >= 5 {
            handshakes.push(elapsed);
        }
    }
    println!("JAM host / release / nanoseconds");
    println!(
        "{:<28} {:>7} {:>12} {:>12} {:>12}",
        "operation", "samples", "p50", "p95", "p99"
    );
    report("handshake_both_peers", handshakes);
    crate::entropy::fill(configurations.as_flattened_mut()).unwrap();
    configure(&mut configurations);
    let [mut sender, mut receiver] = simulate(&configurations).unwrap().sessions;
    let mut wire = [0; LIMIT];
    let mut plain = [0; LIMIT];
    for length in [128, 1024] {
        let mut seal = Vec::new();
        let mut open = Vec::new();
        let payload = vec![0x5a; length];
        for trial in 0..1010 {
            let start = Instant::now();
            let record = sender
                .seal(Purpose::Membership, black_box(&payload), &mut wire)
                .unwrap();
            let encryption = start.elapsed().as_nanos();
            let start = Instant::now();
            let body = receiver
                .open(Purpose::Membership, black_box(record), &mut plain)
                .unwrap();
            let decryption = start.elapsed().as_nanos();
            assert_eq!(body, payload);
            if trial >= 10 {
                seal.push(encryption);
                open.push(decryption);
            }
        }
        report(&format!("seal_{length}"), seal);
        report(&format!("open_{length}"), open);
    }
}
