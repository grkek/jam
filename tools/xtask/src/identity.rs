//! Ephemeral host drill. Never reads or changes persistent SWIM station keys.
use distribution::identity::{Challenge, Identity};
use zeroize::Zeroizing;

fn generate(fill: impl FnOnce(&mut [u8]) -> std::io::Result<()>) -> std::io::Result<Identity> {
    let mut seeds = Zeroizing::new([[0; 32]; 2]);
    fill(seeds.as_flattened_mut())?;
    Ok(Identity::from_seeds(&seeds[0], &seeds[1]))
}

fn drill() -> std::io::Result<()> {
    let claimant = generate(crate::entropy::fill)?;
    let verifier = generate(crate::entropy::fill)?;
    let credential = claimant.credential();
    let pin = credential.identifier();
    let mut challenge = Challenge {
        verifier: verifier.credential().identifier(),
        nonce: [0; 32],
    };
    crate::entropy::fill(&mut challenge.nonce)?;
    let mut randomness = Zeroizing::new([0; 32]);
    crate::entropy::fill(&mut randomness[..])?;
    let proof = claimant
        .prove(challenge, &randomness)
        .ok_or_else(|| std::io::Error::other("enrollment signing failed"))?;
    let mut changed = challenge;
    changed.nonce[0] ^= 1;
    let mut invalid = proof.clone();
    invalid.classical[0] ^= 1;
    let mut altered = proof.clone();
    altered.lattice[0] ^= 1;
    if !credential.verify(pin, challenge, &proof)
        || credential.verify(pin, changed, &proof)
        || credential.verify(pin, challenge, &invalid)
        || credential.verify(pin, challenge, &altered)
        || credential.verify(
            distribution::remote::identity(&credential.classical),
            challenge,
            &proof,
        )
    {
        return Err(std::io::Error::other("hybrid identity check failed"));
    }
    println!("Ephemeral hybrid identity {pin}");
    println!(
        "Verified Ed25519 + ML-DSA-65. Rejected changed challenge, either damaged signature and legacy pin."
    );
    println!(
        "Public keys {} bytes, signatures {} bytes.",
        credential.classical.len() + credential.lattice.len(),
        proof.classical.len() + proof.lattice.len()
    );
    Ok(())
}

pub(super) fn run() -> Result<(), String> {
    drill().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_entropy_failure_aborts_generation() {
        assert!(
            generate(|bytes| {
                bytes[..32].fill(17);
                Err(std::io::Error::other("entropy unavailable"))
            })
            .is_err()
        );
    }

    #[test]
    fn requires_both_signatures_and_expected_challenge() {
        drill().unwrap();
    }

    #[test]
    fn binds_both_keys_and_verifier() {
        let claimant = Identity::from_seeds(&[1; 32], &[2; 32]);
        let credential = claimant.credential();
        let pin = credential.identifier();
        let verifier = Identity::from_seeds(&[3; 32], &[4; 32]);
        let mut challenge = Challenge {
            verifier: verifier.credential().identifier(),
            nonce: [5; 32],
        };
        let proof = claimant.prove(challenge, &[6; 32]).unwrap();
        let restored = Identity::from_seeds(&[1; 32], &[2; 32]);
        assert!(restored.credential().verify(pin, challenge, &proof));
        let mut substituted = credential.clone();
        substituted.lattice = verifier.credential().lattice;
        assert_ne!(substituted.identifier(), pin);
        assert!(!substituted.verify(pin, challenge, &proof));
        challenge.verifier = substituted.identifier();
        assert!(!credential.verify(pin, challenge, &proof));
        challenge.verifier = pin;
        assert!(claimant.prove(challenge, &[7; 32]).is_none());
        challenge.verifier = distribution::remote::identity(&credential.classical);
        assert!(claimant.prove(challenge, &[7; 32]).is_none());
        challenge.verifier = verifier.credential().identifier();
        challenge.nonce = [0; 32];
        assert!(claimant.prove(challenge, &[7; 32]).is_none());
    }
}
