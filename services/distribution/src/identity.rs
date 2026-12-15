//! Transport-independent proof of possession for pre-pinned hybrid identities.
//! This proof is specific to enrollment. It does not establish session keys.

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use fips204::{
    ml_dsa_65::{KG, PK_LEN, PrivateKey, PublicKey, SIG_LEN},
    traits::{KeyGen, SerDes, Signer as _, Verifier},
};
use foundation::node_identifier::{
    IdentityScheme, NODE_IDENTIFIER_WIRE_BYTE_COUNT, NodeIdentifier,
};

const DOMAIN: &[u8] = b"JAM/enrollment\x01";
const LENGTH: usize = DOMAIN.len() + 2 * NODE_IDENTIFIER_WIRE_BYTE_COUNT + 32;

/// The two public keys are pinned together under one scheme-2 identifier.
#[derive(Clone)]
pub struct Credential {
    /// Encoded Ed25519 verification key.
    pub classical: [u8; 32],
    /// Encoded ML-DSA-65 verification key.
    pub lattice: [u8; PK_LEN],
}

/// Both signatures are mandatory.
#[derive(Clone)]
pub struct Proof {
    /// Ed25519 signature of the enrollment transcript.
    pub classical: [u8; 64],
    /// ML-DSA-65 signature of the same transcript.
    pub lattice: [u8; SIG_LEN],
}

/// A verifier issues a fresh nonce per attempt and consumes it once.
#[derive(Clone, Copy)]
pub struct Challenge {
    /// The intended verifier, pinned independently of the claimant.
    pub verifier: NodeIdentifier,
    /// Fresh, unpredictable verifier bytes.
    pub nonce: [u8; 32],
}

impl Challenge {
    fn transcript(self, claimant: NodeIdentifier) -> Option<[u8; LENGTH]> {
        if self.verifier.scheme() != IdentityScheme::Ed25519MlDsa65Sha256
            || self.verifier == claimant
            || self.nonce == [0; 32]
        {
            return None;
        }
        let mut message = [0; LENGTH];
        let bytes = DOMAIN
            .iter()
            .copied()
            .chain(claimant.to_wire_bytes())
            .chain(self.verifier.to_wire_bytes())
            .chain(self.nonce);
        for (out, byte) in message.iter_mut().zip(bytes) {
            *out = byte;
        }
        Some(message)
    }
}

/// Private enrollment material. Never serialize this into a network frame.
pub struct Identity {
    classical: SigningKey,
    lattice: PrivateKey,
    credential: Credential,
}

impl Identity {
    /// Use independent, uniformly random private seeds from trusted provisioning.
    #[must_use]
    pub fn from_seeds(classical: &[u8; 32], lattice: &[u8; 32]) -> Self {
        let classical = SigningKey::from_bytes(classical);
        let (public, lattice) = KG::keygen_from_seed(lattice);
        let credential = Credential {
            classical: classical.verifying_key().to_bytes(),
            lattice: public.into_bytes(),
        };
        Self {
            classical,
            lattice,
            credential,
        }
    }

    /// Public material for out-of-band pinning.
    #[must_use]
    pub const fn credential(&self) -> &Credential {
        &self.credential
    }

    /// Sign an enrollment challenge. Supply fresh signing randomness.
    #[must_use]
    pub fn prove(&self, challenge: Challenge, randomness: &[u8; 32]) -> Option<Proof> {
        let message = challenge.transcript(self.credential.identifier())?;
        self.sign(&message, randomness, DOMAIN)
    }

    pub(crate) fn sign(
        &self,
        message: &[u8],
        randomness: &[u8; 32],
        domain: &[u8],
    ) -> Option<Proof> {
        Some(Proof {
            classical: self.classical.sign(message).to_bytes(),
            lattice: self
                .lattice
                .try_sign_with_seed(randomness, message, domain)
                .ok()?,
        })
    }
}

impl Credential {
    /// This fingerprint alone is not evidence of ownership.
    #[must_use]
    pub fn identifier(&self) -> NodeIdentifier {
        NodeIdentifier::from_hybrid_public_keys(&self.classical, &self.lattice)
    }

    /// Require an independent pin and both signatures on the expected challenge.
    #[must_use]
    pub fn verify(&self, pin: NodeIdentifier, challenge: Challenge, proof: &Proof) -> bool {
        if pin != self.identifier() {
            return false;
        }
        let Some(message) = challenge.transcript(pin) else {
            return false;
        };
        self.check_signatures(&message, proof, DOMAIN)
    }

    pub(crate) fn check_signatures(&self, message: &[u8], proof: &Proof, domain: &[u8]) -> bool {
        let Ok(key) = VerifyingKey::from_bytes(&self.classical) else {
            return false;
        };
        if key.is_weak()
            || key
                .verify_strict(message, &Signature::from_bytes(&proof.classical))
                .is_err()
        {
            return false;
        }
        PublicKey::try_from_bytes(self.lattice)
            .is_ok_and(|key| key.verify(message, &proof.lattice, domain))
    }
}
