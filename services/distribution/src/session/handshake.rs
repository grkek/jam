//! One fixed-size share and four bounded proof fragments per participant.
use super::{LIMIT, Session};
use crate::identity::{Credential, Identity, Proof};
use foundation::node_identifier::{IdentityScheme, NodeIdentifier};
use ml_kem::{EncapsulateDeterministic, EncodedSizeUser, KemCore, MlKem768, kem::Decapsulate};
use sha2::{Digest, Sha384};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

const DOMAIN: &[u8] = b"JAM/session/v1/X25519+MLKEM768/Ed25519+MLDSA65/SHA384/ChaCha20Poly1305";
const MAGIC: &[u8] = b"JAM-HS\x01";
const SHARE: usize = 1184 + 32;
const AUTH: usize = 32 + 1952 + 64 + 3309;
const CHUNK: usize = AUTH.div_ceil(4);
const LAST: u8 = 4;
/// Independent signing seeds, X25519 scalar, two KEM seeds, signing randomness and peer pin.
pub const CONFIGURATION_BYTES: usize = 6 * 32 + 33;

type EncapsulationKey = <MlKem768 as KemCore>::EncapsulationKey;

struct Secrets {
    ed: [u8; 32],
    lattice: [u8; 32],
    scalar: [u8; 32],
    coins: [u8; 32],
    rejection: [u8; 32],
    signing: [u8; 32],
}

impl Drop for Secrets {
    fn drop(&mut self) {
        self.ed.zeroize();
        self.lattice.zeroize();
        self.scalar.zeroize();
        self.coins.zeroize();
        self.rejection.zeroize();
        self.signing.zeroize();
    }
}

fn take<const N: usize>(bytes: &mut &[u8]) -> Option<[u8; N]> {
    let (head, tail) = bytes.split_first_chunk()?;
    *bytes = tail;
    Some(*head)
}

impl Secrets {
    #[inline(never)]
    fn identity(&self) -> Identity {
        Identity::from_seeds(&self.ed, &self.lattice)
    }

    #[inline(never)]
    fn offer(&self, share: &mut [u8; SHARE]) {
        let (_, key) =
            MlKem768::generate_deterministic((&self.coins).into(), (&self.rejection).into());
        share.split_at_mut(32).1.copy_from_slice(&key.as_bytes());
    }

    #[inline(never)]
    fn exchange(
        &self,
        client: bool,
        share: &mut [u8; SHARE],
        received: &[u8; SHARE],
    ) -> Option<Zeroizing<[u8; 64]>> {
        let (point, material) = received.split_first_chunk::<32>()?;
        let classical = StaticSecret::from(self.scalar).diffie_hellman(&PublicKey::from(*point));
        if !classical.was_contributory() {
            return None;
        }
        let mut secret = Zeroizing::new([0; 64]);
        let (first, last) = secret.split_at_mut(32);
        last.copy_from_slice(classical.as_bytes());
        let mut shared = if client {
            let (ciphertext, padding) = material.split_at_checked(1088)?;
            if padding.iter().any(|&b| b != 0) {
                return None;
            }
            let (key, _) =
                MlKem768::generate_deterministic((&self.coins).into(), (&self.rejection).into());
            key.decapsulate(ciphertext.try_into().ok()?).ok()?
        } else {
            // Reject noncanonical 12-bit polynomial coefficients before decoding.
            for triple in material.split_at_checked(1152)?.0.chunks_exact(3) {
                let &[a, b, c] = triple else { return None };
                let low = u16::from(a) | (u16::from(b & 15) << 8);
                let high = u16::from(b >> 4) | (u16::from(c) << 4);
                if low >= 3329 || high >= 3329 {
                    return None;
                }
            }
            let key = EncapsulationKey::from_bytes(material.try_into().ok()?);
            let (ct, shared) = key.encapsulate_deterministic((&self.coins).into()).ok()?;
            share.get_mut(32..1120)?.copy_from_slice(&ct);
            shared
        };
        first.copy_from_slice(&shared);
        shared.as_mut_slice().zeroize();
        Some(secret)
    }
}

/// One attempt per private configuration. Discard on error or timeout.
/// Caller supplies the trusted launch record separately from network input.
pub struct Handshake {
    own: NodeIdentifier,
    peer: NodeIdentifier,
    client: bool,
    secrets: Option<Secrets>,
    share: [u8; SHARE],
    outgoing: [u8; AUTH],
    incoming: [u8; AUTH],
    digest: [u8; 48],
    pending: Option<Session>,
    step: u8,
}

fn fragment(step: u8) -> Option<core::ops::Range<usize>> {
    if !(1..=LAST).contains(&step) {
        return None;
    }
    let start = usize::from(step - 1) * CHUNK;
    Some(start..AUTH.min(start + CHUNK))
}

impl Handshake {
    /// Load a trusted one-use provisioning record. Lower identifier initiates.
    #[must_use]
    pub fn new(mut config: &[u8]) -> Option<Self> {
        if config.len() != CONFIGURATION_BYTES {
            return None;
        }
        let secrets = Secrets {
            ed: take(&mut config)?,
            lattice: take(&mut config)?,
            scalar: take(&mut config)?,
            coins: take(&mut config)?,
            rejection: take(&mut config)?,
            signing: take(&mut config)?,
        };
        let peer = NodeIdentifier::from_wire_bytes(take(&mut config)?).ok()?;
        let own = secrets.identity().credential().identifier();
        if own == peer || peer.scheme() != IdentityScheme::Ed25519MlDsa65Sha256 {
            return None;
        }
        let client = own.to_wire_bytes() < peer.to_wire_bytes();
        let mut share = [0; SHARE];
        share
            .split_at_mut(32)
            .0
            .copy_from_slice(PublicKey::from(&StaticSecret::from(secrets.scalar)).as_bytes());
        if client {
            secrets.offer(&mut share);
        }
        Some(Self {
            own,
            peer,
            client,
            secrets: Some(secrets),
            share,
            outgoing: [0; AUTH],
            incoming: [0; AUTH],
            digest: [0; 48],
            pending: None,
            step: 0,
        })
    }

    /// Only the initiator sends a packet before receiving its peer's share.
    pub fn start<'a>(&self, output: &'a mut [u8; LIMIT]) -> Option<&'a [u8]> {
        if !self.client || self.step != 0 {
            return None;
        }
        self.packet(0, output)
    }

    fn packet<'a>(&self, step: u8, output: &'a mut [u8; LIMIT]) -> Option<&'a [u8]> {
        let body = if step == 0 {
            self.share.as_slice()
        } else {
            self.outgoing.get(fragment(step)?)?
        };
        let packet = output.get_mut(..MAGIC.len() + 2 + body.len())?;
        let (magic, rest) = packet.split_at_mut(MAGIC.len());
        magic.copy_from_slice(MAGIC);
        let (fields, payload) = rest.split_at_mut(2);
        fields.copy_from_slice(&[u8::from(self.client), step]);
        payload.copy_from_slice(body);
        Some(packet)
    }

    #[inline(never)]
    fn prepare(&mut self, received: &[u8; SHARE]) -> Option<()> {
        let secrets = self.secrets.take()?;
        let shared = secrets.exchange(self.client, &mut self.share, received)?;
        let (client, server, offer, response) = if self.client {
            (self.own, self.peer, &self.share, received)
        } else {
            (self.peer, self.own, received, &self.share)
        };
        self.digest = Sha384::new()
            .chain_update(DOMAIN)
            .chain_update(client.to_wire_bytes())
            .chain_update(server.to_wire_bytes())
            .chain_update(offer)
            .chain_update(response)
            .finalize()
            .into();
        self.pending = Some(Session::derive(self.own, self.peer, &self.digest, &shared)?);
        let identity = secrets.identity();
        let credential = identity.credential();
        let proof = identity.sign(&self.signature_input(self.client), &secrets.signing, DOMAIN)?;
        let mut rest = self.outgoing.as_mut_slice();
        for field in [
            credential.classical.as_slice(),
            &credential.lattice,
            &proof.classical,
            &proof.lattice,
        ] {
            let (dest, tail) = rest.split_at_mut_checked(field.len())?;
            dest.copy_from_slice(field);
            rest = tail;
        }
        Some(())
    }

    fn signature_input(&self, client: bool) -> [u8; 48] {
        Sha384::new()
            .chain_update(DOMAIN)
            .chain_update([u8::from(client)])
            .chain_update(self.digest)
            .finalize()
            .into()
    }

    #[inline(never)]
    fn authenticate(&self) -> Option<()> {
        let mut bytes = self.incoming.as_slice();
        let credential = Credential {
            classical: take(&mut bytes)?,
            lattice: take(&mut bytes)?,
        };
        if credential.identifier() != self.peer {
            return None;
        }
        let proof = Proof {
            classical: take(&mut bytes)?,
            lattice: take(&mut bytes)?,
        };
        credential
            .check_signatures(&self.signature_input(!self.client), &proof, DOMAIN)
            .then_some(())
    }

    /// Process exactly one expected fragment. Returns response length (zero
    /// for the final client step) and a session only after authentication.
    pub fn advance(
        &mut self,
        packet: &[u8],
        output: &mut [u8; LIMIT],
    ) -> Option<(usize, Option<Session>)> {
        let step = self.step;
        self.step = u8::MAX;
        let body = packet
            .strip_prefix(MAGIC)?
            .strip_prefix(&[u8::from(!self.client), step])?;
        if step == 0 {
            self.prepare(body.try_into().ok()?)?;
        } else {
            let target = self.incoming.get_mut(fragment(step)?)?;
            if target.len() != body.len() {
                return None;
            }
            target.copy_from_slice(body);
        }
        let established = if step == LAST {
            self.authenticate()?;
            Some(self.pending.take()?)
        } else {
            None
        };
        let reply = step + u8::from(self.client);
        let length = if reply > LAST {
            0
        } else {
            self.packet(reply, output)?.len()
        };
        self.step = step + 1;
        Some((length, established))
    }
}
