//! Fixed-width catalog requests for supervised remote workers.
//! Caller identity always comes from authenticated routing, never the payload.
use crate::{
    address::LocalAddress, name::Name, system_call_status::SystemCallStatus as Status, tag::Tag,
};

/// Public endpoint for authorized creation requests.
pub const SERVICE: Name = Name::from_static("Peer.Spawner");
/// Locally granted service that leases the echo role under the primary name.
pub const REPLICATOR: Name = Name::from_static("Peer.Replicator");
/// Public alias owned by the receiving Genesis.
pub const WORKER: Name = Name::from_static("Peer.Worker");
/// The sole approved local image role.
pub const ECHO_WORKER: u32 = 1;
/// Fixed worker memory ceiling in physical pages.
pub const WORKER_PAGES: u32 = 128;
/// Creation operation. The envelope correlation identifies an individual attempt.
pub const REQUEST: Tag = Tag::new(75, 1);
/// Correlated result from the same endpoint.
pub const RESPONSE: Tag = Tag::new(75, 2);
/// Bytes in each versioned request or response.
pub const SIZE: usize = 20;

/// A stable logical request across independent delivery attempts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    /// Strictly increasing per authorized node within one supervisor lifetime.
    pub number: u64,
    /// Catalog entry, never a kernel image or child role number.
    pub image: u32,
    /// Requested budget must match the catalog profile.
    pub pages: u32,
}

impl Request {
    /// Request the approved echo service.
    #[must_use]
    pub const fn echo(number: u64) -> Self {
        Self {
            number,
            image: ECHO_WORKER,
            pages: WORKER_PAGES,
        }
    }
    /// Canonical little-endian record.
    #[must_use]
    pub fn encode(self) -> [u8; SIZE] {
        let mut bytes = [0; SIZE];
        let (version, tail) = bytes.split_at_mut(4);
        version.copy_from_slice(b"JSP\x01");
        let (number, tail) = tail.split_at_mut(8);
        number.copy_from_slice(&self.number.to_le_bytes());
        let (image, pages) = tail.split_at_mut(4);
        image.copy_from_slice(&self.image.to_le_bytes());
        pages.copy_from_slice(&self.pages.to_le_bytes());
        bytes
    }
    /// Reject unknown versions, zero numbers and trailing data.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (number, tail) = bytes.strip_prefix(b"JSP\x01")?.split_first_chunk()?;
        let (image, pages) = tail.split_first_chunk()?;
        let number = u64::from_le_bytes(*number);
        if number == 0 {
            return None;
        }
        Some(Self {
            number,
            image: u32::from_le_bytes(*image),
            pages: u32::from_le_bytes(pages.try_into().ok()?),
        })
    }
}

/// Serialize a result. Only successful responses carry an actor address.
#[must_use]
pub fn response(result: Result<LocalAddress, Status>) -> [u8; SIZE] {
    let (status, packed) = match result {
        Ok(actor) => (Status::Accepted, actor.to_packed()),
        Err(error) => (error, 0),
    };
    let mut bytes = [0; SIZE];
    let (version, tail) = bytes.split_at_mut(4);
    version.copy_from_slice(b"JSR\x01");
    let (code, address) = tail.split_at_mut(8);
    code.copy_from_slice(&status.number().to_le_bytes());
    address.copy_from_slice(&packed.to_le_bytes());
    bytes
}

/// Decode only after matching the authenticated sender, response tag and correlation.
#[must_use]
pub fn outcome(bytes: &[u8]) -> Option<Result<LocalAddress, Status>> {
    let (code, address) = bytes.strip_prefix(b"JSR\x01")?.split_first_chunk()?;
    let status = Status::try_from(u64::from_le_bytes(*code)).ok()?;
    let packed = u64::from_le_bytes(address.try_into().ok()?);
    let actor = LocalAddress::from_packed(packed);
    if status == Status::Accepted {
        return (actor.generation_counter() != 0 && actor != crate::farewell::KERNEL_ADDRESS)
            .then_some(Ok(actor));
    }
    (packed == 0).then_some(Err(status))
}
