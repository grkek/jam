//! Resolve a service through Genesis and Registry, then send directly from
//! the caller. Only directory traffic uses the private lookup correlations.
use crate::{
    execution::{monotonic_nanoseconds, yield_execution},
    inbox::{self, MessageSelector},
    registry,
};
use core::sync::atomic::{AtomicU64, Ordering};
use foundation::{
    address::{Address, LocalAddress},
    messaging::{MAXIMUM_PAYLOAD_BYTE_COUNT, RECEIVED_HEADER_BYTE_COUNT},
    name::Name,
    system_call_status::SystemCallStatus as Status,
    tag::Tag,
    user_land::{REGISTRY_NAME, RESOLVED},
};

// Each actor has its own writable image. Never reuse a timed-out lookup's
// correlation for a later call, even if the application reuses its own.
static NEXT_LOOKUP: AtomicU64 = AtomicU64::new(1 << 63);

fn remaining(deadline: u64) -> Result<(), Status> {
    if monotonic_nanoseconds()? >= deadline {
        return Err(Status::TimedOut);
    }
    Ok(())
}

fn lookup(
    caller: LocalAddress,
    directory: LocalAddress,
    name: Name,
    deadline: u64,
) -> Result<LocalAddress, Status> {
    if caller == directory {
        // A synchronous lookup cannot service its own directory request.
        return Err(Status::WouldBlock);
    }
    remaining(deadline)?;
    let correlation = NEXT_LOOKUP.fetch_add(1, Ordering::Relaxed);
    registry::lookup(directory, name, correlation).map_err(|error| error.status)?;
    let selector = MessageSelector {
        sender: Some(directory),
        tag: Some(RESOLVED),
        correlation: Some(correlation),
    };
    let mut record = [0; RECEIVED_HEADER_BYTE_COUNT + 8];
    loop {
        remaining(deadline)?;
        match inbox::receive_message(selector, &mut record) {
            Ok(reply) => {
                return registry::resolved(&reply, directory, correlation)?
                    .ok_or(Status::ActorNotFound);
            }
            Err(error) if error.status == Status::WouldBlock => yield_execution()?,
            Err(error) => return Err(error.status),
        }
    }
}

/// Resolve a fresh address using one time budget across both lookups.
/// Reserve the upper half of directory correlations for this helper.
/// A late reply can still arrive in the caller's ordinary inbox.
///
/// # Errors
/// Returns `ActorNotFound` for a miss, `TimedOut` when the budget expires,
/// `WouldBlock` for a lookup requiring a reply from oneself, or a runtime error.
pub fn resolve(name: Name, timeout_nanoseconds: u64) -> Result<Address, Status> {
    if name.is_unnamed() {
        return Err(Status::InvalidArgument);
    }
    let deadline = monotonic_nanoseconds()?.saturating_add(timeout_nanoseconds);
    remaining(deadline)?;
    let genesis =
        inbox::find_actor_by_name(Name::GENESIS.as_str()).map_err(|error| error.status)?;
    if name == Name::GENESIS {
        remaining(deadline)?;
        return Ok(Address::Local(genesis));
    }
    let caller = inbox::current_address().map_err(|error| error.status)?;
    let directory = lookup(caller, genesis, REGISTRY_NAME, deadline)?;
    let target = if name == REGISTRY_NAME {
        directory
    } else {
        match lookup(caller, directory, name, deadline) {
            Ok(target) => {
                #[cfg(feature = "placement")]
                if name.as_str().starts_with("Peer.") {
                    match remote::resolve(caller, name, deadline, Some(target)) {
                        Ok(remote) => return Ok(remote),
                        Err(Status::TimedOut) => return Err(Status::TimedOut),
                        Err(_) => (),
                    }
                }
                target
            }
            #[cfg(feature = "remote")]
            Err(Status::ActorNotFound) => return remote::resolve(caller, name, deadline, None),
            Err(error) => return Err(error),
        }
    };
    remaining(deadline)?;
    Ok(Address::Local(target))
}

/// Send to an already resolved address without another lookup.
///
/// # Errors
/// Remote acceptance means queued at the local gateway. Propagates local
/// admission errors and rejects remote routes in images without distribution.
pub fn tell_address(
    destination: Address,
    tag: Tag,
    correlation: u64,
    payload: &[u8],
) -> Result<(), Status> {
    match destination {
        Address::Local(actor) => {
            inbox::tell_actor(actor, tag, correlation, payload).map_err(|error| error.status)
        }
        #[cfg(feature = "remote")]
        Address::Remote(_) => remote::send(destination, tag, correlation, payload),
        #[cfg(not(feature = "remote"))]
        Address::Remote(_) => Err(Status::UnsupportedOperation),
    }
}

/// Resolve a name and send once. Returns the destination for reply matching.
/// Acceptance does not guarantee processing if the target exits concurrently.
///
/// # Errors
/// Rejects oversized payloads and propagates lookup and send failures.
pub fn tell_named_actor(
    name: Name,
    tag: Tag,
    correlation: u64,
    payload: &[u8],
    timeout_nanoseconds: u64,
) -> Result<Address, Status> {
    if payload.len() > MAXIMUM_PAYLOAD_BYTE_COUNT {
        return Err(Status::InvalidArgument);
    }
    let destination = resolve(name, timeout_nanoseconds)?;
    tell_address(destination, tag, correlation, payload)?;
    Ok(destination)
}

/// A local or authenticated remote message with its original reply address.
pub struct RoutedMessage<'a> {
    /// Reply with `tell_address` using this endpoint.
    pub sender: Address,
    /// Application operation.
    pub tag: Tag,
    /// Original application correlation.
    pub correlation: u64,
    /// Borrowed application bytes.
    pub payload: &'a [u8],
}

/// Decode a message after receiving it. The kernel-authenticated local sender
/// must be System Steward for an inbound envelope to represent a remote actor.
///
/// # Errors
/// Rejects malformed or impersonated inbound envelopes.
pub fn decode_received<'a>(
    message: &inbox::ReceivedMessage<'a>,
) -> Result<RoutedMessage<'a>, Status> {
    #[cfg(feature = "remote")]
    if message.tag == foundation::user_land::INBOUND {
        if message.sender != remote::gateway()? {
            return Err(Status::PermissionDenied);
        }
        return remote::decode(message.payload, message.correlation);
    }
    Ok(RoutedMessage {
        sender: Address::Local(message.sender),
        tag: message.tag,
        correlation: message.correlation,
        payload: message.payload,
    })
}

#[cfg(feature = "remote")]
pub mod remote {
    //! Local envelope codec shared with the user_land gateway.
    use super::{
        Address, LocalAddress, MessageSelector, NEXT_LOOKUP, Name, Ordering,
        RECEIVED_HEADER_BYTE_COUNT, RoutedMessage, Status, Tag, inbox, remaining, yield_execution,
    };
    use foundation::{
        address::ADDRESS_WIRE_BYTE_COUNT,
        user_land::{
            OUTBOUND, REMOTE_LOOKUP, REMOTE_PAYLOAD_LIMIT, REMOTE_RESOLVED, SYSTEM_STEWARD,
        },
    };
    /// Address, tag and application body. Correlation remains in local metadata.
    pub const LIMIT: usize = ADDRESS_WIRE_BYTE_COUNT + 8 + REMOTE_PAYLOAD_LIMIT;
    pub(super) fn gateway() -> Result<LocalAddress, Status> {
        inbox::find_actor_by_name(SYSTEM_STEWARD.as_str()).map_err(|error| error.status)
    }
    pub(super) fn resolve(
        caller: LocalAddress,
        name: Name,
        deadline: u64,
        local: Option<LocalAddress>,
    ) -> Result<Address, Status> {
        remaining(deadline)?;
        let steward = gateway()?;
        if caller == steward {
            return Err(Status::WouldBlock);
        }
        let correlation = NEXT_LOOKUP.fetch_add(1, Ordering::Relaxed);
        let mut query = [0; 8 + foundation::name::MAXIMUM_NAME_BYTE_COUNT];
        let key = name.as_str().as_bytes();
        let (tag, payload) = if let Some(target) = local {
            let (packed, tail) = query.split_at_mut(8);
            packed.copy_from_slice(&target.to_packed().to_le_bytes());
            tail.split_at_mut(key.len()).0.copy_from_slice(key);
            (
                foundation::user_land::COMPARE_PROVIDER,
                query.split_at(8 + key.len()).0,
            )
        } else {
            (REMOTE_LOOKUP, key)
        };
        inbox::tell_actor(steward, tag, correlation, payload).map_err(|e| e.status)?;
        let selector = MessageSelector {
            sender: Some(steward),
            tag: Some(REMOTE_RESOLVED),
            correlation: Some(correlation),
        };
        let mut record = [0; RECEIVED_HEADER_BYTE_COUNT + ADDRESS_WIRE_BYTE_COUNT];
        loop {
            remaining(deadline)?;
            match inbox::receive_message(selector, &mut record) {
                Ok(reply) => {
                    remaining(deadline)?;
                    if reply.payload.is_empty() {
                        return Err(Status::ActorNotFound);
                    }
                    return address(reply.payload);
                }
                Err(error) if error.status == Status::WouldBlock => yield_execution()?,
                Err(error) => return Err(error.status),
            }
        }
    }
    fn address(bytes: &[u8]) -> Result<Address, Status> {
        match Address::from_wire_bytes(bytes) {
            Ok(actor @ Address::Remote(endpoint))
                if bytes.len() == ADDRESS_WIRE_BYTE_COUNT
                    && endpoint.local_address().generation_counter() != 0
                    && endpoint.local_address() != foundation::farewell::KERNEL_ADDRESS =>
            {
                Ok(actor)
            }
            _ => Err(Status::InvalidArgument),
        }
    }
    /// Decode a routing envelope. Callers must authenticate its source separately.
    ///
    /// # Errors
    /// Rejects invalid endpoints, truncation and oversized bodies.
    pub fn decode(bytes: &[u8], correlation: u64) -> Result<RoutedMessage<'_>, Status> {
        let (endpoint, rest) = bytes
            .split_at_checked(ADDRESS_WIRE_BYTE_COUNT)
            .ok_or(Status::InvalidArgument)?;
        let (tag, payload) = rest.split_first_chunk().ok_or(Status::InvalidArgument)?;
        if payload.len() > REMOTE_PAYLOAD_LIMIT {
            return Err(Status::InvalidArgument);
        }
        Ok(RoutedMessage {
            sender: address(endpoint)?,
            tag: Tag::from_raw(u64::from_le_bytes(*tag)),
            correlation,
            payload,
        })
    }
    /// Encode one routing envelope without allocation.
    pub fn encode<'a>(
        endpoint: Address,
        tag: Tag,
        payload: &[u8],
        output: &'a mut [u8; LIMIT],
    ) -> Option<&'a [u8]> {
        let (head, rest) = output.split_at_mut(ADDRESS_WIRE_BYTE_COUNT);
        head.copy_from_slice(&endpoint.to_wire_bytes());
        let (operation, body) = rest.split_at_mut(8);
        operation.copy_from_slice(&tag.raw().to_le_bytes());
        body.get_mut(..payload.len())?.copy_from_slice(payload);
        output.get(..ADDRESS_WIRE_BYTE_COUNT + 8 + payload.len())
    }
    pub(super) fn send(
        destination: Address,
        tag: Tag,
        correlation: u64,
        payload: &[u8],
    ) -> Result<(), Status> {
        address(&destination.to_wire_bytes())?;
        let mut output = [0; LIMIT];
        let bytes =
            encode(destination, tag, payload, &mut output).ok_or(Status::InvalidArgument)?;
        inbox::tell_actor(gateway()?, OUTBOUND, correlation, bytes).map_err(|e| e.status)
    }
}
