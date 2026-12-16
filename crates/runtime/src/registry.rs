//! Nonblocking requests for the local directory. Match the reply by sender,
//! tag and correlation in the caller's ordinary receive loop.
use crate::inbox::{MessagingError, ReceivedMessage, find_actor_by_name, tell_actor};
use foundation::{
    address::LocalAddress,
    name::Name,
    system_call_status::SystemCallStatus,
    user_land::{LOOKUP, REGISTRY_NAME, RESOLVED},
};

/// Ask the current Genesis for its Registry. Returns the expected reply sender.
///
/// # Errors
/// Propagates name resolution and delivery errors.
pub fn discover(correlation: u64) -> Result<LocalAddress, MessagingError> {
    let genesis = find_actor_by_name(Name::GENESIS.as_str())?;
    lookup(genesis, REGISTRY_NAME, correlation)?;
    Ok(genesis)
}

/// Ask a directory for a local name.
///
/// # Errors
/// Rejects unnamed keys and propagates delivery errors.
pub fn lookup(directory: LocalAddress, name: Name, correlation: u64) -> Result<(), MessagingError> {
    if name.is_unnamed() {
        return Err(MessagingError {
            status: SystemCallStatus::InvalidArgument,
            required_byte_count: 0,
        });
    }
    tell_actor(directory, LOOKUP, correlation, name.as_str().as_bytes())
}

/// Decode a matched reply. Zero denotes an absent name.
///
/// # Errors
/// Rejects unrelated replies, invalid lengths and impossible generations.
pub fn resolved(
    message: &ReceivedMessage<'_>,
    sender: LocalAddress,
    correlation: u64,
) -> Result<Option<LocalAddress>, SystemCallStatus> {
    if message.sender != sender || message.correlation != correlation || message.tag != RESOLVED {
        return Err(SystemCallStatus::InvalidArgument);
    }
    let packed = u64::from_le_bytes(
        message
            .payload
            .try_into()
            .map_err(|_| SystemCallStatus::InvalidArgument)?,
    );
    let address = LocalAddress::from_packed(packed);
    if packed == 0 {
        Ok(None)
    } else if address.generation_counter() == 0 {
        Err(SystemCallStatus::MalformedAddress)
    } else {
        Ok(Some(address))
    }
}
