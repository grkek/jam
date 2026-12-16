//! Run the routing code with a deterministic clock and scripted directory replies.
#[path = "../../crates/runtime/src/routing.rs"]
mod routing;

use foundation::{
    address::{Address, LocalAddress, RemoteAddress},
    messaging::MAXIMUM_PAYLOAD_BYTE_COUNT,
    name::Name,
    node_identifier::NodeIdentifier,
    system_call_status::SystemCallStatus as Status,
    tag::Tag,
    user_land::{REGISTRY_NAME, RESOLVED},
};
use runtime::inbox::{MessagingError, ReceivedMessage};
use std::cell::RefCell;

const GENESIS: LocalAddress = LocalAddress::new(2, 1);
const DIRECTORY: LocalAddress = LocalAddress::new(3, 1);
const CLIENT: LocalAddress = LocalAddress::new(7, 1);
const SERVICE: Name = Name::from_static("Image.Processor");
const REQUEST: Tag = Tag::new(42, 1);

#[derive(Default)]
struct Scenario {
    #[cfg(feature = "remote")]
    peer: Option<Address>,
    now: u64,
    delay: u64,
    caller: Option<LocalAddress>,
    target: Option<LocalAddress>,
    rejection: Option<Status>,
    replies: Vec<(LocalAddress, u64, u64, u64)>,
    attempts: Vec<(LocalAddress, Tag, u64, Vec<u8>)>,
}

thread_local! { static SCENARIO: RefCell<Scenario> = RefCell::default(); }

fn error(status: Status) -> MessagingError {
    MessagingError {
        status,
        required_byte_count: 0,
    }
}

mod execution {
    use super::*;
    pub fn monotonic_nanoseconds() -> Result<u64, Status> {
        Ok(SCENARIO.with_borrow(|state| state.now))
    }
    pub fn yield_execution() -> Result<(), Status> {
        SCENARIO.with_borrow_mut(|state| state.now += 1);
        Ok(())
    }
}

mod registry {
    use super::*;
    pub use runtime::registry::resolved;
    pub fn lookup(
        sender: LocalAddress,
        name: Name,
        correlation: u64,
    ) -> Result<(), MessagingError> {
        SCENARIO.with_borrow_mut(|state| {
            let packed = if sender == GENESIS {
                assert!(name == REGISTRY_NAME);
                DIRECTORY.to_packed()
            } else {
                assert_eq!(sender, DIRECTORY);
                assert!(name == SERVICE || name.as_str() == "Peer.Image");
                state.target.map_or(0, LocalAddress::to_packed)
            };
            state
                .replies
                .push((sender, correlation, packed, state.now + state.delay));
        });
        Ok(())
    }
}

mod inbox {
    use super::*;
    pub use runtime::inbox::{MessageSelector, ReceivedMessage};
    pub fn find_actor_by_name(name: &str) -> Result<LocalAddress, MessagingError> {
        #[cfg(feature = "remote")]
        if name == foundation::user_land::SYSTEM_STEWARD.as_str() {
            return Ok(STEWARD);
        }
        assert_eq!(name, Name::GENESIS.as_str());
        Ok(GENESIS)
    }
    pub fn current_address() -> Result<LocalAddress, MessagingError> {
        Ok(SCENARIO.with_borrow(|state| state.caller.unwrap_or(CLIENT)))
    }
    pub fn receive_message(
        selector: MessageSelector,
        record: &mut [u8],
    ) -> Result<ReceivedMessage<'_>, MessagingError> {
        #[cfg(feature = "remote")]
        if selector.sender == Some(STEWARD) {
            assert_eq!(selector.tag, Some(foundation::user_land::REMOTE_RESOLVED));
            let payload = if let Some(endpoint) = SCENARIO.with_borrow(|state| state.peer) {
                let bytes = endpoint.to_wire_bytes();
                record[..bytes.len()].copy_from_slice(&bytes);
                &record[..bytes.len()]
            } else {
                &[][..]
            };
            return Ok(ReceivedMessage {
                sender: STEWARD,
                tag: foundation::user_land::REMOTE_RESOLVED,
                correlation: selector.correlation.unwrap(),
                payload,
            });
        }
        assert_eq!(selector.tag, Some(RESOLVED));
        let (sender, correlation, packed, _) = SCENARIO
            .with_borrow_mut(|state| {
                let position =
                    state
                        .replies
                        .iter()
                        .position(|&(sender, correlation, _, ready)| {
                            selector.sender == Some(sender)
                                && selector.correlation == Some(correlation)
                                && ready <= state.now
                        })?;
                Some(state.replies.remove(position))
            })
            .ok_or_else(|| error(Status::WouldBlock))?;
        let payload = record.last_chunk_mut::<8>().unwrap();
        payload.copy_from_slice(&packed.to_le_bytes());
        Ok(ReceivedMessage {
            sender,
            tag: RESOLVED,
            correlation,
            payload,
        })
    }
    pub fn tell_actor(
        target: LocalAddress,
        tag: Tag,
        correlation: u64,
        payload: &[u8],
    ) -> Result<(), MessagingError> {
        SCENARIO.with_borrow_mut(|state| {
            #[cfg(feature = "remote")]
            if tag == foundation::user_land::REMOTE_LOOKUP {
                assert_eq!(target, STEWARD);
                assert_eq!(payload, SERVICE.as_str().as_bytes());
                return Ok(());
            }
            state
                .attempts
                .push((target, tag, correlation, payload.to_vec()));
            state.rejection.map_or(Ok(()), |status| Err(error(status)))
        })
    }
}

#[test]
fn a_reused_application_id_still_routes_to_a_new_generation() {
    for generation in [1, 2] {
        let actor = LocalAddress::new(4, generation);
        SCENARIO.with_borrow_mut(|state| state.target = Some(actor));
        assert_eq!(
            routing::tell_named_actor(SERVICE, REQUEST, 7, b"pixels", 20),
            Ok(Address::Local(actor))
        );
        SCENARIO.with_borrow(|state| {
            assert_eq!(state.attempts.len(), generation as usize);
            assert_eq!(
                state.attempts.last(),
                Some(&(actor, REQUEST, 7, b"pixels".to_vec()))
            );
        });
    }
}

#[test]
fn one_deadline_covers_both_hops_and_late_replies_are_skipped() {
    let replacement = LocalAddress::new(4, 2);
    SCENARIO.with_borrow_mut(|state| {
        state.delay = 3;
        state.target = Some(LocalAddress::new(4, 1));
    });
    assert_eq!(
        routing::tell_named_actor(SERVICE, REQUEST, 7, &[], 5),
        Err(Status::TimedOut)
    );
    SCENARIO.with_borrow_mut(|state| {
        assert_eq!(state.now, 5);
        assert!(state.attempts.is_empty());
        state.target = Some(replacement);
    });
    assert_eq!(
        routing::tell_named_actor(SERVICE, REQUEST, 7, &[], 10),
        Ok(Address::Local(replacement))
    );
    SCENARIO.with_borrow(|state| assert_eq!(state.replies.len(), 1));
}

#[test]
fn misses_invalid_requests_and_self_lookups_never_send() {
    assert_eq!(
        routing::tell_named_actor(SERVICE, REQUEST, 8, &[], 10),
        Err(Status::ActorNotFound)
    );
    assert_eq!(
        routing::resolve(Name::UNNAMED, 10),
        Err(Status::InvalidArgument)
    );
    assert_eq!(routing::resolve(SERVICE, 0), Err(Status::TimedOut));
    assert_eq!(
        routing::tell_named_actor(
            SERVICE,
            REQUEST,
            8,
            &[0; MAXIMUM_PAYLOAD_BYTE_COUNT + 1],
            10
        ),
        Err(Status::InvalidArgument)
    );
    for caller in [GENESIS, DIRECTORY] {
        SCENARIO.with_borrow_mut(|state| state.caller = Some(caller));
        assert_eq!(routing::resolve(SERVICE, 10), Err(Status::WouldBlock));
    }
    SCENARIO.with_borrow(|state| assert!(state.attempts.is_empty()));
}

#[test]
fn a_rejected_send_is_never_replayed() {
    SCENARIO.with_borrow_mut(|state| {
        state.target = Some(LocalAddress::new(4, 1));
        state.rejection = Some(Status::BudgetExhausted);
    });
    assert_eq!(
        routing::tell_named_actor(SERVICE, REQUEST, 7, b"pixels", 10),
        Err(Status::BudgetExhausted)
    );
    SCENARIO.with_borrow(|state| assert_eq!(state.attempts.len(), 1));
}

#[test]
#[cfg(not(feature = "remote"))]
fn remote_addresses_never_fall_through_to_a_local_slot() {
    let node = NodeIdentifier::from_ed25519_public_key(&[1; 32]);
    let remote = Address::Remote(RemoteAddress::new(node, CLIENT));
    assert_eq!(
        routing::tell_address(remote, REQUEST, 7, &[]),
        Err(Status::UnsupportedOperation)
    );
    SCENARIO.with_borrow(|state| assert!(state.attempts.is_empty()));
}

#[test]
fn local_receive_preserves_the_kernel_sender_and_application_data() {
    let input = ReceivedMessage {
        sender: CLIENT,
        tag: REQUEST,
        correlation: 42,
        payload: b"hello",
    };
    let message = routing::decode_received(&input).unwrap();
    assert_eq!(message.sender, Address::Local(CLIENT));
    assert_eq!(message.tag, REQUEST);
    assert_eq!(message.correlation, 42);
    assert_eq!(message.payload, b"hello");
}

#[cfg(feature = "remote")]
const STEWARD: LocalAddress = LocalAddress::new(1, 1);
#[cfg(feature = "remote")]
#[test]
fn remote_fallback_and_authenticated_reply_preserve_identity() {
    use foundation::user_land::{INBOUND, OUTBOUND, REMOTE_PAYLOAD_LIMIT};
    let node = NodeIdentifier::from_ed25519_public_key(&[1; 32]);
    let endpoint = Address::Remote(RemoteAddress::new(node, CLIENT));
    SCENARIO.with_borrow_mut(|state| state.peer = Some(endpoint));
    assert_eq!(
        routing::tell_named_actor(SERVICE, REQUEST, 7, b"data", 10),
        Ok(endpoint)
    );
    let attempts = SCENARIO.with_borrow(|state| state.attempts.clone());
    assert_eq!(attempts.len(), 1);
    let (target, tag, id, bytes) = &attempts[0];
    assert_eq!((*target, *tag, *id), (STEWARD, OUTBOUND, 7));
    let mut input = ReceivedMessage {
        sender: CLIENT,
        tag: INBOUND,
        correlation: 7,
        payload: bytes,
    };
    assert!(matches!(
        routing::decode_received(&input),
        Err(Status::PermissionDenied)
    ));
    input.sender = STEWARD;
    let reply = routing::decode_received(&input).unwrap();
    assert_eq!(reply.sender, endpoint);
    assert_eq!(reply.tag, REQUEST);
    assert_eq!(reply.correlation, 7);
    assert_eq!(reply.payload, b"data");
    assert_eq!(
        routing::tell_address(endpoint, REQUEST, 7, &[0; REMOTE_PAYLOAD_LIMIT + 1]),
        Err(Status::InvalidArgument)
    );
    assert!(routing::remote::decode(&[0; 12], 1).is_err());
}

#[cfg(feature = "placement")]
#[test]
fn public_local_hit_compares_the_current_generation_and_falls_back_locally() {
    let service = Name::from_static("Peer.Image");
    let local = LocalAddress::new(8, 3);
    let remote = Address::Remote(RemoteAddress::new(
        NodeIdentifier::from_ed25519_public_key(&[2; 32]),
        CLIENT,
    ));
    SCENARIO.with_borrow_mut(|state| state.target = Some(local));
    assert_eq!(routing::resolve(service, 10), Ok(Address::Local(local)));
    SCENARIO.with_borrow_mut(|state| {
        let (target, tag, _, query) = &state.attempts[0];
        assert_eq!(
            (*target, *tag),
            (STEWARD, foundation::user_land::COMPARE_PROVIDER)
        );
        assert_eq!(&query[..8], &local.to_packed().to_le_bytes());
        assert_eq!(&query[8..], b"Peer.Image");
        state.peer = Some(remote);
    });
    assert_eq!(routing::resolve(service, 10), Ok(remote));
    assert_eq!(routing::resolve(SERVICE, 10), Ok(Address::Local(local)));
    assert_eq!(SCENARIO.with_borrow(|state| state.attempts.len()), 2);
}
