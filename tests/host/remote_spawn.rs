//! Policy tests count actual allocator entries independently of the network.
use distribution::admission::Admission;
use foundation::{
    address::{LocalAddress, RemoteAddress},
    node_identifier::NodeIdentifier,
    remote_spawn::{Request, SIZE, outcome, response},
    system_call_status::SystemCallStatus as Status,
};

fn caller(node: u8, generation: u32) -> RemoteAddress {
    RemoteAddress::new(
        NodeIdentifier::from_hybrid_public_keys(&[node; 32], &[node; 1952]),
        LocalAddress::new(7, generation),
    )
}

#[test]
fn only_the_local_grant_and_fixed_profile_may_allocate() {
    let mut admission = Admission::default();
    let peer = caller(1, 1);
    let other = caller(2, 1);
    let request = Request::echo(1);
    let denied = || panic!("denied request entered allocator");
    assert_eq!(
        admission.admit(peer, request, None, denied),
        Err(Status::PermissionDenied)
    );
    assert!(!admission.grant(NodeIdentifier::from_ed25519_public_key(&[1; 32])));
    assert!(admission.grant(peer.node_identifier()));
    assert!(!admission.grant(other.node_identifier()));
    assert_eq!(
        admission.admit(other, request, None, denied),
        Err(Status::PermissionDenied)
    );
    for invalid in [
        Request::echo(0),
        Request {
            image: 2,
            ..request
        },
    ] {
        assert_eq!(
            admission.admit(peer, invalid, None, denied),
            Err(Status::InvalidArgument)
        );
    }
    for pages in [0, request.pages - 1, request.pages + 1, u32::MAX] {
        assert_eq!(
            admission.admit(peer, Request { pages, ..request }, None, denied),
            Err(Status::BudgetExhausted)
        );
    }
}

#[test]
fn retries_preserve_generation_and_retired_requests_stay_dead() {
    let mut admission = Admission::default();
    let peer = caller(1, 1);
    assert!(admission.grant(peer.node_identifier()));
    let first = LocalAddress::new(9, 1);
    let next = LocalAddress::new(9, 2);
    let denied = || panic!("duplicate or stale request allocated");
    let request = Request::echo(1);
    assert_eq!(
        admission.admit(peer, request, None, || Err(Status::BudgetExhausted)),
        Err(Status::BudgetExhausted)
    );
    assert_eq!(
        admission.admit(peer, request, None, || Ok(first)),
        Ok(first)
    );
    assert!(admission.grant(peer.node_identifier()));
    assert_eq!(
        admission.admit(peer, request, Some(first), denied),
        Ok(first)
    );
    assert_eq!(
        admission.admit(caller(1, 2), request, Some(first), denied),
        Err(Status::PermissionDenied)
    );
    assert_eq!(
        admission.admit(peer, Request::echo(2), Some(first), denied),
        Err(Status::BudgetExhausted)
    );
    assert_eq!(
        admission.admit(peer, request, None, denied),
        Err(Status::ActorNotFound)
    );
    assert_eq!(
        admission.admit(peer, Request::echo(2), None, || Ok(next)),
        Ok(next)
    );
    assert_eq!(
        admission.admit(peer, request, Some(next), denied),
        Err(Status::ActorNotFound)
    );
}

#[test]
fn only_canonical_records_decode() {
    let request = Request::echo(u64::MAX);
    let mut bytes = request.encode();
    let actor = LocalAddress::new(9, 2);
    let mut reply = response(Ok(actor));
    assert_eq!(Request::decode(&bytes), Some(request));
    assert_eq!(outcome(&reply), Some(Ok(actor)));
    for length in 0..SIZE {
        assert_eq!(Request::decode(&bytes[..length]), None);
        assert_eq!(outcome(&reply[..length]), None);
    }
    assert_eq!(Request::decode(&[bytes.as_slice(), &[0]].concat()), None);
    assert_eq!(outcome(&[reply.as_slice(), &[0]].concat()), None);
    assert_eq!(Request::decode(&Request::echo(0).encode()), None);
    bytes[3] += 1;
    assert_eq!(Request::decode(&bytes), None);
    reply[4] = 255;
    assert_eq!(outcome(&reply), None);
    reply[4] = 2;
    assert_eq!(outcome(&reply), None);
    assert_eq!(outcome(&response(Ok(LocalAddress::new(8, 0)))), None);
    assert_eq!(
        outcome(&response(Err(Status::PermissionDenied))),
        Some(Err(Status::PermissionDenied))
    );
}
