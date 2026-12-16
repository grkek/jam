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

#[test]
fn standby_waits_for_both_expiry_and_farewell_then_fences_old_controller() {
    use distribution::{admission::Authority, scaling::LEASE};
    let mut authority = Authority::default();
    let owner = caller(3, 1);
    let backup = caller(4, 1);
    let pin = owner.node_identifier();
    let second = backup.node_identifier();
    assert!(!authority.grant(pin, Some(pin)));
    assert!(!authority.grant(pin, Some(NodeIdentifier::from_ed25519_public_key(&[1; 32]))));
    assert!(authority.grant(pin, Some(second)));
    let first = LocalAddress::new(6, 1);
    let replacement = LocalAddress::new(6, 2);
    let denied = || panic!("unexpected allocation");
    let original = Request::echo(71);
    let takeover = Request::echo(1);
    assert_eq!(
        authority.admit(0, backup, takeover, None, denied),
        Err(Status::WouldBlock)
    );
    assert_eq!(
        authority.admit(1, owner, original, None, || Ok(first)),
        Ok(first)
    );
    assert_eq!(
        authority.admit(10, owner, original, Some(first), denied),
        Ok(first)
    );
    assert_eq!(
        authority.admit(LEASE + 9, backup, takeover, None, denied),
        Err(Status::WouldBlock)
    );
    assert_eq!(
        authority.admit(LEASE + 10, backup, takeover, Some(first), denied),
        Err(Status::WouldBlock)
    );
    assert_eq!(
        authority.admit(LEASE + 11, backup, takeover, None, || Ok(replacement)),
        Ok(replacement)
    );
    assert!(authority.grant(pin, Some(second)));
    assert!(!authority.grant(second, Some(pin)));
    assert!(!authority.grant(pin, None));
    assert_eq!(
        authority.admit(LEASE + 12, backup, takeover, Some(replacement), denied),
        Ok(replacement)
    );
    for number in [71, 72, u64::MAX] {
        assert_eq!(
            authority.admit(LEASE + 13, owner, Request::echo(number), None, denied),
            Err(Status::PermissionDenied)
        );
    }
    assert_eq!(
        authority.admit(LEASE + 14, backup, takeover, None, denied),
        Err(Status::ActorNotFound)
    );
}

#[test]
fn failed_standby_allocation_does_not_transfer_authority() {
    use distribution::{admission::Authority, scaling::LEASE};
    let mut authority = Authority::default();
    let owner = caller(3, 1);
    let backup = caller(4, 1);
    assert!(authority.grant(owner.node_identifier(), Some(backup.node_identifier())));
    let denied = || panic!("unexpected allocation");
    let request = Request::echo(1);
    let worker = LocalAddress::new(6, 1);
    assert_eq!(
        authority.admit(0, caller(5, 1), request, None, denied),
        Err(Status::PermissionDenied)
    );
    assert_eq!(
        authority.admit(0, backup, Request::echo(0), None, denied),
        Err(Status::InvalidArgument)
    );
    assert_eq!(
        authority.admit(LEASE, backup, request, None, denied),
        Err(Status::WouldBlock)
    );
    assert_eq!(
        authority.admit(2 * LEASE, backup, request, None, || Err(
            Status::BudgetExhausted
        )),
        Err(Status::BudgetExhausted)
    );
    assert_eq!(
        authority.admit(2 * LEASE + 1, owner, request, None, || Ok(worker)),
        Ok(worker)
    );
}

#[test]
fn idle_service_gives_preferred_controller_a_fresh_window() {
    use distribution::{admission::Authority, scaling::LEASE};
    let preferred = caller(3, 1);
    let standby = caller(4, 1);
    let mut authority = Authority::default();
    assert!(authority.grant(preferred.node_identifier(), Some(standby.node_identifier())));
    let old = LocalAddress::new(6, 1);
    let new = LocalAddress::new(6, 2);
    let denied = || panic!("unexpected allocation");
    assert_eq!(
        authority.admit(0, preferred, Request::echo(1), None, || Ok(old)),
        Ok(old)
    );
    assert_eq!(
        authority.admit(3 * LEASE, standby, Request::echo(1), None, denied),
        Err(Status::WouldBlock)
    );
    assert_eq!(
        authority.admit(3 * LEASE + 1, preferred, Request::echo(2), None, || Ok(new)),
        Ok(new)
    );
    assert_eq!(
        authority.admit(4 * LEASE, standby, Request::echo(1), Some(new), denied),
        Err(Status::WouldBlock)
    );
}
