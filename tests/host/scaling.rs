//! Deterministic guest-clock checks independent of QEMU scheduling.
use distribution::{
    pressure::Provider,
    scaling::{Action, Controller, LEASE, Lease, Renewal},
};
use foundation::{
    address::{LocalAddress, RemoteAddress},
    node_identifier::NodeIdentifier,
};
const SECOND: u64 = 1_000_000_000;
fn node(id: u8) -> NodeIdentifier {
    NodeIdentifier::from_hybrid_public_keys(&[id; 32], &[id; 1952])
}
fn provider(id: u8, seconds: u64, inbox: u8) -> Provider {
    Provider {
        received_at: seconds * SECOND,
        address: RemoteAddress::new(node(id), LocalAddress::new(6, 1)),
        path: 5,
        score: u32::from(id),
        sample: Some(([30, 10, 10, 5, 0], inbox)),
    }
}
fn sample(controller: &mut Controller, seconds: u64, inbox: u8) -> Option<Renewal> {
    controller.tick(
        seconds * SECOND,
        Some(&provider(1, seconds, inbox)),
        [provider(2, seconds, 0)].into_iter(),
    )
}
#[test]
fn pressure_needs_new_consecutive_receipts_and_separate_recovery() {
    let mut controller = Controller::new(node(1));
    assert_eq!(sample(&mut controller, 0, 75), None);
    assert_eq!(
        controller.tick(
            2 * SECOND,
            Some(&provider(1, 0, 75)),
            [provider(2, 2, 0)].into_iter()
        ),
        None
    );
    assert_eq!(sample(&mut controller, 3, 59), None);
    assert_eq!(sample(&mut controller, 4, 60), None);
    assert_eq!(sample(&mut controller, 5, 75), None);
    let active = sample(&mut controller, 6, 60).unwrap();
    for (second, inbox) in [(7, 10), (8, 21), (9, 20), (10, 20), (11, 10), (12, 0)] {
        assert_eq!(sample(&mut controller, second, inbox), Some(active));
    }
    assert_eq!(sample(&mut controller, 13, 20), None);
    assert_eq!(sample(&mut controller, 20, 75), None);
    let replacement = sample(&mut controller, 22, 75).unwrap();
    assert!(replacement.number > active.number);
    controller.retired(active, 22 * SECOND);
    assert_eq!(sample(&mut controller, 23, 75), Some(replacement));
}
#[test]
fn stale_pressure_missing_measurements_and_changed_generations_reset_the_window() {
    let mut controller = Controller::new(node(1));
    assert_eq!(sample(&mut controller, 0, 75), None);
    assert_eq!(sample(&mut controller, 6, 75), None);
    let mut new = provider(1, 8, 75);
    new.address = RemoteAddress::new(node(1), LocalAddress::new(6, 2));
    assert_eq!(
        controller.tick(8 * SECOND, Some(&new), [provider(2, 8, 0)].into_iter()),
        None
    );
    assert_eq!(sample(&mut controller, 9, 75), None);
    let mut missing = provider(1, 10, 75);
    missing.sample = None;
    assert_eq!(
        controller.tick(
            10 * SECOND,
            Some(&missing),
            [provider(2, 10, 0)].into_iter()
        ),
        None
    );
    assert_eq!(sample(&mut controller, 11, 75), None);
    assert!(sample(&mut controller, 13, 75).is_some());
    assert_eq!(
        controller.tick(
            18 * SECOND,
            Some(&provider(1, 13, 75)),
            [provider(2, 18, 0)].into_iter()
        ),
        None
    );
}
#[test]
fn select_eligible_low_cost_host_and_hold_until_expiry() {
    let mut controller = Controller::new(node(1));
    assert_eq!(sample(&mut controller, 3, 75), None);
    let mut busy = provider(3, 5, 0);
    busy.sample = Some(([20, 90, 0, 0, 0], 0));
    let hosts = [
        provider(1, 5, 0),
        provider(2, 0, 0),
        busy,
        provider(4, 5, 80),
        provider(6, 5, 1),
        provider(5, 5, 1),
    ];
    let active = controller
        .tick(5 * SECOND, Some(&provider(1, 5, 75)), hosts.into_iter())
        .unwrap();
    assert_eq!(active.target.node_identifier(), node(5));
    for second in 6..13 {
        assert_eq!(sample(&mut controller, second, 75), None);
    }
    let new = sample(&mut controller, 13, 75).unwrap();
    assert_eq!(new.target.node_identifier(), node(2));
    assert_ne!(active.number, new.number);
}
#[test]
fn losing_controller_withdraws_before_drain_and_late_renewals_fail() {
    let mut lease = Lease::default();
    assert!(lease.renew(0));
    assert!(lease.renew(SECOND));
    assert_eq!(lease.tick(LEASE, 0, true), Action::Wait);
    let deadline = LEASE + SECOND;
    assert!(!lease.renew(deadline));
    assert_eq!(lease.tick(deadline, 0, true), Action::Withdraw);
    assert_eq!(lease.tick(deadline + 1, deadline, false), Action::Withdraw);
    assert_eq!(
        lease.tick(deadline + 2, deadline + 1, true),
        Action::Withdraw
    );
    assert!(!lease.renew(deadline + 3));
    assert_eq!(lease.tick(deadline + 4, deadline + 3, false), Action::Drain);
    assert_eq!(lease.tick(deadline + 5, deadline + 4, false), Action::Drain);
    assert!(!lease.renew(deadline + 6));
}

#[test]
fn refused_catalog_backs_off_without_invalidating_the_replacement() {
    let mut controller = Controller::new(node(1));
    assert_eq!(sample(&mut controller, 0, 75), None);
    let denied = sample(&mut controller, 2, 75).unwrap();
    controller.refused(denied, 2 * SECOND);
    assert_eq!(sample(&mut controller, 3, 75), None);
    let hosts = [provider(2, 4, 0), provider(3, 4, 0)];
    let active = controller
        .tick(4 * SECOND, Some(&provider(1, 4, 75)), hosts.into_iter())
        .unwrap();
    assert_eq!(active.target.node_identifier(), node(3));
    controller.refused(denied, 4 * SECOND);
    assert_eq!(
        controller.tick(
            5 * SECOND,
            Some(&provider(1, 5, 75)),
            [provider(3, 5, 0)].into_iter()
        ),
        Some(active)
    );
}

fn plan(
    controller: &mut Controller,
    time: u64,
    worker_generation: u32,
    load: u8,
    hosts: &[u8],
) -> [Option<Renewal>; 2] {
    let mut worker = provider(2, time, load);
    worker.address = RemoteAddress::new(node(2), LocalAddress::new(12, worker_generation));
    controller.plan(
        time * SECOND,
        Some(&provider(1, time, 75)),
        [worker].into_iter(),
        hosts.iter().map(|&id| provider(id, time, 0)),
    )
}

#[test]
fn only_confirmed_current_worker_pressure_can_expand_capacity() {
    let mut controller = Controller::new(node(1));
    let hosts = [1, 2, 3, 4];
    assert_eq!(plan(&mut controller, 0, 1, 75, &hosts), [None, None]);
    let [Some(first), None] = plan(&mut controller, 2, 1, 75, &hosts) else {
        panic!("expected first worker")
    };
    assert_eq!(first.target.node_identifier(), node(2));
    assert_eq!(plan(&mut controller, 5, 1, 75, &hosts), [Some(first), None]);
    controller.confirmed(first, LocalAddress::new(12, 1));
    assert_eq!(plan(&mut controller, 6, 1, 75, &hosts), [Some(first), None]);
    assert_eq!(plan(&mut controller, 8, 2, 75, &hosts), [Some(first), None]);
    assert_eq!(plan(&mut controller, 9, 1, 75, &hosts), [Some(first), None]);
    assert_eq!(
        plan(&mut controller, 11, 1, 75, &[1, 2]),
        [Some(first), None]
    );
    assert!(controller.needs_another_host());
    let [Some(active), Some(second)] = plan(&mut controller, 12, 1, 75, &hosts) else {
        panic!("missing second worker")
    };
    assert_eq!(active, first);
    assert_eq!(second.target.node_identifier(), node(3));
    assert!(second.number > first.number);
    assert!(!controller.needs_another_host());
    for time in 13..17 {
        assert_eq!(
            plan(&mut controller, time, 1, 0, &hosts),
            [Some(first), Some(second)]
        );
    }
    assert_eq!(plan(&mut controller, 17, 1, 0, &hosts), [Some(first), None]);
}

#[test]
fn independent_refusal_and_replayed_reply_leave_other_slot_unchanged() {
    let mut controller = Controller::new(node(1));
    let hosts = [2, 3, 4];
    plan(&mut controller, 0, 1, 75, &hosts);
    let [Some(first), None] = plan(&mut controller, 2, 1, 75, &hosts) else {
        panic!("missing worker")
    };
    controller.confirmed(first, LocalAddress::new(12, 1));
    plan(&mut controller, 3, 1, 75, &hosts);
    let [_, Some(second)] = plan(&mut controller, 5, 1, 75, &hosts) else {
        panic!("missing second worker")
    };
    controller.refused(second, 5 * SECOND);
    let [Some(kept), Some(new)] = plan(&mut controller, 6, 1, 75, &hosts) else {
        panic!("missing replacement")
    };
    assert_eq!(kept, first);
    assert_eq!(new.target.node_identifier(), node(4));
    controller.retired(second, 6 * SECOND);
    assert_eq!(
        plan(&mut controller, 7, 1, 75, &hosts),
        [Some(first), Some(new)]
    );
    controller.retired(first, 7 * SECOND);
    controller.confirmed(first, LocalAddress::new(12, 1));
    let [Some(next), None] = plan(&mut controller, 8, 1, 75, &hosts) else {
        panic!("stale confirmation accepted")
    };
    assert!(next.number > new.number);
}
