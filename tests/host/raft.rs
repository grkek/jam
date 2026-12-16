//! Deterministic voter transitions. Delivery and persistence are separate events.
use distribution::raft::{Input, Node, Role};
const TIME: u64 = 3_000_000_000;
type Packets = Vec<(u8, Vec<u8>)>;
fn voter(id: u8) -> Node {
    Node::new(id, 0, 7).unwrap()
}
fn step(n: &mut Node, input: Input<'_>) -> Packets {
    let out = n.step(TIME, input);
    if n.saving() {
        assert!(out.is_empty());
        n.persisted(n.image().0)
    } else {
        out
    }
}
fn to(messages: &Packets, id: u8) -> &[u8] {
    &messages.iter().find(|m| m.0 == id).unwrap().1
}
fn elect(a: &mut Node, b: &mut Node) -> Packets {
    let request = step(a, Input::Tick);
    let vote = step(b, Input::Packet(0, to(&request, 1)));
    let append = step(a, Input::Packet(1, to(&vote, 0)));
    assert_eq!(a.view().unwrap().role, Role::Leader);
    append
}
fn replicate(a: &mut Node, b: &mut Node, append: &Packets) -> Packets {
    let ack = step(b, Input::Packet(0, to(append, 1)));
    step(a, Input::Packet(1, to(&ack, 0)))
}
#[test]
fn vote_survives_restart_and_waits_for_exact_storage_ack() {
    let (mut a, mut b, mut c) = (voter(0), voter(1), voter(2));
    let request = step(&mut a, Input::Tick);
    let other = step(&mut c, Input::Tick);
    assert!(b.step(TIME, Input::Packet(0, to(&request, 1))).is_empty());
    assert!(b.view().is_none());
    let (revision, image) = b.image();
    assert!(b.persisted(revision + 1).is_empty());
    assert!(b.step(TIME, Input::Packet(2, to(&other, 1))).is_empty());
    let yes = b.persisted(revision);
    assert!(b.persisted(revision).is_empty());
    assert!(Node::restore(2, TIME, 0, &image).is_none());
    let mut restarted = Node::restore(1, TIME, 0, &image).unwrap();
    let no = step(&mut restarted, Input::Packet(2, to(&other, 1)));
    step(&mut c, Input::Packet(1, to(&no, 2)));
    assert_eq!(c.view().unwrap().role, Role::Candidate);
    step(&mut a, Input::Packet(1, to(&yes, 0)));
    assert_eq!(a.view().unwrap().role, Role::Leader);
}
#[test]
fn isolated_leader_loses_uncommitted_suffix() {
    let (mut a, mut b, mut c) = (voter(0), voter(1), voter(2));
    let first = elect(&mut a, &mut b);
    let commit = replicate(&mut a, &mut b, &first);
    step(&mut b, Input::Packet(0, to(&commit, 1)));
    step(&mut c, Input::Packet(0, to(&commit, 2)));
    let lost = step(&mut a, Input::Assign(1));
    assert_eq!(a.view().unwrap().assignment, None);
    let _ = b.step(2 * TIME, Input::Tick);
    let election = b.persisted(b.image().0);
    let vote = step(&mut c, Input::Packet(1, to(&election, 2)));
    step(&mut b, Input::Packet(2, to(&vote, 1)));
    let replacement = step(&mut b, Input::Assign(2));
    let ack = step(&mut c, Input::Packet(1, to(&replacement, 2)));
    let committed = step(&mut b, Input::Packet(2, to(&ack, 1)));
    step(&mut a, Input::Packet(1, to(&committed, 0)));
    step(&mut c, Input::Packet(1, to(&committed, 2)));
    step(&mut c, Input::Packet(0, to(&lost, 2)));
    for voter in [&a, &b, &c] {
        assert_eq!(voter.view().unwrap().assignment, Some((3, 2)));
    }
    assert_eq!(a.view().unwrap().role, Role::Follower);
}
#[test]
fn delayed_prefix_does_not_truncate_or_overcommit() {
    let (mut a, mut b) = (voter(0), voter(1));
    let old = elect(&mut a, &mut b);
    let new = step(&mut a, Input::Assign(2));
    let ack = step(&mut b, Input::Packet(0, to(&new, 1)));
    replicate(&mut a, &mut b, &old);
    assert_eq!(b.view().unwrap().last, 2);
    assert_eq!(a.view().unwrap().committed, 1);
    step(&mut a, Input::Packet(1, to(&ack, 0)));
    assert_eq!(a.view().unwrap().assignment, Some((2, 2)));
}
#[test]
fn stale_candidate_cannot_win_even_with_higher_term() {
    let (mut a, mut b, mut c) = (voter(0), voter(1), voter(2));
    let first = elect(&mut a, &mut b);
    replicate(&mut a, &mut b, &first);
    step(&mut c, Input::Tick);
    c.step(2 * TIME, Input::Tick);
    let request = c.persisted(c.image().0);
    for (id, voter) in [(0, &mut a), (1, &mut b)] {
        let response = step(voter, Input::Packet(2, to(&request, id)));
        step(&mut c, Input::Packet(id, to(&response, 2)));
        assert_eq!(voter.view().unwrap().role, Role::Follower);
    }
    assert_eq!(c.view().unwrap().role, Role::Candidate);
}
#[test]
fn invalid_sources_and_truncation_leave_state_unchanged() {
    let mut a = voter(0);
    let mut b = voter(1);
    let append = elect(&mut a, &mut b);
    let bytes = to(&append, 1);
    let before = b.image();
    for len in 0..bytes.len() {
        step(&mut b, Input::Packet(0, &bytes[..len]));
    }
    for id in [1, 3, 255] {
        step(&mut b, Input::Packet(id, bytes));
    }
    assert_eq!(before, b.image());
    for len in 0..before.1.len() {
        assert!(Node::restore(1, 0, 0, &before.1[..len]).is_none());
    }
}

#[test]
fn full_log_preserves_committed_decisions() {
    let (mut a, mut b) = (voter(0), voter(1));
    let first = elect(&mut a, &mut b);
    replicate(&mut a, &mut b, &first);
    for index in 2..=64 {
        let append = step(&mut a, Input::Assign(index % 3));
        assert!(to(&append, 1).len() < 1024);
        let committed = replicate(&mut a, &mut b, &append);
        step(&mut b, Input::Packet(0, to(&committed, 1)));
    }
    assert!(a.view().unwrap().full);
    assert!(a.same_log(&b));
    let before = a.image();
    step(&mut a, Input::Assign(2));
    assert_eq!(before, a.image());
}

#[test]
fn inherited_entries_wait_for_a_current_term_quorum() {
    let (mut a, mut b, mut c) = (voter(0), voter(1), voter(2));
    elect(&mut a, &mut b);
    let assigned = step(&mut a, Input::Assign(0));
    step(&mut b, Input::Packet(0, to(&assigned, 1)));
    b.step(2 * TIME, Input::Tick);
    let election = b.persisted(b.image().0);
    let vote = step(&mut c, Input::Packet(1, to(&election, 2)));
    let append = step(&mut b, Input::Packet(2, to(&vote, 1)));
    assert_eq!(b.view().unwrap().committed, 0);
    let ack = step(&mut c, Input::Packet(1, to(&append, 2)));
    let bytes = to(&ack, 1);
    let mut shorter = bytes.to_vec();
    *shorter.last_mut().unwrap() = 2;
    step(&mut b, Input::Packet(2, &shorter));
    assert_eq!(b.view().unwrap().committed, 0);
    step(&mut b, Input::Packet(2, bytes));
    assert_eq!(b.view().unwrap().assignment, Some((2, 0)));
    assert_eq!(b.view().unwrap().committed, 3);
}
