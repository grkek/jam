//! Scenarios that exercise spawning, watching, terminating, tethers, guardians and cascades.
//!
//! Each driver spawns child actors, which are more instances of Genesis, and tells each what to be
//! by bootstrap message. The order matters throughout: a driver always **watches a child before it
//! bootstraps it**, because a fresh child is blocked waiting for its bootstrap and so cannot have
//! ended yet. Watching later would race the child's ending.

use core::hint::{black_box, spin_loop};

use foundation::{
    address::{Address, LocalAddress},
    cause::Cause,
    farewell::FarewellNotice,
    stress::{
        BOOTSTRAP_TAG, Bootstrap, PROTOCOL, RACE_WAKE_TAG, SUBJECT_FALLS, SUBJECT_GUARDIAN,
        SUBJECT_RELEASES_CHILDREN, Scenario,
    },
    system_call_status::SystemCallStatus,
    tag::Tag,
};
use runtime::{
    execution::{monotonic_nanoseconds, yield_execution},
    inbox,
    lifecycle::{
        GENESIS, SpawnOptions, await_farewell, become_guardian, spawn_actor, terminate_actor,
        unwatch_actor, watch_actor,
    },
};

use crate::{
    bootstrap::Assignment,
    support::{OrFail, current_address, fail, require, send_retry, tag, tagged},
};

/// A subject tells its driver the addresses of the two children it made.
const ADDRESSES_TAG: Tag = Tag::new(PROTOCOL, 0x40);

/// The driver tells a subject it has finished watching and the subject may end.
const GO_TAG: Tag = Tag::new(PROTOCOL, 0x41);

/// How long to let a spinner run before terminating it, so it is surely on a core.
const SPIN_HEAD_START_NANOSECONDS: u64 = 5_000_000;

/// Most farewells an actor may have pending, which is also how many watches it may hold.
const RESERVE: usize = foundation::supervision::INBOX_FAREWELL_RESERVE;

/// Spawns a child and watches it, but does not start it. The child waits for its bootstrap.
fn spawn_watched(options: SpawnOptions) -> LocalAddress {
    let child = spawn_actor(GENESIS, options).or_fail();
    watch_actor(child).or_fail();
    child
}

/// Tells a spawned child what to be.
fn start(child: LocalAddress, scenario: Scenario, param: u64) {
    let bootstrap = Bootstrap {
        peer: current_address().to_packed(),
        role: 0,
        scenario,
        seed: 0,
        param,
    };
    send_retry(child, BOOTSTRAP_TAG, 0, &bootstrap.encode());
}

/// Waits for the farewell of `who` and returns why it ended. Farewells for others are not
/// expected here: each caller keeps at most one watch outstanding when it uses this.
fn ending_of(who: LocalAddress, record: &mut [u8]) -> Cause {
    let notice: FarewellNotice = await_farewell(record).or_fail();
    require(notice.actor == who);
    notice.cause
}

fn terminated_by(cause: Cause, requester: LocalAddress) -> bool {
    matches!(
        cause,
        Cause::Terminated { requester_address } if requester_address == Address::Local(requester)
    )
}

/// Spins until terminated. It has no way to end by itself.
pub fn spin_forever() -> ! {
    loop {
        black_box(());
        spin_loop();
    }
}

/// Tries to terminate its own parent, which it has no right to do, and expects to be refused.
pub fn terminate_intruder(assignment: &Assignment) {
    let result = terminate_actor(assignment.peer);
    require(result == Err(SystemCallStatus::PermissionDenied));
}

/// Spawns, watches and ends children in every way a single actor can, and checks each farewell.
pub fn lifecycle_watch(record: &mut [u8]) {
    let me = current_address();

    // A child that finishes its work says so.
    let finisher = spawn_watched(SpawnOptions::default());
    start(finisher, Scenario::QuickExit, 0);
    require(ending_of(finisher, record) == Cause::Completed);

    // A child that crashes says that instead.
    let crasher = spawn_watched(SpawnOptions::default());
    start(crasher, Scenario::CrashBreakpoint, 0);
    require(ending_of(crasher, record) == Cause::Faulted);

    // Watching something that is already gone is answered at once, and does not hang.
    watch_actor(finisher).or_fail();
    require(ending_of(finisher, record) == Cause::NoSuchActor);

    // Terminating something that is already gone is reported, not ignored.
    require(terminate_actor(finisher) == Err(SystemCallStatus::ActorNotFound));

    // A parent can terminate a child that is parked.
    let parked = spawn_watched(SpawnOptions::default());
    start(parked, Scenario::BlockForever, 0);
    terminate_actor(parked).or_fail();
    require(terminated_by(ending_of(parked, record), me));

    // And one that is running flat out, on whichever core it landed on.
    let spinner = spawn_watched(SpawnOptions::default());
    start(spinner, Scenario::SpinForever, 0);
    let started = monotonic_nanoseconds().or_fail();
    while monotonic_nanoseconds().or_fail().saturating_sub(started) < SPIN_HEAD_START_NANOSECONDS {
        yield_execution().or_fail();
    }
    terminate_actor(spinner).or_fail();
    require(terminated_by(ending_of(spinner, record), me));

    // Only the parent and Genesis may terminate. A child cannot terminate its own parent.
    let intruder = spawn_watched(SpawnOptions::default());
    start(intruder, Scenario::TerminateIntruder, 0);
    require(ending_of(intruder, record) == Cause::Completed);

    // Watching and unwatching leaves nothing behind. If each round leaked a reservation, the
    // reserve would run out long before a hundred rounds.
    let parked = spawn_watched(SpawnOptions::default());
    start(parked, Scenario::BlockForever, 0);
    for _ in 0..100 {
        unwatch_actor(parked).or_fail();
        watch_retry(parked);
    }
    unwatch_actor(parked).or_fail();
    terminate_actor(parked).or_fail();

    farewells_survive_a_full_inbox(record);
}

fn watch_retry(target: LocalAddress) {
    for attempt in 0..10_000_u32 {
        match watch_actor(target) {
            Ok(()) => return,
            Err(SystemCallStatus::BudgetExhausted) if attempt < 9_999 => {
                let _ = yield_execution();
            }
            Err(_) => fail(),
        }
    }
}

/// The kernel's central promise: a farewell is never lost, even when the watcher's inbox is full.
fn farewells_survive_a_full_inbox(record: &mut [u8]) {
    let me = current_address();

    // Watch as many parked children as the reserve allows.
    let mut children = [None; RESERVE];
    for slot in &mut children {
        let child = spawn_actor(GENESIS, SpawnOptions::default()).or_fail();
        watch_actor(child).or_fail();
        start(child, Scenario::BlockForever, 0);
        *slot = Some(child);
    }

    // The reserve is spent, so one more watch is refused instead of promising what cannot be kept.
    let extra = spawn_actor(GENESIS, SpawnOptions::default()).or_fail();
    require(watch_actor(extra) == Err(SystemCallStatus::BudgetExhausted));
    start(extra, Scenario::BlockForever, 0);

    // Fill this actor's own inbox with ordinary messages until the kernel will take no more.
    //
    // The ceiling is a byte budget, since every message is charged for the largest it could be,
    // so the number that fit is whatever the machine derived. A single refusal proves little: the
    // shared message pool is busy with other actors and refuses transiently. Yielding lets that
    // clear, so only a long unbroken streak of refusals counts as the inbox being full.
    const FULL_AFTER_REFUSALS: u32 = 2_000;
    let mut filled = 0_u32;
    let mut streak = 0_u32;
    while streak < FULL_AFTER_REFUSALS {
        if inbox::tell_actor(me, tag::LEFTOVER, 0, &[0_u8; 16]).is_ok() {
            filled += 1;
            streak = 0;
            require(filled < 10_000);
        } else {
            streak += 1;
            yield_execution().or_fail();
        }
    }
    // Far more than a pool hiccup could explain: the inbox itself is what is full.
    require(filled == 512);

    // With no ordinary room left, every child's ending must still reach us.
    for child in children.iter().flatten() {
        terminate_actor(*child).or_fail();
    }
    terminate_actor(extra).or_fail();

    let mut seen = [false; RESERVE];
    for _ in 0..RESERVE {
        let notice = await_farewell(record).or_fail();
        require(terminated_by(notice.cause, me));
        let index = children
            .iter()
            .position(|child| *child == Some(notice.actor))
            .or_fail();
        require(!seen[index]);
        seen[index] = true;
    }
    require(seen.iter().all(|&flag| flag));
}

/// Runs each subject and checks how its ending, and its children's, played out.
pub fn lifecycle_tether(record: &mut [u8]) {
    // A tethered child fails, and the failure brings its parent down with it.
    let subject = spawn_watched(SpawnOptions::default());
    start(subject, Scenario::LifecycleSubject, SUBJECT_FALLS);
    let cause = ending_of(subject, record);
    require(matches!(cause, Cause::Tethered { .. }));

    // A guardian is told about the failure instead, and carries on to a normal ending.
    let subject = spawn_watched(SpawnOptions::default());
    start(subject, Scenario::LifecycleSubject, SUBJECT_GUARDIAN);
    require(ending_of(subject, record) == Cause::Completed);

    // A parent that ends takes its cascading child with it and leaves its detached one running.
    let subject = spawn_watched(SpawnOptions::default());
    start(
        subject,
        Scenario::LifecycleSubject,
        SUBJECT_RELEASES_CHILDREN,
    );

    let message = inbox::await_matching(tagged(ADDRESSES_TAG), record).or_fail();
    let cascading = LocalAddress::from_packed(crate::support::word(message.payload, 0));
    let detached = LocalAddress::from_packed(crate::support::word(message.payload, 1));
    // Watch both before the subject is allowed to end, or the farewells would race the watches.
    watch_actor(cascading).or_fail();
    watch_actor(detached).or_fail();
    send_retry(subject, GO_TAG, 0, b"go");

    let mut cascading_cause = None;
    let mut subject_done = false;
    while cascading_cause.is_none() || !subject_done {
        let notice = await_farewell(record).or_fail();
        if notice.actor == cascading {
            cascading_cause = Some(notice.cause);
        } else if notice.actor == subject {
            require(notice.cause == Cause::Completed);
            subject_done = true;
        } else {
            fail();
        }
    }
    require(cascading_cause == Some(Cause::ParentDeparted));

    // The detached child outlived its parent: it is still there to be woken, and it finishes.
    send_retry(detached, RACE_WAKE_TAG, 0, b"wake");
    require(ending_of(detached, record) == Cause::Completed);
}

/// One actor in a tether, guardian or cascade test.
pub fn lifecycle_subject(assignment: &Assignment, record: &mut [u8]) {
    match assignment.param {
        SUBJECT_FALLS => {
            // Not a guardian, so the tethered child's failure ends this actor too.
            let child = spawn_actor(
                GENESIS,
                SpawnOptions {
                    tethered: true,
                    ..SpawnOptions::default()
                },
            )
            .or_fail();
            start(child, Scenario::CrashBreakpoint, 0);
            let _ = inbox::await_matching(tagged(tag::NEVER_SENT), record);
            // Reaching here means the tether never fell.
            fail();
        }
        SUBJECT_GUARDIAN => {
            become_guardian().or_fail();
            let child = spawn_actor(
                GENESIS,
                SpawnOptions {
                    tethered: true,
                    ..SpawnOptions::default()
                },
            )
            .or_fail();
            start(child, Scenario::CrashBreakpoint, 0);
            // The failure arrives as a farewell, and this actor is still here to read it.
            let notice = await_farewell(record).or_fail();
            require(notice.actor == child);
            require(notice.cause == Cause::Faulted);
        }
        SUBJECT_RELEASES_CHILDREN => {
            let cascading = spawn_actor(GENESIS, SpawnOptions::default()).or_fail();
            start(cascading, Scenario::BlockForever, 0);
            let detached = spawn_actor(
                GENESIS,
                SpawnOptions {
                    detached: true,
                    ..SpawnOptions::default()
                },
            )
            .or_fail();
            start(detached, Scenario::RaceReceiver, 0);

            let mut payload = [0_u8; 16];
            payload[..8].copy_from_slice(&cascading.to_packed().to_le_bytes());
            payload[8..].copy_from_slice(&detached.to_packed().to_le_bytes());
            send_retry(assignment.peer, ADDRESSES_TAG, 0, &payload);

            // Wait until the driver is watching both, then end, releasing the children.
            let _ = inbox::await_matching(tagged(GO_TAG), record).or_fail();
        }
        _ => fail(),
    }
}

/// Runs a [`strand::steward::Steward`] over actors, so the same restart policy that supervises
/// strands inside an actor supervises actors through the kernel.
///
/// The steward restarts a flaky child until it works, and gives up on a hopeless one by
/// escalating, which is what a steward does when its own failure should reach whoever supervises it.
pub fn steward_demo(record: &mut [u8]) {
    use strand::steward::{
        ChildId, Escalation, ExitKind, Outcome, Restart, RestartPolicy, Spawner, Steward, Strategy,
    };

    /// Starts each incarnation of one child as an actor, watched, and told what to be.
    struct ActorSpawner {
        /// Which incarnation comes next, so the child can behave differently as it is restarted.
        started: u32,
        /// Incarnations that crash before the child works. `None` means it never works.
        crashes_before_working: Option<u32>,
    }

    impl Spawner for ActorSpawner {
        type Address = LocalAddress;
        type Error = SystemCallStatus;

        fn spawn(&mut self, _child: ChildId) -> Result<LocalAddress, SystemCallStatus> {
            let address = spawn_actor(GENESIS, SpawnOptions::default())?;
            // Watch before starting, so even an instant ending is seen.
            watch_actor(address)?;
            let works = self
                .crashes_before_working
                .is_some_and(|crashes| self.started >= crashes);
            self.started += 1;
            let scenario = if works {
                Scenario::QuickExit
            } else {
                Scenario::CrashBreakpoint
            };
            start(address, scenario, 0);
            Ok(address)
        }

        fn terminate(&mut self, address: LocalAddress) {
            let _ = terminate_actor(address);
        }
    }

    /// Supervises one child to its conclusion and reports how many incarnations it took.
    fn supervise(
        crashes_before_working: Option<u32>,
        intensity: u32,
        record: &mut [u8],
    ) -> (u32, bool) {
        let mut spawner = ActorSpawner {
            started: 0,
            crashes_before_working,
        };
        let mut steward = Steward::new(RestartPolicy {
            strategy: Strategy::OneForOne,
            intensity,
            // A minute, in the nanoseconds the clock reports: longer than the whole test.
            period: 60_000_000_000,
        });
        steward
            .start_child(&mut spawner, ChildId(1), Restart::Transient)
            .or_fail();

        while steward.running_count() > 0 {
            let notice = await_farewell(record).or_fail();
            let kind = if notice.cause.is_abnormal() {
                ExitKind::Abnormal
            } else {
                ExitKind::Normal
            };
            let now = monotonic_nanoseconds().or_fail();
            match steward.handle_exit(&mut spawner, notice.actor, kind, now) {
                Outcome::Handled => {}
                Outcome::Unknown => fail(),
                Outcome::Escalate(Escalation::IntensityExceeded) => return (spawner.started, true),
                Outcome::Escalate(Escalation::SpawnFailed { .. }) => fail(),
            }
        }
        (spawner.started, false)
    }

    // A child that crashes twice and then works: the steward restarts it twice and stops once it
    // finishes, because a transient child that ends normally is not restarted.
    let (started, escalated) = supervise(Some(2), 3, record);
    require(started == 3);
    require(!escalated);

    // A child that never works: the steward restarts it as often as its policy allows, then gives up.
    let (started, escalated) = supervise(None, 2, record);
    require(started == 3);
    require(escalated);
}
