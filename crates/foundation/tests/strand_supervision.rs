//! End-to-end: a steward, factories, the executor and the host loop working together.

use std::{cell::Cell, rc::Rc};

use foundation::strand::{
    address::{Envelope, StrandAddress},
    executor::{
        BoxedStrand, Executor, ExecutorConfiguration, Failure, SendError, Slice, StrandContext,
        StrandOptions,
    },
    mailbox::Selector,
    steward::{ChildId, Escalation, Restart, RestartPolicy, Steward, Strategy},
    supervised::{Factories, StrandSpawnError, pump},
};
use foundation::{address::LocalAddress, tag::Tag};

const PING: Tag = Tag::new(1, 1);
const PONG: Tag = Tag::new(1, 2);
const CRASH: Tag = Tag::new(1, 3);
const HOST: LocalAddress = LocalAddress::new(1, 1);

fn policy(strategy: Strategy, intensity: u32, period: u64) -> RestartPolicy {
    RestartPolicy {
        strategy,
        intensity,
        period,
    }
}

fn to(strand: StrandAddress) -> Envelope {
    Envelope {
        destination: strand,
        sender: StrandAddress::NONE,
    }
}

/// Answers every ping to the host, and fails when told to crash.
fn echo_worker(starts: &Rc<Cell<u32>>) -> impl FnMut(StrandContext) -> BoxedStrand + use<> {
    let starts = Rc::clone(starts);
    move |context| {
        starts.set(starts.get() + 1);
        Box::pin(async move {
            loop {
                let message = context.receive(Selector::ANY).await;
                if message.tag == CRASH {
                    return Err(Failure { code: 42 });
                }
                context
                    .send_to_actor(HOST, None, PONG, &message.payload)
                    .map_err(|_| Failure { code: 2 })?;
            }
        })
    }
}

#[test]
fn a_crashed_worker_is_restarted_and_serves_again_at_a_new_address() {
    let mut executor = Executor::new(ExecutorConfiguration::default());
    let mut factories = Factories::new();
    let starts = Rc::new(Cell::new(0));
    factories.register(ChildId(1), StrandOptions::default(), echo_worker(&starts));
    let mut steward = Steward::new(policy(Strategy::OneForOne, 5, 1_000));
    let first = steward
        .start_child(
            &mut foundation::strand::supervised::StrandSpawner::new(&mut executor, &mut factories),
            ChildId(1),
            Restart::Permanent,
        )
        .unwrap();

    // It serves.
    pump(&mut executor, &mut steward, &mut factories, 0, usize::MAX);
    executor.deliver(to(first), PING, b"one").unwrap();
    pump(&mut executor, &mut steward, &mut factories, 1, usize::MAX);
    assert_eq!(&*executor.next_outbound().unwrap().payload, b"one");

    // It crashes, and the steward starts a replacement.
    executor.deliver(to(first), CRASH, b"").unwrap();
    let result = pump(&mut executor, &mut steward, &mut factories, 2, usize::MAX);
    assert_eq!(result.escalation, None);
    assert_eq!(starts.get(), 2);
    let second = steward.child_address(ChildId(1)).unwrap();
    assert_ne!(first, second);

    // The old address is dead, the new one serves.
    assert_eq!(
        executor.deliver(to(first), PING, b"late"),
        Err(SendError::NoSuchStrand)
    );
    pump(&mut executor, &mut steward, &mut factories, 3, usize::MAX);
    executor.deliver(to(second), PING, b"two").unwrap();
    pump(&mut executor, &mut steward, &mut factories, 4, usize::MAX);
    assert_eq!(&*executor.next_outbound().unwrap().payload, b"two");
}

#[test]
fn a_worker_that_keeps_crashing_makes_the_steward_give_up() {
    let mut executor = Executor::new(ExecutorConfiguration::default());
    let mut factories = Factories::new();
    let starts = Rc::new(Cell::new(0));
    let counter = Rc::clone(&starts);
    factories.register(ChildId(1), StrandOptions::default(), move |_| {
        counter.set(counter.get() + 1);
        async { Err(Failure { code: 1 }) }
    });
    let mut steward = Steward::new(policy(Strategy::OneForOne, 3, 1_000));
    steward
        .start_child(
            &mut foundation::strand::supervised::StrandSpawner::new(&mut executor, &mut factories),
            ChildId(1),
            Restart::Permanent,
        )
        .unwrap();

    // Each turn runs the strands once, so a crash loop takes one turn per restart and the
    // host stays responsive in between. Three restarts are allowed; the fourth failure
    // makes the steward give up.
    let mut turns = 0;
    let escalation = loop {
        let result = pump(
            &mut executor,
            &mut steward,
            &mut factories,
            turns,
            usize::MAX,
        );
        turns += 1;
        if result.escalation.is_some() {
            break result.escalation;
        }
        assert!(turns < 10, "the steward never gave up");
    };

    assert_eq!(escalation, Some(Escalation::IntensityExceeded));
    assert_eq!(turns, 4);
    assert_eq!(starts.get(), 4);
    assert_eq!(executor.live_count(), 0);
    assert_eq!(steward.running_count(), 0);
}

#[test]
fn one_for_all_restarts_a_healthy_sibling_along_with_the_failed_child() {
    let mut executor = Executor::new(ExecutorConfiguration::default());
    let mut factories = Factories::new();
    let worker_starts = Rc::new(Cell::new(0));
    let sibling_starts = Rc::new(Cell::new(0));
    factories.register(
        ChildId(1),
        StrandOptions::default(),
        echo_worker(&worker_starts),
    );
    let counter = Rc::clone(&sibling_starts);
    factories.register(ChildId(2), StrandOptions::default(), move |context| {
        counter.set(counter.get() + 1);
        async move {
            context.receive(Selector::ANY).await;
            Ok(())
        }
    });
    let mut steward = Steward::new(policy(Strategy::OneForAll, 5, 1_000));
    let (worker, sibling) = {
        let mut spawner =
            foundation::strand::supervised::StrandSpawner::new(&mut executor, &mut factories);
        (
            steward
                .start_child(&mut spawner, ChildId(1), Restart::Permanent)
                .unwrap(),
            steward
                .start_child(&mut spawner, ChildId(2), Restart::Permanent)
                .unwrap(),
        )
    };
    pump(&mut executor, &mut steward, &mut factories, 0, usize::MAX);

    executor.deliver(to(worker), CRASH, b"").unwrap();
    pump(&mut executor, &mut steward, &mut factories, 1, usize::MAX);

    assert_eq!((worker_starts.get(), sibling_starts.get()), (2, 2));
    assert!(!executor.is_alive(sibling));
    assert!(executor.is_alive(steward.child_address(ChildId(2)).unwrap()));
    assert_eq!(executor.live_count(), 2);
}

#[test]
fn a_missing_factory_is_reported_not_ignored() {
    let mut executor = Executor::new(ExecutorConfiguration::default());
    let mut factories = Factories::new();
    let mut steward: Steward<StrandAddress> = Steward::new(policy(Strategy::OneForOne, 1, 1));

    let error = steward
        .start_child(
            &mut foundation::strand::supervised::StrandSpawner::new(&mut executor, &mut factories),
            ChildId(9),
            Restart::Permanent,
        )
        .unwrap_err();

    assert_eq!(error, StrandSpawnError::UnknownChild(ChildId(9)));
}

#[test]
fn a_million_strands_each_receive_a_message_and_finish() {
    const COUNT: u32 = 1_000_000;
    let mut executor = Executor::new(ExecutorConfiguration {
        strand_limit: 1_000_000,
        ..ExecutorConfiguration::default()
    });
    let finished = Rc::new(Cell::new(0_u32));
    let mut addresses = Vec::new();
    for _ in 0..COUNT {
        let finished = Rc::clone(&finished);
        addresses.push(
            executor
                .spawn(StrandOptions::default(), |context| async move {
                    context.receive(Selector::ANY).await;
                    finished.set(finished.get() + 1);
                    Ok(())
                })
                .unwrap(),
        );
    }
    assert_eq!(
        executor.run(0, usize::MAX),
        Slice::Idle {
            next_deadline: None
        }
    );
    assert_eq!(executor.live_count(), COUNT as usize);

    for address in addresses {
        executor.deliver(to(address), PING, b"x").unwrap();
    }
    executor.run(0, usize::MAX);

    assert_eq!(finished.get(), COUNT);
    assert_eq!(executor.live_count(), 0);
}
