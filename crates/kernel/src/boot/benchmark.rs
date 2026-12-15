//! Benchmark-only boot controller. Workers run the ordinary EL0 runtime and messaging ABI.
//! A single boot core collects results only after each actor parks. No UART writes are timed.

use crate::{
    actors::{
        control_block::State,
        divider::{default_configuration, system_limit},
        inbox::MessageMetadata,
        lifecycle::terminate_waiting_actor,
        message_storage::MESSAGE_POOL,
        snapshot, table,
    },
    architecture::aarch64::{
        early_console::EarlyConsole,
        interrupt_controller::request_reschedule,
        processor,
        time::{read_counter_frequency, read_counter_value},
    },
    information,
    memory::frame_allocator::with_frame_allocator,
    messaging::delivery::{release_message, tell_actor},
    programs::GENESIS_PROGRAM,
    scheduling::core_local::{
        CORE_COUNT, CoreLocal, NO_ACTOR, core_locals, current_core_index, online_core_count,
    },
    system_calls::execution_calls::monotonic_nanoseconds as now,
};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use foundation::{
    actor::{Actor, Image},
    address::LocalAddress,
    benchmark::{
        BURST, COMMAND, COMMAND_BYTES, CONSUME, ECHO, PING, PRODUCE, PRODUCERS, REPORT,
        REPORT_BYTES, SAMPLES, SELECT, WARMUP, YIELD,
    },
    farewell::KERNEL_ADDRESS,
    name::Name,
    physical_memory::PHYSICAL_FRAME_BYTE_COUNT,
    time::ticks_to_nanoseconds,
};

const WORKERS: usize = 12;
const TURNS: u64 = 512;
const TIMEOUT_NS: u64 = 30_000_000_000;
type Samples = [u64; SAMPLES];

// 0 lets JAM place and steal normally. Otherwise map slots onto the first N cores.
static PLACEMENT_WIDTH: AtomicUsize = AtomicUsize::new(1);

pub(crate) fn controlled_placement() -> bool {
    PLACEMENT_WIDTH.load(Ordering::Acquire) != 0
}

pub(crate) fn placement(slot: usize) -> Option<&'static CoreLocal> {
    let width = PLACEMENT_WIDTH.load(Ordering::Acquire);
    core_locals().get(slot.checked_rem(width)?)
}

// Only the two actors on core zero collect handoff samples. The clock stops before
// bookkeeping. A yield which selected its own frame or idle is not a handoff.
static MEASURE_YIELD: AtomicBool = AtomicBool::new(false);
static HANDOFF_COUNT: AtomicUsize = AtomicUsize::new(0);
static HANDOFFS: [AtomicU64; SAMPLES] = [const { AtomicU64::new(0) }; SAMPLES];

pub(crate) fn begin_yield(core: &CoreLocal) -> Option<(usize, u64)> {
    MEASURE_YIELD
        .load(Ordering::Relaxed)
        .then(|| (core.current_slot_index(), read_counter_value()))
}

pub(crate) fn end_yield(core: &CoreLocal, measurement: Option<(usize, u64)>) {
    let Some((previous, start)) = measurement else {
        return;
    };
    let ticks = read_counter_value().wrapping_sub(start);
    let next = core.current_slot_index();
    if previous == next || next == NO_ACTOR || previous == NO_ACTOR {
        return;
    }
    let ordinal = HANDOFF_COUNT.fetch_add(1, Ordering::Relaxed);
    if let Some(sample) = ordinal.checked_sub(WARMUP).and_then(|i| HANDOFFS.get(i)) {
        sample.store(ticks, Ordering::Relaxed);
    }
}

#[repr(align(64))]
struct Probes {
    total: AtomicU64,
    busy: AtomicU64,
}
static PROBING: AtomicBool = AtomicBool::new(false);
static PROBES: [Probes; CORE_COUNT] = [const {
    Probes {
        total: AtomicU64::new(0),
        busy: AtomicU64::new(0),
    }
}; CORE_COUNT];

/// Sample the queue lock immediately before acquisition. This is not a wait-time measurement.
pub(crate) fn probe_queue(busy: bool) {
    if PROBING.load(Ordering::Relaxed) {
        if let Some(probes) = PROBES.get(current_core_index()) {
            probes.total.fetch_add(1, Ordering::Relaxed);
            if busy {
                probes.busy.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

fn samples(name: &str, values: &Samples) {
    information!(EarlyConsole, "JAM_BENCH samples {name} {values:?}");
}

fn value(name: &str, unit: &str, amount: u64) {
    information!(EarlyConsole, "JAM_BENCH value {name} {unit} {amount}");
}

fn free_frames() -> usize {
    let Some(count) = with_frame_allocator(|frames| frames.free_frame_count()) else {
        unreachable!()
    };
    count
}

fn verify_baseline(baseline: usize) {
    assert_eq!(snapshot::current(), (0, 0), "actor leak");
    assert_eq!(free_frames(), baseline, "frame drift");
    let pool = MESSAGE_POOL.lock();
    assert_eq!(pool.allocated_count(), 0, "leaked payload");
    assert_eq!(pool.reserved_count(), 0, "leaked reservation");
    assert_eq!(pool.statistics().charged_bytes, 0, "leaked charge");
}

fn wait(address: LocalAddress, report: bool) {
    let deadline = now() + TIMEOUT_NS;
    loop {
        let ready = table::with_control_block(address.slot_index() as usize, |actor| {
            assert_eq!(
                actor.generation_counter,
                address.generation_counter(),
                "worker exited"
            );
            if actor.state != State::Waiting || actor.queued {
                return false;
            }
            let Some(inbox) = actor.inbox.as_ref() else {
                return false;
            };
            if report {
                inbox.message_count() == 1
                    && inbox.count_matching(|m| m.tag == REPORT && m.sender == address) == 1
            } else {
                inbox.message_count() == 0
            }
        });
        if ready == Some(true) {
            return;
        }
        assert!(
            now() < deadline,
            "benchmark timeout for {address} report={report}"
        );
        core::hint::spin_loop();
    }
}

fn spawn() -> (LocalAddress, u64) {
    let actor = Actor::new(
        Name::UNNAMED,
        default_configuration(),
        Image::Elf(GENESIS_PROGRAM),
    );
    // The boot core owns the new worker's queue in the lifecycle test. Prevent
    // first execution from falling inside the enqueue measurement.
    let mask = processor::mask_interrupts();
    let start = now();
    let result = table::enqueue(actor);
    let elapsed = now() - start;
    processor::restore_interrupts(mask);
    let Ok(address) = result else {
        unreachable!("benchmark spawn failed")
    };
    let target = placement(address.slot_index() as usize).map_or(0, CoreLocal::core_index);
    request_reschedule(target);
    wait(address, false);
    (address, elapsed)
}

fn terminate(address: LocalAddress) -> u64 {
    let start = now();
    let result = terminate_waiting_actor(address);
    let elapsed = now() - start;
    assert!(result.is_ok(), "parked actor cleanup failed");
    elapsed
}

fn assign(address: LocalAddress, operation: u8, argument: u64) {
    let metadata = MessageMetadata {
        sender: KERNEL_ADDRESS,
        tag: COMMAND,
        correlation: argument,
    };
    assert!(
        tell_actor(address, metadata, &[operation]).is_ok(),
        "assignment refused"
    );
}

/// The worker has parked on COMMAND. Remove its private report before recycling it.
/// Never nest the inbox and payload locks.
fn collect(address: LocalAddress, argument: u64, output: Option<&mut Samples>) {
    wait(address, true);
    let slot = address.slot_index() as usize;
    let envelope = table::with_control_block(slot, |actor| {
        assert_eq!(actor.generation_counter, address.generation_counter());
        assert_eq!(actor.state, State::Waiting);
        if let Some(target) = placement(slot) {
            assert_eq!(
                actor.last_core_index,
                Some(target.core_index()),
                "placement mismatch"
            );
        }
        let inbox = actor.inbox.as_mut()?;
        inbox.close();
        inbox.drain_closed()
    })
    .flatten();
    let Some(envelope) = envelope else {
        unreachable!("missing report")
    };
    assert_eq!(envelope.metadata.correlation, argument);
    let mut bytes = [0; REPORT_BYTES];
    let length = MESSAGE_POOL
        .lock()
        .copy_payload(&envelope.descriptor, &mut bytes);
    release_message(envelope.descriptor);
    assert_eq!(length, Ok(if output.is_some() { REPORT_BYTES } else { 0 }));
    if let Some(values) = output {
        for (value, chunk) in values.iter_mut().zip(bytes.chunks_exact(8)) {
            let Ok(word) = chunk.try_into() else {
                unreachable!()
            };
            *value = u64::from_le_bytes(word);
        }
    }
    terminate(address);
}

fn lifecycle() {
    let mut creation = [0; SAMPLES];
    let mut termination = [0; SAMPLES];
    for _ in 0..WARMUP {
        terminate(spawn().0);
    }
    for (created, ended) in creation.iter_mut().zip(&mut termination) {
        let (address, elapsed) = spawn();
        *created = elapsed;
        *ended = terminate(address);
    }
    samples("spawn", &creation);
    samples("terminate_parked", &termination);
}

fn messaging(width: usize, label: &str) {
    PLACEMENT_WIDTH.store(width, Ordering::Release);
    let sender = spawn().0;
    let receiver = spawn().0;
    assert_eq!(
        sender.slot_index() as usize % width != receiver.slot_index() as usize % width,
        width == 2
    );
    assign(receiver, ECHO, sender.to_packed());
    assign(sender, PING, receiver.to_packed());
    let mut values = [0; SAMPLES];
    collect(sender, receiver.to_packed(), Some(&mut values));
    collect(receiver, sender.to_packed(), None);
    samples(label, &values);
}

fn selective(depth: u64, label: &str) {
    let address = spawn().0;
    assign(address, SELECT, depth);
    let mut values = [0; SAMPLES];
    collect(address, depth, Some(&mut values));
    samples(label, &values);
}

/// Publish both workers before either can yield, then retain only real switches.
fn handoff(label: &str) {
    let first = spawn().0;
    let second = spawn().0;
    let mask = processor::mask_interrupts();
    HANDOFF_COUNT.store(0, Ordering::Relaxed);
    MEASURE_YIELD.store(true, Ordering::Release);
    assign(first, YIELD, TURNS);
    assign(second, YIELD, TURNS);
    processor::restore_interrupts(mask);
    wait(first, true);
    wait(second, true);
    MEASURE_YIELD.store(false, Ordering::Release);
    assert!(
        HANDOFF_COUNT.load(Ordering::Acquire) >= WARMUP + SAMPLES,
        "too few handoffs"
    );
    collect(first, TURNS, None);
    collect(second, TURNS, None);
    let frequency = read_counter_frequency();
    let values = HANDOFFS
        .each_ref()
        .map(|ticks| ticks_to_nanoseconds(ticks.load(Ordering::Relaxed), frequency));
    samples(label, &values);
}

fn scheduler_counts() -> [u64; 4] {
    let mut totals = [0; 4];
    for core in core_locals() {
        let s = core.scheduler_statistics();
        for (total, current) in totals.iter_mut().zip([
            s.actor_dispatch_count,
            s.steal_attempt_count,
            s.stolen_actor_count,
            s.migration_count,
        ]) {
            *total += current;
        }
    }
    totals
}

fn contention() {
    let initial = free_frames();
    let actors: [LocalAddress; WORKERS] = core::array::from_fn(|_| spawn().0);
    let used = initial - free_frames();
    value("resident_workers", "actors", WORKERS as u64);
    value(
        "resident_per_actor",
        "bytes",
        used as u64 * PHYSICAL_FRAME_BYTE_COUNT / WORKERS as u64,
    );
    let mask = processor::mask_interrupts();
    for actor in actors {
        assign(actor, YIELD, TURNS);
    }
    let before = scheduler_counts();
    PROBING.store(true, Ordering::Release);
    let start = now();
    PLACEMENT_WIDTH.store(0, Ordering::Release);
    processor::restore_interrupts(mask);
    for actor in actors {
        wait(actor, true);
    }
    let elapsed = now() - start;
    PROBING.store(false, Ordering::Release);
    let after = scheduler_counts();
    for actor in actors {
        collect(actor, TURNS, None);
    }
    value("worker_yields", "calls", WORKERS as u64 * TURNS);
    value("worker_elapsed", "ns", elapsed);
    for ((name, end), begin) in ["dispatches", "steal_scans", "stolen_actors", "migrations"]
        .into_iter()
        .zip(after)
        .zip(before)
    {
        value(name, "count", end - begin);
    }
    value(
        "queue_probes",
        "count",
        PROBES.iter().map(|p| p.total.load(Ordering::Relaxed)).sum(),
    );
    value(
        "queue_busy",
        "count",
        PROBES.iter().map(|p| p.busy.load(Ordering::Relaxed)).sum(),
    );
}

fn assign_stream(actor: LocalAddress, operation: u8, peers: &[LocalAddress], count: u64) {
    let mut command = [operation; COMMAND_BYTES];
    let Some(bytes) = command.get_mut(1..) else {
        unreachable!()
    };
    for (chunk, peer) in bytes.chunks_exact_mut(8).zip(peers) {
        chunk.copy_from_slice(&peer.to_packed().to_le_bytes());
    }
    let metadata = MessageMetadata {
        sender: KERNEL_ADDRESS,
        tag: COMMAND,
        correlation: count,
    };
    let Some(payload) = command.get(..=8 * peers.len()) else {
        unreachable!()
    };
    assert!(
        tell_actor(actor, metadata, payload).is_ok(),
        "stream assignment refused"
    );
}

/// Start the whole cohort from one queue. Enable work stealing only once
/// every worker has its assignment, so setup cannot overlap the measured burst.
fn throughput<const RECEIVERS: usize>(name: &str, elapsed_name: &str) {
    PLACEMENT_WIDTH.store(1, Ordering::Release);
    let producers: [LocalAddress; PRODUCERS] = core::array::from_fn(|_| spawn().0);
    let receivers: [LocalAddress; RECEIVERS] = core::array::from_fn(|_| spawn().0);
    let count = (BURST / RECEIVERS) as u64;
    let mask = processor::mask_interrupts();
    for receiver in receivers {
        assign_stream(receiver, CONSUME, &producers, count);
    }
    for producer in producers {
        assign_stream(producer, PRODUCE, &receivers, count);
    }
    let start = now();
    PLACEMENT_WIDTH.store(0, Ordering::Release);
    processor::restore_interrupts(mask);
    for actor in producers.into_iter().chain(receivers) {
        wait(actor, true);
    }
    let elapsed = now() - start;
    for actor in producers.into_iter().chain(receivers) {
        collect(actor, count, None);
    }
    value(elapsed_name, "ns", elapsed);
    value(
        name,
        "messages/s",
        (PRODUCERS * BURST) as u64 * 1_000_000_000 / elapsed,
    );
}

/// Runs isolated phases and emits the success marker only after all cleanup checks.
pub(super) fn run() {
    assert_eq!(current_core_index(), 0);
    assert!(
        core_locals().get(1).is_some_and(CoreLocal::is_online),
        "benchmark needs two cores"
    );
    let budget = system_limit().budget.inbox_message_budget;
    assert!(budget >= 8, "benchmark needs eight ordinary inbox slots");
    assert!(
        MESSAGE_POOL.lock().capacity() >= WORKERS,
        "benchmark needs room for all worker reports"
    );
    let baseline = free_frames();
    value("online", "cores", online_core_count() as u64);
    value("timer", "Hz", read_counter_frequency());
    value("inbox_limit", "messages", u64::from(budget));
    value(
        "pool_capacity",
        "messages",
        MESSAGE_POOL.lock().capacity() as u64,
    );
    lifecycle();
    verify_baseline(baseline);
    handoff("calibration");
    verify_baseline(baseline);
    messaging(1, "same_core_rtt");
    messaging(2, "cross_core_rtt");
    PLACEMENT_WIDTH.store(1, Ordering::Release);
    verify_baseline(baseline);
    selective(1, "select_head");
    selective(8, "select_eighth");
    let depth = u64::from(budget);
    value("tail_depth", "messages", depth);
    selective(depth, "select_tail");
    verify_baseline(baseline);
    handoff("yield_handoff");
    verify_baseline(baseline);
    contention();
    verify_baseline(baseline);
    value("burst_messages", "messages", (PRODUCERS * BURST) as u64);
    throughput::<1>("many_to_one", "many_to_one_elapsed");
    verify_baseline(baseline);
    throughput::<PRODUCERS>("many_to_many", "many_to_many_elapsed");
    verify_baseline(baseline);
    information!(EarlyConsole, "JAM_BENCH complete");
}
