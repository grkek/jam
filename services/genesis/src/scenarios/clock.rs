//! Scenarios about the actor's own clock and turn on the core.

use runtime::execution::{monotonic_nanoseconds, yield_execution};

use crate::support::{OrFail, require};

/// How many times the clock is read between yields.
const READS: u32 = 1_000;

/// How long the actor insists time must visibly pass, in nanoseconds.
const MINIMUM_ELAPSED_NANOSECONDS: u64 = 2_000_000;

/// Reads the clock and yields repeatedly, checking that both do what they promise.
///
/// The clock must never run backwards, even when yields move this actor to another core, and
/// it must advance. Yielding must always return, whether or not anything else is runnable.
pub fn time_and_yield() {
    let start = monotonic_nanoseconds().or_fail();
    let mut previous = start;

    for _ in 0..READS {
        let now = monotonic_nanoseconds().or_fail();
        require(now >= previous);
        previous = now;
        yield_execution().or_fail();
    }

    // Keep yielding until real time has passed. A clock stuck at zero, or a yield that
    // never returns, would show up here as a fault or as a run that does not finish.
    while previous.saturating_sub(start) < MINIMUM_ELAPSED_NANOSECONDS {
        let now = monotonic_nanoseconds().or_fail();
        require(now >= previous);
        previous = now;
        yield_execution().or_fail();
    }
}
