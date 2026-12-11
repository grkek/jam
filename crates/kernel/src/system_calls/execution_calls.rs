//! Calls about the caller's own execution: reading the clock and yielding the core.

use foundation::{
    system_call::{STATUS_REGISTER, VALUE_REGISTER},
    system_call_status::SystemCallStatus,
    time::ticks_to_nanoseconds,
};

use crate::{
    architecture::aarch64::{
        exceptions::TrapFrame,
        time::{boot_ticks, read_counter_frequency, read_counter_value},
    },
    scheduling::scheduler::yield_current_actor,
};

/// Nanoseconds since this node booted, from the architected counter.
///
/// The counter is shared by every core and only counts forward, so two reads on different
/// cores never disagree about order. Its origin is the boot counter value the kernel recorded.
#[must_use]
pub fn monotonic_nanoseconds() -> u64 {
    let elapsed_ticks = read_counter_value().saturating_sub(boot_ticks());
    ticks_to_nanoseconds(elapsed_ticks, read_counter_frequency())
}

/// Writes a status and value into the frame the actor resumes from.
fn answer(frame: &mut TrapFrame, status: SystemCallStatus, value: u64) {
    frame.general_registers[usize::from(STATUS_REGISTER)] = status.number();
    frame.general_registers[usize::from(VALUE_REGISTER)] = value;
}

/// `ReadMonotonicTime`: status in `x0`, nanoseconds since boot in `x1`. Takes no arguments.
pub fn read_monotonic_time(frame: &mut TrapFrame) {
    answer(frame, SystemCallStatus::Accepted, monotonic_nanoseconds());
}

/// `YieldExecution`: gives other runnable actors a turn, then resumes the caller.
///
/// The result is written first because the actor resumes from this very frame, possibly on a
/// different core. Returns the frame to resume, which is the caller's own when nothing else waits.
#[must_use]
pub fn yield_execution(trap_frame: *mut TrapFrame) -> *mut TrapFrame {
    // SAFETY: The dispatcher supplies the live, exclusively owned saved frame.
    answer(unsafe { &mut *trap_frame }, SystemCallStatus::Accepted, 0);
    yield_current_actor(trap_frame as usize) as *mut TrapFrame
}
