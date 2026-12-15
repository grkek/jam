//! Shared EL0 image for the system steward, Genesis and supervised services.
//! Normal boot assigns roles through authenticated parent messages. Stress
//! and benchmark boots retain their own entry protocols.

#![no_std]
#![no_main]

#[cfg(feature = "stress")]
extern crate alloc;

#[cfg(feature = "stress")]
mod bootstrap;
#[cfg(feature = "stress")]
mod scenarios;
#[cfg(feature = "stress")]
mod support;

#[cfg(feature = "stress")]
use support::fail;

/// Receives the assignment, runs it and exits.
#[cfg(feature = "stress")]
fn run() -> ! {
    let mut record = [0u8; 128];
    let assignment = bootstrap::Assignment::receive(&mut record);

    scenarios::run(&assignment, &mut record);
    support::finish()
}

#[cfg(not(any(feature = "stress", feature = "benchmark")))]
mod system;
#[cfg(not(any(feature = "stress", feature = "benchmark")))]
use system::run;

#[cfg(feature = "benchmark")]
mod benchmark;
#[cfg(feature = "benchmark")]
use benchmark::run;

/// Stops through an actor-local fault; never reports successful completion.
#[cfg(not(feature = "stress"))]
fn fail() -> ! {
    // SAFETY: Intentional illegal instruction raises the actor-local failure path.
    unsafe {
        core::arch::asm!("brk #0", options(noreturn));
    }
}

/// Reports an actor-local failure instead of spinning indefinitely after a panic.
#[panic_handler]
fn on_panic(_information: &core::panic::PanicInfo<'_>) -> ! {
    fail()
}

/// Starts Genesis after the kernel enters this actor at EL0.
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    run()
}
