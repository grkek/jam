//! EL0 `ping` executable that periodically sends ping frames to `genesis`.
//!
//! Expects an initial [`START`] message from `genesis`, then sends a [`PING`] frame
//! every 5 seconds with an incrementing sequence number.

#![no_std]
#![no_main]

use foundation::{
    address::LocalAddress,
    messaging::MAXIMUM_RECORD_BYTE_COUNT,
    system_call_status::SystemCallStatus,
    user_land::START,
    user_land::{PING, PONG},
};
use runtime::{
    execution::{monotonic_nanoseconds, yield_execution},
    inbox::{self, MessageSelector},
};

const INTERVAL_NANOSECONDS: u64 = 1_000_000_000;

fn fail() -> ! {
    // SAFETY: Intentional illegal instruction raises the actor-local failure path.
    unsafe {
        core::arch::asm!("brk #0", options(noreturn));
    }
}

fn require<ResultValue, ErrorValue>(result: Result<ResultValue, ErrorValue>) -> ResultValue {
    result.unwrap_or_else(|_| fail())
}

fn drain_pongs(genesis_actor: LocalAddress, record_buffer: &mut [u8]) {
    let pong_selector = MessageSelector {
        sender: Some(genesis_actor),
        tag: Some(PONG),
        correlation: None,
    };

    loop {
        match inbox::receive_message(pong_selector, record_buffer) {
            Ok(_) => {}
            Err(messaging_error) if messaging_error.status == SystemCallStatus::WouldBlock => {
                return;
            }
            Err(_) => fail(),
        }
    }
}

fn sleep_nanoseconds(duration_nanoseconds: u64) {
    let wake_deadline = require(monotonic_nanoseconds()).saturating_add(duration_nanoseconds);
    while require(monotonic_nanoseconds()) < wake_deadline {
        require(yield_execution());
    }
}

fn run_ping(genesis_actor: LocalAddress, record_buffer: &mut [u8]) -> ! {
    let mut sequence_number = 1_u64;

    loop {
        require(inbox::tell_actor(
            genesis_actor,
            PING,
            sequence_number,
            &sequence_number.to_le_bytes(),
        ));
        drain_pongs(genesis_actor, record_buffer);
        sleep_nanoseconds(INTERVAL_NANOSECONDS);
        sequence_number = sequence_number.wrapping_add(1);
    }
}

/// Reports an actor-local failure instead of spinning indefinitely after a panic.
#[panic_handler]
fn on_panic(_information: &core::panic::PanicInfo<'_>) -> ! {
    fail()
}

/// Entry point for the `ping` EL0 executable.
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut record_buffer = [0_u8; MAXIMUM_RECORD_BYTE_COUNT];
    let startup_selector = MessageSelector {
        sender: None,
        tag: Some(START),
        correlation: None,
    };

    loop {
        match inbox::receive_message(startup_selector, &mut record_buffer) {
            Ok(startup_message) => run_ping(startup_message.sender, &mut record_buffer),
            Err(messaging_error) if messaging_error.status == SystemCallStatus::WouldBlock => {
                require(inbox::await_inbox(startup_selector));
            }
            Err(_) => fail(),
        }
    }
}
