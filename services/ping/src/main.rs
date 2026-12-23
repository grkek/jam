//! EL0 `ping` executable that periodically sends ping frames to `genesis` using strands.
//!
//! Expects an initial [`START`] message from `genesis`, then runs two cooperative strands:
//! - A ping strand that sends a [`PING`] frame every second with an incrementing sequence number.
//! - A pong strand that consumes [`PONG`] replies delivered from the actor inbox.

#![no_std]
#![no_main]

use foundation::strand::{
    address::{Envelope, StrandAddress},
    executor::{Executor, ExecutorConfiguration, Failure, Slice, StrandOptions},
    mailbox::Selector,
};
use foundation::{
    address::LocalAddress,
    messaging::MAXIMUM_RECORD_BYTE_COUNT,
    system_call_status::SystemCallStatus,
    user_land::{PING, PONG, START},
};
use runtime::{
    execution::{monotonic_nanoseconds, yield_execution},
    inbox::{self, MessageSelector},
};

const INTERVAL_NANOSECONDS: u64 = 2_500_000_000;
const STRAND_LIMIT: usize = 2;
const OUTBOX_CAPACITY: usize = 8;
const STRAND_POLL_BUDGET: usize = 64;

fn fail() -> ! {
    // SAFETY: Intentional illegal instruction raises the actor-local failure path.
    unsafe {
        core::arch::asm!("brk #0", options(noreturn));
    }
}

fn require<ResultValue, ErrorValue>(result: Result<ResultValue, ErrorValue>) -> ResultValue {
    result.unwrap_or_else(|_| fail())
}

fn drain_outbound(executor: &mut Executor) {
    while let Some(outbound_message) = executor.next_outbound() {
        require(inbox::tell_actor(
            outbound_message.actor,
            outbound_message.tag,
            0,
            &outbound_message.payload,
        ));
    }
}

fn drain_pongs(
    executor: &mut Executor,
    pong_selector: MessageSelector,
    destination: StrandAddress,
    record_buffer: &mut [u8],
) {
    loop {
        match inbox::receive_message(pong_selector, record_buffer) {
            Ok(received_message) => {
                require(executor.deliver(
                    Envelope {
                        destination,
                        sender: StrandAddress::NONE,
                    },
                    received_message.tag,
                    received_message.payload,
                ));
            }
            Err(messaging_error) if messaging_error.status == SystemCallStatus::WouldBlock => {
                return;
            }
            Err(_) => fail(),
        }
    }
}

fn run_ping(genesis_actor: LocalAddress, record_buffer: &mut [u8]) -> ! {
    let mut executor = Executor::new(ExecutorConfiguration {
        strand_limit: STRAND_LIMIT,
        outbox_limit: OUTBOX_CAPACITY,
    });

    let _ping_strand = require(executor.spawn(
        StrandOptions::default(),
        move |context| async move {
            let mut sequence_number = 1_u64;
            loop {
                context
                    .send_to_actor(genesis_actor, None, PING, &sequence_number.to_le_bytes())
                    .map_err(|_| Failure { code: 1 })?;
                context.sleep(INTERVAL_NANOSECONDS).await;
                sequence_number = sequence_number.wrapping_add(1);
            }
        },
    ));

    let pong_strand = require(
        executor.spawn(StrandOptions::default(), |context| async move {
            loop {
                let _pong_message = context.receive(Selector::tagged(PONG)).await;
            }
        }),
    );

    let pong_selector = MessageSelector {
        sender: Some(genesis_actor),
        tag: Some(PONG),
        correlation: None,
    };

    loop {
        let current_nanoseconds = require(monotonic_nanoseconds());
        let execution_slice = executor.run(current_nanoseconds, STRAND_POLL_BUDGET);
        drain_outbound(&mut executor);
        drain_pongs(&mut executor, pong_selector, pong_strand, record_buffer);

        match execution_slice {
            Slice::Busy => {}
            Slice::Idle {
                next_deadline: Some(wake_deadline),
            } => {
                while require(monotonic_nanoseconds()) < wake_deadline {
                    drain_pongs(&mut executor, pong_selector, pong_strand, record_buffer);
                    require(yield_execution());
                }
            }
            Slice::Idle {
                next_deadline: None,
            } => {
                require(inbox::await_inbox(pong_selector));
                drain_pongs(&mut executor, pong_selector, pong_strand, record_buffer);
            }
        }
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
