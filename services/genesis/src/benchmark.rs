//! The measured actor uses the ordinary runtime and system calls. No serial I/O here.

use foundation::{
    address::LocalAddress,
    benchmark::{
        BURST, COMMAND, COMMAND_BYTES, CONSUME, DATA, ECHO, PING, PRODUCE, PRODUCERS, REPORT,
        REPORT_BYTES, SAMPLES, SELECT, WARMUP, YIELD,
    },
    messaging::RECEIVED_HEADER_BYTE_COUNT,
    system_call_status::SystemCallStatus,
    tag::Tag,
};
use runtime::{
    execution::{monotonic_nanoseconds, yield_execution},
    inbox::{MessageSelector, await_matching, current_address, receive_message, tell_actor},
};

use super::fail;

fn clock() -> u64 {
    monotonic_nanoseconds().unwrap_or_else(|_| fail())
}

fn send(to: LocalAddress, sequence: u64, bytes: &[u8]) {
    tell_actor(to, DATA, sequence, bytes).unwrap_or_else(|_| fail());
}

fn exchange(peer: LocalAddress, initiate: bool, samples: &mut [u8]) {
    let selector = MessageSelector {
        sender: Some(peer),
        tag: Some(DATA),
        correlation: None,
    };
    let mut record = [0; RECEIVED_HEADER_BYTE_COUNT + 8];
    for round in 0..WARMUP + SAMPLES {
        let sequence = round as u64;
        let payload = sequence.to_le_bytes();
        let start = if initiate {
            let start = clock();
            send(peer, sequence, &payload);
            start
        } else {
            0
        };
        let reply = await_matching(selector, &mut record).unwrap_or_else(|_| fail());
        let end = if initiate { clock() } else { 0 };
        if reply.correlation != sequence || reply.payload != payload {
            fail();
        }
        if initiate {
            record_sample(samples, round, end - start);
        } else {
            send(peer, sequence, reply.payload);
        }
    }
}

fn record_sample(samples: &mut [u8], round: usize, elapsed: u64) {
    if let Some(index) = round.checked_sub(WARMUP) {
        let offset = index * size_of::<u64>();
        samples
            .get_mut(offset..offset + 8)
            .unwrap_or_else(|| fail())
            .copy_from_slice(&elapsed.to_le_bytes());
    }
}

fn selective(owner: LocalAddress, depth: u64, samples: &mut [u8]) {
    let mut record = [0; RECEIVED_HEADER_BYTE_COUNT + 8];
    for id in 1..depth {
        send(owner, id, &id.to_le_bytes());
    }
    let selector = MessageSelector {
        sender: Some(owner),
        tag: Some(DATA),
        correlation: Some(depth),
    };
    for round in 0..WARMUP + SAMPLES {
        send(owner, depth, &depth.to_le_bytes());
        let start = clock();
        let received = receive_message(selector, &mut record).unwrap_or_else(|_| fail());
        let elapsed = clock() - start;
        if received.correlation != depth || received.payload != depth.to_le_bytes() {
            fail();
        }
        record_sample(samples, round, elapsed);
    }
    // The skipped prefix must still be in FIFO order.
    for id in 1..depth {
        let skipped =
            receive_message(MessageSelector::default(), &mut record).unwrap_or_else(|_| fail());
        if skipped.correlation != id || skipped.payload != id.to_le_bytes() {
            fail();
        }
    }
}

// Backpressure is part of the measured workload. A report can also
// encounter a full pool while other producers are still running.
fn send_when_ready(to: LocalAddress, tag: Tag, sequence: u64, payload: &[u8]) {
    loop {
        match tell_actor(to, tag, sequence, payload) {
            Ok(()) => return,
            Err(error) if error.status == SystemCallStatus::BudgetExhausted => {
                yield_execution().unwrap_or_else(|_| fail());
            }
            Err(_) => fail(),
        }
    }
}

fn stream(operation: u8, addresses: &[u8], per_stream: u64) {
    let mut peers = [LocalAddress::new(0, 0); PRODUCERS];
    let peers = peers
        .get_mut(..addresses.len() / 8)
        .unwrap_or_else(|| fail());
    if peers.is_empty() || addresses.len() % 8 != 0 {
        fail();
    }
    for (peer, bytes) in peers.iter_mut().zip(addresses.chunks_exact(8)) {
        *peer = LocalAddress::from_packed(u64::from_le_bytes(
            bytes.try_into().unwrap_or_else(|_| fail()),
        ));
    }
    if operation == PRODUCE {
        if per_stream * peers.len() as u64 != BURST as u64 {
            fail();
        }
        for sequence in 0..per_stream {
            for &destination in peers.iter() {
                send_when_ready(destination, DATA, sequence, &sequence.to_le_bytes());
            }
        }
    } else {
        let mut expected = [0u64; PRODUCERS];
        let mut record = [0; RECEIVED_HEADER_BYTE_COUNT + 8];
        let selector = MessageSelector {
            tag: Some(DATA),
            ..MessageSelector::default()
        };
        for _ in 0..per_stream * PRODUCERS as u64 {
            let message = await_matching(selector, &mut record).unwrap_or_else(|_| fail());
            let (_, next) = peers
                .iter()
                .zip(&mut expected)
                .find(|(peer, _)| **peer == message.sender)
                .unwrap_or_else(|| fail());
            if message.correlation != *next || message.payload != next.to_le_bytes() {
                fail();
            }
            *next += 1;
        }
        if expected != [per_stream; PRODUCERS] {
            fail();
        }
    }
}

pub(super) fn run() -> ! {
    let owner = current_address().unwrap_or_else(|_| fail());
    let mut command = [0; RECEIVED_HEADER_BYTE_COUNT + COMMAND_BYTES];
    let selector = MessageSelector {
        tag: Some(COMMAND),
        ..MessageSelector::default()
    };
    let assignment = await_matching(selector, &mut command).unwrap_or_else(|_| fail());
    let argument = assignment.correlation;
    let mut samples = [0; REPORT_BYTES];
    let result: &[u8] = match assignment.payload {
        [operation @ (PRODUCE | CONSUME), peers @ ..] => {
            stream(*operation, peers, argument);
            &[]
        }
        [PING] => {
            exchange(LocalAddress::from_packed(argument), true, &mut samples);
            &samples
        }
        [ECHO] => {
            exchange(LocalAddress::from_packed(argument), false, &mut samples);
            &[]
        }
        [SELECT] => {
            selective(owner, argument, &mut samples);
            &samples
        }
        [YIELD] => {
            for _ in 0..argument {
                yield_execution().unwrap_or_else(|_| fail());
            }
            &[]
        }
        _ => fail(),
    };
    send_when_ready(owner, REPORT, argument, result);
    // The controller verifies this parked state before reading the report.
    let _ = await_matching(selector, &mut command);
    fail()
}
