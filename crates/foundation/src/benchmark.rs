//! Private message protocol between the benchmark boot plan and its EL0 workers.

use crate::tag::Tag;

/// Command payload is a single operation byte, with an argument in the correlation field.
pub const COMMAND: Tag = Tag::new(0xbec0, 1);
/// Ping, reply, or selective receive candidate.
pub const DATA: Tag = Tag::new(0xbec0, 2);
/// An actor retains its own result until the controller collects it.
pub const REPORT: Tag = Tag::new(0xbec0, 3);
/// Initiate validated request/reply exchanges with the supplied partner.
pub const PING: u8 = 1;
/// Echo every request from the supplied partner.
pub const ECHO: u8 = 2;
/// Measure the last matching message at the supplied depth.
pub const SELECT: u8 = 3;
/// Yield to runnable peers for the supplied number of iterations.
pub const YIELD: u8 = 4;
/// Warm-up iterations excluded from latency distributions.
pub const WARMUP: usize = 8;
/// Timed observations per distribution.
pub const SAMPLES: usize = 100;
/// Little-endian nanosecond observations per report.
pub const REPORT_BYTES: usize = SAMPLES * size_of::<u64>();
/// Continuously send to the supplied list of destinations.
pub const PRODUCE: u8 = 5;
/// Validate a stream from each named producer.
pub const CONSUME: u8 = 6;
/// Four producers, with either one or four receivers.
pub const PRODUCERS: usize = 4;
/// Each producer sends this many data messages per trial.
pub const BURST: usize = 512;
/// Operation byte and a list of packed local addresses.
pub const COMMAND_BYTES: usize = 1 + PRODUCERS * size_of::<u64>();
