//! Run one serial audit and reap only its own QEMU process.
use super::{Board, Options, benchmark, build_board};
use std::{
    io::{BufRead, BufReader},
    path::Path,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

pub(super) fn verify(
    root: &Path,
    board: Board,
    options: &Options,
    timeout_seconds: u64,
    mut observe: impl FnMut(&str) -> Result<bool, String>,
) -> Result<(), String> {
    let output = build_board(root, board, options)?;
    let mut guest = benchmark::launch(&output, board, &[])?;
    let result = (|| {
        let serial = guest.stdout.take().ok_or("no serial output")?;
        let (sender, receiver) = mpsc::sync_channel(128);
        thread::spawn(move || {
            for line in BufReader::new(serial).lines() {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let deadline = Instant::now() + Duration::from_secs(timeout_seconds);
        loop {
            let timeout = deadline
                .checked_duration_since(Instant::now())
                .ok_or("guest timed out")?;
            let line = receiver
                .recv_timeout(timeout)
                .map_err(|e| format!("waiting for guest completion ({e})"))?
                .map_err(|e| e.to_string())?;
            println!("{line}");
            if observe(&line)? {
                return Ok(());
            }
        }
    })();
    benchmark::stop(&mut guest)?;
    result
}
