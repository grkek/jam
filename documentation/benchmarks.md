# Actor benchmarks

Run the following from the repository root with QEMU available.

```sh
cargo xtask benchmark --release
cargo xtask benchmark --release --board raspberry-pi-4
```

Omit `--release` for the debug profile. Each invocation builds a dedicated
kernel and Genesis image and replaces the selected board's boot artifacts.
Rebuild the normal image before copying it to a board. The benchmark runs
separately from stress and residency tests. It needs cores 0 and 1 online,
12 actor slots, 12 pool entries and an ordinary inbox budget of at least eight.

## Trials and export

The runner builds once and boots five independent QEMU guests. Each guest
has a 90-second timeout. A failed or incomplete trial stops the run before
publishing aggregate results. Set `--trials N` to choose 1 through 1,000 boots.

```sh
cargo xtask benchmark --release --trials 1
cargo xtask benchmark --release --trials 7 --csv
```

Results print to the terminal. Only `--csv` writes the summary and raw timings
to `target/<board>/benchmark-release.csv` and
`target/<board>/benchmark-release-samples.csv`. Debug builds use `debug`
in the filenames. Each export replaces these files. Runs without `--csv`
leave prior files untouched. Trial numbers start at one and sample indices at
zero. The raw file contains 900 timing samples per guest.

## CPU affinity

The default `--affinity auto` pauses QEMU on Linux, identifies its vCPU
threads, pins each to a distinct allowed logical CPU with `taskset`, verifies
the assignments under `/proc` and then resumes the guest. Virtual needs eight
allowed CPUs and Pi 4 needs four. Pinning does not reserve the CPUs.

On macOS and other unsupported hosts the runner announces unpinned mode.
If first-boot affinity setup fails, auto mode restarts unpinned. A later
pinning failure stops the series to prevent mixing modes. Use
`--affinity off` to disable pinning or `--affinity required` to fail when
placement cannot be verified.

## Automatic comparisons

```sh
cargo xtask benchmark --release --save-baseline
cargo xtask benchmark --release
cargo xtask benchmark --release --fail-above 15
```

The first command explicitly creates or replaces
`target/<board>/benchmark-release.baseline`. Keep this file between CI builds
on the same host. It is independent of CSV export. The second command
automatically compares against the saved reference. The runner checks the
board, profile, host OS and architecture, QEMU version, CPU placement,
online cores, clock frequency, message limits and workload sizes.
Use the same machine and trial count for both runs. A missing or incompatible
reference produces a notice and skips the comparison in normal mode.

The default comparison labels changes beyond 10% and leaves the exit status
unchanged. The last command requires a compatible reference and exits with
failure for regressions strictly above 15%. Higher p50, p95 and resident
bytes are worse. Lower ping-pong or burst rates are worse. The table shows
signed changes in the original units as a percentage of the baseline.
Use the threshold as a review signal. Check run variability before attributing
a change to the kernel.

## Interpreting results

Each trial measures 100 observations per latency row after eight warm-ups. The host computes
nearest-rank percentiles in nanoseconds. The raw CSV preserves acquisition
order. The guest uses its architectural timer. Serial printing happens outside
timed sections. Clock reads, interrupts, instrumentation and host scheduling
can affect results. Compare repeated runs on the same host with the same
QEMU version, board, profile and resource ceilings. QEMU timings do not
predict physical board speed.

Each percentile and rate is the median of the per-trial figures. The
maximum is the worst observation across all trials. SD is the between-trial
sample standard deviation of p50 for timing rows or of the value for scalar
rows. CV is SD divided by the mean, in percent. The summary CSV also includes
sample variance in squared units. A single trial leaves variability undefined,
and CV is undefined for a zero mean.

Compare the scheduler handoff before messaging with the one after selective
receive. The trial line prints both and the same-core RTT divided by the first
handoff. The ratio is diagnostic. It never rescales the reported nanoseconds.
The runner warns when the calibration CV exceeds 10%.

| Metric | Timed work |
| --- | --- |
| spawn | Kernel enqueue of a fresh Genesis ELF actor, ending before first execution |
| terminate_parked | Kernel teardown of a waiting actor |
| same_core_rtt | EL0 send through receipt of an eight-byte echo on core 0 |
| cross_core_rtt | Same exchange across cores 0 and 1 |
| select_head, select_eighth, select_tail | EL0 receive matching the last correlation at depths 1, 8 and the effective inbox limit. Filling and checking the skipped FIFO prefix happen outside the timer |
| calibration, yield_handoff | Scheduler work during a voluntary yield that selects a different actor. Exception entry and assembly restore are excluded |

Round-trip rates count two messages per exchange divided by the sum of measured
round-trip times. This measures sequential ping-pong with one outstanding
request.

The two burst tests each deliver 2,048 eight-byte messages without waiting
for individual acknowledgements. Four producers each send 512 messages.
`many_to_one` uses a single consumer and `many_to_many` rotates each producer
through four consumers. The kernel starts the cohort on one queue and enables
normal work stealing. Receivers validate the sender, per-stream order, bytes
and final counts. Senders yield and retry on backpressure. Rates include
scheduling, retries and the final worker reports. Only validated data messages
count toward throughput. The elapsed rows record the full interval in ns.
A finite burst measures throughput under load and cannot establish a
hardware saturation limit.

Controlled phases pin placement and suppress stealing. The scheduler phase
starts 12 parked workers on one queue, restores normal scheduling and measures
6,144 voluntary yields through the final parked report. Scheduler counters
cover all cores, including idle scans. Queue probes sample whether a lock
appeared busy just before acquisition. They cannot measure wait duration.

Resident bytes per actor are the free-frame delta for the 12 parked workers
divided by 12. This includes incremental allocations for this Genesis image.
Boot-time tables and shared pools are already allocated at baseline. Inbox
ceilings describe allowed charges and do not enter this calculation.

The guest checks payloads, ordering and placement, then verifies actor counts,
free frames, allocated and reserved messages and charged bytes after each
group. Any drift prevents the completion marker. Host report tests run with
`cargo test --manifest-path tools/xtask/Cargo.toml`.

## Messaging implementation

Correlation selectors search one of 32 FIFO buckets. Every candidate still
passes the sender, tag, correlation and cursor checks. Repeated or colliding
identifiers can still require a linear scan. Other selectors use arrival order
across the full inbox. A cancelled lease restores both positions. The bucket
endpoints add 128 bytes per inbox before layout and alignment effects. One-based
16-bit links support a shared pool of up to 65,535 slots.

Payloads of up to eight bytes travel in the handle. The receiver can read
those bytes without locking the payload pool. Each message retains one
allocation, its original charge and the existing farewell reservation rules.
Larger payloads use the pool. Free slots are reused from a bounded stack.

When a user send wakes a local waiter, the kernel commits the syscall result
and asks the scheduler to dispatch from its normal queue. Remote wakes share
a pending interrupt per destination queue. The interrupt handler clears the
flag under that queue's lock before checking for work.
