# 0002 Strands and two-level supervision

Status: **Proposed**

## Context

An actor is the unit of hardware isolation: its own address space, its own kernel
stack, its own page tables. On the virtual board a live actor costs about 92 KiB of
frames, plus 24 KiB preallocated per slot for the table entry and kernel stack, and the
population is derived from RAM (2,831 actors on 512 MiB, never more than 65,536 because
of the 16-bit ASID). That suits services, drivers, and untrusted programs. It does not
suit the Erlang idiom of one process per connection, session, or device, which needs
hundreds of thousands of units that cost kilobytes each.

## Decision

Add a second, lightweight unit of concurrency *inside* an actor, and supervise it with
the same vocabulary as actors, so that one supervision tree has two enforcement domains.

| Concept | Name |
|---|---|
| Lightweight unit of concurrency inside an actor | `Strand` |
| Reference to a strand (slot plus generation) | `StrandAddress` |
| Strand scheduler, one per host actor | `Executor` |
| Notice that a strand ended | `StrandFarewell { strand, cause }` |
| Why a strand ended | `StrandCause` |
| Restart policy, shared by both levels | `Steward` |
| Starts and stops children for a steward | `Spawner` |
| Top-level steward | A `Steward` actor, supervising actors through the kernel |
| Per-actor steward | A `Steward` inside a host actor, supervising its strands |

`Actor` keeps the meaning ADR 0001 gave it: the unit of isolation. A strand is never
called an actor. The name `Strand` is a placeholder; it can be renamed in one pass.

## Rules

- Strands are stackless `async` tasks, cooperatively scheduled by an executor that lives
  in the host actor. A strand costs a few hundred bytes, not a stack.
- Strands may await only the runtime's own futures: receive, receive with timeout, sleep,
  and yield. The executor wakes strands itself and installs no real waker.
- The kernel sees only actors. A message for a strand carries a 16-byte envelope
  (destination and sender `StrandAddress`) at the front of its payload. The kernel never
  parses payloads and is unchanged by this decision.
- Strand addresses carry a generation, like actor addresses, so a stale address reaches
  no one even after its slot is reused.
- The runtime drains the actor's kernel inbox eagerly into per-strand mailboxes, each
  with its own budget and its own `OverflowPolicy`. Overflow ends the strand, not the
  actor. Sends between strands in one actor never enter the kernel.
- Time is supplied by the host. `Executor::run(now, budget)` polls at most `budget`
  strands and reports whether to run again at once or wait until a deadline.
- One `Steward` implementation serves both levels through the `Spawner` trait. Restart
  strategies are `OneForOne`, `OneForAll`, and `RestForOne`; children are `Permanent`,
  `Transient`, or `Temporary`; restarts are limited to `intensity` per `period`.
- When a per-actor steward gives up it terminates its strands and reports `Escalation`.
  The host then ends itself with a failing cause, and the top-level steward sees an
  ordinary `Farewell`. Escalation is the only edge between the two levels.
- A strand the steward starts during a turn first runs on the next turn, so a crash loop
  costs one turn per restart and cannot keep the host from reading its inbox.

## What each level can and cannot contain

| Failure | Strand level | Actor level |
|---|---|---|
| Strand returns a `Failure` | Restarted by the per-actor steward | n/a |
| Mailbox overflow | Strand ends, restarted | Actor ends only if the kernel inbox overflows |
| Stale or misdirected message | Rejected by generation check | Rejected by the kernel |
| Panic | **Ends the whole actor** | Contained and restartable |
| Memory fault | **Ends the whole actor** | Contained and restartable |
| Strand that never yields | **Starves its siblings** | Preempted by the kernel; watchdog can end it |

Strands share one address space and the workspace builds with `panic = "abort"`, so the
actor remains the memory-safety fault domain. Strand supervision covers expected
failures; unexpected ones escalate to the actor level. Cooperative scheduling is the
other limit: a strand that never awaits cannot be preempted from inside the actor.

## Measured

On the host, an idle strand waiting on a mailbox costs about 281 bytes, counted across
20,000 strands by a counting allocator (`crates/foundation/tests/strand_footprint.rs`). That is a
strand with no locals; a real strand carries its state in its future, so expect more.
At that size the default per-actor budget of 128 pages (512 KiB) holds roughly 1,800
idle strands, and 100,000 strands need about 27 MiB.

## Consequences

Implemented by this decision: the `foundation::strand` module, which is `no_std` plus `alloc`,
contains no `unsafe`, and does not depend on the kernel.

Not yet implemented, and required before a host actor can run strands for real:

- A global allocator for actors. `runtime::allocator` is one contiguous region and not a
  general-purpose heap; strands need a growable heap.
- Budget classes. Budgets can be lowered but never raised, so every actor is capped at
  the system default. A host that runs many strands needs a larger ceiling granted by
  its parent at spawn.
- `ReadMonotonicTime`, for the `now` the executor needs, and `YieldExecution`.
- The kernel lifecycle calls (`SpawnActor`, `WatchActor`, `BecomeGuardian`,
  `TerminateActor`), so the top-level steward can supervise actors. Until then a
  `Spawner` for actors cannot exist.
- Reserving farewell storage when a watch begins, so a farewell is never dropped when
  the shared message pool is under pressure.
