# Raft ownership register

Run the three-guest drill from the repository root.

    cargo xtask raft --release

Run the deterministic transition tests with the host toolchain.

    cargo test --test raft

## What the drill verifies

Three QEMU guests authenticate each other on a private Ethernet switch. Each
guest runs a voter in the EL0 distribution service. The launcher observes
progress, persists images and injects faults. Votes, log entries and
acknowledgements travel between guests over encrypted sessions.

1. Wait for a leader to commit a no-op in its own term. Propose owner 0 and
   require the assignment to reach all three voters.
2. Disconnect the current leader in both directions. Propose owner 1 on that
   guest and observe a longer log with an unchanged commit index.
3. Require a higher-term leader on the connected pair. Commit owner 2 with
   those two voters. Any report of committed owner 1 fails the drill.
4. Restore the links and compare all three durable logs, including their
   commit indices. Later elections may add no-ops without changing ownership.
5. Drop the former leader's voter object, reload its image from disk, and
   require a fresh assignment of owner 0 to commit and reach all three voters.

The guest OS and encrypted sessions stay up during the voter restart.

## Protocol and scope

Station indices 0, 1 and 2 refer to the ordered, pinned hybrid identities
for this run. The transport supplies the authenticated sender. The voter
ignores itself and out-of-range senders. SWIM can affect reachability but
cannot change the electorate. With three voters a majority always requires
the local voter and one distinct peer. The protocol assumes crash failures
and trusted voters.

The state machine applies assignments in committed index order. Its latest
value is an owner and a monotonically increasing log index within this
group. A local observation can be stale. A partitioned leader can append
speculatively but cannot commit a new entry alone. A leader advances its
commit index by quorum only for entries from its own term. Committing a
current-term no-op also commits the preceding prefix.

Heartbeats carry a complete AppendEntries prefix starting at index one.
An earlier matching prefix never truncates a longer log. A conflicting
term can replace only an uncommitted suffix. A follower acknowledges only
the length it actually received. The maximum message is 591 bytes before
transport framing. The log holds 64 entries including election no-ops.
A full voter exposes the full flag in its view and cannot append more
entries. There is no compaction, reconfiguration or linearizable read API.

## Storage contract

After each step the caller checks whether the voter is saving. The voter
withholds replies and observations until the matching revision is durable.
It ignores incoming traffic during a save. Timers retransmit the complete
prefix and the driver retries outstanding saves. A proposal is complete
only when its assignment is committed.

The trusted launcher creates a fresh group under
`target/virtual/raft/<run>/` for each invocation. Each voter has one file
containing a SHA-256 checksum, ordered identity pins, voter index, revision,
term, vote, commit index and entries. The launcher syncs the temporary file,
renames it, syncs the directory and checks the result before acknowledging.
Recovery validates the image against the running group's pins and revision.
The checksum detects accidental corruption. The host and its storage are
a shared failure domain. Independent device storage and recovery after a
complete launcher restart remain future work.

This drill has its own ownership register. The existing registry, autoscaler
and failover controller continue to operate independently. Before applying
these decisions to real workers, each resource must durably reject stale
fencing indices and bind them to the correct group.
