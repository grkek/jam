# Two-node discovery

Run either command to start two independent QEMU guests from one build.

```sh
cargo xtask discovery --release
cargo xtask discovery --release --board raspberry-pi-4
```

The runner waits for both nodes to start their supervised services. Each
System Steward derives a node ID from its assigned Ed25519 test public key
using the existing JAM identity scheme. It announces the Registry address
reported by its own Genesis. The runner checks the ID against a fixed test
vector and the endpoint against that guest's readiness record.

The receiving System Steward decodes the announcement, records the peer
and returns the remote Registry address through the Kernel Steward. The
runner checks both serialized addresses, including the remote discriminator,
full peer identity, slot and generation. It stops both guests on completion
or a 45-second timeout. Images are isolated under `target/<board>/discovery/`.

## Virtual board Ethernet

On Unix hosts the virtual drill connects two QEMU `virtio-net-device`
interfaces through a private socket pair. No TAP device, public listener,
host network or root access is required. Serial input supplies only the
40-byte test identity configuration and closes to further input in the
guest. Serial output reports the guest's observations to the runner.

The Kernel Steward maps an extra 2 MiB device block, locates a modern
VirtIO MMIO network device and negotiates VERSION_1 and MAC. The driver
uses two permanent 4 KiB pages in coherent RAM. Each contains an eight-entry
split ring and packet storage with a single outstanding descriptor. The
steward polls completions on wakeup and copies discovery payloads to EL0.
The System Steward retains ownership of peer identity, expiry and admission.

Each guest sends a 75-byte Ethernet II broadcast containing the 61-byte
announcement, using experimental EtherType `0x88b5`. QEMU records both
directions at the first interface in `target/virtual/discovery/discovery.pcap`.
The command verifies exactly one matching broadcast per station, including
source MAC and all announcement bytes. Open the capture in Wireshark with
filter `eth.type == 0x88b5`.

The Raspberry Pi 4 drill retains its PL011 serial relay. Normal boot,
benchmarks and recovery builds omit the Ethernet device and DMA pages.

## Announcement version 1

The distribution crate encodes one 61-byte announcement. All integer
fields use little-endian byte order.

| Byte range | Field |
|---|---|
| 0–3 | ASCII JAM followed by version byte 1 |
| 4–36 | Node identity scheme byte and 32-byte hash |
| 37–44 | Nonzero boot counter |
| 45–52 | Nonzero announcement sequence within this boot |
| 53–60 | Packed local Registry address |

The drill uses eight peer slots and a 30-second lease. A fresh record for
a known node must have a larger (boot, sequence) pair. A duplicate never
renews the lease. Only receiver-local time controls expiry. An expired
entry retains its counters until another peer reuses the slot. An address
must be looked up again after the peer restarts.

## Encrypted named delivery

Run `cargo xtask remote --release` on the QEMU virtual board. This
experimental protocol has a fixed suite and two participants. The remote
build accepts only hybrid peers. The separate `discovery` diagnostic
remains unsigned. The SWIM drill below uses persistent hybrid peers.

### Provisioning and trust

The launcher uses host OS entropy for six independent 32-byte fields per
guest. Each private pipe carries Ed25519 and ML-DSA-65 seeds, an ephemeral
X25519 scalar, two ML-KEM seeds and ML-DSA signing randomness, followed by
the peer's 33-byte scheme-2 pin. The responder uses the first KEM seed for
encapsulation. Never reuse a provisioning record, including after failure.
The kernel marks private provisioning separately from network traffic.
The remote System Steward receives 128 stack pages for cryptographic scratch
space. The other remote actors retain twelve pages each.

The two-node launcher is trusted and reproduces the session in memory to verify the
capture. It can decrypt the traffic. The guests do not have independent
hardware entropy or persistent hybrid identities. Key generation and
authentication run in the EL0 System Steward. This design is for controlled
QEMU links and has not undergone independent cryptographic review.

### Wire protocol

The lower identifier initiates. Each side sends five alternating unicasts
with the prefix `JAM-HS`, version 1, role (client 1, server 0) and step
(0 through 4). Step 0 carries an X25519 public key followed by either an
1184-byte ML-KEM-768 encapsulation key or a 1088-byte ciphertext with 96
zero padding bytes. The remaining steps carry 1340, 1340, 1340 and 1337
bytes of the concatenated Ed25519 key, ML-DSA key and both signatures.
Out-of-order, malformed or missing fragments prevent completion. There is
one fixed reassembly buffer per direction and no retransmission.

Both signatures cover a role-specific SHA-384 digest binding the protocol
version, suite, ordered pins and both complete shares. The domain differs
from enrollment. The KDF uses HKDF-SHA384 with the transcript digest as
salt and the ML-KEM secret followed by the X25519 secret as input. Each
direction has a separate root. Traffic keys change every 65,536 records.
This rotation uses the original roots and adds no fresh entropy.

A record carries `JAM-AE`, version 1, purpose (directory 1, message 2),
a big-endian u64 sequence starting at one, ciphertext and a 16-byte
ChaCha20-Poly1305 tag. The first 16 bytes are authenticated as associated
data. The nonce is four zero bytes followed by the sequence. The receiver
accepts increasing authenticated sequences, permits gaps and drops late
or repeated records. Exhaustion stops sending. Only a successfully opened
directory enables routing. Public handshake keys, frame lengths, counters
and Ethernet addresses remain visible.

An encrypted broadcast contains a version-one announcement followed by up to eight
exports, each a one-byte name length, name bytes and packed local address.
The claimed node ID must match the pinned signer. An encrypted unicast contains
`JAM`, version byte 3, packed sender, packed destination, tag, correlation
(four little-endian u64s) and up to 1,024 application bytes.

### Application interface

`runtime::routing::tell_named_actor` checks the local Registry first. Only a
definitive miss tries the peer directory within the original lookup deadline.
System Steward answers from the encrypted directory. The caller can reuse
the returned `Address` with `tell_address`. Successful remote submission
means the local gateway accepted the envelope. A busy link or missing
recipient can still drop the message.

```rust
let target = runtime::routing::tell_named_actor(
    Name::from_static("Peer.Statistics"), SNAPSHOT, 42, &[], 1_000_000_000,
)?;
```

For remote replies select the local System Steward, outer tag `INBOUND`
and correlation 42. Call `runtime::routing::decode_received(&message)` and
check the decoded sender against `target` and tag against `STATISTICS`.
The same decoder handles ordinary local messages. A service replies with
`tell_address(request.sender, reply_tag, request.correlation, payload)`.
The kernel supplies the local sender. A peer cannot inject raw application
tags into local control protocols. Only explicit exports accept unsolicited
messages. A private caller admits one matching reply by endpoint generation
and correlation per send. Use unique correlations. The gateway retains
the last 32 private send records, consuming each on the first match.

### Verification and limits

The eight-core client checks a local snapshot and a missing name, then
calls the four-core guest's Echo and Observatory services. The client
itself has no Echo export. The host checks ten handshake packets, both encrypted
broadcasts and four encrypted unicasts in `target/virtual/remote/remote.pcap`, including a
1,024-byte binary echo and the exact statistics accepted by the client.
Run `cargo test --manifest-path tools/xtask/Cargo.toml` for handshake and replay tests,
`cargo test -p distribution --features secure-session` for traffic key boundaries and
`cargo test -p kernel-host-tests --features remote --test routing` for
the remote runtime path with scripted inboxes.

This test uses two fixed Ethernet stations and a single 30-second lease.
There is no automatic renewal, retransmission, application fragmentation, persistent
trust store or multi-peer membership. Restart the drill to refresh exports
after a service generation changes.

## SWIM membership and named routing

Run `cargo xtask swim --release --nodes 4` on a Unix host. The command
defaults to three guests. The full-mesh minimum is three and the dynamic
mesh minimum is four. The current upper bound of 122 slots follows from
the 4,096-byte launch message, 41-byte header and 33-byte pins. This
encoding limit is independent of available host CPU and memory. Each guest has
two cores and runs the same virtual-board image. Only the SWIM System
Steward receives 192 stack pages (768 KiB) for signature scratch space.
Peer tables and in-progress handshakes use the actor heap. Completed exchanges release their handshake
storage and retain the last reply for retransmission. Other SWIM actors keep 20 pages.

### Joining and failure detection

The Unix launcher preserves the six 32-byte seeds and boot counter in
`$XDG_STATE_HOME/jam/swim/stations` (default `~/.local/state/jam/swim/stations`).
It locks the directory and atomically reserves an epoch before provisioning.
The state file must be private (0600 in a 0700 directory). The existing
file is reused. HKDF-SHA384 derives two signing seeds per station with
the label `JAM/SWIM/identity/v1`. A given station now has a different
scheme-2 identifier. Previously saved scheme-1 pins do not authorize it.
Additional roots live in a separate private file named `stations.extra`.
The original ten extra roots are preserved when extending this file.
Both files share the directory lock. Keep both private and back them up
together. Deleting the extension regenerates the additional identities.

SWIM serial input uses a big-endian u16 length. The first record contains
`JM`, version 3, mode (0 for full mesh or 2 for dynamic routing), a little-endian
u32 epoch, one-byte station index and its 32-byte root. Full mesh mode
appends the ordered 33-byte pins. Dynamic mode appends a one-byte slot
budget. Rebuild the launcher and guests together.
The launcher can impersonate these identities and controls cluster
admission. It never receives the SWIM session keys. Each guest obtains
its own 32-byte boot seed via a modern VirtIO RNG device backed by QEMU's
host random source. Missing devices, timeouts and invalid completions abort
the drill. This still trusts QEMU and the host. Each pair derives ephemeral
inputs from the boot seed, local epoch, peer exchange epoch, renewal counter
and peer pin. The scheduling PRNG is separate.

In full mesh mode every pair runs the hybrid handshake described above. The initiator
retransmits the cached fragment after 600 ms with a limit of 40 timer
sends per step. The responder can repeat its previous response to a
byte-identical request, including the final one. Retransmission never
reinstalls a session. The switch deliberately drops the first offer.
After all pairs authenticate, the launcher requests one new exchange
between stations 0 and 1 using an increasing renewal counter. A later
reboot replaces only the affected links. The trusted launcher coordinates
renewals. There is no autonomous retry of an aborted exchange.

The host activates membership only after the guests report their expected
pins. Station 1 waits behind this admission barrier until the others have
converged without its routes. The virtual switch joins each ciphertext to
a private serial receipt using SHA-256. The receipt identifies the destination,
probe operation, subject and probe number or application tag and correlation.
Only the guests verify AEAD tags. No application payload or key appears in
the receipts. The capture in `target/virtual/swim/swim.pcap` covers node 0,
including frames dropped after transmission. Handshake credentials and
traffic patterns remain visible.

| Stage | Evidence checked by the command |
|---|---|
| Bootstrap | Every active guest sees node 1 as unknown. Node 0 cannot resolve `Peer.Echo`. |
| Admit node 1 | Every guest sees the group as alive. A supervised client on node 0 calls `tell_named_actor` and receives the matching echo from node 1. |
| Drop the direct link between 0 and 1 | A ping, helper request, forwarded ping, acknowledgement and relay share a probe number. Node 0 accepts the indirect confirmation. |
| Isolate node 1 | The host observes suspicion, then every survivor reports node 1 dead. A fresh `tell_named_actor` returns `ActorNotFound`. |
| Restore the link | Node 1 refutes the report with a higher incarnation. Every guest agrees on the live incarnations and a new echo completes. |
| Graceful departure | Node 1 stops serving and sends encrypted leave notices. All guests report Left and the named route disappears. |
| Reboot | The launcher stops the QEMU process, starts another with the same key and a higher epoch, rotates the affected peer sessions and verifies a new echo and unanimous live views. |

### Adaptive timing and observability

System Steward runs the detector in EL0. It shuffles each round and probes
each other station once. A direct probe waits for the smoothed RTT plus
four times its smoothed absolute deviation, clamped to 250–1,000 ms.
The smoothing weights for new samples are 1/8 and 1/4 respectively.
Only direct responses without a local stall update the estimate.
A helper has 550 ms to return a matching response. The base probe period
is 900 ms and the base suspicion timer is three seconds.

The local health score increases on a missed live probe or an outstanding
probe delayed by a timer gap over one second. A successful probe lowers
it. The score ranges from zero to four. Deadlines and the period scale by
one plus the score. One stall extension per probe is capped at two seconds.
Repeated gossip never extends a suspicion deadline.

The runner prints each guest's latest counters for probes, direct replies,
helper requests, misses and local stalls, plus health, RTT and direct
timeout. Guests report once per second. Counters restart with the process.

### Departure and reboot

The upper 32 incarnation bits identify the boot epoch. The lower bits
advance when a live guest refutes a failure report. An explicit Left
tombstone prevents revival within that epoch. A departing guest makes
three passes over the peer list unless the launcher has already confirmed
withdrawal everywhere. Departure notices also propagate via gossip.
The trusted launcher rotates the session on links to the replacement
guest. Surviving pairs keep their counters. Old-session packets cannot
restore service. Direct authenticated exports are required again.

### Routing rules

Local names retain priority. Each peer advertises up to eight services
on every encrypted probe or reply. The gateway accepts bindings directly
from their pinned owner. Gossip about another station cannot publish
services on that station's behalf. Only an alive member with an export
from its current incarnation qualifies. The first eligible station in
pin order wins if several advertise the same name.

The gateway checks live membership again before transmitting to a cached
address. It retires outstanding reply permissions on membership changes.
Application frames bind sender and receiver incarnations. As in the
two-node test, successful submission means local admission. An indirect
probe confirms membership only. The helper does not relay application
traffic around a broken direct link.

### Wire format and scope

The encrypted probe body starts with `SWM`, version 3, operation, subject
station and little-endian u64 probe number. A one-byte count precedes up
to 16 records of station index, little-endian u64 incarnation and state.
The sender budgets half the roster rounded up plus two records,
clamped to the range 6 through 16.
Each packet includes the sender and any known target state. Changed
entries get priority for three sends. A rotating cursor reserves space
for repair after losses. Unknown entries are omitted. Duplicate and
out-of-range indices invalidate the packet before any merge. The sender's
announcement and exports follow the records. An application body starts with `APP`,
version 1, two little-endian u64 incarnations (sender then receiver)
and the version-three application record described above. Both use the
same per-direction replay counters and encrypted record purpose 3.
The two-node directory and message purposes are rejected here.

The test assumes cooperative pinned peers. The launcher coordinates
reboot and controls the private serial pipes. Arbitrary new keys,
autonomous reboot on physical boards and application retransmission
remain outside this drill.

### Dynamic Ethernet routing

The Unix QEMU switch creates a physical topology. Guests receive no list of
links or routes. Try the following commands.

```sh
cargo xtask mesh --release --nodes 8
cargo xtask mesh --release --nodes 17 --topology lanes --failures 2 --loss-every 23 --samples 4
cargo xtask mesh --release --nodes 8 --topology 0-2,2-3,3-1,0-4,4-5,5-1,3-6,6-4,6-7,7-1
cargo xtask mesh-benchmark
```

The default ring has two paths between stations 0 and 1. The lanes
preset has three and needs at least five stations. Custom links are
undirected, zero-based and comma-separated. Include all stations in a
connected graph. Use `--failures 0` on a tree or when the active first
link is a bridge. The switch cuts the final edge of the first successful
reply at node 0 and, if requested, additional edges at node 0 in the
same turn while preserving a path to node 1. The switch drops every
Nth unicast when `--loss-every N` is enabled, including handshake traffic.

#### Admission and discovery

Mode 2 boots with a local root, station index, common experiment epoch
and a slot budget. The launcher authorizes each additional identity using
a private 35-byte record containing A, the slot and a 33-byte hybrid pin.
A slot cannot be rebound. The test holds node 1 out until the initial
physical neighbours have established their sessions. It then enrolls
node 1 on the running guests. Admission and trust remain administrative.
All guests in this mode share a numbering plan, epoch and slot budget.
Rotating these or replacing an identity calls for a new experiment.

Each guest broadcasts a 46-byte link beacon every 700 ms. It contains
`JAM-LINK`, version 1, a little-endian epoch and the guest's public
identifier. Beacons are public hints. A matching authorized pin can
trigger a hybrid handshake. It takes an authenticated exchange and a
measured response to install a link. A guest admits at most twelve
in-progress handshakes. Completed exchanges release their lattice
workspaces. Reply caches are allocated only for started exchanges.

#### Routing and sessions

Encrypted purpose 5 carries a timestamped routing advertisement or a
one-hop acknowledgement. The sender includes its own row and rotates
other rows separately for each peer within the Ethernet MTU. Each row
has a one-byte origin, a little-endian u64 serial, a 64-bit service hint
and one cost byte per budgeted slot. Duplicate origins, bad sizes and
self-edges invalidate the update. A repeated serial cannot extend a
lease. Learned rows expire after 12 seconds. Direct confirmations last
at least 1.8 seconds, extended on dense links to allow three polling
rounds. The graph stores one byte per potential directed edge plus
linear per-peer metadata. Heap allocation is fallible and bounded by
the actor's memory budget.

Every 100 ms a guest computes shortest paths over reciprocal links.
The cost is the larger of the two directions, each measured in 5 ms
units of smoothed RTT plus one per hop. Only the latest timestamped
probe supplies an RTT sample. The 350 ms advertisement interval is a
minimum. A turn emits at most one control advertisement.

In dynamic mode, a SWIM helper may have no session with the target.
A timed-out probe gets up to three fresh transmissions before indirect
probing. They reuse the logical probe number, each with a new encrypted
record counter. Ambiguous RTT samples are excluded. This increases the
time to suspect a missing peer and gives link repair time to converge.

On a local directory miss a reachable service hint can trigger an
end-to-end handshake through the relays. The first lookup can return
`ActorNotFound` during establishment. The test client retries every
700 ms. Hints can collide and confer no delivery rights. Exact export,
peer identity, incarnation and a current route are required for a
resolved address. The switch never requests an endpoint session.

A relayed packet uses purpose 4 on each physical hop. Its 72-byte
header holds `JN3`, version 2, the remaining budget, the hop count,
and the source and destination hybrid identifiers. The counters sum
to the slot budget. A relay decrements the remaining budget, increments
the hop count and uses its local next hop. Immediate loops, invalid
identifiers and exhausted budgets are dropped. The outer record adds
32 bytes, leaving 1,396 bytes for the inner packet. The inner bytes are
a session wake-up, handshake fragment or end-to-end encrypted purpose-3
record. The destination authenticates the inner record independently.
Lost actor data is never automatically replayed.

The drill assumes cooperative authorized routers. Routing rows are
authenticated hop by hop. An admitted router can misreport reachability,
read routing hints and handshake metadata or drop traffic. End-to-end
session keys remain at the endpoints. No Internet encapsulation, external
trust service or Byzantine routing guarantee is provided.

#### Measurements

The QEMU drill measures host wall time to physical adjacency, the first
echo and the first successful call after the cut. Node 0 reports the
correlation, final relay, hop count and guest elapsed nanoseconds for
each successful echo. The default five post-cut samples measure RTT
and completed calls at the client's offered load. Choose 2 to 200 with
`--samples`. Storage is the largest periodic guest report of detector,
mesh and allocated table capacities. It excludes stack, allocator
overhead, unsampled peaks and the rest of the OS.

`cargo xtask mesh-benchmark` runs the release host implementation on
8, 24, 48 and 100 encrypted stations. It advances routing in 25 ms
steps until every pair has a path. Each case verifies 1,000 sequential
1,024-byte deliveries using the real sessions and forwarding code,
then simultaneously removes all but one path at station 0 and requires
another successful delivery. Convergence and recovery use simulated
time. Setup, delivery latency and throughput use the host clock and
include test-harness copies. The benchmark bypasses the NIC, guest
scheduler and actor IPC. These rates are specific to this harness.

### Scale test

Run `cargo xtask swim-scale` for a separate release-mode simulation of 100
instances of the signed detector. A simulated link advances 50 ms per hop.
The test waits for convergence, isolates the sole Echo provider, checks
unanimous expiry and name withdrawal on the other 99 stations, restores
the link, then requires convergence at a newer incarnation and route recovery.
It reports simulated durations, packet count, peak queued frames and
the detector size including heap tables. The queue belongs to the test
harness.
No QEMU or persistent host keys are needed. The simulation enforces a 400-byte payload limit
for its single exported service.

Run `cargo test -p kernel-host-tests --test swim` for deterministic
membership, timing, reboot, routing and authentication tests.

## Hybrid identity enrollment

Run `cargo xtask identity` for an ephemeral host check. It generates two
identities using independent OS seed material. It neither reads nor changes
the SWIM station file. Host entropy errors abort provisioning. The launcher uses zeroizing buffers
for seed storage and private configuration messages.

A node identifier remains 33 bytes. Its first byte selects the scheme.
The remaining 32 bytes are SHA-256 over the following fixed-width fields.

| Scheme | Hash input in order |
| --- | --- |
| 1 | 0x01, Ed25519 public key (32 bytes) |
| 2 | 0x02, Ed25519 public key (32 bytes), ML-DSA-65 public key (1952 bytes) |

The optional `distribution/hybrid-identity` feature implements a proof of
possession. The verifier must obtain the expected scheme-2 pin independently,
issue a fresh random 32-byte challenge and retire it after one attempt.
Verification is stateless. Reusing a challenge permits replay.

Both keys sign the concatenation of ASCII `JAM/enrollment`, version byte 1,
claimant identifier, verifier identifier and nonce. ML-DSA also uses the
same domain and version as its context. Verification requires the expected
pin, distinct scheme-2 participants and both valid signatures. No fallback
to scheme 1 is allowed for this operation.

Enrollment proofs cannot replace the session-specific signatures above.

## Host cryptographic benchmark

Run `cargo xtask cryptography-benchmark` for an optimized host test. The command
reports p50, p95 and p99 nanoseconds for both sides of 100 fresh in-memory
handshakes and 1,000 encryptions and decryptions at each of 128 and 1,024
bytes. Warmups and provisioning are excluded. The handshake measurement
includes frame copies. Record measurements include key derivation and
counter handling. QEMU, the network and actor scheduling are excluded.

Run `cargo test --manifest-path tools/xtask/Cargo.toml` for lost final
response, tampering, replay, renewal and stale-epoch tests.

## Phase 4 distributed registry

In SWIM images, Genesis opts a service into distribution by binding a
case-sensitive `Peer.` alias through the normal Registry protocol. This
makes the target actor reachable by authenticated peers, so bind a
dedicated actor if other handlers on the same actor must remain private.
Registry checks the owner, actor generation and liveness, shares watches
across aliases and refuses a ninth public binding. Other names stay local.

Every 250 ms System Steward asks the current Registry for a complete
snapshot. Only the current Registry can answer. The steward discards
older responses and clears exports after two seconds without a fresh
snapshot. An empty snapshot withdraws all bindings. The normal encrypted
membership exchange carries these snapshots, including the publisher's
incarnation. Relays can forward service hints but cannot issue bindings
on behalf of another identity.

In routed mode, a rotating refresh probes one authenticated endpoint at a
time, targeting a two-second sweep with at least 25 ms between probes.
These probes have independent numbers and leave the failure detector's
pending probe intact. Each receiver expires exact bindings after 15 seconds
without a direct authenticated directory update, even if the graph still
reports a path. A missing path or an ineligible SWIM incarnation excludes
a provider immediately upon detection.

Before Phase 5, `tell_named_actor` kept local priority. On a local miss the Phase 4 resolver
chooses the lowest measured path cost among live exact matches. Equal
costs break by hybrid node identifier. A cheaper or equal-cost hint can
start another session while the current provider serves calls. The next
lookup can then use the new provider. Callers holding an address must
resolve again to switch. This is eventually consistent replica selection.
It does not migrate actors, guarantee a global singleton, or replay a
request whose outcome is unknown.

### Five-guest acceptance test

Run `cargo xtask registry --release`. The private launcher sends a
two-byte placement control (`P` and a binary zero or one) to the provider.
Genesis removes or installs the local alias. No client routing decision
travels over this channel. The test requires two distinct correlated
results per stage and checks the authenticated reply source and path.

1. Reach node 1 over three links through nodes 3 and 4.
2. Publish the same service on adjacent node 2 and observe selection.
3. Unbind it on node 2 and observe fallback to node 1.
4. Restore it, observe node 2 again, then disconnect its only link.
5. Observe node 1, withdraw its binding and require `ActorNotFound`.
6. Restore node 1 and observe fresh successful calls.

## Phase 5.1 pressure sampling

System Steward samples the existing statistics and census calls when a
fresh Registry snapshot arrives, normally every 250 ms. The kernel counts
timer interrupts that find a scheduled actor. ReadCoreCensus with x3 set
to 1 appends that count to the standard ten words. Existing callers with
x3 set to 0 keep the original 80-byte layout.

The five node percentages are busy ticks divided by elapsed ticks across
online cores, occupied physical frames, queued actors divided by four per
online core (capped at 100%), occupied actor slots and allocated pool
slots. A sixth percentage per exported actor measures queued messages
against its census message ceiling. CPU includes scheduled kernel actors.
The sample is approximate. Counters are read independently and a short
burst may fall between samples. A missing interval, discontinuity or
actor generation mismatch suppresses the sample.

A pressure-bearing SWIM directory places bytes 0 and 1 immediately after
the announcement, followed by five node percentages and eight inbox
percentages in binding order. Unused positions are zero on emission.
This costs 15 bytes inside the existing authenticated message. Unknown
versions or percentages above 100 invalidate the directory. A directory
without pressure still decodes. Upgrade both ends before enabling this
format because older decoders reject the zero-length name marker.
Telemetry is self-reported by authenticated peers and grants no authority.

## Phase 5.2 provider selection

Fresh lookups rank eligible remote replicas by route cost plus pressure.
The routed graph uses its smoothed, quantised link cost. The direct SWIM
drill uses a uniform one-hop cost. Scores use integer division and only
charge the excess above each threshold.

| Signal | Threshold | Cost per excess percentage point |
| --- | ---: | ---: |
| Busy ticks | 85% | 1/3 |
| Frames | 75% | 1 |
| Run queues | 25% | 1/3 |
| Actor slots | 85% | 1 |
| Message pool | 75% | 1 |
| Requested actor's inbox | 25% | 2 |

These weights are initial policy choices. They are independent of
admission checks. After five seconds without a fresh directory receipt,
a remote sample loses its influence and routing falls back to path cost.
The 15-second routed binding lease, SWIM liveness and path checks still
apply. Equal remote scores break by node identity. A reachable hint may
open a session when its route could beat the current score.

The placement-enabled runtime compares a public `Peer.` local hit using
its exact generation. A remote override requires a matching local
snapshot, fresh remote measurements and a strictly lower score. Private
names stay local. The original lookup deadline covers the comparison.
Existing addresses remain pinned. This phase selects existing replicas
and does not spawn, migrate or automatically retry application messages.

Run `cargo xtask placement --release` to boot five virtual guests.
After the three-hop service answers, the launcher publishes the same
alias on an adjacent guest. That actor queues work in its own inbox up
to 75% of the configured message ceiling and selectively receives gateway
traffic until instructed to drain. Both paths and bindings remain live.
The test requires two distinct authenticated replies per selection,
with matching per-call evidence that the direct path remains cheaper
as the client switches away under load and back after recovery.

## Phase 5.3 supervised remote spawn

Run `cargo xtask remote-spawn --release` on the five-guest virtual topology.
The private launcher grants node 0's hybrid identity one worker on node 1.
The grant defaults to closed. Genesis accepts it only through its local
System Steward. The first pin stays fixed for that Genesis lifetime.

Resolve `Peer.Spawner` and send `runtime::lifecycle::request_remote_spawn`
to the intended remote endpoint. Verify its node identity before sending.
Local acceptance only queues the request. Match the authenticated endpoint,
response tag and correlation before decoding `foundation::remote_spawn::outcome`.
Combine a successful local address with that endpoint's node identity.
The Registry binding can take time to propagate to other guests.

The request contains a version, a nonzero request number, a catalog ID
and a page count. Only the local echo role with a 128-page ceiling is
available. The existing application relays the authenticated origin to
Genesis, which owns the spawn, watch and Registry binding. The requester
cannot supply executable bytes, kernel program numbers or lifecycle flags.
A worker is a temporary, non-detached child. Its public name is
`Peer.Worker`. Local retirement or exit removes it from supervision and
Registry's watch clears the binding. Losing the caller does not retire it.

Coordinate request numbers across the granted node. Retry an uncertain
result from the same actor generation with the same number and a fresh
correlation. The supervisor remembers the last successful allocation,
including its owner, after the worker exits. A duplicate returns the live
address or `ActorNotFound` after retirement. A second live worker is refused.
Failed allocation leaves the number available. Failed publication retires
the allocated worker and consumes its number. Only the latest pending
correlation is retained. A Genesis restart loses the grant and request
history. There is no durable replay ledger or automatic replica management.

The drill requires an authenticated denial for node 4, refusal of an unknown
image and an oversized budget, duplicate suppression, quota enforcement,
two named echoes from distinct worker generations and stale-request rejection
after each retirement. The launcher checks node 1's occupied actor count
against the initial census after each stage. It expects exactly one extra
slot while a worker is live and zero extra slots otherwise.

## Phase 5.4 automatic replica management

Run `cargo xtask autoscale --release`. The five-guest drill configures a
controller on node 0, the primary `Peer.Echo` on node 2, and a local grant
on node 1 for node 0's hybrid identity. Nodes 3 and 4 relay traffic.
The launcher changes the primary's real inbox backlog and reads evidence.
All decisions to create, renew, withdraw and retire run in the guests.
Other commands leave the controller disabled.

### 5.4.1 Sustained pressure

The controller follows the configured primary identity even when calls
switch to a replica. It requires inbox occupancy of at least 60% across
directory receipts spanning two seconds. Once active, it looks for at most
20% across four seconds before stopping renewals. Intermediate readings
reset the relevant window. Polling one cached receipt cannot advance it.
A missing or stale sample, a five-second gap, or an actor generation
change resets the window. Losing fresh observations stops renewals.

### 5.4.2 Placement and creation

The controller asks the mesh for `Peer.Replicator`. Among directly
authenticated live directories it excludes the primary and requires
fresh measurements. CPU, frame usage, runnable queue pressure, occupied
slots, message pool and broker inbox must respectively be below 98%,
85%, 80%, 90%, 80% and 60%. Lowest placement score wins, with a stable
identity tie break. A refusal backs off that endpoint for eight seconds.

The controller uses the Phase 5.3 catalog request to ask for one echo
worker with a 128-page ceiling. A separate local grant selects the leased
role and publication name. The controller retries and renews with the
same request number at most once per second, using fresh correlations.
The receiver checks the grant, requester, catalog, generation and quota
on every renewal. Its eight-second lease uses its own monotonic clock.

### 5.4.3 Named traffic

Genesis watches the temporary worker and binds it as `Peer.Echo`.
Directory refresh exposes the additional generation. The existing
`tell_named_actor` placement policy compares the two scores on each call.
The primary remains published throughout. The second drill cycle keeps
the replica serving longer than one lease to exercise renewal.

### 5.4.4 Withdrawal and drain

When renewals cease, the receiving Genesis unbinds the worker at expiry.
It waits for a newer local gateway snapshot excluding the worker before
placing a FIFO drain message behind admitted calls. Only the watched
worker can acknowledge that message. Genesis then terminates the child
and observes its farewell. The drill checks that both generations handled
calls, each increased the occupied actor count by one, and each retirement
restored the baseline. It requires fresh primary replies after withdrawal.

This drill grants one additional replica for a stateless service. Lease and request state are volatile. Leases do not guarantee
global uniqueness during partitions. Drain covers calls admitted to the
worker inbox. A caller with an outdated directory can still miss a reply
and must handle its own timeout. There is no migration of actor state.

## Phase 5.5 two independent replica leases

Run `cargo xtask replicas --release` to exercise one primary and up to
two additional workers. Node 0 monitors the primary on node 2. Nodes 1
and 4 independently grant node 0 permission to lease a local echo worker.
Node 3 relays traffic. Both targets remain subject to local admission,
one worker per host, and the Phase 5.4 pressure and lease timings.

The first pressure window follows the configured primary. The second
follows the worker address returned by the first broker. The controller
matches the authenticated broker and correlation on each reply, then
checks the worker's node, slot and generation against the live directory.
The second window can advance only while the first is hot. Missing,
stale or mismatched evidence resets the second window. When additional
capacity is needed, the mesh may seek a host beyond the cheapest catalog.
An authenticated directory and sufficient headroom are still required.

Each slot retains a target, a worker generation and a renewal schedule.
A shared request sequence prevents number reuse when a host changes
slots. One node cannot fill both slots. A late reply cannot clear a
newer lease. Controller state is volatile and the limit is per controller.
This does not establish a cluster-wide replica count across partitions.

The launcher checks both hosts' occupied actor counts at baseline, with
one worker, with two workers, after the second drains, and after the first
drains. It injects real queued work into the primary, then the first
worker, and releases those backlogs in reverse order. Each transition
requires two fresh named replies from the expected provider. The drill
accepts either eligible host as the first worker. The earlier
`cargo xtask autoscale --release` still exercises single-host renewal.

## Phase 5.6 replica recovery and controller handoff

Run `cargo xtask failover --release` on the virtual board. Five guests use
the encrypted mesh. Node 0 issues ordinary named calls, node 2 hosts the
primary and node 1 supplies a single replica slot. Nodes 3 and 4 observe
primary pressure independently. Both use the existing catalog, request
numbers and renewal protocol. The launcher sets the initial pins and
workload, injects one actor fault and blocks Ethernet ports. It never
chooses a replacement address or issues a promotion command.

### Host-local authority

The optional two-pin grant names a preferred controller and a standby.
The pins must be distinct hybrid identities. The existing single-pin
grants still work. Genesis serializes admission and holds separate
request histories for the two identities. An accepted preferred request
starts an eight-second priority window on the host's monotonic clock.
After a quiet interval longer than one lease, the first standby request
also starts a new window so an idle service gives the preferred controller
time to respond to renewed demand.

The standby receives `WouldBlock` while priority remains or the watched
child still exists. A missed renewal alone cannot release a live slot.
At expiry the host withdraws the alias, waits for its gateway snapshot,
drains admitted calls and observes the worker's farewell. The next eligible
standby allocation transfers authority. A failed allocation leaves the
preferred grant intact. Once transferred, the former owner receives
`PermissionDenied` even if it reconnects with a larger request number.
Replaying the grant cannot reset this decision.

### What the drill checks

1. Apply inbox pressure and require the standby to wait while the preferred
   controller's worker serves named calls. Inject a breakpoint through the
   private launcher. Accept only the expected worker's fault.
2. Verify a different generation serves calls under continued pressure.
   The old request returns `ActorNotFound` and the controller uses a new
   request number. The temporary worker has no independent restart loop.
3. Isolate node 3 in both directions. Match the drained worker address,
   the standby's authenticated allocation result and fresh named replies.
4. Restore node 3, require an explicit denial and verify continued service.
   Then isolate both controllers while leaving the primary loaded.
5. Require the last worker to drain, verify the host's occupied actor count
   returns to its baseline, release the workload and verify primary replies.

The handoff is one-way for this Genesis lifetime and applies independently
on each host. It provides neither cluster-wide leader election nor durable
ownership across reboots. Reclamation assumes the host, Registry, gateway
and draining worker continue to make progress. Calls in flight at the
instant of a fault may time out. No application request is replayed.
