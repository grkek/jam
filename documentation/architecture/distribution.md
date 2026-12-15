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
defaults to three guests and accepts three through six. Each guest has
two cores and runs the same virtual-board image. Only the SWIM System
Steward receives 192 stack pages (768 KiB) for bounded per-peer handshakes
and signature scratch space. Other SWIM actors keep 20 pages.

### Joining and failure detection

The Unix launcher preserves the six 32-byte seeds and boot counter in
`$XDG_STATE_HOME/jam/swim/stations` (default `~/.local/state/jam/swim/stations`).
It locks the directory and atomically reserves an epoch before provisioning.
The state file must be private (0600 in a 0700 directory). The existing
file is reused. HKDF-SHA384 derives two signing seeds per station with
the label `JAM/SWIM/identity/v1`. A given station now has a different
scheme-2 identifier. Previously saved scheme-1 pins do not authorize it.
Deleting the file resets all identities. Keep the roots private.

Each guest receives a little-endian u32 epoch, one-byte station index,
its 32-byte root and three through six ordered 33-byte hybrid pins.
The launcher can impersonate these identities and controls cluster
admission. It never receives the SWIM session keys. Each guest obtains
its own 32-byte boot seed via a modern VirtIO RNG device backed by QEMU's
host random source. Missing devices, timeouts and invalid completions abort
the drill. This still trusts QEMU and the host. Each pair derives ephemeral
inputs from the boot seed, local epoch, peer exchange epoch, renewal counter
and peer pin. The scheduling PRNG is separate.

Every pair runs the hybrid handshake described above. The initiator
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

The encrypted probe body starts with `SWM`, version 2, operation, subject
station and little-endian u64 probe number. It carries one pair of u64
incarnation and one-byte state per configured station, followed by the
sender's announcement and exports. An application body starts with `APP`,
version 1, two little-endian u64 incarnations (sender then receiver)
and the version-three application record described above. Both use the
same per-direction replay counters and encrypted record purpose 3.
The two-node directory and message purposes are rejected here.

The test assumes cooperative pinned peers. The launcher coordinates
reboot and controls the private serial pipes. Arbitrary new keys,
autonomous reboot on physical boards and application retransmission
remain outside this drill.

### Scale test

Run `cargo xtask swim-scale` for a separate release-mode simulation of 100
instances of the signed detector. A simulated link advances 50 ms per hop.
The test waits for convergence, isolates the sole Echo provider, checks
unanimous expiry and name withdrawal on the other 99 stations, restores
the link, then requires convergence at a newer incarnation and route recovery.
It reports simulated durations, packet count, peak queued frames and
the fixed size of each detector. The queue belongs to the test harness.
No QEMU or persistent host keys are needed. The six-guest limit applies
to the live launcher. Each probe still carries the full membership table,
so the wire cost grows linearly with the station count.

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

Run `cargo xtask crypto-benchmark` for an optimized host test. The command
reports p50, p95 and p99 nanoseconds for both sides of 100 fresh in-memory
handshakes and 1,000 encryptions and decryptions at each of 128 and 1,024
bytes. Warmups and provisioning are excluded. The handshake measurement
includes frame copies. Record measurements include key derivation and
counter handling. QEMU, the network and actor scheduling are excluded.

Run `cargo test --manifest-path tools/xtask/Cargo.toml` for lost final
response, tampering, replay, renewal and stale-epoch tests.
