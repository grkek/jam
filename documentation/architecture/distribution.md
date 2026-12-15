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

## Authenticated named delivery

Run `cargo xtask remote --release` on a Unix host with the QEMU virtual
board. The unsigned `discovery` fixture above is a separate diagnostic.
The remote build accepts signed frames only. Its EL0 stacks use twelve
pages for the signing routines and message buffers. Other builds retain four.

The launcher draws two fresh Ed25519 seeds and a shared 16-byte session ID
from the host operating system. It sends each guest its own 32-byte seed,
the other guest's 32-byte public key and the session ID over its private
serial pipe. This trusts the launcher, kernel and System Steward. Keys
are ephemeral. Node identities change across runs. Signatures provide
authenticity and integrity. Anyone who can read the link can read the data.

Each Ethernet payload carries the bytes `JAM-SIGNED`, version byte 1, the
session ID, recipient public key, little-endian u64 sequence, body and
64-byte Ed25519 signature over everything preceding the signature. Each
direction has its own strictly increasing sequence starting at one. Gaps
are allowed. Invalid signatures never advance the receive counter.
A broadcast contains a version-one announcement followed by up to eight
exports, each a one-byte name length, name bytes and packed local address.
The claimed node ID must match the pinned signer. A unicast contains
`JAM`, version byte 3, packed sender, packed destination, tag, correlation
(four little-endian u64s) and up to 1,024 application bytes.

### Application interface

`runtime::routing::tell_named` checks the local Registry first. Only a
definitive miss tries the peer directory within the original lookup deadline.
System Steward answers from the signed announcement. The caller can reuse
the returned `Address` with `tell_address`. Successful remote submission
means the local gateway accepted the envelope. A busy link or missing
recipient can still drop the message.

```rust
let target = runtime::routing::tell_named(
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
itself has no Echo export. The host verifies both signed broadcasts and
four signed unicasts in `target/virtual/remote/remote.pcap`, including a
1,024-byte binary echo and the exact statistics accepted by the client.
Run `cargo test` for signature and directory checks and
`cargo test -p kernel-host-tests --features remote --test routing` for
the remote runtime path with scripted inboxes.

This test uses two fixed Ethernet stations and a single 30-second lease.
There is no automatic renewal, retransmission, fragmentation, persistent
trust store or multi-peer membership. Restart the drill to refresh exports
after a service generation changes.

## SWIM membership and named routing

Run `cargo xtask swim --release --nodes 4` on a Unix host. The command
defaults to three guests and accepts three through six. Each guest has
two cores and runs the same virtual-board image. SWIM builds give EL0
actors 20 stack pages to accommodate the bounded signing and directory
state. The separate `remote` command retains its original two-node test.

A private test switch forwards VirtIO Ethernet frames between QEMU socket
pairs. The host verifies signatures and selectively drops traffic. It never
generates replies. The capture in `target/virtual/swim/swim.pcap` shows
node 0's interface, including frames the switch drops after transmission.

### Joining and failure detection

The host creates a fresh session and one Ed25519 seed per station. Each
guest receives its own seed, the session and an ordered list of eligible
public keys. The one-byte serial framing limits provisioning to six pins
after the 48 bytes of seed and session. A pin authorizes a station to
participate. Its membership starts unknown. The host withholds node 1's
configuration until the others have converged, then admits it without
restarting or reconfiguring the existing members.

| Stage | Evidence checked by the command |
|---|---|
| Bootstrap | Every active guest sees node 1 as unknown. Node 0 cannot resolve `Peer.Echo`. |
| Admit node 1 | Every guest sees the group as alive. A supervised client on node 0 calls `tell_named` and receives the matching echo from node 1. |
| Drop the direct link between 0 and 1 | A ping, helper request, forwarded ping, acknowledgement and relay share a probe number. Node 0 accepts the indirect confirmation. |
| Isolate node 1 | The host observes suspicion, then every survivor reports node 1 dead. A fresh `tell_named` returns `ActorNotFound`. |
| Restore the link | Node 1 refutes the report with a higher incarnation. Every guest agrees on the live incarnations and a new echo completes. |

System Steward runs the detector in EL0. It shuffles every round and
probes each other station once, including unknown and dead stations.
A round takes 900 ms per peer. After 250 ms without a direct response,
the requester selects a helper, preferring a live peer. An indirect
response must match the expected helper, subject, probe number and
deadline. Another 550 ms without a response starts a three-second
suspicion timer for the known live incarnation. Repeated gossip cannot
extend that timer. Higher incarnations win, with dead taking precedence
over suspect and suspect over alive on ties.

### Routing rules

Local names retain priority. Each peer advertises up to eight services
on every signed probe or reply. The gateway accepts bindings directly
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

The signed probe body starts with `SWM`, version 2, operation, subject
station and little-endian u64 probe number. It carries one pair of u64
incarnation and one-byte state per configured station, followed by the
sender's announcement and exports. An application body starts with `APP`,
version 1, two little-endian u64 incarnations (sender then receiver)
and the version-three application record described above. Both use the
same per-peer signing and replay counters.

The test assumes cooperative pinned peers. Admission and recovery work
within a single boot session. Arbitrary new keys, persistent identities,
process restarts, graceful departure and application retransmission remain
outside this drill.

Run `cargo test -p kernel-host-tests --test swim` for deterministic
membership, shuffled coverage, route withdrawal and authentication tests.
