# Supervised boot

The EL1 Kernel Steward starts the EL0 System Steward. System Steward starts
Genesis, which supervises Registry and Observatory independently. All four
EL0 actors run the same embedded ELF in separate address spaces. Each waits
for a role assignment from its parent as recorded in the census. Only System
Steward can spawn the designated Genesis. Both Stewards are protected from
ordinary termination requests.

Each EL0 supervisor installs a watch before assigning a role. Permanent
children restart individually with a limit of three restarts in 60 seconds.
Exceeding the limit ends the supervisor and escalates the failure. Loss of
System Steward enters the kernel's fatal halt path.

Genesis publishes `Local.Host.Observatory`, resolves it through Registry and requests
live statistics from the returned address. Observatory runs a supervised
statistics strand. Genesis checks the reply and reports readiness through
System Steward. After a service restart it repeats this exchange with a new
correlation number.

## Local name directory

Any local actor can call `runtime::registry::discover(correlation)`. It sends
a lookup for `Local.Host.Registry` to Genesis and returns the expected sender.
In the receive loop, pass the matching `RESOLVED` reply, sender and correlation
to `runtime::registry::resolved`. Use the returned Registry address with
`runtime::registry::lookup(directory, name, next_correlation)`. Decode its reply
the same way. An absent name returns `None`. Use a fresh correlation for each
request and repeat discovery after a Registry restart. Delivery is asynchronous
and a departed actor may leave a request unanswered.

Only Genesis may send `BIND` or `UNBIND`. Both carry a validated name as payload
and the packed target address as correlation. `BINDING_RESULT` echoes that
correlation with a little-endian u64 status. Serialize writes for the same
target. Repeating a binding succeeds. Replacing a live target requires an
explicit unbind matching its slot and generation. Genesis and Registry have
fixed entries. Steward names are reserved.

There are 32 dynamic names. Aliases share one watch per distinct target, so
the kernel farewell budget also limits registrations. A farewell removes all
aliases of that generation. Lookups check the census to reject departed actors
even when their farewell is still queued. Discovery cannot guarantee that a
target will survive until the next send. Bindings are local and volatile.

## Sending by name

An ordinary EL0 client can request live statistics with the following call.

```rust
use foundation::{name::Name, user_land::SNAPSHOT};
use runtime::routing::tell_named_actor;

let destination = tell_named_actor(
    Name::from_static("Local.Host.Observatory"),
    SNAPSHOT,
    42,
    &[],
    1_000_000_000,
)?;
```

The last argument is a nanosecond budget shared by discovery and lookup.
The caller checks for matching replies and yields between attempts. The
application message goes directly from the caller to the resolved actor.
Match the statistics reply using the returned local address, the `STATISTICS`
tag and correlation 42. The lookup budget excludes the application reply.

Each call resolves afresh. Use `runtime::routing::resolve` and
`runtime::routing::tell_address` separately to reuse an address deliberately.
In the [remote build](distribution.md), a local Registry miss falls back to
authenticated peer exports. Other builds reject remote addresses with
`UnsupportedOperation`.
An unknown name returns `ActorNotFound`. The runtime never retries the
application send. A successful send cannot guarantee processing.

Directory requests from this helper use correlations with the high bit set.
Reserve that range for the helper when mixing it with manual directory requests.
A timed-out lookup can leave a late `RESOLVED` reply for the ordinary receive
loop to discard. Supervisors that need to keep processing other messages
during a lookup should use the asynchronous registry API. A synchronous
lookup requiring the caller to answer itself returns `WouldBlock`.

## QEMU recovery drill

Run either command from the repository root.

```sh
cargo xtask recovery --release
cargo xtask recovery --release --board raspberry-pi-4
```

1. Each Observatory deliberately fails its worker strand before serving
   requests. It checks that the old strand ended and a replacement is alive.
2. After the first successful statistics reply, Genesis faults Observatory.
   Genesis must observe a missing `Metrics.Primary` alias before republishing.
   System Steward rediscovers Registry and sends a snapshot request by
   alias. It verifies the reply comes directly from the new Observatory.
3. System Steward then faults Genesis. Its replacement must resolve by name,
   start both services and obtain fresh statistics. The census must show
   that the old Genesis and all three retired service addresses are gone.

At each readiness report System Steward also checks that an absent name
returns `ActorNotFound` and that the alias reaches the current service.

The runner checks the two actor breakpoint faults and the generations in
the ordered reports. It stops QEMU on success, failure or timeout. Recovery
images go under `target/<board>/recovery/`. Normal boot omits fault injection.
