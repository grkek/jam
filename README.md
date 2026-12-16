<p align="center">
  <a href="https://github.com/grkek/jam">
    <img src="assets/banner.svg" alt="JAM" />
  </a>
</p>

JAM, a.k.a. Just Another Microkernel, is a distributed operating fabric written in Rust for AArch64. It is built around the actor concurrency model and inspired by the resilience of Erlang. Dedicated to the memory of Joe Armstrong.

## Layout

| Path | Purpose |
|---|---|
| `crates/foundation` | Shared types: addresses, causes, farewells, resource budgets, and the system call ABI. No `unsafe`; testable on the host. |
| `crates/kernel` | The microkernel, with architecture-specific code in `architecture/aarch64` and board-specific code in `platform/`. |
| `crates/runtime` | Actor runtime support. |
| `crates/strand` | Lightweight strands inside one actor, and the stewards that supervise them. `no_std` plus `alloc`, no `unsafe`; testable on the host. See [decision 0002](documentation/decisions/0002-strands-and-two-level-supervision.md). |
| `services/` | Userland actors: genesis, registry, observatory, distribution, and drivers. |
| `tools/xtask` | Build and run automation. |
| `documentation/` | Architecture notes and decision records. |
| `tests/` | Host and QEMU tests. |

## Usage

Install the toolchain specified in `rust-toolchain.toml`, then:

```sh
rustup target add aarch64-unknown-none-softfloat
rustup component add llvm-tools
cargo install cargo-binutils
```

```sh
cargo test                                       # host-side tests
cargo xtask build                                # build every board
cargo xtask build --board virtual                # build QEMU virtual board
cargo xtask build --board raspberry-pi-4         # build Raspberry Pi 4
cargo xtask build --release                      # build every board in release mode
cargo xtask run                                  # boot QEMU virtual board with eight cores
cargo xtask run-raspberry-pi-4                   # boot QEMU on Raspberry Pi 4 board
cargo xtask recovery                             # verify supervised user-land in QEMU
cargo xtask recovery --board raspberry-pi-4
cargo xtask discovery                            # verify VirtIO Ethernet discovery and capture both broadcasts
cargo xtask remote                               # verify hybrid encrypted named messaging between QEMU guests
cargo xtask swim --nodes 4                       # encrypted membership and named routing, 3+ guests
cargo xtask mesh --nodes 8                       # discover neighbours and repair encrypted routes
cargo xtask registry                             # verify replica selection, withdrawal and failover
cargo xtask placement                            # verify load-aware selection with real inbox pressure
cargo xtask remote-spawn                         # verify supervised worker creation and retirement
cargo xtask autoscale                            # run two pressure-driven replica lifecycles
cargo xtask replicas                             # verify two independent replica leases
cargo xtask failover                             # verify worker recovery, controller handoff and orphan cleanup
cargo xtask raft                                 # verify three-voter consensus and recovery
cargo xtask mesh-benchmark                       # 8, 24, 48 and 100 encrypted stations on host
cargo xtask swim-scale                           # deterministic 100-member signed simulation
cargo xtask identity                             # verify ephemeral hybrid enrollment on the host
cargo xtask cryptography-benchmark               # release-mode host handshake and record timings
cargo xtask discovery --board raspberry-pi-4     # serial discovery drill
cargo xtask benchmark                            # five virtual board trials
cargo xtask benchmark --trials 3 --csv           # optional summary and sample export
cargo xtask benchmark --board raspberry-pi-4
cargo xtask stress                               # verify the messaging stress plan
cargo xtask residency                            # verify residency and actor lifecycle
cargo xtask stress --board raspberry-pi-4
cargo xtask residency --board raspberry-pi-4
```

Each audit uses `target/<board>/<suite>/<profile>/` so concurrent suites
can build and boot different images safely.

Both `stress` and `residency` build the selected image, check the serial log
and stop their own QEMU guest. The guest timeouts are 120 and 300 seconds
respectively. Stress checks fault counts and delivery before deliberate
pool exhaustion, when refused bootstraps are expected. Residency requires
the final lifecycle audit with zero resource drift and all actor slots clear.

Build output goes into `target/<board>/`.

The [Raft drill](documentation/raft.md) exercises a replicated ownership register
over encrypted Ethernet. Each voter uses a separate host-backed state file.

The [benchmark suite](documentation/benchmarks.md) prints latency percentiles,
message rates, actor memory use, scheduler calibration and between-trial
variation. Add `--csv` to export results. Use `--save-baseline` once to enable
automatic comparisons on subsequent runs for that board and profile.

The Raspberry Pi build automatically clones its firmware into
`target/raspberry-pi-4/firmware` and reuses that checkout on later builds.
The first build requires Git and an internet connection. QEMU `virt` does
not need a firmware checkout.

To boot a Raspberry Pi 4, copy `kernel8.img`, `config.txt`, `start4.elf`,
`fixup4.dat`, `bcm2711-rpi-4-b.dtb`, and `overlays/` from
`target/raspberry-pi-4/` to a FAT32 boot partition on an SD card.
The `firmware/` checkout itself does not belong on the card.

## Contribute

See the [contribution guidelines](https://github.com/grkek/jam/blob/master/CONTRIBUTING.md)
and [code of conduct](https://github.com/grkek/jam/blob/master/CODE_OF_CONDUCT.md).