# Contributing & Architecture

`netsim` is structured as a Rust library (`src/lib.rs`) paired with a thin CLI entrypoint (`src/main.rs`) and a companion TCP traffic generator (`src/bin/loadgen.rs`). All deterministic simulation, routing, parsing, wire-protocol, and observability logic compiles and tests cleanly on **both Linux and macOS** without elevated privileges.

---

## 1. Repository Layout

| Layer | Modules | Platform |
|---|---|---|
| **Deterministic core** | `topo`, `route`, `port`, `packet`, `sim`, `scenario` | Portable (Linux + macOS) |
| **Observability & diagnostics** | `metrics`, `events`, `pcap`, `gui`, `doctor`, `service` (state/tail) | Portable core + Linux I/O |
| **Shared storage (NetFS)** | `netfs` (FUSE ABI, wire codec, `FrameReader`, `ReplayCache`, `InodeTable`, `LockTable`, dir-FD confinement) | Portable core + Linux FUSE/server |
| **Linux runtime** | `ns`, `engine`, `control`, `gateway`, `netlink`, `service::linux`, `netfs::linux` | Linux (`target_os = "linux"`) |

For the full design deep-dive — including how packets traverse TUN devices, the gateway namespace boundary, and the 4 Hz GUI pipeline — see [`ARCHITECTURE.md`](https://github.com/vardan-developer/network-simulator/blob/main/ARCHITECTURE.md).

---

## 2. Embedding the Deterministic Engine in Rust

Add the crate (`cargo add ferro-netsim`) to parse topologies and step `ferro_netsim::sim::Sim` directly in unit tests or custom harnesses without creating Linux namespaces:

```rust
use ferro_netsim::port::MonoTime;
use ferro_netsim::sim::Sim;
use ferro_netsim::topo::Topology;

let spec = r#"
name = "embed"
[[node]]
name = "a"
kind = "machine"
ip = "10.0.0.1/24"
[[node]]
name = "b"
kind = "machine"
ip = "10.0.0.2/24"
[[link]]
between = ["a", "b"]
latency = "15ms"
bandwidth = "100Mbps"
"#;

let topo = Topology::parse_str("embed.toml", spec).unwrap();
let mut sim: Sim<()> = Sim::new(topo, 64 * 1024 * 1024);

let fault = sim.fault_down("a", "b", None, MonoTime(1_000)).unwrap();
let _ = sim.step(); // advance due discrete events deterministically
sim.fault_clear(Some(fault.id), MonoTime(5_000)).unwrap();
```

*(Note: Linux namespace runtime startup via `ns::up` remains an executable responsibility because it mutates process-level namespaces and spawns `current_exe()` internal helpers.)*

---

## 3. Five Contributor Change Maps

Use these exact edit maps when adding new features so parser, engine, CLI, metrics, and UI stay in sync:

### A. Add a directional packet fault (e.g. `duplicate`)

1. **CLI & validation:** add the subcommand variant and parser conversion in `src/main.rs` (`FaultCmd`), and add the corresponding `FaultSpec` + scenario action variant in `src/scenario.rs`. Both paths reuse `control::fault_apply_client` in `src/control.rs`.
2. **Engine scheduling & composition:** resolve endpoints/ports in `src/sim.rs` (`resolve_fault_spec`, `fault_apply_with_ops`) and define how overlapping faults compose in `recompute_port_effective_config`.
3. **Packet effect & counters:** implement the per-packet behavior and counter increment in `src/port.rs` (`Port::enqueue` / `PortConfig`), then export the counter in `src/engine.rs` -> `src/metrics.rs` (documenting whether the counter tracks attempts or deliveries).

### B. Add a new node kind with runtime behavior

1. **Schema & expansion:** add the kind to `NodeKind` and raw/validated parsing in `src/topo.rs`.
2. **Routing:** define destination reachability / forwarding behavior in `src/route.rs`.
3. **Runtime & packet delivery:** wire setup in `src/ns.rs` and packet termination/forwarding in `src/sim.rs`.
4. **GUI:** add serialization in `src/gui.rs` (`build_topology_json`) and SVG node styling/layout in `src/gui.html`.

### C. Add a NetFS filesystem operation

1. **Wire protocol:** add the variant to `NetFsReq` (and `NetFsResp` if needed), update `encode_req`/`decode_req`, classify idempotency in `is_cacheable_mutation()` and `is_non_idempotent_across_restart()`, and update the fixed-byte and round-trip tests in `src/netfs.rs`.
2. **Client FUSE dispatch:** handle the Linux FUSE opcode in `handle_fuse_request` (and route non-blocking control/unlock vs blocking lock opcodes properly in `fuse_reader_loop`), updating `InodeTable` if paths change.
3. **Server handler:** implement the operation in `handle_server_req` using `root_fd` + `open_dir_confined`/`resolve_parent_and_leaf`/`open_confined_file` (`O_NOFOLLOW`) — **never** build raw host path strings.

### D. Add a Prometheus metric

1. **Producer:** record the counter or gauge in `src/port.rs`, `src/sim.rs`, `src/service.rs`, `src/gateway.rs`, or `src/netfs.rs`.
2. **Snapshot & exposition:** plumb the field into `MetricsSnapshot` in `src/engine.rs` / `src/metrics.rs`, emit `# HELP`, `# TYPE`, and labeled lines in `format_prometheus`, and add unit tests in `src/metrics.rs`.
3. **Docs:** document the exact metric name in `docs/services-and-observability.md` (automatically verified by `tests/docs_verify.rs`).

### E. Update documentation or examples

1. Edit Markdown directly in `docs/*.md` (single source of truth for GitHub and mdBook).
2. Run `cargo test --test docs_verify`, `cargo test --doc`, and `mdbook build` — CI enforces all three before deploying GitHub Pages.

---

## 4. Verification Checklist Before Opening a PR

```bash
# 1. Portable + binary unit tests, integration docs verifier, zero warnings
RUSTFLAGS="-D warnings" cargo test --all-targets

# 2. Rustdoc examples
cargo test --doc

# 3. Verify mdBook builds cleanly
mdbook build

# 4. Syntax-check shell scripts (and verify zero broad pkill calls)
for f in scripts/*.sh; do bash -n "$f"; done
```

On a Linux host with `/dev/net/tun` and `/dev/fuse`, also run:

```bash
cargo build --release --bins
./target/release/netsim doctor --bench
```
