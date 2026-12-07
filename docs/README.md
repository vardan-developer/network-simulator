# netsim Documentation (v0.2.1)

`netsim` runs **unmodified Linux programs** (`curl`, `nginx`, `redis`, `iperf3`, PostgreSQL, your own binaries) inside isolated Linux network namespaces connected by a deterministic L3 packet simulator — with **no root, no sudo, no Docker, and no VMs**.

Pick the task you want to try first:

- **[Run two machines in 60 seconds](getting-started.md)** — install `netsim`, verify your Linux host with `netsim doctor`, boot a two-node WAN, and verify real RTT and throughput.
- **[Cut a link and inject live faults](faults-and-chaos.md)** — partition nodes, add jitter or loss, throttle bandwidth, crash/pause machines, and replay scripted chaos timelines.
- **[Read live stats, logs, PCAP, and Prometheus metrics](services-and-observability.md)** — supervise declarative services, inspect `/metrics`, capture `tshark`-compatible PCAP streams, and open the embedded web GUI.
- **[Mount a shared network filesystem across nodes](shared-storage.md)** — expose a directory from a storage machine and watch POSIX file I/O experience real simulated latency, throttling, partitions, and server restarts.

---

## All Guides

| Guide | What you will learn |
|---|---|
| [Getting Started](getting-started.md) | Installation, `PATH` setup, `netsim doctor`, first two-machine lab, systemd-free `--no-cgroup` path, dynamic GUI port forwarding, and teardown rules. |
| [Topology Reference](topology-reference.md) | Complete TOML schema for `[profile.*]`, `[[node]]`, `[[spine_leaf]]`, `[[link]]`, `[limits]`, multi-NIC routers, NAT gateways, units, and exact validation domains. |
| [Faults & Chaos Scenarios](faults-and-chaos.md) | Live `netsim fault` commands, exact fault composition and stacking rules, machine `pause`/`crash`/`cpu`/`memory`, and declarative `[[event]]` scenarios. |
| [Services, Metrics, Events & GUI](services-and-observability.md) | `[[service]]` lifecycle states, readiness probes, `netsim logs`, Prometheus `/metrics`, JSONL `--events-log`, `netsim pcap`, and the 4 Hz live web GUI. |
| [Shared Network Storage (NetFS)](shared-storage.md) | Rootless FUSE-over-TCP (`[[share]]`, `[[node.mount]]`), uncached vs cached behavior, `soft`/`hard` timeouts, and confinement/integrity guarantees. |
| [Benchmarks & Scaling](benchmarks.md) | Measured latency floor, throughput, multi-simulator scaling, 8,000-machine Clos sweeps, real-app measurements, and reproducible test commands. |
| [Contributing & Architecture](contributing.md) | Module layout, embedding the deterministic `netsim` library crate, and five end-to-end change maps for contributors. |

---

## How these docs stay accurate

This directory (`docs/`) is the single source of truth for both GitHub Markdown and the [published multi-page site](https://vardan-developer.github.io/network-simulator/guide/). On every push, CI runs:

1. `cargo test --doc` — compiles and executes the Rust library examples.
2. `cargo test --test docs_verify` — parses every `examples/*.toml` file and fenced TOML snippet in `docs/*.md`, checks documented Prometheus metric names against `src/metrics.rs`, checks `ServiceState` names against `src/service.rs`, and verifies all relative doc links.
3. `mdbook build` — verifies the multi-page site builds cleanly from `docs/SUMMARY.md`.
