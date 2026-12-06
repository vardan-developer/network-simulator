# `netsim` Documentation

Welcome to the `netsim` documentation. Every guide below matches the current v2 codebase (`netsim 0.2.0`) and all CLI flags, TOML keys, metrics, and event names are verified against the source.

## Guides

| Guide | What you'll learn |
|---|---|
| **[Getting Started](getting-started.md)** | Install & build on Linux, run `netsim doctor --fix --bench`, boot 2-machine and TOML topologies, run real daemons (`nginx`, `redis`, `iperf3`, `iptables`), multi-UID `subuid`, `--no-cgroup` containers, and SSH-tunneling the GUI. |
| **[Topology Reference](topology-reference.md)** | Complete TOML schema for `[limits]`, `[profile.*]`, `[[spine_leaf]]`, `[[node]]`, multi-NIC routers (`[[node.nic]]`, `[[node.route]]`, `ip_forward`), built-in NAT gateways (`kind = "gateway"`), `[[link]]`, `[[service]]`, and `[[share]]` mounts. |
| **[Faults & Chaos Scenarios](faults-and-chaos.md)** | Every live `netsim fault` command (link physics, burst loss, jitter, ECN, PMTU, partitions, `pause`/`crash`/`restart`, cgroup `cpu`/`memory` overrides), fault composition rules, and timed `netsim scenario` TOML files. |
| **[Services & Observability](services-and-observability.md)** | Declarative `[[service]]` supervision & strict `--no-cgroup` PID namespace containment, `netsim stats --watch`, live `netsim pcap` (`tcpdump`/`tshark`/`wireshark`), complete Prometheus `/metrics` catalog, JSONL/SSE event schema, and embedded SVG GUI. |
| **[Shared Network FS](shared-storage.md)** | Built-in rootless FUSE-over-TCP shared storage (`[[share]]`, `[[node.mount]]`, `[[spine_leaf.mount]]`) where file I/O traverses real simulated links (latency, bandwidth, loss, partitions, `pause`/`crash`/`restart`), plus cross-machine `flock` locking and `/metrics`. |
| **[Benchmarks & Scaling](benchmarks.md)** | Exact GCP `c3-standard-8`, `n2-custom-12-65536`, and 4-vCPU VM hardware specs, sub-ms delay fidelity, `35.9 Gbps` multi-core scaling, `8,000`-machine scale sweep, real-app measurements, and reproduction commands. |

## Related Files

- **[`README.md`](../README.md)** — Project overview, 30-second quickstart, and highlights.
- **[`ARCHITECTURE.md`](../ARCHITECTURE.md)** — Engine internals, syscall ordering, routing/queue math, and module layout.
- **[`examples/`](../examples/)** — Five self-contained, live-tested TOML topologies ready to run with `netsim up`.
