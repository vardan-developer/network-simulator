<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/vardan-developer/network-simulator/main/assets/logo-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/vardan-developer/network-simulator/main/assets/logo-light.svg" />
  <img alt="ferro-netsim — Rootless Linux network simulator" src="https://raw.githubusercontent.com/vardan-developer/network-simulator/main/assets/logo-dark.svg" width="380" />
</picture>

<br />

[![CI](https://github.com/vardan-developer/network-simulator/actions/workflows/ci.yml/badge.svg)](https://github.com/vardan-developer/network-simulator/actions/workflows/ci.yml) [![Crates.io](https://img.shields.io/crates/v/ferro-netsim?color=22D3EE&labelColor=16191D)](https://crates.io/crates/ferro-netsim) [![docs.rs](https://img.shields.io/docsrs/ferro-netsim?color=34D399&labelColor=16191D)](https://docs.rs/ferro-netsim) [![Guide](https://img.shields.io/badge/guide-online-22D3EE?labelColor=16191D)](https://vardan-developer.github.io/network-simulator/) [![License: MIT](https://img.shields.io/badge/license-MIT-0284C7?labelColor=16191D)](LICENSE)

</div>

`ferro-netsim` (CLI binary: `netsim`) runs real, unmodified Linux binaries inside isolated kernel namespaces connected by a fast, deterministic Rust L3 network and chaos engine — with no `sudo`, no Docker, and no VMs.

> **Status & Host Requirements:** `v0.2.1` is pre-1.0; library APIs (`ferro_netsim`) may evolve before `1.0`. The live namespace runtime targets **Linux 5.15+** (`x86_64` / `arm64`); the deterministic simulation core compiles and tests on both Linux and macOS. Run read-only `netsim doctor` to check your host before booting.
>
> | Feature | Host requirement | Notes |
> |---|---|---|
> | Core runtime (`netsim up` / `exec`) | Unprivileged user namespaces + `/dev/net/tun` | 100% rootless; zero `sudo` |
> | Resource caps & `pause`/`crash` faults | Systemd user cgroup v2 delegation | Pass `--no-cgroup` on hosts without systemd |
> | Shared storage (`[[share]]` / NetFS) | `/dev/fuse` readable by user | Optional — only needed when topologies declare mounts |
> | Multi-UID daemons (`nginx`, `postgres`) | `uidmap` (`newuidmap`/`newgidmap`) + `/etc/subuid` | Optional — enable `subuid = "auto"` or `"require"` |

## Quick Start

```bash
# Install from crates.io (installs `netsim` and `loadgen` to ~/.cargo/bin)
cargo install ferro-netsim

# Or build from a local clone (installs to ~/.local/bin)
git clone https://github.com/vardan-developer/network-simulator.git
cd network-simulator && ./scripts/install.sh
```

**Terminal 1** — boot two isolated machines (`a` and `b`) over a `100 Mbps`, `20 ms` one-way (~`40 ms` RTT) link:

```bash
netsim up --bw 100Mbps --delay 20ms
```

**Terminal 2** — verify RTT, serve real HTTP traffic, and inject a 10-second `5%` packet-loss fault:

```bash
netsim exec a -- ping -c 4 b                                  # ~40 ms RTT
netsim exec a -- python3 -m http.server --bind 0.0.0.0 8080 &
SRV_PID=$!; sleep 0.3
netsim exec b -- curl -fsS http://a:8080/ >/dev/null && echo "HTTP 200 OK"
kill "$SRV_PID" 2>/dev/null || true

netsim fault loss a b 5% --duration 10s
netsim stats --watch
```

Press **Ctrl-C** in Terminal 1 to tear down namespaces, links, mounts, and declared services cleanly (open the GUI URL printed in the banner — default `http://127.0.0.1:7700`).

<p align="center">
  <img src="https://raw.githubusercontent.com/vardan-developer/network-simulator/main/assets/gui-preview.png" alt="ferro-netsim embedded 4 Hz SVG GUI rendering a 4-tier hybrid fabric with NAT gateway, multi-NIC Linux firewall router, spines, leaves, collapsed racks, live link load, active link-down fault, and supervised services" width="100%" />
</p>

## What's Included

- **Faithful L3 physics & live chaos:** Per-direction bandwidth shapers, tail-drop & ECN CE queues, correlated jitter (`exp`/`pareto`/`uniform`), Bernoulli & Gilbert–Elliott burst loss, corruption, duplication, reordering, RFC 1812 ICMP errors, live `netsim fault` overlays, and timed TOML `[[event]]` scenarios.
- **Clos fabrics & multi-NIC Linux routers:** Declarative `[[spine_leaf]]` expansion with Dijkstra + weighted ECMP failover, multi-NIC machines (`[[node.nic]]`), `ip_forward = true`, static routes (`[[node.route]]`), and real `iptables`/`nftables` inside simulated routers.
- **Rootless isolation & resource faults:** Per-machine private `/tmp` & `/var/run`, optional `subuid` multi-UID mapping, cgroup v2 `cpu`/`memory`/`pids` caps, plus `pause`/`resume`, `crash`/`restart`, `partition`, and `isolate`.
- **Built-in NAT gateway & declarative services:** `kind = "gateway"` provides optional outbound internet/DNS with an SSRF/RFC1918/IMDS/host-IP blocklist by default; `[[service]]` supervises commands with `ready_tcp`, restart policies, and `netsim logs`.
- **Rootless shared storage (NetFS):** Zero-`sudo` FUSE-over-TCP (`[[share]]` + `[[node.mount]]`) with `openat2(RESOLVE_BENEATH)` export confinement, `flock` locking, and `hard`/`soft` timeout modes so POSIX file I/O experiences real simulated faults.
- **Observability & embeddable Rust core:** Built-in 4 Hz SVG GUI, Prometheus `GET /metrics`, JSONL `--events-log` + SSE, Wireshark-ready `netsim pcap`, and a portable `ferro_netsim::sim::Sim` Rust API for in-memory deterministic tests.

## When Not to Use `ferro-netsim`

- You need to run the **live namespace runtime on Windows or macOS** (Linux 5.15+ required for namespaces/TUN; macOS supports the portable `ferro_netsim` core library and unit tests only).
- You need **IPv6, L2 switching (ARP/VLAN/STP), or dynamic BGP/OSPF** daemons (`ferro-netsim` models an IPv4 L3 routed fabric).
- You need **>12 Gbps inside a single simulation** (each simulation runs one single-threaded `epoll` packet loop for strict determinism; scale across cores with multiple independent pinned simulations).
- You need a **hard multi-tenant container security sandbox** for hostile workloads (namespaces isolate network/mount/UTS state for testing, not untrusted code hosting).

## Benchmarks

On real Linux hosts (`c3-standard-8`, `n2-custom-12-65536`, and a 4-vCPU KVM VM), `ferro-netsim` sustains a **`30.5 µs`** zero-delay TCP RTT floor, **`12.11 Gbps`** single-sim / **`35.93 Gbps`** across 4 pinned sims (MTU `9000`, `0` drops), up to **`8,000` live machines** in `3.16 GiB` total system RAM, and **`1.33 s`** boot time for `500` machines via parallel `rtnetlink`.

| Metric | Measured Result | Host / Setup |
|---|---:|---|
| Zero-delay TCP RTT floor | **`30.5 µs`** p50 · `36.8 µs` p99 | GCP `c3-standard-8`, `--spin 500us` |
| Peak TCP throughput (MTU `9000`) | **`12.11 Gbps`** (1 sim) · **`35.93 Gbps`** (4 sims) | GCP `c3-standard-8`, `0` overload drops |
| Max tested Clos fabric (1 host) | **`8,000` machines** (`0.40 MiB`/node, `42.1 µs` RTT) | GCP `n2-custom-12-65536` (`64 GiB`) |
| Parallel `rtnetlink` lifecycle | **`611 ms`** boot (`250` nodes) · **`1.33 s`** (`500` nodes) | 4-vCPU KVM VM (`6.3×` boot / `15.9×` teardown vs v1) |

See **[BENCHMARKS.md](BENCHMARKS.md)** or the **[Interactive Benchmarks Explorer](https://vardan-developer.github.io/network-simulator/benchmarks/)** for full tables, real-app measurements (`iperf3`/DCTCP+ECN, `nginx`, `redis`), practical limits, and reproduction commands. Run `netsim doctor --bench` to benchmark your own host.

## Documentation & Examples

Read the **[Online Guide](https://vardan-developer.github.io/network-simulator/guide/)**, browse [docs/SUMMARY.md](docs/SUMMARY.md), or see [BENCHMARKS.md](BENCHMARKS.md), [ARCHITECTURE.md](ARCHITECTURE.md), and [CHANGELOG.md](CHANGELOG.md). Every example below is compile-tested by `cargo test --test docs_verify`:

| Example | Demonstrates | Command |
|---|---|---|
| [`wan_two_node.toml`](examples/wan_two_node.toml) | Asymmetric WAN (`20`/`100 Mbps`), jitter & loss (`--no-cgroup` safe) | `netsim up examples/wan_two_node.toml` |
| [`router_firewall.toml`](examples/router_firewall.toml) | Multi-NIC Linux router (`ip_forward = true`) + real `iptables` | `netsim up examples/router_firewall.toml` |
| [`microservices_nat.toml`](examples/microservices_nat.toml) | Cgroup limits, `[[service]]` + `ready_tcp`, rootless NAT gateway | `netsim up examples/microservices_nat.toml` |
| [`spine_leaf_dc.toml`](examples/spine_leaf_dc.toml) | 32-host Clos datacenter (`10 Gbps`, MTU `9000`, ECN, ECMP) | `netsim up examples/spine_leaf_dc.toml` |
| [`shared_storage.toml`](examples/shared_storage.toml) | Rootless FUSE-over-TCP shared storage (`[[share]]`, `flock`, `hard`/`soft`) | `netsim up examples/shared_storage.toml` |

Licensed under the [MIT License](LICENSE).
