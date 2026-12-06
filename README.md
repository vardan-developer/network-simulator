<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/vardan-developer/network-simulator/main/assets/logo-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/vardan-developer/network-simulator/main/assets/logo-light.svg">
  <img alt="ferro-netsim — Rootless Linux Network Simulator" src="https://raw.githubusercontent.com/vardan-developer/network-simulator/main/assets/logo-dark.svg" width="380">
</picture>

**Run real, unmodified Linux binaries inside isolated kernel namespaces connected by a fast, deterministic L3 network & chaos engine — no `sudo`, no Docker, no VMs.**

[![Crates.io](https://img.shields.io/crates/v/ferro-netsim?style=flat-square&color=22D3EE&labelColor=16191D)](https://crates.io/crates/ferro-netsim)
[![Docs.rs](https://img.shields.io/docsrs/ferro-netsim?style=flat-square&color=34D399&labelColor=16191D)](https://docs.rs/ferro-netsim)
[![Platform](https://img.shields.io/badge/Platform-Linux-16191D?style=flat-square&logo=linux&logoColor=22D3EE)](#requirements--scope)
[![Rootless](https://img.shields.io/badge/Privileges-Rootless%20(Zero%20Sudo)-10B981?style=flat-square)](#how-it-works)
[![License: MIT](https://img.shields.io/badge/License-MIT-0284C7?style=flat-square)](LICENSE)
[![Guide](https://img.shields.io/badge/Guide-GitHub%20Pages-22D3EE?style=flat-square&logo=githubpages&logoColor=16191D)](https://vardan-developer.github.io/network-simulator/)

[Quickstart](#30-second-quickstart) · [Guide](https://vardan-developer.github.io/network-simulator/guide/) · [Benchmarks](https://vardan-developer.github.io/network-simulator/benchmarks/) · [Examples](#ready-to-run-examples) · [Architecture](ARCHITECTURE.md) · [Changelog](CHANGELOG.md)

</div>

---

<p align="center">
  <img src="https://raw.githubusercontent.com/vardan-developer/network-simulator/main/assets/gui-preview.png" alt="netsim embedded SVG GUI rendering a 4-tier hybrid topology with NAT gateway, multi-NIC Linux firewall router, 2 spines, 4 leaves, 4 collapsed 16-host racks, live link utilization, active link-down fault, and supervised services" width="100%">
</p>
<p align="center"><sub>Built-in read-only SVG GUI (<code>127.0.0.1:7700</code>, 4 Hz live updates): 4-tier hybrid fabric (<code>nat-gw</code> + multi-NIC Linux router <code>fw-edge</code> → 2 spines → 4 leaves → 4 collapsed 16-host racks) with live link load, queue depths, active <code>spine-1 &lt;-&gt; leaf-3</code> link-down fault, services, and gateways.</sub></p>

---

## 30-Second Quickstart

Run two real Linux processes (`python3` + `curl`, or `ping`) inside isolated network namespaces connected by a simulated `100 Mbps`, `20 ms` one-way (~`40 ms` RTT) link — with no `sudo`, Docker, or VMs.

### 1. Install on Linux

```bash
# Install directly from crates.io (installs `netsim` + `loadgen` to ~/.cargo/bin)
cargo install ferro-netsim

# Or build from a local git clone:
git clone https://github.com/vardan-developer/network-simulator.git
cd network-simulator
./scripts/install.sh              # installs release `netsim` + `loadgen` to ~/.local/bin and runs read-only `netsim doctor`
export PATH="$HOME/.local/bin:$PATH"
```

### 2. Boot two machines and exchange traffic

**Terminal 1** — start the simulation in the foreground (note the GUI port printed in the banner):

```bash
netsim up --bw 100Mbps --delay 20ms
```

**Terminal 2** — verify RTT (~`40 ms`), run a real HTTP server + client, inject a 10-second loss fault, and capture bounded PCAP traffic:

```bash
# Expect ~40 ms RTT (2 × 20 ms propagation)
netsim exec a -- ping -c 4 b

# Run an unmodified HTTP server inside `a` and fetch it from `b`
netsim exec a -- python3 -m http.server --bind 0.0.0.0 8080 &
SRV_PID=$!
sleep 0.3
netsim exec b -- curl -fsS http://a:8080/ >/dev/null && echo "HTTP 200 OK"
kill "$SRV_PID" 2>/dev/null || true

# Inject live 5% loss for 10 seconds and capture 20 packets while generating traffic
netsim fault loss a b 5% --duration 10s
netsim pcap a b --count 20 > /tmp/demo.pcap &
CAP_PID=$!
netsim exec a -- ping -c 10 -i 0.1 b
wait "$CAP_PID"
tcpdump -nn -r /tmp/demo.pcap | head -n 6
```

**Terminal 3 (optional)** — stream live per-port counters in a separate terminal:

```bash
netsim stats --watch
```

Open the local GUI URL printed by `netsim up` (default `http://127.0.0.1:7700`, auto-incrementing if busy) — or tunnel that exact port over SSH. Press **Ctrl-C** in Terminal 1 to tear down all namespaces, links, mounts, and declared services cleanly (on hosts with cgroup v2 delegation, manual `exec` children are also terminated by `cgroup.kill`; see [Getting Started](docs/getting-started.md#5-running-without-systemd-cgroups---no-cgroup) for `--no-cgroup` caveats).

---

## How `netsim` Works

Every simulated machine is a real Linux network + UTS namespace with real TUN interfaces, while the cables, L3 switches, token-bucket bandwidth shapers, tail-drop/ECN queues, jitter, burst loss, ECMP routing, NAT gateway, and shared network filesystem (NetFS) run inside `netsim`'s single-threaded Rust `epoll` engine.

| | **`netsim`** | **Docker + `tc netem`** | **Mininet** | **Cloud / VMs** |
|---|---|---|---|---|
| **Root / `sudo` needed?** | **No** (100% rootless) | Usually daemon root | Yes (`sudo`) | VM privileges |
| **500-node boot time** | **~1.3 s** | Minutes | Minutes | Minutes |
| **Zero-delay RTT floor** | **`30.5 µs` p50** (GCP `c3`) | Hundreds of µs | Hundreds of µs | Milliseconds |
| **Max tested scale (1 host)** | **8,000 hosts** (`3.16 GiB` RAM) | Hundreds | Hundreds | Dozens |
| **Real Linux TCP/UDP/`iptables`** | **Yes** | Yes | Yes | Yes |
| **Built-in Clos ECMP + live faults** | **Yes** (CLI + TOML) | Manual scripting | Partial | Manual |
| **Built-in GUI, `/metrics`, Pcap, NetFS** | **Yes** (single binary) | Separate stack | Separate tools | Separate stack |

---

## Documentation

Read the multi-page guide online at **[vardan-developer.github.io/network-simulator/guide/](https://vardan-developer.github.io/network-simulator/guide/)**, or browse the exact same compile-tested Markdown sources in [`docs/`](docs/):

- **[Getting Started](docs/getting-started.md)** — install, `PATH`, read-only `doctor` vs `doctor --fix`, first WAN lab, `--no-cgroup` path, dynamic GUI port.
- **[Topology Reference](docs/topology-reference.md)** — full TOML schema, validated unit domains, profiles, multi-NIC routers, NAT gateway, `[[spine_leaf]]`.
- **[Faults & Chaos Scenarios](docs/faults-and-chaos.md)** — live `netsim fault` commands, exact stacking rules (`throttle`, `delay`, `loss`, `cpu`/`memory`), `[[event]]` scenarios.
- **[Services, Metrics, Events & GUI](docs/services-and-observability.md)** — `[[service]]` states, readiness probes, JSONL events, Prometheus `/metrics`, `pcap`, 4 Hz GUI.
- **[Shared Network Storage (NetFS)](docs/shared-storage.md)** — rootless FUSE-over-TCP mounts, uncached vs cached behavior, `soft`/`hard` timeouts, confinement & crash safety.
- **[Benchmarks & Scaling](docs/benchmarks.md)** — verified latency, throughput, multi-simulator scaling, 8,000-machine Clos sweeps, and reproducible commands.
- **[Contributing & Architecture](docs/contributing.md)** — Rust library API (`src/lib.rs`), five contributor change maps, and test verification commands.

---

## Ready-to-Run Examples

Every example in [`examples/`](examples/) is compile-tested by `cargo test --test docs_verify`:

| Topology | What it shows | Try it |
|---|---|---|
| **[`wan_two_node.toml`](examples/wan_two_node.toml)** | Asymmetric WAN (`20 Mbps` up / `100 Mbps` down), correlated jitter & loss (`--no-cgroup` safe) | `netsim up examples/wan_two_node.toml` |
| **[`router_firewall.toml`](examples/router_firewall.toml)** | Multi-NIC Linux router (`fw:eth0`/`eth1`, `ip_forward = true`) + real `iptables` firewall | `netsim up examples/router_firewall.toml` |
| **[`microservices_nat.toml`](examples/microservices_nat.toml)** | Private `/tmp`+`/var/run`, cgroup CPU/RAM/PID caps, `[[service]]` + `ready_tcp`, built-in NAT gateway *(needs cgroup v2)* | `netsim up examples/microservices_nat.toml` |
| **[`spine_leaf_dc.toml`](examples/spine_leaf_dc.toml)** | 32-host Clos spine-leaf datacenter (`10 Gbps`, MTU `9000`, ECN, ECMP failover) + `[[service]]` | `netsim up examples/spine_leaf_dc.toml` |
| **[`shared_storage.toml`](examples/shared_storage.toml)** | Rootless FUSE-over-TCP shared filesystem (`[[share]]` + `[[node.mount]]`, `hard`/`soft`, `read_only`, `flock`) | `netsim up examples/shared_storage.toml` |

**Example — verify a real `iptables` firewall inside `router_firewall.toml`:**
```bash
# Terminal 1: netsim up examples/router_firewall.toml
# Terminal 2:
netsim exec --sim router-fw client -- ping -c 2 -W 1 10.2.0.10         # baseline: 2/2 received
netsim exec --sim router-fw fw -- iptables -A FORWARD -p icmp -j DROP
netsim exec --sim router-fw client -- ping -c 2 -W 1 10.2.0.10         # blocked: 100% loss
netsim exec --sim router-fw fw -- iptables -D FORWARD -p icmp -j DROP
netsim exec --sim router-fw client -- ping -c 2 -W 1 10.2.0.10         # restored: 2/2 received
```

**Example — declarative `[[service]]` + built-in rootless NAT + JSONL events + Prometheus:**
```bash
# Terminal 1: netsim up examples/microservices_nat.toml --events-log /tmp/ms-events.jsonl
# Terminal 2:
netsim services --sim ms-nat                                           # wait until `api` is `ready`
netsim logs --sim ms-nat api --tail 20
netsim exec --sim ms-nat client -- curl -fsS --retry 5 --retry-connrefused http://api:8080/ >/dev/null
netsim exec --sim ms-nat client -- curl -fsS https://example.com/ | head -n 5
curl -fsS http://127.0.0.1:7700/metrics | head -n 25                   # replace 7700 with banner port
```

---

## Core Capabilities

- **Faithful link physics:** Per-direction bandwidth, Ethernet/raw framing, explicit byte backlogs, tail-drop buffers, ECN CE marking, Bernoulli & Gilbert–Elliott burst loss, correlated jitter (`exp`, `pareto`, `uniform`), corruption, duplication, reordering, MTU & RFC 1812 ICMP fragmentation-needed / TTL-exceeded.
- **Multi-NIC machines & Linux routers:** Attach multiple TUN interfaces (`[[node.nic]]`), enable `ip_forward = true`, add static/onlink routes (`[[node.route]]`), and run real `iptables`/`nftables` inside simulated routers.
- **Container-grade isolation & resource faults:** Per-machine per-epoch private `/tmp` & `/var/run`, optional multi-UID `subuid` (`newuidmap`/`newgidmap`), cgroup v2 `cpu`/`memory`/`pids` caps, plus live `fault pause`, `crash`, `restart`, `cpu`, `memory`, `partition`, `isolate`, and timed TOML chaos scenarios.
- **Built-in rootless NAT gateway:** `kind = "gateway"` gives simulated machines optional outbound internet & DNS access with zero extra crates and an SSRF/RFC1918/IMDS/host-IP blocklist enabled by default.
- **Declarative `[[service]]` supervision:** Define services in TOML with `workdir`, `env`, `start_after`, `ready_tcp`, and `restart` policies (`never`, `on-failure`, `always`), with automatic recovery after `fault crash`/`restart`.
- **Built-in rootless shared network filesystem (`[[share]]`):** Mount a storage machine's share at `/mnt/shared` (or any path) across clients via zero-`sudo` FUSE-over-TCP (`[[node.mount]]` / `[[spine_leaf.mount]]`) so real POSIX file I/O and `flock` locks experience simulated latency, bandwidth caps, packet loss, partitions (`hard` vs `soft`), and storage `pause`/`crash`/`restart`.
- **First-class observability:** `netsim stats --watch`, raw-IP `netsim pcap` (`| wireshark -k -i -`), Prometheus `GET /metrics` (on the GUI port or headless `--no-gui --metrics-port`), structured JSONL `--events-log` + `/api/events` SSE, and an embedded pan/zoom + rack-clustered SVG GUI.

---

## Benchmarks

All numbers below were measured on real Linux hosts (release builds, cgroup v2 enabled, `netsim doctor --fix --yes --bench` applied to raise `rmem_max`/`wmem_max` to `16 MiB` and load `tcp_bbr` + `tcp_dctcp`, **0 stray processes** after every run).

### Test Machines & Provenance

| Host | Instance / Hardware | CPU | vCPU / RAM | OS & Kernel | Build Tested |
|---|---|---|---|---|---|
| **GCP C3** | Google Cloud `c3-standard-8` (Spot, `asia-south1-b`) | Intel Xeon Platinum 8481C @ 2.70 GHz (Sapphire Rapids) | 8 vCPU (4 phys cores) / 32 GiB | Debian 12 (`bookworm`), `6.1.0-57-cloud-amd64`, `tsc` | `deacdf4` (release) |
| **GCP N2** | Google Cloud `n2-custom-12-65536` (Spot, `asia-south1-a`) | Intel Xeon @ 2.80 GHz | 12 vCPU (6 phys cores) / 64 GiB | Debian 12 (`bookworm`), `6.1.0-57-cloud-amd64`, `tsc` | `deacdf4` (release) |
| **4-vCPU VM** | KVM Linux VM | 4 vCPU | 4 vCPU / 8 GiB | Kali / Debian rolling, `7.1.5+kali-cloud-amd64`, `kvm-clock` | `f7d2d7a` (v2, post-M7) |

> **Version note:** The GCP `c3-standard-8` and `n2-custom-12-65536` runs benchmarked the packet engine, latency fidelity, peak TCP throughput, real-app accuracy, and 8,000-machine scale on `deacdf4` (before Milestone 7's pure-Rust `rtnetlink` + parallel boot rewrite, which subsequently cut boot time by **6.3×** and teardown by **15.9×** on the 4-vCPU VM while leaving the single-threaded packet plane unchanged).

### 1. Zero-Delay RTT Floor & Sub-Millisecond Delay Fidelity (GCP `c3-standard-8`)

Two machines, `--core 0 --spin 500us --bw 0`, measured via TCP RTT probe (`200` samples) and engine delivery lateness:

- **Zero-delay floor (`--delay 0ms`):** **`29.7 µs` min · `30.5 µs` p50 · `36.8 µs` p99** (`ping` avg `35 µs`; `tun_write` p50 `3.0 µs`, engine lateness `1.0 / 2.0 µs`).

| Target RTT (1-Way Link Delay) | Measured TCP p50 | Measured TCP p99 | Fixed Overhead | Engine Delivery Lateness (p50 / p99) |
|---|---:|---:|---:|---:|
| `100 µs` (`50 µs` 1-way) | `143.5 µs` | `155.2 µs` | `+43.5 µs` | `1.0 µs / 1.0 µs` |
| `200 µs` (`100 µs` 1-way) | `232.0 µs` | `305.6 µs` | `+32.0 µs` | `1.0 µs / 1.0 µs` |
| `500 µs` (`250 µs` 1-way) | `546.0 µs` | `551.9 µs` | `+46.0 µs` | `1.0 µs / 1.0 µs` |
| `1,000 µs` (`500 µs` 1-way) | `1,046.8 µs` | `1,064.3 µs` | `+46.8 µs` | `1.0 µs / 1.0 µs` |
| `2,000 µs` (`1 ms` 1-way) | `2,060.3 µs` | `2,095.3 µs` | `+60.3 µs` | `1.0 µs / 1.0 µs` |
| `10,000 µs` (`5 ms` 1-way) | `10,076.3 µs` | `10,088.8 µs` | `+76.3 µs` | `1.0 µs / 1.0 µs` |
| `50,000 µs` (`25 ms` 1-way) | `50,089.1 µs` | `50,109.9 µs` | `+89.1 µs` (`0.18%`) | `1.0 µs / 1.0 µs` |

### 2. Peak TCP Throughput & Multi-Core Scaling (GCP `c3-standard-8` & `n2-custom-12-65536`)

Measured with `loadgen` (3 s TCP streams, `--delay 0ms --bw 0 --spin 100us`, zero GSO/GRO, `0` engine overload drops):

| Benchmark | GCP `c3-standard-8` (4 phys / 8 vCPU) | GCP `n2-custom-12-65536` (6 phys / 12 vCPU) |
|---|---:|---:|
| **Single-sim, MTU `1500` (1 / 4 flows)** | **`2.91` / `2.82` Gbps** (`tun_write` p50 `2.0 µs`) | — |
| **Single-sim, MTU `9000` (1 / 4 flows)** | **`11.38–12.11` / `9.51` Gbps** (`tun_write` p50 `3.0 µs`) | **`6.72` Gbps** (1 flow) |
| **Parallel `K=2` pinned sims (MTU `9000`)** | **`19.91 Gbps`** aggregate (`9.33–10.58 Gbps`/sim) | **`14.88 Gbps`** aggregate (`7.23–7.65 Gbps`/sim) |
| **Parallel `K=4` pinned sims (MTU `9000`)** | **`35.93 Gbps`** aggregate (`8.72–9.16 Gbps`/sim) | **`21.99 Gbps`** aggregate (`5.07–5.89 Gbps`/sim) |
| **Parallel `K=8` pinned sims (MTU `9000`)** | `30.87 Gbps` (HT saturated) | **`30.47 Gbps`** aggregate (`2.55–5.31 Gbps`/sim) |

### 3. Large-Scale Clos Fabric Sweep — Up to 8,000 Live Machines (GCP `n2-custom-12-65536`)

2-spine Clos fabrics (`--core 0 --spin 100us`, `bw=0`, `delay=0ms`) with `[limits]` raised for `5,000+` hosts and `RLIMIT_NOFILE` auto-raised from `1,024`:

| Machines (`M`) | Switches (`S`) | Route Entries | Engine RSS | Total Sys RAM (`MiB/M`) | Open FDs (`NOFILE`) | Cross-Spine TCP RTT p50 / p99 | Fault RPC | Live Cross-Fabric `iperf3` |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `500` | `12` | `6,144` | `8.0 MiB` | `198 MiB` (`0.40`) | `1,513` (`1,888`) | `42.8 / 69.8 µs` | `3.2 ms` | — |
| `1,000` | `22` | `22,484` | `11.5 MiB` | `357 MiB` (`0.36`) | `3,013` (`3,388`) | `41.9 / 71.9 µs` | `3.3 ms` | — |
| `2,000` | `22` | `44,484` | `17.8 MiB` | `738 MiB` (`0.37`) | `6,013` (`6,388`) | `41.4 / 72.5 µs` | `2.9 ms` | — |
| `4,000` | `42` | `169,764` | `37.5 MiB` | `1,589 MiB` (`0.40`) | `12,013` (`12,388`) | `41.2 / 60.2 µs` | `3.5 ms` | — |
| `5,000` | `27` | `135,729` | `35.6 MiB` | `1,975 MiB` (`0.40`) | `15,013` (`15,388`) | `41.2 / 45.8 µs` | `3.4 ms` | **`1,560 Mbps`** |
| **`8,000`** | **`42`** | **`337,764`** | **`68.4 MiB`** | **`3,233 MiB` (`0.40`)** | **`24,013` (`24,388`)** | **`42.1 / 79.8 µs`** | **`3.7 ms`** | **`1,546 Mbps`** |

On **GCP `c3-standard-8`** (`M = 1,000`, `S = 22`, `--core 0 --spin 500us`), cross-spine TCP RTT stayed flat at **`36.3 µs` p50 / `42.2 µs` p99** with **`11.5 MiB` engine RSS**, **`365 MiB` total system RAM** (`0.37 MiB/machine`), and **`2.2 ms` fault RPC**.

### 4. Real Unmodified Linux Programs (GCP `c3-standard-8`)

Hybrid 2-spine / 2-leaf DC (`1 Gbps`, `100 µs`/hop = `0.4 ms` RTT, `256 KB` buffer, `ecn_k = 32 KB`) connected to a `100 Mbps` / `50 ms` RTT WAN client (`office`):

- **`iperf3` congestion control & active ECN:**
  - DC `1 Gbps` (`0.4 ms` RTT): CUBIC **`940.5 Mbps`** · BBR **`939.5 Mbps`** · **DCTCP + `tcp_ecn=1` (`-P 4`)**: **`843.2 Mbps`**, **`0` retransmits**, **`0` queue drops**, **`28,866` ECN CE marks**.
  - WAN `100 Mbps` (`50 ms` RTT): CUBIC **`85.6 Mbps`** · BBR **`85.2 Mbps`**.
- **`nginx` + `curl` + live `netsim pcap | tshark`:**
  - WAN HTTP `200 OK`, `ttfb = 101.9 ms` (exact `2 × 50 ms` SYN + GET), 1 MB download `2.50 MB/s`.
  - `tshark` decoded `GET /index.html` and `GET /payload.bin` from `netsim pcap`; HTTP survived a live `fault down` spine cut via ECMP reconvergence; timed out (`curl` exit `28`) under `fault pause` and recovered on `fault resume`.
- **`redis-server` + `redis-benchmark` (`-c 10`):**
  - DC (`0.4 ms` RTT): **`11,152 req/s`** (`p50 = 0.88 ms`, `p99 = 0.91 ms`).
  - WAN (`50 ms` RTT): **`190.7 req/s`** (`p50 = 50.75 ms`, `p99 = 50.82 ms` — textbook Little's Law).
  - DC + `2%` packet loss: **`896.9 req/s`** (`p50 = 0.88 ms`, **`p99 = 208.9 ms`** — exact Linux 200 ms TCP RTO spike).

### 5. v2 Parallel `rtnetlink` Boot & Teardown (4-vCPU KVM VM, `f7d2d7a`)

Measured with `scripts/stress_bench.sh` on a 4 vCPU / 8 GiB Linux VM (after Milestone 7 replaced sequential `ip` subprocesses with pure-Rust parallel `rtnetlink`):

| Topology Size | Boot Time | Teardown Time | Engine RSS | RSS / Machine | 4-Hop Ping RTT | Fault RPC |
|---|---:|---:|---:|---:|---:|---:|
| `M = 10` (`S=6`) | `155 ms` | `64 ms` | `7.2 MiB` | `737 KiB` | `0.75 ms` | `11.0 ms` |
| `M = 50` (`S=4`) | `255 ms` | `165 ms` | `7.1 MiB` | `145 KiB` | `0.85 ms` | `10.5 ms` |
| `M = 100` (`S=4`) | `408 ms` | `266 ms` | `7.3 MiB` | `74 KiB` | `1.08 ms` | `7.6 ms` |
| `M = 250` (`S=8`) | **`611 ms`** *(6.3× vs v1)* | **`568 ms`** *(15.9× vs v1)* | `8.4 MiB` | `34 KiB` | `1.78 ms` | `8.5 ms` |
| `M = 500` (`S=12`) | **`1,325 ms`** | **`971 ms`** | `10.1 MiB` | `20.6 KiB` | `3.18 ms` | `9.7 ms` |

<details>
<summary><strong>Reproduce these benchmarks on your own Linux host / GCP VM</strong> (click to expand)</summary>

```bash
# 1. Build release binaries and tune host socket buffers / TCP congestion modules
./scripts/install.sh
netsim doctor --fix --yes --bench

# 2. Sub-millisecond RTT floor (adjust --delay to 50us, 250us, 500us, 5ms, 25ms)
netsim up --sim lat --no-gui --core 0 --spin 500us --bw 0 --delay 0ms &
netsim exec --sim lat a -- ping -c 20 -i 0.05 b

# 3. Single-core peak TCP throughput (MTU 9000, zero GSO/GRO)
netsim up --sim tp --no-gui --core 0 --spin 100us --bw 0 --delay 0ms --mtu 9000 --link-mtu 9000 &
netsim exec --sim tp b -- loadgen server 10.0.0.2:5201 &
netsim exec --sim tp a -- loadgen client 10.0.0.2:5201 3 1

# 4. Automated Clos scale sweep (boot, teardown, RSS, RTT, fault RPC, hygiene)
./scripts/stress_bench.sh --sizes "10,50,100,250,500" --duration 2

# 5. For 5,000–8,000 machines on a 64 GiB VM, raise [limits] in your topology TOML:
#    [limits]
#    max_nodes = 8200
#    max_links = 16500
#    max_route_entries = 350000
#    (netsim automatically raises RLIMIT_NOFILE up to the host hard limit)
```

</details>

---

## How It Works

```text
netsim up topo.toml                        (unprivileged user — no sudo)
 └─ engine process
     ├─ main thread (epoll, lock-free)     TUN I/O, timerfd heap, L3 Clos routing, port queues, faults
     ├─ control thread (tokio)             control.sock (SCM_RIGHTS), HTTP GUI, /metrics, /api/events SSE
     ├─ service-sup thread                 supervises [[service]] via internal __service-exec (+ PID ns in --no-cgroup)
     ├─ netfs threads (optional)           rootless FUSE-over-TCP client workers & [[share]] storage server supervisor
     ├─ gateway thread(s)                  optional rootless NAT/DNS bridge (kind = "gateway")
     └─ event-writer thread                non-blocking bounded queue → 0o600 JSONL file

netsim exec <machine> -- <cmd...>          joins machine's cgroup + user/net/uts/mount namespaces → execvp
```

See **[ARCHITECTURE.md](ARCHITECTURE.md)** for full internals, syscall ordering, packet/queue math, and module layout.

---

## Reference

Full documentation is hosted at **[vardan-developer.github.io/network-simulator](https://vardan-developer.github.io/network-simulator/)** (and readable directly in **[`docs/`](docs/README.md)**):
- **[Getting Started](docs/getting-started.md)** — Install, `doctor --fix --bench`, real daemons, `subuid`, `--no-cgroup`, SSH GUI tunnel
- **[Topology Reference](docs/topology-reference.md)** — Complete TOML schema, defaults, `[limits]`, multi-NIC routers, NAT gateways, `[[service]]`
- **[Faults & Chaos Scenarios](docs/faults-and-chaos.md)** — Every `netsim fault` subcommand, composition rules, and `netsim scenario` TOML
- **[Services & Observability](docs/services-and-observability.md)** — `[[service]]` supervision, `stats --watch`, `pcap`, Prometheus `/metrics`, JSONL/SSE events, GUI
- **[Shared Network FS](docs/shared-storage.md)** — Rootless FUSE-over-TCP shared storage (`[[share]]`, `[[node.mount]]`, `[[spine_leaf.mount]]`), `flock`, `hard`/`soft` modes, fault testing
- **[Benchmarks & Scaling](docs/benchmarks.md)** — Full GCP `c3`/`n2` + v2 benchmark tables and reproduction guide

<details>
<summary><strong>Quick CLI Cheat Sheet</strong> (click to expand)</summary>

Pass `--sim <name>` when multiple simulations are running concurrently.

#### Lifecycle & Diagnostics
- `netsim up [topo.toml] [OPTIONS]` — Boot a simulation in the foreground (`Ctrl-C` = clean teardown).
  - General: `--sim <name>`, `--core <cpu>`, `--spin <dur>`, `--seed <u64>`, `--no-cgroup`, `--gui-port <port>`, `--no-gui`, `--metrics-port <port>` (requires `--no-gui`), `--events-log <path>`.
  - 2-machine shorthand (no TOML): `--bw`, `--bw-b2a`, `--delay`, `--delay-b2a`, `--jitter`, `--jitter-dist`, `--jitter-corr`, `--loss`, `--ge-p-bad`/`--ge-p-good`/`--ge-loss-bad`/`--ge-loss-good`, `--buffer`, `--ecn-k`, `--framing`, `--mtu`, `--link-mtu`, `--blackhole`.
- `netsim exec [--sim <name>] [--workdir <path>] <machine> -- <cmd...>` — Execute a command inside `<machine>`.
- `netsim ls` — List running simulations, run IDs, GUI/metrics URLs.
- `netsim doctor [--bench] [--json] [--fix [--yes]]` — Preflight kernel/namespace/cgroup/FD/sysctl/tool check, capacity estimate, and optional benchmark.

#### Services & Logs
- `netsim services [--sim <name>] [--json]` — Inspect declarative services (`state`, `ready`, `pid`, `restarts`, `last_exit_code`, `log_path`).
- `netsim logs [--sim <name>] <service> [--tail <n>]` — Print last `n` log lines (default `100`; `--tail 0` streams full file).

#### Faults & Chaos Scenarios
- **Link faults** (`--dir both|a2b|b2a`, `--index <n>`, `--duration <dur>`):
  - `down`, `flap --up <dur> --down <dur>`, `loss <prob|pct>` (or `--ge-*`), `delay <dur>`, `jitter <dur> [--dist exp|pareto|uniform] [--corr <rho>]`, `throttle <rate>`, `mtu <bytes>`, `blackhole`, `corrupt <prob|pct>`, `duplicate <prob|pct>`, `reorder <prob|pct> [--delay <dur>]`
- **Topology & machine faults:**
  - `partition <group1> <group2> [...] [--duration <dur>]`
  - `isolate <machine> [--duration <dur>]`
  - `pause <machine> [--duration <dur>]` · `resume <machine>`
  - `crash <machine> [--duration <dur>]` · `restart <machine>`
  - `cpu <machine> <quota> [--duration <dur>]` · `memory <machine> <size> [--duration <dur>]`
- **Management & scenarios:**
  - `netsim fault ls` · `netsim fault clear [id]`
  - `netsim scenario run <chaos.toml>` · `netsim scenario clear`

#### Observability
- `netsim stats [--reset] [--watch [--interval <dur>] [--count <n>]]`
- `netsim pcap <a> <b> [--index <n>] [--snaplen <bytes>] [--duration <dur>] [--count <n>]`
- **HTTP (read-only, `127.0.0.1`):** `GET /`, `GET /api/topology`, `GET /api/stats`, `GET /api/events`, `GET /metrics`.

</details>

<details>
<summary><strong>Complete Topology & Scenario TOML Schema</strong> (click to expand)</summary>

```toml
name = "prod-lab"
seed = 42
core = 0                         # optional engine CPU pin
spin = "20us"                    # optional busy-wait before timerfd sleep (<= 500us)
infra = "100.64.0.0/16"          # switch infra IPs (for traceroute / ICMP)
# dns = "dns-srv"                # optional: point /etc/resolv.conf at a declared machine node
reconverge = "50ms"              # route recompute delay after link up/down
gui_port = 7700                  # optional explicit GUI port (else first free from 7700)
events_log = "/tmp/events.jsonl" # optional JSONL event log (overridden by --events-log)
ips = "sequential"               # "sequential" | "random"
private_dirs = true              # per-machine per-epoch private /tmp and /var/run
subuid = "off"                   # "off" | "auto" | "require" (multi-UID newuidmap/newgidmap)

[limits]
max_nodes = 4096
max_switches = 512
max_links = 16384
max_route_entries = 262144
max_inflight_bytes = "64MB"
max_inflight_pkts = 65536
max_active_faults = 4096
max_pcap_taps = 16
max_clients = 64
max_http_conns = 64
max_sse_clients = 32

[profile.dc]
bandwidth = "10Gbps"
latency = "50us"
mtu = 9000
buffer = "1MB"
ecn_k = "100KB"                  # or false to disable
framing = "ethernet"             # "ethernet" (+38B, min 84B) | "none"

[[spine_leaf]]                   # expands to dc1.spine-1..S, dc1.leaf-1..L, dc1.leaf-N.host-1..H
name = "dc1"
spines = 2
leaves = 4
hosts_per_leaf = 8
subnet = "10.0.0.0/16"
uplink = "dc"
downlink = "dc"

[[node]]
name = "fw"
kind = "machine"                 # "machine" | "switch" | "gateway"
ip_forward = true                # real Linux L3 router/firewall
private_dirs = true              # overrides top-level private_dirs
cpu = "100%"                     # cgroup v2 cpu.max
memory = "256MB"                 # cgroup v2 memory.max
pids = 128                       # cgroup v2 pids.max

  [[node.nic]]
  name = "eth0"
  ip = "10.1.0.1/24"
  mtu = 1500
  default_route = false

  [[node.nic]]
  name = "eth1"
  ip = "10.2.0.1/24"

  [[node.route]]
  dst = "10.99.0.0/16"
  dev = "eth1"
  gw = "10.2.0.254"
  onlink = true

[[node]]
name = "nat"
kind = "gateway"                 # built-in rootless NAT/host gateway
allow_internet = true            # public IPv4 allowed; RFC1918/IMDS/host blocked by default
allow_host = false               # opt-in for host loopback/LAN destinations
dns = "8.8.8.8"                  # optional upstream DNS override
max_flows = 512

[[link]]
between = ["fw:eth0", "dc1.spine-1"]
profile = "dc"
cost = 1
a_to_b = { bandwidth = "1Gbps", latency = "5ms" }
b_to_a = { loss = "0.2%" }

[[service]]
name = "api"
machine = "dc1.leaf-1.host-1"
cmd = ["python3", "-m", "http.server", "--bind", "0.0.0.0", "8080"]
env = { PORT = "8080" }
workdir = "/tmp"
restart = "always"               # "never" | "on-failure" | "always"
restart_delay = "500ms"
start_after = "0s"
ready_tcp = 8080
ready_timeout = "10s"

[[share]]
name = "cluster-data"
server = "dc1.leaf-1.host-1"
# source = "/path/to/host/dir"   # optional; omit for ephemeral dir
port = 20490                     # optional; auto-allocated from 20490+
read_only = false
```

**Timed Chaos Scenario TOML (`netsim scenario run chaos.toml`):**
```toml
[[event]]
at = "2s"
action = "down"
between = ["dc1.spine-1", "dc1.leaf-1"]
duration = "5s"

[[event]]
at = "8s"
action = "crash"
machine = "dc1.leaf-1.host-1"

[[event]]
at = "11s"
action = "restart"
machine = "dc1.leaf-1.host-1"
```

</details>

---

## Requirements & Scope

- **Host OS:** Linux (x86_64 / arm64) with unprivileged user namespaces, `/dev/net/tun`, and `/dev/fuse` *(optional — only needed when topologies declare `[[share]]`)*. Run `netsim doctor` to check everything automatically. *(Portable unit tests also build and pass on macOS.)*
- **Cgroup v2 & `--no-cgroup`:** Uses systemd user cgroup v2 delegation (`cgroup.kill`, `pause`/`crash`/`cpu`/`memory`/`pids`) by default. Under `--no-cgroup` (e.g., Docker/CI containers without systemd), `[[service]]` runs inside a strict per-service PID namespace (`CLONE_NEWPID` + private `/proc`) with kernel-enforced teardown of all descendants (including `setsid()` daemons) on exit, `Ctrl-C`, or `kill -9`.
- **Multi-UID daemons (`subuid`):** Default single-UID mapping covers most apps; daemons that call `setuid()` (e.g. `nginx`, `postgres`, `redis`) can use `subuid = "auto"` or `"require"` on hosts with `uidmap` (`newuidmap`/`newgidmap`) and `/etc/subuid` configured.
- **Intentional scope boundaries:** IPv4 L3 only (no IPv6, L2/ARP/VLAN, or BGP/OSPF), read-only localhost HTTP server, append-only service/event logs without internal rotation.

---

## License

[MIT](LICENSE)
