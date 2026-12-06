# Benchmarks & Scaling Guide

This page records the full verified benchmark suite run on Google Cloud Spot VMs and a 4-vCPU Linux VM, along with exact machine specs and copy-pasteable commands so anyone can reproduce and verify the numbers independently.

---

## 1. Test Machines & Build Provenance

All hosts ran release builds (`cargo build --release --bins`), cgroup v2 enabled, with `netsim doctor --fix --yes --bench` applied (raising `net.core.rmem_max` / `wmem_max` to `16 MiB` and loading `tcp_bbr` + `tcp_dctcp`). Every run ended with **`0` stray processes**.

| Label | Provider / Instance | CPU | vCPU / RAM | OS, Kernel & Clock | Commit Tested |
|---|---|---|---|---|---|
| **GCP C3** | Google Cloud `c3-standard-8` (Spot, `asia-south1-b`) | Intel Xeon Platinum 8481C @ 2.70 GHz (Sapphire Rapids) | 8 vCPU (4 phys cores) / 32 GiB | Debian 12 (`bookworm`), `6.1.0-57-cloud-amd64`, `tsc` | `deacdf4` (release) |
| **GCP N2** | Google Cloud `n2-custom-12-65536` (Spot, `asia-south1-a`) | Intel Xeon @ 2.80 GHz | 12 vCPU (6 phys cores) / 64 GiB | Debian 12 (`bookworm`), `6.1.0-57-cloud-amd64`, `tsc` | `deacdf4` (release) |
| **4-vCPU VM** | KVM Linux VM | 4 vCPU | 4 vCPU / 8 GiB | Kali / Debian rolling, `7.1.5+kali-cloud-amd64`, `kvm-clock` | `f7d2d7a` (v2, post-M7) |

> **Build provenance note:** GCP `c3-standard-8` and `n2-custom-12-65536` benchmarked the packet engine, delay fidelity, peak TCP throughput, real Linux apps, and 8,000-machine scale on `deacdf4` (prior to Milestone 7's pure-Rust `rtnetlink` + parallel boot rewrite). Milestone 7 (`eb24a43`) subsequently accelerated boot **6.3×** and teardown **15.9×** (verified on the 4-vCPU VM at `f7d2d7a`), while keeping the single-threaded packet forwarding path unchanged.

---

## 2. Latency Floor & Sub-Millisecond Delay Fidelity (GCP `c3-standard-8`)

Two machines, `--core 0 --spin 500us --bw 0`, measured via 200-sample TCP RTT probe and internal engine delivery lateness histograms:

- **Zero-delay floor (`--delay 0ms`):**
  - `--spin 0`: `29.6 µs` min · `30.4 µs` p50 · `99.8 µs` p99 (`ping` avg `35 µs`)
  - `--spin 100us`: `30.1 µs` min · `31.0 µs` p50 · `37.7 µs` p99 (`ping` avg `35 µs`)
  - `--spin 500us`: **`29.7 µs` min · `30.5 µs` p50 · `36.8 µs` p99** (`ping` avg `35 µs`, `tun_write` p50 `3.0 µs`, engine lateness `1.0 / 2.0 µs`)

| Target RTT (1-Way Link Delay) | Measured TCP p50 | Measured TCP p99 | Overhead vs Target | Engine Delivery Lateness (p50 / p99) |
|---|---:|---:|---:|---:|
| `100 µs` (`50 µs` 1-way) | `143.5 µs` | `155.2 µs` | `+43.5 µs` | `1.0 µs / 1.0 µs` |
| `200 µs` (`100 µs` 1-way) | `232.0 µs` | `305.6 µs` | `+32.0 µs` | `1.0 µs / 1.0 µs` |
| `500 µs` (`250 µs` 1-way) | `546.0 µs` | `551.9 µs` | `+46.0 µs` | `1.0 µs / 1.0 µs` |
| `1,000 µs` (`500 µs` 1-way) | `1,046.8 µs` | `1,064.3 µs` | `+46.8 µs` | `1.0 µs / 1.0 µs` |
| `2,000 µs` (`1 ms` 1-way) | `2,060.3 µs` | `2,095.3 µs` | `+60.3 µs` | `1.0 µs / 1.0 µs` |
| `10,000 µs` (`5 ms` 1-way) | `10,076.3 µs` | `10,088.8 µs` | `+76.3 µs` | `1.0 µs / 1.0 µs` |
| `50,000 µs` (`25 ms` 1-way) | `50,089.1 µs` | `50,109.9 µs` | `+89.1 µs` (`0.18%`) | `1.0 µs / 1.0 µs` |

---

## 3. Peak TCP Throughput & Multi-Core Scaling

Measured with the bundled `loadgen` binary (3 s TCP streams, `--delay 0ms --bw 0 --spin 100us`, zero GSO/GRO, **`0` overload drops**):

### Single-Simulator Peak (`c3-standard-8`)
| MTU | Flows | Throughput | `tun_write` p50 | Overload Drops |
|---:|---:|---:|---:|---:|
| `1500` | `1` | **`2.91 Gbps`** (`doctor --bench`: `2.98 Gbps`) | `2.0 µs` | `0` |
| `1500` | `4` | `2.82 Gbps` | `2.0 µs` | `0` |
| `9000` | `1` | **`11.38–12.11 Gbps`** | `3.0 µs` | `0` |
| `9000` | `4` | `9.51 Gbps` | `3.0 µs` | `0` |

### Parallel Independent Simulators (Pinned Distinct Cores, MTU `9000`, 1 Flow/Sim)
| Parallel Sims (`K`) | GCP `c3-standard-8` (4 phys / 8 vCPU) | GCP `n2-custom-12-65536` (6 phys / 12 vCPU) |
|---:|---:|---:|
| `K = 1` | `12.11 Gbps` | `6.72 Gbps` |
| `K = 2` | `19.91 Gbps` (`9.33–10.58 Gbps`/sim) | `14.88 Gbps` (`7.23–7.65 Gbps`/sim) |
| `K = 4` | **`35.93 Gbps`** (`8.72–9.16 Gbps`/sim) | `21.99 Gbps` (`5.07–5.89 Gbps`/sim) |
| `K = 8` | `30.87 Gbps` (HT saturated) | **`30.47 Gbps`** (`2.55–5.31 Gbps`/sim) |
| `K = 12` | — | `28.36 Gbps` (HT saturated) |

---

## 4. Large-Scale Fabric Sweep (`500 → 8,000` Live Machines)

### GCP `n2-custom-12-65536` (64 GiB RAM, 2-spine Clos, `--core 0 --spin 100us`, `[limits]` raised for `5,000+`)

| Machines (`M`) | Switches (`S`) | Route Entries | Engine RSS | Total Sys RAM (`MiB/M`) | Open FDs (`NOFILE` auto-raised) | Cross-Spine TCP RTT p50 / p99 | Fault RPC | Live Cross-Fabric `iperf3` |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `500` | `12` | `6,144` | `8.0 MiB` | `198 MiB` (`0.40`) | `1,513` (`1,888`) | `42.8 / 69.8 µs` | `3.2 ms` | — |
| `1,000` | `22` | `22,484` | `11.5 MiB` | `357 MiB` (`0.36`) | `3,013` (`3,388`) | `41.9 / 71.9 µs` | `3.3 ms` | — |
| `2,000` | `22` | `44,484` | `17.8 MiB` | `738 MiB` (`0.37`) | `6,013` (`6,388`) | `41.4 / 72.5 µs` | `2.9 ms` | — |
| `4,000` | `42` | `169,764` | `37.5 MiB` | `1,589 MiB` (`0.40`) | `12,013` (`12,388`) | `41.2 / 60.2 µs` | `3.5 ms` | — |
| `5,000` | `27` | `135,729` | `35.6 MiB` | `1,975 MiB` (`0.40`) | `15,013` (`15,388`) | `41.2 / 45.8 µs` | `3.4 ms` | **`1,560 Mbps`** |
| **`8,000`** | **`42`** | **`337,764`** | **`68.4 MiB`** | **`3,233 MiB` (`0.40`)** | **`24,013` (`24,388`)** | **`42.1 / 79.8 µs`** | **`3.7 ms`** | **`1,546 Mbps`** |

### GCP `c3-standard-8` (`10 → 1,000` Machines, `--core 0 --spin 500us`)
| Machines (`M`) | Switches (`S`) | Engine RSS | Total Sys RAM (`MiB/M`) | Open FDs (`NOFILE`) | Cross-Spine TCP RTT p50 / p99 | Fault RPC |
|---:|---:|---:|---:|---:|---:|---:|
| `10` | `4` | `5.6 MiB` | `1.9 MiB` (`0.19`) | `43` (`1,024`) | `36.5 / 100.6 µs` | `2.3 ms` |
| `100` | `6` | `5.8 MiB` | `22.2 MiB` (`0.22`) | `313` (`1,024`) | `36.5 / 48.9 µs` | `2.1 ms` |
| `250` | `12` | `6.7 MiB` | `59.7 MiB` (`0.24`) | `763` (`1,138`) | `36.3 / 80.9 µs` | `2.2 ms` |
| `500` | `12` | `8.0 MiB` | `165.0 MiB` (`0.33`) | `1,513` (`1,888`) | `36.2 / 43.8 µs` | `2.4 ms` |
| **`1,000`** | **`22`** | **`11.5 MiB`** | **`365.1 MiB` (`0.37`)** | **`3,013` (`3,388`)** | **`36.3 / 42.2 µs`** | **`2.2 ms`** |

---

## 5. Real Unmodified Linux Applications (GCP `c3-standard-8`)

Hybrid topology: 2-spine / 2-leaf DC (`1 Gbps`, `100 µs`/hop = `0.4 ms` RTT, `256 KB` buffer, `ecn_k = 32 KB`) linked to an `internet` switch and `office` client over a `100 Mbps`, `25 ms` one-way (`50 ms` RTT), `512 KB` buffer WAN link.

- **`iperf3` congestion control & active ECN:**
  - DC `1 Gbps` (`0.4 ms` RTT), CUBIC: **`940.5 Mbps`** (`33` retransmits, `33` queue drops)
  - DC `1 Gbps` (`0.4 ms` RTT), BBR: **`939.5 Mbps`**
  - DC `1 Gbps` (`0.4 ms` RTT), **DCTCP + `tcp_ecn=1` (`-P 4`)**: **`843.2 Mbps`**, **`0` retransmits**, **`0` queue drops**, **`28,866` ECN CE marks**
  - WAN `100 Mbps` (`50 ms` RTT): CUBIC **`85.6 Mbps`** · BBR **`85.2 Mbps`**
- **`nginx` + `curl` + `netsim pcap | tshark`:**
  - WAN HTTP `200 OK`: `ttfb = 101.9 ms` (exact `2 × 50 ms` TCP SYN + HTTP GET), 1 MB payload `2.50 MB/s`
  - `tshark` decoded `GET /index.html` and `GET /payload.bin` live from `netsim pcap`
  - Survived live `fault down dc.leaf-2 dc.spine-1` via ECMP failover
  - Timed out (`curl` exit `28`) under `fault pause` and recovered immediately on `fault resume`
- **`redis-server` + `redis-benchmark` (`-c 10`):**
  - DC (`0.4 ms` RTT): **`11,152.4 req/s`** (`avg = 0.88 ms`, `p50 = 0.88 ms`, `p99 = 0.91 ms`)
  - WAN (`50 ms` RTT): **`190.7 req/s`** (`avg = 50.74 ms`, `p50 = 50.75 ms`, `p99 = 50.82 ms`)
  - DC + `2%` packet loss: **`896.9 req/s`** (`p50 = 0.88 ms`, **`p99 = 208.90 ms`** — exact Linux 200 ms TCP RTO spike)

---

## 6. v2 Fast Parallel `rtnetlink` Boot & Teardown (4-vCPU KVM VM, `f7d2d7a`)

Measured using `scripts/stress_bench.sh` after Milestone 7 replaced sequential `ip` subprocesses with pure-Rust parallel `rtnetlink`:

| Topology Size | Boot Time | Teardown Time | Engine RSS | RSS / Machine | 4-Hop Ping RTT | Fault RPC |
|---|---:|---:|---:|---:|---:|---:|
| `M = 10` (`S=6`) | `155 ms` | `64 ms` | `7.2 MiB` | `737 KiB` | `0.75 ms` | `11.0 ms` |
| `M = 50` (`S=4`) | `255 ms` | `165 ms` | `7.1 MiB` | `145 KiB` | `0.85 ms` | `10.5 ms` |
| `M = 100` (`S=4`) | `408 ms` | `266 ms` | `7.3 MiB` | `74 KiB` | `1.08 ms` | `7.6 ms` |
| `M = 250` (`S=8`) | **`611 ms`** *(6.3× vs v1)* | **`568 ms`** *(15.9× vs v1)* | `8.4 MiB` | `34 KiB` | `1.78 ms` | `8.5 ms` |
| `M = 500` (`S=12`) | **`1,325 ms`** | **`971 ms`** | `10.1 MiB` | `20.6 KiB` | `3.18 ms` | `9.7 ms` |

---

## 7. How to Reproduce on Your Machine

### Quick sanity + 2-machine benchmark
```bash
./scripts/install.sh
netsim doctor --fix --yes --bench
```

### Sub-millisecond RTT floor & delay fidelity
```bash
netsim up --sim lat --no-gui --core 0 --spin 500us --bw 0 --delay 0ms &
netsim exec --sim lat a -- ping -c 20 -i 0.05 b
# Repeat with --delay 50us, 250us, 500us, 1ms, 5ms, 25ms
```

### Single-core peak TCP throughput (`MTU 9000`)
```bash
netsim up --sim tp --no-gui --core 0 --spin 100us --bw 0 --delay 0ms --mtu 9000 --link-mtu 9000 &
netsim exec --sim tp b -- loadgen server 10.0.0.2:5201 &
netsim exec --sim tp a -- loadgen client 10.0.0.2:5201 3 1
```

### Automated Clos scale sweep
```bash
./scripts/stress_bench.sh --sizes "10,50,100,250,500" --duration 2
```

### Scaling to 5,000–8,000 machines on a 64 GiB Linux host
Raise `[limits]` in your topology TOML (`netsim` automatically raises soft `RLIMIT_NOFILE` up to the host hard limit — check `ulimit -Hn`, typically `1048576` on modern Debian/Ubuntu):
```toml
name = "scale-8k"
seed = 1
core = 0
spin = "100us"
infra = "100.64.0.0/10"

[limits]
max_nodes = 8200
max_switches = 64
max_links = 16500
max_route_entries = 350000
max_inflight_bytes = "256MB"
max_inflight_pkts = 262144

[profile.fab]
bandwidth = "0"
latency = "0ms"

[[spine_leaf]]
name = "dc"
spines = 2
leaves = 40
hosts_per_leaf = 200
subnet = "10.0.0.0/8"
uplink = "fab"
downlink = "fab"
```
