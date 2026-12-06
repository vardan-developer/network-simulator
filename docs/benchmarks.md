# Benchmarks & Scaling

Verified measurements for `ferro-netsim` (`netsim`) across three real Linux hosts — paired with exact probes, hardware/commit provenance, practical limits, and reproducible commands.

> **Interactive charts:** Explore these exact datasets with interactive bar charts on the **[Benchmarks Explorer](https://vardan-developer.github.io/network-simulator/benchmarks/)**.
>
> **Historical data vs your host:** Tables below record historical runs on the exact commits and hardware listed in Section 1. Run `netsim doctor --bench` to measure your own machine directly.

### Highlights at a Glance

| Dimension | Headline Measurement | Context |
|---|---|---|
| **Latency floor** | **`30.5 µs` p50** (`29.7 µs` min · `36.8 µs` p99) | Zero-delay TCP RTT on GCP `c3-standard-8` (`--spin 500us`) |
| **Delay accuracy** | **`+89.1 µs` (`0.18%`)** at `50 ms` target RTT | Internal engine delivery lateness stays `1.0 / 1.0 µs` (p50/p99) |
| **Peak TCP throughput** | **`12.11 Gbps`** (1 sim) · **`35.93 Gbps`** (4 sims) | MTU `9000`, zero GSO/GRO, `0` overload drops on 4-core C3 |
| **Single-host scale** | **`8,000` live machines** in `3.16 GiB` RAM | `0.40 MiB`/node, `42.1 µs` cross-spine RTT, `1,546 Mbps` `iperf3` |
| **Boot & teardown (v2)** | **`611 ms`** (`250` nodes) · **`1.33 s`** (`500` nodes) | `6.3×` faster boot & `15.9×` faster teardown via parallel `rtnetlink` |

---

## 1. Test Machines, Provenance & Practical Limits

All hosts ran release builds (`cargo build --release --bins`), cgroup v2 enabled, with `netsim doctor --fix --yes --bench` applied (`rmem_max`/`wmem_max = 16 MiB`, `tcp_bbr`, `tcp_dctcp`) and `0` stray processes after every run.

| Label | Provider / Instance | CPU | vCPU / RAM | OS, Kernel & Clock | Commit |
|---|---|---|---|---|---|
| **GCP C3** | Google Cloud `c3-standard-8` (`asia-south1-b`) | Intel Xeon Platinum 8481C @ 2.70 GHz | 8 vCPU (4 phys cores) / 32 GiB | Debian 12, `6.1.0-57-cloud-amd64`, `tsc` | `deacdf4` |
| **GCP N2** | Google Cloud `n2-custom-12-65536` (`asia-south1-a`) | Intel Xeon @ 2.80 GHz | 12 vCPU (6 phys cores) / 64 GiB | Debian 12, `6.1.0-57-cloud-amd64`, `tsc` | `deacdf4` |
| **4-vCPU VM** | KVM Linux VM | 4 vCPU | 4 vCPU / 8 GiB | Kali / Debian rolling, `7.1.5+kali-cloud-amd64`, `kvm-clock` | `f7d2d7a` |

*(Milestone 7 at `eb24a43` replaced sequential `ip` subprocess boot with parallel pure-Rust `rtnetlink`, accelerating boot **6.3×** and teardown **15.9×** on the 4-vCPU VM while keeping the single-threaded forwarding loop unchanged.)*

**Practical limits to keep in mind:**
- **Single-core packet loop:** One simulation uses one `epoll` forwarding thread for strict determinism (`~2.91 Gbps` at MTU `1500`, `~12.11 Gbps` at MTU `9000`); run multiple pinned simulations (`--core`) to scale across cores.
- **Hyperthread saturation:** Multi-sim aggregate throughput peaks on physical cores (`K=4` on 4-core C3, `K=8` on 6-core N2) and dips once hyperthreads saturate.
- **Per-node kernel memory:** Each simulated node owns a real Linux `netns` + TUN device (`~0.36–0.40 MiB` total system RAM and `3` engine FDs per node).

---

## 2. Latency Floor & Sub-Millisecond Delay Fidelity

**Takeaway:** A zero-delay link adds **`30.5 µs` median TCP RTT** (`--spin 500us`), and across targets from `100 µs` to `50 ms`, internal engine delivery lateness stays flat at **`1.0 µs` p50 / `1.0 µs` p99**.

- **Host & Setup:** GCP `c3-standard-8` (`deacdf4`) · 2 machines, `--core 0 --spin 500us --bw 0`, MTU `1500` · 200-sample TCP RTT probe (`__doctor-bench-worker rtt`)

Zero-delay baseline (`--delay 0ms`):
- `--spin 0`: `29.6 µs` min · `30.4 µs` p50 · `99.8 µs` p99 (`ping` avg `35 µs`)
- `--spin 100us`: `30.1 µs` min · `31.0 µs` p50 · `37.7 µs` p99 (`ping` avg `35 µs`)
- `--spin 500us`: **`29.7 µs` min · `30.5 µs` p50 · `36.8 µs` p99** (`tun_write` p50 `3.0 µs`, engine lateness `1.0 / 2.0 µs`)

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

## 3. Peak TCP Throughput & Multi-Simulator Scaling

**Takeaway:** Single-sim throughput reaches **`2.91 Gbps`** (MTU `1500`) and **`12.11 Gbps`** (MTU `9000`) with `0` overload drops; 4 independent pinned simulations aggregate **`35.93 Gbps`** on 4 physical Sapphire Rapids cores.

- **Host & Probe:** GCP `c3-standard-8` and `n2-custom-12-65536` (`deacdf4`) · Bundled `loadgen`, 3-second TCP streams, `--delay 0ms --bw 0 --spin 100us`, zero GSO/GRO, `0` overload drops

### Single Simulator (`c3-standard-8`)

| MTU | Flows | Throughput | `tun_write` p50 | Overload Drops |
|---:|---:|---:|---:|---:|
| `1500` | `1` | **`2.91 Gbps`** (`doctor --bench`: `2.98 Gbps`) | `2.0 µs` | `0` |
| `1500` | `4` | `2.82 Gbps` | `2.0 µs` | `0` |
| `9000` | `1` | **`11.38–12.11 Gbps`** | `3.0 µs` | `0` |
| `9000` | `4` | `9.51 Gbps` | `3.0 µs` | `0` |

### Multiple Independent Simulators (Pinned Distinct Cores, MTU `9000`, 1 Flow/Sim)

| Independent Simulators (`K`) | GCP `c3-standard-8` (4 phys / 8 vCPU) | GCP `n2-custom-12-65536` (6 phys / 12 vCPU) |
|---:|---:|---:|
| `K = 1` | `12.11 Gbps` | `6.72 Gbps` |
| `K = 2` | `19.91 Gbps` (`9.33–10.58 Gbps`/sim) | `14.88 Gbps` (`7.23–7.65 Gbps`/sim) |
| `K = 4` | **`35.93 Gbps`** (`8.72–9.16 Gbps`/sim) | `21.99 Gbps` (`5.07–5.89 Gbps`/sim) |
| `K = 8` | `30.87 Gbps` (HT saturated) | **`30.47 Gbps`** (`2.55–5.31 Gbps`/sim) |
| `K = 12` | — | `28.36 Gbps` (HT saturated) |

---

## 4. Large-Scale Clos Fabric Sweeps (`10 → 8,000` Simulated Machines)

**Takeaway:** Scaling `16×` from `500` to **`8,000` live machines** keeps cross-spine TCP RTT flat at **`41–42 µs` p50** and fault RPC under **`3.7 ms`**, at **`0.40 MiB` total system RAM per node**.

### GCP `n2-custom-12-65536` (`deacdf4`, 64 GiB RAM, 2-spine Clos, `--core 0 --spin 100us`)

- **Probe:** Cross-spine TCP RTT (20 samples) + live `fault down`/`clear` RPC round-trip + `iperf3` at `5,000` and `8,000` machines.

| Machines (`M`) | Switches (`S`) | Route Entries | Engine RSS | Total Sys RAM (`MiB/M`) | Open FDs (`NOFILE`) | Cross-Spine TCP RTT p50 / p99 | Fault RPC | Cross-Fabric `iperf3` |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `500` | `12` | `6,144` | `8.0 MiB` | `198 MiB` (`0.40`) | `1,513` (`1,888`) | `42.8 / 69.8 µs` | `3.2 ms` | — |
| `1,000` | `22` | `22,484` | `11.5 MiB` | `357 MiB` (`0.36`) | `3,013` (`3,388`) | `41.9 / 71.9 µs` | `3.3 ms` | — |
| `2,000` | `22` | `44,484` | `17.8 MiB` | `738 MiB` (`0.37`) | `6,013` (`6,388`) | `41.4 / 72.5 µs` | `2.9 ms` | — |
| `4,000` | `42` | `169,764` | `37.5 MiB` | `1,589 MiB` (`0.40`) | `12,013` (`12,388`) | `41.2 / 60.2 µs` | `3.5 ms` | — |
| `5,000` | `27` | `135,729` | `35.6 MiB` | `1,975 MiB` (`0.40`) | `15,013` (`15,388`) | `41.2 / 45.8 µs` | `3.4 ms` | **`1,560 Mbps`** |
| **`8,000`** | **`42`** | **`337,764`** | **`68.4 MiB`** | **`3,233 MiB` (`0.40`)** | **`24,013` (`24,388`)** | **`42.1 / 79.8 µs`** | **`3.7 ms`** | **`1,546 Mbps`** |

### Parallel `rtnetlink` Boot & Teardown (4-vCPU KVM VM, `f7d2d7a`)

- **Probe:** `scripts/stress_bench.sh` (`--sizes "10,50,100,250,500"`), 4-hop ICMP ping + `fault down`/`clear` RPC.

| Topology Size | Boot Time | Teardown Time | Engine RSS | RSS / Machine | 4-Hop Ping RTT | Fault RPC |
|---|---:|---:|---:|---:|---:|---:|
| `M = 10` (`S=6`) | `155 ms` | `64 ms` | `7.2 MiB` | `737 KiB` | `0.75 ms` | `11.0 ms` |
| `M = 50` (`S=4`) | `255 ms` | `165 ms` | `7.1 MiB` | `145 KiB` | `0.85 ms` | `10.5 ms` |
| `M = 100` (`S=4`) | `408 ms` | `266 ms` | `7.3 MiB` | `74 KiB` | `1.08 ms` | `7.6 ms` |
| `M = 250` (`S=8`) | **`611 ms`** *(6.3× vs v1)* | **`568 ms`** *(15.9× vs v1)* | `8.4 MiB` | `34 KiB` | `1.78 ms` | `8.5 ms` |
| `M = 500` (`S=12`) | **`1,325 ms`** | **`971 ms`** | `10.1 MiB` | `20.6 KiB` | `3.18 ms` | `9.7 ms` |

---

## 5. Real Unmodified Applications (`c3-standard-8`, `deacdf4`)

**Takeaway:** Unmodified `iperf3`, `nginx`, `curl`, and `redis-server` match textbook Linux TCP dynamics — including zero-drop DCTCP ECN marking, Little's Law WAN rates, and `200 ms` TCP RTO spikes under `2%` loss.

Hybrid topology: 2-spine / 2-leaf DC (`1 Gbps`, `100 µs`/hop = `0.4 ms` RTT, `256 KB` buffer, `ecn_k = 32 KB`) + WAN (`100 Mbps`, `25 ms` one-way / `50 ms` RTT, `512 KB` buffer).

- **`iperf3`:** DC CUBIC `940.5 Mbps` (`33` queue drops), DC BBR `939.5 Mbps`, DC **DCTCP + `tcp_ecn=1` (`-P 4`) `843.2 Mbps` with `0` retransmits, `0` queue drops, and `28,866` ECN CE marks**; WAN CUBIC `85.6 Mbps` / BBR `85.2 Mbps`.
- **`nginx` + `curl` + `netsim pcap | tshark`:** WAN HTTP `200 OK` TTFB `101.9 ms` (`2 × 50 ms` SYN + GET), survived live `fault down` via ECMP failover, timed out under `fault pause` and recovered on `fault resume`.
- **`redis-server` + `redis-benchmark -c 10`:** DC `11,152 req/s` (`p50 = 0.88 ms`), WAN `190.7 req/s` (`p50 = 50.75 ms`), DC + `2%` loss `896.9 req/s` (`p99 = 208.90 ms`, exact Linux 200 ms TCP RTO spike).

---

## 6. Reproduce on Your Host

### Built-in host micro-benchmark (recommended first check)

```bash
netsim doctor --bench
```

### Quick 2-second ICMP RTT smoke check

*(This 20-packet `ping` is a fast sanity check for your host's RTT floor — it does not reproduce the 200-sample TCP table above.)*

```bash
netsim up --sim lat --no-gui --core 0 --spin 500us --bw 0 --delay 0ms &
UP_PID=$!
sleep 0.5
netsim exec --sim lat a -- ping -c 20 -i 0.05 b
kill -INT "$UP_PID" && wait "$UP_PID"
```

### Single-core peak TCP throughput (`MTU 9000`)

```bash
netsim up --sim tp --no-gui --core 0 --spin 100us --bw 0 --delay 0ms --mtu 9000 --link-mtu 9000 &
UP_PID=$!
sleep 0.5
netsim exec --sim tp b -- loadgen server 10.0.0.2:5201 &
SRV_PID=$!
sleep 0.3
netsim exec --sim tp a -- loadgen client 10.0.0.2:5201 3 1
kill "$SRV_PID" 2>/dev/null || true
kill -INT "$UP_PID" && wait "$UP_PID"
```

### Full automated scale & throughput sweep

All milestone scripts (`scripts/m1_bench.sh`..`m6_bench.sh`) and `scripts/stress_bench.sh` share `scripts/lib_common.sh` for exact runtime-path resolution and owned-PID cleanup (never terminating unrelated user processes), and `stress_bench.sh` exits non-zero if any measurement fails:

```bash
./scripts/stress_bench.sh --sizes "10,50,100,250,500" --duration 2
```

### Example 8,000-machine Clos topology (64 GiB Linux host)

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
