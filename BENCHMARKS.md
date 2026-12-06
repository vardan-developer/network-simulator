# `ferro-netsim` Benchmark Report

Verified measurements for `ferro-netsim` (`netsim`) across three real Linux hosts — covering latency fidelity, single- and multi-simulator TCP throughput, Clos scaling up to `8,000` live machines, unmodified Linux applications, and parallel `rtnetlink` lifecycle speed.

> Prefer interactive charts? Open the **[Interactive Benchmarks Explorer](https://vardan-developer.github.io/network-simulator/benchmarks/)** on GitHub Pages.

### Highlights at a Glance

| Dimension | Headline Measurement | Context |
|---|---|---|
| **Latency floor** | **`30.5 µs` p50** (`29.7 µs` min · `36.8 µs` p99) | Zero-delay TCP RTT on GCP `c3-standard-8` (`--spin 500us`) |
| **Delay accuracy** | **`+89.1 µs` (`0.18%`)** at `50 ms` target RTT | Internal engine delivery lateness stays `1.0 / 1.0 µs` (p50/p99) |
| **Peak TCP throughput** | **`12.11 Gbps`** (1 sim) · **`35.93 Gbps`** (4 sims) | MTU `9000`, zero GSO/GRO, `0` overload drops on 4-core C3 |
| **Single-host scale** | **`8,000` live machines** in `3.16 GiB` RAM | `0.40 MiB`/node, `42.1 µs` cross-spine RTT, `1,546 Mbps` `iperf3` |
| **Boot & teardown (v2)** | **`611 ms`** (`250` nodes) · **`1.33 s`** (`500` nodes) | `6.3×` faster boot & `15.9×` faster teardown via parallel `rtnetlink` |

### Contents

- [Methodology, Provenance & Practical Limits](#methodology-provenance--practical-limits)
- [1. Latency Floor & Sub-Millisecond Delay Fidelity](#1-latency-floor--sub-millisecond-delay-fidelity)
- [2. Peak TCP Throughput & Multi-Simulator Scaling](#2-peak-tcp-throughput--multi-simulator-scaling)
- [3. Large-Scale Clos Fabric Sweep (500 to 8,000 Machines)](#3-large-scale-clos-fabric-sweep-500-to-8000-machines)
- [4. Real Unmodified Linux Applications](#4-real-unmodified-linux-applications)
- [5. Parallel `rtnetlink` Boot & Teardown (v2)](#5-parallel-rtnetlink-boot--teardown-v2)
- [Reproduce on Your Own Host](#reproduce-on-your-own-host)

---

## Methodology, Provenance & Practical Limits

### Test machines & commits

All runs used release builds (`cargo build --release --bins`), cgroup v2 enabled, `netsim doctor --fix --yes --bench` applied (`rmem_max`/`wmem_max = 16 MiB`, `tcp_bbr`, `tcp_dctcp`), and verified **0 stray processes** after teardown.

| Label | Provider / Instance | CPU | vCPU / RAM | OS, Kernel & Clock | Commit |
|---|---|---|---|---|---|
| **GCP C3** | `c3-standard-8` (`asia-south1-b`) | Intel Xeon Platinum 8481C @ 2.70 GHz | 8 vCPU (4 phys) / 32 GiB | Debian 12, `6.1.0-57-cloud-amd64`, `tsc` | `deacdf4` |
| **GCP N2** | `n2-custom-12-65536` (`asia-south1-a`) | Intel Xeon @ 2.80 GHz | 12 vCPU (6 phys) / 64 GiB | Debian 12, `6.1.0-57-cloud-amd64`, `tsc` | `deacdf4` |
| **4-vCPU VM** | KVM Linux VM | 4 vCPU | 4 vCPU / 8 GiB | Kali / Debian rolling, `7.1.5+kali-cloud-amd64`, `kvm-clock` | `f7d2d7a` |

*(Milestone 7 at `eb24a43` replaced sequential `ip` subprocess boot with pure-Rust parallel `rtnetlink`, accelerating boot `6.3×` and teardown `15.9×` on the 4-vCPU VM while leaving the single-threaded packet forwarding plane unchanged.)*

### Practical limits & caveats

1. **Single-core packet loop per simulation:** One simulation runs one single-threaded `epoll` loop for deterministic ordering. Peak single-sim throughput tops out around **`2.91 Gbps`** (MTU `1500`) and **`12.11 Gbps`** (MTU `9000`, zero GSO/GRO). To scale throughput across cores, run independent simulations pinned with `--core`.
2. **Hyperthread saturation:** Multi-simulator aggregate throughput scales cleanly across physical cores (`35.93 Gbps` at `K=4` on 4-core C3; `30.47 Gbps` at `K=8` on 6-core N2), then dips once hyperthreads saturate.
3. **Linear kernel memory & FD footprint:** Every simulated node owns a real Linux `netns` + TUN device (~`0.36–0.40 MiB` total system RAM and `3` engine FDs per node). Large fabrics (`5,000–8,000` nodes) require raising `[limits]` in TOML and sufficient host RAM/`RLIMIT_NOFILE`.
4. **Historical data vs your host:** Virtualized clocks, CPU speed, and kernel version shift absolute numbers — run `netsim doctor --bench` to measure your machine directly.

---

## 1. Latency Floor & Sub-Millisecond Delay Fidelity

**Takeaway:** A zero-delay link adds just **`30.5 µs` median TCP RTT** (`--spin 500us`), and across targets from `100 µs` to `50 ms`, internal timer lateness stays flat at **`1.0 µs` p50 / `1.0 µs` p99**.

- **Host:** GCP `c3-standard-8` (`deacdf4`) · 2 machines, `--core 0 --bw 0`, MTU `1500` · 200-sample TCP RTT probe

**Zero-delay floor by spin budget (`--delay 0ms`):**

| Engine Spin Budget | Min | p50 | p99 | `ping` Avg | Notes |
|---|---:|---:|---:|---:|---|
| `--spin 0` | `29.6 µs` | `30.4 µs` | `99.8 µs` | `35 µs` | Sleeps in `epoll_wait` immediately |
| `--spin 100us` | `30.1 µs` | `31.0 µs` | `37.7 µs` | `35 µs` | Cuts p99 tail `2.6×` |
| **`--spin 500us`** | **`29.7 µs`** | **`30.5 µs`** | **`36.8 µs`** | **`35 µs`** | `tun_write` p50 `3.0 µs`, lateness `1.0 / 2.0 µs` |

**Delay fidelity sweep (`--spin 500us`):**

| Target RTT (1-Way Link Delay) | Measured TCP p50 | Measured TCP p99 | Fixed Overhead | Engine Lateness (p50 / p99) |
|---|---:|---:|---:|---:|
| `100 µs` (`50 µs` 1-way) | `143.5 µs` | `155.2 µs` | `+43.5 µs` | `1.0 / 1.0 µs` |
| `200 µs` (`100 µs` 1-way) | `232.0 µs` | `305.6 µs` | `+32.0 µs` | `1.0 / 1.0 µs` |
| `500 µs` (`250 µs` 1-way) | `546.0 µs` | `551.9 µs` | `+46.0 µs` | `1.0 / 1.0 µs` |
| `1,000 µs` (`500 µs` 1-way) | `1,046.8 µs` | `1,064.3 µs` | `+46.8 µs` | `1.0 / 1.0 µs` |
| `2,000 µs` (`1 ms` 1-way) | `2,060.3 µs` | `2,095.3 µs` | `+60.3 µs` | `1.0 / 1.0 µs` |
| `10,000 µs` (`5 ms` 1-way) | `10,076.3 µs` | `10,088.8 µs` | `+76.3 µs` | `1.0 / 1.0 µs` |
| `50,000 µs` (`25 ms` 1-way) | `50,089.1 µs` | `50,109.9 µs` | `+89.1 µs` (`0.18%`) | `1.0 / 1.0 µs` |

---

## 2. Peak TCP Throughput & Multi-Simulator Scaling

**Takeaway:** A single pinned simulator reaches **`2.91 Gbps`** at MTU `1500` and **`12.11 Gbps`** at MTU `9000` with zero GSO/GRO and `0` overload drops; running 4 independent pinned simulations reaches **`35.93 Gbps`** aggregate on 4 physical Sapphire Rapids cores.

- **Probe:** Bundled `loadgen`, 3 s TCP streams, `--delay 0ms --bw 0 --spin 100us`, `0` overload drops

### Single simulator (`c3-standard-8`)

| MTU | Flows | Throughput | `tun_write` p50 | Overload Drops |
|---:|---:|---:|---:|---:|
| `1500` | `1` | **`2.91 Gbps`** (`doctor --bench`: `2.98 Gbps`) | `2.0 µs` | `0` |
| `1500` | `4` | `2.82 Gbps` | `2.0 µs` | `0` |
| `9000` | `1` | **`11.38–12.11 Gbps`** | `3.0 µs` | `0` |
| `9000` | `4` | `9.51 Gbps` | `3.0 µs` | `0` |

### Multiple independent simulators (distinct `--core`, MTU `9000`, 1 flow/sim)

| Simulators (`K`) | GCP `c3-standard-8` (4 phys / 8 vCPU) | GCP `n2-custom-12-65536` (6 phys / 12 vCPU) |
|---:|---:|---:|
| `K = 1` | `12.11 Gbps` | `6.72 Gbps` |
| `K = 2` | `19.91 Gbps` (`9.33–10.58 Gbps`/sim) | `14.88 Gbps` (`7.23–7.65 Gbps`/sim) |
| `K = 4` | **`35.93 Gbps`** (`8.72–9.16 Gbps`/sim) | `21.99 Gbps` (`5.07–5.89 Gbps`/sim) |
| `K = 8` | `30.87 Gbps` *(HT saturated)* | **`30.47 Gbps`** (`2.55–5.31 Gbps`/sim) |
| `K = 12` | — | `28.36 Gbps` *(HT saturated)* |

---

## 3. Large-Scale Clos Fabric Sweep (500 to 8,000 Machines)

**Takeaway:** Scaling `16×` from `500` to **`8,000` live machines** (`337,764` route entries) keeps cross-spine TCP RTT flat at **`41–42 µs` p50** and fault RPC under **`3.7 ms`**, using just **`0.40 MiB` total system RAM per machine**.

- **Host:** GCP `n2-custom-12-65536` (`deacdf4`, 64 GiB RAM, 2-spine Clos, `--core 0 --spin 100us`, `bw=0`, `delay=0ms`)

| Machines (`M`) | Switches (`S`) | Route Entries | Engine RSS | Total Sys RAM (`MiB/M`) | Open FDs (`NOFILE`) | Cross-Spine RTT p50 / p99 | Fault RPC | Cross-Fabric `iperf3` |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `500` | `12` | `6,144` | `8.0 MiB` | `198 MiB` (`0.40`) | `1,513` (`1,888`) | `42.8 / 69.8 µs` | `3.2 ms` | — |
| `1,000` | `22` | `22,484` | `11.5 MiB` | `357 MiB` (`0.36`) | `3,013` (`3,388`) | `41.9 / 71.9 µs` | `3.3 ms` | — |
| `2,000` | `22` | `44,484` | `17.8 MiB` | `738 MiB` (`0.37`) | `6,013` (`6,388`) | `41.4 / 72.5 µs` | `2.9 ms` | — |
| `4,000` | `42` | `169,764` | `37.5 MiB` | `1,589 MiB` (`0.40`) | `12,013` (`12,388`) | `41.2 / 60.2 µs` | `3.5 ms` | — |
| `5,000` | `27` | `135,729` | `35.6 MiB` | `1,975 MiB` (`0.40`) | `15,013` (`15,388`) | `41.2 / 45.8 µs` | `3.4 ms` | **`1,560 Mbps`** |
| **`8,000`** | **`42`** | **`337,764`** | **`68.4 MiB`** | **`3,233 MiB` (`0.40`)** | **`24,013` (`24,388`)** | **`42.1 / 79.8 µs`** | **`3.7 ms`** | **`1,546 Mbps`** |

On GCP `c3-standard-8` (`M = 1,000`, `S = 22`, `--spin 500us`), cross-spine TCP RTT measured **`36.3 µs` p50 / `42.2 µs` p99** with `11.5 MiB` engine RSS (`0.37 MiB/machine` total RAM) and `2.2 ms` fault RPC.

---

## 4. Real Unmodified Linux Applications

**Takeaway:** Stock `iperf3`, `nginx`, `curl`, and `redis-server` exhibit textbook Linux TCP behavior — including zero-drop DCTCP ECN marking, Little's Law WAN throughput, and exact `200 ms` TCP RTO spikes under `2%` packet loss.

- **Host:** GCP `c3-standard-8` (`deacdf4`) · Hybrid 2-spine / 2-leaf DC (`1 Gbps`, `0.4 ms` RTT, `256 KB` buffer, `ecn_k = 32 KB`) + WAN (`100 Mbps`, `50 ms` RTT, `512 KB` buffer)

| Workload | Result | Observed Network Behavior |
|---|---|---|
| **`iperf3` (DC `1 Gbps`)** | CUBIC **`940.5 Mbps`** · BBR **`939.5 Mbps`** | CUBIC `33` queue drops; BBR keeps backlog shallow |
| **`iperf3` (DC DCTCP + ECN, `-P 4`)** | **`843.2 Mbps`** | **`0` retransmits, `0` drops, `28,866` ECN CE marks** |
| **`iperf3` (WAN `100 Mbps`, `50 ms`)** | CUBIC **`85.6 Mbps`** · BBR **`85.2 Mbps`** | Accurate BDP-limited WAN pacing |
| **`nginx` + `curl` + `pcap \| tshark`** | HTTP `200 OK`, TTFB **`101.9 ms`** | Exact `2 × 50 ms` SYN + GET; survived `fault down` via ECMP, timed out on `fault pause`, recovered on `fault resume` |
| **`redis-benchmark -c 10` (DC / WAN / 2% loss)** | **`11,152`** / **`190.7`** / **`896.9 req/s`** | DC p50 `0.88 ms`; WAN p50 `50.75 ms` (Little's Law); 2% loss p99 **`208.90 ms`** (Linux 200 ms TCP RTO) |

---

## 5. Parallel `rtnetlink` Boot & Teardown (v2)

**Takeaway:** Pure-Rust parallel `rtnetlink` configuration boots **`250` machines in `611 ms`** (`6.3×` faster than v1) and **`500` machines in `1.33 s`**, with sub-second teardown and amortized engine RSS down to **`20.6 KiB`/node**.

- **Host:** 4-vCPU / 8 GiB KVM Linux VM (`f7d2d7a`) · Probe: `./scripts/stress_bench.sh --sizes "10,50,100,250,500"`

| Topology Size | Boot Time | Teardown Time | Engine RSS | RSS / Machine | 4-Hop Ping RTT | Fault RPC |
|---|---:|---:|---:|---:|---:|---:|
| `M = 10` (`S=6`) | `155 ms` | `64 ms` | `7.2 MiB` | `737 KiB` | `0.75 ms` | `11.0 ms` |
| `M = 50` (`S=4`) | `255 ms` | `165 ms` | `7.1 MiB` | `145 KiB` | `0.85 ms` | `10.5 ms` |
| `M = 100` (`S=4`) | `408 ms` | `266 ms` | `7.3 MiB` | `74 KiB` | `1.08 ms` | `7.6 ms` |
| `M = 250` (`S=8`) | **`611 ms`** *(6.3× vs v1)* | **`568 ms`** *(15.9× vs v1)* | `8.4 MiB` | `34 KiB` | `1.78 ms` | `8.5 ms` |
| `M = 500` (`S=12`) | **`1,325 ms`** | **`971 ms`** | `10.1 MiB` | `20.6 KiB` | `3.18 ms` | `9.7 ms` |

---

## Reproduce on Your Own Host

```bash
# 1. Built-in 2-machine latency & throughput micro-benchmark (recommended first check)
netsim doctor --bench

# 2. Optional host tuning (raises rmem_max/wmem_max to 16 MiB, loads tcp_bbr + tcp_dctcp)
netsim doctor --fix --yes --bench

# 3. Single-core peak TCP throughput (MTU 9000, zero GSO/GRO)
netsim up --sim tp --no-gui --core 0 --spin 100us --bw 0 --delay 0ms --mtu 9000 --link-mtu 9000 &
UP_PID=$!; sleep 0.5
netsim exec --sim tp b -- loadgen server 10.0.0.2:5201 &
SRV_PID=$!; sleep 0.3
netsim exec --sim tp a -- loadgen client 10.0.0.2:5201 3 1
kill "$SRV_PID" 2>/dev/null || true
kill -INT "$UP_PID" && wait "$UP_PID"

# 4. Automated Clos scale sweep (boot, teardown, RSS, RTT, fault RPC, hygiene)
./scripts/stress_bench.sh --sizes "10,50,100,250,500" --duration 2
```

For the complete 8,000-machine Clos TOML configuration, see [docs/benchmarks.md](docs/benchmarks.md).
