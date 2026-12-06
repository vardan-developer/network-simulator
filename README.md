<p align="center">
  <img src="assets/icon.svg" width="64" height="64" alt="netsim icon">
</p>

# netsim

**Rootless Linux network simulator in Rust.** Run real, unmodified Linux binaries (`curl`, `nginx`, `redis`, `iperf3`, `iptables`, `tshark`, your own services) inside isolated kernel namespaces connected by a deterministic L3 Clos/WAN simulation engine — no `sudo`, no Docker, no VMs.

Programs use the real Linux TCP/UDP/ICMP stack; only the wires, switches, queues, and faults are simulated.

---

## Highlights

- **Rootless & leak-free:** Runs as an ordinary user via `CLONE_NEWUSER` + `CLONE_NEWNET` + `CLONE_NEWUTS` + `CLONE_NEWNS` and systemd-delegated cgroup v2 (`cgroup.kill` teardown guarantees zero stray processes, namespaces, or files).
- **Fast at scale:** Pure-Rust rtnetlink + parallel machine setup & teardown — boots **250 machines in ~611 ms** and **500 machines in ~1.3 s** (~10 MiB engine RSS, ~20 KiB/machine). Tested up to **4,000+ machines** on a 16-vCPU Linux VM.
- **Faithful port & link model:** Per-direction bandwidth, Ethernet/raw framing, explicit byte backlogs, tail-drop buffers, ECN CE marking, Bernoulli & Gilbert–Elliott burst loss, correlated jitter (`exp`, `pareto`, `uniform`), packet corruption, duplication, reordering, MTU & RFC 1812 ICMP fragmentation-needed / TTL-exceeded.
- **Multi-NIC machines & Linux routers:** Attach multiple TUN interfaces (`[[node.nic]]`), enable `ip_forward = true`, configure explicit Linux routes (`[[node.route]]`), and run real `iptables`/`nftables` firewalls inside simulated machines.
- **Container-grade isolation & resource faults:** Opt-in per-machine per-epoch private `/tmp` & `/var/run`, optional multi-UID `subuid` (`newuidmap`/`newgidmap`), cgroup v2 `cpu`/`memory`/`pids` caps, and live `fault pause`, `crash`, `restart`, `cpu`, `memory`, `partition`, `isolate`, and timed TOML chaos scenarios.
- **Built-in rootless NAT gateway:** `kind = "gateway"` gives simulated machines optional outbound internet/DNS access with zero extra crates and an SSRF/RFC1918/IMDS/host-IP blocklist by default.
- **Declarative `[[service]]` runner:** Declare services directly in topology TOML with `workdir`, `env`, `start_after`, `ready_tcp`, `restart` policies, automatic crash/restart revival, `netsim services`, and `netsim logs`.
- **Observability built in:** Live `netsim stats --watch`, raw-IP `netsim pcap` (`| wireshark -k -i -`), Prometheus `GET /metrics` (on the GUI port or headless `--no-gui --metrics-port`), structured JSONL `--events-log` + `/api/events` SSE, and a zero-dependency embedded SVG GUI with pan/zoom and collapsible rack clustering for 500+ node fabrics.

---

## Benchmarks (Linux, Release Build)

Measured on a 4 vCPU / 8 GiB Linux VM (`kali`, cgroup v2 enabled) with `scripts/stress_bench.sh`:

| Topology Size | Boot Time | Teardown Time | Engine RSS | RSS / Machine | Ping RTT (4-hop) | Fault RPC |
|---|---:|---:|---:|---:|---:|---:|
| `M = 10` (`S=6`) | `155 ms` | `64 ms` | `7.2 MiB` | `737 KiB` | `0.75 ms` | `11.0 ms` |
| `M = 50` (`S=4`) | `255 ms` | `165 ms` | `7.1 MiB` | `145 KiB` | `0.85 ms` | `10.5 ms` |
| `M = 100` (`S=4`) | `408 ms` | `266 ms` | `7.3 MiB` | `74 KiB` | `1.08 ms` | `7.6 ms` |
| `M = 250` (`S=8`) | `611 ms` | `568 ms` | `8.4 MiB` | `34 KiB` | `1.78 ms` | `8.5 ms` |
| `M = 500` (`S=12`) | `1325 ms` | `971 ms` | `10.1 MiB` | `20.6 KiB` | `3.18 ms` | `9.7 ms` |

- **2-machine throughput (`mtu=9000`):** `1.99 Gbps` single-sim, `2.80 Gbps` across 2 parallel sims, `0` overload drops.
- **2-machine `doctor --bench`:** `53.7 ms` boot, `50.9 ms` teardown, `231 µs` p50 RTT floor.

---

## Requirements & Installation

- **Runtime:** Linux x86_64/arm64 with unprivileged user namespaces, `/dev/net/tun`, and (recommended) systemd user cgroup v2 delegation (`--no-cgroup` works as a fallback when cgroup delegation isn't available).
- **Development/tests:** Portable unit tests (`topo`, `route`, `port`, `packet`, `netlink`, `gateway`, `metrics`, `events`, `service`, `gui`) also compile and pass on macOS.

### Build & Install

```bash
git clone https://github.com/vardan-developer/network-simulator.git
cd network-simulator
./scripts/install.sh              # builds release `netsim` + `loadgen` into ~/.local/bin and runs `netsim doctor`
```

Or build directly with Cargo:

```bash
cargo build --release --bins
./target/release/netsim doctor --bench
```

---

## Quickstart

### 1. Instant 2-machine simulation (no TOML required)

```bash
# Terminal 1: boot two machines ("a" and "b") with a 100 Mbps, 20 ms link
netsim up --bw 100Mbps --delay 20ms

# Terminal 2: run real commands inside the simulated machines
netsim exec a -- ping -c 4 b
netsim exec a -- python3 -m http.server --bind 0.0.0.0 8080 &
netsim exec b -- curl -fsS http://a:8080/

# Inject live faults and inspect stats / packets
netsim fault loss a b 5% --duration 10s
netsim stats --watch
netsim pcap a b --count 20 | tcpdump -nn -r -
```

Open the printed GUI URL (default `http://127.0.0.1:7700`) in your browser — or forward over SSH: `ssh -L 7700:localhost:7700 <host>`.

### 2. Ready-to-run Example Topologies

| Example | What it demonstrates |
|---|---|
| [`examples/wan_two_node.toml`](examples/wan_two_node.toml) | Asymmetric WAN (20 Mbps up / 100 Mbps down), correlated jitter, packet loss |
| [`examples/router_firewall.toml`](examples/router_firewall.toml) | Multi-NIC Linux router (`fw:eth0`, `fw:eth1`, `ip_forward = true`) with real `iptables` forwarding |
| [`examples/microservices_nat.toml`](examples/microservices_nat.toml) | Private `/tmp`+`/var/run`, cgroup CPU/memory/PID limits, `[[service]]` + `ready_tcp`, built-in rootless NAT `gateway` |
| [`examples/spine_leaf_dc.toml`](examples/spine_leaf_dc.toml) | 32-host Clos spine-leaf datacenter (`2 spines × 4 leaves × 8 hosts`), 10 Gbps jumbo frames, ECN, ECMP failover |

```bash
netsim up examples/microservices_nat.toml --events-log /tmp/ms-events.jsonl
netsim services --sim ms-nat
netsim logs --sim ms-nat api --tail 20
netsim exec --sim ms-nat client -- curl -fsS http://api:8080/
```

---

## CLI Reference

Pass `--sim <name>` to target a specific simulation when multiple sims are running concurrently.

### Lifecycle & Execution
- `netsim up [topo.toml] [OPTIONS]` — Start a simulation in the foreground (`Ctrl-C` tears everything down cleanly).
  - Key flags: `--sim <name>`, `--core <cpu>`, `--spin <dur>`, `--seed <u64>`, `--no-cgroup`, `--gui-port <port>`, `--no-gui`, `--metrics-port <port>` (requires `--no-gui`), `--events-log <path>`.
  - Two-machine shorthand flags (without a TOML file): `--bw`, `--bw-b2a`, `--delay`, `--delay-b2a`, `--jitter`, `--jitter-dist`, `--jitter-corr`, `--loss`, `--ge-p-bad`/`--ge-p-good`/`--ge-loss-bad`/`--ge-loss-good`, `--buffer`, `--ecn-k`, `--framing`, `--mtu`, `--link-mtu`, `--blackhole`.
- `netsim exec [--sim <name>] [--workdir <path>] <machine> -- <cmd...>` — Run any command inside `<machine>`'s namespaces, cgroup, and private mounts.
- `netsim ls` — List active simulations, run IDs, GUI/metrics URLs.
- `netsim doctor [--bench] [--json] [--fix [--yes]]` — Check kernel/namespace/cgroup/FD/sysctl/tool readiness, estimate machine capacity, and optionally run an ephemeral RTT + TCP benchmark.

### Declarative Services & Logs
- `netsim services [--sim <name>] [--json]` — Show declared services, state (`starting`, `running`, `ready`, `unready`, `restarting`, `exited`, `failed`), PID, restarts, and log path.
- `netsim logs [--sim <name>] <service> [--tail <n>]` — Print the last `n` lines (default `100`, `--tail 0` streams the full file).

### Faults & Chaos Scenarios
- **Link faults** (accept `--dir both|a2b|b2a`, `--index <n>` for parallel links, `--duration <dur>`):
  - `netsim fault down <a> <b>` · `netsim fault flap <a> <b> --up <dur> --down <dur>`
  - `netsim fault loss <a> <b> <prob|pct>` (or `--ge-p-bad/--ge-p-good/--ge-loss-bad/--ge-loss-good`)
  - `netsim fault delay <a> <b> <dur>` · `netsim fault jitter <a> <b> <dur> [--dist exp|pareto|uniform] [--corr <rho>]`
  - `netsim fault throttle <a> <b> <rate>` · `netsim fault mtu <a> <b> <bytes>` · `netsim fault blackhole <a> <b>`
  - `netsim fault corrupt <a> <b> <prob|pct>` · `netsim fault duplicate <a> <b> <prob|pct>` · `netsim fault reorder <a> <b> <prob|pct> [--delay <dur>]`
- **Topology & machine faults:**
  - `netsim fault partition <group1> <group2> [...] [--duration <dur>]` (comma-separated machine lists)
  - `netsim fault isolate <machine> [--duration <dur>]`
  - `netsim fault pause <machine> [--duration <dur>]` · `netsim fault resume <machine>`
  - `netsim fault crash <machine> [--duration <dur>]` · `netsim fault restart <machine>`
  - `netsim fault cpu <machine> <quota> [--duration <dur>]` (e.g. `50%`, `0.5`, `200%`)
  - `netsim fault memory <machine> <size> [--duration <dur>]` (e.g. `64MB`, `128MiB`)
- **Manage faults & scenarios:**
  - `netsim fault ls` · `netsim fault clear [id]`
  - `netsim scenario run <chaos.toml>` · `netsim scenario clear`

### Observability
- `netsim stats [--reset] [--watch [--interval <dur>] [--count <n>]]` — Dump JSON stats or stream a live terminal table.
- `netsim pcap <a> <b> [--index <n>] [--snaplen <bytes>] [--duration <dur>] [--count <n>]` — Stream raw-IP libpcap (`DLT_RAW`) to stdout (`| wireshark -k -i -`).
- **HTTP Endpoints (read-only, bound to `127.0.0.1`):**
  - `GET /` — Embedded SVG/JS GUI (pan/zoom, search, collapsible rack clusters, Services & Live Events).
  - `GET /api/topology` — Topology JSON (nodes, NICs, `machine_index`, links, services).
  - `GET /api/stats` — 4 Hz SSE metrics stream.
  - `GET /api/events` — Real-time SSE structured event stream (with replay ring buffer & `Last-Event-ID`).
  - `GET /metrics` — Prometheus text exposition format `0.0.4` (also available standalone via `--no-gui --metrics-port <port>`).

---

## Topology TOML Reference

```toml
name = "prod-lab"
seed = 42
core = 0                         # optional engine CPU pin
spin = "20us"                    # optional busy-wait before timerfd sleep (<= 500us)
infra = "100.64.0.0/16"          # switch infrastructure IPs (for traceroute / ICMP)
dns = "dns-srv"                  # optional: point /etc/resolv.conf at this machine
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
max_sse_clients = 16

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
ip_forward = true                # turns this machine into a real Linux router/firewall
private_dirs = true              # overrides top-level private_dirs
cpu = "100%"                     # cgroup v2 cpu.max quota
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
  gw = "10.2.0.254"              # optional
  onlink = true                  # optional RTNH_F_ONLINK

[[node]]
name = "nat"
kind = "gateway"                 # built-in rootless host/NAT gateway
allow_internet = true            # allow public IPv4 destinations (RFC1918/IMDS/host blocked)
allow_host = false               # opt-in to allow host loopback/LAN destinations
dns = "8.8.8.8"                  # optional upstream resolver override
max_flows = 512

[[link]]
between = ["fw:eth0", "dc1.spine-1"]   # `node:nic` syntax targets a specific NIC
profile = "dc"
cost = 1                               # Dijkstra link cost (> 0)
a_to_b = { bandwidth = "1Gbps", latency = "5ms" }   # directional overrides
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
ready_tcp = 8080                 # machine-level /proc/<pid>/net/tcp[6] LISTEN probe
ready_timeout = "10s"
```

### Scenario TOML Format (`netsim scenario run chaos.toml`)

```toml
[[event]]
at = "2s"
action = "down"
target = ["dc1.spine-1", "dc1.leaf-1"]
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

---

## Operational Notes & Scope

- **Multi-UID daemons (`subuid`):** By default, a rootless user namespace maps only UID `0 -> your_uid`. Daemons that drop privileges via `setuid()` (e.g. `nginx` switching to `www-data`, `postgres`, `redis`) require multiple UIDs — set `subuid = "auto"` or `"require"` on hosts with `uidmap` (`newuidmap`/`newgidmap`) and `/etc/subuid` + `/etc/subgid` configured.
- **Cgroup v2 vs `--no-cgroup`:** Under standard systemd user cgroup delegation, `netsim` uses `cgroup.kill` to guarantee zero stray processes. Under `--no-cgroup` (common in Docker/CI/WSL2 containers), `[[service]]` enforces strict zero-stray containment using a **per-service PID namespace (`CLONE_NEWPID`)** with a tiny PID 1 init shim, private `/proc` mount, and an exclusive supervisor control socket — when the main service exits, on `Ctrl-C`, or even if `netsim up` is `kill -9`'d, PID 1 exits and the Linux kernel atomically `SIGKILL`s every remaining descendant (including `setsid()` double-forking daemons). If a locked-down container blocks `CLONE_NEWPID` or procfs mount, launch fails cleanly before executing user code.
- **Long soak runs:** Service logs (`run_dir/services/<name>.log`, removed on teardown) and `--events-log` append without internal rotation.
- **Intentional non-goals:** IPv4 L3 only (no IPv6, L2/ARP/VLANs, or BGP/OSPF), read-only HTTP server, Linux runtime only.

See [ARCHITECTURE.md](ARCHITECTURE.md) for full internals, syscall ordering, packet/queue math, and module layout.

---

## License

[MIT](LICENSE)
