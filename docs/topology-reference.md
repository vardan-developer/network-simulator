# Topology Reference (TOML)

A `netsim` topology file is a single TOML document validated eagerly before any namespaces are created. Unknown fields are rejected with exact `file:line` error messages.

---

## 1. Units & Value Syntax

| Type | Accepted formats | Examples |
|---|---|---|
| **Duration** | `ns`, `us`/`µs`, `ms`, `s`, `m`, `h` (or bare `0`) | `"50us"`, `"25ms"`, `"1.5s"`, `"5m"`, `"0"` |
| **Bandwidth / Rate** | `bps`, `Kbps`, `Mbps`, `Gbps`, `Tbps` (decimal SI, max `1 Tbps`); `0` = unlimited | `"100Mbps"`, `"10Gbps"`, `"0"` |
| **Size / Buffer / Memory** | `B`, `KB`/`KiB`, `MB`/`MiB`, `GB`/`GiB` | `"256KB"`, `"64MiB"`, `"1MB"` |
| **Probability** | Float in `[0, 1]` or percentage `0%..100%` | `"0.02"`, `"2%"`, `0.005` |
| **CPU quota** | Percentage or cores (`1%..102400%` / `0.01..1024.0`, 100 ms period) | `"50%"`, `"200%"`, `0.5`, `2.0` |

---

## 2. Top-Level Settings

```toml
name = "prod-lab"                # simulation name (default: filename stem)
seed = 42                        # deterministic PRNG seed (default: 0)
core = 0                         # optional engine CPU core pin
spin = "20us"                    # optional busy-wait before timerfd sleep (max 500us)
infra = "100.64.0.0/16"          # switch/gateway infra CIDR (default: 100.64.0.0/16)
dns = "dns-srv"                  # optional machine name written to /etc/resolv.conf
reconverge = "50ms"              # route recompute delay after link up/down (default: 50ms)
gui_port = 7700                  # optional explicit GUI port (overridden by --gui-port / --no-gui)
events_log = "/tmp/events.jsonl" # optional JSONL event log (overridden by --events-log)
ips = "sequential"               # default IP allocation mode: "sequential" | "random"
private_dirs = true              # default per-machine private /tmp & /var/run (default: false)
subuid = "off"                   # "off" | "auto" | "require" (or false/true)
```

- **`subuid`:** `"off"` (or `false`, default) maps only your own UID/GID as `0`. `"auto"` uses `newuidmap`/`newgidmap` when available and falls back to single-UID otherwise. `"require"` (or `true`) fails fast if `uidmap` or `/etc/subuid`+`/etc/subgid` is unavailable.
- **`dns`:** If set to a machine name, every machine's `/etc/resolv.conf` points to that machine's IP. If omitted and a `kind = "gateway"` node exists, `/etc/resolv.conf` automatically points to the gateway's DNS responder.

---

## 3. `[limits]` — Capacity & Safety Ceilings

Override defaults when building very large topologies (e.g. `5,000–8,000+` machines):

| Key | Default | Hard Maximum | Meaning |
|---|---:|---:|---|
| `max_nodes` | `4,096` | `100,000` | Total machines + switches + gateways |
| `max_switches` | `512` | `65,535` | Total L3 switches |
| `max_links` | `16,384` | `500,000` | Total links |
| `max_route_entries` | `262,144` | `10,000,000` | Total routing table entries (`|transit| × |destinations|`) |
| `max_inflight_bytes` | `"64MiB"` | `"64GiB"` | Max packet payload bytes buffered in the event heap |
| `max_inflight_pkts` | `65,536` | `10,000,000` | Max in-flight packets in the event heap |
| `max_active_faults` | `4,096` | `65,536` | Max concurrent live faults |
| `max_pcap_taps` | `16` | `256` | Max concurrent `netsim pcap` streams |
| `max_clients` | `64` | `4,096` | Max concurrent `control.sock` clients |
| `max_http_conns` | `64` | `4,096` | Max concurrent HTTP connections |
| `max_sse_clients` | `32` | `4,096` | Max concurrent `/api/stats` + `/api/events` SSE subscribers |

> `netsim` automatically raises its soft `RLIMIT_NOFILE` up to the host hard limit (`rlim_max`) to fit `compute_needed_fds()` (~`3 × machines + 388` FDs).

---

## 4. `[profile.<name>]` — Reusable Link Physics

Every link inherits defaults (`bandwidth = "1Gbps"`, `latency = "0ms"`, `mtu = 1500`, `buffer = "512KB"`, `framing = "ethernet"`, `cost = 1`), then overlays its `profile`, then link-level overrides, then directional `a_to_b` / `b_to_a` overrides.

```toml
[profile.wan]
bandwidth = "100Mbps"    # "0" for unlimited
latency = "25ms"         # one-way propagation delay
jitter = "4ms"           # mean one-way jitter (default: "0ms")
jitter_dist = "exp"      # "exp" | "pareto" | "uniform" (default: "exp")
jitter_corr = 0.4        # lag-1 autocorrelation in (-1.0, 1.0) (default: 0.0)
loss = "0.1%"            # Bernoulli drop probability
# OR Gilbert-Elliott burst loss (mutually exclusive with `loss` in the same layer):
# p_bad = 0.01           # transition Good -> Bad per packet
# p_good = 0.15          # transition Bad -> Good per packet
# loss_bad = 0.50        # drop probability in Bad state
# loss_good = 0.0        # drop probability in Good state (default: 0.0)
mtu = 1500               # link MTU in bytes (68..=65535)
buffer = "512KB"         # tail-drop queue byte capacity
ecn_k = "64KB"           # ECN CE marking threshold (or `false` to disable)
framing = "ethernet"     # "ethernet" (+38B, min 84B) | "none" (raw IP length)
blackhole = false        # true = silently drop oversized DF packets (no ICMP frag-needed)
cost = 1                 # positive Dijkstra link weight (default: 1)
```

> Unused `[profile.<name>]` definitions fail validation so typos are caught early.

---

## 5. `[[spine_leaf]]` — Clos Datacenter Generator

Expands a full-bisection L3 spine-leaf fabric into switches, machines, and links automatically:

```toml
[[spine_leaf]]
name = "dc"              # prefix for generated names
spines = 2               # generates dc.spine-1 .. dc.spine-2
leaves = 4               # generates dc.leaf-1 .. dc.leaf-4
hosts_per_leaf = 8       # generates dc.leaf-L.host-1 .. dc.leaf-L.host-8
subnet = "10.20.0.0/16"  # host IP pool
ips = "sequential"       # optional override: "sequential" | "random"
uplink = "fabric"        # profile for spine <-> leaf links (optional)
downlink = "fabric"      # profile for leaf <-> host links (optional)
fwd_delay = "2us"        # optional per-switch forwarding delay
```

You can wire additional `[[node]]` entries (such as a WAN switch, `fw` router, or `gateway`) directly to `dc.spine-1`, `dc.spine-2`, or any leaf using `[[link]]`.

---

## 6. `[[node]]` — Machines, Switches & Gateways

### 6a. Standard Machine (`kind = "machine"`, default)
```toml
[[node]]
name = "api"
kind = "machine"         # optional; defaults to "machine"
ip = "10.10.0.10/24"     # or `ips = ["10.10.0.10/24", ...]` or `subnet = "10.10.0.0/24"`
mtu = 1500               # TUN MTU (default: 1500)
private_dirs = true      # per-epoch private /tmp & /var/run (overrides top-level)
cpu = "100%"             # cgroup v2 cpu.max
memory = "256MB"         # cgroup v2 memory.max (min 4 MiB)
pids = 64                # cgroup v2 pids.max
```

### 6b. Multi-NIC Machine & Linux Router (`ip_forward = true`)
Attach up to `64` real TUN interfaces to a machine with `[[node.nic]]`, enable kernel forwarding with `ip_forward = true`, and add custom routes with `[[node.route]]`:

```toml
[[node]]
name = "fw"
kind = "machine"
ip_forward = true        # enables net.ipv4.ip_forward=1 and makes `fw` a transit router

  [[node.nic]]
  name = "eth0"
  ip = "10.1.0.1/24"
  mtu = 1500
  default_route = false  # optional: control which NIC installs the default route

  [[node.nic]]
  name = "eth1"
  ip = "10.2.0.1/24"
  mtu = 1500

  [[node.route]]
  dst = "10.99.0.0/16"
  dev = "eth1"           # optional when unambiguous
  gw = "10.2.0.254"      # optional next-hop IPv4
  onlink = true          # sets RTNH_F_ONLINK (default: false)
```

Reference specific NICs in `[[link]]` using `"fw:eth0"` and `"fw:eth1"`. In `/etc/hosts`, multi-NIC machines register both `fw` and per-NIC aliases (`fw.eth0`, `fw.eth1`).

- **Non-forwarding multi-NIC hosts (`ip_forward = false`)** enforce strict per-NIC delivery: packets destined to an IP owned by `eth1` arriving on `eth0` are rejected rather than silently misdelivered.
- **Forwarding routers (`ip_forward = true`)** participate in `netsim`'s transit Dijkstra graph so traffic automatically routes through them (and through their real kernel `iptables`/`nftables` rules).

### 6c. L3 Switch (`kind = "switch"`)
```toml
[[node]]
name = "core-sw"
kind = "switch"
fwd_delay = "5us"        # optional per-hop forwarding delay added before queue clamp
```
Switches exist purely inside the Rust engine, decrement IPv4 TTL, emit RFC 1812 ICMP errors, run ECMP over equal-cost paths, and receive an IP from `infra` so `traceroute` displays them.

### 6d. Rootless NAT / Host Gateway (`kind = "gateway"`)
```toml
[[node]]
name = "nat"
kind = "gateway"
allow_internet = true    # default: true (public IPv4 allowed)
allow_host = false       # default: false (blocks host IPs, loopback, RFC1918, CGNAT, IMDS 169.254/16)
dns = "8.8.8.8"          # optional upstream DNS IPv4 override (default: host /etc/resolv.conf)
max_flows = 512          # max concurrent NAT flows per protocol (default: 1024)
```
When a gateway is connected to the topology, simulated machines automatically receive shortest-path default routes (`0.0.0.0/0`) toward live gateways with automatic failover across multiple gateways.

> **Security default:** With `allow_host = false`, simulated machines cannot reach host loopback (`127.0.0.0/8`), host interface IPs (`getifaddrs`), private LANs (`10/8`, `172.16/12`, `192.168/16`), CGNAT (`100.64/10`), or cloud metadata (`169.254.169.254`). Set `allow_host = true` only when you intentionally want simulated apps to reach a service running on your host (`host.netsim`).

---

## 7. `[[link]]` — Connecting Nodes

```toml
[[link]]
between = ["fw:eth0", "dc.spine-1"]   # ["a", "b"] or ["a:nic", "b:nic"]
profile = "wan"                        # optional [profile.<name>]
cost = 10                              # optional link-level override (both directions)
bandwidth = "500Mbps"                  # optional link-level override
a_to_b = { bandwidth = "100Mbps", latency = "30ms" }
b_to_a = { bandwidth = "500Mbps", loss = "0.2%" }
```

- Multiple `[[link]]` blocks between the same pair of switches/routers create **parallel ECMP links** (addressed in `netsim fault` / `netsim pcap` via `--index 0`, `--index 1`, ...).
- `a_to_b` and `b_to_a` accept any port physics key from `[profile.<name>]`, including asymmetric `cost`, `bandwidth`, `latency`, `loss`, `mtu`, `buffer`, `ecn_k`, and `blackhole`.

---

## 8. `[[service]]` — Declarative Supervised Processes

Declare long-running processes that boot automatically with the simulation (up to `256` services per sim):

```toml
[[service]]
name = "api"
machine = "dc.leaf-1.host-1"
cmd = ["python3", "-m", "http.server", "--bind", "0.0.0.0", "8080"]
env = { PORT = "8080", LOG_LEVEL = "info" }  # optional extra env vars (payload-only)
workdir = "/tmp"                             # optional (applied after private mounts)
restart = "always"                           # "never" (default) | "on-failure" | "always"
restart_delay = "500ms"                      # delay before restart (default: "500ms")
start_after = "0s"                           # initial startup delay (default: "0s")
ready_tcp = 8080                             # optional TCP listening port readiness probe
ready_timeout = "10s"                        # optional timeout for ready_tcp (default: "10s")
```

See [Services & Observability](services-and-observability.md) for lifecycle details, `netsim services`, `netsim logs`, and crash/restart recovery behavior.

---

## 9. `[[share]]`, `[[node.mount]]`, & `[[spine_leaf.mount]]` — Shared Network Storage

Export a directory from a simulated storage machine over TCP and mount it rootlessly via FUSE inside client machines so real file I/O traverses `netsim`'s simulated links and faults (up to `64` shares per sim, `16` mounts per machine):

```toml
[[share]]
name = "cluster-data"
server = "storage"               # must be a kind = "machine" node
source = "/path/to/host/dir"     # optional; omit for ephemeral per-run dir
port = 20490                     # optional; auto-allocated from 20490+
read_only = false                # optional; enforces EROFS for all clients

[[node]]
name = "worker-1"
kind = "machine"
ip = "10.20.0.11/24"
  [[node.mount]]
  share = "cluster-data"
  path = "/mnt/shared"           # canonical absolute path
  mode = "hard"                  # "hard" (default, retry) | "soft" (ETIMEDOUT)
  timeout = "5s"                 # per-attempt (hard) or total timeout (soft)
  cache = "none"                 # "none" (default, direct IO) | "metadata" (1s TTL)
  read_only = false              # optional per-mount read-only flag
```

You can also attach `[[spine_leaf.mount]]` inside a `[[spine_leaf]]` block to mount a share on every generated host. See [Shared Network FS](shared-storage.md) for full details, `flock` locking, fault testing recipes, and `/metrics`.

---

**Next:** [Faults & Chaos Scenarios →](faults-and-chaos.md)
