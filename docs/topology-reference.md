# Topology Reference

A topology file is a single TOML document validated completely before `netsim` creates any Linux namespace. If any field name, unit, subnet, or reference is invalid, startup fails immediately with the exact file and line number.

## Minimal Complete Example

```toml
name = "edge-lab"
seed = 42
reconverge = "50ms"

[profile.wan]
bandwidth = "100Mbps"
latency = "20ms"
jitter = "2ms"
jitter_dist = "exp"
jitter_corr = 0.25
loss = "0.1%"
buffer = "512KB"

[[node]]
name = "sw"
kind = "switch"

[[node]]
name = "app"
kind = "machine"
ip = "10.10.0.10/24"

[[node]]
name = "client"
kind = "machine"
ip = "10.10.0.20/24"

[[link]]
between = ["app", "sw"]
bandwidth = "1Gbps"
latency = "500us"

[[link]]
between = ["client", "sw"]
profile = "wan"
a_to_b = { bandwidth = "25Mbps" }
```

---

## Value Units & Validated Domains

Every unit parser enforces strict ranges across both TOML and CLI flags:

| Type | Accepted syntax | Examples | Notes / rejected values |
|---|---|---|---|
| **Duration** | `"0"` or `<int><unit>` where unit is `ns`, `us`, `ms`, `s` | `"0"`, `"500us"`, `"25ms"`, `"1500ms"`, `"10s"` | **Integer only.** Fractional values like `"1.5s"` are rejected — write `"1500ms"`. |
| **Rate** | `"0"` (unlimited) or `<float><unit>` (`bps`, `Kbps`, `Mbps`, `Gbps`, `Tbps`) | `"0"`, `"100Mbps"`, `"1.5Gbps"`, `"10Gbps"` | Max `1Tbps`; negative, `NaN`, or values rounding to `0 bps` are rejected. |
| **Size** | `<int><unit>` (`B`, `KB`, `MB`, `GB`, `KiB`, `MiB`, `GiB`) | `"64KB"`, `"256KB"`, `"64MiB"`, `"2GB"` | Must be `> 0`. Decimal suffixes are powers of 1000 (`KB = 1000`); binary suffixes are powers of 1024 (`KiB = 1024`). |
| **Probability** | `<float>` in `[0.0, 1.0]` or `<float>%` in `[0%, 100%]` | `"0.5%"`, `"0.005"`, `"2%"`, `"0"` | Values `< 0`, `> 1`, or non-finite are rejected. |
| **Correlation** | Finite float in `[0.0, 1.0)` | `0.0`, `0.4`, `0.95` | `1.0` and negative values are rejected. |
| **CPU quota** | `"unlimited"`, `"0"`, percentage (`"50%"`, `"200%"`), or cores (`"0.5"`, `"2"`) | `"50%"`, `"150%"`, `"0.25"` | Maps to cgroup v2 `cpu.max` (100 ms period). |
| **Memory limit** | `"unlimited"`, `"0"`, or size string (`B`..`GiB`) | `"128MB"`, `"256MiB"`, `"1GB"` | Maps to cgroup v2 `memory.max`. |

---

## Top-Level Fields

| Key | Type | Default | Description |
|---|---|---|---|
| `name` | string | `"default"` | Simulation name (alphanumeric, `-`, `_`; overridden by `netsim up --sim`). |
| `seed` | integer | `0` | Deterministic RNG seed for jitter, loss, corruption, ECMP tie-breaking, and random IP allocation. |
| `core` | integer | unset | Pin the packet engine thread to a single host CPU core ID. |
| `spin` | duration | `"0"` | Busy-wait window before `timerfd` sleep (max `"500us"`). Improves sub-millisecond p99 RTT. |
| `infra` | CIDR | `"100.64.0.0/16"` | Infrastructure subnet used to assign switch loopback IPs (visible in `traceroute` / ICMP errors). |
| `dns` | string | unset | Name of a `machine` node; points all machines' `/etc/resolv.conf` at that machine's primary IP. |
| `reconverge` | duration | `"50ms"` | Delay between a link/node topology change and L3 route table recomputation (set `"0"` for immediate recomputation). |
| `gui_port` | u16 | auto from `7700` | Explicit localhost HTTP port for the web GUI and `/metrics`. |
| `events_log` | path | unset | Append-only JSONL event log path (overridden by `--events-log`). |
| `ips` | `"sequential"` \| `"random"` | `"sequential"` | Auto-IP allocation mode for machines using `subnet`. |
| `private_dirs` | bool | `false` | Give every machine private per-epoch `/tmp` and `/var/run` mount namespaces. |
| `subuid` | `"off"` \| `"auto"` \| `"require"` | `"off"` | Multi-UID user-namespace mapping via `newuidmap`/`newgidmap`. |

---

## Resource Limits (`[limits]`)

Guards host memory, file descriptors, and packet-engine budgets. Overriding via CLI (`--max-inflight-bytes`) goes through the exact same `1..=68_719_476_736` validator as TOML.

```toml,fragment
[limits]
max_nodes = 4096           # max machines + switches + gateways
max_switches = 512         # max switches
max_links = 16384          # max links
max_route_entries = 262144 # max forwarding table entries
max_inflight_bytes = "64MB" # 1 byte .. 64 GiB (integer or size string)
max_inflight_pkts = 65536
max_active_faults = 4096
max_pcap_taps = 16
max_clients = 64           # concurrent Unix control-plane clients
max_http_conns = 64        # concurrent GUI/metrics HTTP connections
max_sse_clients = 32       # concurrent /api/stats + /api/events SSE streams
```

---

## Link Profiles (`[profile.<name>]`)

Reusable sets of link parameters referenced by `[[link]]` (`profile = "..."`) or `[[spine_leaf]]` (`uplink` / `downlink`).

- **Inheritance order:** built-in defaults → `[profile.<name>]` → `[[link]]` fields → `a_to_b` / `b_to_a` per-direction overrides.
- **Validation of unused profiles:** unused `[profile.*]` tables are allowed, **and they are still validated against built-in defaults at parse time** so typos or invalid fields (such as `ecn_k > buffer`) are caught immediately even before a link references the profile.

### Profile and Link Parameters

| Key | Type | Default | Description |
|---|---|---|---|
| `bandwidth` | rate | `"1Gbps"` | Wire serialization ceiling (`"0"` disables shaping for unlimited bandwidth). |
| `latency` | duration | `"0"` | One-way propagation delay. |
| `jitter` | duration | `"0"` | Mean one-way jitter added on top of `latency`. |
| `jitter_dist` | `"exp"` \| `"pareto"` \| `"uniform"` | `"exp"` | Jitter distribution family. |
| `jitter_corr` | float in `[0, 1)` | `0.0` | Lag-1 autocorrelation coefficient (Gaussian copula). |
| `buffer` | size | `"512KB"` | Per-direction tail-drop queue byte capacity (also capped at `65,536` queued packets per port). |
| `ecn_k` | size or `false` | disabled | Queue backlog byte threshold for ECN CE marking on ECT packets. |
| `mtu` | integer (`68..=65535`) | `1500` | Link MTU; oversized DF packets trigger ICMP Fragmentation Needed. |
| `framing` | `"ethernet"` \| `"none"` | `"ethernet"` | `"ethernet"` bills +38 B wire overhead (min 84 B); `"none"` bills raw IP length. |
| `loss` | probability | `0` | Independent Bernoulli packet drop probability. |
| `p_bad`, `p_good`, `loss_bad`, `loss_good` | probabilities | unset | 2-state Gilbert-Elliott bursty loss model (`p_bad`, `p_good`, and `loss_bad` required together; `loss_good` optional, default `0`; replaces Bernoulli `loss` when specified in an override layer). |
| `blackhole` | bool | `false` | PMTUD blackhole: silently drop oversized DF packets without generating ICMP Fragmentation Needed (to drop all traffic on a link, use `netsim fault down` or `loss = "100%"`). |
| `cost` | u32 (`>= 1`) | `1` | Dijkstra routing metric for this link (`[[link]]` only). |

---

## Nodes (`[[node]]`)

Each `[[node]]` requires `name` and `kind`:

### 1. Machine (`kind = "machine"`)

A real Linux network + UTS namespace with one or more TUN interfaces.

| Key | Type | Description |
|---|---|---|
| `ip` / `ips` / `subnet` | CIDR / list / CIDR | Single-NIC addressing (omit when defining explicit `[[node.nic]]` blocks). |
| `mtu` | u16 | Interface MTU for the default `tun0` NIC. |
| `ip_forward` | bool | Enable real Linux kernel IPv4 forwarding (`net.ipv4.ip_forward = 1`) for routers/firewalls. |
| `private_dirs` | bool | Per-machine override of top-level `private_dirs`. |
| `cpu`, `memory`, `pids` | quota / size / int | Per-machine cgroup v2 limits (incompatible with `--no-cgroup`). |
| `[[node.nic]]` | table list | Multi-NIC definitions: `name`, `ip` (or `ips`), optional `mtu`, `default_route` (bool). |
| `[[node.route]]` | table list | Custom static routes inside the machine namespace: `dst` (CIDR), `dev` (NIC name), optional `gw` (IP), `onlink` (bool). |
| `[[node.mount]]` | table list | Shared network filesystem mounts (see [Shared Network Storage](shared-storage.md)). |

### 2. Switch (`kind = "switch"`)

A simulated L3 forwarding switch/router managed inside the engine (zero extra namespaces or TUN FDs). Automatically receives an infra IP from `infra` for `traceroute` and ICMP TTL Exceeded / Host Unreachable replies. Switches add a configurable forwarding delay (`fwd_delay`, default `"1us"`).

### 3. Gateway (`kind = "gateway"`)

Built-in rootless outbound NAT + DNS proxy allowing simulated machines to reach external networks without host `iptables` or `root`.

| Key | Type | Default | Description |
|---|---|---|---|
| `allow_internet` | bool | `true` | Allow outbound public IPv4 destinations (RFC1918, link-local, IMDS `169.254.169.254`, host interface IPs, and host loopback remain blocked). |
| `allow_host` | bool | `false` | Opt-in to map traffic sent to the gateway's own IP onto host loopback (`127.0.0.1`); private LAN ranges remain blocked. |
| `dns` | IPv4 string | host `/etc/resolv.conf` | Upstream DNS resolver IPv4 address for proxied queries. |
| `max_flows` | usize | **`512`** | Maximum concurrent NAT TCP + UDP flows (range `1..=16384`). |

> **One-gateway limit & multi-path failover:** A topology may declare **at most one** `kind = "gateway"` node. To test gateway path failover, connect that single gateway node to two upstream switches (or two links with different `cost` values) — the router automatically installs weighted/ECMP default routes and fails over onto the surviving link when one path goes down.

---

## Links (`[[link]]`)

Connects any two node endpoints (`between = ["a", "b"]`, or `between = ["fw:eth0", "sw"]` for multi-NIC machines). Multiple `[[link]]` blocks between the same pair create parallel links (addressed in CLI commands via `--index 0`, `--index 1`, ...).

```toml,fragment
[[link]]
between = ["fw:eth0", "core"]
profile = "wan"
cost = 10
a_to_b = { bandwidth = "50Mbps", latency = "15ms" }
b_to_a = { loss = "0.5%" }
```

---

## Spine-Leaf Fabrics (`[[spine_leaf]]`)

Expands a declarative Clos datacenter fabric into `<name>.spine-1..S`, `<name>.leaf-1..L`, and `<name>.leaf-<l>.host-1..H` with full bipartite spine-leaf links and ECMP routing:

```toml
name = "clos-mini"
seed = 7

[profile.fab]
bandwidth = "10Gbps"
latency = "50us"
mtu = 9000
buffer = "1MB"
ecn_k = "100KB"

[[spine_leaf]]
name = "dc"
spines = 2
leaves = 2
hosts_per_leaf = 4
subnet = "10.20.0.0/16"
ips = "sequential"
uplink = "fab"
downlink = "fab"
```

Optional keys inside `[[spine_leaf]]`: `cpu`, `memory`, `pids`, `private_dirs`, `host_mtu`, and `[[spine_leaf.mount]]` (automatically mounts a `[[share]]` on every expanded host).
