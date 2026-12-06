# Faults & Chaos Scenarios

`netsim` lets you inject, stack, expire, and clear live network and machine faults at runtime without restarting the simulation — either interactively via `netsim fault` or reproducibly via timed `netsim scenario` TOML files.

Pass `--sim <name>` whenever multiple simulations are running.

---

## 1. Common Flags for Link Faults

All link faults take two endpoints (`<a> <b>`, where multi-NIC machines can be addressed as `machine:nic` or `machine` when unambiguous) plus:

| Flag | Default | Meaning |
|---|---|---|
| `--dir <both\|a2b\|b2a>` | `both` | Apply to both directions or only `a -> b` / `b -> a` (not used by `down` / `flap`, which always affect both directions) |
| `--index <n>` | `0` (when unique) | Disambiguate parallel ECMP links between `a` and `b` |
| `--duration <dur>` | persistent | Automatically expire and revert the fault after `<dur>` (e.g. `10s`, `500ms`) |

---

## 2. Live Link Faults

### Outages & Flapping
```bash
# Hard link cut (drops both directions, schedules route reconvergence after `reconverge`)
netsim fault down spine-1 leaf-1 --duration 15s

# Repeated link flapping (minimum up/down period: 100us)
netsim fault flap spine-1 leaf-1 --up 2s --down 1s --duration 30s
```

### Packet Loss (Bernoulli & Gilbert–Elliott Burst Loss)
```bash
# Independent Bernoulli packet loss (percent or 0..1 probability)
netsim fault loss a b 2% --dir a2b --duration 10s
netsim fault loss a b --p 0.05

# Gilbert–Elliott 2-state Markov burst loss
netsim fault loss a b --ge-p-bad 0.02 --ge-p-good 0.25 --ge-loss-bad 0.6 --ge-loss-good 0.0 --duration 20s
```

### Delay, Jitter & Bandwidth Throttling
```bash
# Add extra one-way propagation delay (stacks additively on top of base link latency)
netsim fault delay a b 40ms --dir a2b --duration 15s

# Add correlated jitter (`exp`, `pareto`, or `uniform`; lag-1 correlation rho in (-1, 1))
netsim fault jitter a b 8ms --dist pareto --corr 0.5 --duration 15s

# Override link bandwidth ceiling (takes minimum across active throttles & base rate)
netsim fault throttle a b 10Mbps --dir both --duration 20s
```

### MTU & Path-MTU Blackhole
```bash
# Lower wire MTU (emits RFC 1812 ICMP Fragmentation Needed for DF packets unless blackholed)
netsim fault mtu a b 1200 --duration 20s

# Silently drop oversized DF packets (simulates broken firewalls blocking ICMP Type 3 Code 4)
netsim fault blackhole a b --duration 20s
```

### Corruption, Duplication & Reordering
```bash
# Flip 1 random bit in the IPv4 payload (transport checksums will reject the packet)
netsim fault corrupt a b 0.5% --duration 10s

# Duplicate admitted packets (copies pass through the same queue/capacity checks)
netsim fault duplicate a b 1% --duration 10s

# Reorder packets by adding extra delay exempt from FIFO ordering (default extra delay: 10ms)
netsim fault reorder a b 5% --delay 15ms --duration 10s
```

---

## 3. Topology & Machine Faults

### Network Partitions & Machine Isolation
```bash
# Split-brain partition: drop all traffic between groups while keeping intra-group traffic alive
netsim fault partition "a,b" "c,d" --duration 30s
# Or explicitly with --group:
netsim fault partition --group a,b --group c,d --group e --duration 30s

# Isolate a single machine (takes its link(s) down without triggering switch reconvergence)
netsim fault isolate db-1 --duration 15s
```

### Freeze (`pause`/`resume`) & Power Loss (`crash`/`restart`)
Requires cgroup v2 delegation (enabled by default; unavailable under `--no-cgroup`):

```bash
# Freeze all processes in a machine's cgroup (simulates GC stop-the-world / VM stall)
netsim fault pause api --duration 5s
netsim fault resume api

# Sudden power loss: gates traffic, kills the machine's cgroup, tears down its netns/TUN,
# and bumps its epoch so pre-crash in-flight packets can never arrive after restart
netsim fault crash api
netsim fault restart api
# Or auto-restart after a fixed outage window:
netsim fault crash api --duration 5s
```

> When a machine with `private_dirs = true` crashes and restarts, it receives a **fresh empty `/tmp` and `/var/run`** for the new epoch. Any declared `[[service]]` on that machine automatically restarts according to its `restart` policy once the machine returns to `running`.

### Live CPU & Memory Resource Faults
Requires cgroup v2 `cpu` / `memory` delegation:

```bash
# Throttle CPU quota (e.g. "25%", "0.5", "200%")
netsim fault cpu api 25% --duration 20s

# Override cgroup memory.max (minimum 4 MiB)
netsim fault memory api 64MiB --duration 20s
```

---

## 4. Inspecting & Clearing Faults

```bash
netsim fault ls              # list active faults with numeric IDs, age, and remaining duration
netsim fault clear 3         # clear only fault #3
netsim fault clear           # clear ALL active faults (reverts link/cgroup overrides, unfreezes, restarts)
```

### How Multiple Overlapping Faults Compose
- **Delay & jitter:** additive across overlapping faults on the same port.
- **Throttle & MTU:** strictest (minimum) value wins while multiple faults are active.
- **Loss:** independent probabilities compose cleanly (`1 - Π(1 - p_i)`), including combining Bernoulli + Gilbert–Elliott.
- **CPU / memory overrides:** strictest (minimum) limit wins; clearing reverts back to the machine's TOML baseline (or `max`).
- Clearing one fault always recomputes the exact remaining active set with zero drift.

---

## 5. Timed Chaos Scenarios (`netsim scenario`)

Write reproducible multi-step fault timelines in TOML and trigger them against any running simulation:

```bash
netsim scenario run chaos.toml
netsim scenario clear          # cancel all pending future scenario events
```

### Example `chaos.toml`
```toml
name = "failover-and-recovery"

[[event]]
at = "2s"
action = "down"
between = ["dc.spine-1", "dc.leaf-1"]
duration = "8s"

[[event]]
at = "5s"
action = "loss"
between = ["dc.spine-2", "dc.leaf-1"]
dir = "both"
p = "2%"
duration = "5s"

[[event]]
at = "12s"
action = "partition"
groups = [["dc.leaf-1.host-1", "dc.leaf-1.host-2"], ["dc.leaf-2.host-1", "dc.leaf-2.host-2"]]
duration = "6s"

[[event]]
at = "20s"
action = "crash"
machine = "dc.leaf-1.host-1"

[[event]]
at = "24s"
action = "restart"
machine = "dc.leaf-1.host-1"

[[event]]
at = "30s"
action = "clear"
```

### Complete Scenario `[[event]]` Action Reference

Every `[[event]]` requires `at = "<dur>"` (offset from when `netsim scenario run` starts) and `action = "<name>"`. Up to `4,096` events per scenario file:

| `action` | Allowed fields (in addition to `at` and `action`) |
|---|---|
| `"down"` | `between` (or `a` + `b`), `index`, `duration` |
| `"flap"` | `between` (or `a` + `b`), `index`, `up`, `down`, `duration` |
| `"loss"` | `between` (or `a` + `b`), `index`, `dir`, `p` or `loss` (OR `p_bad`, `p_good`, `loss_bad`, `loss_good`), `duration` |
| `"corrupt"` | `between` (or `a` + `b`), `index`, `dir`, `p`, `duration` |
| `"duplicate"` | `between` (or `a` + `b`), `index`, `dir`, `p`, `duration` |
| `"reorder"` | `between` (or `a` + `b`), `index`, `dir`, `p`, `delay`, `duration` |
| `"delay"` | `between` (or `a` + `b`), `index`, `dir`, `delay`, `duration` |
| `"jitter"` | `between` (or `a` + `b`), `index`, `dir`, `jitter`, `dist`, `corr`, `duration` |
| `"throttle"` | `between` (or `a` + `b`), `index`, `dir`, `bw` (or `bandwidth`), `duration` |
| `"mtu"` | `between` (or `a` + `b`), `index`, `dir`, `mtu`, `duration` |
| `"blackhole"` | `between` (or `a` + `b`), `index`, `dir`, `duration` |
| `"partition"` | `groups` (array of machine-name arrays, `>= 2` groups), `duration` |
| `"isolate"` | `machine`, `duration` |
| `"pause"` | `machine`, `duration` |
| `"crash"` | `machine`, `duration` |
| `"cpu"` | `machine`, `cpu` (or `quota`), `duration` |
| `"memory"` | `machine`, `memory` (or `size`), `duration` |
| `"resume"` | `machine` |
| `"restart"` | `machine` |
| `"clear"` | *(none — clears all active faults)* |

---

**Next:** [Services & Observability →](services-and-observability.md)
