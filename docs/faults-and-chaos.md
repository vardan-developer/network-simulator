# Faults & Chaos Scenarios

Every fault in `netsim` is applied dynamically over the control socket without restarting machines or recreating namespaces, and every fault accepts an optional `--duration <dur>` for automatic expiration.

## Try It First: Inject, Observe, Recover

Start a two-machine simulation with a `100Mbps` base link and `5ms` delay:

**Terminal 1:**

```bash
netsim up --sim chaos --bw 100Mbps --delay 5ms
```

**Terminal 2** — measure baseline RTT, inject a 10-second delay + loss fault, inspect active faults, and watch it recover:

```bash
# 1. Baseline (~10 ms RTT, 0% loss)
netsim exec --sim chaos a -- ping -c 4 -i 0.2 b

# 2. Add +40 ms delay and 10% loss for 10 seconds
netsim fault delay --sim chaos a b 40ms --duration 10s
netsim fault loss  --sim chaos a b 10% --duration 10s

# 3. Inspect active fault IDs and remaining durations
netsim fault ls --sim chaos

# 4. Observe increased RTT (~90 ms) and drops
netsim exec --sim chaos a -- ping -c 6 -i 0.2 b

# 5. Clear all faults immediately (or let --duration expire)
netsim fault clear --sim chaos
netsim exec --sim chaos a -- ping -c 4 -i 0.2 b
```

---

## Live Fault CLI Reference

All subcommands accept `--sim <name>` (optional if only one simulation is running) and `--duration <dur>` (except `resume`, `restart`, `ls`, `clear`).

### Link Faults

For parallel links between `a` and `b`, pass `--index <n>`. Most directional link faults accept `--dir both|a2b|b2a` (default `both`).

| Command | Effect |
|---|---|
| `netsim fault down <a> <b>` | Marks link ports down and triggers L3 route reconvergence. |
| `netsim fault flap <a> <b> --up <dur> --down <dur>` | Periodically toggles link down and up on an exact timer schedule. |
| `netsim fault delay <a> <b> <dur>` | Adds extra propagation delay on top of the base link. |
| `netsim fault jitter <a> <b> <dur> [--dist exp\|pareto\|uniform] [--corr <rho>]` | Adds correlated jitter on top of the base link. |
| `netsim fault throttle <a> <b> <rate>` | Overrides active link bandwidth ceiling (see exact stacking rule below). |
| `netsim fault loss <a> <b> <prob>` | Adds Bernoulli packet loss probability (`0.0..=1.0` or `0%..=100%`). |
| `netsim fault loss <a> <b> --ge-p-bad <p> --ge-p-good <p> --ge-loss-bad <p> [--ge-loss-good <p>]` | Applies a 2-state Gilbert-Elliott bursty loss fault. |
| `netsim fault mtu <a> <b> <bytes>` | Lowers effective link MTU (oversized DF packets elicit ICMP Fragmentation Needed). |
| `netsim fault blackhole <a> <b>` | Drops oversized DF packets silently without sending ICMP Fragmentation Needed. |
| `netsim fault corrupt <a> <b> <prob>` | Flips a random payload byte (after the IPv4 header) with probability `prob`. |
| `netsim fault duplicate <a> <b> <prob>` | Clones eligible packets with probability `prob`. |
| `netsim fault reorder <a> <b> <prob> [--delay <dur>]` | Holds back selected packets by `--delay` (default `10ms`) so subsequent packets overtake them. |

### Group & Node Faults

| Command | Effect |
|---|---|
| `netsim fault partition <group_a> <group_b>` | Drops all packets (new and already in-flight) crossing between comma-separated machine sets `<group_a>` and `<group_b>` without changing routing tables. |
| `netsim fault isolate <machine>` | Takes `<machine>`'s attached ports down **without** reconverging routes (simulating a silent blackhole outage). |
| `netsim fault pause <machine>` | Freezes `<machine>`'s cgroup v2 (`cgroup.freeze = 1`). Requires cgroups. |
| `netsim fault resume <machine>` | Thaws a paused machine immediately. |
| `netsim fault crash <machine>` | Kills all processes in `<machine>` via `cgroup.kill`, marks the machine `crashed`, and drops traffic to/from it. Requires cgroups. |
| `netsim fault restart <machine>` | Advances `<machine>`'s epoch, clears stale in-flight packets, recreates private dirs if enabled, and restarts its declared `[[service]]` units and storage mounts. |
| `netsim fault cpu <machine> <quota>` | Overrides cgroup v2 `cpu.max` (e.g. `"25%"`, `"0.5"`). Requires cgroups. |
| `netsim fault memory <machine> <size>` | Overrides cgroup v2 `memory.max` (e.g. `"64MiB"`). Requires cgroups. |

### Inspection & Cleanup

```bash
netsim fault ls --sim chaos          # list active faults with numeric IDs
netsim fault clear --sim chaos 3     # clear fault #3 only
netsim fault clear --sim chaos       # clear every active fault
```

---

## Exact Stacking & Composition Rules

Multiple faults can overlap on the same link or machine at the same time. Knowing how they compose avoids surprises in experiments:

| Fault type | Composition rule when multiple faults are active |
|---|---|
| **`throttle`** | **Minimum active throttle replaces the link's base bandwidth.** Note: a throttle *higher* than the base bandwidth temporarily raises the link rate while active! |
| **`delay`** | **Additive:** base `latency` + sum of active `delay` faults. |
| **`jitter`** | **Additive** mean jitter; distribution/correlation taken from the most recent active jitter fault. |
| **`loss` (Bernoulli)** | **Independent compounding:** `1 - ∏(1 - p_i)` across base + active Bernoulli faults. |
| **`loss` (Gilbert-Elliott)** | Runs independently alongside Bernoulli loss (packet drops if either model fires). |
| **`mtu`** | **Minimum** across base MTU and all active `mtu` faults. `blackhole` is logical OR. |
| **`corrupt` / `duplicate` / `reorder`** | Independent compounding `1 - ∏(1 - p_i)`. |
| **`cpu` / `memory`** | **Minimum** active limit (stricter cap wins); clearing restores the next stricter active fault or the TOML baseline. |

### Walkthrough: `throttle` override vs base bandwidth

Suppose link `a <-> b` starts with base `bandwidth = "100Mbps"`:

1. Apply `netsim fault throttle a b 20Mbps` (ID 1) → effective rate is **`20Mbps`** (active throttles: `{20Mbps}`).
2. Apply `netsim fault throttle a b 50Mbps` (ID 2) → effective rate stays **`20Mbps`** (`min(20, 50)`).
3. Run `netsim fault clear 1` → effective rate becomes **`50Mbps`** (ID 2 is still active).
4. Run `netsim fault clear 2` → no throttles remain; effective rate returns to base **`100Mbps`**.
5. Conversely, applying `netsim fault throttle a b 200Mbps` alone on the `100Mbps` link temporarily **raises** the rate to **`200Mbps`** until cleared.

---

## Declarative Chaos Scenarios (`netsim scenario`)

For repeatable CI or regression experiments, put timed actions in a scenario TOML file and run it with `netsim scenario run --sim <name> <file.toml>` (cancel pending actions anytime with `netsim scenario clear`):

```toml,scenario
# Repeatable WAN brownout + partition + recovery timeline

[[event]]
at = "1s"
action = "delay"
a = "office"
b = "server"
delay = "60ms"
duration = "8s"

[[event]]
at = "1s"
action = "jitter"
a = "office"
b = "server"
jitter = "10ms"
duration = "8s"

[[event]]
at = "3s"
action = "throttle"
a = "office"
b = "server"
bandwidth = "10Mbps"
duration = "4s"

[[event]]
at = "6s"
action = "partition"
groups = [["office"], ["server"]]
duration = "3s"
```

Supported scenario `action` values match the CLI faults: `down`, `flap`, `delay`, `jitter`, `throttle`, `loss`, `mtu`, `blackhole`, `corrupt`, `duplicate`, `reorder`, `partition`, `isolate`, `pause`, `resume`, `crash`, `restart`, `cpu`, `memory`, `clear`.
