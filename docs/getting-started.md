# Getting Started

This guide walks from a fresh Linux machine to two real Linux processes exchanging traffic over a simulated WAN link, inspecting the results, and stopping cleanly.

## Prerequisites

- **Linux kernel 5.15+** with unprivileged user namespaces enabled and `/dev/net/tun` readable/writable by your user.
- **Rust toolchain (`cargo`)** if building from source (`rustup.rs`).
- **Optional host tools used by examples:** `ping`, `curl`, `python3` (for the Python HTTP example services), `iptables` (for the firewall example), and `/dev/fuse` (for shared network storage).
- **Optional cgroup v2 delegation** (standard on systemd desktop/server Linux): required only for per-machine `cpu`/`memory`/`pids` limits and `pause`/`crash` faults. On hosts without systemd delegation, use `--no-cgroup` (covered below).

---

## 1. Install and check your `PATH`

**Option A — install from crates.io (recommended):**

```bash
cargo install ferro-netsim
netsim --version
```

This builds and installs both the `netsim` CLI and the bundled `loadgen` TCP traffic generator into `~/.cargo/bin`.

**Option B — build from a local git clone:**

```bash
git clone https://github.com/vardan-developer/network-simulator.git
cd network-simulator
./scripts/install.sh
```

`install.sh` builds release binaries (`netsim` and `loadgen`) and installs them to `~/.local/bin` (override with `PREFIX=/custom/dir`). If `~/.local/bin` is not yet on your shell `PATH`, add it before running bare `netsim` commands:

```bash
export PATH="$HOME/.local/bin:$PATH"
netsim --version
```

---

## 2. Check host readiness with `netsim doctor`

```bash
netsim doctor
```

Plain `netsim doctor` is **read-only** — it checks user namespaces, `/dev/net/tun`, `/dev/fuse`, cgroup v2 delegation, file-descriptor limits, and TCP buffer sysctls without modifying your system or prompting for `sudo`.

If `doctor` reports optional reversible host tweaks (such as raising `rmem_max`/`wmem_max` or loading `tcp_bbr`), you can either leave your host untouched or apply them explicitly:

```bash
# Interactive review + confirmation before each sudo sysctl/modprobe
netsim doctor --fix

# Non-interactive apply + built-in 2-machine latency/throughput check
netsim doctor --fix --yes --bench
```

`netsim` itself always runs completely rootless.

---

## 3. Your first lab: two machines over an asymmetric WAN

Start with `examples/wan_two_node.toml`. It defines two machines (`office` and `server`) connected by an asymmetric link: **20 Mbps upload** (`office -> server`), **100 Mbps download** (`server -> office`), **25 ms one-way delay** (~50 ms RTT + 4 ms jitter), and **0.1% packet loss**.

**Terminal 1** — start the simulation in the foreground:

```bash
netsim up examples/wan_two_node.toml
```

Watch the startup banner. It prints the simulation name (`wan-demo`), the machine IPs, and the actual local GUI URL (starting at `http://127.0.0.1:7700`, or the next free port if `7700` is occupied).

**Terminal 2** — verify reachability and RTT:

```bash
netsim exec --sim wan-demo office -- ping -c 5 server
```

Expect 5 replies averaging around **50–58 ms RTT** (`2 × 25 ms` propagation plus jitter). Notice `server` resolves automatically via each machine's private `/etc/hosts`.

Now verify the asymmetric bandwidth ceilings using the bundled `loadgen` binary (stop each background server with `kill` when finished, or run it in a third terminal):

```bash
# Upload direction: office -> server (~20 Mbps ceiling)
netsim exec --sim wan-demo server -- loadgen server 10.0.1.20:9000 &
SRV_PID=$!
sleep 0.3
netsim exec --sim wan-demo office -- loadgen client 10.0.1.20:9000 3
kill "$SRV_PID" 2>/dev/null || true

# Download direction: server -> office (~100 Mbps ceiling)
netsim exec --sim wan-demo office -- loadgen server 10.0.1.10:9001 &
SRV_PID=$!
sleep 0.3
netsim exec --sim wan-demo server -- loadgen client 10.0.1.10:9001 3
kill "$SRV_PID" 2>/dev/null || true
```

Inspect counters for both link directions:

```bash
netsim stats --sim wan-demo
```

Press **Ctrl-C** in Terminal 1 when you are done.

---

## 4. Shorthand CLI vs TOML file

For quick two-machine experiments you can skip writing a TOML file. Note the flag names differ slightly between shorthand CLI and TOML links:

| Setting | Shorthand CLI (`netsim up ...`) | Link TOML (`[[link]]`) |
|---|---|---|
| Propagation delay | `--delay 25ms` / `--delay-b2a 25ms` | `latency = "25ms"` |
| Bandwidth cap | `--bw 20Mbps` / `--bw-b2a 100Mbps` | `bandwidth = "100Mbps"` + `a_to_b = { bandwidth = "20Mbps" }` |
| RNG seed | `--seed 42` *(shorthand-only)* | top-level `seed = 42` |
| Simulation name | `--sim mylab` | top-level `name = "mylab"` (defaults to `"default"` if omitted) |

The same asymmetric two-machine lab in both forms:

```bash
# Shorthand (machines are named `a` and `b`, IPs 10.0.0.1 and 10.0.0.2)
netsim up --sim wan-cli --delay 25ms --bw 20Mbps --bw-b2a 100Mbps --seed 42
```

```toml
name = "wan-toml"
seed = 42

[[node]]
name = "a"
kind = "machine"
ip = "10.0.0.1/24"

[[node]]
name = "b"
kind = "machine"
ip = "10.0.0.2/24"

[[link]]
between = ["a", "b"]
latency = "25ms"
bandwidth = "100Mbps"
a_to_b = { bandwidth = "20Mbps" }
```

Important CLI rules:
- Passing `--seed` together with a TOML file is rejected; set `seed` inside the TOML file instead.
- Passing `--sim <name>` with a TOML file overrides the file's top-level `name`.
- Always pass `--sim <name>` when multiple simulations are running (check active names with `netsim ls`).

---

## 5. Running without systemd cgroups (`--no-cgroup`)

In Docker containers, WSL, or minimal Linux VMs without user cgroup v2 delegation, pass `--no-cgroup` with a topology that does **not** set `cpu`, `memory`, or `pids` limits — for example `examples/wan_two_node.toml`:

```bash
netsim up --no-cgroup examples/wan_two_node.toml
```

> **Note:** `examples/microservices_nat.toml` explicitly declares `cpu`, `memory`, and `pids` resource limits on `api` and `client`, so `netsim up --no-cgroup examples/microservices_nat.toml` is intentionally rejected at startup. Run `microservices_nat.toml` on a host with cgroup v2 delegation, or remove its resource-limit keys for a degraded run.

### Teardown differences under `--no-cgroup`

- **With cgroup v2 delegation (default):** pressing Ctrl-C freezes and terminates every machine cgroup via `cgroup.kill`, so both declared `[[service]]` processes and manual `netsim exec` processes exit with the simulation.
- **With `--no-cgroup`:** `netsim` still tears down all namespaces, links, mounts, and declared `[[service]]` children on Ctrl-C, **but detached background processes you manually started via `netsim exec ... &` can outlive Ctrl-C**. Stop any manually backgrounded `exec` jobs in your shell (`kill "$PID"`) or verify with `ps -u "$USER"` after stopping a `--no-cgroup` run.

---

## 6. Running declarative services & checking readiness

If your host has cgroup v2 delegation and `python3`, try `examples/microservices_nat.toml`. Because `netsim up` prints its ready banner as soon as the network engine starts — slightly before declared services finish booting — check `netsim services` or use a bounded retry before curling an endpoint:

**Terminal 1:**

```bash
netsim up examples/microservices_nat.toml --events-log /tmp/ms-events.jsonl
```

**Terminal 2:**

```bash
# Confirm `api` transitions to `ready`
netsim services --sim ms-nat

# Bounded retry against the simulated internal HTTP service
netsim exec --sim ms-nat client -- curl -fsS --retry 5 --retry-connrefused http://api:8080/ >/dev/null && echo "internal api OK"

# Test outbound Internet through the rootless NAT gateway
netsim exec --sim ms-nat client -- curl -fsS https://example.com/ | head -n 5
```

---

## 7. Opening the live GUI over SSH

`netsim up` binds its embedded web GUI to `127.0.0.1:<port>` — choosing `7700` by default or the next available port if `7700` is in use (or `--gui-port <port>` to pin a specific port).

Read the exact port printed in the startup banner (or run `netsim ls` to see every running simulation's `gui` address), then forward that port from your laptop:

```bash
# Replace 7700 with the exact port shown by `netsim up` or `netsim ls`
ssh -L 7700:127.0.0.1:7700 user@your-linux-host
```

Then open `http://127.0.0.1:7700` in your local browser.

---

## Next Steps

- Define custom switches, multi-NIC routers, NAT gateways, and spine-leaf fabrics in the **[Topology Reference](topology-reference.md)**.
- Practice live link cuts, throttles, partitions, and scripted scenarios in **[Faults & Chaos Scenarios](faults-and-chaos.md)**.
