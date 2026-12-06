# Getting Started

`netsim` runs unmodified Linux programs inside isolated kernel namespaces connected by a single-threaded Rust userspace L3 network engine — with zero `sudo`, zero Docker, and zero VMs.

---

## 1. Host Requirements

- **OS:** Linux (`x86_64` or `aarch64`), kernel 5.x+ recommended. *(Portable unit tests also build and pass on macOS, but the runtime requires Linux namespaces and `/dev/net/tun`.)*
- **Kernel capabilities needed (rootless):**
  - Unprivileged user namespaces (`CLONE_NEWUSER`)
  - `/dev/net/tun` readable/writable by your user
  - **Recommended:** systemd user cgroup v2 delegation (for `cgroup.kill`, `fault pause`/`crash`/`cpu`/`memory`, and `pids` caps). Without systemd (e.g. inside Docker/CI), pass `--no-cgroup`.
- **Toolchain:** Rust (`cargo` / `rustc`, 2021 edition).

---

## 2. Build & Install

### One-command install (recommended)
```bash
git clone https://github.com/vardan-developer/network-simulator.git
cd network-simulator
./scripts/install.sh
```
`scripts/install.sh` builds release binaries (`netsim` and `loadgen`), installs them to `~/.local/bin`, checks `$PATH`, and runs `netsim doctor`.

### Manual build
```bash
cargo build --release --bins
./target/release/netsim doctor --bench
```

---

## 3. Preflight Check & Host Tuning (`netsim doctor`)

Run `netsim doctor` on any new Linux machine or cloud VM:

```bash
netsim doctor              # checks kernel, userns, /dev/net/tun, cgroup v2, FDs, sysctls, tools, capacity
netsim doctor --bench      # adds an ephemeral 2-machine RTT floor + TCP throughput benchmark
netsim doctor --json       # machine-readable JSON output for scripts/CI
```

If `doctor` reports small host socket buffers (`rmem_max`/`wmem_max`) or unloaded TCP congestion control modules (`tcp_bbr`, `tcp_dctcp`), it can apply reversible fixes via `sudo`:

```bash
netsim doctor --fix --yes --bench
```

> `netsim doctor --fix` is completely optional — `netsim up` itself never requires `sudo`.

---

## 4. Your First Simulation (2-Machine Shorthand)

You do not need a TOML file for quick experiments. Calling `netsim up` without a file boots two machines named **`a`** (`10.0.0.1/24`) and **`b`** (`10.0.0.2/24`):

```bash
# Terminal 1: 100 Mbps, 20 ms one-way delay (40 ms RTT), 512 KB buffer
netsim up --bw 100Mbps --delay 20ms --buffer 512KB
```

```bash
# Terminal 2: execute any Linux binary inside `a` or `b`
netsim exec a -- ping -c 4 b
netsim exec a -- python3 -m http.server --bind 0.0.0.0 8080 &
netsim exec b -- curl -fsS http://a:8080/
```

Press **`Ctrl-C`** in Terminal 1 to tear down the entire simulation cleanly with zero leftover processes, namespaces, or temp directories.

### Useful `netsim up` flags in 2-machine mode
| Flag | Description | Example |
|---|---|---|
| `--bw <rate>`, `--bw-b2a <rate>` | Link bandwidth (`0` = unlimited) | `--bw 100Mbps --bw-b2a 20Mbps` |
| `--delay <dur>`, `--delay-b2a <dur>` | One-way propagation delay | `--delay 25ms` |
| `--jitter <dur>`, `--jitter-b2a <dur>` | Mean one-way jitter | `--jitter 4ms` |
| `--jitter-dist <exp\|pareto\|uniform>` | Jitter distribution | `--jitter-dist pareto` |
| `--jitter-corr <rho>` | Lag-1 autocorrelation (`-1..1`) | `--jitter-corr 0.4` |
| `--loss <prob\|pct>` | Bernoulli packet loss | `--loss 1.5%` or `--loss 0.015` |
| `--ge-p-bad`, `--ge-p-good`, `--ge-loss-bad`, `--ge-loss-good` | Gilbert–Elliott burst loss | `--ge-p-bad 0.02 --ge-p-good 0.2 --ge-loss-bad 0.5` |
| `--buffer <size>` | Port tail-drop buffer | `--buffer 256KB` |
| `--ecn-k <size>` | ECN CE marking threshold | `--ecn-k 32KB` |
| `--framing <ethernet\|none>` | Framing overhead (`ethernet` = +38 B, min 84 B) | `--framing ethernet` |
| `--mtu <bytes>`, `--link-mtu <bytes>` | Machine TUN MTU vs wire link MTU (for PMTU tests) | `--mtu 1500 --link-mtu 1200` |
| `--blackhole` | Drop oversized DF packets silently (no ICMP frag-needed) | `--blackhole` |

### General `netsim up` flags (both shorthand and TOML)
| Flag | Description |
|---|---|
| `--sim <name>` | Override simulation name (required to disambiguate when running multiple sims) |
| `--seed <u64>` | Deterministic PRNG seed for loss, jitter, corruption, reordering, and random IPs |
| `--core <n>` | Pin the single-threaded packet engine to CPU `<n>` |
| `--spin <dur>` | Busy-wait up to `<dur>` (`<= 500us`) before sleeping on `timerfd` for sub-ms precision |
| `--max-inflight-bytes <bytes>` | Override in-flight heap byte cap |
| `--no-cgroup` | Skip systemd user cgroup v2 delegation (see [Section 7](#7-running-without-systemd---no-cgroup)) |
| `--gui-port <port>` | Explicit TCP port on `127.0.0.1` (default: first free port from `7700`) |
| `--no-gui` | Disable the HTTP/SSE GUI server |
| `--metrics-port <port>` | Serve headless Prometheus `GET /metrics` only (requires `--no-gui`) |
| `--events-log <path>` | Append structured JSONL events to a regular file (`0o600`) |

---

## 5. Running Multiple Concurrent Simulations

Each simulation owns its own run directory, control socket, namespaces, and cgroup subtree — even if two simulations use identical IP ranges (`10.0.0.0/24`):

```bash
netsim up --sim lab1 --bw 1Gbps --delay 1ms &
netsim up --sim lab2 --bw 10Mbps --delay 50ms &

netsim ls
netsim exec --sim lab1 a -- ping -c 2 b
netsim exec --sim lab2 a -- ping -c 2 b
```

Pass `--sim <name>` to `exec`, `fault`, `scenario`, `stats`, `pcap`, `services`, and `logs` whenever more than one simulation is running.

---

## 6. Running Real Linux Daemons & Rootless Tips

### Name resolution (`/etc/hosts` & DNS)
Every machine automatically gets a bind-mounted `/etc/hosts` mapping every machine name (and `machine.nic` for multi-NIC nodes) to its IPv4 address(es), plus `host.netsim` when a gateway is present. You can run `curl http://api:8080/` or `ping dc.leaf-2.host-1` directly by name.

### Working directory (`--workdir`)
`netsim exec` preserves your current working directory by default. To start inside a machine's private `/tmp` or another directory (evaluated *after* private mounts are applied):
```bash
netsim exec --workdir /tmp a -- pwd
```

### Daemons that call `setuid()` / `chown()` (`nginx`, `postgres`, `redis`)
In default single-UID rootless mode (`subuid = "off"`), only UID `0` (mapped to your host user) exists inside the user namespace. Two clean ways to run privilege-dropping daemons:

1. **Keep the daemon on UID 0 inside the namespace (zero host setup):**
   - For `nginx`: add `user root; master_process off;` and point temp/pid paths to `/tmp` (with `private_dirs = true`).
   - For `redis-server`: runs cleanly out of the box (`redis-server --bind 0.0.0.0 --port 6379 --daemonize no`).
2. **Enable multi-UID mapping (`subuid = "auto"` or `"require"`):**
   - On hosts with the `uidmap` package (`newuidmap`/`newgidmap`) and entries in `/etc/subuid` + `/etc/subgid`, setting `subuid = "auto"` (or `"require"`) in your topology TOML maps a full range of subordinate UIDs (`0..65535+`), allowing unmodified `nginx`, `postgres`, `nobody` (`65534`), etc. to `setuid()`/`chown()` normally — still 100% rootless.

### Testing `iptables` / `nftables` inside a router
Any machine with `ip_forward = true` has `CAP_NET_ADMIN` inside its own network namespace, so real `iptables` / `nft` commands work rootlessly:
```bash
netsim up examples/router_firewall.toml
netsim exec --sim router-fw fw -- iptables -A FORWARD -p icmp -j DROP
netsim exec --sim router-fw client -- ping -c 2 -W 1 server   # 100% packet loss
netsim exec --sim router-fw fw -- iptables -F FORWARD
netsim exec --sim router-fw client -- ping -c 2 -W 1 server   # succeeds
```

---

## 7. Running Without systemd (`--no-cgroup`)

Inside Docker containers, GitHub/GitLab runners, or minimal VMs without systemd user cgroup v2 delegation, pass `--no-cgroup`:

```bash
netsim up --no-cgroup examples/microservices_nat.toml
```

What works vs. what is disabled under `--no-cgroup`:
- **Works:** All L3 networking, multi-NIC routers, NAT gateways, private `/tmp` & `/var/run`, link/topology faults, `pcap`, `stats`, `/metrics`, JSONL events, GUI, and declarative `[[service]]`.
- **Strict `[[service]]` containment:** Under `--no-cgroup`, `netsim` launches each declared `[[service]]` inside its own `CLONE_NEWPID` namespace with a tiny PID 1 reaper and private `/proc`. Even `setsid()` double-forking daemons that ignore `SIGTERM` are atomically terminated by the kernel on stop, `Ctrl-C`, or `kill -9`.
- **Disabled (requires cgroup v2):** `fault pause`/`resume`, `fault crash`/`restart`, `fault cpu`/`memory`, and per-machine `cpu`/`memory`/`pids` TOML limits. Detached background daemons started manually via `netsim exec` (not `[[service]]`) are not cgroup-tracked.

---

## 8. Viewing the GUI Over SSH

The embedded GUI binds strictly to `127.0.0.1:<port>` (default `7700`). When running `netsim` on a remote Linux server or cloud VM, tunnel the port over SSH:

```bash
ssh -L 7700:127.0.0.1:7700 user@remote-linux-host
```

Then open **`http://127.0.0.1:7700`** in your local browser.

---

**Next:** [Topology Reference →](topology-reference.md)
