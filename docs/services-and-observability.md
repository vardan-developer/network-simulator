# Services, Metrics, Events & GUI

`netsim` includes a rootless process supervisor (`[[service]]`), structured JSONL event logging, strict Prometheus `/metrics` exposition, live `tshark`-compatible `netsim pcap` streaming, and an embedded web GUI.

## 1. Declarative Services (`[[service]]`)

Instead of manually running background terminals with `netsim exec`, declare long-running servers directly in your topology TOML. `netsim` launches each service inside its machine's namespaces (and cgroup if enabled), captures stdout+stderr to a per-service log file, runs readiness probes, and restarts crashed services automatically.

```toml
name = "svc-demo"
seed = 1
private_dirs = true

[[node]]
name = "api"
kind = "machine"
ip = "10.10.0.10/24"

[[node]]
name = "client"
kind = "machine"
ip = "10.10.0.20/24"

[[link]]
between = ["api", "client"]
bandwidth = "1Gbps"
latency = "1ms"

[[service]]
name = "api"
machine = "api"
cmd = ["python3", "-m", "http.server", "--bind", "0.0.0.0", "8080"]
workdir = "/tmp"
env = { APP_ENV = "sim" }
restart = "always"            # "never" | "on-failure" | "always"
restart_delay = "250ms"
start_after = "0s"
ready_tcp = 8080              # wait until local TCP port 8080 is listening
ready_timeout = "10s"
```

### Walking a service through its lifecycle

Every service moves through the exact serialized states reported by `netsim services --json` and `service_state` events:

| State | Meaning |
|---|---|
| `starting` | Process is being launched inside the machine's namespaces (or waiting for `start_after`), or running while waiting for its initial `ready_tcp` probe (`netsim_service_up` is `0` until `running`/`ready`). |
| `running` | Process is alive and no readiness probe was configured. |
| `unready` | Process is alive, has a `ready_tcp` probe, and timed out waiting for readiness or lost readiness after previously being `ready`. |
| `ready` | Process is alive and its `ready_tcp` probe succeeded. |
| `restarting` | Process exited and is waiting `restart_delay` before its next launch under `restart = "always"` or `"on-failure"`. |
| `exited` | Process exited cleanly (exit code `0`) with `restart = "never"` or `"on-failure"`. |
| `failed` | Process exited non-zero without restart, or its machine was crashed (`netsim fault crash`). |

**Concrete walkthrough — watching a probe fail, recover, and restart:**

1. Start the simulation (`netsim up examples/microservices_nat.toml`). `api` starts in `starting` until `python3 -m http.server` binds TCP port `8080` (moving to `unready` if `ready_timeout` elapses or the port later closes).
2. Once `ready_tcp = 8080` succeeds, `api` transitions to `ready` (`netsim_service_up == 1`, `netsim_service_ready == 1`).
3. Run `netsim services --sim ms-nat` and `netsim logs --sim ms-nat api --tail 20` to confirm state and inspect stdout/stderr.
4. Trigger a machine crash and restart:
   ```bash
   netsim fault crash --sim ms-nat api
   netsim services --sim ms-nat        # shows api `failed` while machine is crashed
   netsim fault restart --sim ms-nat api
   netsim services --sim ms-nat        # boots fresh on the new machine epoch (starting -> ready)
   ```

### Service TOML Keys

| Key | Type | Default | Description |
|---|---|---|---|
| `name` | string | required | Unique service name within the simulation. |
| `machine` | string | required | Target `kind = "machine"` node name. |
| `cmd` | list of strings | required | Executable and arguments (non-empty; executed directly via `execvp`, no implicit shell). |
| `env` | table of strings | `{}` | Extra environment variables merged into the process environment. |
| `workdir` | string | inherited | Working directory inside the machine's mount namespace. |
| `restart` | `"never"` \| `"on-failure"` \| `"always"` | `"never"` | Restart policy after process exit (a `fault restart` of the host machine always boots services fresh on the new machine epoch). |
| `restart_delay` | duration | `"500ms"` | Delay before restarting an exited process. |
| `start_after` | duration | `"0s"` | Initial startup delay after the machine comes up. |
| `ready_tcp` | u16 | unset | Succeeds once a local listening TCP socket is present on the given port inside the machine. |
| `ready_timeout` | duration | `"10s"` | Maximum time allowed for `ready_tcp` before transitioning to `unready`. |

---

## 2. Structured JSONL Events (`--events-log` & `/api/events`)

Enable durable append-only JSONL logging with `--events-log /tmp/events.jsonl` (or top-level `events_log` in TOML). The exact same event stream is broadcast live over Server-Sent Events at `GET /api/events` with `Last-Event-ID` replay support.

Every line shares one envelope: `seq` (strictly monotonic `u64`), `ts_wall_ns`, `ts_mono_ns`, `sim`, `run_id`, `event`, and `data`.

**Actual `fault_applied` event emitted on `netsim fault down office server --duration 5s`:**

```json
{"seq":4,"ts_wall_ns":1765000001250000000,"ts_mono_ns":1250000000,"sim":"wan-demo","run_id":"8f2c1a04","event":"fault_applied","data":{"id":1,"kind":"down","source":"rpc","changed":true,"route_epoch":2,"duration_ns":5000000000,"link_id":0}}
```

**Actual `service_state` event emitted when `api` becomes ready:**

```json
{"seq":2,"ts_wall_ns":1765000000420000000,"ts_mono_ns":420000000,"sim":"ms-nat","run_id":"3a91c0de","event":"service_state","data":{"service":"api","machine":"api","state":"ready","pid":48120,"restarts":0,"exit_code":null,"ready":true}}
```

Other emitted event names include `sim_up`, `sim_down`, `fault_cleared` (with `"reason": "expired"` on `--duration` expiry), `fault_expire_failed`, `machine_state` (covers `running`, `paused`, `crashing`, `crashed`), `reconverge_applied`, `scenario_started`, `scenario_step`, `scenario_cleared`, `pcap_started`, `pcap_stopped`, and `lifecycle_error`.

---

## 3. Prometheus Metrics (`/metrics`)

Every simulation exposes strict Prometheus 0.0.4 text format at `http://127.0.0.1:<gui_port>/metrics` (or pass `--metrics-port <port>` with `--no-gui` to expose metrics without the web UI).

```bash
# Replace 7700 with the port printed in the `netsim up` banner
curl -fsS http://127.0.0.1:7700/metrics | head -n 40
```

### Metric Families

| Metric | Type | Labels | Description |
|---|---|---|---|
| `netsim_up` | gauge | `sim` | Always `1` while the simulation engine is running. |
| `netsim_elapsed_seconds` | gauge | `sim` | Seconds elapsed since startup or last `stats --reset`. |
| `netsim_inflight_packets`, `netsim_inflight_bytes` | gauge | `sim` | Current packets and bytes scheduled inside the packet engine. |
| `netsim_active_faults`, `netsim_active_pcap_taps` | gauge | `sim` | Currently active faults and live PCAP taps. |
| `netsim_pcap_dropped_total`, `netsim_events_dropped_total` | counter | `sim` | Dropped PCAP frames or file-queue event lines under overload. |
| `netsim_engine_lateness_seconds` | gauge | `sim`, `stat` (`p50`/`p99`/`max`) | Packet delivery timer lateness (omitted until packets arrive). |
| `netsim_port_down` | gauge | `sim`, `port`, `src`, `dst` | `1` when port is administratively down/isolated, else `0`. |
| `netsim_port_rx_packets_total`, `netsim_port_rx_bytes_total`, `netsim_port_tx_packets_total`, `netsim_port_tx_bytes_total` | counter | `sim`, `port`, `src`, `dst` | Per-direction packet and byte counters. |
| `netsim_port_backlog_bytes`, `netsim_port_buffer_bytes` | gauge | `sim`, `port`, `src`, `dst` | Current queue occupancy and configured buffer limit. |
| `netsim_port_drops_total` | counter | `sim`, `port`, `src`, `dst`, `reason` | Drops broken down by `queue`, `loss`, `mtu` (including PMTUD blackhole drops), `frag`, `down`, `overload`, `no_route`, `host`, `short_write`, `malformed`. (Partition and crashed-machine drops are reported per machine in `netsim stats`.) |
| `netsim_port_ecn_marked_total`, `netsim_port_corrupted_total`, `netsim_port_duplicated_total`, `netsim_port_reordered_total` | counter | `sim`, `port`, `src`, `dst` | Impairment event counters (`duplicated` counts copy attempts). |
| `netsim_machine_up`, `netsim_machine_state` | gauge | `sim`, `machine` (+ `state`) | Machine up flag and one-hot state (`running`/`paused`/`crashed`). |
| `netsim_machine_rx_packets_total`, `netsim_machine_rx_bytes_total`, `netsim_machine_tx_packets_total`, `netsim_machine_tx_bytes_total` | counter | `sim`, `machine` | Per-machine aggregate NIC counters. |
| `netsim_machine_cpu_usage_seconds_total`, `netsim_machine_memory_current_bytes` | counter / gauge | `sim`, `machine` | Cgroup v2 CPU and memory telemetry (present when cgroups are active). |
| `netsim_gateway_rx_packets_total`, `netsim_gateway_tx_packets_total`, `netsim_gateway_active_flows`, `netsim_gateway_drops_total` | counter / gauge | `sim`, `gateway` (+ `proto`/`reason`) | NAT gateway traffic, active TCP/UDP flows, and policy/overload drops. |
| `netsim_service_up`, `netsim_service_ready`, `netsim_service_restarts_total` | gauge / counter | `sim`, `service`, `machine` | Declarative service health and restart count. |
| `netsim_mount_ops_total`, `netsim_mount_errors_total`, `netsim_mount_bytes_total`, `netsim_mount_reconnects_total` | counter | `sim`, `machine`, `share`, `path` (+ `dir`) | Shared network filesystem (NetFS) client counters. |

---

## 4. Live Stats, PCAP Capture & Embedded Web GUI

### CLI Stats & Watch Mode

```bash
# Single JSON snapshot
netsim stats --sim wan-demo

# Live terminal table (runs continuously until Ctrl-C or --count N)
netsim stats --sim wan-demo --watch --interval 500ms --count 10
```

### Bounded PCAP Capture (`LINKTYPE_RAW`)

`netsim pcap` taps post-impairment packets on link `(a, b)` and streams standard libpcap (`LINKTYPE_RAW`, type `101`) to stdout. Always bound automated captures with `--count` or `--duration`:

```bash
# Terminal 2: start a bounded 20-packet capture
netsim pcap --sim wan-demo office server --count 20 > /tmp/wan.pcap &
CAP_PID=$!

# Generate traffic while capturing
netsim exec --sim wan-demo office -- ping -c 10 -i 0.1 server
wait "$CAP_PID"

# Inspect with tshark or tcpdump
tcpdump -nn -r /tmp/wan.pcap | head -n 10
```

### Embedded Live Web GUI

Unless `--no-gui` is passed, `netsim up` serves a single-page topology inspector on `http://127.0.0.1:<port>` (default `7700`, auto-incrementing if busy):

- Interactive SVG topology graph with zoom/pan, search, and per-node/per-link inspection.
- **4 Hz (250 ms cadence)** live stats stream over `GET /api/stats` displaying per-link throughput, utilization bars, queue drops, ECN marks, and machine states.
- Live event timeline over `GET /api/events` with automatic reconnect and `Last-Event-ID` gap detection.
- Static topology JSON at `GET /api/topology` and Prometheus metrics at `GET /metrics`.
