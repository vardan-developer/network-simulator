# Services & Observability

`netsim` includes first-class process supervision, live packet capture, Prometheus metrics, structured JSONL/SSE event logs, and an embedded SVG GUI in one static binary.

---

## 1. Declarative Services (`[[service]]`)

Declare services directly inside your topology TOML so your entire distributed system boots with `netsim up`:

```toml
[[service]]
name = "api"
machine = "web-1"
cmd = ["python3", "-m", "http.server", "--bind", "0.0.0.0", "8080"]
env = { PORT = "8080" }
workdir = "/tmp"
restart = "always"         # "never" | "on-failure" | "always"
restart_delay = "500ms"
start_after = "0s"
ready_tcp = 8080           # marks service "ready" once TCP port 8080 is listening in web-1's netns
ready_timeout = "10s"
```

### Inspecting services and reading logs
```bash
netsim services [--sim <name>]             # table: name, machine, state, ready, pid, restarts, exit code
netsim services [--sim <name>] --json      # JSON output for test harnesses / CI assertions
netsim logs [--sim <name>] api --tail 50   # print last 50 lines of combined stdout/stderr
netsim logs [--sim <name>] api --tail 0    # print full log file (capped at 4 MiB tail safety)
```

### Service states & lifecycle
- States: `starting` → `running` → `ready` (if `ready_tcp` is configured and listening), `backing_off`, `exited`, `failed`, `stopped`.
- **Crash/restart integration:** If `machine` is crashed via `fault crash`, its service is stopped and waits while the machine is crashed; once `fault restart` (or crash duration expiry) restores the machine, services with `restart = "always"` or `"on-failure"` automatically re-launch inside the new machine epoch.
- **Zero-stray teardown guarantees:**
  - **With cgroup v2 (default):** Each service runs in `<machine>/gen-<epoch>`. Shutdown sends `SIGTERM` to `-pgid` with a shared `500 ms` grace deadline, then `SIGKILL` + `cgroup.kill`.
  - **Under `--no-cgroup`:** Each service runs inside its own **`CLONE_NEWPID` PID namespace** with a tiny PID 1 init shim and private `/proc`. Even `setsid()` double-forking daemons that ignore `SIGTERM` are atomically terminated by the kernel when PID 1 exits on stop, `Ctrl-C`, or `kill -9`.

---

## 2. Live Stats (`netsim stats`)

```bash
netsim stats [--sim <name>]                          # snapshot JSON stats
netsim stats [--sim <name>] --reset                  # print stats and reset counters
netsim stats [--sim <name>] --watch                  # live updating terminal table (default 500ms)
netsim stats --watch --interval 250ms --count 20     # 20 frames at 4 Hz
```

Includes per-port TX/RX rates, utilization, queue backlog, drops by reason (`queue`, `loss`, `mtu`, `frag`, `down`, `overload`, `no_route`), ECN marks, corruptions/duplicates/reorders, engine timer lateness (`p50`/`p99`/`max`), TUN write latency, and active faults.

---

## 3. Live Packet Capture (`netsim pcap`)

Stream raw-IP (`DLT_RAW`) libpcap packets directly from any directed link `a -> b` to stdout — zero temporary capture files needed:

```bash
# Inspect live packets with tcpdump
netsim pcap a b --count 25 | tcpdump -nn -r -

# Decode HTTP/Redis/gRPC with tshark
netsim pcap office internet --duration 10s | tshark -r - -Y http

# Live Wireshark stream
netsim pcap spine-1 leaf-1 | wireshark -k -i -

# Save to disk with snaplen cap on parallel link index 1
netsim pcap spine-1 leaf-1 --index 1 --snaplen 128 --duration 30s > capture.pcap
```

Pcap taps observe packets **post-impairment** (after bandwidth/latency/loss/ECN/corruption on `a -> b`) via bounded channels so a slow reader never stalls the packet engine (overflow increments `netsim_pcap_dropped_total`).

---

## 4. Prometheus Metrics (`GET /metrics`)

`netsim` exposes canonical Prometheus 0.0.4 text format (`text/plain; version=0.0.4; charset=utf-8`):
- **With GUI enabled (default):** `http://127.0.0.1:<gui_port>/metrics` (default port `7700`).
- **Headless metrics-only mode:** `netsim up topo.toml --no-gui --metrics-port 9100` → serves `GET /metrics` only (`/` and `/api/*` return `404`).

### Complete Metric Catalog

#### Engine & Control Plane
| Metric | Type | Labels | Description |
|---|---|---|---|
| `netsim_up` | gauge | `sim` | `1` while the simulation engine is running |
| `netsim_elapsed_seconds` | gauge | `sim` | Elapsed seconds since startup or last stats reset |
| `netsim_inflight_packets` | gauge | `sim` | Packets currently queued in the event heap |
| `netsim_inflight_bytes` | gauge | `sim` | Bytes currently queued in the event heap |
| `netsim_active_faults` | gauge | `sim` | Currently active injected faults |
| `netsim_active_pcap_taps` | gauge | `sim` | Currently active pcap taps |
| `netsim_pcap_dropped_total` | counter | `sim` | Packets dropped due to full pcap tap channels |
| `netsim_events_dropped_total` | counter | `sim` | Events dropped due to full `events_log` writer queue |
| `netsim_engine_lateness_seconds` | gauge | `sim`, `stat="p50\|p99\|max"` | Packet delivery timer lateness summary |

#### Directed Ports (`port`, `src`, `dst`)
| Metric | Type | Extra Labels | Description |
|---|---|---|---|
| `netsim_port_down` | gauge | — | `1` if port is down, `0` if up |
| `netsim_port_rx_packets_total` / `netsim_port_rx_bytes_total` | counter | — | Packets / bytes arriving at the port |
| `netsim_port_tx_packets_total` / `netsim_port_tx_bytes_total` | counter | — | Packets / bytes transmitted by the port |
| `netsim_port_backlog_bytes` / `netsim_port_buffer_bytes` | gauge | — | Current queue backlog / buffer capacity in bytes |
| `netsim_port_drops_total` | counter | `reason="queue\|loss\|mtu\|frag\|down\|overload\|no_route"` | Drops by reason |
| `netsim_port_ecn_marked_total` | counter | — | ECN CE-marked packets |
| `netsim_port_corrupted_total` | counter | — | Payload bit-corrupted packets |
| `netsim_port_duplicated_total` | counter | — | Duplicated packets |
| `netsim_port_reordered_total` | counter | — | Reordered packets |

#### Machines (`machine`)
| Metric | Type | Extra Labels | Description |
|---|---|---|---|
| `netsim_machine_up` | gauge | — | `1` when `running`, `0` otherwise |
| `netsim_machine_state` | gauge | `state="running\|paused\|crashing\|crashed"` | One-hot lifecycle state |
| `netsim_machine_rx_packets_total` / `netsim_machine_rx_bytes_total` | counter | — | Packets / bytes read from machine TUN |
| `netsim_machine_tx_packets_total` / `netsim_machine_tx_bytes_total` | counter | — | Packets / bytes written to machine TUN |
| `netsim_machine_cpu_usage_seconds_total` | counter | — | Cgroup v2 `cpu.stat` usage *(when delegated)* |
| `netsim_machine_memory_current_bytes` | gauge | — | Cgroup v2 `memory.current` *(when delegated)* |

#### Gateways (`gateway`) & Services (`service`, `machine`)
| Metric | Type | Extra Labels | Description |
|---|---|---|---|
| `netsim_gateway_rx_packets_total` / `netsim_gateway_tx_packets_total` | counter | — | Packets handled by NAT gateway |
| `netsim_gateway_active_flows` | gauge | `proto="tcp\|udp"` | Active NAT flows |
| `netsim_gateway_drops_total` | counter | `reason="policy\|overload"` | Gateway drops by reason |
| `netsim_service_up` | gauge | `service`, `machine` | `1` when service process is alive |
| `netsim_service_ready` | gauge | `service`, `machine` | `1` when service passed `ready_tcp` (or has no probe and is up) |
| `netsim_service_restarts_total` | counter | `service`, `machine` | Total restarts for the service |

#### Shared Storage Mounts (`machine`, `share`, `path`)
| Metric | Type | Extra Labels | Description |
|---|---|---|---|
| `netsim_mount_ops_total` | counter | — | Total FUSE operations serviced for this mount |
| `netsim_mount_errors_total` | counter | — | Transport/timeout errors (e.g., `soft` `ETIMEDOUT`) |
| `netsim_mount_bytes_total` | counter | `dir="read\|write"` | File payload bytes read or written over TCP |
| `netsim_mount_reconnects_total` | counter | — | TCP reconnect attempts to the storage server |

---

## 5. Structured Events (JSONL File & `/api/events` SSE)

Enable durable JSONL logging with `--events-log /tmp/sim.jsonl` (or `events_log = "..."` in TOML; created `0o600`, non-blocking 4096-entry writer queue, guaranteed flush of terminal `sim_down`). Or stream live over Server-Sent Events at `GET http://127.0.0.1:7700/api/events` (supports `Last-Event-ID: <run_id>:<seq>` replay over a 256-event ring buffer).

### Event Envelope
```json
{
  "seq": 4,
  "ts_wall_ns": 1796579435123456789,
  "ts_mono_ns": 4812093412000,
  "sim": "ms-nat",
  "run_id": "a663972c",
  "event": "fault_applied",
  "data": { "id": 1, "kind": "down", "a": "spine-1", "b": "leaf-1", "duration_ns": 5000000000 }
}
```

### All Event Types
| Event | Emitted when |
|---|---|
| `sim_up` | Engine loop is live and ready to accept execs/faults |
| `sim_down` | Simulation shuts down (durably flushed before process exit) |
| `fault_applied` | Live or scenario fault is applied |
| `fault_cleared` | Fault expires or is manually cleared |
| `reconverge_applied` | Switch routing tables finish recomputing after link state changes |
| `machine_state` | Machine transitions between `running`, `paused`, `crashing`, and `crashed` |
| `service_state` | Declared `[[service]]` changes state (`starting`/`running`/`ready`/`exited`/`failed`/`stopped`) |
| `scenario_started` | `netsim scenario run` schedules a timeline |
| `scenario_step` | Individual scenario step fires |
| `scenario_cleared` | `netsim scenario clear` cancels pending steps |
| `pcap_started` / `pcap_stopped` | Live pcap tap begins or ends |

---

## 6. Embedded Live SVG GUI (`http://127.0.0.1:7700`)

Starts automatically on the first free port from `7700` (unless `--no-gui` is passed). All endpoints are strictly read-only on `127.0.0.1`:

- `GET /` — Zero-CDN embedded SVG topology viewer
- `GET /api/topology` — Static topology JSON (nodes, NICs, links, services, tiers)
- `GET /api/stats` — 4 Hz SSE stream of live port rates, queue fills, drops, ECN, machine states, services, and active faults
- `GET /api/events` — Live SSE stream of structured simulation events
- `GET /metrics` — Prometheus 0.0.4 exposition

**Interactive features:**
- **Pan & cursor-anchored wheel zoom** + **Fit / Reset View** controls.
- **Automatic rack clustering:** Topologies with `> 48` nodes auto-collapse single-NIC leaf racks (`>= 4` hosts) into interactive rack cards showing aggregate throughput and health counts (`14 ok · 1p · 1c`); click any rack card or **Expand All** to toggle in place.
- **Click any link** to open the directional Link Inspector (rate, PPS, utilization, queue depth, drops, ECN, and 60 s sparkline history).
- **Search bar** jumps directly to any node, IP, NIC, or `[[service]]` (automatically expanding its rack if collapsed).

---

**Next:** [Shared Network FS →](shared-storage.md)
