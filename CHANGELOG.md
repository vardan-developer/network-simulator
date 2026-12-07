# Changelog

All notable changes to `ferro-netsim` (`netsim` CLI + `ferro_netsim` library) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to Semantic Versioning (pre-1.0).

## [0.2.1] - 2026-12-07

### Fixed
- **Process, service, and signal lifecycle (`src/ns.rs`, `src/service.rs`, `src/control.rs`):**
  - Handle `SIGHUP` and `SIGQUIT` alongside `SIGINT`/`SIGTERM`, enforce `PR_SET_PDEATHSIG(SIGKILL)` plus per-service PID namespaces so `setsid()` children cannot escape, and reap stale cgroups and run-directory state on startup after unclean exits.
  - Truncate per-service log files on the first launch of a new run while preserving append behavior on intra-run restarts.
  - Track machine boot epochs in the service supervisor so `fault crash` + `fault restart` cleanly restarts `restart = "never"` services after a machine reboot.
  - Reset `SIGPIPE`, `SIGINT`, `SIGTERM`, `SIGHUP`, and `SIGQUIT` to `SIG_DFL` and unblock signal masks before `execvp` in `netsim exec`, and make CLI stdout writers (`ls`, `stats`, `fault`, `scenario`, `services`) broken-pipe safe.
  - Require explicit `--sim` when multiple simulators are running, increase socket probe timeout to `1000ms`, distinguish simulator shutdown from errors in `stats --watch`, and flush the event bus before HTTP/SSE shutdown so `/api/events` delivers `sim_down`.
  - Fix `/etc/subgid` owner check (`orig_uid`), ignore `NotFound` when disabling IPv6 on IPv6-disabled hosts, prevent false `ready` state on immediate direct-launch exits, clean up zombies on IPC setup failure, and deduplicate transient launch logs.
- **Simulation engine, routing, ports, and topology (`src/engine.rs`, `src/sim.rs`, `src/port.rs`, `src/packet.rs`, `src/topo.rs`):**
  - Count `rx_pkts`/`rx_bytes` and `tx_pkts`/`tx_bytes` on every switch and gateway transit hop so Prometheus metrics and stats no longer report permanent zeros on intermediate ports.
  - Offload blocking `fault crash`/`pause`/`resume`/`restart` (including timed expiry) and `netsim stats` cgroup reads off the single-threaded packet forwarding loop onto background workers, eliminating 15 ms+ forwarding stalls on unaffected traffic.
  - Cap link-flap route-reconvergence coalescing with a leading-edge deadline so rapid flapping cannot starve routing updates indefinitely.
  - Report actual serialized wire-rate departures in GUI/stats snapshots, fix sub-nanosecond shaper remainder accumulation above 672 Gbps, preserve exact base Bernoulli loss alongside unrelated faults, clamp lateness percentiles to observed `max_ns`, detach dead TUN FDs from `epoll` to prevent CPU spin, emit `fault_expire_failed` with bounded retries, and invalidate NAT gateway flows on machine crash/epoch change.
  - Support `cpu`/`memory`/`pids`/`private_dirs`/`host_mtu` on `[[spine_leaf]]`, accept `"unlimited"`/`"0"`/`"max"` for `cpu`/`memory`, reject leading `+` in sizes/durations, and avoid router IP collision with switch `100.64.0.1`.
- **Shared Network Storage / NetFS (`src/netfs.rs`):**
  - Replace the hardcoded 200 ms connect timeout with interruptible connect polling honoring `cfg.timeout` (soft) and `>= 15s` (hard) so high-RTT WAN mounts succeed reliably.
  - Scope POSIX `fcntl` lock release on `Flush`/`Release` to the closed file path only and update lock paths across `rename`/`RENAME_EXCHANGE`.
  - Support `fstat`/`ftruncate` on open-but-unlinked files (e.g., Python `TemporaryFile`) via `OpenHandle.nodeid` fallback, preserve server `st_ino` for hard links, support `fsync` on the share root, paginate large `Readdir` responses (>2 MiB), reject non-zero `chown` with `EPERM`, enable TCP keepalive to reap crashed clients, enlarge `ReplayCache` to 4096 entries with per-connection epochs and in-flight deduplication, and expand lock-worker capacity to prevent reader-loop stalls.
- **NAT gateway (`src/gateway.rs`):**
  - Rewrite truncated RFC 792/1812 ICMP Fragmentation Needed inner IPv4 quotes using header-only parsing, fragment UDP replies exceeding `gw_mtu`, abort relay tasks on flow retirement and machine crash, drain kernel `TIOCOUTQ` before closing slow-link TCP relays, and evict idle/closing flows under `max_flows`.
- **Metrics, GUI, `doctor`, `loadgen`, and docs (`src/metrics.rs`, `src/gui.html`, `src/doctor.rs`, `src/bin/loadgen.rs`, `docs/`):**
  - Export `host`, `short_write`, and `malformed` drop reasons in `netsim_port_drops_total`.
  - Fix GUI sparkline peak labels, SSE reconnect deduplication, and topology reload when a new simulator reuses the GUI port.
  - Add Linux `< 5.15` warning and `run_dir` writability check to `netsim doctor`, support `--fix --yes` directly as root, account for reclaimable page cache in ancestor memory checks, and harden `doctor --bench` signal/cgroup cleanup.
  - Tighten `loadgen` server read timeouts and client write deadline/close-drain handling.
  - Align `docs/topology-reference.md` and `docs/services-and-observability.md` with exact runtime defaults, drop reasons, event names, and service probes.

## [0.2.0] - 2026-12-07

### Added
- **Crates.io library & CLI distribution (`ferro-netsim`):** Installable via `cargo install ferro-netsim` (provides `netsim` and `loadgen` binaries) and embeddable as `ferro_netsim` with a portable, deterministic simulation core (`topo`, `route`, `port`, `packet`, `sim`, `scenario`, `metrics`, `events`, `pcap`, `netfs`, `service`) that compiles and tests on Linux and macOS.
- **Rootless Linux runtime:** Unprivileged user/net/uts/mount namespaces, pure-Rust parallel `rtnetlink` boot (`~1.3s` for 500 machines), TUN virtual NICs, optional multi-UID `subuid` (`newuidmap`/`newgidmap`), cgroup v2 `cpu`/`memory`/`pids`/`cgroup.kill` isolation, and `--no-cgroup` PID-namespace service teardown.
- **Deterministic L3 packet & chaos engine:** Single-threaded `epoll` + `timerfd` loop with Dijkstra + weighted ECMP routing, exact-rational wire-time bandwidth shapers, tail-drop & ECN CE queues, correlated jitter (`exp`/`pareto`/`uniform`), Bernoulli & Gilbert–Elliott burst loss, corruption, duplication, reordering, live `netsim fault` overlays, and declarative TOML `[[event]]` scenarios.
- **Multi-NIC routers, NAT gateway & declarative services:** `[[node.nic]]`, `ip_forward`, static `[[node.route]]`, built-in rootless `kind = "gateway"` with default SSRF/RFC1918/IMDS/host-IP blocklist, and `[[service]]` supervision with `ready_tcp`, restart policies, and log tailing.
- **Shared Network Storage (NetFS):** Zero-`sudo` FUSE-over-TCP (`[[share]]`, `[[node.mount]]`, `[[spine_leaf.mount]]`) with `openat2(RESOLVE_BENEATH)` / `O_NOFOLLOW` dir-FD export confinement, incarnation-stamped `(dev, ino)` handles, bounded `ReplayCache` mutation deduplication, 3-lane worker pool separating blocking `flock` from unlocks/control ops, `RENAME_EXCHANGE` atomic swaps, and `hard`/`soft` timeout modes.
- **Observability & embedded web GUI:** `netsim stats --watch`, live raw-IP `netsim pcap`, Prometheus `GET /metrics`, structured JSONL `--events-log` + `/api/events` SSE with automatic reconnect and snapshot reconciliation, and an embedded 4 Hz SVG topology GUI.
- **Single-source compile-tested documentation & GitHub Pages site:** Multi-page mdBook guide (`docs/`), slim landing page, interactive benchmarks explorer, and `tests/docs_verify.rs` verifying every example topology, TOML snippet, Prometheus metric name, `ServiceState`, and relative link.

### Security & Reliability
- Hardened NetFS export confinement against symlink escapes, symlink-swap races, and restart inode reuse.
- Adopted received `SCM_RIGHTS` file descriptors into RAII `OwnedFd` immediately upon receipt in control and service IPC paths so malformed messages never leak FDs.
- Made `netsim doctor` strictly read-only by default (host mutations gated behind `--fix` with explicit confirmation or `--yes`).
- Replaced process-name `pkill` cleanup across all benchmark scripts with shared `scripts/lib_common.sh` owned-PID teardown.
- Tightened CLI and `loadgen` validation (`--max-inflight-bytes`, fractional duration rejection, non-zero counts/threads, socket timeouts).
