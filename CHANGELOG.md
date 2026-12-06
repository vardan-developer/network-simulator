# Changelog

All notable changes to `ferro-netsim` (`netsim` CLI + `ferro_netsim` library) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to Semantic Versioning (pre-1.0).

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
