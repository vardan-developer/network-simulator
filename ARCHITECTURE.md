# netsim Architecture (v2)

Run unmodified Linux programs on simulated machines joined by a simulated L3 network (links, switches, multi-NIC Linux routers, NAT gateways, faults, declarative services). Programs use the real Linux kernel TCP/UDP/ICMP stack; only the wires, queues, and network infrastructure are simulated.

**Scope:** Linux runtime, IPv4 L3, rootless (zero `sudo` required), minimal zero-bloat Rust dependency footprint (10 crates total). Portable modules (`topo`, `route`, `port`, `packet`, `netlink`, `gateway`, `metrics`, `events`, `service`, `netfs`, `gui`) also compile and unit-test on macOS.

---

## 1. Core Concepts

| Term | Meaning |
|---|---|
| **sim** | One running simulation built from a topology file (or 2-machine CLI shorthand). Has a unique `run_id`, Unix `control.sock`, optional HTTP GUI / Prometheus `/metrics` listener, and isolated cgroup subtree. Multiple sims can run concurrently with overlapping IPs. |
| **machine** | A network + UTS namespace with one or more TUN interfaces (`tun0` or named `[[node.nic]]`), its IPs, hostname, `/etc/hosts`, `/etc/resolv.conf`, optional per-epoch private `/tmp` & `/var/run`, and optional cgroup v2 `cpu.max`/`memory.max`/`pids.max` caps. When `ip_forward = true`, acts as a real Linux L3 router/firewall forwarding packets across its NICs via kernel routing + `iptables`/`nftables`. |
| **switch** | An L3 switch (as in an L3 Clos fabric): routes, decrements TTL, issues RFC 1812 ICMP errors, and owns an infra IP so `traceroute` displays it. Exists purely in userspace inside the engine. |
| **gateway** | A built-in rootless NAT/host gateway (`kind = "gateway"`) running in a dedicated helper netns (`netns_gw`) that bridges simulated IPv4 TCP/UDP/DNS/ICMP flows onto the host network with an SSRF/RFC1918/IMDS/host-IP policy filter. |
| **link / port** | Full duplex link made of two independent directed **ports** (`a -> b`, `b -> a`). Each port owns its own queue, bandwidth, latency, jitter, loss, MTU, buffer, ECN threshold, framing, RNG, and counters. |
| **service** | A declarative long-running process (`[[service]]`) supervised inside a simulated machine's namespaces, private mounts, and cgroup, with TCP readiness probing, restart policies, and log capture. |
| **share / mount** | Built-in rootless FUSE-over-TCP shared network filesystem (`[[share]]` + `[[node.mount]]` / `[[spine_leaf.mount]]`). A storage server process (`__netfs-server`) listens over TCP inside the server machine's netns/cgroup, while mounted client machines hold a persistent mount namespace (`m.mnt`) backed by netns-bound FUSE client workers so real POSIX I/O and `flock` locks traverse simulated links and faults. |
| **fault** | A live or scheduled impairment applied to links, routes, or machines (link down/flap/loss/delay/jitter/throttle/MTU/blackhole/corrupt/duplicate/reorder, partition, isolate, pause/resume, crash/restart, CPU/memory quota overrides). |

---

## 2. Process Model & Startup / Teardown Order

```
netsim up [topo.toml]                          foreground; Ctrl-C = clean teardown
└─ engine process (unprivileged user, exclusive cgroup scope/netsim/<sim>-<rid>/)
   ├─ main thread (engine loop)                epoll over TUNs, timerfd, ctrl_efd, signalfd; no async, no locks
   ├─ control thread (tokio current_thread)    Unix control.sock, HTTP GUI + /metrics + /api/events SSE, 4 Hz sampler
   ├─ service-sup thread (std::thread)         spawns internal single-threaded `netsim __service-exec` helpers (<= 16 concurrent; PID 1 ns shim under `--no-cgroup`)
   ├─ netfs threads (optional)                 `MountClientManager` (FUSE reader + 4 netns-bound TCP workers/mount) + `NetFsServerSupervisor` (`__netfs-server` per `[[share]]`)
   ├─ gateway thread(s) (optional)             rootless NAT TCP/UDP/DNS/ICMP bridge per `kind = "gateway"`
   └─ event-writer thread (optional)           drains bounded 4096-entry channel to `0o600` JSONL file

netsim exec [--workdir W] <machine> -- <cmd…>  external single-threaded launcher
└─ connects over control.sock → moves into .staging → Engine validates & moves into gen-<epoch>
   → receives [user, net, uts(, mnt)] FDs via SCM_RIGHTS → setns → (join mnt OR CLONE_NEWNS + private mounts) → chdir → execvp
```

Run directory (`$XDG_RUNTIME_DIR/netsim/<sim>/` or `/tmp/netsim-<uid>/<sim>/`) holds an exclusive `flock` `lock`, `control.sock`, `hosts`, `resolv.conf`, `machines/<m>/ep-<epoch>/{tmp,run}`, `shares/<name>/` (ephemeral shares), and `services/<svc>.log` (`0o700` dir, `0o600` logs).

### Startup Sequence (`src/ns.rs`)
1. **Pure parse & validate (`src/topo.rs`, `src/route.rs`):** Parse TOML, expand `[[spine_leaf]]`, validate multi-NIC / routes / cgroup / gateway / service specs, allocate IPs, compute routing tables, and auto-raise `RLIMIT_NOFILE` up to `rlim_max` to cover `compute_needed_fds(...)`.
2. **Host-side setup (before `unshare(CLONE_NEWUSER)`):**
   - Acquire `flock` on `<run_dir>/lock` and register `SimCleanup` guard.
   - Eagerly validate & open `--events-log` (`O_CREAT | O_APPEND | O_WRONLY | O_NONBLOCK | O_CLOEXEC`, `0o600`, `fstat` `S_ISREG` rejects FIFOs without hanging).
   - Setup exclusive cgroup v2 subtree `<scope>/netsim/<sim>-<rid>/` (re-execing once under `systemd-run --user --scope` if needed; creates `.engine`, `.staging`, and `<machine>/gen-0` with `cpu.max`/`memory.max`/`pids.max` where delegated).
   - Bind `control.sock` and the HTTP listener (GUI port or `--no-gui --metrics-port`) in the host netns.
   - Snapshot host local IPs (`getifaddrs`) if any `kind = "gateway"` is declared.
3. **Enter user namespace:** `unshare(CLONE_NEWUSER)` while single-threaded; configure single-UID `uid_map`/`gid_map` or invoke `newuidmap`/`newgidmap` per `subuid = "off" | "auto" | "require"`. Open `/proc/self/ns/user`.
4. **Parallel machine creation (`setup_machines_parallel`, up to 16 workers):**
   - Each worker creates a machine's `net` + `uts` namespace (`unshare(CLONE_NEWNET | CLONE_NEWUTS)`), sets hostname, opens one `/dev/net/tun` (`IFF_TUN | IFF_NO_PI`, non-blocking, offloads off) per NIC, configures addresses, MTU, `lo` + NIC up, routes (`RTNH_F_ONLINK`), and `ip_forward` / IPv6-disable sysctls directly via **pure-Rust rtnetlink (`src/netlink.rs`)** — zero `ip` subprocesses!
   - Hands back `(Vec<tun_fd>, net_fd, uts_fd)` from `/proc/thread-self/ns/{net,uts}`.
5. **Start threads & engine:** Spawn `control` thread (wait for reactor readiness), optional `gateway` threads, optional `service-sup` thread (waits for `engine_ready`), then run `Engine::run` on the main thread, emit `sim_up`, print the ready banner, and release `service-sup`.

### Ordered Teardown Sequence
1. `Engine::teardown` stops accepting execs, signals `sup_wake` shutdown, **immediately aborts and joins all `MountClientManager` workers (closing every `/dev/fuse` FD FIRST so any blocked VFS callers wake with `ENOTCONN` in milliseconds with zero `D`-state hangs)**, flushes/closes pcap taps (`pcap_stopped`), publishes final machine watch/events, clears in-flight heap, shuts down any `gateway` workers, closes `timerfd`/`epfd`, and closes all TUN/netns/mntns FDs in parallel.
2. `netfs_sup.shutdown_and_join()` sends `STOP` to every `__netfs-server` child (bounded reap wait so frozen cgroups during `Ctrl-C` never stall teardown), and `service_sup.shutdown_and_join()` cancels timers/probes and terminates all active services against one shared `500 ms` monotonic grace deadline:
   - **Cgroup v2 (direct) services:** sends `SIGTERM` to `-pgid` (preserving `-pgid` even if the leader already exited), then `SIGKILL` at the deadline and blocking-reaps children (with `gen-<epoch>/cgroup.kill` as final backstop).
   - **`--no-cgroup` (`CLONE_NEWPID`) services:** sends `STOP` over each PID 1 init's exclusive control socket (running `kill(-1, SIGTERM)` inside the service PID namespace), escalates at the shared `500 ms` deadline so PID 1 exits and the kernel atomically `SIGKILL`s every remaining descendant, and waits for init teardown before returning.
3. `shutdown_tx` signals `control` thread (closes Unix/HTTP/SSE listeners and drains clients), joins it, and closes `ctrl_efd`.
4. `event_bus.finish_and_join(...)` marks the bus closed, reliably enqueues terminal `sim_down` via blocking send, drops the channel, flushes & joins `event-writer`.
5. `SimCleanup::drop` kills and removes all machine/staging/sim cgroups in parallel (batch `cgroup.kill` + `populated 0` wait) and removes `run_dir/{machines,services,...}` via `remove_tree_nofollow` while holding `lock_fd`.

### Private Mounts & Service Launch (`src/control.rs`, `src/service.rs`)
- **Shared mount helper (`enter_private_mounts_and_cwd`):** Used by both `netsim exec` and `netsim __service-exec`. After `unshare(CLONE_NEWNS)` + `MS_REC | MS_PRIVATE`, pins all source directory FDs (`hosts`, `resolv.conf`, `ep-<epoch>/tmp`, `ep-<epoch>/run`) **before** mounting overlays, bind-mounts private `/tmp` and `/var/run` (or `/run`), resolves and prepares symlinked `/etc/hosts` and `/etc/resolv.conf` targets safely inside the final mount view, restores `orig_cwd` by pathname (`/` fallback), then applies optional `--workdir`.
- **Why services use `netsim __service-exec` instead of public `exec_client`:** Supervised children inherit `netsim up`'s user namespace and `.engine` cgroup. Calling `setns(CLONE_NEWUSER)` on one's own userns returns `EINVAL`, and `base_dir()` without `XDG_RUNTIME_DIR` would resolve `euid=0` (`/tmp/netsim-0`). Instead, `service-sup` spawns single-threaded `netsim __service-exec --fd <sock>` via `std::process::Command` over a `SOCK_SEQPACKET` `socketpair`, asks `Engine::service_attach` directly to validate `(run_id, Running, epoch, pids.max)` and move the child from `.engine` to `gen-<epoch>`, then passes `[net_fd, uts_fd]` + mount paths + `cmd` + payload-only `env` via `SCM_RIGHTS`.
  - **With cgroup v2 enabled (direct path):** `__service-exec` sets `FD_CLOEXEC` on its socket, enters mounts, and calls `execvp` directly (EOF confirms launch; `gen-<epoch>/cgroup.kill` guarantees zero stray descendants).
  - **Under `--no-cgroup` (strict per-service PID namespace containment):** `__service-exec` calls `unshare(CLONE_NEWPID)` and forks a tiny PID 1 init shim that mounts a private `/proc`, watches an exclusive supervisor-lifetime control socket (EOF triggers teardown even if `netsim up` is `kill -9`'d), and forks the payload (which reports its outer-visible PID via `SCM_CREDENTIALS` and confirms `execvp` via `FD_CLOEXEC` EOF on a dedicated socket). When the main payload exits, on `STOP`/EOF, or at the shared `500 ms` grace deadline, PID 1 sends `SIGTERM` (`kill(-1, SIGTERM)` inside the service PID namespace) and exits — triggering atomic kernel `SIGKILL` of every remaining descendant, including `setsid()` double-forking daemons. If `CLONE_NEWPID` or `/proc` mount is denied by container policy, strict launch fails before executing user code.

---

## 3. Packet Path, Multi-NIC Routing & Queue Model

```
TUN read (mid, nic_idx) → Ingress → [switch/router hops: Route → Port enqueue → Arrive] → TUN write (dst_mid, dst_nic)
```

### Routing (`src/route.rs`)
- **3-policy destination model (`RouteDestKind`):**
  - `SwitchInfra`: switch infrastructure `/32`s.
  - `ForwardingMachine`: local IPs of `ip_forward = true` machines (node-wide reachability along minimum-cost live paths).
  - `StrictHostNic`: local IPs of non-forwarding hosts (strict per-NIC delivery; a packet arriving on the wrong NIC of a multi-homed host is rejected rather than silently accepted).
- **Transit-subgraph `|T|`-Dijkstra:** Runs reversed-graph Dijkstra over transit nodes (switches + `ip_forward` machines) using positive per-direction link `cost`. Every minimum-cost next-hop port joins the ECMP set, selected via `SipHash-2-4(src, dst, proto, sport, dport, per_node_salt)` (fragments hash `ip_id`).
- **Gateway default routes:** When `kind = "gateway"` nodes exist, shortest-path weighted default routes (`0.0.0.0/0`) automatically point toward live gateways with failover on link/gateway outages.
- **Reconvergence:** Link up/down bumps `route_epoch` and schedules a delayed recompute (`reconverge`, default `50ms`). Only a recompute whose epoch matches the latest epoch commits (emitting `reconverge_applied`).

### Port Enqueue (`src/port.rs`, model time `t`)
```
if epoch_down                             → drop(down)
if len > mtu: DF && !blackhole            → ICMP frag-needed(mtu) else drop(mtu)
wire = max(len + overhead, min_wire)      # ethernet: +38 B, min 84 B; none: len
pop backlog entries with depart <= t      # explicit deque of (depart, wire) + byte sum
if backlog_bytes + wire > buffer          → drop(queue)
if ecn_k && backlog_bytes > ecn_k && ECT  → mark CE, RFC 1624 incremental checksum fix
depart = max(t, busy_until) + wire*8/bw;  busy_until = depart;  push (depart, wire)
loss (Bernoulli + Gilbert–Elliott) / corrupt dice
arrive = depart + latency + jitter + next.fwd_delay
if !reorder: arrive = max(arrive, last_arrive);  last_arrive = arrive
push Arrive(next, pkt, port.epoch, hop/dst machine epochs) at arrive
duplicate dice                            → enqueue copy through same capacity path
```
- **Epoch & partition safety:** Every in-flight packet carries link epochs plus destination and next-hop machine epochs (`u64::MAX` sentinel when crashed), preventing pre-crash packets from arriving after a machine restarts.
- **Deterministic per-port RNG:** Each port owns a dedicated `ChaCha8Rng` seeded from `(sim_seed, port_id)`.
- **Pcap taps (`src/pcap.rs`):** Post-impairment packet capture on directed ports via bounded channels (`PCAP_CHAN_CAP`); drops increment `pcap_dropped` without stalling the engine.

---

## 4. Engine Loop & Timing (`src/engine.rs`)

- Single-threaded, lock-free `epoll_wait` loop over all TUN FDs, `timerfd` (`CLOCK_MONOTONIC`, absolute ns), `ctrl_efd` (`eventfd`), and `signalfd`.
- Min-heap ordered by `(MonoTime, seq)` with bounded in-flight packet/byte caps (`drop(overload)`).
- `PR_SET_TIMERSLACK = 1`, optional CPU affinity pinning (`core`), optional busy-wait (`spin <= 500us`), and log-linear lateness & TUN-write histograms.
- Control messages (`CtrlMsg`) wake the loop via `ctrl_efd` and are handled inline at `mono_now()`, while heavy work (HTTP serving, SSE streaming, cgroup file reads for `/metrics`, JSONL file writes, service spawning) stays completely off the packet loop.

---

## 5. Built-in Rootless NAT Gateway (`src/gateway.rs`)

- **Namespace boundary:** A short-lived setup thread enters a dedicated gateway network namespace (`netns_gw`) solely to create and configure `tun_gw` (passing its FD back). The gateway worker thread itself runs in the **host network namespace**, so outbound TCP, UDP, DNS, and ICMP sockets use the host's real network stack and routing table directly without host `iptables` or `root`:
  ```text
  [client netns] ─► tun0 ─► Sim/Engine ─► to_gw channel ─► Gateway Worker (host netns) ─► host TCP/UDP/DNS socket ─► Internet
                                        ◄─ from_gw + efd ◄─ (NAT rewrite + RFC 1624 csum) ◄────────────────────────┘
  ```
- **Security policy:** Default `allow_host = false` blocks host local IPs (`getifaddrs`), loopback (`127.0.0.0/8`), RFC1918 (`10/8`, `172.16/12`, `192.168/16`), CGNAT (`100.64/10`), link-local / cloud IMDS (`169.254/16`), multicast, and broadcast while permitting the pinned upstream DNS resolver.
- **Protocol handling:** Zero-crate IPv4 TCP proxy (with RFC 793 RST synthesis and flow quarantine), UDP NAT with idle expiry, DNS forwarding, and ICMP echo NAT with incremental RFC 1624 checksum rewrites. At most one gateway node is allowed per topology; connect it via multiple links/switches for ECMP or cost-weighted path failover.

---

## 5b. Built-in Rootless Shared Network File System (`src/netfs.rs`)

- **Zero extra crates, zero `sudo`, zero `fusermount3`:** Speaks Linux kernel FUSE ABI 7.x directly (`#[repr(C)]` structs verified against `<linux/fuse.h>`) over `/dev/fuse` mounted directly via `mount("netsim-fs", target, "fuse", MS_NOSUID | MS_NODEV, "fd=<fd>,rootmode=40000,user_id=0,group_id=0,allow_other")` inside each mounted machine's unprivileged mount namespace.
- **Persistent per-machine mount namespaces (`__mnt-setup`):** Only created for machines with `[[node.mount]]` / `[[spine_leaf.mount]]` (zero overhead when unused). A short-lived single-threaded helper builds the machine's mount namespace (`/etc/hosts`, `/etc/resolv.conf`, optional private `/tmp`+`/var/run`, isolated `4 MiB` `tmpfs` on `/mnt` when any mount targets `/mnt/...`, and all FUSE mounts), passes `[mnt_fd, fuse_fd_0, ...]` back to `netsim up` over `SCM_RIGHTS` (`MSG_CMSG_CLOEXEC`), and exits. `/dev/fuse` FDs are held exclusively by `MountClientManager` inside `netsim up` and never inherited by any child process.
- **`netsim exec` and `[[service]]` integration:** When `m.mnt` is present, `exec` joins `m.mnt` via `setns(CLONE_NEWNS)` instead of creating a throwaway mount namespace; `--no-cgroup` `CLONE_NEWPID` services join `m.mnt` -> `unshare(CLONE_NEWNS)` + `MS_REC | MS_SLAVE` -> mount private `/proc`, preserving all FUSE mounts alongside strict PID isolation.
- **Dedicated lanes, framing, and fault recovery:** Each mount runs 1 `/dev/fuse` reader (`poll([fuse_fd, wake_efd])`) dispatching into **three isolated worker lanes** — 4 regular data workers (`netfs-w0..3`), 1 dedicated non-blocking control worker (`netfs-ctrl` for `FUSE_RELEASE`, `FUSE_FLUSH`, and `F_UNLCK`), and 4 dedicated blocking-lock workers (`netfs-lk0..3` for `FUSE_SETLKW`) — so saturated blocking locks can never starve unlocks or normal I/O. Every worker connects over client-netns-bound `TCP_NODELAY` sockets to `__netfs-server` inside the storage machine's netns & cgroup (`<server>/gen-<epoch>`). Both client and server use stateful framing (`FrameReader` retains partial bytes across idle timeouts without desynchronizing).
- **Confinement, handle identity, and replay safety:** `__netfs-server` pins its export root as a kernel directory FD (`root_fd`) and executes every lookup, open, truncate, `chmod`, `utimensat`, `mkdir`, `unlink`, `renameat2`, `symlink`, `readlink`, and `link` relative to `root_fd` with `O_NOFOLLOW` / `AT_SYMLINK_NOFOLLOW`, blocking symlink escapes atomically. Each server generates a random 64-bit `incarnation_id` (`HelloAck`), scopes open file handles to `(incarnation_id, client_id, fh)` with inode verification (`ESTALE` on mismatch across restarts), deduplicates same-incarnation mutations via per-client `ReplayCache`, fails ambiguous non-idempotent mutations across restarts with `EIO`, and updates both subtrees atomically on `RENAME_EXCHANGE`. Closing `/dev/fuse` first during `detach_tun` (`fault crash`) and `Engine::teardown` guarantees zero `D`-state hangs even under active partitions or `kill -9`.

---

## 6. Observability: `/metrics`, JSONL Events & Scalable GUI

### Prometheus `/metrics` (`src/metrics.rs`, `src/gui.rs`)
- Served at `GET /metrics` (`text/plain; version=0.0.4; charset=utf-8`) on the GUI port, or standalone on `127.0.0.1:<port>` with `--no-gui --metrics-port <port>` (returns `404` on `/` and `/api/*`).
- Bounded to 4 concurrent scrapes; `Engine::metrics_snapshot` copies only lightweight in-memory counters + `gen_dir` paths, while `spawn_blocking` reads cgroup `cpu.stat` / `memory.current` and formats contiguous 0.0.4 families (`netsim_up`, engine lateness `stat="p50|p99|max"`, port/machine/gateway/service/mount counters and gauges).

### Structured Events (`src/events.rs`, `src/sim.rs`, `src/gui.rs`)
- Single-lock `EventBus` assigns strictly monotonic `seq`, computes `ts_wall_ns = mono_ns + wall_offset_ns` in `i128`, appends to a 256-entry replay ring buffer, broadcasts to `/api/events` SSE (never stalled by a full disk queue), and `try_send`s to a 4096-entry writer channel (`events_dropped` incremented on overflow).
- `Sim` emits committed events directly (`fault_applied`, `fault_cleared`, `reconverge_applied`, `machine_state`, `scenario_started`, `scenario_step`, `scenario_cleared`, `pcap_started`, `pcap_stopped`), combined with `sim_up`, `service_state`, and durable terminal `sim_down`.
- `/api/events` subscribes before snapshotting history, skips duplicates `<= high_water_seq`, honors run-scoped `Last-Event-ID: <run_id>:<seq>`, and emits explicit gap/lag notices.

### Scalable Embedded GUI (`src/gui.rs`, `src/gui.html`)
- Zero-CDN single embedded HTML file (`include_str!`), read-only, strictly safe DOM (`textContent` only).
- **Physical-link rack clustering & readable layout:** Leaf-only single-NIC non-forwarding machines attached to a switch (`count >= 4`) collapse into a single rack card when `topo.nodes.length > 48` (turning a 512-machine `spine_leaf` into **36 SVG cards**), expanding/collapsing individual racks in place while preserving camera transform and exact `TopoNodeJson.machine_index` state mapping. Vertical tier spacing scales dynamically (`156–340 px`) with tier width, dense topologies (`> 24` visible links) automatically thin link strokes/opacity for legibility, and `fitView()` reserves clearance above the floating bottom toolbar.
- **4 Hz (250 ms) incremental SVG updates:** The server samples stats every **250 ms** and pushes ticks over `/api/stats`; SVG elements are constructed only on topology/expansion changes while each tick mutates strokes, widths, fills, and text in place. Includes cursor-anchored wheel zoom, 4 px threshold drag-to-pan, search-and-focus (nodes/IPs/NICs/services), Services card, resilient SSE reconnect on `/api/events`, and an incremental 50-row Live Events feed.

---

## 7. Code Layout & Extension Points

`src/lib.rs` exposes the portable deterministic simulation, topology, routing, port, scenario, metrics, events, pcap, service-state, and netfs modules as a Rust library (`cargo test --doc` verifies embedded usage), while `src/main.rs` is a thin CLI wrapper:

```
src/
├── lib.rs         Public portable library crate root (deterministic core + doc-tests)
├── main.rs        Thin CLI (clap) and subcommand dispatch
├── topo.rs        TOML parsing, spine_leaf expansion, validation, IP allocation, FD budgeting
├── route.rs       3-policy RouteDestKind, |T|-Dijkstra, ECMP tables, gateway default routing
├── port.rs        Directional port queue, framing, ECN, Bernoulli/GE loss, correlated jitter, faults
├── packet.rs      IPv4/TCP/UDP/ICMP header parsing, RFC 1624 checksums, SipHash-2-4 ECMP hash
├── sim.rs         Pure deterministic simulation state machine (step, faults, lifecycle, scenarios, events)
├── engine.rs      Linux epoll event loop, TUN I/O, timerfd, control/attach/metrics snapshots
├── ns.rs          Rootless userns/subuid, parallel netns/utsns/TUN setup, cgroup v2, teardown
├── netlink.rs     Pure-Rust rtnetlink encoder/parser (links, addresses, routes, RTNH_F_ONLINK)
├── gateway.rs     Zero-crate rootless host/NAT gateway (TCP/UDP/DNS/ICMP + destination policy)
├── netfs.rs       Zero-crate rootless FUSE-over-TCP shared filesystem (dir-FD confinement, ReplayCache, LockTable, 3-lane worker pool)
├── service.rs     Declarative [[service]] supervisor, __service-exec + CLONE_NEWPID shim, ready probes, log tail
├── control.rs     Tokio Unix control server, SCM_RIGHTS exec (adopt-before-validate), clients
├── events.rs      Single-lock ordered EventBus, 0o600 JSONL writer, SSE replay/snapshot
├── metrics.rs     Prometheus 0.0.4 exposition formatter & label escaping
├── pcap.rs        Raw-IP (DLT_RAW) libpcap encoder & bounded async sink
├── gui.rs         Axum HTTP/SSE/metrics routers, 4 Hz sampler, topology JSON & tiering
├── gui.html       Embedded pan/zoom + rack-clustered SVG GUI
├── scenario.rs    Timed fault scenario TOML parser
├── doctor.rs      Host preflight checks (read-only by default; opt-in --fix), capacity estimation, --bench
└── bin/loadgen.rs Lightweight TCP traffic generator with validated durations and bounded writes
tests/
└── docs_verify.rs Compile-tested verifier for examples/*.toml, docs/*.md TOML blocks, metrics, ServiceState, links
```

See [docs/contributing.md](docs/contributing.md) for five end-to-end contributor change maps (directional packet fault, new node kind, NetFS op, Prometheus metric, and deterministic embedding).

**Dependencies (`Cargo.toml`):** `clap`, `ipnet`, `libc`, `rand_chacha`, `serde`, `serde_json`, `toml`, plus Linux-only `tokio` (`rt`, `net`, `time`, `sync`, `io-util`, `macros`), `axum` (`http1`, `tokio`, `json`), and `futures-core`.

---

## 8. Milestones

| # | Scope | Status |
|---|---|---|
| 1 | Two-machine rootless netsim, fixed delay, teardown proof & floor benchmarks | Done (`c01bc39`) |
| 2 | Directional port model: bandwidth, framing, buffer, ECN, loss, jitter, PMTU | Done (`51f8042`) |
| 3 | TOML topologies, multi-hop L3 switches, routing, TTL/ICMP, `/etc/hosts`, DNS, `ls` | Done (`e9ac4f4`) |
| 4 | `spine_leaf` generator, SipHash-2-4 ECMP, switch-subgraph Dijkstra, dynamic faults & reconverge | Done (`e7708a7`) |
| 5 | Full fault engine, machine pause/crash/restart lifecycle, timed scenario runner | Done (`e4c0b27`) |
| 6 | `stats --watch`, raw-IP `pcap`, Tokio/Axum control & embedded SVG/SSE GUI | Done (`d8ed177`) |
| 6.5 | `netsim doctor`, TOML `[limits]`, auto-`RLIMIT_NOFILE`, `install.sh`, `stress_bench.sh` | Done (`deacdf4`) |
| 7 | Pure-Rust rtnetlink (`netlink.rs`), parallel boot & TUN/cgroup teardown, exclusive cgroups | Done (`eb24a43`) |
| 8 | Multi-NIC machines (`[[node.nic]]`), `ip_forward` Linux routers/firewalls, `[[node.route]]` | Done (`f5c181e`) |
| 9 | Per-epoch private `/tmp`+`/var/run`, optional `subuid`, cgroup v2 limits/faults, NAT gateway | Done (`37b1e3b`) |
| 10 | Declarative `[[service]]` runner, Prometheus `/metrics`, JSONL + SSE events, scalable GUI | Done (`f7d2d7a`) |
| 10.5 | Strict `--no-cgroup` per-service `CLONE_NEWPID` PID 1 containment & service teardown fixes | Done (`a663972`) |
| Release | Branding, GUI layout polish, live-verified examples, docs & verified GCP (`c3`/`n2`) benchmarks | Done (`cc7a279`) |
| 11 | Built-in rootless FUSE-over-TCP shared network filesystem (`[[share]]`, `[[node.mount]]`, `[[spine_leaf.mount]]`), cross-machine `flock`, `/metrics` | Done |
