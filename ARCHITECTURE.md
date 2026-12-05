# netsim architecture

Run unmodified Linux programs on simulated machines joined by a simulated network (links, switches, routing, faults). Programs use the real kernel TCP/UDP/ICMP stack; only the wires are fake.

Status: design draft. Linux only, IPv4 only, no root needed.

## 1. Concepts

| Term | Meaning |
|---|---|
| sim | One running simulation built from one topology file. Has a name and its own GUI port. Several sims can run at once; their IPs may overlap. |
| machine | A network + UTS namespace with one `tun0`, its IPs, hostname, `/etc/hosts`, `/etc/resolv.conf`. Runs any number of programs; they share its IPs. Never forwards traffic. |
| switch | An L3 switch (as in an L3 Clos fabric): routes, decrements TTL, has an infra IP so `traceroute` shows it. Exists only inside the engine. Also models routers and "the internet". |
| link | Full duplex. Each direction is a **port** with its own queue, bandwidth, latency, jitter, loss, MTU, buffer, ECN threshold, counters. The two directions can differ (asymmetric links). |
| profile | Named link settings, i.e. a cable type: `dc`, `wan`, `cat6`… |
| fault | A temporary change to ports, routes or machines. |

## 2. Processes

```
netsim up topo.toml                      foreground; Ctrl-C = down
└─ engine process (runs as you)
   ├─ user namespace: you are "root" inside, no sudo
   │  ├─ netns web-1   engine holds its tun0 fd
   │  ├─ netns db-1    engine holds its tun0 fd
   │  └─ …
   ├─ engine thread    packets, timers, faults; no async, no locks; pinned to a core
   └─ control thread   tokio: CLI socket, GUI HTTP, scenario clock

netsim exec web-1 -- ./server
└─ joins web-1's cgroup, the sim's user ns, web-1's net + uts ns,
   makes a private mount ns, bind-mounts hosts/resolv.conf, execs ./server
```

Run dir `$XDG_RUNTIME_DIR/netsim/<sim>/` holds `control.sock` and `machines/<m>/{hosts,resolv.conf}`.

**Startup order** (mistakes here fail silently):
1. Parse, expand generators, validate, assign IPs, compute routes. Pure code, no syscalls.
2. Bind `control.sock` and the GUI listener in the host netns. The fds keep working from anywhere.
3. `unshare(CLONE_NEWUSER)` while still single-threaded; write `setgroups=deny`, `uid_map`, `gid_map`.
4. Per machine, use a short-lived thread. Network and UTS namespaces are per thread, so the main thread stays in the host netns. The thread:
   1. calls `unshare(CLONE_NEWNET | CLONE_NEWUTS)`;
   2. opens `/dev/net/tun` and issues `TUNSETIFF` (`IFF_TUN | IFF_NO_PI`, non-blocking, offloads off);
   3. sets the hostname;
   4. runs `ip -batch` (addresses, MTU, `lo` and `tun0` up, `default dev tun0`) and disables IPv6;
   5. opens `/proc/thread-self/ns/{net,uts}` (not `/proc/self`, which is the main thread), hands the three fds back, and exits.
5. Create the machine cgroups (§7).
6. Start the engine and control threads.

**`netsim exec`** is a single-threaded launcher:
1. It asks the engine to begin attaching to `<machine>` over `control.sock`, receiving the run ID and cgroup path.
2. It moves itself into the machine cgroup (§7), re-execing under `systemd-run --user --scope` once if needed.
3. On the same connection, it requests the namespace fds. The engine verifies peer cgroup membership via `SO_PEERCRED` and that shutdown has not started, then replies with userns, netns and utsns fds via `SCM_RIGHTS` (received with `MSG_CMSG_CLOEXEC`).
4. It calls `setns` on the userns first, then netns, then utsns.
5. It calls `unshare(CLONE_NEWNS)` and makes `/` recursively private, then bind-mounts `hosts` and `resolv.conf`.
6. It calls `execvp`.

When the engine exits, the tun fds close and every machine loses its network at once.

## 3. Packet path

```
tun read → Ingress event → route → port enqueue → Arrive event at next node → … → tun write
```

**Arrival at node N, model time t**
1. If N is a machine and `dst` is one of its IPs, write to its tun.
2. If a partition or crash fault separates the `src` and `dst` machines, drop.
3. If N is a switch with TTL ≤ 1, send ICMP time-exceeded. Otherwise decrement TTL and fix the checksum incrementally.
4. Look up `dst` (a /32) in N's table to get the set of equal-cost ports. Pick one with `hash(src, dst, proto, sport, dport, salt_N)`.
   - The per-switch salt avoids hash polarisation across tiers.
   - Fragments hash `ip_id` instead of ports, so every fragment of a datagram takes the same path.
   - No route → ICMP net-unreachable.
5. Enqueue on that port.

**Port enqueue** (one link direction; all times are model time)
```
if epoch_down                            → drop(down)
if len > mtu: DF && !blackhole           → ICMP frag-needed(mtu) else drop(mtu)
wire = max(len + overhead, min_wire)     # ethernet framing: +38 B, min 84 B
pop backlog entries with depart <= t     # backlog = deque of (depart, wire) + running byte sum,
                                         #   includes the packet being sent
if backlog_bytes + wire > buffer         → drop(queue)              # tail drop
if ecn_k && backlog_bytes > ecn_k && ECT → mark CE, fix checksum
depart = max(t, busy_until) + wire*8/bw;  busy_until = depart;  push (depart, wire)
loss / corrupt dice                      # after using capacity: a lost packet still used the wire
arrive = depart + latency + jitter + next.fwd_delay     # jitter ≥ 0, so latency is the minimum
if !reorder: arrive = max(arrive, last_arrive);  last_arrive = arrive
push Arrive(next, pkt, port.epoch) at arrive
duplicate dice                           → enqueue a copy the same way (uses capacity again)
```
- **Explicit backlog.** Backlog bytes are tracked explicitly rather than inferred from `busy_until`, so they stay correct when the bandwidth changes. After a throttle, packets already queued keep their departure times, and new packets use the new rate.
- **Link down** increments `epoch`. Queued and in-flight packets carrying an old epoch are dropped on arrival, as when a cable is cut.
- **Randomness.** Each port has its own ChaCha RNG seeded with `sim seed + port id`, so traffic on one link never changes the drops on another.
- **Jitter** is drawn from `jitter_dist` (`exp` by default, `pareto`, `uniform`) with mean `jitter` and netem-style correlation `jitter_corr` (0–1). Keeping FIFO order by clamping makes back-to-back bursts under heavy uncorrelated jitter; M2 measures the delivered distribution.

**Model time vs wall time.** Every input (tun reads, control commands) becomes an event in one time-ordered heap. A packet read at 101 µs therefore never takes a port before an arrival due at 100 µs. Queue math uses each event's scheduled time, so the model stays exact even when the engine wakes late. The wall clock is read only when stamping ingress, and when waiting to write to a tun.

**ICMP rules (RFC 1812).** Errors are injected as Arrive events at the switch that raised them, so they pass through the simulated queues like any other packet. They quote the original IP header plus 8 bytes, and frag-needed carries the next-hop MTU. No error is ever sent about an ICMP error or a non-initial fragment.

**No fragmentation in the engine.** A DF-clear packet that is bigger than a later link's MTU is dropped and counted as `drop(frag)`. This is rare: Linux sets DF on TCP and UDP by default.

## 4. Engine loop

```
loop:
  epoll_wait(tun fds, timerfd, control eventfd, signalfd)   # level-triggered
  each readable tun: read ≤ 64 packets, stamp each read with mono_now() → push Ingress(node, pkt)
  drain ≤ 64 control requests → push Control(msg) at mono_now()
  handle heap events with time <= mono_now() (≤ 4096, then refresh and loop)
  rearm timerfd (absolute CLOCK_MONOTONIC, ns) for heap.peek()
  every 100 ms: publish stats snapshot to control thread
```

- **Heap:** min-heap ordered by `(at, seq)`. `seq` keeps FIFO order for equal times. In-flight packet bytes/count are capped (`drop(overload)`).
- **Fairness:** with level-triggered epoll, a tun not fully drained in one round is simply ready again next round.
- **Timer and core:** `PR_SET_TIMERSLACK = 1` (the default slack is 50 µs). The engine thread is pinned to `core`. Optional `spin = "20us"` wakes early and busy-waits (periodically polling epoll) for µs precision, at the cost of that core.
- **Lateness:** delivery dispatch lateness (handled time − scheduled time) is recorded per packet and shown in stats.
- **Tun write `EAGAIN`** → drop(host), counted; short write → drop(short_write).

## 5. Timing accuracy

Moving a packet through the kernel and in or out of a tun costs real time, called the **floor**. It is paid once per delivery, not per hop, because hops inside the engine are only events.

**Measured, not assumed (M1).** Two machines run ping over a zero-delay link, idle and with competing iperf3 traffic. We report the endpoint RTT p50/p99, engine lateness, packet rate and host drops. This tells us which delays we can honour:
- **WAN (ms):** expected accurate within the measured load envelope.
- **Queueing (≥100 µs):** expected accurate.
- **µs fabric links:** model parameters only, until measurements give an error bound.

**Compensation** (`compensate = true`, off by default) schedules the final delivery event `floor_p50` early, never earlier than ingress. It corrects the mean but not the spread, and is only worth turning on once M1 shows the floor is stable.

## 6. Routing

- **Destinations:** route entries are /32s, one per machine IP and one per switch infra IP. Subnets are only for handing out addresses.
- **Shortest-path ECMP:** for each destination, Dijkstra runs on the reversed graph over per-direction `cost` (must be > 0; default 1, i.e. hop count, as in DC BGP fabrics). Every port on a shortest path joins the ECMP set. This is not Internet policy routing.
- **Failures:** link down or up bumps a route epoch and schedules a recompute after `reconverge` (default `50ms`). Only a recompute whose epoch is still current applies, so overlapping flaps cannot install stale routes. Until then, packets hashed onto a dead link are dropped, as in real fabrics before BFD/BGP converge.

## 7. Faults

| Fault | Target | Effect |
|---|---|---|
| `down`, `flap` | link | both ports drop; reroute after `reconverge` |
| `loss` | link | Bernoulli `p`, or Gilbert–Elliott bursts (`p_bad`, `p_good`, `loss_bad`) |
| `corrupt`, `duplicate` | link | flip a random payload byte; send twice |
| `reorder` | link | extra delay on fraction `p`, exempt from FIFO |
| `delay`, `jitter` | link | added to latency |
| `throttle` | link | override bandwidth |
| `mtu`, `blackhole` | link | lower MTU; blackhole drops silently, no ICMP |
| `partition` | groups of machines | drop between groups |
| `pause`, `resume` | machine | `cgroup.freeze`, then wait for `frozen 1` in `cgroup.events`. The kernel keeps ACKing (window goes to zero as buffers fill), like a long GC pause. |
| `crash` | machine | Power loss, in this order: (1) drop all its traffic, so no FIN/RST escapes; (2) `cgroup.kill`, then wait for `populated 0`; (3) close its tun and namespaces, so the kernel's socket state disappears. |
| `restart` | machine | Fresh namespaces and tun with the same IPs and hostname. Like a rebooted kernel, it answers packets for old connections with RST. Programs are started again with `netsim exec`. |
| `isolate` | machine | its link down, no reroute |

- **Effective settings** of a port are its base settings plus every active fault, recomputed whenever a fault starts or ends. An expiring fault can therefore never restore stale values.
- **Sources:** `netsim fault …` (live) or `netsim scenario run chaos.toml` (time 0 = when the command runs).
- **Cgroups:**
  - Moving a process into a machine cgroup needs write access to `cgroup.procs` at the common ancestor of where it is and where it goes.
  - So `netsim up` and `netsim exec` re-run themselves under `systemd-run --user --scope`. Both then live under the user's delegated `user@<uid>.service`, and the engine's scope (`Delegate=yes`) holds `netsim/<sim>/<machine>`.
  - Without a systemd user instance, pause and crash are disabled with a warning. This is verified from an SSH login in M5.

## 8. Topology file

```toml
name = "lab"
seed = 42
gui_port = 7700              # optional; else first free port from 7700
core = 3                     # optional; engine thread CPU
infra = "100.64.0.0/16"      # switch IPs for ICMP / traceroute
dns = "dc1.leaf-1.host-1"    # optional, see below

[profile.dc]
bandwidth = "10Gbps"
latency = "2us"
mtu = 9000
buffer = "1MB"
ecn_k = "100KB"

[profile.wan]
bandwidth = "100Mbps"
latency = "40ms"
jitter = "10ms"
jitter_corr = 0.5
loss = "0.1%"

[[spine_leaf]]               # → dc1.spine-1..2, dc1.leaf-1..4, dc1.leaf-N.host-1..8
name = "dc1"
spines = 2
leaves = 4
hosts_per_leaf = 8
subnet = "10.0.0.0/16"       # one /24 per leaf, hosts from .10
ips = "sequential"           # or "random" (seeded)
uplink = "dc"                # leaf ↔ spine
downlink = "dc"              # host ↔ leaf

[[node]]
name = "internet"
kind = "switch"
fwd_delay = "0us"

[[node]]
name = "office"
kind = "machine"
ip = "192.168.1.20/24"

[[link]]
between = ["office", "internet"]
profile = "wan"
a_to_b = { bandwidth = "20Mbps" }   # asymmetric: office upload is slower

[[link]]
between = ["internet", "dc1.spine-1"]
profile = "wan"
cost = 10
```

- **Rules:** names are unique, machine IPs must lie inside their subnet, and costs must be > 0. Errors name the file line.
- **Units:** `Gbps Mbps Kbps`, `s ms us ns`, `%`, `KB MB`.
- **Defaults:** bandwidth `1Gbps`, latency/jitter/loss `0`, `jitter_dist = "exp"`, mtu `1500`, buffer `512KB`, ecn off, `framing = "ethernet"` (`"none"` = raw IP size), switch `fwd_delay` `1us`.
- **Name lookup without `dns`:** every machine's `/etc/hosts` lists all machines.
- **With `dns`:** `/etc/hosts` lists only the machine itself, and `resolv.conf` points at the DNS machine. You run any DNS server there (dnsmasq, CoreDNS), so lookups cross the simulated network. netsim has no DNS server of its own.

## 9. GUI

- **Where:** served by the control thread on `127.0.0.1:<gui_port>`; `up` prints the URL. Each sim has its own port. From another computer: `ssh -L 7700:localhost:7700 kali`.
- **Build:** one HTML file embedded in the binary (`include_str!`), plain JS + SVG, no build step.
- **API:**
  - `GET /api/topology`: nodes with tier, plus links.
  - `GET /api/stats`: server-sent events, 4 per second. Per port: rate, utilisation, backlog, drops by reason, ECN marks. Also machine states, active faults, floor and lateness.
- **View:**
  - Tiers run top to bottom: generators set the tier, and manual nodes get BFS depth from machines.
  - Each link's width grows with log(bandwidth). Its colour follows utilisation (green → amber → red), it turns dashed red when down, and each direction has a queue-fill bar.
  - Clicking a link shows 60 s sparklines.
  - Read-only in v1.

## 10. CLI

```
netsim up topo.toml [--gui-port N]
netsim exec <machine> -- <cmd…>
netsim fault <kind> <target…> [params] | netsim fault ls | netsim fault clear
netsim scenario run chaos.toml
netsim stats [--watch]
netsim pcap <a> <b>            # raw-IP pcap of port a→b on stdout; | wireshark -k -i -
netsim ls                      # running sims
```
`--sim <name>` selects a sim when more than one is running. Control protocol: newline-delimited JSON on `control.sock`; fds are passed via `SCM_RIGHTS`.

## 11. Code layout

```
src/main.rs     CLI (clap)
src/topo.rs     TOML → model: expand, validate, assign IPs
src/route.rs    Dijkstra + ECMP tables
src/ns.rs       userns, netns, tun, cgroup, exec
src/engine.rs   event loop, ports, faults
src/packet.rs   IPv4/TCP/UDP header read, checksum fix, ICMP build
src/control.rs  control socket, scenario clock, stats
src/gui.rs      HTTP + SSE;  src/gui.html
src/pcap.rs
```

- **Dependencies:** clap, serde, toml, serde_json, ipnet, nix, rand_chacha, tokio + axum (control thread only). TUN ioctl, pcap and header parsing are a few lines each and are written by hand.
- **Tests:** topo/route/port math are pure functions, so their unit tests run on any OS. Namespace and engine tests run on Linux: ping RTT, iperf3 bandwidth, fault scenarios.

## 12. Not in v1

- IPv6.
- Layer 2 (Ethernet, ARP, VLAN, broadcast; switches that don't decrement TTL).
- More than one interface per machine, so no dual-homed servers and no NAT gateways.
- Fragmentation in the engine.
- Shared-buffer switches.
- Policers / token buckets.
- PFC / lossless Ethernet.
- Wi-Fi and cellular shared-medium contention.
- Faults driven from the GUI.
- macOS and Windows.

## 13. Milestones

| # | Scope | Done when |
|---|---|---|
| 1 | Two machines, one link, fixed delay, measurements | two programs started by separate `netsim exec` talk both ways; Ctrl-C leaves no namespaces, cgroups or files behind; idle and loaded RTT p50/p99 recorded against a zero-delay baseline |
| 2 | Port model: bandwidth, framing, buffer, ECN, loss, jitter, MTU | iperf3 within 5% of set bandwidth; delivered delay and loss-run distributions match the config; ping under load shows queueing delay |
| 3 | Topology file, switches, routing, TTL/ICMP, `/etc/hosts` | every machine pings every other; `traceroute` lists the switches |
| 4 | `spine_leaf`, ECMP, reconverge | flows spread over spines; a spine failure drops, then recovers |
| 5 | Faults (CLI + scenario), pause/crash from an SSH login | a partition breaks and heals a TCP connection on schedule; incast with DCTCP shows CE marks |
| 6 | Stats, pcap, GUI | GUI shows link load moving during iperf3; Wireshark opens a capture |
