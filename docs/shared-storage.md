# Shared Network File System (`[[share]]`)

`netsim` includes a built-in, rootless **FUSE-over-TCP** shared network file system so real, unmodified binaries can read, write, and lock files on a shared mount (for example `/mnt/shared`) served by a designated storage machine inside your simulated topology.

Unlike a local bind mount, **every file syscall (`stat`, `open`, `read`, `write`, `fsync`, `rename`, `flock`) travels as real TCP traffic over `netsim`'s simulated network** between the client machine and the storage server machine. That means file I/O automatically experiences:

- **Real link latency & jitter** (e.g., a 30 ms link adds ~60 ms RTT per round-trip)
- **Real bandwidth throttling, tail-drop buffers, and packet loss**
- **Real partitions and `iptables` rules** (`soft` mounts fail with `ETIMEDOUT`; `hard` mounts block and transparently recover when healed)
- **Real storage machine faults** (`fault pause storage` freezes I/O; `fault crash storage` + `fault restart storage` drops connections and transparently reconnects once the server restarts, preserving data)
- **Zero `sudo`, zero host `/mnt` pollution, and zero `D`-state teardown hangs** (closing `/dev/fuse` wakes any blocked callers immediately with `ENOTCONN`)

---

## 1. Prerequisites

The host only needs read/write access to `/dev/fuse` (standard on most Linux desktops/VMs with `fuse3` or `fuse`). Run `netsim doctor` to verify:

```bash
netsim doctor
# [ ok ] fuse        /dev/fuse is readable and writable ([[share]] network FS ready)
```

No `fusermount3`, no `nfs-kernel-server`, and no `sudo` are required.

---

## 2. Defining a Share & Client Mounts

Declare a storage server export with `[[share]]`, and mount it on client machines with `[[node.mount]]` (or on every host in a fabric with `[[spine_leaf.mount]]`):

```toml
name = "shared-fs"

[[node]]
name = "sw"
kind = "switch"

[[node]]
name = "storage"
kind = "machine"
ip = "10.20.0.10/24"

[[node]]
name = "worker-1"
kind = "machine"
ip = "10.20.0.11/24"
  [[node.mount]]
  share = "cluster-data"
  path = "/mnt/shared"

[[node]]
name = "worker-2"
kind = "machine"
ip = "10.20.0.12/24"
  [[node.mount]]
  share = "cluster-data"
  path = "/mnt/shared"
  mode = "soft"
  timeout = "2s"

[[link]]
between = ["storage", "sw"]
bandwidth = "1Gbps"
latency = "1ms"

[[link]]
between = ["worker-1", "sw"]
bandwidth = "1Gbps"
latency = "1ms"

[[link]]
between = ["worker-2", "sw"]
bandwidth = "25Mbps"
latency = "20ms"

[[share]]
name = "cluster-data"
server = "storage"
# source = "/path/to/host/dir"   # optional: host dir (persists across runs); omit for ephemeral dir
port = 20490                     # optional: auto-allocated from 20490 if omitted
read_only = false                # optional: export read-only to all clients
```

Boot the included example [`examples/shared_storage.toml`](../examples/shared_storage.toml):

```bash
netsim up examples/shared_storage.toml
```

Then run normal commands or `[[service]]` processes inside the client machines:

```bash
netsim exec --sim shared-fs worker-1 -- sh -c 'echo hello > /mnt/shared/test.txt'
netsim exec --sim shared-fs worker-2 -- cat /mnt/shared/test.txt
# hello

# Host /mnt is never touched:
ls /mnt/shared
# ls: cannot access '/mnt/shared': No such file or directory
```

---

## 3. Configuration Reference

### `[[share]]` Fields

| Field | Default | Description |
|---|---|---|
| `name` | *(required)* | Unique share name (`1..=64` chars, `[A-Za-z0-9._-]`). Up to `64` shares per sim. |
| `server` | *(required)* | Name of the `kind = "machine"` node that hosts the TCP storage server. |
| `source` | *(ephemeral)* | Optional existing host directory to export. If omitted, `netsim` creates a fresh ephemeral `0o700` directory under `<run_dir>/shares/<name>` and removes it on teardown. Host `source` directories are **never** deleted by `netsim`. |
| `port` | auto (`20490+`) | TCP listening port inside the `server` machine's network namespace (`1..=65535`, unique per server machine). |
| `read_only` | `false` | If `true`, all clients receive `EROFS` on writes/mutations even if their mount sets `read_only = false`. |

### `[[node.mount]]` and `[[spine_leaf.mount]]` Fields

Up to `16` mounts per machine are supported.

| Field | Default | Description |
|---|---|---|
| `share` | *(required)* | Name of a declared `[[share]]`. |
| `path` | *(required)* | Canonical absolute mountpoint inside the client machine (e.g., `/mnt/shared` or `/mnt/data/logs`). Cannot overlap another mount on the same machine or target reserved paths (`/`, `/proc`, `/sys`, `/dev`, `/etc`, `/tmp`, `/run`, `/var/run`, `/mnt`). |
| `mode` | `"hard"` | `"hard"` (NFS-like: retries across partitions/server restarts until healed or interrupted) or `"soft"` (returns `ETIMEDOUT` once `timeout` expires). |
| `timeout` | `"5s"` | Per-attempt retry deadline (`hard`) or total syscall timeout (`soft`), e.g. `"500ms"`, `"2s"`, `"10s"`. Must be `> 0`. |
| `cache` | `"none"` | `"none"` (default: `FOPEN_DIRECT_IO` + `0 s` entry/attr TTL — every op hits the network for maximum fidelity) or `"metadata"` (`1 s` entry/attr TTL + page cache for lower metadata overhead). |
| `read_only` | `false` | Mount read-only (`MS_RDONLY` + `EROFS` on mutations) for this client. |

### Mounting Across an Entire Clos Fabric (`[[spine_leaf.mount]]`)

Attach a shared mount to every generated host in a `[[spine_leaf]]` block without repeating `[[node.mount]]`:

```toml
[[spine_leaf]]
name = "dc"
spines = 2
leaves = 4
hosts_per_leaf = 8
subnet = "10.0.0.0/16"

  [[spine_leaf.mount]]
  share = "cluster-data"
  path = "/mnt/shared"
  cache = "metadata"
```

> **Path creation note:** Whenever a machine has any mount under `/mnt/...`, `netsim` overlays `/mnt` inside that machine's private mount namespace with an isolated `4 MiB` `tmpfs` so arbitrary `/mnt/<subpath>` directories can be created rootlessly without touching the host's `/mnt`. For mount paths outside `/mnt/...`, the target directory must either already exist or be writable by your user.

---

## 4. Supported POSIX Semantics & Distributed Locking

Every mounted machine shares a **persistent mount namespace** (`m.mnt`) across `netsim exec`, declarative `[[service]]` processes (both cgroup v2 and `--no-cgroup` `CLONE_NEWPID` modes), and `private_dirs` (`/tmp` + `/var/run`).

Supported operations:
- **Files & directories:** `stat`/`lstat`, `open`, `create` (`O_CREAT`, `O_EXCL`, `O_TRUNC`, `O_APPEND`), `read`, `write`, `fsync`/`fdatasync`, `readdir`, `mkdir`, `rmdir`, `unlink`, `rename`/`renameat2`, `chmod`, `truncate`, `utimensat`, `statfs` (`df`).
- **Links:** symlinks (`ln -s`, `readlink`) and hard links (`ln`). Intermediate symlinks on the server are strictly confined inside the share root (`EACCES` on escape attempts).
- **Cross-machine advisory locks (`flock` & `fcntl`):** Handled centrally on the storage server with shared/exclusive range semantics, blocking wait (`FUSE_SETLKW`), and automatic release if a client machine crashes or disconnects.

```bash
# Machine 1 acquires an exclusive lock for 5 seconds:
netsim exec --sim shared-fs worker-1 -- flock -x /mnt/shared/job.lock sleep 5 &

# Machine 2 immediately sees the conflict with non-blocking flock:
netsim exec --sim shared-fs worker-2 -- flock -n -x /mnt/shared/job.lock echo acquired
# (exits non-zero until worker-1 releases the lock)
```

> **Distributed-FS tip:** Because `cache = "none"` sends `CREATE` and `WRITE` as real separate network round-trips, a fast reader polling `test -f /mnt/shared/flag` can observe a 0-byte file before a high-latency writer's `WRITE` packet arrives — just like real NFS. Use atomic write-then-rename (`write tmp && mv tmp flag`) for lock-free signaling across machines.

---

## 5. Testing Network & Storage Faults Against File I/O

Because the storage server runs inside the `server` machine's network namespace and cgroup (`<machine>/gen-<epoch>`), every `netsim fault` command works naturally against file I/O:

### Latency & Bandwidth Throttling
```bash
# Inject +40ms one-way delay (+80ms RTT) on the storage link:
netsim fault --sim shared-fs delay storage sw 40ms

# Throttle storage bandwidth to 5 Mbps:
netsim fault --sim shared-fs throttle storage sw 5Mbps
```

### Network Partitions (`soft` vs `hard`)
```bash
# Partition the storage server from all clients:
netsim fault --sim shared-fs partition storage worker-1,worker-2,reader,soft-client

# Soft mount (timeout = "2s") fails cleanly with ETIMEDOUT:
netsim exec --sim shared-fs soft-client -- cat /mnt/shared/test.txt
# cat: /mnt/shared/test.txt: Connection timed out

# Hard mount blocks until the partition heals, then succeeds automatically:
netsim exec --sim shared-fs worker-1 -- cat /mnt/shared/test.txt &
sleep 3
netsim fault --sim shared-fs clear
# hello
```

### Storage Freeze (`pause`/`resume`) and Crash Recovery (`crash`/`restart`)
```bash
# Freeze the storage server's cgroup — client file I/O stalls without losing TCP state:
netsim fault --sim shared-fs pause storage
netsim fault --sim shared-fs resume storage

# Kill the storage machine & bring it back — data in the backing dir persists,
# netsim auto-respawns the storage server, and hard clients reconnect transparently:
netsim fault --sim shared-fs crash storage
netsim fault --sim shared-fs restart storage
```

### Packet Capture & Firewall Rules
Because share traffic is normal IPv4 TCP on `server_ip:port` (default `20490`), you can capture it with `netsim pcap storage sw | tcpdump -nn -r -` or drop/reject it with `iptables` inside a multi-NIC router.

---

## 6. Prometheus Metrics

Every active client mount automatically exports Prometheus counters at `GET /metrics` (on the GUI port or `--no-gui --metrics-port`):

| Metric | Type | Labels | Description |
|---|---|---|---|
| `netsim_mount_ops_total` | counter | `sim`, `machine`, `share`, `path` | Total FUSE operations serviced for this mount |
| `netsim_mount_errors_total` | counter | `sim`, `machine`, `share`, `path` | Transport/timeout errors (e.g., `soft` `ETIMEDOUT`) |
| `netsim_mount_bytes_total` | counter | `sim`, `machine`, `share`, `path`, `dir="read\|write"` | Total file payload bytes read or written over TCP |
| `netsim_mount_reconnects_total` | counter | `sim`, `machine`, `share`, `path` | TCP reconnect attempts to the storage server |

---

**Next:** [Benchmarks & Scaling →](benchmarks.md)
