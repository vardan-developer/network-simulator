# Shared Network Storage (NetFS)

`netsim` includes a rootless FUSE-over-TCP network filesystem (`[[share]]` and `[[node.mount]]`). A designated storage machine exports a directory over TCP inside its simulated network namespace, and client machines mount it via `/dev/fuse` inside their own mount namespaces — **no root, no NFS daemon, no `mount -t nfs`, and no host setup**.

Because the client-to-server RPC transport runs over a real TCP connection inside the client's simulated network namespace, file I/O experiences your topology's real link latency, jitter, bandwidth caps, packet loss, partitions, and storage crashes/restarts.

---

## Try It First: Cross-Machine Reads, Latency, and Partitions

Prerequisite: `/dev/fuse` must be readable and writable by your user (verify with `netsim doctor`).

**Terminal 1:**

```bash
netsim up examples/shared_storage.toml
```

**Terminal 2** — write from `worker-1`, read from `worker-2` (over a `20 ms` WAN link) and `reader` (`read_only = true`):

```bash
netsim exec --sim shared-fs worker-1 -- sh -c 'echo "hello from worker-1" > /mnt/shared/note.txt'
netsim exec --sim shared-fs worker-2 -- cat /mnt/shared/note.txt
netsim exec --sim shared-fs reader   -- cat /mnt/shared/note.txt
netsim exec --sim shared-fs reader   -- touch /mnt/shared/blocked   # fails with Read-only file system (EROFS)
```

Now inject **+40 ms one-way delay** (+80 ms RTT) on the `storage <-> sw` link and time an uncached read:

```bash
netsim fault delay --sim shared-fs storage sw 40ms
netsim exec --sim shared-fs worker-1 -- sh -c 'time cat /mnt/shared/note.txt'
netsim fault clear --sim shared-fs
```

Now test a **partition** comparing `soft` (`timeout = "2s"`) against `hard` recovery:

```bash
netsim fault partition --sim shared-fs storage worker-1,worker-2,soft-client

# `soft-client` fails with ETIMEDOUT after ~2 seconds
netsim exec --sim shared-fs soft-client -- cat /mnt/shared/note.txt

# Heal the partition; `worker-1` (`hard` mount) succeeds cleanly
netsim fault clear --sim shared-fs
netsim exec --sim shared-fs worker-1 -- cat /mnt/shared/note.txt
```

---

## Uncached vs Metadata-Cached Behavior

Not every single POSIX syscall generates a network round-trip on the wire:

- **Default (`cache = "none"`):** FUSE sets `FOPEN_DIRECT_IO` and `0 s` entry/attribute TTLs. An uncached `stat` or `read` sends a `Getattr`/`Lookup`/`Open`/`Read` RPC over TCP to the storage machine, so each remote RPC pays the full simulated link RTT and bandwidth limit. Local FUSE bookkeeping opcodes (`FUSE_INIT`, `FUSE_FORGET`, `FUSE_ACCESS`) are still answered locally without hitting the network.
- **Metadata caching (`cache = "metadata"`):** FUSE caches directory entry lookups and file attributes for a **1-second kernel TTL** and enables kernel page-cache readahead. A cold lookup hits the simulated network; repeated `stat`/`lookup` calls on the same path within 1 second are answered locally by the Linux kernel without an RPC.

---

## TOML Configuration

```toml
name = "storage-lab"

[[node]]
name = "sw"
kind = "switch"

[[node]]
name = "storage"
kind = "machine"
ip = "10.20.0.10/24"

[[node]]
name = "worker"
kind = "machine"
ip = "10.20.0.11/24"
  [[node.mount]]
  share = "data"
  path = "/mnt/shared"
  mode = "hard"          # "hard" (default) | "soft"
  timeout = "5s"         # validated range: 50ms ..= 300s
  cache = "none"         # "none" (default) | "metadata"
  read_only = false

[[link]]
between = ["storage", "sw"]
bandwidth = "1Gbps"
latency = "1ms"

[[link]]
between = ["worker", "sw"]
bandwidth = "100Mbps"
latency = "10ms"

[[share]]
name = "data"
server = "storage"
# source = "/path/to/host/dir"   # optional; omit for clean ephemeral per-run directory
port = 20490                     # optional; auto-allocated from 20490+ if omitted
read_only = false
```

You can also attach `[[spine_leaf.mount]]` inside any `[[spine_leaf]]` block to mount a share across every expanded host automatically.

### Mount Timeout & Failure Semantics

| Parameter | Valid range | Default | Behavior |
|---|---|---|---|
| `mode` | `"hard"` \| `"soft"` | `"hard"` | `"hard"` retries across partitions and storage restarts until the operation completes (or is interrupted by `SIGINT`). `"soft"` fails with `ETIMEDOUT` once the syscall's elapsed time reaches `timeout`. |
| `timeout` | **`50ms` ..= `300s`** | `"5s"` | Per-RPC attempt deadline (for `"hard"`, triggers socket reconnect + retry) AND overall failure deadline (for `"soft"`, returns `ETIMEDOUT`). Because one high-level syscall like `cat` issues multiple RPCs (`Lookup`, `Open`, `Read`, `Release`), total wall time can be a small multiple of one RPC timeout on slow links. |
| `cache` | `"none"` \| `"metadata"` | `"none"` | Controls FUSE `DIRECT_IO` and kernel entry/attribute TTL (`0 s` vs `1 s`). |
| `read_only` | bool | `false` | Enforces `EROFS` on writes even if the underlying `[[share]]` is writable. |

---

## Security & Integrity Guarantees

`netsim`'s NetFS implementation enforces strict confinement and crash-recovery invariants:

1. **Directory-FD export confinement (`O_NOFOLLOW`):** The storage server pins the export directory as a kernel directory file descriptor (`root_fd`) and walks every path component with `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` and `fstatat(..., AT_SYMLINK_NOFOLLOW)`. Symlinks pointing outside the export directory can never be opened, truncated, or `chmod`'d on the host, while symlinks *inside* the export still work normally because Linux kernel FUSE resolves symlinks on the client via `Readlink`.
2. **Incarnation & inode handle binding:** Each storage server instance generates a random 64-bit `incarnation_id` returned in `HelloAck`. Open file handles are scoped to `(incarnation_id, client_id, fh)`. After a storage server crash and restart, a stale handle from an earlier incarnation can never write to or close a newly opened file on the restarted server; path recovery only succeeds if the pinned inode matches, otherwise returning `ESTALE`.
3. **Mutation replay deduplication:** Client RPCs carry monotonic `req_id` values. Within the same server incarnation, mutating RPCs (`Create`, `Write`, `Setattr`, `Mkdir`, `Unlink`, `Rmdir`, `Rename`, `Symlink`, `Link`, and `O_TRUNC` opens) are deduplicated via a bounded per-client FIFO `ReplayCache` so a dropped TCP reply never duplicates an `O_APPEND` write or turns a completed `Rename` into `ENOENT`. If a non-idempotent mutation's reply is lost across a *server restart* (different `incarnation_id`), the client returns `EIO` instead of guessing.
4. **Dedicated control and lock worker lanes:** Each mount runs three separate worker pools — 4 data workers, 1 dedicated non-blocking control worker (`FUSE_RELEASE`, `FUSE_FLUSH`, and `F_UNLCK`), and 4 dedicated blocking-lock workers (`FUSE_SETLKW`) — plus server-side peer-disconnect cancellation. Saturated blocking `flock`/`fcntl` waiters can never starve unlocks, closes, or regular file I/O.
5. **Atomic `renameat2` flags:** Supports `RENAME_NOREPLACE` and `RENAME_EXCHANGE` (atomically swapping both cached subtrees in the client's `InodeTable`), rejecting unknown flags with `EINVAL`.

---

## Observability

Per-mount counters are exported automatically at `/metrics`:

- `netsim_mount_ops_total`
- `netsim_mount_errors_total`
- `netsim_mount_bytes_total` (`dir="read"` and `dir="write"`)
- `netsim_mount_reconnects_total`
