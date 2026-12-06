#!/usr/bin/env bash
set -u

usage() {
    cat <<'EOF'
Usage: scripts/stress_bench.sh [--sizes "10,50,100,250,500"] [--max-machines N] [--duration SECS] [--out FILE]
EOF
}

SIZES="10,50,100,250,500,1000"
MAX_MACHINES=""
DURATION="3"
OUT_FILE=""

while [ $# -gt 0 ]; do
    case "$1" in
        --sizes)
            [ $# -ge 2 ] || { echo "stress_bench.sh: --sizes requires a value" >&2; exit 2; }
            SIZES="$2"
            shift 2
            ;;
        --sizes=*)
            SIZES="${1#--sizes=}"
            shift
            ;;
        --max-machines)
            [ $# -ge 2 ] || { echo "stress_bench.sh: --max-machines requires a number" >&2; exit 2; }
            MAX_MACHINES="$2"
            shift 2
            ;;
        --max-machines=*)
            MAX_MACHINES="${1#--max-machines=}"
            shift
            ;;
        --duration)
            [ $# -ge 2 ] || { echo "stress_bench.sh: --duration requires seconds" >&2; exit 2; }
            DURATION="$2"
            shift 2
            ;;
        --duration=*)
            DURATION="${1#--duration=}"
            shift
            ;;
        --out)
            [ $# -ge 2 ] || { echo "stress_bench.sh: --out requires a file path" >&2; exit 2; }
            OUT_FILE="$2"
            shift 2
            ;;
        --out=*)
            OUT_FILE="${1#--out=}"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "stress_bench.sh: unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ "$(uname -s)" != "Linux" ]; then
    echo "stress_bench.sh: Linux required" >&2
    exit 1
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib_common.sh
source "$ROOT/scripts/lib_common.sh"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
NETSIM="${NETSIM_BIN:-$TARGET_DIR/release/netsim}"
LOADGEN="${LOADGEN_BIN:-$TARGET_DIR/release/loadgen}"

if [ ! -x "$NETSIM" ]; then
    NETSIM="$(command -v netsim 2>/dev/null || true)"
fi
if [ ! -x "$LOADGEN" ]; then
    LOADGEN="$(command -v loadgen 2>/dev/null || true)"
fi

if [ ! -x "${NETSIM:-}" ] || [ ! -x "${LOADGEN:-}" ]; then
    echo "stress_bench.sh: missing release netsim/loadgen binaries (run scripts/install.sh or cargo build --release --bins)" >&2
    exit 1
fi
command -v python3 >/dev/null 2>&1 || { echo "stress_bench.sh: python3 required" >&2; exit 1; }

BASE="$(netsim_base_dir)"
TMP="$(mktemp -d /tmp/netsim-stress-bench.XXXXXX)"
OWNED_STATE="$TMP/owned.jsonl"
: >"$OWNED_STATE"
RUN_PREFIX="sb$$"
CLEANED=0

cleanup() {
    local rc=$?
    if [ "$CLEANED" -eq 1 ]; then
        return "$rc"
    fi
    CLEANED=1
    python3 - "$OWNED_STATE" "$BASE" "$RUN_PREFIX" <<'PY' || true
import json, os, shutil, signal, sys, time

state_file, base_dir, prefix = sys.argv[1:4]
sims, pgids, epids = set(), set(), set()
if os.path.exists(state_file):
    with open(state_file) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if rec.get("sim"):
                sims.add(rec["sim"])
            if rec.get("pgid"):
                pgids.add(int(rec["pgid"]))
            if rec.get("epid"):
                epids.add(int(rec["epid"]))

# Graceful SIGINT to owned engine PIDs first
for p in epids:
    try:
        os.kill(p, signal.SIGINT)
    except OSError:
        pass
deadline = time.time() + 3.0
while time.time() < deadline:
    alive = False
    for p in epids:
        try:
            os.kill(p, 0)
            alive = True
            break
        except OSError:
            pass
    if not alive:
        break
    time.sleep(0.05)

# Escalate SIGKILL only against owned PGIDs and engine PIDs
for pg in pgids:
    try:
        os.killpg(pg, signal.SIGKILL)
    except OSError:
        pass
for p in epids:
    try:
        os.kill(p, signal.SIGKILL)
    except OSError:
        pass

# Remove only owned runtime dirs & cgroup dirs; also terminate any scoped owned sim procs
cg_scope = None
try:
    with open("/proc/self/cgroup") as f:
        for line in f:
            if line.startswith("0::"):
                cg_scope = "/sys/fs/cgroup/" + line[3:].strip().lstrip("/")
                break
except OSError:
    pass

# Scan /proc/*/cmdline strictly for owned sim names (e.g. sb<pid>-...)
for pid_str in os.listdir("/proc"):
    if not pid_str.isdigit():
        continue
    pid = int(pid_str)
    if pid in epids or pid == os.getpid():
        continue
    try:
        raw = open(f"/proc/{pid}/cmdline", "rb").read()
        args = [a.decode("utf-8", errors="ignore") for a in raw.split(b"\x00") if a]
        if any(s in args for s in sims):
            os.kill(pid, signal.SIGKILL)
    except OSError:
        pass

for s in sims:
    sdir = os.path.join(base_dir, s)
    if os.path.exists(sdir):
        shutil.rmtree(sdir, ignore_errors=True)
    if cg_scope:
        netsim_cg = os.path.join(cg_scope, "netsim")
        if os.path.isdir(netsim_cg):
            for entry in os.listdir(netsim_cg):
                if entry == s or entry.startswith(f"{s}-"):
                    cg_sim = os.path.join(netsim_cg, entry)
                    try:
                        open(os.path.join(cg_sim, "cgroup.kill"), "wb").write(b"1\n")
                    except OSError:
                        pass
                    shutil.rmtree(cg_sim, ignore_errors=True)
PY
    rm -rf "$TMP"
    return "$rc"
}

on_sig() {
    local sig="$1"
    cleanup
    if [ "$sig" = "INT" ]; then
        exit 130
    else
        exit 143
    fi
}

trap cleanup EXIT
trap 'on_sig INT' INT
trap 'on_sig TERM' TERM

INHERITED_SN="$(ulimit -Sn)"
INHERITED_HN="$(ulimit -Hn)"

python3 - "$NETSIM" "$LOADGEN" "$BASE" "$TMP" "$OWNED_STATE" "$RUN_PREFIX" "$SIZES" "$MAX_MACHINES" "$DURATION" "$OUT_FILE" "$INHERITED_SN" "$INHERITED_HN" <<'PY'
import array
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

(
    NETSIM,
    LOADGEN,
    BASE,
    TMP,
    OWNED_STATE,
    RUN_PREFIX,
    SIZES_ARG,
    MAX_MACHINES_ARG,
    DURATION_ARG,
    OUT_FILE,
    INHERITED_SN,
    INHERITED_HN,
) = sys.argv[1:13]

DURATION = float(DURATION_ARG)
MAX_MACHINES = int(MAX_MACHINES_ARG) if MAX_MACHINES_ARG else None
HAS_PING = shutil.which("ping") is not None
HAS_SS = shutil.which("ss") is not None

report_lines = []
def log(s=""):
    print(s, flush=True)
    report_lines.append(s)

def record_owned(sim=None, pgid=None, epid=None):
    with open(OWNED_STATE, "a") as f:
        f.write(json.dumps({"sim": sim, "pgid": pgid, "epid": epid}) + "\n")

def drain_pipe(pipe, buf, lines_out=None):
    fd = pipe.fileno()
    line_acc = b""
    try:
        while True:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            text = chunk.decode("utf-8", errors="replace")
            if sum(len(x) for x in buf) < 65536:
                buf.append(text)
            if lines_out is not None:
                line_acc += chunk
                while b"\n" in line_acc:
                    raw, line_acc = line_acc.split(b"\n", 1)
                    lines_out.append(raw.decode("utf-8", errors="replace").rstrip("\r"))
    except Exception:
        pass
    if lines_out is not None and line_acc:
        lines_out.append(line_acc.decode("utf-8", errors="replace").rstrip("\r"))

def start_managed(cmd, stream_lines=False):
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    out_buf, err_buf = [], []
    lines = [] if stream_lines else None
    t_out = threading.Thread(target=drain_pipe, args=(proc.stdout, out_buf, lines), daemon=True)
    t_err = threading.Thread(target=drain_pipe, args=(proc.stderr, err_buf, None), daemon=True)
    t_out.start()
    t_err.start()
    return proc, proc.pid, out_buf, err_buf, lines, t_out, t_err

def unix_rpc(sock_path, req_obj, timeout=5.0):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(sock_path)
    creds = s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    peer_pid, _, _ = struct.unpack("3i", creds)
    s.sendall((json.dumps(req_obj) + "\n").encode())
    buf = b""
    while b"\n" not in buf:
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    s.close()
    line = buf.split(b"\n", 1)[0]
    return json.loads(line.decode()), peer_pid

def wait_sim_ready(sim, proc, pgid, out_buf, err_buf, lines, deadline):
    sock_path = os.path.join(BASE, sim, "control.sock")
    banner_seen = False
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"netsim up exited early ({proc.returncode}): {''.join(err_buf).strip()}")
        if not banner_seen and any("netsim: sim " in l for l in list(lines)):
            banner_seen = True
        if banner_seen and os.path.exists(sock_path):
            try:
                info, peer_pid = unix_rpc(sock_path, {"cmd": "info"}, timeout=2.0)
                if info.get("ok") and info.get("sim") == sim and info.get("pid") == peer_pid:
                    record_owned(sim=sim, pgid=pgid, epid=peer_pid)
                    return info, peer_pid
            except Exception:
                pass
        time.sleep(0.05)
    raise RuntimeError(f"sim {sim} timed out waiting for readiness: {''.join(err_buf).strip()}")

def stop_sim(sim, proc, pgid, epid, t_out, t_err, timeout_s=30.0):
    t0 = time.time()
    try:
        os.kill(epid, signal.SIGINT)
    except OSError:
        pass
    try:
        rc = proc.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except OSError:
            pass
        rc = proc.wait(timeout=2.0)
    td_ms = (time.time() - t0) * 1000.0
    t_out.join(timeout=1.0)
    t_err.join(timeout=1.0)
    sim_dir = os.path.join(BASE, sim)
    if os.path.exists(sim_dir):
        shutil.rmtree(sim_dir, ignore_errors=True)
        raise RuntimeError(f"owned sim dir leaked after teardown: {sim_dir}")
    if rc != 0:
        raise RuntimeError(f"sim {sim} exited with status {rc}")
    return td_ms

def wait_listening(sim, machine, port, timeout=5.0):
    dl = time.time() + timeout
    while time.time() < dl:
        if HAS_SS:
            r = subprocess.run(
                [NETSIM, "exec", "--sim", sim, machine, "--", "ss", "-ltn"],
                capture_output=True, text=True, timeout=3.0,
            )
            if r.returncode == 0 and (f":{port} " in r.stdout or f":{port}\t" in r.stdout or f":{port}\n" in r.stdout):
                return
        else:
            r = subprocess.run(
                [NETSIM, "exec", "--sim", sim, machine, "--", "cat", "/proc/net/tcp"],
                capture_output=True, text=True, timeout=3.0,
            )
            hex_port = f":{port:04X}"
            if r.returncode == 0 and hex_port in r.stdout and " 0A " in r.stdout:
                return
        time.sleep(0.05)
    raise RuntimeError(f"server on {sim}:{machine}:{port} did not listen within {timeout}s")

def check_owned_clean(sims):
    for s in sims:
        p = os.path.join(BASE, s)
        if os.path.exists(p):
            raise RuntimeError(f"leftover owned runtime dir: {p}")

# ================================================================ Stage 0
log("== Stage 0: Host & netsim doctor --bench --json ==")
doc_res = subprocess.run([NETSIM, "doctor", "--bench", "--json"], capture_output=True, text=True)
try:
    doc = json.loads(doc_res.stdout)
except Exception as e:
    log(f"doctor --bench --json failed to parse: {e}\nstdout={doc_res.stdout}\nstderr={doc_res.stderr}")
    sys.exit(1)

cap = doc.get("capacity") or {}
bench0 = doc.get("bench") or {}
log(f"verdict={doc.get('verdict')}  inherited_nofile={INHERITED_SN}/{INHERITED_HN}  cpus={cap.get('cpus')}  ram_avail={cap.get('mem_avail_mib')} MiB")
log(f"est_max_machines_upper_bound={cap.get('est_max_machines_upper_bound')} (bottleneck={cap.get('bottleneck')})")
if bench0:
    log(
        f"doctor bench: boot={bench0.get('boot_ms'):.1f}ms  teardown={bench0.get('teardown_ms'):.1f}ms  "
        f"rtt_p50={bench0.get('rtt_p50_us'):.1f}us rtt_p99={bench0.get('rtt_p99_us'):.1f}us  "
        f"tcp={bench0.get('throughput_mbps'):.1f} Mbps"
    )
if doc.get("verdict") == "blocked" or not doc.get("ok"):
    log(f"STOPPING: doctor reported verdict={doc.get('verdict')} bench_error={doc.get('bench_error')}")
    sys.exit(1)

# ================================================================ Stage 1
log("\n== Stage 1: 2-Machine Throughput Matrix ==")
stage1_rows = []
for idx, (mtu, flows) in enumerate([(1500, 1), (1500, 4), (9000, 1), (9000, 4)]):
    sim = f"{RUN_PREFIX}-s1-{idx}"
    assert len(sim) <= 32
    sock_path = os.path.join(BASE, sim, "control.sock")
    assert len(sock_path.encode()) < 108
    record_owned(sim=sim)
    up_proc, up_pgid, out_b, err_b, lines, t_out, t_err = start_managed(
        [NETSIM, "up", "--sim", sim, "--mtu", str(mtu), "--link-mtu", str(mtu),
         "--delay", "0ms", "--bw", "0", "--spin", "100us", "--no-gui"],
        stream_lines=True,
    )
    record_owned(pgid=up_pgid)
    _, epid = wait_sim_ready(sim, up_proc, up_pgid, out_b, err_b, lines, time.time() + 15.0)
    srv_proc, srv_pgid, s_out, s_err, s_lines, st_out, st_err = start_managed(
        [NETSIM, "exec", "--sim", sim, "b", "--", LOADGEN, "server", "10.0.0.2:5201"],
        stream_lines=True,
    )
    record_owned(pgid=srv_pgid)
    try:
        wait_listening(sim, "b", 5201, timeout=5.0)
        unix_rpc(sock_path, {"cmd": "stats", "reset": True})
        t0 = time.time()
        cli = subprocess.run(
            [NETSIM, "exec", "--sim", sim, "a", "--", LOADGEN, "client", "10.0.0.2:5201", str(DURATION), str(flows)],
            capture_output=True, text=True, timeout=DURATION + 15.0,
        )
        if cli.returncode != 0:
            raise RuntimeError(f"loadgen client failed: {cli.stderr.strip()}")
        dl = time.time() + 10.0
        records = []
        while time.time() < dl:
            records = []
            for l in list(s_lines):
                l = l.strip()
                if l.startswith("{"):
                    try:
                        records.append(json.loads(l))
                    except Exception:
                        pass
            if len(records) >= flows:
                break
            time.sleep(0.02)
        wall_s = time.time() - t0
        if len(records) < flows:
            raise RuntimeError(f"expected {flows} server JSON lines, got {len(records)}")
        total_bytes = sum(r["bytes"] for r in records[:flows])
        gbps = (total_bytes * 8.0) / wall_s / 1e9
        stats_rsp, _ = unix_rpc(sock_path, {"cmd": "stats", "reset": False})
        st = stats_rsp.get("stats", {})
        late_p50 = (st.get("lateness", {}).get("p50_ns") or 0) / 1000.0
        late_p99 = (st.get("lateness", {}).get("p99_ns") or 0) / 1000.0
        tw_p50 = (st.get("tun_write", {}).get("p50_ns") or 0) / 1000.0
        tw_p99 = (st.get("tun_write", {}).get("p99_ns") or 0) / 1000.0
        drop_ov = sum(m.get("drop_overload", 0) for m in st.get("machines", {}).values())
        stage1_rows.append({
            "mtu": mtu, "flows": flows, "gbps": gbps, "bytes": total_bytes, "wall_s": wall_s,
            "late_p50": late_p50, "late_p99": late_p99, "tw_p50": tw_p50, "tw_p99": tw_p99,
            "drop_overload": drop_ov,
        })
        log(f"  mtu={mtu} flows={flows}: {gbps:.3f} Gbps (late p50/p99={late_p50:.1f}/{late_p99:.1f}us, tun_wr={tw_p50:.1f}/{tw_p99:.1f}us, drop_ov={drop_ov})")
    finally:
        try:
            os.killpg(srv_pgid, signal.SIGKILL)
        except OSError:
            pass
        srv_proc.wait(timeout=2.0)
        st_out.join(timeout=1.0)
        st_err.join(timeout=1.0)
        stop_sim(sim, up_proc, up_pgid, epid, t_out, t_err)
        check_owned_clean([sim])

# ================================================================ Stage 2
log("\n== Stage 2: Multi-Sim Parallel Core Scaling ==")
avail_cpus = sorted(c for c in os.sched_getaffinity(0) if c < 1024)
counts = []
for k in [1, 2, min(len(avail_cpus), 4)]:
    if k >= 1 and k <= len(avail_cpus) and k not in counts:
        if k >= 2 and len(avail_cpus) < 2:
            continue
        counts.append(k)

stage2_rows = []
for k in counts:
    sims = [f"{RUN_PREFIX}-p{k}-{i}" for i in range(k)]
    ups = []
    srvs = []
    try:
        for i, sim in enumerate(sims):
            cpu = avail_cpus[i]
            record_owned(sim=sim)
            up_proc, up_pgid, out_b, err_b, lines, t_out, t_err = start_managed(
                [NETSIM, "up", "--sim", sim, "--core", str(cpu), "--mtu", "9000", "--link-mtu", "9000",
                 "--bw", "0", "--delay", "0ms", "--spin", "100us", "--no-gui"],
                stream_lines=True,
            )
            record_owned(pgid=up_pgid)
            _, epid = wait_sim_ready(sim, up_proc, up_pgid, out_b, err_b, lines, time.time() + 15.0)
            ups.append((sim, up_proc, up_pgid, epid, t_out, t_err))

        for sim, *_ in ups:
            srv_proc, srv_pgid, s_out, s_err, s_lines, st_out, st_err = start_managed(
                [NETSIM, "exec", "--sim", sim, "b", "--", LOADGEN, "server", "10.0.0.2:5201"],
                stream_lines=True,
            )
            record_owned(pgid=srv_pgid)
            srvs.append((sim, srv_proc, srv_pgid, s_lines, st_out, st_err))
        for sim, *_ in ups:
            wait_listening(sim, "b", 5201, timeout=5.0)

        # Barrier start all K clients simultaneously
        barrier = threading.Barrier(k + 1)
        cli_errs = []
        def run_client(sim_name):
            try:
                barrier.wait(timeout=5.0)
                r = subprocess.run(
                    [NETSIM, "exec", "--sim", sim_name, "a", "--", LOADGEN, "client", "10.0.0.2:5201", str(DURATION), "1"],
                    capture_output=True, text=True, timeout=DURATION + 15.0,
                )
                if r.returncode != 0:
                    cli_errs.append(f"{sim_name}: {r.stderr.strip()}")
            except Exception as exc:
                cli_errs.append(f"{sim_name}: {exc}")

        threads = [threading.Thread(target=run_client, args=(sim,)) for sim, *_ in ups]
        for th in threads:
            th.start()
        t0 = time.time()
        barrier.wait(timeout=5.0)
        for th in threads:
            th.join()
        if cli_errs:
            raise RuntimeError("; ".join(cli_errs))

        per_sim_gbps = []
        for sim, _, _, s_lines, _, _ in srvs:
            dl = time.time() + 10.0
            rec = None
            while time.time() < dl:
                for l in list(s_lines):
                    if l.strip().startswith("{"):
                        rec = json.loads(l.strip())
                        break
                if rec is not None:
                    break
                time.sleep(0.02)
            if rec is None:
                raise RuntimeError(f"missing server record for {sim}")
            per_sim_gbps.append(rec["mbps"] / 1000.0)
        wall_s = time.time() - t0
        agg_gbps = sum(per_sim_gbps)
        stage2_rows.append({"k": k, "cpus": avail_cpus[:k], "per_sim": per_sim_gbps, "agg_gbps": agg_gbps, "wall_s": wall_s})
        log(f"  K={k} (cpus={avail_cpus[:k]}): agg={agg_gbps:.3f} Gbps  per_sim={[round(x, 3) for x in per_sim_gbps]}")
    finally:
        for _, sp, spg, _, sto, ste in srvs:
            try:
                os.killpg(spg, signal.SIGKILL)
            except OSError:
                pass
            sp.wait(timeout=2.0)
            sto.join(timeout=1.0)
            ste.join(timeout=1.0)
        for sim, up, upg, epid, to, te in ups:
            stop_sim(sim, up, upg, epid, to, te)
        check_owned_clean(sims)

# ================================================================ Stage 3
log("\n== Stage 3: Spine-Leaf Topology Scale Sweep ==")
raw_sizes = sorted({int(x.strip()) for x in SIZES_ARG.split(",") if x.strip()})
if MAX_MACHINES is not None:
    raw_sizes = [m for m in raw_sizes if m <= MAX_MACHINES]

def gen_spine_leaf_toml(m, sim_name, path):
    assert m >= 2
    spines = 2
    if m < 40:
        leaves = min(max(2, m // 2), 4)
        hpl = m // leaves
    else:
        target_leaves = max(2, min(64, (m + 99) // 100 * 2))
        hpl = max(10, min(200, m // target_leaves))
        leaves = m // hpl
        if leaves < 2:
            leaves = 2
            hpl = m // 2
    rem = m - leaves * hpl
    assert leaves >= 2 and hpl >= 1 and rem >= 0

    s_cnt = spines + leaves
    n_cnt = m + s_cnt
    l_cnt = m + spines * leaves
    r_cnt = s_cnt * (m + s_cnt)

    if n_cnt > 100_000 or s_cnt > 65_535 or l_cnt > 500_000 or r_cnt > 10_000_000:
        return None, f"exceeds absolute TOML [limits] ceiling (N={n_cnt}, S={s_cnt}, L={l_cnt}, R={r_cnt})"

    lines = [
        f'name = "{sim_name}"',
        "seed = 1",
        'infra = "100.64.0.0/10"',
        "",
    ]
    if n_cnt > 4096 or s_cnt > 512 or l_cnt > 16384 or r_cnt > 262144:
        lines.extend([
            "[limits]",
            f"max_nodes = {max(4096, n_cnt)}",
            f"max_switches = {max(512, s_cnt)}",
            f"max_links = {max(16384, l_cnt)}",
            f"max_route_entries = {max(262144, r_cnt)}",
            "",
        ])
    lines.extend([
        "[profile.fab]",
        'bandwidth = "10Gbps"',
        'latency = "50us"',
        "",
        "[[spine_leaf]]",
        'name = "dc"',
        f"spines = {spines}",
        f"leaves = {leaves}",
        f"hosts_per_leaf = {hpl}",
        'subnet = "10.0.0.0/8"',
        'uplink = "fab"',
        'downlink = "fab"',
        "",
    ])
    base_ip = 0xAC10_0001 # 172.16.0.1 inside 172.16.0.0/12
    for idx in range(rem):
        ip_u = base_ip + idx
        ip_s = f"{(ip_u >> 24) & 255}.{(ip_u >> 16) & 255}.{(ip_u >> 8) & 255}.{ip_u & 255}/12"
        leaf_idx = (idx % leaves) + 1
        mname = f"extra-{idx+1}"
        lines.extend([
            "[[node]]",
            f'name = "{mname}"',
            'kind = "machine"',
            f'ip = "{ip_s}"',
            "",
            "[[link]]",
            f'between = ["{mname}", "dc.leaf-{leaf_idx}"]',
            'profile = "fab"',
            "",
        ])
    with open(path, "w") as f:
        f.write("\n".join(lines))

    src_name = "dc.leaf-1.host-1"
    src_ip = "10.0.0.10"
    last_leaf_idx = leaves - 1
    dst_name = f"dc.leaf-{leaves}.host-1"
    dst_ip = f"10.{last_leaf_idx // 256}.{last_leaf_idx % 256}.10"
    return {
        "M": m, "S": s_cnt, "N": n_cnt, "L": l_cnt, "R": r_cnt,
        "src_name": src_name, "src_ip": src_ip, "dst_name": dst_name, "dst_ip": dst_ip,
    }, None

def read_mem_avail_mib():
    host_mib = 0
    with open("/proc/meminfo") as f:
        for l in f:
            if l.startswith("MemAvailable:"):
                host_mib = int(l.split()[1]) // 1024
                break
    return host_mib

def check_fs_avail(path):
    p = path
    while not os.path.exists(p) and os.path.dirname(p) != p:
        p = os.path.dirname(p)
    st = os.statvfs(p)
    mib = (st.f_bavail * st.f_frsize) // (1024 * 1024)
    return mib, st.f_favail

stage3_rows = []
for m in raw_sizes:
    if m < 2:
        stage3_rows.append({"M": m, "skip": "requires M >= 2"})
        continue
    sim = f"{RUN_PREFIX}-m{m}"
    if len(sim) > 32 or len(os.path.join(BASE, sim, "control.sock").encode()) >= 108:
        stage3_rows.append({"M": m, "skip": "sim/sock path length exceeds limit"})
        continue
    toml_path = os.path.join(TMP, f"m{m}.toml")
    meta, skip_reason = gen_spine_leaf_toml(m, sim, toml_path)
    if skip_reason:
        stage3_rows.append({"M": m, "skip": skip_reason})
        log(f"  M={m}: SKIPPED ({skip_reason})")
        continue

    avail_mib, avail_inodes = check_fs_avail(BASE)
    mem_mib = read_mem_avail_mib()
    cg_mem_mib = cap.get("cgroup_mem_avail_mib")
    if cg_mem_mib is not None:
        mem_mib = min(mem_mib, int(cg_mem_mib))
    need_mem = max(128, m * 2)
    need_inodes = m * 2 + 256
    if avail_mib < 64 or avail_inodes < need_inodes:
        reason = f"insufficient runtime dir space/inodes ({avail_mib} MiB, {avail_inodes} inodes)"
        stage3_rows.append({"M": m, "skip": reason})
        log(f"  M={m}: SKIPPED ({reason})")
        continue
    if mem_mib < need_mem:
        reason = f"insufficient RAM ({mem_mib} MiB < {need_mem} MiB estimate)"
        stage3_rows.append({"M": m, "skip": reason})
        log(f"  M={m}: SKIPPED ({reason})")
        continue

    record_owned(sim=sim)
    t_boot0 = time.time()
    up_proc, up_pgid, out_b, err_b, lines, t_out, t_err = start_managed(
        [NETSIM, "up", toml_path, "--sim", sim, "--no-gui"],
        stream_lines=True,
    )
    record_owned(pgid=up_pgid)
    epid = None
    td_timeout = max(30.0, m * 0.25)
    try:
        info, epid = wait_sim_ready(sim, up_proc, up_pgid, out_b, err_b, lines, time.time() + max(120.0, m * 0.15))
        boot_ms = (time.time() - t_boot0) * 1000.0

        # Sample /proc/<epid>/status, fd, limits
        rss_kib = 0
        with open(f"/proc/{epid}/status") as f:
            for l in f:
                if l.startswith("VmRSS:"):
                    rss_kib = int(l.split()[1])
                    break
        fd_cnt = len(os.listdir(f"/proc/{epid}/fd"))
        nofile_soft, nofile_hard = "?", "?"
        with open(f"/proc/{epid}/limits") as f:
            for l in f:
                if l.startswith("Max open files"):
                    parts = l[len("Max open files"):].split()
                    nofile_soft, nofile_hard = parts[0], parts[1]
                    break

        # Cross-spine RTT
        rtt_ms = None
        if HAS_PING:
            pr = subprocess.run(
                [NETSIM, "exec", "--sim", sim, meta["src_name"], "--", "ping", "-c", "5", "-i", "0.05", meta["dst_ip"]],
                capture_output=True, text=True, timeout=10.0,
            )
            if pr.returncode == 0:
                m_rtt = re.search(r"min/avg/max[^=]*=\s*[0-9.]+/([0-9.]+)/", pr.stdout)
                if m_rtt:
                    rtt_ms = float(m_rtt.group(1))
        if rtt_ms is None:
            sp, spg, _, _, slines, sto, ste = start_managed(
                [NETSIM, "exec", "--sim", sim, meta["dst_name"], "--", NETSIM, "__doctor-bench-worker", "server", f"{meta['dst_ip']}:19999"],
                stream_lines=True,
            )
            record_owned(pgid=spg)
            try:
                dl = time.time() + 5.0
                while time.time() < dl and not any("READY" in l for l in list(slines)):
                    time.sleep(0.02)
                rr = subprocess.run(
                    [NETSIM, "exec", "--sim", sim, meta["src_name"], "--", NETSIM, "__doctor-bench-worker", "rtt", f"{meta['dst_ip']}:19999", "20"],
                    capture_output=True, text=True, timeout=10.0,
                )
                if rr.returncode == 0:
                    rtt_ms = json.loads(rr.stdout.strip())["p50_us"] / 1000.0
            finally:
                try:
                    os.killpg(spg, signal.SIGKILL)
                except OSError:
                    pass
                sp.wait(timeout=2.0)
                sto.join(timeout=1.0)
                ste.join(timeout=1.0)

        # Fault down + clear latency
        tf0 = time.time()
        subprocess.run([NETSIM, "fault", "down", "--sim", sim, "dc.leaf-1", "dc.spine-1"], check=True, stdout=subprocess.DEVNULL)
        subprocess.run([NETSIM, "fault", "clear", "--sim", sim], check=True, stdout=subprocess.DEVNULL)
        fault_rpc_ms = (time.time() - tf0) * 1000.0

        td_ms = stop_sim(sim, up_proc, up_pgid, epid, t_out, t_err, timeout_s=td_timeout)
        check_owned_clean([sim])

        rss_mib = rss_kib / 1024.0
        kb_per_m = rss_kib / m
        row = {
            **meta,
            "boot_ms": boot_ms,
            "teardown_ms": td_ms,
            "engine_rss_mib": rss_mib,
            "engine_kb_per_machine": kb_per_m,
            "fd_cnt": fd_cnt,
            "nofile": f"{nofile_soft}/{nofile_hard}",
            "rtt_ms": rtt_ms or 0.0,
            "fault_rpc_ms": fault_rpc_ms,
        }
        stage3_rows.append(row)
        log(
            f"  M={m} (S={meta['S']}, L={meta['L']}, R={meta['R']}): boot={boot_ms:.0f}ms  teardown={td_ms:.0f}ms  "
            f"engine_rss={rss_mib:.1f} MiB ({kb_per_m:.1f} KiB/M, note: kernel netns/TUN sep.)  "
            f"fds={fd_cnt} nofile={nofile_soft}/{nofile_hard} (inherited={INHERITED_SN})  "
            f"rtt={rtt_ms or 0.0:.3f}ms  fault_rpc={fault_rpc_ms:.1f}ms"
        )
    except Exception as exc:
        if epid is not None:
            try:
                stop_sim(sim, up_proc, up_pgid, epid, t_out, t_err, timeout_s=td_timeout)
            except Exception:
                pass
        else:
            try:
                os.killpg(up_pgid, signal.SIGKILL)
            except OSError:
                pass
            up_proc.wait(timeout=2.0)
        stage3_rows.append({"M": m, "error": str(exc)})
        log(f"  M={m}: FAILED ({exc})")

# ================================================================ Stage 4
log("\n== Stage 4: Summary ==")
log(f"{'MTU':>6} {'Flows':>6} {'Gbps':>9} {'Late p50/p99(us)':>18} {'TunWr p50/p99(us)':>19} {'DropOv':>8}")
for r in stage1_rows:
    log(f"{r['mtu']:>6} {r['flows']:>6} {r['gbps']:>9.3f} {r['late_p50']:>8.1f}/{r['late_p99']:<9.1f} {r['tw_p50']:>8.1f}/{r['tw_p99']:<10.1f} {r['drop_overload']:>8}")

log()
log(f"{'Sims(K)':>7} {'CPUs':>14} {'Agg Gbps':>10} {'Per-Sim Gbps'}")
for r in stage2_rows:
    log(f"{r['k']:>7} {str(r['cpus']):>14} {r['agg_gbps']:>10.3f} {[round(x, 3) for x in r['per_sim']]}")

log()
log(f"{'M':>5} {'S':>4} {'R':>8} {'Boot(ms)':>9} {'TD(ms)':>8} {'EngRSS(MiB)':>12} {'KiB/M':>7} {'FDs':>5} {'NOFILE':>16} {'RTT(ms)':>9} {'Fault(ms)':>10}")
stage3_failures = 0
for r in stage3_rows:
    if "error" in r:
        stage3_failures += 1
        log(f"{r['M']:>5}  FAILED: {r['error']}")
    elif "skip" in r:
        log(f"{r['M']:>5}  SKIPPED: {r['skip']}")
    else:
        log(f"{r['M']:>5} {r['S']:>4} {r['R']:>8} {r['boot_ms']:>9.0f} {r['teardown_ms']:>8.0f} {r['engine_rss_mib']:>12.1f} {r['engine_kb_per_machine']:>7.1f} {r['fd_cnt']:>5} {r['nofile']:>16} {r['rtt_ms']:>9.3f} {r['fault_rpc_ms']:>10.1f}")

if OUT_FILE:
    with open(OUT_FILE, "w") as f:
        f.write("\n".join(report_lines) + "\n")
    log(f"\nWrote summary to {OUT_FILE}")

if stage3_failures > 0:
    log(f"\nERROR: {stage3_failures} Stage 3 scale step(s) failed")
    sys.exit(1)
PY
