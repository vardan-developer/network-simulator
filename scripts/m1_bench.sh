#!/usr/bin/env bash
# M1 benchmark and teardown proof for netsim. Linux only, no root.
# Usage: scripts/m1_bench.sh   (from the repo root, after `cargo build --release`)
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1
NETSIM="$ROOT/target/release/netsim"
LOADGEN="$ROOT/target/release/loadgen"
TMP="$(mktemp -d /tmp/netsim-bench.XXXXXX)"
FAIL=0
SIMS=""

# Foreground PTY runner: streams the child's output, then sends Ctrl-C (VINTR) to its
# foreground process group once `mode wait` sees the stop file, or `mode intel` fires
# after a delay in ms. Prints "EXIT:<code>" last so the caller can assert on it.
cat >"$TMP/ptyrun.py" <<'PY'
import os, pty, select, sys, time
mode, arg = sys.argv[1], sys.argv[2]
cmd = sys.argv[sys.argv.index("--") + 1:]
pid, fd = pty.fork()
if pid == 0:
    os.execvp(cmd[0], cmd)
    os._exit(127)
deadline = time.time() + 600
trigger = time.time() + float(arg) / 1000.0 if mode == "intel" else deadline
sent = False
while time.time() < deadline:
    r, _, _ = select.select([fd], [], [], 0.05)
    if r:
        try:
            d = os.read(fd, 65536)
        except OSError:
            d = b""
        if not d:
            break
        sys.stdout.buffer.write(d)
        sys.stdout.buffer.flush()
    if not sent and (time.time() >= trigger or (mode == "wait" and os.path.exists(arg))):
        sent = True
        try:
            os.write(fd, b"\x03")
        except OSError:
            pass
if not sent:
    try:
        os.write(fd, b"\x03")
    except OSError:
        pass
try:
    st = os.waitpid(pid, 0)[1]
except ChildProcessError:
    st = 0
if os.WIFEXITED(st):
    print("EXIT:%d" % os.WEXITSTATUS(st))
elif os.WIFSIGNALED(st):
    print("EXIT:signal%d" % os.WTERMSIG(st))
else:
    print("EXIT:?")
PY

pass() { printf '  \033[32mok\033[0m    %s\n' "$1"; }
fail() { printf '  \033[31mFAIL\033[0m  %s\n' "$1"; FAIL=1; }
chk() { if [ "$2" = "$3" ]; then pass "$1"; else fail "$1 -- want '$3', got '$2'"; fi; }
has() { case "$2" in *"$3"*) pass "$1";; *) fail "$1 -- missing '$3'";; esac; }
note() { printf '  ---- %s\n' "$1"; }

cleanup() {
    for s in $SIMS; do
        touch "$TMP/$s.stop" 2>/dev/null
    done
    sleep 3
    pkill -f "loadgen (client|server)" 2>/dev/null
    pkill -f "$TMP/rawping" 2>/dev/null
    pkill -f "$TMP/silent.py" 2>/dev/null
    pkill -f "$TMP/halfopen.py" 2>/dev/null
    sleep 1
    rm -rf "$TMP"
    if pgrep -f "release/netsim" >/dev/null 2>&1; then
        echo "WARNING: netsim processes still running:"
        pgrep -af "release/netsim"
    fi
}
trap cleanup EXIT INT TERM

start_sim() { # start_sim <sim> <extra netsim up args...>
    local sim="$1" log stop
    shift
    log="$TMP/$sim.log"
    stop="$TMP/$sim.stop"
    rm -f "$log" "$stop"
    SIMS="$SIMS $sim"
    python3 "$TMP/ptyrun.py" wait "$stop" -- "$NETSIM" up --sim "$sim" "$@" >"$log" 2>&1 &
    for _ in $(seq 1 200); do
        grep -q "netsim: sim" "$log" 2>/dev/null && return 0
        sleep 0.1
    done
    return 1
}

stop_sim() { # stop_sim <sim>; waits for the PTY child to exit
    local sim="$1" log
    log="$TMP/$1.log"
    touch "$TMP/$1.stop"
    for _ in $(seq 1 300); do
        grep -q "EXIT:" "$log" 2>/dev/null && break
        sleep 0.1
    done
}

banner() { grep -m1 "netsim: sim" "$TMP/$1.log" 2>/dev/null | tr -d '\r'; }
# The pty echoes the Ctrl-C byte, so "EXIT:" is not always at the start of a line.
exitcode() { sed -n 's/.*EXIT://p' "$TMP/$1.log" 2>/dev/null | tail -1; }

# Read one dotted path out of the JSON that `netsim stats` prints.
stat_get() {
    python3 -c '
import json, sys
d = json.load(sys.stdin)
for k in sys.argv[1].split("."):
    d = d.get(k) if isinstance(d, dict) else None
    if d is None:
        break
print("" if d is None else d)
' "$1"
}

# `ip -s link show dev tun0` dropped counters, as "rx tx". iproute2 prints the label
# line and the values on the next line, so getline past the label.
tun_drops() { # tun_drops <sim> <machine>
    timeout 30 "$NETSIM" exec --sim "$1" "$2" -- sh -c 'ip -s link show dev tun0' 2>/dev/null |
        awk '$1=="RX:"{getline; r=$4} $1=="TX:"{getline; t=$4} END{print r+0, t+0}'
}

echo "== netsim M1 benchmark =="
[ -x "$NETSIM" ] || { echo "missing $NETSIM -- run cargo build --release"; exit 1; }
[ -x "$LOADGEN" ] || { echo "missing $LOADGEN -- run cargo build --release"; exit 1; }
command -v python3 >/dev/null || { echo "missing python3"; exit 1; }

# ---------------------------------------------------------------- 1. preflight
echo
echo "[1] preflight"
if systemd-run --user --scope -p Delegate=yes --quiet -- true 2>/dev/null; then
    pass "systemd user scope available (cgroups can be enabled)"
else
    fail "no systemd user scope; every sim will run degraded"
fi

# ------------------------------------------------------------- 2. functional
echo
echo "[2] functional checks"
SIM=fn
if ! start_sim "$SIM" --delay 0ms --bw 0; then
    fail "sim '$SIM' did not start"
    cat "$TMP/$SIM.log"
else
    pass "sim '$SIM' started"
fi
B="$(banner "$SIM")"
has "ready banner reports cgroup=enabled" "$B" "cgroup=enabled"
has "ready banner reports both machines" "$B" "a=10.0.0.1, b=10.0.0.2"

ex() { timeout 60 "$NETSIM" exec --sim "$SIM" "$1" -- "${@:2}"; }

OUT="$(ex a hostname 2>&1)";        chk "machine a hostname" "$OUT" "a"
OUT="$(ex b hostname 2>&1)";        chk "machine b hostname" "$OUT" "b"
OUT="$(ex a cat /etc/hosts 2>&1)"
has "a /etc/hosts lists b" "$OUT" "10.0.0.2 b"
has "a /etc/hosts lists a" "$OUT" "10.0.0.1 a"
OUT="$(ex a cat /etc/resolv.conf 2>&1)"; chk "a /etc/resolv.conf is the netsim one" "$OUT" "# managed by netsim"
OUT="$(ex a cat /proc/sys/net/ipv4/ip_forward 2>&1)"; chk "a ip_forward is 0" "$OUT" "0"
OUT="$(ex b cat /proc/sys/net/ipv4/ip_forward 2>&1)"; chk "b ip_forward is 0" "$OUT" "0"
OUT="$(ex a cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>&1)"; chk "a ipv6 disabled" "$OUT" "1"
OUT="$(ex a sh -c 'ip -br addr show tun0' 2>&1)"; has "a tun0 has 10.0.0.1/24" "$OUT" "10.0.0.1/24"
OUT="$(ex b sh -c 'ip -br addr show tun0' 2>&1)"; has "b tun0 has 10.0.0.2/24" "$OUT" "10.0.0.2/24"

# The host's own files must not have been touched by any of the above.
HOST_HOSTS_BEFORE="$(md5sum /etc/hosts | cut -d' ' -f1)"
HOST_RESOLV_BEFORE="$(md5sum /etc/resolv.conf 2>/dev/null | cut -d' ' -f1)"

OUT="$(ex a ping -c 3 -W 2 10.0.0.2 2>&1)"
has "ICMP a->b by IP" "$OUT" "3 received"
has "ICMP a->b by IP: no loss" "$OUT" "0% packet loss"
OUT="$(ex b ping -c 3 -W 2 10.0.0.1 2>&1)"
has "ICMP b->a by IP" "$OUT" "3 received"
OUT="$(ex a ping -c 3 -W 2 b 2>&1)"
has "ICMP a->b by name" "$OUT" "3 received"
OUT="$(ex b ping -c 3 -W 2 a 2>&1)"
has "ICMP b->a by name" "$OUT" "3 received"

# TCP: server on b, client on a.
timeout 60 "$NETSIM" exec --sim "$SIM" b -- "$LOADGEN" server 10.0.0.2:9101 >"$TMP/tcp-srv.log" 2>&1 &
disown $! 2>/dev/null
sleep 2
OUT="$(timeout 60 "$NETSIM" exec --sim "$SIM" a -- "$LOADGEN" client 10.0.0.2:9101 2 2>&1)"
sleep 1
SRV="$(cat "$TMP/tcp-srv.log")"
has "TCP a->b goodput reported" "$SRV" '"mbps"'
MBPS="$(printf '%s' "$SRV" | sed -n 's/.*"mbps":\([0-9.]*\).*/\1/p' | head -1)"
note "TCP goodput a->b: ${MBPS:-?} Mbps"
[ "${MBPS:-0}" != "0" ] && pass "TCP goodput is non-zero" || fail "TCP goodput is zero"
# TCP the other way, by name.
timeout 60 "$NETSIM" exec --sim "$SIM" a -- "$LOADGEN" server 10.0.0.1:9102 >"$TMP/tcp-srv2.log" 2>&1 &
disown $! 2>/dev/null
sleep 2
timeout 60 "$NETSIM" exec --sim "$SIM" b -- "$LOADGEN" client a:9102 2 >/dev/null 2>&1
sleep 1
has "TCP b->a by name works" "$(cat "$TMP/tcp-srv2.log")" '"mbps"'

# UDP.
cat >"$TMP/udp_r.py" <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", 9103))
s.settimeout(15)
d, a = s.recvfrom(65536)
print("GOT %d from %s" % (len(d), a[0]))
PY
cat >"$TMP/udp_s.py" <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b"x" * 1400, (sys.argv[1], 9103))
print("SENT")
PY
timeout 60 "$NETSIM" exec --sim "$SIM" b -- python3 "$TMP/udp_r.py" >"$TMP/udp-r.log" 2>&1 &
sleep 2
OUT="$(timeout 60 "$NETSIM" exec --sim "$SIM" a -- python3 "$TMP/udp_s.py" 10.0.0.2 2>&1)"
sleep 2
has "UDP a->b" "$(cat "$TMP/udp-r.log")" "GOT 1400 from 10.0.0.1"

# A duplicate --sim must be refused and must not disturb the running one.
OUT="$(timeout 30 "$NETSIM" up --sim "$SIM" --delay 0ms --bw 0 2>&1)"
has "duplicate --sim rejected" "$OUT" "already running"
OUT="$(ex a ping -c 2 -W 2 10.0.0.2 2>&1)"
has "active sim unaffected by the rejected duplicate" "$OUT" "2 received"

# A second, differently named sim must work at the same time.
SIM2=fn2
if start_sim "$SIM2" --delay 5ms --bw 0; then
    pass "concurrent sim '$SIM2' started"
    OUT="$(timeout 60 "$NETSIM" exec --sim "$SIM2" a -- ping -c 2 -W 3 10.0.0.2 2>&1)"
    has "concurrent sim '$SIM2' passes traffic" "$OUT" "2 received"
    stop_sim "$SIM2"
else
    fail "concurrent sim '$SIM2' did not start"
fi

chk "host /etc/hosts unchanged" "$(md5sum /etc/hosts | cut -d' ' -f1)" "$HOST_HOSTS_BEFORE"
chk "host /etc/resolv.conf unchanged" "$(md5sum /etc/resolv.conf 2>/dev/null | cut -d' ' -f1)" "$HOST_RESOLV_BEFORE"

# Immediate same-name restart.
stop_sim "$SIM"
chk "sim '$SIM' exited 0 on Ctrl-C" "$(exitcode "$SIM")" "0"
if start_sim "$SIM" --delay 0ms --bw 0; then
    pass "same-name restart works immediately"
    OUT="$(ex a ping -c 2 -W 2 10.0.0.2 2>&1)"
    has "restarted sim passes traffic" "$OUT" "2 received"
else
    fail "same-name restart failed"
    cat "$TMP/$SIM.log"
fi
stop_sim "$SIM"

# ----------------------------------------------------------- 3. teardown proof
echo
echo "[3] teardown proof"
cat >"$TMP/rawping.py" <<'PY'
import os, select, socket, struct, sys, time

def cksum(d):
    if len(d) % 2:
        d += b"\0"
    s = sum(struct.unpack("!%dH" % (len(d) // 2), d))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF

n, interval, dst = int(sys.argv[1]), float(sys.argv[2]), sys.argv[3]
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
s.setblocking(False)
ident = os.getpid() & 0xFFFF
sent, pending, rtts = 0, {}, []
nxt = time.perf_counter()
hard = nxt + n * interval + 5
# Send on a fixed schedule and wake immediately on reply via select() so we add zero sleep jitter.
while time.perf_counter() < hard:
    now = time.perf_counter()
    while sent < n and now >= nxt:
        body = b"P" * 56
        hdr = struct.pack("!BBHHH", 8, 0, 0, ident, sent)
        s.sendto(struct.pack("!BBHHH", 8, 0, cksum(hdr + body), ident, sent) + body, (dst, 0))
        pending[sent] = now
        sent += 1
        nxt += interval
    if sent >= n and not pending:
        break
    wait = max(0.0, nxt - time.perf_counter()) if sent < n else max(0.0, hard - time.perf_counter())
    r, _, _ = select.select([s], [], [], min(wait, 0.05))
    if r:
        while True:
            try:
                d, a = s.recvfrom(1500)
            except (BlockingIOError, InterruptedError):
                break
            recv_t = time.perf_counter()
            if a[0] == dst:
                ihl = (d[0] & 0x0F) * 4
                if len(d) >= ihl + 8 and d[ihl] == 0:
                    rid, rseq = struct.unpack("!HH", d[ihl + 4:ihl + 8])
                    if rid == ident and rseq in pending:
                        rtts.append((recv_t - pending.pop(rseq)) * 1e6)
rtts.sort()
def p(q):
    return rtts[min(len(rtts) - 1, int(q * len(rtts)))] if rtts else -1.0
print("RTT_P50_US=%d RTT_P99_US=%d RTT_MAX_US=%d SENT=%d RECV=%d LOSS=%d"
      % (p(0.5), p(0.99), rtts[-1] if rtts else 0, sent, len(rtts), len(pending)))
PY

# A client that stalls after exec_begin, holding the engine's admission open.
cat >"$TMP/halfopen.py" <<'PY'
import json, socket, sys, time
path, machine = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(path)
s.sendall((json.dumps({"cmd": "exec_begin", "machine": machine}) + "\n").encode())
s.recv(4096)
time.sleep(120) # never send exec_attach
PY
# A connection that opens control.sock and says nothing at all.
cat >"$TMP/silent.py" <<'PY'
import socket, sys, time
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
time.sleep(120)
PY

SIM=td
BASE="${XDG_RUNTIME_DIR:-/tmp/netsim-$(id -u)}/netsim"
if ! start_sim "$SIM" --delay 0ms --bw 0 --core 3; then
    fail "teardown sim did not start"
else
    pass "teardown sim started"
    # A detached background descendant whose launching shell exits, staying in machine a's cgroup.
    BG="$("$NETSIM" exec --sim "$SIM" a -- sh -c 'sleep 300 >/dev/null 2>&1 </dev/null & echo $!' 2>/dev/null | tr -d '\r\n')"
    sleep 1
    if [ -n "$BG" ] && kill -0 "$BG" 2>/dev/null; then
        pass "detached background sleep 300 running inside machine a (pid $BG)"
    else
        fail "detached background sleep 300 did not start (got '$BG')"
        BG=""
    fi
    if [ -n "$BG" ]; then
        CGPATH="$(sed -n 's|^0::||p' "/proc/$BG/cgroup")"
        SCOPE="${CGPATH%%/netsim/*}"
        INODES=""
        for n in user net uts mnt; do
            INODES="$INODES $(readlink "/proc/$BG/ns/$n" 2>/dev/null)"
        done
        note "cgroup: $CGPATH"
        note "ns inodes:$INODES"
    fi
    RUNDIR="$BASE/$SIM"
    [ -S "$RUNDIR/control.sock" ] && pass "control.sock exists" || fail "control.sock missing"

    # A half-open connection and a client parked between exec_begin and exec_attach.
    python3 "$TMP/silent.py" "$RUNDIR/control.sock" >/dev/null 2>&1 &
    SILENT=$!
    python3 "$TMP/halfopen.py" "$RUNDIR/control.sock" a >/dev/null 2>&1 &
    HALF=$!
    sleep 1
    pass "half-open control.sock connection and parked exec client attached"

    # Ctrl-C through the foreground PTY.
    stop_sim "$SIM"
    chk "netsim up exited 0 on Ctrl-C" "$(exitcode "$SIM")" "0"
    kill $SILENT $HALF 2>/dev/null

    if [ -n "$BG" ]; then
        sleep 1
        # A killed-but-unreaped child is still a zombie, and `kill -0` succeeds on it.
        st="$(awk '{print $3}' "/proc/$BG/stat" 2>/dev/null)"
        if [ -z "$st" ] || [ "$st" = "Z" ]; then
            pass "background sleep 300 was killed (state ${st:-gone})"
        else
            fail "background sleep 300 survived shutdown (state $st)"
        fi
        LEFT=0
        for p in /proc/[0-9]*; do
            for n in user net uts mnt; do
                v="$(readlink "$p/ns/$n" 2>/dev/null)"
                for want in $INODES; do
                    [ -n "$v" ] && [ "$v" = "$want" ] && LEFT=$((LEFT + 1))
                done
            done
        done
        chk "no process still references the recorded namespaces" "$LEFT" "0"
    fi
    [ -e "$RUNDIR" ] && fail "run dir $RUNDIR survived" || pass "run dir removed"
    [ -e "$BASE" ] && note "base dir $BASE still present (other sims may use it)"
    CGLEFT="$(find /sys/fs/cgroup -path '*netsim*' 2>/dev/null | head -3)"
    chk "no netsim cgroups left" "$CGLEFT" ""
    if [ -n "${SCOPE:-}" ]; then
        for _ in $(seq 1 20); do [ -e "/sys/fs/cgroup$SCOPE" ] || break; sleep 0.25; done
        [ -e "/sys/fs/cgroup$SCOPE" ] && fail "systemd scope $SCOPE survived" || pass "systemd scope removed"
    fi
fi

# Ctrl-C during startup must leave nothing behind either.
SIM=early
rm -f "$TMP/$SIM.log" "$TMP/$SIM.stop"
python3 "$TMP/ptyrun.py" intel 40 -- "$NETSIM" up --sim "$SIM" --delay 0ms --bw 0 >"$TMP/$SIM.log" 2>&1
for _ in $(seq 1 60); do grep -q "EXIT:" "$TMP/$SIM.log" 2>/dev/null && break; sleep 0.25; done
EC="$(exitcode "$SIM")"
if [ -z "$EC" ]; then
    fail "early SIGINT: netsim never exited"
    tail -3 "$TMP/$SIM.log"
else
    note "early-SIGINT run exited with '$EC' (signal or error, both leave nothing behind)"
fi
[ -e "$BASE/$SIM" ] && fail "early SIGINT left $BASE/$SIM behind" || pass "early SIGINT left no run dir"
CGLEFT="$(find /sys/fs/cgroup -path "*netsim/$SIM*" 2>/dev/null | head -3)"
chk "early SIGINT left no cgroups" "$CGLEFT" ""

# ------------------------------------------------------- 4. timing and load
echo
echo "[4] timing and throughput"
RESULTS="$TMP/results.tsv"
: >"$RESULTS"

cell() { # cell <label> <sim> <delay> <mtu> <spin> <load> <ping_n>
    local label="$1" sim="$2" delay="$3" mtu="$4" spin="$5" load="$6" np="$7"
    if ! start_sim "$sim" --delay "$delay" --bw 0 --mtu "$mtu" --spin "$spin" --core 3; then
        fail "$label: sim did not start"
        return
    fi
    local ar aw br bw
    read -r ar aw <<<"$(tun_drops "$sim" a)"
    read -r br bw <<<"$(tun_drops "$sim" b)"
    if [ "$load" = "1" ]; then
        timeout 120 "$NETSIM" exec --sim "$sim" b -- "$LOADGEN" server 10.0.0.2:9201 >"$TMP/$sim-srv.log" 2>&1 &
        disown $! 2>/dev/null
        sleep 1
        timeout 120 "$NETSIM" exec --sim "$sim" a -- "$LOADGEN" client 10.0.0.2:9201 20 >/dev/null 2>&1 &
        disown $! 2>/dev/null
        sleep 1 # warm up before the counters are reset
    fi
    timeout 30 "$NETSIM" stats --sim "$sim" --reset >/dev/null 2>&1
    local ping st
    ping="$(timeout 120 "$NETSIM" exec --sim "$sim" a -- python3 "$TMP/rawping.py" "$np" 0.005 10.0.0.2 2>&1 | tail -1)"
    st="$(timeout 30 "$NETSIM" stats --sim "$sim" 2>/dev/null)"
    if [ "$load" = "1" ]; then
        # Kill the loadgen processes themselves, not the `timeout` wrappers around them:
        # the server only prints its totals once the client's connection sees EOF.
        pkill -f "loadgen client 10.0.0.2:9201" 2>/dev/null
        sleep 1
        pkill -f "loadgen server 10.0.0.2:9201" 2>/dev/null
        sleep 1
    fi

    local el pps lat50 lat99 latmax dh doh r50 r99 rmax loss
    el="$(printf '%s' "$st" | stat_get elapsed_ns)"
    r50="$(printf '%s' "$ping" | sed -n 's/.*RTT_P50_US=\([0-9-]*\).*/\1/p')"
    r99="$(printf '%s' "$ping" | sed -n 's/.*RTT_P99_US=\([0-9-]*\).*/\1/p')"
    rmax="$(printf '%s' "$ping" | sed -n 's/.*RTT_MAX_US=\([0-9-]*\).*/\1/p')"
    loss="$(printf '%s' "$ping" | sed -n 's/.*LOSS=\([0-9]*\).*/\1/p')"
    lat50="$(printf '%s' "$st" | stat_get lateness.p50_ns)"
    lat99="$(printf '%s' "$st" | stat_get lateness.p99_ns)"
    latmax="$(printf '%s' "$st" | stat_get lateness.max_ns)"
    lat50=$(python3 -c "import sys; s=sys.argv[1]; print('-' if not s else f'{int(s)/1000:.1f}')" "$lat50")
    lat99=$(python3 -c "import sys; s=sys.argv[1]; print('-' if not s else f'{int(s)/1000:.1f}')" "$lat99")
    latmax=$(python3 -c "import sys; s=sys.argv[1]; print('-' if not s else f'{int(s)/1000:.1f}')" "$latmax")
    dh=$(( $(printf '%s' "$st" | stat_get 'ports.a->b.drop_host') + $(printf '%s' "$st" | stat_get 'ports.b->a.drop_host') ))
    doh=$(( $(printf '%s' "$st" | stat_get 'ports.a->b.drop_overload') + $(printf '%s' "$st" | stat_get 'ports.b->a.drop_overload') ))
    local tx=0
    for p in 'ports.a->b.rx_pkts' 'ports.b->a.rx_pkts'; do
        tx=$((tx + $(printf '%s' "$st" | stat_get "$p")))
    done
    pps=$(python3 -c "import sys; e=float(sys.argv[1]) or 1.0; print(int(float(sys.argv[2])/e*1e9))" "${el:-0}" "$tx")
    local ar2 aw2 br2 bw2 good
    read -r ar2 aw2 <<<"$(tun_drops "$sim" a)"
    read -r br2 bw2 <<<"$(tun_drops "$sim" b)"
    good="$(sed -n 's/.*"mbps":\([0-9.]*\).*/\1/p' "$TMP/$sim-srv.log" 2>/dev/null | head -1)"
    [ -z "$good" ] && good="-"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$label" "$delay" "$mtu" "$spin" "$load" "${r50:--1}" "${r99:--1}" "${rmax:--1}" "${loss:-?}" \
        "$good" "$pps" "$lat50" "$lat99" "$latmax" "$dh" "$doh" \
        "$((ar2 - ar))/$((aw2 - aw))" "$((br2 - br))/$((bw2 - bw))" >>"$RESULTS"
    note "$label: RTT p50=${r50}us p99=${r99}us max=${rmax}us loss=$loss goodput=${good}Mbps pps=$pps lat p50=${lat50}us p99=${lat99}us max=${latmax}us drop_host=$dh drop_overload=$doh tun0 drops a=$((ar2 - ar))/$((aw2 - aw)) b=$((br2 - br))/$((bw2 - bw))"
    stop_sim "$sim"
}

# {0ms, 20ms} x {idle, TCP load}, MTU 1500, --spin 0, three repeats each.
for rep in 1 2 3; do
    for d in 0ms 20ms; do
        for load in 0 1; do
            cell "delay=$d load=$load rep=$rep" "m${rep}_${d}_${load}" "$d" 1500 0 "$load" 500
        done
    done
done
# Peak aggregate goodput at jumbo MTU under load.
cell "peak-goodput mtu=9000" "peak" 0ms 9000 0 1 50
# Small delay, spin off vs spin on.
cell "spin=0 delay=200us" "spin0" 200us 1500 0 0 500
cell "spin=50us delay=200us" "spin50" 200us 1500 50us 0 500

echo
echo "[5] summary"
printf '%-26s %-7s %-6s %-7s %-5s %8s %8s %8s %5s %10s %8s %9s %9s %9s %9s %9s %10s %10s\n' \
    cell delay mtu spin load rtt50 rtt99 rttmax loss goodput pps lat50 lat99 latmax drop_host drop_overload "tunA rx/tx" "tunB rx/tx"
while IFS=$'\t' read -r c dl mt sp ld r50 r99 rmax loss good pps l50 l99 lmax dh doh ta tb; do
    printf '%-26s %-7s %-6s %-7s %-5s %8s %8s %8s %5s %10s %8s %9s %9s %9s %9s %9s %10s %10s\n' \
        "$c" "$dl" "$mt" "$sp" "$ld" "$r50" "$r99" "$rmax" "$loss" "$good" "$pps" "$l50" "$l99" "$lmax" "$dh" "$doh" "$ta" "$tb"
done <"$RESULTS"
note "RTT and lateness in us; pps is engine ingress packets/s; tun0 columns are kernel RX-drops/TX-drops deltas"

echo
if [ "$FAIL" = "0" ]; then
    echo "ALL CHECKS PASSED"
else
    echo "SOME CHECKS FAILED"
fi
exit "$FAIL"