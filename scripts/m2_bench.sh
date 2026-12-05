#!/usr/bin/env bash
# M2 benchmark and verification suite for netsim. Linux only, no root.
# Usage: scripts/m2_bench.sh   (from the repo root, after `cargo build --release`)
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1
NETSIM="$ROOT/target/release/netsim"
LOADGEN="$ROOT/target/release/loadgen"
TMP="$(mktemp -d /tmp/netsim-m2-bench.XXXXXX)"
FAIL=0
SIMS=""
SUMMARY="$TMP/summary.txt"
: >"$SUMMARY"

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
rtts_sorted = sorted(rtts)
def p(q):
    return rtts_sorted[min(len(rtts_sorted) - 1, int(q * len(rtts_sorted)))] if rtts_sorted else -1.0
mean = sum(rtts) / len(rtts) if rtts else -1.0
lag1 = 0.0
if len(rtts) > 2:
    m = mean
    num = sum((rtts[i] - m) * (rtts[i + 1] - m) for i in range(len(rtts) - 1))
    den = sum((x - m) ** 2 for x in rtts)
    lag1 = num / den if den > 0 else 0.0
print("RTT_MEAN_US=%.1f RTT_P50_US=%d RTT_P99_US=%d RTT_MAX_US=%d LAG1=%.3f SENT=%d RECV=%d LOSS=%d"
      % (mean, p(0.5), p(0.99), rtts_sorted[-1] if rtts_sorted else 0, lag1, sent, len(rtts), len(pending)))
PY

cat >"$TMP/udp_seq.py" <<'PY'
import select, socket, struct, sys, time

mode = sys.argv[1]
if mode == "recv":
    port, count, timeout = int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4])
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    s.bind(("0.0.0.0", port))
    s.setblocking(False)
    seqs = []
    t_first = None
    t_last = None
    deadline = time.time() + timeout
    while time.time() < deadline:
        rem = max(0.0, deadline - time.time())
        r, _, _ = select.select([s], [], [], min(rem, 0.2))
        if not r:
            if t_last is not None and (time.monotonic() - t_last) > 0.6 and len(seqs) > 0:
                break
            continue
        while True:
            try:
                d, _ = s.recvfrom(65536)
            except (BlockingIOError, InterruptedError):
                break
            now = time.monotonic()
            if t_first is None:
                t_first = now
            t_last = now
            if len(d) >= 4:
                seqs.append(struct.unpack("!I", d[:4])[0])
        if count > 0 and len(seqs) >= count:
            break
    inversions = sum(1 for i in range(1, len(seqs)) if seqs[i] <= seqs[i - 1])
    lost_runs = []
    if count > 0:
        got = set(seqs)
        cur = 0
        for i in range(count):
            if i not in got:
                cur += 1
            elif cur > 0:
                lost_runs.append(cur)
                cur = 0
        if cur > 0:
            lost_runs.append(cur)
    lost_total = sum(lost_runs)
    loss_rate = (lost_total / count) if count > 0 else 0.0
    mean_run = (sum(lost_runs) / len(lost_runs)) if lost_runs else 0.0
    dur = (t_last - t_first) if (t_first is not None and t_last is not None and t_last > t_first) else 0.0
    pps = (len(seqs) / dur) if dur > 0 else 0.0
    print("RECV=%d INVERSIONS=%d LOST=%d LOSS_RATE=%.5f MEAN_RUN=%.3f PPS=%.1f"
          % (len(seqs), inversions, lost_total, loss_rate, mean_run, pps))
elif mode == "send":
    dst, port, count, payload_len, interval_s = sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]), float(sys.argv[6])
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    pad = b"X" * max(0, payload_len - 4)
    nxt = time.perf_counter()
    for i in range(count):
        if interval_s > 0:
            now = time.perf_counter()
            if nxt > now:
                if nxt - now > 0.002:
                    time.sleep(nxt - now - 0.001)
                while time.perf_counter() < nxt:
                    pass
            nxt += interval_s
        s.sendto(struct.pack("!I", i) + pad, (dst, port))
    print("SENT=%d" % count)
PY

pass() { printf '  \033[32mok\033[0m    %s\n' "$1"; }
fail() { printf '  \033[31mFAIL\033[0m  %s\n' "$1"; FAIL=1; }
has() { case "$2" in *"$3"*) pass "$1";; *) fail "$1 -- missing '$3'";; esac; }
note() { printf '  ---- %s\n' "$1"; echo "$1" >>"$SUMMARY"; }

cleanup() {
    for s in $SIMS; do
        touch "$TMP/$s.stop" 2>/dev/null
    done
    sleep 2
    pkill -f "loadgen (client|server)" 2>/dev/null
    pkill -f "$TMP/rawping.py" 2>/dev/null
    pkill -f "$TMP/udp_seq.py" 2>/dev/null
    sleep 1
    rm -rf "$TMP"
    if pgrep -f "release/netsim" >/dev/null 2>&1; then
        echo "WARNING: netsim processes still running:"
        pgrep -af "release/netsim"
    fi
}
trap cleanup EXIT INT TERM

start_sim() {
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

stop_sim() {
    local sim="$1" log
    log="$TMP/$1.log"
    touch "$TMP/$1.stop"
    for _ in $(seq 1 300); do
        grep -q "EXIT:" "$log" 2>/dev/null && break
        sleep 0.1
    done
}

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

py_eval() {
    local code="$1"
    shift
    python3 -c "import sys
$code" "$@"
}

wait_for_srv() {
    local f="$1"
    for _ in $(seq 1 40); do
        grep -q '"mbps"' "$f" 2>/dev/null && return 0
        sleep 0.1
    done
    return 1
}

echo "== netsim M2 benchmark =="
[ -x "$NETSIM" ] || { echo "missing $NETSIM -- run cargo build --release"; exit 1; }
[ -x "$LOADGEN" ] || { echo "missing $LOADGEN -- run cargo build --release"; exit 1; }
command -v python3 >/dev/null || { echo "missing python3"; exit 1; }

# ---------------------------------------------------------------- 1. Bandwidth & Framing
echo
echo "[1] bandwidth & framing"

run_bw_case() {
    local label="$1" sim="$2" target_mbps="$3" src="$4" dst="$5" dst_ip="$6" port_key="$7"
    shift 7
    if ! start_sim "$sim" --core 3 --spin 50us "$@"; then
        fail "$label: sim did not start"
        return
    fi
    local srv_log="$TMP/${sim}_${src}_${dst}.srv"
    local cli_log="$TMP/${sim}_${src}_${dst}.cli"
    timeout 30 "$NETSIM" exec --sim "$sim" "$dst" -- "$LOADGEN" server "${dst_ip}:9301" >"$srv_log" 2>&1 &
    local srv_pid=$!
    sleep 1
    timeout 30 "$NETSIM" exec --sim "$sim" "$src" -- "$LOADGEN" client "${dst_ip}:9301" 5 >"$cli_log" 2>&1 &
    local cli_pid=$!
    sleep 1.5
    timeout 15 "$NETSIM" stats --sim "$sim" --reset >/dev/null 2>&1
    sleep 2.5
    local st
    st="$(timeout 15 "$NETSIM" stats --sim "$sim" 2>/dev/null)"
    wait "$cli_pid" 2>/dev/null || true
    wait_for_srv "$srv_log" || true
    pkill -f "loadgen server ${dst_ip}:9301" 2>/dev/null || true
    wait "$srv_pid" 2>/dev/null || true

    local el swb txb dh lat50 lat99 good
    el="$(printf '%s' "$st" | stat_get elapsed_ns)"
    swb="$(printf '%s' "$st" | stat_get "ports.${port_key}.serialized_wire_bytes")"
    txb="$(printf '%s' "$st" | stat_get "ports.${port_key}.tx_bytes")"
    dh="$(printf '%s' "$st" | stat_get "ports.${port_key}.drop_host")"
    lat50="$(printf '%s' "$st" | stat_get lateness.p50_ns)"
    lat99="$(printf '%s' "$st" | stat_get lateness.p99_ns)"
    good="$(sed -n 's/.*"mbps":\([0-9.]*\).*/\1/p' "$srv_log" | head -1)"
    [ -z "$good" ] && good="0"

    local wire_mbps ip_mbps ratio ok_bw
    read -r wire_mbps ip_mbps ratio ok_bw <<<"$(py_eval '
el, swb, txb, tgt, good = float(sys.argv[1]), float(sys.argv[2]), float(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5])
w = swb * 8.0 / (el / 1e9) / 1e6
ip = txb * 8.0 / (el / 1e9) / 1e6
rat = (good / w * 100.0) if w > 0 else 0.0
ok = "1" if abs(w - tgt) / tgt <= 0.05 else "0"
print(f"{w:.3f} {ip:.3f} {rat:.1f} {ok}")
' "$el" "$swb" "$txb" "$target_mbps" "$good")"

    if [ "$ok_bw" = "1" ]; then
        pass "$label: wire_rate=${wire_mbps}Mbps within +-5% of ${target_mbps}Mbps"
    else
        fail "$label: wire_rate=${wire_mbps}Mbps outside +-5% of ${target_mbps}Mbps"
    fi
    note "$label: target=${target_mbps}Mbps wire=${wire_mbps}Mbps ip=${ip_mbps}Mbps tcp_goodput=${good}Mbps ratio=${ratio}% drop_host=$dh lat_p50=${lat50}ns lat_p99=${lat99}ns"
    stop_sim "$sim"
}

run_bw_case "bw 50Mbps a->b"  "bw50"  50  a b 10.0.0.2 "a->b" --bw 50Mbps
run_bw_case "bw 200Mbps a->b" "bw200" 200 a b 10.0.0.2 "a->b" --bw 200Mbps

# Asymmetric test: both directions on one sim
if start_sim "bwasym" --core 3 --spin 50us --bw 50Mbps --bw-b2a 10Mbps; then
    # a->b (50Mbps)
    timeout 30 "$NETSIM" exec --sim bwasym b -- "$LOADGEN" server 10.0.0.2:9302 >"$TMP/asym_ab.srv" 2>&1 &
    sp=$!
    sleep 1
    timeout 30 "$NETSIM" exec --sim bwasym a -- "$LOADGEN" client 10.0.0.2:9302 5 >/dev/null 2>&1 &
    cp=$!
    sleep 1.5
    timeout 15 "$NETSIM" stats --sim bwasym --reset >/dev/null 2>&1
    sleep 2.5
    timeout 15 "$NETSIM" stats --sim bwasym >"$TMP/asym_ab.stats" 2>/dev/null
    wait "$cp" 2>/dev/null || true
    wait_for_srv "$TMP/asym_ab.srv" || true
    pkill -f "loadgen server 10.0.0.2:9302" 2>/dev/null || true
    wait "$sp" 2>/dev/null || true

    # b->a (10Mbps)
    timeout 30 "$NETSIM" exec --sim bwasym a -- "$LOADGEN" server 10.0.0.1:9303 >"$TMP/asym_ba.srv" 2>&1 &
    sp=$!
    sleep 1
    timeout 30 "$NETSIM" exec --sim bwasym b -- "$LOADGEN" client 10.0.0.1:9303 5 >/dev/null 2>&1 &
    cp=$!
    sleep 1.5
    timeout 15 "$NETSIM" stats --sim bwasym --reset >/dev/null 2>&1
    sleep 2.5
    timeout 15 "$NETSIM" stats --sim bwasym >"$TMP/asym_ba.stats" 2>/dev/null
    wait "$cp" 2>/dev/null || true
    wait_for_srv "$TMP/asym_ba.srv" || true
    pkill -f "loadgen server 10.0.0.1:9303" 2>/dev/null || true
    wait "$sp" 2>/dev/null || true

    for dir_info in "a->b:50:$TMP/asym_ab.stats:$TMP/asym_ab.srv" "b->a:10:$TMP/asym_ba.stats:$TMP/asym_ba.srv"; do
        IFS=: read -r pk tgt stf srvf <<<"$dir_info"
        el="$(stat_get elapsed_ns <"$stf")"
        swb="$(stat_get "ports.${pk}.serialized_wire_bytes" <"$stf")"
        txb="$(stat_get "ports.${pk}.tx_bytes" <"$stf")"
        dh="$(stat_get "ports.${pk}.drop_host" <"$stf")"
        lat50="$(stat_get lateness.p50_ns <"$stf")"
        lat99="$(stat_get lateness.p99_ns <"$stf")"
        good="$(sed -n 's/.*"mbps":\([0-9.]*\).*/\1/p' "$srvf" | head -1)"
        [ -z "$good" ] && good="0"
        read -r w ip rat ok <<<"$(py_eval '
el, swb, txb, tgt, good = float(sys.argv[1]), float(sys.argv[2]), float(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5])
w = swb * 8.0 / (el / 1e9) / 1e6
ip = txb * 8.0 / (el / 1e9) / 1e6
rat = (good / w * 100.0) if w > 0 else 0.0
ok = "1" if abs(w - tgt) / tgt <= 0.05 else "0"
print(f"{w:.3f} {ip:.3f} {rat:.1f} {ok}")
' "$el" "$swb" "$txb" "$tgt" "$good")"
        if [ "$ok" = "1" ]; then
            pass "asym ${pk}: wire=${w}Mbps within +-5% of ${tgt}Mbps"
        else
            fail "asym ${pk}: wire=${w}Mbps outside +-5% of ${tgt}Mbps"
        fi
        note "asym ${pk}: target=${tgt}Mbps wire=${w}Mbps ip=${ip}Mbps tcp_goodput=${good}Mbps ratio=${rat}% drop_host=$dh lat_p50=${lat50}ns lat_p99=${lat99}ns"
    done
    stop_sim "bwasym"
else
    fail "bwasym did not start"
fi

# Small-packet framing test: 64 B IP (36 B UDP payload) at 10Mbps.
# ethernet wire = 64+38 = 102 B (12254.9 pps); none wire = 64 B (19531.2 pps, 1.594x).
for fr in ethernet none; do
    sim="fr_${fr}"
    if start_sim "$sim" --core 3 --spin 50us --bw 10Mbps --framing "$fr" --buffer 64KB; then
        timeout 25 "$NETSIM" exec --sim "$sim" b -- python3 "$TMP/udp_seq.py" recv 9401 0 6 >"$TMP/${sim}.rcv" 2>&1 &
        rp=$!
        sleep 1
        timeout 25 "$NETSIM" exec --sim "$sim" a -- python3 "$TMP/udp_seq.py" send 10.0.0.2 9401 160000 36 0.000025 >/dev/null 2>&1 &
        sp=$!
        sleep 1.0
        timeout 10 "$NETSIM" stats --sim "$sim" --reset >/dev/null 2>&1
        sleep 2.0
        st="$(timeout 10 "$NETSIM" stats --sim "$sim" 2>/dev/null)"
        pkill -f "$TMP/udp_seq.py" 2>/dev/null || true
        wait "$sp" 2>/dev/null || true
        wait "$rp" 2>/dev/null || true
        el="$(printf '%s' "$st" | stat_get elapsed_ns)"
        txp="$(printf '%s' "$st" | stat_get 'ports.a->b.tx_pkts')"
        pps_m="$(py_eval 'print(f"{float(sys.argv[1]) / (float(sys.argv[2]) / 1e9):.1f}")' "$txp" "$el")"
        eval "PPS_${fr}=$pps_m"
        note "framing=$fr (64B IP): measured_pps=$pps_m"
        stop_sim "$sim"
    else
        fail "framing $fr sim did not start"
    fi
done
read -r ok_fr msg_fr <<<"$(py_eval '
pe, pn = float(sys.argv[1]), float(sys.argv[2])
te, tn = 10_000_000 / (102 * 8), 10_000_000 / (64 * 8)
ok = abs(pe - te) / te <= 0.06 and abs(pn - tn) / tn <= 0.06 and pn > pe * 1.45
print("1" if ok else "0", f"eth={pe:.0f}(theory={te:.0f})_none={pn:.0f}(theory={tn:.0f})_ratio={pn/pe:.2f}x")
' "${PPS_ethernet:-0}" "${PPS_none:-0}")"
if [ "$ok_fr" = "1" ]; then
    pass "framing 64B UDP pps matches theory ($msg_fr)"
else
    fail "framing 64B UDP pps mismatch ($msg_fr)"
fi

# ---------------------------------------------------------------- 2. Queueing Delay
echo
echo "[2] queueing delay"
if start_sim "qdelay" --core 3 --bw 20Mbps --delay 10ms --buffer 256KB; then
    idle_ping="$(timeout 20 "$NETSIM" exec --sim qdelay a -- python3 "$TMP/rawping.py" 40 0.025 10.0.0.2 2>&1 | tail -1)"
    idle_p50="$(printf '%s' "$idle_ping" | sed -n 's/.*RTT_P50_US=\([0-9-]*\).*/\1/p')"

    timeout 30 "$NETSIM" exec --sim qdelay b -- "$LOADGEN" server 10.0.0.2:9304 >/dev/null 2>&1 &
    sp=$!
    sleep 1
    timeout 30 "$NETSIM" exec --sim qdelay a -- "$LOADGEN" client 10.0.0.2:9304 6 >/dev/null 2>&1 &
    cp=$!
    sleep 1.5
    timeout 15 "$NETSIM" stats --sim qdelay --reset >/dev/null 2>&1
    load_ping="$(timeout 20 "$NETSIM" exec --sim qdelay a -- python3 "$TMP/rawping.py" 40 0.05 10.0.0.2 2>&1 | tail -1)"
    load_p50="$(printf '%s' "$load_ping" | sed -n 's/.*RTT_P50_US=\([0-9-]*\).*/\1/p')"
    st="$(timeout 15 "$NETSIM" stats --sim qdelay 2>/dev/null)"
    dq="$(printf '%s' "$st" | stat_get 'ports.a->b.drop_queue')"
    wait "$cp" 2>/dev/null || true
    pkill -f "loadgen server 10.0.0.2:9304" 2>/dev/null || true
    wait "$sp" 2>/dev/null || true

    ok_qd="$(py_eval 'print("1" if int(sys.argv[2]) > int(sys.argv[1]) + 25000 and int(sys.argv[3]) > 0 else "0")' "$idle_p50" "$load_p50" "$dq")"
    if [ "$ok_qd" = "1" ]; then
        pass "queueing delay observed: idle_p50=${idle_p50}us loaded_p50=${load_p50}us drop_queue=$dq"
    else
        fail "queueing delay check failed: idle_p50=${idle_p50}us loaded_p50=${load_p50}us drop_queue=$dq"
    fi
    note "queueing: idle_p50=${idle_p50}us loaded_p50=${load_p50}us drop_queue=$dq"
    stop_sim "qdelay"
else
    fail "qdelay sim did not start"
fi

# ---------------------------------------------------------------- 3. ECN
echo
echo "[3] ECN"
run_ecn_case() {
    local sim="$1" ecn_flag="$2"
    shift 2
    if ! start_sim "$sim" --core 3 --bw 50Mbps --delay 5ms --buffer 256KB "$@"; then
        fail "$sim did not start"
        return
    fi
    if [ "$ecn_flag" = "1" ]; then
        timeout 15 "$NETSIM" exec --sim "$sim" a -- sysctl -w net.ipv4.tcp_ecn=1 >/dev/null 2>&1
        timeout 15 "$NETSIM" exec --sim "$sim" b -- sysctl -w net.ipv4.tcp_ecn=1 >/dev/null 2>&1
    fi
    timeout 30 "$NETSIM" exec --sim "$sim" b -- "$LOADGEN" server 10.0.0.2:9305 >/dev/null 2>&1 &
    local sp=$!
    sleep 1
    timeout 30 "$NETSIM" exec --sim "$sim" a -- "$LOADGEN" client 10.0.0.2:9305 6 >/dev/null 2>&1 &
    local cp=$!
    sleep 1.5
    timeout 15 "$NETSIM" stats --sim "$sim" --reset >/dev/null 2>&1
    local ping st r50 dq em
    ping="$(timeout 20 "$NETSIM" exec --sim "$sim" a -- python3 "$TMP/rawping.py" 50 0.04 10.0.0.2 2>&1 | tail -1)"
    r50="$(printf '%s' "$ping" | sed -n 's/.*RTT_P50_US=\([0-9-]*\).*/\1/p')"
    st="$(timeout 15 "$NETSIM" stats --sim "$sim" 2>/dev/null)"
    dq="$(printf '%s' "$st" | stat_get 'ports.a->b.drop_queue')"
    em="$(printf '%s' "$st" | stat_get 'ports.a->b.ecn_marked')"
    wait "$cp" 2>/dev/null || true
    pkill -f "loadgen server 10.0.0.2:9305" 2>/dev/null || true
    wait "$sp" 2>/dev/null || true
    eval "ECN_${ecn_flag}_R50=$r50; ECN_${ecn_flag}_DQ=$dq; ECN_${ecn_flag}_EM=$em"
    note "ecn=${ecn_flag}: loaded_rtt_p50=${r50}us drop_queue=$dq ecn_marked=$em"
    stop_sim "$sim"
}
run_ecn_case "ecn_off" 0
run_ecn_case "ecn_on"  1 --ecn-k 32KB

ok_ecn="$(py_eval '
r_off, d_off, r_on, d_on, em = map(int, sys.argv[1:6])
ok = em > 0 and r_on < r_off and d_on < d_off
print("1" if ok else "0")
' "$ECN_0_R50" "$ECN_0_DQ" "$ECN_1_R50" "$ECN_1_DQ" "$ECN_1_EM")"
if [ "$ok_ecn" = "1" ]; then
    pass "ECN reduced RTT (${ECN_0_R50}us -> ${ECN_1_R50}us) & drops (${ECN_0_DQ} -> ${ECN_1_DQ}), marked=${ECN_1_EM}"
else
    fail "ECN check failed (off: rtt=${ECN_0_R50}us dq=${ECN_0_DQ}; on: rtt=${ECN_1_R50}us dq=${ECN_1_DQ} marked=${ECN_1_EM})"
fi

# ---------------------------------------------------------------- 4. Jitter
echo
echo "[4] jitter"
for corr in 0.0 0.7; do
    sim="jit_${corr/./_}"
    if start_sim "$sim" --core 3 --bw 0 --delay 10ms --jitter 5ms --delay-b2a 0ms --jitter-b2a 0ms --jitter-corr "$corr" --seed 42; then
        out="$(timeout 40 "$NETSIM" exec --sim "$sim" a -- python3 "$TMP/rawping.py" 500 0.025 10.0.0.2 2>&1 | tail -1)"
        mean_us="$(printf '%s' "$out" | sed -n 's/.*RTT_MEAN_US=\([0-9.-]*\).*/\1/p')"
        lag1="$(printf '%s' "$out" | sed -n 's/.*LAG1=\([0-9.-]*\).*/\1/p')"
        key="${corr/./_}"
        eval "JIT_${key}_MEAN=$mean_us; JIT_${key}_LAG1=$lag1"
        note "jitter corr=$corr: rtt_mean=${mean_us}us lag1=${lag1}"
        stop_sim "$sim"
    else
        fail "jitter corr=$corr sim did not start"
    fi
done
ok_jit="$(py_eval '
m0, l0, m7, l7 = map(float, sys.argv[1:5])
ok = (13800 <= m0 <= 17000) and (13800 <= m7 <= 17000) and (l7 > l0 + 0.30) and (l7 > 0.40)
print("1" if ok else "0")
' "$JIT_0_0_MEAN" "$JIT_0_0_LAG1" "$JIT_0_7_MEAN" "$JIT_0_7_LAG1")"
if [ "$ok_jit" = "1" ]; then
    pass "jitter mean & correlation verified (corr=0: mean=${JIT_0_0_MEAN}us lag1=${JIT_0_0_LAG1}; corr=0.7: mean=${JIT_0_7_MEAN}us lag1=${JIT_0_7_LAG1})"
else
    fail "jitter mean/correlation check failed (corr=0: mean=${JIT_0_0_MEAN}us lag1=${JIT_0_0_LAG1}; corr=0.7: mean=${JIT_0_7_MEAN}us lag1=${JIT_0_7_LAG1})"
fi

if start_sim "jitburst" --core 3 --bw 0 --delay 10ms --jitter 5ms --jitter-dist exp --seed 42; then
    timeout 20 "$NETSIM" exec --sim jitburst b -- python3 "$TMP/udp_seq.py" recv 9402 200 6 >"$TMP/jitburst.rcv" 2>&1 &
    rp=$!
    sleep 1
    timeout 20 "$NETSIM" exec --sim jitburst a -- python3 "$TMP/udp_seq.py" send 10.0.0.2 9402 200 32 0.0002 >/dev/null 2>&1
    wait "$rp" 2>/dev/null || true
    rcv_out="$(cat "$TMP/jitburst.rcv")"
    st="$(timeout 10 "$NETSIM" stats --sim jitburst 2>/dev/null)"
    jc="$(printf '%s' "$st" | stat_get 'ports.a->b.jitter_clamped')"
    inv="$(printf '%s' "$rcv_out" | sed -n 's/.*INVERSIONS=\([0-9]*\).*/\1/p')"
    rcvd="$(printf '%s' "$rcv_out" | sed -n 's/.*RECV=\([0-9]*\).*/\1/p')"
    if [ "${inv:-1}" = "0" ] && [ "${rcvd:-0}" = "200" ] && [ "${jc:-0}" -gt 0 ]; then
        pass "jitter burst FIFO: recv=$rcvd inversions=$inv jitter_clamped=$jc"
    else
        fail "jitter burst FIFO failed: recv=$rcvd inversions=$inv jitter_clamped=$jc"
    fi
    note "jitter burst: recv=$rcvd inversions=$inv jitter_clamped=$jc"
    stop_sim "jitburst"
else
    fail "jitburst sim did not start"
fi

# ---------------------------------------------------------------- 5. Loss
echo
echo "[5] loss"
run_loss_case() {
    local label="$1" sim="$2" exp_rate="$3" exp_run="$4" tol_r="$5" tol_run="$6"
    shift 6
    if ! start_sim "$sim" --core 3 --bw 0 --seed 42 "$@"; then
        fail "$label: sim did not start"
        return
    fi
    timeout 25 "$NETSIM" exec --sim "$sim" b -- python3 "$TMP/udp_seq.py" recv 9403 5000 10 >"$TMP/${sim}.rcv" 2>&1 &
    local rp=$!
    sleep 1
    timeout 25 "$NETSIM" exec --sim "$sim" a -- python3 "$TMP/udp_seq.py" send 10.0.0.2 9403 5000 32 0.0003 >/dev/null 2>&1
    wait "$rp" 2>/dev/null || true
    local rcv_out st dq dh doh rate mrun
    rcv_out="$(cat "$TMP/${sim}.rcv")"
    st="$(timeout 10 "$NETSIM" stats --sim "$sim" 2>/dev/null)"
    dq="$(printf '%s' "$st" | stat_get 'ports.a->b.drop_queue')"
    dh="$(printf '%s' "$st" | stat_get 'ports.a->b.drop_host')"
    doh="$(printf '%s' "$st" | stat_get 'ports.a->b.drop_overload')"
    rate="$(printf '%s' "$rcv_out" | sed -n 's/.*LOSS_RATE=\([0-9.]*\).*/\1/p')"
    mrun="$(printf '%s' "$rcv_out" | sed -n 's/.*MEAN_RUN=\([0-9.]*\).*/\1/p')"
    ok_l="$(py_eval '
r, mr, er, emr, tr, tmr, dq, dh, doh = map(float, sys.argv[1:10])
ok = abs(r - er) <= tr and abs(mr - emr) <= tmr and dq == 0 and dh == 0 and doh == 0
print("1" if ok else "0")
' "$rate" "$mrun" "$exp_rate" "$exp_run" "$tol_r" "$tol_run" "$dq" "$dh" "$doh")"
    if [ "$ok_l" = "1" ]; then
        pass "$label: loss_rate=$rate mean_run=$mrun (drops q=$dq h=$dh o=$doh)"
    else
        fail "$label: loss_rate=$rate (want $exp_rate+-$tol_r) mean_run=$mrun (want $exp_run+-$tol_run) q=$dq h=$dh o=$doh"
    fi
    note "$label: loss_rate=$rate mean_run=$mrun drop_queue=$dq drop_host=$dh drop_overload=$doh"
    stop_sim "$sim"
}
run_loss_case "Bernoulli 5%" "loss_bern" 0.050 1.053 0.015 0.25 --loss 5%
run_loss_case "Gilbert-Elliott" "loss_ge" 0.0909 5.0 0.030 1.5 --ge-p-bad 0.02 --ge-p-good 0.20 --ge-loss-bad 1.0

# ---------------------------------------------------------------- 6. PMTU (3 isolated sims)
echo
echo "[6] PMTU & blackhole"
if start_sim "pmtu_ping" --core 3 --mtu 1500 --link-mtu 1200; then
    pout="$(timeout 15 "$NETSIM" exec --sim pmtu_ping a -- ping -M do -s 1400 -c 1 -W 2 10.0.0.2 2>&1)"
    st="$(timeout 10 "$NETSIM" stats --sim pmtu_ping 2>/dev/null)"
    dm="$(printf '%s' "$st" | stat_get 'ports.a->b.drop_mtu')"
    idlv="$(printf '%s' "$st" | stat_get 'ports.a->b.icmp_delivered')"
    has "pmtu_ping reports Frag needed / mtu=1200" "$pout" "1200"
    if [ "${dm:-0}" -ge 1 ] && [ "${idlv:-0}" -ge 1 ]; then
        pass "pmtu_ping counters: drop_mtu=$dm icmp_delivered=$idlv"
    else
        fail "pmtu_ping counters: drop_mtu=$dm icmp_delivered=$idlv"
    fi
    note "pmtu_ping: drop_mtu=$dm icmp_delivered=$idlv"
    stop_sim "pmtu_ping"
else
    fail "pmtu_ping sim did not start"
fi

if start_sim "pmtu_tcp" --core 3 --mtu 1500 --link-mtu 1200; then
    timeout 25 "$NETSIM" exec --sim pmtu_tcp b -- "$LOADGEN" server 10.0.0.2:9306 >"$TMP/pmtu_tcp.srv" 2>&1 &
    sp=$!
    sleep 1
    timeout 25 "$NETSIM" exec --sim pmtu_tcp a -- "$LOADGEN" client 10.0.0.2:9306 2 >"$TMP/pmtu_tcp.cli" 2>&1
    wait_for_srv "$TMP/pmtu_tcp.srv" || true
    pkill -f "loadgen server 10.0.0.2:9306" 2>/dev/null || true
    wait "$sp" 2>/dev/null || true
    st="$(timeout 10 "$NETSIM" stats --sim pmtu_tcp 2>/dev/null)"
    dm="$(printf '%s' "$st" | stat_get 'ports.a->b.drop_mtu')"
    idlv="$(printf '%s' "$st" | stat_get 'ports.a->b.icmp_delivered')"
    sbytes="$(sed -n 's/.*"bytes":\([0-9]*\).*/\1/p' "$TMP/pmtu_tcp.srv" | head -1)"
    cbytes="$(sed -n 's/.*sent \([0-9]*\) bytes.*/\1/p' "$TMP/pmtu_tcp.cli" | head -1)"
    if [ -n "$sbytes" ] && [ "$sbytes" = "$cbytes" ] && [ "${sbytes:-0}" -gt 100000 ] && [ "${dm:-0}" -ge 1 ] && [ "${idlv:-0}" -ge 1 ]; then
        pass "pmtu_tcp adapted and transferred ${sbytes}B (drop_mtu=$dm icmp_delivered=$idlv)"
    else
        fail "pmtu_tcp failed: srv=$sbytes cli=$cbytes drop_mtu=$dm icmp_delivered=$idlv"
    fi
    note "pmtu_tcp: bytes=${sbytes:-0} drop_mtu=$dm icmp_delivered=$idlv"
    stop_sim "pmtu_tcp"
else
    fail "pmtu_tcp sim did not start"
fi

if start_sim "pmtu_bh" --core 3 --mtu 1500 --link-mtu 1200 --blackhole; then
    pout="$(timeout 15 "$NETSIM" exec --sim pmtu_bh a -- ping -M do -s 1400 -c 1 -W 1 10.0.0.2 2>&1)"
    prc=$?
    st="$(timeout 10 "$NETSIM" stats --sim pmtu_bh 2>/dev/null)"
    dm="$(printf '%s' "$st" | stat_get 'ports.a->b.drop_mtu')"
    ig="$(printf '%s' "$st" | stat_get 'ports.a->b.icmp_generated')"
    if [ "$prc" -ne 0 ] && [ "${dm:-0}" -ge 1 ] && [ "${ig:-99}" -eq 0 ]; then
        pass "pmtu_bh timed out silently: rc=$prc drop_mtu=$dm icmp_generated=$ig"
    else
        fail "pmtu_bh failed: rc=$prc drop_mtu=$dm icmp_generated=$ig out=$pout"
    fi
    note "pmtu_bh: rc=$prc drop_mtu=$dm icmp_generated=$ig"
    stop_sim "pmtu_bh"
else
    fail "pmtu_bh sim did not start"
fi

echo
echo "== M2 summary =="
cat "$SUMMARY"

echo
if [ "$FAIL" = "0" ]; then
    echo "ALL M2 CHECKS PASSED"
else
    echo "SOME M2 CHECKS FAILED"
fi
exit "$FAIL"
