#!/usr/bin/env bash
# M5 benchmark and verification suite for netsim. Linux only, no root.
# Usage: scripts/m5_bench.sh   (from the repo root, after `cargo build --release`)
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1
NETSIM="$ROOT/target/release/netsim"
LOADGEN="$ROOT/target/release/loadgen"
TMP="$(mktemp -d /tmp/netsim-m5-bench.XXXXXX)"
FAIL=0
SIMS=""
BASE="${XDG_RUNTIME_DIR:-/tmp/netsim-$(id -u)}/netsim"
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

pass() { printf '  \033[32mok\033[0m    %s\n' "$1"; }
fail() { printf '  \033[31mFAIL\033[0m  %s\n' "$1"; FAIL=1; }
chk() { if [ "$2" = "$3" ]; then pass "$1"; else fail "$1 -- want '$3', got '$2'"; fi; }
has() { case "$2" in *"$3"*) pass "$1";; *) fail "$1 -- missing '$3' in: $2";; esac; }
note() { printf '  ---- %s\n' "$1"; echo "$1" >>"$SUMMARY"; }

cleanup() {
    for s in $SIMS; do
        touch "$TMP/$s.stop" 2>/dev/null
    done
    sleep 1
    pkill -f "[l]oadgen" 2>/dev/null || true
    pkill -f "$TMP/" 2>/dev/null || true
    sleep 1
    rm -rf "$TMP"
    if pgrep -f "release/netsim" >/dev/null 2>&1; then
        echo "WARNING: netsim processes still running:"
        pgrep -af "release/netsim"
    fi
}
trap cleanup EXIT INT TERM

start_topo() { # start_topo <sim> <topo.toml> [extra args...]
    local sim="$1" toml="$2" log stop
    shift 2
    log="$TMP/$sim.log"
    stop="$TMP/$sim.stop"
    rm -f "$log" "$stop"
    SIMS="$SIMS $sim"
    python3 "$TMP/ptyrun.py" wait "$stop" -- "$NETSIM" up "$toml" --sim "$sim" "$@" >"$log" 2>&1 &
    for _ in $(seq 1 200); do
        grep -q "netsim: sim" "$log" 2>/dev/null && return 0
        sleep 0.05
    done
    return 1
}

stop_sim() {
    local sim="$1" log
    log="$TMP/$1.log"
    touch "$TMP/$1.stop"
    for _ in $(seq 1 300); do
        grep -q "EXIT:" "$log" 2>/dev/null && break
        sleep 0.05
    done
}

exitcode() { sed -n 's/.*EXIT://p' "$TMP/$1.log" 2>/dev/null | tail -1; }

jget() {
    python3 -c '
import json, sys
d = json.load(sys.stdin)
for k in sys.argv[1:]:
    d = d[k] if isinstance(d, dict) and k in d else None
    if d is None:
        break
if isinstance(d, bool):
    print("true" if d else "false")
elif d is None:
    print("")
else:
    print(d)
' "$@"
}

ping_avg_ms() {
    local sim="$1" src="$2" dst="$3" count="${4:-5}"
    "$NETSIM" exec --sim "$sim" "$src" -- ping -n -q -c "$count" -i 0.05 -W 1 "$dst" 2>/dev/null \
        | awk -F'/' '/rtt|round-trip/{print $5}'
}

echo "== netsim M5 benchmark =="
[ -x "$NETSIM" ] || { echo "missing $NETSIM -- run cargo build --release"; exit 1; }
[ -x "$LOADGEN" ] || { echo "missing $LOADGEN -- run cargo build --release"; exit 1; }
command -v python3 >/dev/null || { echo "missing python3"; exit 1; }

# ---------------------------------------------------------------- 1. Scheduled TCP partition & heal
echo
echo "[1] Scheduled TCP partition & heal (netsim scenario run)"
cat >"$TMP/line.toml" <<'TOML'
name = "m5part"
seed = 7
[[node]]
name = "a"
kind = "machine"
ip = "10.0.1.1/24"
[[node]]
name = "s1"
kind = "switch"
[[node]]
name = "b"
kind = "machine"
ip = "10.0.2.1/24"
[[link]]
between = ["a", "s1"]
bandwidth = "100Mbps"
latency = "5ms"
[[link]]
between = ["s1", "b"]
bandwidth = "100Mbps"
latency = "5ms"
TOML

start_topo m5part "$TMP/line.toml" || { cat "$TMP/m5part.log"; exit 1; }
has "cgroup enabled on m5part" "$(head -5 "$TMP/m5part.log")" "cgroup=enabled"

cat >"$TMP/part_srv.py" <<'PY'
import json, socket, sys, time
log_path = sys.argv[1]
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 9001))
s.listen(4)
conn_count = 0
with open(log_path, "w") as f:
    conn, _ = s.accept()
    conn_count += 1
    f.write(json.dumps({"event": "accept", "conn": conn_count, "t": time.monotonic()}) + "\n")
    f.flush()
    buf = b""
    while True:
        d = conn.recv(4096)
        if not d:
            break
        buf += d
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            f.write(json.dumps({"event": "msg", "msg": line.decode(), "t": time.monotonic()}) + "\n")
            f.flush()
            if line == b"CLOSE":
                conn.close()
                sys.exit(0)
PY

cat >"$TMP/part_cli.py" <<'PY'
import json, os, socket, sys, time
trig, done, log_path = sys.argv[1], sys.argv[2], sys.argv[3]
s = socket.create_connection(("10.0.2.1", 9001), timeout=5)
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
hb = 0
probe_sent = False
with open(log_path, "w") as f:
    while not os.path.exists(done):
        hb += 1
        msg = f"HB:{hb}"
        s.sendall((msg + "\n").encode())
        f.write(json.dumps({"event": "tx", "msg": msg, "t": time.monotonic()}) + "\n")
        f.flush()
        if not probe_sent and os.path.exists(trig):
            probe_sent = True
            s.sendall(b"PROBE:42\n")
            f.write(json.dumps({"event": "probe_tx", "msg": "PROBE:42", "t": time.monotonic()}) + "\n")
            f.flush()
        time.sleep(0.1)
    s.sendall(b"CLOSE\n")
s.close()
PY

"$NETSIM" exec --sim m5part b -- python3 "$TMP/part_srv.py" "$TMP/part_rx.log" &
SRV_PID=$!
sleep 0.2
"$NETSIM" exec --sim m5part a -- python3 "$TMP/part_cli.py" "$TMP/part_trig" "$TMP/part_done" "$TMP/part_tx.log" &
CLI_PID=$!

for _ in $(seq 1 50); do
    grep -q '"HB:2"' "$TMP/part_rx.log" 2>/dev/null && break
    sleep 0.05
done
has "pre-partition heartbeats arrived" "$(cat "$TMP/part_rx.log" 2>/dev/null || true)" '"HB:2"'

cat >"$TMP/part.toml" <<'TOML'
[[event]]
at = "500ms"
action = "partition"
groups = [["a"], ["b"]]
duration = "1500ms"
TOML

SC_OUT="$("$NETSIM" scenario --sim m5part run "$TMP/part.toml")"
has "scenario scheduled partition" "$SC_OUT" '"scheduled":1'
chk "scenario last_at_ns == 500ms" "$(printf '%s' "$SC_OUT" | jget last_at_ns)" "500000000"

# Wait for partition to appear in fault ls (around 500ms)
PART_OBS=""
for _ in $(seq 1 80); do
    FL="$("$NETSIM" fault --sim m5part ls)"
    if printf '%s' "$FL" | grep -q '"kind":"partition"'; then
        PART_OBS="$FL"
        break
    fi
    sleep 0.05
done
has "fault ls shows partition" "$PART_OBS" '"kind":"partition"'

DP_BEFORE="$(( $("$NETSIM" stats --sim m5part | jget machines a drop_partition) + 0 ))"
touch "$TMP/part_trig"
sleep 0.45
DP_DURING="$(( $("$NETSIM" stats --sim m5part | jget machines a drop_partition) + 0 ))"
DP_DELTA=$((DP_DURING - DP_BEFORE))
if [ "$DP_DELTA" -gt 0 ]; then
    pass "partition drop_partition delta > 0 ($DP_DELTA)"
else
    fail "partition drop_partition delta ($DP_DELTA)"
fi
if grep -q '"PROBE:42"' "$TMP/part_rx.log" 2>/dev/null; then
    fail "PROBE:42 arrived during active partition"
else
    pass "PROBE:42 blocked during active partition"
fi

# Wait for heal (partition expires at 500 + 1500 = 2000ms)
HEALED=0
for _ in $(seq 1 100); do
    FL="$("$NETSIM" fault --sim m5part ls)"
    if printf '%s' "$FL" | grep -q '"faults":\[\]'; then
        HEALED=1
        break
    fi
    sleep 0.05
done
chk "partition healed (fault ls empty)" "$HEALED" "1"

# Wait for PROBE:42 and a post-heal heartbeat on original socket
PROBE_ARRIVED=0
for _ in $(seq 1 100); do
    if grep -q '"PROBE:42"' "$TMP/part_rx.log" 2>/dev/null; then
        PROBE_ARRIVED=1
        break
    fi
    sleep 0.05
done
chk "PROBE:42 arrived after heal on original TCP socket" "$PROBE_ARRIVED" "1"
sleep 0.35
touch "$TMP/part_done"
wait "$CLI_PID" 2>/dev/null || true
wait "$SRV_PID" 2>/dev/null || true

PART_INFO="$(python3 -c '
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
conns = [r["conn"] for r in rows if r["event"] == "accept"]
msgs = [r for r in rows if r["event"] == "msg"]
probe_idx = next((i for i, r in enumerate(msgs) if r["msg"] == "PROBE:42"), -1)
after_hbs = [r["msg"] for r in msgs[probe_idx+1:] if r["msg"].startswith("HB:")] if probe_idx >= 0 else []
t0 = rows[0]["t"]
probe_t = msgs[probe_idx]["t"] - t0 if probe_idx >= 0 else -1
print(f"conns={len(conns)} probe_t={probe_t:.3f}s post_probe_hbs={len(after_hbs)} drop_partition={sys.argv[2]}")
' "$TMP/part_rx.log" "$DP_DELTA")"
has "single TCP socket carried pre+post-heal traffic" "$PART_INFO" "conns=1 "
note "Partition/Heal: $PART_INFO"
stop_sim m5part

# ---------------------------------------------------------------- 2. 7-to-1 Incast with ECN
echo
echo "[2] 7-to-1 Incast with ECN"
cat >"$TMP/incast.toml" <<'TOML'
name = "m5incast"
seed = 11

[profile.incast_dl]
bandwidth = "100Mbps"
latency = "200us"
mtu = 1500
buffer = "256KB"
ecn_k = "32KB"

[[spine_leaf]]
name = "dc1"
spines = 1
leaves = 1
hosts_per_leaf = 8
subnet = "10.0.0.0/16"
downlink = "incast_dl"
TOML

start_topo m5incast "$TMP/incast.toml" || { cat "$TMP/m5incast.log"; exit 1; }

AVAIL_CC="$("$NETSIM" exec --sim m5incast dc1.leaf-1.host-1 -- cat /proc/sys/net/ipv4/tcp_available_congestion_control)"
if printf '%s' "$AVAIL_CC" | grep -qw "dctcp"; then
    CC_MODE="dctcp"
    DCTCP_NOTE="DCTCP=active"
else
    CC_MODE="cubic"
    DCTCP_NOTE="DCTCP=skipped (cubic + tcp_ecn=1)"
fi

cat >"$TMP/incast_rx.py" <<'PY'
import json, socket, sys, threading
log_path = sys.argv[1]
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 9100))
s.listen(16)
totals = []
lock = threading.Lock()
def handle(c, idx):
    tot = 0
    while True:
        d = c.recv(65536)
        if not d:
            break
        tot += len(d)
    c.close()
    with lock:
        totals.append((idx, tot))
threads = []
for i in range(7):
    c, _ = s.accept()
    t = threading.Thread(target=handle, args=(c, i))
    t.start()
    threads.append(t)
for t in threads:
    t.join()
with open(log_path, "w") as f:
    json.dump({"conns": len(totals), "bytes": [b for _, b in sorted(totals)]}, f)
PY

cat >"$TMP/incast_tx.py" <<'PY'
import os, socket, sys, time
ready_file, go_file = sys.argv[1], sys.argv[2]
s = socket.create_connection(("10.0.0.10", 9100), timeout=10)
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
with open(ready_file, "w") as f:
    f.write("1")
while not os.path.exists(go_file):
    time.sleep(0.01)
chunk = b"X" * 32768
t_end = time.monotonic() + 1.5
while time.monotonic() < t_end:
    s.sendall(chunk)
s.close()
PY

for h in $(seq 1 8); do
    "$NETSIM" exec --sim m5incast "dc1.leaf-1.host-$h" -- sh -c "echo 1 > /proc/sys/net/ipv4/tcp_ecn; [ '$CC_MODE' = 'dctcp' ] && echo dctcp > /proc/sys/net/ipv4/tcp_congestion_control || true"
done

"$NETSIM" exec --sim m5incast dc1.leaf-1.host-1 -- python3 "$TMP/incast_rx.py" "$TMP/incast_rx.json" &
IRX_PID=$!
sleep 0.2

TX_PIDS=""
for h in $(seq 2 8); do
    "$NETSIM" exec --sim m5incast "dc1.leaf-1.host-$h" -- python3 "$TMP/incast_tx.py" "$TMP/in_ready_$h" "$TMP/in_go" &
    TX_PIDS="$TX_PIDS $!"
done

for h in $(seq 2 8); do
    for _ in $(seq 1 100); do
        [ -f "$TMP/in_ready_$h" ] && break
        sleep 0.02
    done
done
ECN_BEFORE="$(( $("$NETSIM" stats --sim m5incast | jget ports 'dc1.leaf-1->dc1.leaf-1.host-1' ecn_marked) + 0 ))"
touch "$TMP/in_go"
for p in $TX_PIDS; do wait "$p" 2>/dev/null || true; done
wait "$IRX_PID" 2>/dev/null || true

ECN_AFTER="$(( $("$NETSIM" stats --sim m5incast | jget ports 'dc1.leaf-1->dc1.leaf-1.host-1' ecn_marked) + 0 ))"
ECN_DELTA=$((ECN_AFTER - ECN_BEFORE))
INCAST_RES="$(cat "$TMP/incast_rx.json" 2>/dev/null || echo '{}')"
INCAST_OK="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); b=d.get("bytes",[]); print(len(b)==7 and all(x>0 for x in b))' "$INCAST_RES")"
chk "all 7 incast connections logged positive bytes" "$INCAST_OK" "True"
if [ "$ECN_DELTA" -gt 50 ]; then
    pass "7-to-1 incast ecn_marked delta > 50 ($ECN_DELTA)"
else
    fail "7-to-1 incast ecn_marked delta ($ECN_DELTA <= 50)"
fi
note "Incast: $DCTCP_NOTE ecn_marked_delta=$ECN_DELTA rx=$INCAST_RES"
stop_sim m5incast

# ---------------------------------------------------------------- 3. Link faults & isolate
echo
echo "[3] Link faults (delay, jitter, throttle, loss, mtu+blackhole, flap, isolate, corrupt, duplicate, reorder)"
start_topo m5links "$TMP/line.toml" || { cat "$TMP/m5links.log"; exit 1; }

# 3a. delay (+30ms -> +60ms RTT)
BASE_RTT="$(ping_avg_ms m5links a 10.0.2.1 5)"
"$NETSIM" fault --sim m5links delay a s1 30ms >/dev/null
DEL_RTT="$(ping_avg_ms m5links a 10.0.2.1 5)"
"$NETSIM" fault --sim m5links clear >/dev/null
DELAY_OK="$(python3 -c "print(float('$DEL_RTT') - float('$BASE_RTT') >= 50.0)")"
chk "delay +30ms increases RTT by >= 50ms ($BASE_RTT -> $DEL_RTT)" "$DELAY_OK" "True"

# 3b. jitter
JIT_RSP="$("$NETSIM" fault --sim m5links jitter a s1 10ms --dist exp --corr 0.5)"
has "jitter fault applied" "$JIT_RSP" '"kind":"jitter"'
JIT_RTT="$(ping_avg_ms m5links a 10.0.2.1 5)"
[ -n "$JIT_RTT" ] && pass "ping works under jitter ($JIT_RTT ms)" || fail "ping failed under jitter"
"$NETSIM" fault --sim m5links clear >/dev/null

# 3c. throttle (100 Mbps -> 20 Mbps -> 100 Mbps)
"$NETSIM" exec --sim m5links b -- "$LOADGEN" server 0.0.0.0:9300 >"$TMP/lg_thr.log" 2>&1 &
LG_PID=$!
sleep 0.5
"$NETSIM" exec --sim m5links a -- "$LOADGEN" client 10.0.2.1:9300 1.2 >/dev/null 2>&1
for _ in $(seq 1 50); do [ "$(wc -l < "$TMP/lg_thr.log")" -ge 1 ] && break; sleep 0.05; done
THR_BASE="$(sed -n '1p' "$TMP/lg_thr.log" | python3 -c 'import json,sys; print(json.load(sys.stdin)["mbps"])')"
"$NETSIM" fault --sim m5links throttle a s1 20Mbps >/dev/null
"$NETSIM" exec --sim m5links a -- "$LOADGEN" client 10.0.2.1:9300 1.2 >/dev/null 2>&1
for _ in $(seq 1 50); do [ "$(wc -l < "$TMP/lg_thr.log")" -ge 2 ] && break; sleep 0.05; done
THR_SLOW="$(sed -n '2p' "$TMP/lg_thr.log" | python3 -c 'import json,sys; print(json.load(sys.stdin)["mbps"])')"
"$NETSIM" fault --sim m5links clear >/dev/null
"$NETSIM" exec --sim m5links a -- "$LOADGEN" client 10.0.2.1:9300 1.2 >/dev/null 2>&1
for _ in $(seq 1 50); do [ "$(wc -l < "$TMP/lg_thr.log")" -ge 3 ] && break; sleep 0.05; done
THR_BACK="$(sed -n '3p' "$TMP/lg_thr.log" | python3 -c 'import json,sys; print(json.load(sys.stdin)["mbps"])')"
kill "$LG_PID" 2>/dev/null || true
wait "$LG_PID" 2>/dev/null || true
THR_OK="$(python3 -c "b,s,r=float('$THR_BASE'),float('$THR_SLOW'),float('$THR_BACK'); print(b>60 and 14<=s<=24 and r>60)")"
chk "throttle 100->20->100 Mbps ($THR_BASE -> $THR_SLOW -> $THR_BACK)" "$THR_OK" "True"

# 3d. loss (Bernoulli & Gilbert-Elliott)
"$NETSIM" fault --sim m5links loss a s1 50% >/dev/null
DL_B1="$(( $("$NETSIM" stats --sim m5links | jget ports 'a->s1' drop_loss) + 0 ))"
"$NETSIM" exec --sim m5links a -- ping -n -q -c 20 -i 0.02 -W 1 10.0.2.1 >/dev/null 2>&1 || true
DL_B2="$(( $("$NETSIM" stats --sim m5links | jget ports 'a->s1' drop_loss) + 0 ))"
"$NETSIM" fault --sim m5links clear >/dev/null
[ "$((DL_B2 - DL_B1))" -gt 0 ] && pass "Bernoulli loss dropped $((DL_B2 - DL_B1)) packets" || fail "Bernoulli loss 0 drops"

"$NETSIM" fault --sim m5links loss a s1 --ge-p-bad 0.2 --ge-p-good 0.2 --ge-loss-bad 1.0 >/dev/null
DL_G1="$(( $("$NETSIM" stats --sim m5links | jget ports 'a->s1' drop_loss) + 0 ))"
"$NETSIM" exec --sim m5links a -- ping -n -q -c 30 -i 0.02 -W 1 10.0.2.1 >/dev/null 2>&1 || true
DL_G2="$(( $("$NETSIM" stats --sim m5links | jget ports 'a->s1' drop_loss) + 0 ))"
"$NETSIM" fault --sim m5links clear >/dev/null
[ "$((DL_G2 - DL_G1))" -gt 0 ] && pass "GE loss dropped $((DL_G2 - DL_G1)) packets" || fail "GE loss 0 drops"

# 3e. mtu 1200 + blackhole (use mtu 1000 + 1100B payload for blackhole so kernel PMTU cache from 1200 doesn't block send)
"$NETSIM" fault --sim m5links mtu a s1 1200 >/dev/null
"$NETSIM" stats --sim m5links --reset >/dev/null
"$NETSIM" exec --sim m5links a -- ping -M do -s 1372 -c 3 -i 0.05 -W 1 10.0.2.1 >/dev/null 2>&1 || true
ST_MTU="$("$NETSIM" stats --sim m5links)"
DM1="$(printf '%s' "$ST_MTU" | jget ports 'a->s1' drop_mtu)"
IG1="$(printf '%s' "$ST_MTU" | jget ports 'a->s1' icmp_generated)"
[ "$DM1" -gt 0 ] && [ "$IG1" -gt 0 ] && pass "mtu=1200 generated drop_mtu=$DM1 icmp_generated=$IG1" || fail "mtu=1200 dm=$DM1 ig=$IG1"

"$NETSIM" fault --sim m5links mtu a s1 1000 >/dev/null
"$NETSIM" fault --sim m5links blackhole a s1 >/dev/null
"$NETSIM" stats --sim m5links --reset >/dev/null
"$NETSIM" exec --sim m5links a -- ping -M do -s 1100 -c 3 -i 0.05 -W 1 10.0.2.1 >/dev/null 2>&1 || true
ST_BH="$("$NETSIM" stats --sim m5links)"
DM2="$(printf '%s' "$ST_BH" | jget ports 'a->s1' drop_mtu)"
IG2="$(printf '%s' "$ST_BH" | jget ports 'a->s1' icmp_generated)"
[ "$DM2" -gt 0 ] && [ "$IG2" = "0" ] && pass "blackhole dropped silently (drop_mtu=$DM2 icmp_generated=0)" || fail "blackhole dm=$DM2 ig=$IG2"
"$NETSIM" fault --sim m5links clear >/dev/null

# 3f. flap
FLAP_RSP="$("$NETSIM" fault --sim m5links flap a s1 --up 150ms --down 150ms --duration 800ms)"
has "flap fault active" "$FLAP_RSP" '"kind":"flap"'
sleep 1.0
FLAP_LS="$("$NETSIM" fault --sim m5links ls)"
has "flap expired cleanly" "$FLAP_LS" '"faults":[]'
[ -n "$(ping_avg_ms m5links a 10.0.2.1 2)" ] && pass "ping recovers after flap expiry" || fail "ping failed after flap"

# 3g. isolate
RE_BEFORE="$("$NETSIM" stats --sim m5links | jget routing route_epoch)"
"$NETSIM" fault --sim m5links isolate a >/dev/null
ST_ISO="$("$NETSIM" stats --sim m5links)"
chk "isolate keeps route_epoch unchanged" "$(printf '%s' "$ST_ISO" | jget routing route_epoch)" "$RE_BEFORE"
chk "isolate sets a->s1 down=true" "$(printf '%s' "$ST_ISO" | jget ports 'a->s1' down)" "true"
chk "isolate sets s1->a down=true" "$(printf '%s' "$ST_ISO" | jget ports 's1->a' down)" "true"
"$NETSIM" stats --sim m5links --reset >/dev/null
"$NETSIM" exec --sim m5links a -- ping -c 3 -i 0.05 -W 1 10.0.2.1 >/dev/null 2>&1 || true
ST_ISO2="$("$NETSIM" stats --sim m5links)"
[ "$(printf '%s' "$ST_ISO2" | jget ports 'a->s1' drop_down)" -gt 0 ] && [ "$(printf '%s' "$ST_ISO2" | jget switches s1 icmp_net_unreachable)" = "0" ] \
    && pass "isolate silent drop (drop_down > 0, no Net-Unreachable)" || fail "isolate stats unexpected"
"$NETSIM" fault --sim m5links clear >/dev/null
[ -n "$(ping_avg_ms m5links a 10.0.2.1 2)" ] && pass "ping recovers after isolate clear" || fail "ping failed after isolate clear"

# 3h. corrupt -> /proc/net/snmp Udp: InCsumErrors parsed by column header
cat >"$TMP/udp_snmp_rx.py" <<'PY'
import json, socket, sys, time
def read_in_csum():
    lines = open("/proc/net/snmp").read().splitlines()
    for i in range(0, len(lines) - 1, 2):
        if lines[i].startswith("Udp:") and lines[i+1].startswith("Udp:"):
            hdr = lines[i].split()[1:]
            vals = lines[i+1].split()[1:]
            return int(dict(zip(hdr, vals))["InCsumErrors"])
    raise RuntimeError("InCsumErrors column not found")
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", 9400))
s.settimeout(0.5)
before = read_in_csum()
open(sys.argv[1], "w").write("1")
rx = []
deadline = time.monotonic() + 2.0
while time.monotonic() < deadline:
    try:
        d, _ = s.recvfrom(2048)
        if d == b"END":
            break
        rx.append(d.decode(errors="replace"))
    except socket.timeout:
        pass
after = read_in_csum()
open(sys.argv[2], "w").write(json.dumps({"before": before, "after": after, "delta": after - before, "rx": len(rx)}))
PY

"$NETSIM" stats --sim m5links --reset >/dev/null
"$NETSIM" fault --sim m5links corrupt a s1 30% --dir a2b >/dev/null
"$NETSIM" exec --sim m5links b -- python3 "$TMP/udp_snmp_rx.py" "$TMP/csum_rdy" "$TMP/csum_res.json" &
CRX_PID=$!
for _ in $(seq 1 50); do [ -f "$TMP/csum_rdy" ] && break; sleep 0.02; done
"$NETSIM" exec --sim m5links a -- python3 -c '
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(60):
    s.sendto(f"PKT:{i}:".encode() + b"A"*64, ("10.0.2.1", 9400))
    time.sleep(0.005)
time.sleep(0.05)
s.sendto(b"END", ("10.0.2.1", 9400))
'
wait "$CRX_PID" 2>/dev/null || true
CORR_STAT="$(( $("$NETSIM" stats --sim m5links | jget ports 'a->s1' corrupted) + 0 ))"
CSUM_DELTA="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["delta"])' "$TMP/csum_res.json")"
"$NETSIM" fault --sim m5links clear >/dev/null
[ "$CORR_STAT" -gt 0 ] && [ "$CSUM_DELTA" -gt 0 ] \
    && pass "corrupt: ports.corrupted=$CORR_STAT Udp:InCsumErrors delta=$CSUM_DELTA" \
    || fail "corrupt failed: corrupted=$CORR_STAT InCsumErrors_delta=$CSUM_DELTA"
note "Corrupt: corrupted=$CORR_STAT InCsumErrors_delta=$CSUM_DELTA"

# 3i. duplicate (100% --dir a2b, 20 packets -> exact 2x of all 20 IDs)
cat >"$TMP/udp_list_rx.py" <<'PY'
import json, socket, sys, time
port, ready, out = int(sys.argv[1]), sys.argv[2], sys.argv[3]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", port))
s.settimeout(0.3)
open(ready, "w").write("1")
items = []
deadline = time.monotonic() + 2.0
while time.monotonic() < deadline:
    try:
        d, _ = s.recvfrom(2048)
        items.append(int(d.decode()))
    except socket.timeout:
        if items:
            break
open(out, "w").write(json.dumps(items))
PY

"$NETSIM" stats --sim m5links --reset >/dev/null
"$NETSIM" fault --sim m5links duplicate a s1 100% --dir a2b >/dev/null
"$NETSIM" exec --sim m5links b -- python3 "$TMP/udp_list_rx.py" 9401 "$TMP/dup_rdy" "$TMP/dup_res.json" &
DRX_PID=$!
for _ in $(seq 1 50); do [ -f "$TMP/dup_rdy" ] && break; sleep 0.02; done
"$NETSIM" exec --sim m5links a -- python3 -c '
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(20):
    s.sendto(str(i).encode(), ("10.0.2.1", 9401))
    time.sleep(0.01)
'
wait "$DRX_PID" 2>/dev/null || true
DUP_STAT="$(( $("$NETSIM" stats --sim m5links | jget ports 'a->s1' duplicated) + 0 ))"
DUP_EXACT="$(python3 -c '
import collections, json, sys
xs = json.load(open(sys.argv[1]))
c = collections.Counter(xs)
print(len(xs) == 40 and all(c[i] == 2 for i in range(20)))
' "$TMP/dup_res.json")"
"$NETSIM" fault --sim m5links clear >/dev/null
chk "duplicate: duplicated == 20" "$DUP_STAT" "20"
chk "duplicate: exact 2x of all 20 IDs" "$DUP_EXACT" "True"

# 3j. reorder (50%, --delay 30ms, 60 UDP packets spaced 5ms apart, drained +100ms)
"$NETSIM" stats --sim m5links --reset >/dev/null
"$NETSIM" fault --sim m5links reorder a s1 50% --delay 30ms --dir a2b >/dev/null
"$NETSIM" exec --sim m5links b -- python3 "$TMP/udp_list_rx.py" 9402 "$TMP/reo_rdy" "$TMP/reo_res.json" &
RRX_PID=$!
for _ in $(seq 1 50); do [ -f "$TMP/reo_rdy" ] && break; sleep 0.02; done
"$NETSIM" exec --sim m5links a -- python3 -c '
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(60):
    s.sendto(str(i).encode(), ("10.0.2.1", 9402))
    time.sleep(0.005)
time.sleep(0.1)
'
wait "$RRX_PID" 2>/dev/null || true
REO_STAT="$(( $("$NETSIM" stats --sim m5links | jget ports 'a->s1' reordered) + 0 ))"
REO_INV="$(python3 -c '
import json, sys
xs = json.load(open(sys.argv[1]))
invs = sum(1 for i in range(1, len(xs)) if xs[i] < xs[i-1])
print(f"{len(xs)}:{invs}")
' "$TMP/reo_res.json")"
"$NETSIM" fault --sim m5links clear >/dev/null
REO_INVS="${REO_INV#*:}"
[ "$REO_STAT" -gt 0 ] && [ "$REO_INVS" -gt 0 ] \
    && pass "reorder: reordered=$REO_STAT inversions=$REO_INVS" \
    || fail "reorder: reordered=$REO_STAT invs=$REO_INVS"
note "Duplicate/Reorder: dup=$DUP_STAT exact=$DUP_EXACT reordered=$REO_STAT inversions=$REO_INVS"
stop_sim m5links

# ---------------------------------------------------------------- 4. Machine lifecycle, races, SIGTERM, --no-cgroup
echo
echo "[4] Machine lifecycle (pause/resume, crash/restart, crash-while-paused, exec races, SIGTERM, --no-cgroup)"
sed 's/name = "m5part"/name = "m5life"/' "$TMP/line.toml" >"$TMP/life.toml"
start_topo m5life "$TMP/life.toml" || { cat "$TMP/m5life.log"; exit 1; }

CG_B="$(find /sys/fs/cgroup -path '*/netsim/m5life-*/b' -type d 2>/dev/null | head -n1)"
[ -n "$CG_B" ] && pass "found cgroup for b: $CG_B" || fail "missing cgroup for b"

# 4a. pause/resume + ticker + small SO_RCVBUF zero-window + duration auto-resume
cat >"$TMP/ticker.py" <<'PY'
import sys, time
i = 0
with open(sys.argv[1], "w") as f:
    while True:
        i += 1
        f.write(f"{i}\n")
        f.flush()
        time.sleep(0.04)
PY

cat >"$TMP/zw_srv.py" <<'PY'
import os, socket, sys, time
ready, read_go, res = sys.argv[1], sys.argv[2], sys.argv[3]
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
s.bind(("0.0.0.0", 9500))
s.listen(2)
c, _ = s.accept()
c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
first = c.recv(6)
open(ready, "w").write("1")
while not os.path.exists(read_go):
    time.sleep(0.02)
tot = len(first)
tail = b""
while True:
    d = c.recv(65536)
    if not d:
        break
    tot += len(d)
    if b"END!" in (tail + d):
        break
    tail = (tail + d)[-4:]
c.sendall(b"ACK!")
c.close()
s.close()
open(res, "w").write(str(tot))
PY

cat >"$TMP/zw_cli.py" <<'PY'
import json, os, socket, sys, time
paused, resumed, out = sys.argv[1], sys.argv[2], sys.argv[3]
s = socket.create_connection(("10.0.2.1", 9500), timeout=10)
s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
s.sendall(b"HELLO\n")
while not os.path.exists(paused):
    time.sleep(0.02)
s.settimeout(0.05)
timed_out = False
sent = 0
payload = b"Z" * 16384
for _ in range(32):
    try:
        sent += s.send(payload)
    except socket.timeout:
        timed_out = True
        break
# Confirm socket still open (no RST/FIN) using non-blocking mode
s.settimeout(0.0)
still_open = True
try:
    d = s.recv(16)
    if d == b"":
        still_open = False
except BlockingIOError:
    pass
except OSError:
    still_open = False

while not os.path.exists(resumed):
    time.sleep(0.02)
s.settimeout(5.0)
s.sendall(b"END!")
ack = s.recv(16)
s.close()
open(out, "w").write(json.dumps({"timed_out": timed_out, "still_open": still_open, "sent": sent, "ack": ack.decode()}))
PY

"$NETSIM" exec --sim m5life b -- python3 "$TMP/ticker.py" "$TMP/ticks.log" &
TICK_PID=$!
sleep 0.25
T1="$(wc -l < "$TMP/ticks.log")"
[ "$T1" -gt 2 ] && pass "ticker ticking before pause ($T1 ticks)" || fail "ticker did not start"

"$NETSIM" exec --sim m5life b -- python3 "$TMP/zw_srv.py" "$TMP/zw_rdy" "$TMP/zw_read_go" "$TMP/zw_srv.txt" &
ZWS_PID=$!
for _ in $(seq 1 50); do [ -f "$TMP/zw_rdy" ] && break; sleep 0.02; done
"$NETSIM" exec --sim m5life a -- python3 "$TMP/zw_cli.py" "$TMP/zw_paused" "$TMP/zw_resumed" "$TMP/zw_cli.json" &
ZWC_PID=$!
sleep 0.1

"$NETSIM" fault --sim m5life pause b >/dev/null
chk "state == paused" "$("$NETSIM" stats --sim m5life | jget machines b state)" "paused"
FRZ="$(cat "$CG_B/gen-0/cgroup.events" | awk '/^frozen /{print $2}')"
chk "cgroup gen-0 frozen == 1" "$FRZ" "1"
if "$NETSIM" exec --sim m5life b -- true >/dev/null 2>&1; then
    fail "exec succeeded on paused machine"
else
    pass "exec rejected on paused machine"
fi
T_PAUSE_0="$(wc -l < "$TMP/ticks.log")"
sleep 0.35
T_PAUSE_1="$(wc -l < "$TMP/ticks.log")"
chk "zero ticks during pause" "$T_PAUSE_1" "$T_PAUSE_0"

touch "$TMP/zw_paused"
sleep 0.35
"$NETSIM" fault --sim m5life resume b >/dev/null
chk "state == running after resume" "$("$NETSIM" stats --sim m5life | jget machines b state)" "running"
FRZ0="$(cat "$CG_B/gen-0/cgroup.events" | awk '/^frozen /{print $2}')"
chk "cgroup gen-0 frozen == 0" "$FRZ0" "0"
touch "$TMP/zw_resumed"
touch "$TMP/zw_read_go"
wait "$ZWC_PID" 2>/dev/null || true
wait "$ZWS_PID" 2>/dev/null || true

ZW_RES="$(cat "$TMP/zw_cli.json")"
chk "zero-window timed out write during pause & stayed open ($ZW_RES)" "$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["timed_out"] and d["still_open"] and d["ack"]=="ACK!")' "$ZW_RES")" "True"

sleep 0.2
T_RES="$(wc -l < "$TMP/ticks.log")"
[ "$T_RES" -gt "$T_PAUSE_1" ] && pass "ticks resumed after resume ($T_PAUSE_1 -> $T_RES)" || fail "ticks did not resume"

# Auto-resume via --duration 400ms
"$NETSIM" fault --sim m5life pause b --duration 400ms >/dev/null
chk "timed pause state == paused" "$("$NETSIM" stats --sim m5life | jget machines b state)" "paused"
sleep 0.65
chk "timed pause auto-resumed" "$("$NETSIM" stats --sim m5life | jget machines b state)" "running"
kill "$TICK_PID" 2>/dev/null || true
wait "$TICK_PID" 2>/dev/null || true

# 4b. crash/restart + no FIN/RST + kernel RST after restart
cat >"$TMP/crash_srv.py" <<'PY'
import socket, sys, time
ready = sys.argv[1]
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 9600))
s.listen(4)
c, _ = s.accept()
d = c.recv(16)
c.sendall(b"PONG\n")
open(ready, "w").write("1")
while True:
    time.sleep(1)
PY

cat >"$TMP/crash_cli.py" <<'PY'
import errno, json, os, socket, sys, time
crashed_f, restarted_f, out = sys.argv[1], sys.argv[2], sys.argv[3]
s = socket.create_connection(("10.0.2.1", 9600), timeout=5)
s.sendall(b"PING\n")
assert s.recv(16) == b"PONG\n"
while not os.path.exists(crashed_f):
    time.sleep(0.02)
# Send probe while b is crashed and verify zero FIN/RST for 400ms
s.sendall(b"PROBE_DEAD\n")
s.settimeout(0.0)
no_fin_rst = True
no_fin_reason = ""
t_end = time.monotonic() + 0.42
while time.monotonic() < t_end:
    try:
        r = s.recv(16)
        if r == b"":
            no_fin_rst = False
            no_fin_reason = "EOF"
            break
    except BlockingIOError:
        pass
    except OSError as e:
        no_fin_rst = False
        no_fin_reason = repr(e)
        break
    time.sleep(0.03)
while not os.path.exists(restarted_f):
    time.sleep(0.02)
s.settimeout(0.0)
# Send on old socket in bounded retry loop up to 1s -> expect ECONNRESET or EPIPE
got_rst = False
rst_err = ""
t_end2 = time.monotonic() + 1.0
while time.monotonic() < t_end2:
    try:
        s.sendall(b"RST_CHECK\n")
        r = s.recv(16)
        if r == b"":
            got_rst = True
            rst_err = "EOF"
            break
    except BlockingIOError:
        pass
    except OSError as e:
        if e.errno in (errno.ECONNRESET, errno.EPIPE, errno.ECONNREFUSED):
            got_rst = True
            rst_err = os.strerror(e.errno)
            break
    time.sleep(0.03)
s.close()
open(out, "w").write(json.dumps({"no_fin_rst": no_fin_rst, "no_fin_reason": no_fin_reason, "got_rst": got_rst, "err": rst_err}))
PY

"$NETSIM" exec --sim m5life b -- python3 "$TMP/crash_srv.py" "$TMP/cr_rdy" &
for _ in $(seq 1 50); do sleep 0.02; done
"$NETSIM" exec --sim m5life a -- python3 "$TMP/crash_cli.py" "$TMP/cr_crashed" "$TMP/cr_restarted" "$TMP/cr_cli.json" &
CRC_PID=$!
for _ in $(seq 1 80); do [ -f "$TMP/cr_rdy" ] && break; sleep 0.02; done

"$NETSIM" fault --sim m5life crash b >/dev/null
chk "crash state == crashed" "$("$NETSIM" stats --sim m5life | jget machines b state)" "crashed"
chk "crash machine_epoch == 1" "$("$NETSIM" stats --sim m5life | jget machines b machine_epoch)" "1"
GENS_LEFT="$(find "$CG_B" -maxdepth 1 -name 'gen-*' 2>/dev/null | wc -l)"
chk "crash retired all gen-* cgroups" "$GENS_LEFT" "0"
if "$NETSIM" exec --sim m5life b -- true >/dev/null 2>&1; then
    fail "exec succeeded on crashed machine"
else
    pass "exec rejected on crashed machine"
fi

touch "$TMP/cr_crashed"
sleep 0.55
DC_STAT="$(( $("$NETSIM" stats --sim m5life | jget machines b drop_crashed) + 0 ))"
[ "$DC_STAT" -gt 0 ] && pass "drop_crashed > 0 ($DC_STAT)" || fail "drop_crashed == 0"

"$NETSIM" fault --sim m5life restart b >/dev/null
chk "restart state == running" "$("$NETSIM" stats --sim m5life | jget machines b state)" "running"
chk "restart hostname preserved" "$("$NETSIM" exec --sim m5life b -- hostname)" "b"
has "restart IP preserved" "$("$NETSIM" exec --sim m5life b -- ip -o -4 addr show tun0)" "10.0.2.1/24"
has "restart MTU preserved" "$("$NETSIM" exec --sim m5life b -- ip link show dev tun0)" "mtu 1500"

touch "$TMP/cr_restarted"
wait "$CRC_PID" 2>/dev/null || true
CR_JSON="$(cat "$TMP/cr_cli.json")"
chk "crash silent for 400ms then real RST after restart" "$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["no_fin_rst"] and d["got_rst"])' "$CR_JSON")" "True"
note "Crash/Restart: drop_crashed=$DC_STAT rst_check=$CR_JSON"

# New server on restarted b accepts new connections
"$NETSIM" exec --sim m5life b -- "$LOADGEN" server 0.0.0.0:9601 >"$TMP/lg_rst.log" 2>&1 &
LG2_PID=$!
sleep 0.15
"$NETSIM" exec --sim m5life a -- "$LOADGEN" client 10.0.2.1:9601 0.3 >/dev/null 2>&1
sleep 0.1
NEW_CONN="$(head -n1 "$TMP/lg_rst.log" | python3 -c 'import json,sys; print(json.load(sys.stdin)["bytes"] > 0)' 2>/dev/null || echo False)"
kill "$LG2_PID" 2>/dev/null || true
wait "$LG2_PID" 2>/dev/null || true
chk "new server on restarted b accepts connections" "$NEW_CONN" "True"

# 4c. crash while Paused -> populated 0 & frozen 0 -> restart -> exec succeeds
"$NETSIM" exec --sim m5life b -- sleep 30 >/dev/null 2>&1 &
"$NETSIM" fault --sim m5life pause b >/dev/null
chk "gen-1 frozen == 1" "$(cat "$CG_B/gen-1/cgroup.events" | awk '/^frozen /{print $2}')" "1"
"$NETSIM" fault --sim m5life crash b >/dev/null
chk "crash-while-paused state == crashed" "$("$NETSIM" stats --sim m5life | jget machines b state)" "crashed"
chk "crash-while-paused retired gen-1" "$([ -d "$CG_B/gen-1" ] && echo exists || echo gone)" "gone"
chk "crash-while-paused b cgroup populated == 0" "$(cat "$CG_B/cgroup.events" | awk '/^populated /{print $2}')" "0"
chk "crash-while-paused b cgroup frozen == 0" "$(cat "$CG_B/cgroup.events" | awk '/^frozen /{print $2}')" "0"
"$NETSIM" fault --sim m5life restart b >/dev/null
chk "restart after crash-while-paused exec succeeds" "$("$NETSIM" exec --sim m5life b -- hostname)" "b"

# 4d. Exec handshake race tests (barrier after exec_begin in .staging)
cat >"$TMP/exec_race.py" <<'PY'
import json, os, socket, sys, time
sock_path, machine, ready_f, go_f, out_f = sys.argv[1:]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sock_path)
s.sendall((json.dumps({"cmd": "exec_begin", "machine": machine}) + "\n").encode())
line = b""
while not line.endswith(b"\n"):
    line += s.recv(4096)
beg = json.loads(line.decode())
assert beg["ok"], beg
cg_dir = beg["cgroup_dir"]
with open(os.path.join(cg_dir, "cgroup.procs"), "a") as f:
    f.write(f"{os.getpid()}\n")
open(ready_f, "w").write(json.dumps(beg))
while not os.path.exists(go_f):
    time.sleep(0.01)
s.sendall((json.dumps({
    "cmd": "exec_attach",
    "machine": machine,
    "run_id": beg["run_id"],
    "machine_epoch": beg["machine_epoch"],
}) + "\n").encode())
line2 = b""
while not line2.endswith(b"\n"):
    d = s.recv(4096)
    if not d:
        break
    line2 += d
rsp = json.loads(line2.decode())
open(out_f, "w").write(json.dumps(rsp))
PY

# Race (a): pause after exec_begin
systemd-run --user --scope --quiet -- python3 "$TMP/exec_race.py" "$BASE/m5life/control.sock" b "$TMP/ra_rdy" "$TMP/ra_go" "$TMP/ra_out.json" &
RA_PID=$!
for _ in $(seq 1 50); do [ -f "$TMP/ra_rdy" ] && break; sleep 0.02; done
"$NETSIM" fault --sim m5life pause b >/dev/null
touch "$TMP/ra_go"
wait "$RA_PID" 2>/dev/null || true
RA_OK="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["ok"])' "$TMP/ra_out.json")"
chk "exec race (a) pause rejects exec_attach cleanly" "$RA_OK" "False"
"$NETSIM" fault --sim m5life resume b >/dev/null

# Race (b): crash + restart after exec_begin
systemd-run --user --scope --quiet -- python3 "$TMP/exec_race.py" "$BASE/m5life/control.sock" b "$TMP/rb_rdy" "$TMP/rb_go" "$TMP/rb_out.json" &
RB_PID=$!
for _ in $(seq 1 50); do [ -f "$TMP/rb_rdy" ] && break; sleep 0.02; done
"$NETSIM" fault --sim m5life crash b >/dev/null
"$NETSIM" fault --sim m5life restart b >/dev/null
touch "$TMP/rb_go"
wait "$RB_PID" 2>/dev/null || true
RB_RSP="$(cat "$TMP/rb_out.json")"
has "exec race (b) crash+restart rejects stale machine_epoch" "$RB_RSP" "stale machine_epoch"

# 4e. SIGTERM during restart
"$NETSIM" fault --sim m5life crash b >/dev/null
UP_PID="$(pgrep -f "netsim up .* --sim m5life" | tail -n1)"
"$NETSIM" fault --sim m5life restart b >/dev/null 2>&1 &
RST_CLI=$!
kill -TERM "$UP_PID" 2>/dev/null || true
wait "$RST_CLI" 2>/dev/null || true
for _ in $(seq 1 100); do
    kill -0 "$UP_PID" 2>/dev/null || break
    sleep 0.05
done
chk "SIGTERM during restart cleaned up cgroup" "$([ -d /sys/fs/cgroup ] && find /sys/fs/cgroup -path '*/netsim/m5life-*' 2>/dev/null | wc -l)" "0"
chk "SIGTERM during restart cleaned up run dir" "$([ -d "$BASE/m5life" ] && echo exists || echo gone)" "gone"

# 4f. Degraded --no-cgroup mode
sed 's/name = "m5life"/name = "m5nocg"/' "$TMP/line.toml" >"$TMP/nocg.toml"
start_topo m5nocg "$TMP/nocg.toml" --no-cgroup || { cat "$TMP/m5nocg.log"; exit 1; }
has "no-cgroup banner" "$(head -5 "$TMP/m5nocg.log")" "cgroup=disabled"

cat >"$TMP/mixed_scen.toml" <<'TOML'
[[event]]
at = "0"
action = "delay"
a = "a"
b = "s1"
delay = "10ms"

[[event]]
at = "100ms"
action = "pause"
machine = "b"
TOML

if "$NETSIM" scenario --sim m5nocg run "$TMP/mixed_scen.toml" >/dev/null 2>&1; then
    fail "mixed delay+pause scenario should fail under --no-cgroup"
else
    pass "mixed delay+pause scenario rejected under --no-cgroup"
fi
ST_NOCG="$("$NETSIM" stats --sim m5nocg)"
chk "mixed scenario rejection left 0 pending events" "$(printf '%s' "$ST_NOCG" | jget scenarios pending)" "0"
chk "mixed scenario rejection left 0 active faults" "$(printf '%s' "$ST_NOCG" | jget faults active)" "0"

if "$NETSIM" fault --sim m5nocg pause b >/dev/null 2>&1; then
    fail "pause succeeded under --no-cgroup"
else
    pass "pause rejected under --no-cgroup"
fi
if "$NETSIM" fault --sim m5nocg crash b >/dev/null 2>&1; then
    fail "crash succeeded under --no-cgroup"
else
    pass "crash rejected under --no-cgroup"
fi

RTT0="$(ping_avg_ms m5nocg a 10.0.2.1 4)"
"$NETSIM" fault --sim m5nocg delay a s1 25ms >/dev/null
RTT1="$(ping_avg_ms m5nocg a 10.0.2.1 4)"
NOCG_DELAY_OK="$(python3 -c "print(float('$RTT1') - float('$RTT0') >= 40.0)")"
chk "delay works under --no-cgroup ($RTT0 -> $RTT1)" "$NOCG_DELAY_OK" "True"
stop_sim m5nocg

echo
echo "== Summary =="
cat "$SUMMARY"
if [ "$FAIL" -eq 0 ]; then
    echo "ALL M5 BENCHMARKS PASSED"
else
    echo "SOME M5 BENCHMARKS FAILED"
    exit 1
fi
