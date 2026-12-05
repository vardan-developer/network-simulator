#!/usr/bin/env bash
# M4 benchmark and verification suite for netsim. Linux only, no root.
# Usage: scripts/m4_bench.sh   (from the repo root, after `cargo build --release`)
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1
NETSIM="$ROOT/target/release/netsim"
LOADGEN="$ROOT/target/release/loadgen"
TMP="$(mktemp -d /tmp/netsim-m4-bench.XXXXXX)"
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
    sleep 2
    pkill -f "loadgen (client|server)" 2>/dev/null || true
    pkill -f "$TMP/udp_rx.py" 2>/dev/null || true
    pkill -f "$TMP/frag_rx.py" 2>/dev/null || true
    pkill -f "$TMP/recov_rx.py" 2>/dev/null || true
    pkill -f "$TMP/recov_tx.py" 2>/dev/null || true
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

wait_reconverge_done() {
    local sim="$1"
    for _ in $(seq 1 200); do
        local st pend
        st="$("$NETSIM" stats --sim "$sim" 2>/dev/null || true)"
        pend="$(printf '%s' "$st" | jget routing reconverge_pending)"
        if [ "$pend" = "false" ]; then
            return 0
        fi
        sleep 0.02
    done
    return 1
}

echo "== netsim M4 benchmark =="
[ -x "$NETSIM" ] || { echo "missing $NETSIM -- run cargo build --release"; exit 1; }
[ -x "$LOADGEN" ] || { echo "missing $LOADGEN -- run cargo build --release"; exit 1; }
command -v python3 >/dev/null || { echo "missing python3"; exit 1; }

# ---------------------------------------------------------------- 1. Hybrid spine_leaf + manual topology
echo
echo "[1] Hybrid spine_leaf + manual topology startup & connectivity"
cat >"$TMP/fixture_a.toml" <<'TOML'
name = "m4a"
seed = 42
infra = "100.64.0.0/16"
reconverge = "300ms"

[profile.uplink]
bandwidth = "100Mbps"
latency = "1ms"
mtu = 1500

[profile.downlink]
bandwidth = "1Gbps"
latency = "200us"
mtu = 1500

[[spine_leaf]]
name = "dc1"
spines = 2
leaves = 4
hosts_per_leaf = 4
subnet = "10.0.0.0/16"
uplink = "uplink"
downlink = "downlink"

[[node]]
name = "office"
kind = "machine"
ip = "192.168.1.20/24"

[[node]]
name = "internet"
kind = "switch"

[[link]]
between = ["office", "internet"]
bandwidth = "100Mbps"
latency = "5ms"

[[link]]
between = ["internet", "dc1.spine-1"]
bandwidth = "100Mbps"
latency = "5ms"
TOML

start_topo m4a "$TMP/fixture_a.toml" || { cat "$TMP/m4a.log"; exit 1; }
BANNER="$(head -5 "$TMP/m4a.log")"
has "ready banner machines=17, switches=7, links=26" "$BANNER" "machines=17, switches=7, links=26"

IP_H1="$("$NETSIM" exec --sim m4a dc1.leaf-1.host-1 -- ip -4 -o addr show dev tun0)"
has "dc1.leaf-1.host-1 has 10.0.0.10/24" "$IP_H1" "10.0.0.10/24"
IP_H44="$("$NETSIM" exec --sim m4a dc1.leaf-4.host-4 -- ip -4 -o addr show dev tun0)"
has "dc1.leaf-4.host-4 has 10.0.3.13/24" "$IP_H44" "10.0.3.13/24"

HOSTS_H1="$("$NETSIM" exec --sim m4a dc1.leaf-1.host-1 -- cat /etc/hosts)"
has "/etc/hosts lists dc1.leaf-4.host-4" "$HOSTS_H1" "10.0.3.13 dc1.leaf-4.host-4"
has "/etc/hosts lists dc1.spine-1" "$HOSTS_H1" "dc1.spine-1"

"$NETSIM" exec --sim m4a dc1.leaf-1.host-1 -- ping -c 2 -W 2 dc1.leaf-2.host-1 >/dev/null 2>&1 \
    && pass "cross-leaf ping host-1 -> leaf-2.host-1" || fail "cross-leaf ping leaf-2"
"$NETSIM" exec --sim m4a dc1.leaf-1.host-1 -- ping -c 2 -W 2 dc1.leaf-4.host-4 >/dev/null 2>&1 \
    && pass "cross-leaf ping host-1 -> leaf-4.host-4" || fail "cross-leaf ping leaf-4"
"$NETSIM" exec --sim m4a office -- ping -c 2 -W 2 dc1.leaf-2.host-1 >/dev/null 2>&1 \
    && pass "office -> dc1.leaf-2.host-1 ping" || fail "office -> dc1.leaf-2.host-1 ping"

# ---------------------------------------------------------------- 2. ECMP flow distribution, stickiness & TCP aggregation
echo
echo "[2] ECMP flow distribution, stickiness & TCP bandwidth aggregation"

cat >"$TMP/udp_rx.py" <<'PY'
import socket, sys
port, out_path = int(sys.argv[1]), sys.argv[2]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", port))
with open(out_path, "w", buffering=1) as f:
    while True:
        data, addr = s.recvfrom(65535)
        f.write(f"{addr[1]} {data.decode('utf-8', 'replace')}\n")
PY

"$NETSIM" exec --sim m4a dc1.leaf-2.host-1 -- python3 "$TMP/udp_rx.py" 9501 "$TMP/ecmp_rx.log" &
UDP_RX_PID=$!
sleep 0.3

cat >"$TMP/ecmp_probe.py" <<'PY'
import json, os, socket, subprocess, sys, time
netsim, sim, rx_log, out_map = sys.argv[1:5]
s1_ports, s2_ports = [], []
total_rx = 0
sticky_ok = True
for sp in range(30001, 30033):
    subprocess.check_call([netsim, "stats", "--sim", sim, "--reset"], stdout=subprocess.DEVNULL)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", sp))
    for seq in range(5):
        sock.sendto(f"{sp}:{seq}".encode(), ("10.0.1.10", 9501))
    sock.close()
    deadline = time.time() + 1.5
    while time.time() < deadline:
        with open(rx_log) as f:
            cnt = sum(1 for line in f if line.startswith(f"{sp} "))
        if cnt >= 5:
            break
        time.sleep(0.01)
    with open(rx_log) as f:
        cnt = sum(1 for line in f if line.startswith(f"{sp} "))
    total_rx += cnt
    st = json.loads(subprocess.check_output([netsim, "stats", "--sim", sim]))
    d1 = st["ports"]["dc1.leaf-1->dc1.spine-1"]["delivered_pkts"]
    d2 = st["ports"]["dc1.leaf-1->dc1.spine-2"]["delivered_pkts"]
    if (d1, d2) == (5, 0):
        s1_ports.append(sp)
    elif (d1, d2) == (0, 5):
        s2_ports.append(sp)
    else:
        sticky_ok = False
        print(f"BAD STICKY sp={sp} d1={d1} d2={d2}", file=sys.stderr)
with open(out_map, "w") as f:
    json.dump({"s1": s1_ports, "s2": s2_ports, "total_rx": total_rx, "sticky_ok": sticky_ok}, f)
print(json.dumps({"s1": len(s1_ports), "s2": len(s2_ports), "total_rx": total_rx, "sticky_ok": sticky_ok}))
PY

ECMP_RES="$("$NETSIM" exec --sim m4a dc1.leaf-1.host-1 -- python3 "$TMP/ecmp_probe.py" "$NETSIM" m4a "$TMP/ecmp_rx.log" "$TMP/flow_map.json")"
kill "$UDP_RX_PID" 2>/dev/null || true
wait "$UDP_RX_PID" 2>/dev/null || true

ECMP_STICKY="$(printf '%s' "$ECMP_RES" | jget sticky_ok)"
ECMP_RX="$(printf '%s' "$ECMP_RES" | jget total_rx)"
ECMP_S1="$(printf '%s' "$ECMP_RES" | jget s1)"
ECMP_S2="$(printf '%s' "$ECMP_RES" | jget s2)"
chk "all 32 UDP flows sticky to 1 spine" "$ECMP_STICKY" "true"
chk "all 160 UDP payloads received" "$ECMP_RX" "160"
if [ "$ECMP_S1" -ge 8 ] && [ "$ECMP_S2" -ge 8 ]; then
    pass "32 flows balanced across spines (s1=$ECMP_S1, s2=$ECMP_S2)"
else
    fail "32 flows imbalanced (s1=$ECMP_S1, s2=$ECMP_S2)"
fi
note "ECMP 32-flow split: spine-1=$ECMP_S1, spine-2=$ECMP_S2 (160/160 rx, sticky=true)"

# TCP 1-flow vs 16-flow aggregation
"$NETSIM" exec --sim m4a dc1.leaf-2.host-1 -- "$LOADGEN" server 0.0.0.0:9601 >"$TMP/lg_srv.jsonl" 2>&1 &
LG_SRV_PID=$!
sleep 0.3

"$NETSIM" stats --sim m4a --reset >/dev/null
"$NETSIM" exec --sim m4a dc1.leaf-1.host-1 -- "$LOADGEN" client 10.0.1.10:9601 2 2>"$TMP/lg1_cli.log"
ST1="$("$NETSIM" stats --sim m4a)"
TCP1_RES="$(printf '%s' "$ST1" | python3 -c '
import json, sys
d = json.load(sys.stdin)
w1 = d["ports"]["dc1.leaf-1->dc1.spine-1"]["serialized_wire_bytes"]
w2 = d["ports"]["dc1.leaf-1->dc1.spine-2"]["serialized_wire_bytes"]
el = d["elapsed_ns"] / 1e9
mbps1 = w1 * 8 / el / 1e6
mbps2 = w2 * 8 / el / 1e6
tot = mbps1 + mbps2
active = (1 if w1 > 0 else 0) + (1 if w2 > 0 else 0)
print(f"{active} {mbps1:.2f} {mbps2:.2f} {tot:.2f}")
')"
read -r TCP1_ACTIVE TCP1_M1 TCP1_M2 TCP1_TOT <<<"$TCP1_RES"
chk "1-flow TCP uses strictly 1 spine" "$TCP1_ACTIVE" "1"
note "1-flow TCP wire rate: total=${TCP1_TOT} Mbps (s1=${TCP1_M1}, s2=${TCP1_M2})"

"$NETSIM" exec --sim m4a dc1.leaf-1.host-1 -- "$LOADGEN" client 10.0.1.10:9601 4 16 2>"$TMP/lg16_cli.log" &
LG16_PID=$!
sleep 1.0
"$NETSIM" stats --sim m4a --reset >/dev/null
sleep 2.0
ST16="$("$NETSIM" stats --sim m4a)"
wait "$LG16_PID" && pass "16-flow loadgen client finished ok" || fail "16-flow loadgen client failed"
sleep 0.3
kill "$LG_SRV_PID" 2>/dev/null || true
wait "$LG_SRV_PID" 2>/dev/null || true

TCP16_RES="$(printf '%s' "$ST16" | python3 -c '
import json, sys
d = json.load(sys.stdin)
w1 = d["ports"]["dc1.leaf-1->dc1.spine-1"]["serialized_wire_bytes"]
w2 = d["ports"]["dc1.leaf-1->dc1.spine-2"]["serialized_wire_bytes"]
el = d["elapsed_ns"] / 1e9
mbps1 = w1 * 8 / el / 1e6
mbps2 = w2 * 8 / el / 1e6
tot = mbps1 + mbps2
print(f"{mbps1:.2f} {mbps2:.2f} {tot:.2f}")
')"
read -r TCP16_M1 TCP16_M2 TCP16_TOT <<<"$TCP16_RES"
if python3 -c "import sys; sys.exit(0 if float(sys.argv[1]) > 150.0 else 1)" "$TCP16_TOT"; then
    pass "16-flow TCP aggregate wire rate ${TCP16_TOT} Mbps > 150 Mbps (s1=${TCP16_M1}, s2=${TCP16_M2})"
else
    fail "16-flow TCP aggregate wire rate ${TCP16_TOT} Mbps <= 150 Mbps"
fi
SRV_LINES="$(grep -c '"mbps"' "$TMP/lg_srv.jsonl" 2>/dev/null || echo 0)"
chk "loadgen server recorded 17 connections (1 + 16)" "$SRV_LINES" "17"
note "16-flow TCP steady-state wire rate: total=${TCP16_TOT} Mbps (s1=${TCP16_M1}, s2=${TCP16_M2}), server_conns=${SRV_LINES}"

# ---------------------------------------------------------------- 3. Per-datagram live IPv4 fragmentation ECMP check
echo
echo "[3] Per-datagram live IPv4 fragmentation ECMP check"

MTU_CHK="$("$NETSIM" exec --sim m4a dc1.leaf-1.host-1 -- ip link show dev tun0)"
has "tun0 MTU is 1500" "$MTU_CHK" "mtu 1500"

cat >"$TMP/frag_rx.py" <<'PY'
import socket, sys
port, out_path = int(sys.argv[1]), sys.argv[2]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", port))
with open(out_path, "w", buffering=1) as f:
    while True:
        data, _ = s.recvfrom(65535)
        if len(data) == 3000:
            seq = int(data[:6].decode())
            if data == f"{seq:06d}".encode() + b"F" * (3000 - 6):
                f.write(f"{seq}\n")
PY

"$NETSIM" exec --sim m4a dc1.leaf-2.host-1 -- python3 "$TMP/frag_rx.py" 9502 "$TMP/frag_rx.log" &
FRAG_RX_PID=$!
sleep 0.3

cat >"$TMP/frag_tx.py" <<'PY'
import json, socket, subprocess, sys, time
netsim, sim, rx_log = sys.argv[1:4]
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setsockopt(socket.IPPROTO_IP, 10, 0) # IP_MTU_DISCOVER = IP_PMTUDISC_DONT
pairs = []
for seq in range(20):
    subprocess.check_call([netsim, "stats", "--sim", sim, "--reset"], stdout=subprocess.DEVNULL)
    payload = f"{seq:06d}".encode() + b"F" * (3000 - 6)
    sock.sendto(payload, ("10.0.1.10", 9502))
    deadline = time.time() + 1.5
    ok = False
    while time.time() < deadline:
        with open(rx_log) as f:
            if f"{seq}\n" in f.read():
                ok = True
                break
        time.sleep(0.005)
    if not ok:
        print(f"MISSING frag datagram {seq}", file=sys.stderr)
        sys.exit(1)
    st = json.loads(subprocess.check_output([netsim, "stats", "--sim", sim]))
    d1 = st["ports"]["dc1.leaf-1->dc1.spine-1"]["delivered_pkts"]
    d2 = st["ports"]["dc1.leaf-1->dc1.spine-2"]["delivered_pkts"]
    pairs.append((d1, d2))
strict_ok = all(p in ((3, 0), (0, 3)) for p in pairs)
c30 = sum(1 for p in pairs if p == (3, 0))
c03 = sum(1 for p in pairs if p == (0, 3))
print(json.dumps({"strict_ok": strict_ok, "c30": c30, "c03": c03, "pairs": pairs}))
PY

FRAG_RES="$("$NETSIM" exec --sim m4a dc1.leaf-1.host-1 -- python3 "$TMP/frag_tx.py" "$NETSIM" m4a "$TMP/frag_rx.log")"
kill "$FRAG_RX_PID" 2>/dev/null || true
wait "$FRAG_RX_PID" 2>/dev/null || true

FRAG_STRICT="$(printf '%s' "$FRAG_RES" | jget strict_ok)"
FRAG_30="$(printf '%s' "$FRAG_RES" | jget c30)"
FRAG_03="$(printf '%s' "$FRAG_RES" | jget c03)"
chk "all 20 3000B datagrams stayed strictly (3,0) or (0,3)" "$FRAG_STRICT" "true"
if [ "$FRAG_30" -gt 0 ] && [ "$FRAG_03" -gt 0 ]; then
    pass "fragmented datagrams spread across both spines ((3,0)=$FRAG_30, (0,3)=$FRAG_03)"
else
    fail "fragmented datagrams hit only one spine ((3,0)=$FRAG_30, (0,3)=$FRAG_03)"
fi
note "IPv4 fragmentation (20x 3000B): (3,0)=$FRAG_30, (0,3)=$FRAG_03, strict=$FRAG_STRICT"

# ---------------------------------------------------------------- 4. Live spine failure, pending drops, reconverge & recovery
echo
echo "[4] Live spine failure, observable pending drop window, reconvergence & recovery"

cat >"$TMP/recov_rx.py" <<'PY'
import socket, sys
port, out_path = int(sys.argv[1]), sys.argv[2]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", port))
with open(out_path, "w", buffering=1) as f:
    while True:
        data, addr = s.recvfrom(4096)
        f.write(f"{addr[1]} {data.decode('utf-8', 'replace')}\n")
PY

"$NETSIM" exec --sim m4a dc1.leaf-2.host-1 -- python3 "$TMP/recov_rx.py" 9501 "$TMP/recov_rx.log" &
RECOV_RX_PID=$!
sleep 0.3

cat >"$TMP/recov_tx.py" <<'PY'
import json, os, socket, sys, time
map_path, pause_flag, stop_flag, batch_flag = sys.argv[1:5]
with open(map_path) as f:
    fmap = json.load(f)
s1 = fmap["s1"][:4]
s2 = fmap["s2"][:4]
flows = s1 + s2
socks = {}
for sp in flows:
    sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sk.bind(("0.0.0.0", sp))
    socks[sp] = sk
seq = 0
while not os.path.exists(pause_flag) and not os.path.exists(stop_flag):
    for sp in flows:
        socks[sp].sendto(f"stream:{sp}:{seq}".encode(), ("10.0.1.10", 9501))
    seq += 1
    time.sleep(0.005)
# Wait for batch2 trigger
while not os.path.exists(batch_flag) and not os.path.exists(stop_flag):
    time.sleep(0.01)
if os.path.exists(batch_flag):
    for bseq in range(20):
        for sp in flows:
            socks[sp].sendto(f"batch2:{sp}:{bseq}".encode(), ("10.0.1.10", 9501))
        time.sleep(0.002)
    with open(batch_flag + ".done", "w") as f:
        f.write("ok\n")
for sk in socks.values():
    sk.close()
PY

"$NETSIM" exec --sim m4a dc1.leaf-1.host-1 -- python3 "$TMP/recov_tx.py" "$TMP/flow_map.json" "$TMP/recov_pause" "$TMP/recov_stop" "$TMP/recov_batch2" &
RECOV_TX_PID=$!
sleep 0.25

# Verify baseline has both s1 and s2 packets arriving
BASE_CHK="$(python3 -c '
import json, sys
fmap = json.load(open(sys.argv[1]))
s1, s2 = set(fmap["s1"][:4]), set(fmap["s2"][:4])
c1 = c2 = 0
for line in open(sys.argv[2]):
    sp = int(line.split()[0])
    if sp in s1: c1 += 1
    elif sp in s2: c2 += 1
print(f"{c1} {c2}")
' "$TMP/flow_map.json" "$TMP/recov_rx.log")"
read -r BASE_S1 BASE_S2 <<<"$BASE_CHK"
if [ "$BASE_S1" -gt 0 ] && [ "$BASE_S2" -gt 0 ]; then
    pass "baseline stream active on both spines (s1=$BASE_S1, s2=$BASE_S2)"
else
    fail "baseline stream missing spine traffic (s1=$BASE_S1, s2=$BASE_S2)"
fi

"$NETSIM" stats --sim m4a --reset >/dev/null
EXP_EPOCH_BASE="$("$NETSIM" stats --sim m4a | jget routing route_epoch)"
RX_BEFORE_CUT="$(wc -l <"$TMP/recov_rx.log")"

# Take down all 4 uplinks of dc1.spine-1 rapidly inside the 300ms reconverge window
"$NETSIM" fault --sim m4a down dc1.leaf-1 dc1.spine-1 >/dev/null
"$NETSIM" fault --sim m4a down dc1.leaf-2 dc1.spine-1 >/dev/null
"$NETSIM" fault --sim m4a down dc1.leaf-3 dc1.spine-1 >/dev/null
"$NETSIM" fault --sim m4a down dc1.leaf-4 dc1.spine-1 >/dev/null
sleep 0.04

PEND_ST="$("$NETSIM" stats --sim m4a)"
FAULT_LS="$("$NETSIM" fault --sim m4a ls)"
PEND_FLAG="$(printf '%s' "$PEND_ST" | jget routing reconverge_pending)"
PEND_EPOCH="$(printf '%s' "$PEND_ST" | jget routing route_epoch)"
EXP_PEND_EPOCH="$((EXP_EPOCH_BASE + 4))"
PORT_DOWN_FLAG="$(printf '%s' "$PEND_ST" | jget ports "dc1.leaf-1->dc1.spine-1" down)"
DROP_DOWN_WIN="$(printf '%s' "$PEND_ST" | jget ports "dc1.leaf-1->dc1.spine-1" drop_down)"
FAULT_COUNT="$(printf '%s' "$FAULT_LS" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["faults"]))')"

chk "pending window: reconverge_pending == true" "$PEND_FLAG" "true"
chk "pending window: route_epoch == $EXP_PEND_EPOCH" "$PEND_EPOCH" "$EXP_PEND_EPOCH"
chk "pending window: dc1.leaf-1->dc1.spine-1 down == true" "$PORT_DOWN_FLAG" "true"
chk "pending window: fault ls has 4 faults" "$FAULT_COUNT" "4"
if [ "${DROP_DOWN_WIN:-0}" -gt 0 ]; then
    pass "pending window: drop_down=$DROP_DOWN_WIN > 0 on cut spine-1 uplink"
else
    fail "pending window: expected drop_down > 0, got '$DROP_DOWN_WIN'"
fi

SURV_CNT="$(python3 -c '
import json, sys
fmap = json.load(open(sys.argv[1]))
s2 = set(fmap["s2"][:4])
skip = int(sys.argv[3])
c2 = 0
for i, line in enumerate(open(sys.argv[2])):
    if i >= skip and int(line.split()[0]) in s2:
        c2 += 1
print(c2)
' "$TMP/flow_map.json" "$TMP/recov_rx.log" "$RX_BEFORE_CUT")"
if [ "$SURV_CNT" -gt 0 ]; then
    pass "pending window: surviving spine-2 flows continued ($SURV_CNT pkts)"
else
    fail "pending window: surviving spine-2 flows stalled"
fi

# Pause stream, wait for reconverge + 50ms drain, reset stats, send fresh batch2 across all 8 flows
touch "$TMP/recov_pause"
wait_reconverge_done m4a || fail "reconverge timed out after spine-1 cut"
sleep 0.05
"$NETSIM" stats --sim m4a --reset >/dev/null
touch "$TMP/recov_batch2"
for _ in $(seq 1 100); do
    [ -f "$TMP/recov_batch2.done" ] && break
    sleep 0.02
done
sleep 0.05
wait "$RECOV_TX_PID" 2>/dev/null || true

POST_ST="$("$NETSIM" stats --sim m4a)"
POST_DROP_DOWN="$(printf '%s' "$POST_ST" | jget ports "dc1.leaf-1->dc1.spine-1" drop_down)"
chk "post-reconverge batch2: drop_down == 0" "$POST_DROP_DOWN" "0"

BATCH2_OK="$(python3 -c '
import json, sys
fmap = json.load(open(sys.argv[1]))
flows = fmap["s1"][:4] + fmap["s2"][:4]
got = {sp: set() for sp in flows}
for line in open(sys.argv[2]):
    parts = line.strip().split()
    if len(parts) == 2 and parts[1].startswith("batch2:"):
        _, sp_s, seq_s = parts[1].split(":")
        sp, seq = int(sp_s), int(seq_s)
        if sp in got:
            got[sp].add(seq)
want = set(range(20))
ok = all(got[sp] == want for sp in flows)
print("true" if ok else f"false { {k: len(v) for k,v in got.items()} }")
' "$TMP/flow_map.json" "$TMP/recov_rx.log")"
chk "post-reconverge batch2: exact sent == received across all 8 flows" "$BATCH2_OK" "true"
note "Spine-1 cut: pending drop_down=${DROP_DOWN_WIN}, surviving_s2=${SURV_CNT}, post-reconverge drop_down=${POST_DROP_DOWN}, batch2=160/160"

kill "$RECOV_RX_PID" 2>/dev/null || true
wait "$RECOV_RX_PID" 2>/dev/null || true

# Clear all faults and verify spine-1 flows return to spine-1
CLR_OUT="$("$NETSIM" fault --sim m4a clear)"
has "fault clear succeeded" "$CLR_OUT" '"ok":true'
wait_reconverge_done m4a || fail "reconverge timed out after fault clear"
sleep 0.05
LS_EMPTY="$("$NETSIM" fault --sim m4a ls)"
chk "fault ls empty after clear" "$(printf '%s' "$LS_EMPTY" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["faults"]))')" "0"

"$NETSIM" exec --sim m4a dc1.leaf-2.host-1 -- python3 "$TMP/udp_rx.py" 9501 "$TMP/restore_rx.log" &
REST_RX_PID=$!
sleep 0.2
REST_CHK="$("$NETSIM" exec --sim m4a dc1.leaf-1.host-1 -- python3 -c '
import json, socket, subprocess, sys, time
netsim, sim, fmap_path, rx_log = sys.argv[1:5]
fmap = json.load(open(fmap_path))
s1, s2 = fmap["s1"][:4], fmap["s2"][:4]
subprocess.check_call([netsim, "stats", "--sim", sim, "--reset"], stdout=subprocess.DEVNULL)
for sp in s1:
    sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sk.bind(("0.0.0.0", sp))
    sk.sendto(f"r:{sp}".encode(), ("10.0.1.10", 9501))
    sk.close()
time.sleep(0.1)
st1 = json.loads(subprocess.check_output([netsim, "stats", "--sim", sim]))
d_s1_on_1 = st1["ports"]["dc1.leaf-1->dc1.spine-1"]["delivered_pkts"]
d_s1_on_2 = st1["ports"]["dc1.leaf-1->dc1.spine-2"]["delivered_pkts"]
subprocess.check_call([netsim, "stats", "--sim", sim, "--reset"], stdout=subprocess.DEVNULL)
for sp in s2:
    sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sk.bind(("0.0.0.0", sp))
    sk.sendto(f"r:{sp}".encode(), ("10.0.1.10", 9501))
    sk.close()
time.sleep(0.1)
st2 = json.loads(subprocess.check_output([netsim, "stats", "--sim", sim]))
d_s2_on_1 = st2["ports"]["dc1.leaf-1->dc1.spine-1"]["delivered_pkts"]
d_s2_on_2 = st2["ports"]["dc1.leaf-1->dc1.spine-2"]["delivered_pkts"]
print(f"{d_s1_on_1},{d_s1_on_2},{d_s2_on_1},{d_s2_on_2}")
' "$NETSIM" m4a "$TMP/flow_map.json" "$TMP/restore_rx.log")"
kill "$REST_RX_PID" 2>/dev/null || true
wait "$REST_RX_PID" 2>/dev/null || true
chk "post-clear ECMP restored: s1 flows->spine-1, s2 flows->spine-2" "$REST_CHK" "4,0,0,4"

# ---------------------------------------------------------------- 5. Overlapping flap & error handling
echo
echo "[5] Overlapping flap & parallel-link error handling"

SUP_BASE="$("$NETSIM" stats --sim m4a | jget routing reconverge_superseded)"
"$NETSIM" fault --sim m4a down dc1.leaf-1 dc1.spine-1 >/dev/null
sleep 0.03
"$NETSIM" fault --sim m4a clear >/dev/null
wait_reconverge_done m4a || fail "reconverge timed out after overlapping flap"
SUP_AFTER="$("$NETSIM" stats --sim m4a | jget routing reconverge_superseded)"
SUP_DELTA="$((SUP_AFTER - SUP_BASE))"
if [ "$SUP_DELTA" -ge 1 ]; then
    pass "overlapping flap incremented reconverge_superseded by $SUP_DELTA (>= 1)"
else
    fail "overlapping flap reconverge_superseded delta was $SUP_DELTA"
fi
"$NETSIM" exec --sim m4a dc1.leaf-1.host-1 -- ping -c 2 -W 2 dc1.leaf-2.host-1 >/dev/null 2>&1 \
    && pass "ping succeeds after overlapping flap" || fail "ping failed after overlapping flap"
note "Overlapping flap: reconverge_superseded delta=${SUP_DELTA}"

stop_sim m4a
chk "m4a clean exit" "$(exitcode m4a)" "0"

cat >"$TMP/parallel.toml" <<'TOML'
name = "par4"
reconverge = "50ms"

[[node]]
name = "h1"
kind = "machine"
ip = "10.0.0.1/24"

[[node]]
name = "h2"
kind = "machine"
ip = "10.0.1.1/24"

[[node]]
name = "s1"
kind = "switch"

[[node]]
name = "s2"
kind = "switch"

[[link]]
between = ["h1", "s1"]

[[link]]
between = ["s1", "s2"]

[[link]]
between = ["s1", "s2"]

[[link]]
between = ["s2", "h2"]
TOML

start_topo par4 "$TMP/parallel.toml" || { cat "$TMP/par4.log"; exit 1; }

OUT_AMB="$("$NETSIM" fault --sim par4 down s1 s2 2>&1 || true)"
has "parallel link without --index rejected" "$OUT_AMB" "multiple parallel links"

OUT_I0="$("$NETSIM" fault --sim par4 down s1 s2 --index 0)"
has "parallel --index 0 succeeds" "$OUT_I0" '"index":0'
PST0="$("$NETSIM" stats --sim par4)"
chk "parallel #0 down" "$(printf '%s' "$PST0" | jget ports "s1->s2#0" down)" "true"
chk "parallel #1 still up" "$(printf '%s' "$PST0" | jget ports "s1->s2#1" down)" "false"

OUT_I1="$("$NETSIM" fault --sim par4 down s2 s1 --index 1)"
has "reversed parallel --index 1 succeeds" "$OUT_I1" '"index":1'
PST1="$("$NETSIM" stats --sim par4)"
chk "parallel #1 now down" "$(printf '%s' "$PST1" | jget ports "s1->s2#1" down)" "true"

! "$NETSIM" fault --sim par4 down nope s1 >/dev/null 2>&1 && pass "unknown node exits non-zero" || fail "unknown node succeeded"
! "$NETSIM" fault --sim par4 down h1 h2 >/dev/null 2>&1 && pass "missing link exits non-zero" || fail "missing link succeeded"
! "$NETSIM" fault --sim par4 clear 9999 >/dev/null 2>&1 && pass "unknown fault id exits non-zero" || fail "unknown fault id succeeded"

stop_sim par4
chk "par4 clean exit" "$(exitcode par4)" "0"

# ---------------------------------------------------------------- 6. Release route::compute timing & cleanup
echo
echo "[6] Release route::compute timing"
ROUTE_BENCH_OUT="$(cargo test --release route_compute_timing_smoke -- --nocapture 2>&1 | grep "ROUTE_BENCH" || true)"
if [ -n "$ROUTE_BENCH_OUT" ]; then
    pass "route::compute release timing measured"
    while IFS= read -r line; do
        note "$line"
    done <<<"$ROUTE_BENCH_OUT"
else
    fail "route_compute_timing_smoke produced no ROUTE_BENCH output"
fi

echo
echo "== M4 benchmark summary =="
cat "$SUMMARY"
echo
if [ "$FAIL" -ne 0 ]; then
    echo "M4 BENCHMARK FAILED"
    exit 1
fi
echo "M4 BENCHMARK PASSED"
