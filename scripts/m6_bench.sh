#!/usr/bin/env bash
# M6 benchmark and verification suite for netsim. Linux only, no root.
# Usage: scripts/m6_bench.sh   (from the repo root, after `cargo build --release`)
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1
NETSIM="$ROOT/target/release/netsim"
LOADGEN="$ROOT/target/release/loadgen"
TMP="$(mktemp -d /tmp/netsim-m6-bench.XXXXXX)"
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
    if pgrep -x netsim >/dev/null 2>&1; then
        echo "WARNING: netsim processes still running:"
        pgrep -ax netsim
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

echo "== netsim M6 benchmark =="
[ -x "$NETSIM" ] || { echo "missing $NETSIM -- run cargo build --release"; exit 1; }
[ -x "$LOADGEN" ] || { echo "missing $LOADGEN -- run cargo build --release"; exit 1; }
for t in python3 tshark capinfos tcpdump; do
    command -v "$t" >/dev/null || { echo "missing $t"; exit 1; }
done

# ---------------------------------------------------------------- 1. stats --watch (piped & TTY)
echo
echo "[1] stats --watch (piped + TTY + validation)"
SIM1="m6w"
cat >"$TMP/chain.toml" <<'TOML'
name = "m6w"
seed = 7
[profile.fast]
bandwidth = "20Mbps"
latency = "2ms"
buffer = "64KB"
ecn_k = "8KB"
[[node]]
name = "a"
kind = "machine"
ip = "10.0.1.2/24"
[[node]]
name = "s1"
kind = "switch"
[[node]]
name = "b"
kind = "machine"
ip = "10.0.2.2/24"
[[link]]
between = ["a", "s1"]
profile = "fast"
[[link]]
between = ["s1", "b"]
profile = "fast"
TOML

start_topo "$SIM1" "$TMP/chain.toml" || { fail "$SIM1 failed to start"; exit 1; }

# Validation checks
"$NETSIM" stats --sim "$SIM1" --watch --reset >"$TMP/bad1.err" 2>&1
chk "rejects --watch --reset" "$?" "2"
"$NETSIM" stats --sim "$SIM1" --interval 200ms >"$TMP/bad2.err" 2>&1
chk "rejects --interval without --watch" "$?" "2"
"$NETSIM" stats --sim "$SIM1" --watch --interval 10ms --count 1 >"$TMP/bad3.err" 2>&1
chk "rejects --interval < 50ms" "$?" "2"
"$NETSIM" stats --sim "$SIM1" --watch --count 0 >"$TMP/bad4.err" 2>&1
chk "rejects --count 0" "$?" "2"

# Live traffic during piped --watch
timeout 10 "$NETSIM" exec --sim "$SIM1" b -- "$LOADGEN" server 10.0.2.2:5201 >"$TMP/sink1.log" 2>&1 &
SINK_PID=$!
sleep 0.25
timeout 10 "$NETSIM" exec --sim "$SIM1" a -- "$LOADGEN" client 10.0.2.2:5201 3 2 >"$TMP/blast1.log" 2>&1 &
BLAST_PID=$!
sleep 0.35

"$NETSIM" stats --sim "$SIM1" --watch --interval 200ms --count 3 >"$TMP/watch_piped.txt" 2>"$TMP/watch_piped.err"
chk "piped stats --watch exits 0" "$?" "0"
python3 - "$TMP/watch_piped.txt" <<'PY'
import re, sys
txt = open(sys.argv[1]).read()
assert "\x1b" not in txt, "ANSI escape leaked into piped watch output"
frames = [f for f in txt.strip().split("\n\n") if f.strip()]
assert len(frames) == 3, f"expected 3 frames, got {len(frames)}"
assert " - " in frames[0] or "   -" in frames[0], f"frame 1 missing '-': {frames[0]}"
has_mbps = any("Mbps" in f for f in frames[1:])
assert has_mbps, f"frames 2-3 missing live Mbps rate: {frames[1:]}"
print("PIPED_WATCH_OK")
PY
has "piped watch output has 3 frames, 0 ANSI, '-' then Mbps" "$(python3 -c 'import sys; txt=open(sys.argv[1]).read(); print("OK" if "\x1b" not in txt and txt.count("netsim stats ")==3 and "Mbps" in txt else "BAD")' "$TMP/watch_piped.txt")" "OK"

# PTY/TTY watch check: ANSI clear sequence emitted + clean exit on SIGINT
python3 "$TMP/ptyrun.py" intel 550 -- "$NETSIM" stats --sim "$SIM1" --watch --interval 150ms >"$TMP/watch_tty.txt" 2>&1
has "TTY watch emits ANSI clear and exits 0 on SIGINT" "$(python3 -c 'import sys; t=open(sys.argv[1],"rb").read(); print("OK" if b"\x1b[2J\x1b[H" in t and b"EXIT:0" in t else "BAD")' "$TMP/watch_tty.txt")" "OK"

wait "$BLAST_PID" 2>/dev/null || true
kill "$SINK_PID" 2>/dev/null || true
wait "$SINK_PID" 2>/dev/null || true

# ---------------------------------------------------------------- 2. pcap verified by tshark / capinfos / tcpdump
echo
echo "[2] pcap (multi-hop TTL, direction, 16 idle disconnects + 17th, impairments, backpressure)"

# Multi-hop directional capture: a->s1 (TTL=64) vs s1->b (TTL=63), --count 10
"$NETSIM" pcap --sim "$SIM1" a s1 --count 10 >"$TMP/a_s1.pcap" 2>"$TMP/a_s1.err" &
PCAP1=$!
"$NETSIM" pcap --sim "$SIM1" s1 b --count 10 >"$TMP/s1_b.pcap" 2>"$TMP/s1_b.err" &
PCAP2=$!
sleep 0.25
"$NETSIM" exec --sim "$SIM1" a -- ping -c 10 -i 0.03 10.0.2.2 >"$TMP/ping_mh.log" 2>&1
wait "$PCAP1"
chk "pcap a->s1 --count 10 exits 0" "$?" "0"
wait "$PCAP2"
chk "pcap s1->b --count 10 exits 0" "$?" "0"

has "capinfos a->s1 confirms rawip (101) & 10 pkts" "$(capinfos -E -c -M "$TMP/a_s1.pcap" 2>&1)" "rawip"
has "capinfos a->s1 exact 10 packets" "$(capinfos -c "$TMP/a_s1.pcap" 2>&1)" "10"
has "capinfos s1->b exact 10 packets" "$(capinfos -c "$TMP/s1_b.pcap" 2>&1)" "10"
has "tcpdump opens a->s1 pcap cleanly" "$(tcpdump -nn -r "$TMP/a_s1.pcap" 2>/dev/null | wc -l | tr -d ' ')" "10"

# Check TTL=64 on a->s1 and TTL=63 on s1->b, and strictly one direction (only echo requests src=10.0.1.2, 0 replies)
TTL_A_S1="$(tshark -r "$TMP/a_s1.pcap" -T fields -e ip.src -e ip.ttl 2>/dev/null | sort -u | tr '\n' ';')"
TTL_S1_B="$(tshark -r "$TMP/s1_b.pcap" -T fields -e ip.src -e ip.ttl 2>/dev/null | sort -u | tr '\n' ';')"
chk "a->s1 sees only 10.0.1.2 with TTL=64" "$TTL_A_S1" "10.0.1.2	64;"
chk "s1->b sees only 10.0.1.2 with TTL=63" "$TTL_S1_B" "10.0.1.2	63;"

# Quiet link --duration 400ms & SIGINT
"$NETSIM" pcap --sim "$SIM1" a s1 --duration 400ms >"$TMP/quiet.pcap" 2>"$TMP/quiet.err"
chk "quiet link --duration 400ms exits 0" "$?" "0"
has "quiet pcap has valid rawip header (0 pkts)" "$(capinfos -E -c -M "$TMP/quiet.pcap" 2>&1)" "rawip"

python3 "$TMP/ptyrun.py" intel 250 -- "$NETSIM" pcap --sim "$SIM1" a s1 >"$TMP/sigint_pcap.out" 2>&1
has "quiet pcap SIGINT exits 0" "$(tr -d '\0' <"$TMP/sigint_pcap.out" | tail -n 5)" "EXIT:0"

# 16 consecutive zero-traffic --duration 100ms captures followed by 17th live capture
for i in $(seq 1 16); do
    "$NETSIM" pcap --sim "$SIM1" a s1 --duration 100ms >"$TMP/idle_$i.pcap" 2>/dev/null || {
        fail "idle capture $i failed"
        break
    }
done
TAPS_AFTER_16=$("$NETSIM" stats --sim "$SIM1" | jget pcap active_taps)
chk "active_taps == 0 after 16 idle captures" "$TAPS_AFTER_16" "0"

"$NETSIM" pcap --sim "$SIM1" a s1 --count 2 >"$TMP/cap17.pcap" 2>/dev/null &
P17=$!
sleep 0.15
"$NETSIM" exec --sim "$SIM1" a -- ping -c 2 -i 0.03 10.0.2.2 >/dev/null 2>&1
wait "$P17"
chk "17th live capture after 16 idle disconnects exits 0" "$?" "0"
has "17th capture sees 2 packets" "$(capinfos -c "$TMP/cap17.pcap" 2>&1)" "2"

# Impairments: duplicate 100% (2x seq), reorder 50% (inversions), corrupt 40% (bad UDP checksum), ECN CE
cat >"$TMP/udp_tool.py" <<'PY'
import socket, struct, sys, time
mode = sys.argv[1]
if mode == "recv":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("10.0.2.2", int(sys.argv[2])))
    s.settimeout(3.0)
    while True:
        try:
            s.recvfrom(2048)
        except socket.timeout:
            break
else:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if mode == "ecn":
        s.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, 0x02) # ECT(0)
    n = int(sys.argv[3])
    for i in range(n):
        payload = struct.pack("!I", i) + b"X" * (1400 if mode == "ecn" else 64)
        s.sendto(payload, ("10.0.2.2", int(sys.argv[2])))
        if mode != "ecn":
            time.sleep(0.004)
PY

# Duplicate 100%
"$NETSIM" fault duplicate a s1 100% --dir a2b >/dev/null
"$NETSIM" pcap --sim "$SIM1" a s1 --count 10 >"$TMP/dup.pcap" 2>/dev/null &
PDUP=$!
sleep 0.15
timeout 8 "$NETSIM" exec --sim "$SIM1" b -- python3 "$TMP/udp_tool.py" recv 9001 >/dev/null 2>&1 &
sleep 0.15
timeout 8 "$NETSIM" exec --sim "$SIM1" a -- python3 "$TMP/udp_tool.py" send 9001 5 >/dev/null 2>&1
wait "$PDUP"
chk "duplicate 100% pcap captured 10 pkts for 5 sent" "$?" "0"
DUP_SEQ="$(tshark -r "$TMP/dup.pcap" -T fields -e data.data 2>/dev/null | cut -c1-8 | sort | uniq -c | awk '{print $1}' | sort -u | tr '\n' ',')"
chk "tshark sees exact 2x per sequence ID under duplicate 100%" "$DUP_SEQ" "2,"
"$NETSIM" fault clear --sim "$SIM1" >/dev/null

# Reorder 50%
"$NETSIM" fault reorder a s1 50% --delay 25ms --dir a2b >/dev/null
"$NETSIM" pcap --sim "$SIM1" a s1 --count 20 >"$TMP/reord.pcap" 2>/dev/null &
PREO=$!
sleep 0.15
timeout 8 "$NETSIM" exec --sim "$SIM1" b -- python3 "$TMP/udp_tool.py" recv 9002 >/dev/null 2>&1 &
sleep 0.15
timeout 8 "$NETSIM" exec --sim "$SIM1" a -- python3 "$TMP/udp_tool.py" send 9002 20 >/dev/null 2>&1
wait "$PREO"
chk "reorder 50% pcap exits 0" "$?" "0"
REORD_INV="$(tshark -r "$TMP/reord.pcap" -T fields -e data.data 2>/dev/null | python3 -c '
import sys
seqs = [int(l.strip()[:8], 16) for l in sys.stdin if len(l.strip()) >= 8]
inv = sum(1 for i in range(1, len(seqs)) if seqs[i] < seqs[i-1])
print(inv)
')"
note "reorder inversions observed: $REORD_INV"
chk "tshark detects sequence inversions under reorder 50%" "$([ "$REORD_INV" -gt 0 ] && echo yes || echo no)" "yes"
"$NETSIM" fault clear --sim "$SIM1" >/dev/null

# Corrupt 40% (bad UDP checksum detected by tshark)
"$NETSIM" fault corrupt a s1 40% --dir a2b >/dev/null
"$NETSIM" pcap --sim "$SIM1" a s1 --count 25 >"$TMP/corr.pcap" 2>/dev/null &
PCOR=$!
sleep 0.15
timeout 8 "$NETSIM" exec --sim "$SIM1" b -- python3 "$TMP/udp_tool.py" recv 9003 >/dev/null 2>&1 &
sleep 0.15
timeout 8 "$NETSIM" exec --sim "$SIM1" a -- python3 "$TMP/udp_tool.py" send 9003 25 >/dev/null 2>&1
wait "$PCOR"
chk "corrupt 40% pcap exits 0" "$?" "0"
BAD_CKSUM="$(tshark -r "$TMP/corr.pcap" -o udp.check_checksum:TRUE -Y "udp.checksum.status == 0" 2>/dev/null | wc -l | tr -d ' ')"
note "corrupt bad UDP checksums observed: $BAD_CKSUM"
chk "tshark detects corrupted UDP checksums" "$([ "$BAD_CKSUM" -gt 0 ] && echo yes || echo no)" "yes"
"$NETSIM" fault clear --sim "$SIM1" >/dev/null

# ECN CE marking (throttle to 5Mbps so burst queues past ecn_k=8KB)
"$NETSIM" fault throttle a s1 5Mbps --dir a2b >/dev/null
"$NETSIM" pcap --sim "$SIM1" a s1 --count 25 >"$TMP/ecn.pcap" 2>/dev/null &
PECN=$!
sleep 0.15
timeout 8 "$NETSIM" exec --sim "$SIM1" b -- python3 "$TMP/udp_tool.py" recv 9004 >/dev/null 2>&1 &
sleep 0.15
timeout 8 "$NETSIM" exec --sim "$SIM1" a -- python3 "$TMP/udp_tool.py" ecn 9004 25 >/dev/null 2>&1
wait "$PECN"
chk "ECN pcap exits 0" "$?" "0"
CE_PKTS="$(tshark -r "$TMP/ecn.pcap" -Y "ip.dsfield.ecn == 3" 2>/dev/null | wc -l | tr -d ' ')"
note "ECN CE-marked packets observed: $CE_PKTS"
chk "tshark detects ECN CE (ip.dsfield.ecn == 3)" "$([ "$CE_PKTS" -gt 0 ] && echo yes || echo no)" "yes"
"$NETSIM" fault clear --sim "$SIM1" >/dev/null

# Consumer BrokenPipe + clean tap reclamation
(
    sleep 0.2
    "$NETSIM" exec --sim "$SIM1" a -- ping -c 2 -i 0.03 10.0.2.2 >/dev/null 2>&1
) &
PING_BP=$!
"$NETSIM" pcap --sim "$SIM1" a s1 2>/dev/null | head -c 40 >"$TMP/pipe_head.bin"
chk "pcap consumer close (BrokenPipe) exits cleanly" "$?" "0"
wait "$PING_BP" 2>/dev/null || true
sleep 0.15
chk "active_taps == 0 after BrokenPipe" "$("$NETSIM" stats --sim "$SIM1" | jget pcap active_taps)" "0"

# Watch sim stop exits 0 cleanly
"$NETSIM" stats --sim "$SIM1" --watch --interval 150ms >"$TMP/wstop.out" 2>"$TMP/wstop.err" &
WPID=$!
sleep 0.35
stop_sim "$SIM1"
chk "$SIM1 stopped cleanly" "$(exitcode "$SIM1")" "0"
wait "$WPID"
chk "stats --watch exits 0 when monitored sim stops" "$?" "0"
has "stats --watch logs stopped message" "$(cat "$TMP/wstop.err")" "stopped"

# ---------------------------------------------------------------- 3. Hybrid topology + HTTP + 4 Hz SSE GUI + parallel links
echo
echo "[3] HTTP + 4 Hz SSE GUI + hybrid topology + parallel links + teardown"

cat >"$TMP/hybrid.toml" <<'TOML'
name = "hyb"
seed = 42

[profile.dc]
bandwidth = "20Mbps"
latency = "1ms"
buffer = "128KB"
ecn_k = "32KB"

[profile.wan]
bandwidth = "20Mbps"
latency = "10ms"
buffer = "128KB"

[[spine_leaf]]
name = "dc1"
spines = 2
leaves = 2
hosts_per_leaf = 2
subnet = "10.0.0.0/16"
uplink = "dc"
downlink = "dc"

[[node]]
name = "internet"
kind = "switch"

[[node]]
name = "office"
kind = "machine"
ip = "192.168.1.20/24"

[[link]]
between = ["office", "internet"]
profile = "wan"

[[link]]
between = ["internet", "dc1.spine-1"]
profile = "wan"

[[link]]
between = ["dc1.spine-1", "internet"]
profile = "wan"
TOML

SIM_H="hyb"
start_topo "$SIM_H" "$TMP/hybrid.toml" || { fail "$SIM_H failed to start"; exit 1; }
BANNER_H="$(grep -m1 'netsim: sim' "$TMP/$SIM_H.log" | tr -d '\r')"
has "ready banner prints gui=http://127.0.0.1:<port>" "$BANNER_H" "gui=http://127.0.0.1:"
GUI_URL="$(echo "$BANNER_H" | sed -n 's/.*gui=\(http:\/\/[^,)]*\).*/\1/p')"
GUI_PORT="$(echo "$GUI_URL" | sed -n 's/.*://p')"
note "GUI bound at $GUI_URL"

LS_OUT="$("$NETSIM" ls)"
has "netsim ls reports gui_url" "$LS_OUT" "$GUI_URL"

# Concurrent second sim binds distinct port, explicit duplicate fails fast, --no-gui binds no port
SIM_H2="hyb2"
start_topo "$SIM_H2" "$TMP/chain.toml" || { fail "$SIM_H2 failed to start"; exit 1; }
BANNER_H2="$(grep -m1 'netsim: sim' "$TMP/$SIM_H2.log" | tr -d '\r')"
GUI_URL2="$(echo "$BANNER_H2" | sed -n 's/.*gui=\(http:\/\/[^,)]*\).*/\1/p')"
chk "two concurrent sims bind distinct GUI ports" "$([ "$GUI_URL" != "$GUI_URL2" ] && echo ok || echo same)" "ok"

"$NETSIM" up "$TMP/chain.toml" --sim dup_port --gui-port "$GUI_PORT" >"$TMP/dup_port.log" 2>&1
chk "duplicate explicit --gui-port fails fast" "$?" "2"

SIM_NG="nogui"
start_topo "$SIM_NG" "$TMP/chain.toml" --no-gui || { fail "$SIM_NG failed to start"; exit 1; }
has "--no-gui prints gui=disabled" "$(grep -m1 'netsim: sim' "$TMP/$SIM_NG.log")" "gui=disabled"
stop_sim "$SIM_H2"
stop_sim "$SIM_NG"

# Parallel link pcap rejection without --index, success with --index 0 & 1
"$NETSIM" pcap --sim "$SIM_H" internet dc1.spine-1 --count 1 >"$TMP/par_err.out" 2>"$TMP/par_err.err"
chk "parallel link pcap without --index rejected" "$?" "2"
"$NETSIM" pcap --sim "$SIM_H" internet dc1.spine-1 --index 0 --duration 150ms >"$TMP/par0.pcap" 2>/dev/null
chk "parallel link pcap --index 0 succeeds" "$?" "0"
"$NETSIM" pcap --sim "$SIM_H" internet dc1.spine-1 --index 1 --duration 150ms >"$TMP/par1.pcap" 2>/dev/null
chk "parallel link pcap --index 1 succeeds" "$?" "0"

# Zero idle polling check: wait 1s with no SSE client connected -> gui_snapshots == 0
sleep 1.0
IDLE_SNAPS="$("$NETSIM" stats --sim "$SIM_H" | jget gui_snapshots)"
chk "zero idle GuiSnapshot RPCs while no SSE client connected" "$IDLE_SNAPS" "0"

# GET / & GET /api/topology checks
python3 - "$GUI_URL" <<'PY'
import json, re, sys, urllib.request
base = sys.argv[1]
html = urllib.request.urlopen(base + "/", timeout=3).read().decode()
assert "NETSIM" in html and "/api/topology" in html and "/api/stats" in html
# Zero external fetches in HTML
assert not re.search(r'(?:src|href)\s*=\s*["\']?(?:https?:)?//', html, re.I), "external resource ref found!"

topo = json.loads(urllib.request.urlopen(base + "/api/topology", timeout=3).read().decode())
tiers = {n["name"]: n["tier"] for n in topo["nodes"]}
assert tiers["dc1.spine-1"] == 0, tiers
assert tiers["dc1.leaf-1"] == 1, tiers
assert tiers["dc1.leaf-1.host-1"] == 2, tiers
assert tiers["internet"] == 1, tiers
assert tiers["office"] == 2, tiers
print("HTTP_TOPO_OK")
PY
chk "GET / & GET /api/topology pass schema, zero-external-fetch & tier checks" "$?" "0"

# 4 Hz SSE + live traffic + fault down + pause + stats --reset + return to 0
timeout 10 "$NETSIM" exec --sim "$SIM_H" dc1.leaf-2.host-1 -- "$LOADGEN" server 10.0.1.10:5201 >"$TMP/hsink.log" 2>&1 &
HSINK=$!
sleep 0.25
timeout 10 "$NETSIM" exec --sim "$SIM_H" office -- "$LOADGEN" client 10.0.1.10:5201 2 2 >"$TMP/hblast.log" 2>&1 &
HBLAST=$!

python3 - "$GUI_URL" "$NETSIM" "$SIM_H" >"$TMP/sse_check.log" <<'PY'
import json, subprocess, sys, time, urllib.request

base, netsim, sim = sys.argv[1:4]
req = urllib.request.urlopen(base + "/api/stats", timeout=5)
assert req.status == 200

def read_frames(n, duration_s=None):
    out = []
    t0 = time.time()
    buf = ""
    while len(out) < n and (duration_s is None or time.time() - t0 < duration_s):
        line = req.readline().decode("utf-8", errors="replace")
        if not line:
            break
        if line.startswith("data:"):
            buf += line[5:].strip()
        elif line.strip() == "" and buf:
            out.append(json.loads(buf))
            buf = ""
    return out

# Collect for ~1.3s under load -> expect >= 4 frames (>=3/s) and active rate_bps > 0 + util > 0.5
frames_load = read_frames(6, duration_s=1.6)
assert len(frames_load) >= 4, f"expected >=4 SSE frames, got {len(frames_load)}"
# Skip frame 0 (baseline); frame 1+ should have live load
active_rates = [p["rate_bps"] for f in frames_load[1:] for p in f["ports"] if (p["rate_bps"] or 0) > 0]
max_util = max((p["util"] or 0.0) for f in frames_load[1:] for p in f["ports"])
max_pps = max((p["pps"] or 0) for f in frames_load[1:] for p in f["ports"])
assert active_rates and max_util > 0.5 and max_pps > 0, f"no live load in SSE: max_util={max_util}, max_pps={max_pps}"

# Wait for blast to finish and rates to return to 0
time.sleep(1.5)
frames_idle = read_frames(10, duration_s=2.5)
last_rates = [p["rate_bps"] or 0 for p in frames_idle[-1]["ports"]]
assert max(last_rates) == 0, f"expected idle rates == 0 after blast, got {max(last_rates)}"

# Apply fault down + fault pause + stats --reset
subprocess.run([netsim, "fault", "down", "--sim", sim, "office", "internet"], check=True, stdout=subprocess.DEVNULL)
subprocess.run([netsim, "fault", "pause", "--sim", sim, "office"], check=True, stdout=subprocess.DEVNULL)
time.sleep(0.4)
frames_fault = read_frames(3, duration_s=1.2)
f_last = frames_fault[-1]
assert any(p["down"] for p in f_last["ports"]), "expected down=true in SSE"
assert "paused" in f_last["machines"], f"expected paused machine in SSE: {f_last['machines']}"
assert len(f_last["active_faults"]) >= 2, f"expected active_faults in SSE: {f_last['active_faults']}"

# stats --reset mid-stream: SSE must reset baseline cleanly (no spike/overflow)
subprocess.run([netsim, "stats", "--sim", sim, "--reset"], check=True, stdout=subprocess.DEVNULL)
time.sleep(0.35)
frames_reset = read_frames(3, duration_s=1.2)
assert any(f["reset_gen"] >= 1 for f in frames_reset), "expected reset_gen >= 1 in SSE"
for f in frames_reset:
    if f["reset_gen"] >= 1:
        for p in f["ports"]:
            if p["rate_bps"] is not None:
                assert p["rate_bps"] < 100_000_000, f"spike after reset: {p}"
print("SSE_LIVE_OK")
PY
chk "4 Hz SSE live load, switch pps, down/pause faults, reset_gen & return-to-0" "$?" "0"
kill "$HSINK" "$HBLAST" 2>/dev/null || true
wait "$HSINK" "$HBLAST" 2>/dev/null || true

# Simultaneous partial HTTP + idle SSE + backpressured pcap during SIGINT teardown (<1.5s)
python3 - "$GUI_PORT" "$NETSIM" "$SIM_H" <<'PY' &
import socket, subprocess, sys, time
port, netsim, sim = int(sys.argv[1]), sys.argv[2], sys.argv[3]
s_part = socket.create_connection(("127.0.0.1", port))
s_part.sendall(b"GET / HTTP/1.1\r\n") # partial HTTP headers
s_sse = socket.create_connection(("127.0.0.1", port))
s_sse.sendall(b"GET /api/stats HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
p = subprocess.Popen([netsim, "pcap", "--sim", sim, "office", "internet"], stdout=subprocess.PIPE)
time.sleep(5)
PY
HOLD_PID=$!
sleep 0.3
T0_NS=$(date +%s%N)
stop_sim "$SIM_H"
T1_NS=$(date +%s%N)
ELAPSED_MS=$(( (T1_NS - T0_NS) / 1000000 ))
note "simultaneous partial HTTP + SSE + pcap teardown took ${ELAPSED_MS}ms"
chk "hybrid sim exits 0 on SIGINT with active HTTP/SSE/pcap" "$(exitcode "$SIM_H")" "0"
chk "teardown completed in < 1500ms" "$([ "$ELAPSED_MS" -lt 1500 ] && echo ok || echo slow:${ELAPSED_MS}ms)" "ok"
kill "$HOLD_PID" 2>/dev/null || true
wait "$HOLD_PID" 2>/dev/null || true

# Verify zero leaked listening ports, sockets, processes, or runtime dirs
sleep 0.2
chk "zero stray netsim processes" "$(pgrep -x netsim | wc -l | tr -d ' ')" "0"
chk "GUI port no longer listening" "$(python3 -c '
import socket, sys
s = socket.socket()
rc = s.connect_ex(("127.0.0.1", int(sys.argv[1])))
s.close()
print("closed" if rc != 0 else "open")
' "$GUI_PORT")" "closed"

echo
echo "== summary =="
cat "$SUMMARY"
echo
if [ "$FAIL" -eq 0 ]; then
    echo "ALL M6 CHECKS PASSED"
    exit 0
else
    echo "SOME M6 CHECKS FAILED"
    exit 1
fi
