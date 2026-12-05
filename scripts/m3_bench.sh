#!/usr/bin/env bash
# M3 benchmark and verification suite for netsim. Linux only, no root.
# Usage: scripts/m3_bench.sh   (from the repo root, after `cargo build --release`)
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1
NETSIM="$ROOT/target/release/netsim"
LOADGEN="$ROOT/target/release/loadgen"
TMP="$(mktemp -d /tmp/netsim-m3-bench.XXXXXX)"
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
    pkill -f "$TMP/dns_srv.py" 2>/dev/null || true
    pkill -f "$TMP/hang_sock.py" 2>/dev/null || true
    rm -rf "$BASE/stale_m3_test" "$BASE/hang_m3_test" 2>/dev/null || true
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

echo "== netsim M3 benchmark =="
[ -x "$NETSIM" ] || { echo "missing $NETSIM -- run cargo build --release"; exit 1; }
[ -x "$LOADGEN" ] || { echo "missing $LOADGEN -- run cargo build --release"; exit 1; }
command -v python3 >/dev/null || { echo "missing python3"; exit 1; }

# ---------------------------------------------------------------- 0. CLI file-mode flag guard
echo
echo "[0] CLI file-mode guards"
cat >"$TMP/guard.toml" <<'TOML'
name = "guard"
[[node]]
name = "a"
kind = "machine"
ip = "10.0.0.1/24"
TOML
OUT="$("$NETSIM" up "$TMP/guard.toml" --bw 1Gbps 2>&1 || true)"
has "file mode rejects explicit --bw even at default" "$OUT" "cannot be used with a topology file"
OUT="$("$NETSIM" up "$TMP/guard.toml" --seed 0 2>&1 || true)"
has "file mode rejects explicit --seed even at default" "$OUT" "cannot be used with a topology file"

# ---------------------------------------------------------------- 1. Multi-hop, traceroute, ICMP, asym BW
echo
echo "[1] multi-hop topology, routing, traceroute, ICMP & asymmetric WAN"
cat >"$TMP/multihop.toml" <<'TOML'
name = "mh"
seed = 42
infra = "100.64.0.0/16"

[profile.wan]
bandwidth = "100Mbps"
latency = "10ms"

[profile.lan]
bandwidth = "1Gbps"
latency = "1ms"

[[node]]
name = "office"
kind = "machine"
ip = "192.168.1.20/24"

[[node]]
name = "internet"
kind = "switch"
fwd_delay = "2us"

[[node]]
name = "r1"
kind = "switch"
fwd_delay = "1us"

[[node]]
name = "web-1"
kind = "machine"
ips = ["10.0.2.10/24", "10.0.2.11/24"]

[[node]]
name = "db-1"
kind = "machine"
ip = "10.0.2.20/24"

[[node]]
name = "lone"
kind = "machine"
ip = "10.0.9.1/24"

[[node]]
name = "island-sw"
kind = "switch"

[[node]]
name = "island"
kind = "machine"
ip = "10.0.8.1/24"

[[link]]
between = ["office", "internet"]
profile = "wan"
latency = "5ms"
a_to_b = { bandwidth = "20Mbps" }
b_to_a = { bandwidth = "50Mbps" }

[[link]]
between = ["internet", "r1"]
profile = "wan"

[[link]]
between = ["r1", "web-1"]
profile = "lan"

[[link]]
between = ["r1", "db-1"]
profile = "lan"

[[link]]
between = ["island-sw", "island"]
profile = "lan"
TOML

SIM=mh
if ! start_topo "$SIM" "$TMP/multihop.toml" --core 3 --spin 50us; then
    fail "multihop sim did not start"
    cat "$TMP/$SIM.log"
else
    pass "multihop sim started"
    has "TOML ready banner reports counts" "$(grep -m1 'netsim: sim' "$TMP/$SIM.log")" "machines=5, switches=3, links=5"

    ex() { timeout 30 "$NETSIM" exec --sim "$SIM" "$1" -- "${@:2}"; }

    # Multi-IP verification on web-1
    ADDR_OUT="$(ex web-1 ip -4 addr show dev tun0 2>&1)"
    has "web-1 has primary IP 10.0.2.10/24" "$ADDR_OUT" "10.0.2.10/24"
    has "web-1 has secondary IP 10.0.2.11/24" "$ADDR_OUT" "10.0.2.11/24"
    RGET_OUT="$(ex web-1 ip -4 route get 192.168.1.20 2>&1)"
    has "web-1 route get uses primary src 10.0.2.10" "$RGET_OUT" "src 10.0.2.10"

    # Full-mesh pings across reachable machines (primary IP, secondary IP, /etc/hosts names)
    for src in office web-1 db-1; do
        for dst in 192.168.1.20 10.0.2.10 10.0.2.11 10.0.2.20 office web-1 db-1; do
            OUT="$(ex "$src" ping -c 2 -W 2 "$dst" 2>&1)"
            has "ping $src -> $dst" "$OUT" "2 received"
        done
    done

    # Switch infra IPs from stats
    ST0="$(timeout 10 "$NETSIM" stats --sim "$SIM" 2>/dev/null)"
    INET_IP="$(printf '%s' "$ST0" | stat_get switches.internet.infra_ip)"
    R1_IP="$(printf '%s' "$ST0" | stat_get switches.r1.infra_ip)"
    note "switch infra IPs: internet=$INET_IP r1=$R1_IP"

    # Traceroute UDP and ICMP from office -> web-1
    TR_UDP="$(ex office traceroute -4 -n -N 1 -q 1 -w 2 10.0.2.10 2>&1)"
    TR_ICMP="$(ex office traceroute -4 -n -I -N 1 -q 1 -w 2 10.0.2.10 2>&1)"
    for kind_lbl in "UDP:$TR_UDP" "ICMP:$TR_ICMP"; do
        lbl="${kind_lbl%%:*}"
        tr="${kind_lbl#*:}"
        OK_TR="$(py_eval '
import re, sys
tr, ip1, ip2, ip3 = sys.argv[1:5]
hops = []
for line in tr.splitlines():
    m = re.match(r"^\s*(\d+)\s+(\d+\.\d+\.\d+\.\d+)", line)
    if m:
        hops.append((int(m.group(1)), m.group(2)))
want = [(1, ip1), (2, ip2), (3, ip3)]
print("1" if hops == want else f"0:{hops}")
' "$tr" "$INET_IP" "$R1_IP" "10.0.2.10")"
        chk "traceroute ($lbl) office->web-1 exact hop order" "$OK_TR" "1"
    done

    has "getent hosts $INET_IP resolves internet" "$(ex office getent hosts "$INET_IP" 2>&1)" "internet"
    has "getent hosts $R1_IP resolves r1" "$(ex office getent hosts "$R1_IP" 2>&1)" "r1"

    # Ping r1 infra IP: TTL 64 from web-1 (1 hop), TTL 63 from office (2 hops)
    P_R1_W="$(ex web-1 ping -c 1 -W 2 "$R1_IP" 2>&1)"
    has "ping web-1 -> r1 infra IP succeeds" "$P_R1_W" "1 received"
    has "ping web-1 -> r1 infra IP has ttl=64" "$P_R1_W" "ttl=64"

    P_R1_O="$(ex office ping -c 1 -W 2 "$R1_IP" 2>&1)"
    has "ping office -> r1 infra IP succeeds" "$P_R1_O" "1 received"
    has "ping office -> r1 infra IP has ttl=63" "$P_R1_O" "ttl=63"

    # Unreachable island machine -> Net Unreachable from internet's infra IP
    P_ISL="$(ex office ping -c 1 -W 2 10.0.8.1 2>&1)"
    has "ping office -> island reports Net Unreachable" "$P_ISL" "Destination Net Unreachable"
    has "ping office -> island reports internet infra IP" "$P_ISL" "From $INET_IP"

    # Isolated lone machine fails cleanly
    P_LONE="$(ex office ping -c 1 -W 1 10.0.9.1 2>&1)"
    has "ping office -> lone reports Net Unreachable" "$P_LONE" "Destination Net Unreachable"

    # Asymmetric WAN TCP throughput: office->web-1 (~20Mbps) vs web-1->office (~50Mbps)
    timeout 30 "$NETSIM" exec --sim "$SIM" web-1 -- "$LOADGEN" server 10.0.2.10:9501 >"$TMP/mh_up.srv" 2>&1 &
    sp=$!
    sleep 1
    timeout 30 "$NETSIM" exec --sim "$SIM" office -- "$LOADGEN" client 10.0.2.10:9501 4 >/dev/null 2>&1 &
    cp=$!
    sleep 1.2
    timeout 10 "$NETSIM" stats --sim "$SIM" --reset >/dev/null 2>&1
    sleep 2.2
    ST_UP="$(timeout 10 "$NETSIM" stats --sim "$SIM" 2>/dev/null)"
    wait "$cp" 2>/dev/null || true
    wait_for_srv "$TMP/mh_up.srv" || true
    pkill -f "loadgen server 10.0.2.10:9501" 2>/dev/null || true
    wait "$sp" 2>/dev/null || true

    timeout 30 "$NETSIM" exec --sim "$SIM" office -- "$LOADGEN" server 192.168.1.20:9502 >"$TMP/mh_dn.srv" 2>&1 &
    sp=$!
    sleep 1
    timeout 30 "$NETSIM" exec --sim "$SIM" web-1 -- "$LOADGEN" client 192.168.1.20:9502 4 >/dev/null 2>&1 &
    cp=$!
    sleep 1.2
    timeout 10 "$NETSIM" stats --sim "$SIM" --reset >/dev/null 2>&1
    sleep 2.2
    ST_DN="$(timeout 10 "$NETSIM" stats --sim "$SIM" 2>/dev/null)"
    wait "$cp" 2>/dev/null || true
    wait_for_srv "$TMP/mh_dn.srv" || true
    pkill -f "loadgen server 192.168.1.20:9502" 2>/dev/null || true
    wait "$sp" 2>/dev/null || true

    for dir_info in "office->internet:20:$ST_UP" "internet->office:50:$ST_DN"; do
        pk="${dir_info%%:*}"
        rest="${dir_info#*:}"
        tgt="${rest%%:*}"
        st_json="${rest#*:}"
        el="$(printf '%s' "$st_json" | stat_get elapsed_ns)"
        swb="$(printf '%s' "$st_json" | stat_get "ports.${pk}.serialized_wire_bytes")"
        read -r w ok_bw <<<"$(py_eval '
el, swb, tgt = float(sys.argv[1]), float(sys.argv[2]), float(sys.argv[3])
w = swb * 8.0 / (el / 1e9) / 1e6
ok = "1" if abs(w - tgt) / tgt <= 0.08 else "0"
print(f"{w:.3f}", ok)
' "$el" "$swb" "$tgt")"
        if [ "$ok_bw" = "1" ]; then
            pass "asym WAN ${pk}: wire=${w}Mbps near ${tgt}Mbps"
        else
            fail "asym WAN ${pk}: wire=${w}Mbps (want ~${tgt}Mbps)"
        fi
        note "asym WAN ${pk}: wire=${w}Mbps (target=${tgt}Mbps)"
    done

    # Interior switch-to-switch port & switch stats
    SWB_IR="$(printf '%s' "$ST_UP" | stat_get 'ports.internet->r1.serialized_wire_bytes')"
    DLV_IR="$(printf '%s' "$ST_UP" | stat_get 'ports.internet->r1.delivered_pkts')"
    SWB_RI="$(printf '%s' "$ST_DN" | stat_get 'ports.r1->internet.serialized_wire_bytes')"
    DLV_RI="$(printf '%s' "$ST_DN" | stat_get 'ports.r1->internet.delivered_pkts')"
    FWD_INET="$(printf '%s' "$ST_UP" | stat_get 'switches.internet.fwd_pkts')"
    [ "${SWB_IR:-0}" -gt 0 ] && [ "${DLV_IR:-0}" -gt 0 ] && pass "interior port internet->r1 accounted (wire=${SWB_IR}B, delivered=${DLV_IR})" || fail "interior port internet->r1 zero"
    [ "${SWB_RI:-0}" -gt 0 ] && [ "${DLV_RI:-0}" -gt 0 ] && pass "interior port r1->internet accounted (wire=${SWB_RI}B, delivered=${DLV_RI})" || fail "interior port r1->internet zero"
    [ "${FWD_INET:-0}" -gt 0 ] && pass "switch internet fwd_pkts=${FWD_INET}" || fail "switch internet fwd_pkts zero"

    # Re-trigger 1 echo, 1 traceroute (time_exceeded), 1 unreachable after reset to check switch ICMP counters
    timeout 10 "$NETSIM" stats --sim "$SIM" --reset >/dev/null 2>&1
    ex office ping -c 1 -W 2 "$R1_IP" >/dev/null 2>&1 || true
    ex office ping -c 1 -W 2 10.0.8.1 >/dev/null 2>&1 || true
    ex office traceroute -4 -n -N 1 -q 1 -w 2 10.0.2.10 >/dev/null 2>&1 || true
    ST_ICMP="$(timeout 10 "$NETSIM" stats --sim "$SIM" 2>/dev/null)"
    TE_INET="$(printf '%s' "$ST_ICMP" | stat_get 'switches.internet.icmp_time_exceeded')"
    NU_INET="$(printf '%s' "$ST_ICMP" | stat_get 'switches.internet.icmp_net_unreachable')"
    ER_R1="$(printf '%s' "$ST_ICMP" | stat_get 'switches.r1.icmp_echo_reply')"
    if [ "${TE_INET:-0}" -ge 1 ] && [ "${NU_INET:-0}" -ge 1 ] && [ "${ER_R1:-0}" -ge 1 ]; then
        pass "switch ICMP stats: time_exceeded=$TE_INET net_unreachable=$NU_INET echo_reply=$ER_R1"
    else
        fail "switch ICMP stats missing: te=$TE_INET nu=$NU_INET er=$ER_R1"
    fi

    stop_sim "$SIM"
    chk "multihop exited 0" "$(exitcode "$SIM")" "0"
fi

# ---------------------------------------------------------------- 2. Multi-hop PMTU (2 fresh sims)
echo
echo "[2] multi-hop PMTU"
cat >"$TMP/pmtu_mh.toml" <<'TOML'
name = "pmtu_mh"

[[node]]
name = "web-1"
kind = "machine"
ip = "10.0.1.10/24"
mtu = 9000

[[node]]
name = "r1"
kind = "switch"

[[node]]
name = "r2"
kind = "switch"

[[node]]
name = "db-1"
kind = "machine"
ip = "10.0.2.10/24"
mtu = 9000

[[link]]
between = ["web-1", "r1"]
mtu = 9000
latency = "1ms"

[[link]]
between = ["r1", "r2"]
mtu = 1500
latency = "2ms"

[[link]]
between = ["r2", "db-1"]
mtu = 9000
latency = "1ms"
TOML

if start_topo "pmtu_mh1" "$TMP/pmtu_mh.toml" --core 3; then
    ST_P="$(timeout 10 "$NETSIM" stats --sim pmtu_mh1 2>/dev/null)"
    R1_IP="$(printf '%s' "$ST_P" | stat_get switches.r1.infra_ip)"
    POUT="$(timeout 15 "$NETSIM" exec --sim pmtu_mh1 web-1 -- ping -M do -s 4000 -c 1 -W 2 10.0.2.10 2>&1)"
    ST_P2="$(timeout 10 "$NETSIM" stats --sim pmtu_mh1 2>/dev/null)"
    DM_R12="$(printf '%s' "$ST_P2" | stat_get 'ports.r1->r2.drop_mtu')"
    IG_R12="$(printf '%s' "$ST_P2" | stat_get 'ports.r1->r2.icmp_generated')"
    REV_DLV="$(printf '%s' "$ST_P2" | stat_get 'ports.r1->web-1.delivered_pkts')"
    has "multihop PMTU ping reports r1 infra IP" "$POUT" "From $R1_IP"
    has "multihop PMTU ping reports mtu=1500" "$POUT" "1500"
    if [ "${DM_R12:-0}" -ge 1 ] && [ "${IG_R12:-0}" -ge 1 ] && [ "${REV_DLV:-0}" -ge 1 ]; then
        pass "multihop PMTU ping counters: r1->r2 drop_mtu=$DM_R12 icmp_gen=$IG_R12 r1->web-1 dlv=$REV_DLV"
    else
        fail "multihop PMTU ping counters failed: dm=$DM_R12 ig=$IG_R12 rev=$REV_DLV"
    fi
    stop_sim "pmtu_mh1"
else
    fail "pmtu_mh1 did not start"
fi

if start_topo "pmtu_mh2" "$TMP/pmtu_mh.toml" --core 3; then
    timeout 25 "$NETSIM" exec --sim pmtu_mh2 db-1 -- "$LOADGEN" server 10.0.2.10:9503 >"$TMP/pmtu_mh2.srv" 2>&1 &
    sp=$!
    sleep 1
    timeout 25 "$NETSIM" exec --sim pmtu_mh2 web-1 -- "$LOADGEN" client 10.0.2.10:9503 2 >"$TMP/pmtu_mh2.cli" 2>&1
    wait_for_srv "$TMP/pmtu_mh2.srv" || true
    pkill -f "loadgen server 10.0.2.10:9503" 2>/dev/null || true
    wait "$sp" 2>/dev/null || true
    ST_T="$(timeout 10 "$NETSIM" stats --sim pmtu_mh2 2>/dev/null)"
    DM_T="$(printf '%s' "$ST_T" | stat_get 'ports.r1->r2.drop_mtu')"
    SBYTES="$(sed -n 's/.*"bytes":\([0-9]*\).*/\1/p' "$TMP/pmtu_mh2.srv" | head -1)"
    CBYTES="$(sed -n 's/.*sent \([0-9]*\) bytes.*/\1/p' "$TMP/pmtu_mh2.cli" | head -1)"
    if [ -n "$SBYTES" ] && [ "$SBYTES" = "$CBYTES" ] && [ "${SBYTES:-0}" -gt 100000 ] && [ "${DM_T:-0}" -ge 1 ]; then
        pass "multihop PMTU TCP adapted and transferred ${SBYTES}B (r1->r2 drop_mtu=$DM_T)"
    else
        fail "multihop PMTU TCP failed: srv=$SBYTES cli=$CBYTES drop_mtu=$DM_T"
    fi
    note "multihop PMTU TCP: bytes=${SBYTES:-0} r1->r2_drop_mtu=$DM_T"
    stop_sim "pmtu_mh2"
else
    fail "pmtu_mh2 did not start"
fi

# ---------------------------------------------------------------- 3. Real DNS mode
echo
echo "[3] real DNS mode"
cat >"$TMP/dns_srv.py" <<'PY'
import socket, struct, sys

target_ip, log_path = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", 53))

def parse_name(pkt, off):
    labels = []
    while off < len(pkt):
        ln = pkt[off]
        off += 1
        if ln == 0:
            break
        labels.append(pkt[off:off+ln].decode("ascii", "replace"))
        off += ln
    return ".".join(labels), off

with open(log_path, "w", buffering=1) as log:
    while True:
        data, addr = s.recvfrom(4096)
        if len(data) < 12:
            continue
        tid, flags, qd = struct.unpack("!HHH", data[:6])
        if qd < 1:
            continue
        qname, qend = parse_name(data, 12)
        if qend + 4 > len(data):
            continue
        qtype, qclass = struct.unpack("!HH", data[qend:qend+4])
        log.write(f"{addr[0]} {qname} type={qtype}\n")
        question = data[12:qend+4]
        if qname.lower().rstrip(".") == "app.sim.test" and qtype == 1 and qclass == 1:
            hdr = struct.pack("!HHHHHH", tid, 0x8180, 1, 1, 0, 0)
            ans = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton(target_ip)
            s.sendto(hdr + question + ans, addr)
        else:
            hdr = struct.pack("!HHHHHH", tid, 0x8180, 1, 0, 0, 0)
            s.sendto(hdr + question, addr)
PY

cat >"$TMP/dns.toml" <<'TOML'
name = "dnssim"
dns = "dns-1"

[[node]]
name = "office"
kind = "machine"
ip = "192.168.1.20/24"

[[node]]
name = "core"
kind = "switch"

[[node]]
name = "web-1"
kind = "machine"
ip = "10.0.10.20/24"

[[node]]
name = "dns-1"
kind = "machine"
ip = "10.0.10.53/24"

[[link]]
between = ["office", "core"]
latency = "2ms"

[[link]]
between = ["core", "web-1"]
latency = "1ms"

[[link]]
between = ["core", "dns-1"]
latency = "1ms"
TOML

if start_topo "dnssim" "$TMP/dns.toml" --core 3; then
    HOSTS_OFF="$(timeout 10 "$NETSIM" exec --sim dnssim office -- cat /etc/hosts 2>&1)"
    RESOLV_OFF="$(timeout 10 "$NETSIM" exec --sim dnssim office -- cat /etc/resolv.conf 2>&1)"
    has "DNS mode office /etc/hosts has self" "$HOSTS_OFF" "192.168.1.20 office"
    case "$HOSTS_OFF" in
        *web-1*|*dns-1*) fail "DNS mode office /etc/hosts leaked other hosts: $HOSTS_OFF" ;;
        *) pass "DNS mode office /etc/hosts contains only localhost + self" ;;
    esac
    chk "DNS mode office /etc/resolv.conf points to dns-1" "$RESOLV_OFF" "nameserver 10.0.10.53"

    timeout 30 "$NETSIM" exec --sim dnssim dns-1 -- python3 "$TMP/dns_srv.py" 10.0.10.20 "$TMP/dns.log" >/dev/null 2>&1 &
    dp=$!
    sleep 1

    DIG_OUT="$(timeout 15 "$NETSIM" exec --sim dnssim office -- dig +short app.sim.test 2>&1)"
    GET_OUT="$(timeout 15 "$NETSIM" exec --sim dnssim office -- getent ahostsv4 app.sim.test 2>&1)"
    PNG_OUT="$(timeout 15 "$NETSIM" exec --sim dnssim office -- ping -4 -c 2 -W 2 app.sim.test 2>&1)"

    chk "dig +short app.sim.test returns 10.0.10.20" "$DIG_OUT" "10.0.10.20"
    has "getent ahostsv4 app.sim.test returns 10.0.10.20" "$GET_OUT" "10.0.10.20"
    has "ping -4 app.sim.test succeeds" "$PNG_OUT" "2 received"

    DNS_LOG="$(cat "$TMP/dns.log" 2>/dev/null)"
    has "dns-1 responder logged query from office" "$DNS_LOG" "192.168.1.20 app.sim.test"
    ST_D="$(timeout 10 "$NETSIM" stats --sim dnssim 2>/dev/null)"
    DNS_RX="$(printf '%s' "$ST_D" | stat_get 'ports.dns-1->core.rx_pkts')"
    DNS_TX="$(printf '%s' "$ST_D" | stat_get 'ports.core->dns-1.tx_pkts')"
    if [ "${DNS_RX:-0}" -ge 3 ] && [ "${DNS_TX:-0}" -ge 3 ]; then
        pass "dns-1 link counters incremented (core->dns-1 tx=$DNS_TX, dns-1->core rx=$DNS_RX)"
    else
        fail "dns-1 link counters too low (tx=$DNS_TX, rx=$DNS_RX)"
    fi

    pkill -f "$TMP/dns_srv.py" 2>/dev/null || true
    wait "$dp" 2>/dev/null || true
    stop_sim "dnssim"
else
    fail "dnssim did not start"
fi

# ---------------------------------------------------------------- 4. netsim ls & auto-selection
echo
echo "[4] netsim ls, stale/unresponsive sockets & --sim auto-selection"
cat >"$TMP/ls_sim1.toml" <<'TOML'
[[node]]
name = "a"
kind = "machine"
ip = "10.1.0.1/24"
[[node]]
name = "b"
kind = "machine"
ip = "10.1.0.2/24"
[[link]]
between = ["a", "b"]
TOML

# Stale dir + hanging control.sock (preserve 0700 on $BASE so netsim up accepts it)
mkdir -p -m 0700 "$BASE"
chmod 0700 "$BASE"
mkdir -p -m 0700 "$BASE/stale_m3_test" "$BASE/hang_m3_test"
touch "$BASE/stale_m3_test/lock"
cat >"$TMP/hang_sock.py" <<'PY'
import socket, sys, time
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sys.argv[1])
s.listen(4)
conns = []
while True:
    c, _ = s.accept()
    conns.append(c)
PY
python3 "$TMP/hang_sock.py" "$BASE/hang_m3_test/control.sock" >/dev/null 2>&1 &
HP=$!
sleep 0.3

if start_topo "alpha" "$TMP/ls_sim1.toml" --core 3; then
    # Single non-default live sim -> --sim omitted auto-selects alpha
    AUTO_ST="$(timeout 10 "$NETSIM" stats 2>&1)"
    has "single non-default sim auto-selected by stats" "$AUTO_ST" '"elapsed_ns"'
    AUTO_EX="$(timeout 10 "$NETSIM" exec a -- hostname 2>&1)"
    chk "single non-default sim auto-selected by exec" "$AUTO_EX" "a"

    # Start second concurrent sim beta
    if start_topo "beta" "$TMP/ls_sim1.toml" --core 3; then
        T0="$(python3 -c 'import time; print(int(time.time()*1000))')"
        LS_OUT="$(timeout 10 "$NETSIM" ls 2>&1)"
        T1="$(python3 -c 'import time; print(int(time.time()*1000))')"
        MS=$((T1 - T0))
        has "netsim ls lists alpha" "$LS_OUT" "alpha"
        has "netsim ls lists beta" "$LS_OUT" "beta"
        case "$LS_OUT" in
            *stale_m3_test*|*hang_m3_test*) fail "netsim ls listed stale/hang entry: $LS_OUT" ;;
            *) pass "netsim ls skipped stale and unresponsive sockets (${MS}ms)" ;;
        esac
        [ -f "$BASE/stale_m3_test/lock" ] && pass "netsim ls left stale dir untouched" || fail "netsim ls modified stale dir"

        # Ambiguous --sim omitted errors listing live sims
        AMB_ERR="$(timeout 10 "$NETSIM" stats 2>&1 || true)"
        has "multiple sims without --sim errors" "$AMB_ERR" "multiple sims running"
        has "multiple sims error lists alpha" "$AMB_ERR" "alpha"
        has "multiple sims error lists beta" "$AMB_ERR" "beta"

        # Zero interference with active sim
        P_ALPHA="$(timeout 10 "$NETSIM" exec --sim alpha a -- ping -c 2 -W 2 10.1.0.2 2>&1)"
        has "alpha unaffected by ls probe" "$P_ALPHA" "2 received"

        stop_sim "beta"
    else
        fail "beta sim did not start"
    fi

    # Same-name restart of alpha updates run_id in netsim ls
    RID1="$(grep -m1 'run_id=' "$TMP/alpha.log" | sed -n 's/.*run_id=\([0-9a-f]*\).*/\1/p')"
    stop_sim "alpha"
    if start_topo "alpha" "$TMP/ls_sim1.toml" --core 3; then
        LS2="$(timeout 10 "$NETSIM" ls 2>&1)"
        RID2="$(grep -m1 'run_id=' "$TMP/alpha.log" | sed -n 's/.*run_id=\([0-9a-f]*\).*/\1/p')"
        if [ -n "$RID1" ] && [ -n "$RID2" ] && [ "$RID1" != "$RID2" ] && [[ "$LS2" == *"$RID2"* ]]; then
            pass "same-name restart updated run_id in netsim ls ($RID1 -> $RID2)"
        else
            fail "same-name restart run_id mismatch ($RID1 vs $RID2 in $LS2)"
        fi
        stop_sim "alpha"
    else
        fail "alpha restart failed"
    fi
else
    fail "alpha sim did not start"
fi

pkill -f "$TMP/hang_sock.py" 2>/dev/null || true
wait "$HP" 2>/dev/null || true
rm -rf "$BASE/stale_m3_test" "$BASE/hang_m3_test"

# ---------------------------------------------------------------- 5. Multi-machine early SIGINT
echo
echo "[5] multi-machine early SIGINT cleanup"
cat >"$TMP/early_multi.toml" <<'TOML'
name = "early_m3"
[[node]]
name = "s1"
kind = "switch"
[[node]]
name = "s2"
kind = "switch"
[[link]]
between = ["s1", "s2"]
TOML
for i in $(seq 1 8); do
    cat >>"$TMP/early_multi.toml" <<TOML
[[node]]
name = "h$i"
kind = "machine"
subnet = "10.50.0.0/24"
[[link]]
between = ["h$i", "s1"]
TOML
done

python3 "$TMP/ptyrun.py" intel 50 -- "$NETSIM" up "$TMP/early_multi.toml" --sim early_m3 >"$TMP/early_m3.log" 2>&1 || true
EC="$(exitcode "early_m3")"
note "early multi-machine SIGINT exited with '${EC:-?}'"
[ -e "$BASE/early_m3" ] && fail "early SIGINT left $BASE/early_m3" || pass "early SIGINT left no run dir"
CGLEFT="$(find /sys/fs/cgroup -path '*netsim/early_m3*' 2>/dev/null | head -3)"
chk "early SIGINT left no cgroups" "$CGLEFT" ""

echo
echo "== M3 summary =="
cat "$SUMMARY"

echo
if [ "$FAIL" = "0" ]; then
    echo "ALL M3 CHECKS PASSED"
else
    echo "SOME M3 CHECKS FAILED"
fi
exit "$FAIL"
