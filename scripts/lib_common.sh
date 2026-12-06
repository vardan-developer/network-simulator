#!/usr/bin/env bash
# Shared helper library for netsim benchmark scripts.
# Ensures exact runtime-dir parity with src/main.rs and owned-PID cleanup (no broad pkill).

NETSIM_TRACKED_PIDS=()

# Matches src/main.rs::base_dir():
#   $XDG_RUNTIME_DIR/netsim when XDG_RUNTIME_DIR is set and non-empty,
#   otherwise /tmp/netsim-$(id -u) (NO trailing /netsim).
netsim_base_dir() {
    if [ -n "${XDG_RUNTIME_DIR:-}" ]; then
        printf '%s/netsim\n' "$XDG_RUNTIME_DIR"
    else
        printf '/tmp/netsim-%s\n' "$(id -u)"
    fi
}

# Register a background child PID started by this script so cleanup only kills owned processes.
track_bg_pid() {
    local pid="${1:-}"
    if [ -n "$pid" ]; then
        NETSIM_TRACKED_PIDS+=("$pid")
    fi
}

# Recursively send a signal to a PID and all of its descendant PIDs (children first).
_signal_pid_tree() {
    local sig="$1" pid="$2" child
    case "$pid" in
        ''|*[!0-9]*) return 0 ;;
    esac
    if command -v pgrep >/dev/null 2>&1; then
        for child in $(pgrep -P "$pid" 2>/dev/null || true); do
            _signal_pid_tree "$sig" "$child"
        done
    fi
    kill "-$sig" "$pid" 2>/dev/null || true
}

# Cleanly stop a single tracked PID (and any wrapper children such as `timeout`), then reap it.
stop_pid_tree() {
    local pid="${1:-}"
    case "$pid" in
        ''|*[!0-9]*) return 0 ;;
    esac
    _signal_pid_tree TERM "$pid"
    local i
    for i in 1 2 3 4 5; do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.05
    done
    if kill -0 "$pid" 2>/dev/null; then
        _signal_pid_tree KILL "$pid"
    fi
    wait "$pid" 2>/dev/null || true
}

# Stop every tracked background PID still running at script exit.
cleanup_tracked_pids() {
    local pid
    for pid in "${NETSIM_TRACKED_PIDS[@]}"; do
        if [ -n "$pid" ]; then
            _signal_pid_tree TERM "$pid"
        fi
    done
    if [ "${#NETSIM_TRACKED_PIDS[@]}" -gt 0 ]; then
        sleep 0.2
        for pid in "${NETSIM_TRACKED_PIDS[@]}"; do
            if [ -n "$pid" ]; then
                _signal_pid_tree KILL "$pid"
                wait "$pid" 2>/dev/null || true
            fi
        done
    fi
    NETSIM_TRACKED_PIDS=()
}
