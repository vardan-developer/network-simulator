#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: scripts/install.sh [--prefix DIR] [--no-doctor] [--no-build]

Build and atomically install `netsim` and `loadgen` into $PREFIX/bin
(default PREFIX: ~/.local).
EOF
}

PREFIX="${PREFIX:-$HOME/.local}"
NO_DOCTOR=0
NO_BUILD=0

while [ $# -gt 0 ]; do
    case "$1" in
        --prefix)
            [ $# -ge 2 ] || { echo "install.sh: --prefix requires a directory" >&2; exit 2; }
            PREFIX="$2"
            shift 2
            ;;
        --prefix=*)
            PREFIX="${1#--prefix=}"
            shift
            ;;
        --no-doctor)
            NO_DOCTOR=1
            shift
            ;;
        --no-build)
            NO_BUILD=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "install.sh: unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ "$(uname -s)" != "Linux" ]; then
    echo "install.sh: netsim runtime is only supported on Linux (detected $(uname -s))" >&2
    exit 1
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
BIN_DIR="$PREFIX/bin"

if [ "$NO_BUILD" -eq 0 ]; then
    if ! command -v cargo >/dev/null 2>&1; then
        if [ -x "$HOME/.cargo/bin/cargo" ]; then
            export PATH="$HOME/.cargo/bin:$PATH"
        else
            echo "install.sh: cargo not found in PATH or \$HOME/.cargo/bin" >&2
            echo "Install Rust via: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh" >&2
            exit 1
        fi
    fi
    echo "Building release binaries in $ROOT..."
    (cd "$ROOT" && cargo build --release --bins)
fi

SRC_NETSIM="$TARGET_DIR/release/netsim"
SRC_LOADGEN="$TARGET_DIR/release/loadgen"

if [ ! -x "$SRC_NETSIM" ]; then
    echo "install.sh: missing executable $SRC_NETSIM" >&2
    exit 1
fi
if [ ! -x "$SRC_LOADGEN" ]; then
    echo "install.sh: missing executable $SRC_LOADGEN" >&2
    exit 1
fi

if [ -d "$BIN_DIR/netsim" ]; then
    echo "install.sh: destination $BIN_DIR/netsim is a directory" >&2
    exit 1
fi
if [ -d "$BIN_DIR/loadgen" ]; then
    echo "install.sh: destination $BIN_DIR/loadgen is a directory" >&2
    exit 1
fi

mkdir -p "$BIN_DIR"

STAGE_NETSIM=""
STAGE_LOADGEN=""
cleanup_stage() {
    [ -n "$STAGE_NETSIM" ] && rm -f "$STAGE_NETSIM" 2>/dev/null || true
    [ -n "$STAGE_LOADGEN" ] && rm -f "$STAGE_LOADGEN" 2>/dev/null || true
}
trap cleanup_stage EXIT INT TERM

STAGE_NETSIM="$(mktemp "$BIN_DIR/.netsim.XXXXXX")"
cp "$SRC_NETSIM" "$STAGE_NETSIM"
chmod 0755 "$STAGE_NETSIM"
mv -f "$STAGE_NETSIM" "$BIN_DIR/netsim"
STAGE_NETSIM=""

STAGE_LOADGEN="$(mktemp "$BIN_DIR/.loadgen.XXXXXX")"
cp "$SRC_LOADGEN" "$STAGE_LOADGEN"
chmod 0755 "$STAGE_LOADGEN"
mv -f "$STAGE_LOADGEN" "$BIN_DIR/loadgen"
STAGE_LOADGEN=""

trap - EXIT INT TERM

echo "Installed $BIN_DIR/netsim and $BIN_DIR/loadgen"

case ":$PATH:" in
    *":$BIN_DIR:"*)
        RESOLVED="$(command -v netsim 2>/dev/null || true)"
        if [ -n "$RESOLVED" ] && [ "$RESOLVED" != "$BIN_DIR/netsim" ]; then
            echo "WARNING: '$RESOLVED' shadows '$BIN_DIR/netsim' in PATH" >&2
        fi
        ;;
    *)
        echo "NOTE: $BIN_DIR is not in PATH. Add it with:"
        echo "  export PATH=\"$BIN_DIR:\$PATH\""
        ;;
esac

if [ "$NO_DOCTOR" -eq 0 ]; then
    echo "Running host compatibility check..."
    set +e
    "$BIN_DIR/netsim" doctor
    RC=$?
    set -e
    if [ "$RC" -ne 0 ]; then
        echo "Binaries installed successfully in $BIN_DIR, but netsim doctor found host blockers (see above)" >&2
        exit "$RC"
    fi
fi
