#!/usr/bin/env sh
# OSINT cross-platform launcher for Linux, macOS, and Termux (Android).
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
cd "$SCRIPT_DIR"

IS_TERMUX_HOST=0
if [ -n "${TERMUX_VERSION:-}" ] || [ -d "/data/data/com.termux/files/usr" ]; then
    IS_TERMUX_HOST=1
fi

MODE_FILE="$SCRIPT_DIR/data/.termux-mode"
STORAGE_FILE="$SCRIPT_DIR/data/.termux-storage"
TERMUX_MODE=""
if [ "$IS_TERMUX_HOST" -eq 1 ] && [ -f "$MODE_FILE" ]; then
    TERMUX_MODE="$(tr -d '\r\n ' < "$MODE_FILE")"
fi

if [ "$IS_TERMUX_HOST" -eq 1 ] && [ "$TERMUX_MODE" = "proot-ubuntu" ] && command -v proot-distro >/dev/null 2>&1; then
    PROOT_DATA="$SCRIPT_DIR/data/proot-ubuntu"
    mkdir -p "$PROOT_DATA"

    OSINT_PORT="8787"
    NO_BROWSER=0
    EXPECT_PORT=0
    for arg in "$@"; do
        if [ "$EXPECT_PORT" -eq 1 ]; then
            OSINT_PORT="$arg"
            EXPECT_PORT=0
            continue
        fi
        case "$arg" in
            --no-browser) NO_BROWSER=1 ;;
            --port) EXPECT_PORT=1 ;;
            --port=*) OSINT_PORT="${arg#--port=}" ;;
        esac
    done

    case "$OSINT_PORT" in
        ''|*[!0-9]*) OSINT_PORT="8787" ;;
    esac

    WATCHER_PID=""
    if [ "$NO_BROWSER" -eq 0 ] && command -v termux-open-url >/dev/null 2>&1; then
        URL="http://127.0.0.1:${OSINT_PORT}/"
        (
            i=0
            while [ "$i" -lt 60 ]; do
                if command -v curl >/dev/null 2>&1; then
                    if curl -fsS --max-time 1 "${URL}api/health" >/dev/null 2>&1; then
                        termux-open-url "$URL" >/dev/null 2>&1 || true
                        exit 0
                    fi
                elif command -v python3 >/dev/null 2>&1; then
                    if python3 -c "import urllib.request; urllib.request.urlopen('${URL}api/health', timeout=1).read()" >/dev/null 2>&1; then
                        termux-open-url "$URL" >/dev/null 2>&1 || true
                        exit 0
                    fi
                fi
                sleep 0.5
                i=$((i + 1))
            done
        ) &
        WATCHER_PID="$!"
        trap 'if [ -n "$WATCHER_PID" ]; then kill "$WATCHER_PID" >/dev/null 2>&1 || true; fi' EXIT INT TERM
    fi

    # Build proot-distro invocation with optional Android media binds when enabled via termux-setup.sh --storage.
    # Avoid bash arrays for strict POSIX sh compatibility.
    PROOT_BIND_1="$SCRIPT_DIR:/opt/osint"
    PROOT_BIND_2="$PROOT_DATA:/opt/osint/data"
    STATUS=0
    if [ -f "$STORAGE_FILE" ]; then
        # Save incoming args into a temp file so we can prepend bind flags cleanly.
        ARGS_TMP="$(mktemp)"
        trap 'rm -f "$ARGS_TMP"; if [ -n "$WATCHER_PID" ]; then kill "$WATCHER_PID" >/dev/null 2>&1 || true; fi' EXIT INT TERM
        for a in "$@"; do
            printf '%s\n' "$a" >> "$ARGS_TMP"
        done
        set -- login --bind "$PROOT_BIND_1" --bind "$PROOT_BIND_2"
        [ -d /storage/emulated/0/DCIM ] && set -- "$@" --bind /storage/emulated/0/DCIM:/root/DCIM
        [ -d /storage/emulated/0/Pictures ] && set -- "$@" --bind /storage/emulated/0/Pictures:/root/Pictures
        [ -d /storage/emulated/0/Download ] && set -- "$@" --bind /storage/emulated/0/Download:/root/Downloads
        [ -d /storage/emulated/0/Movies ] && set -- "$@" --bind /storage/emulated/0/Movies:/root/Movies
        set -- "$@" --work-dir /opt/osint ubuntu -- /usr/bin/env \
            -u TERMUX_VERSION -u PREFIX -u LD_PRELOAD -u ANDROID_ROOT -u ANDROID_DATA \
            python3 /opt/osint/run.py --no-browser
        while IFS= read -r a; do
            set -- "$@" "$a"
        done < "$ARGS_TMP"
        rm -f "$ARGS_TMP"
        if proot-distro "$@"; then
            STATUS=0
        else
            STATUS="$?"
        fi
    else
        if proot-distro login \
            --bind "$PROOT_BIND_1" \
            --bind "$PROOT_BIND_2" \
            --work-dir /opt/osint \
            ubuntu -- /usr/bin/env \
            -u TERMUX_VERSION -u PREFIX -u LD_PRELOAD -u ANDROID_ROOT -u ANDROID_DATA \
            python3 /opt/osint/run.py --no-browser "$@"; then
            STATUS=0
        else
            STATUS="$?"
        fi
    fi
    if [ -n "$WATCHER_PID" ]; then
        kill "$WATCHER_PID" >/dev/null 2>&1 || true
    fi
    exit "$STATUS"
fi

if [ "$IS_TERMUX_HOST" -eq 1 ]; then
    TERMUX_PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
    if [ -z "${TMPDIR:-}" ] && [ -d "$TERMUX_PREFIX/tmp" ]; then
        export TMPDIR="$TERMUX_PREFIX/tmp"
    fi
    if [ -z "${SSL_CERT_FILE:-}" ] && [ -f "$TERMUX_PREFIX/etc/tls/cert.pem" ]; then
        export SSL_CERT_FILE="$TERMUX_PREFIX/etc/tls/cert.pem"
    fi
fi

PY_BIN=""
if [ -x "$SCRIPT_DIR/.venv/bin/python" ]; then
    PY_BIN="$SCRIPT_DIR/.venv/bin/python"
elif command -v python3 >/dev/null 2>&1; then
    PY_BIN="$(command -v python3)"
elif command -v python >/dev/null 2>&1; then
    PY_BIN="$(command -v python)"
else
    if [ "$IS_TERMUX_HOST" -eq 1 ]; then
        echo "Error: Python 3.10+ not found. Run: sh termux-setup.sh" >&2
    else
        echo "Error: Python 3.10+ not found. Install python3 and python3-venv, then retry." >&2
    fi
    exit 1
fi

exec "$PY_BIN" "$SCRIPT_DIR/run.py" "$@"
