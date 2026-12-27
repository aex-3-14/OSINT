#!/usr/bin/env sh
# Turnkey Termux (Android) setup and launcher for OSINT Workbench.
#
# By default, provisions an isolated Ubuntu 24.04 ARM64 (glibc, Python 3.12)
# environment via proot-distro so standard manylinux_aarch64 wheels work for
# GeoCLIP, OSV-5M (PyTorch venv), RapidOCR (onnxruntime), and faster-whisper
# (ctranslate2), alongside all CLI tools.
#
# Usage:
#   sh termux-setup.sh [OPTIONS] [-- RUN_PY_ARGS...]
#
# Options:
#   --skip-ml           Set up Ubuntu/system deps only; skip pre-installing ML venvs.
#   --with-osv5m        Also download OSV-5M MIT baseline weights (~1.5 GB, needs >= 4 GB free).
#   --storage           Run termux-setup-storage and expose phone media folders to Geo-Photo.
#   --no-start          Do not launch the server when setup finishes.
#   --port=PORT         Bind port forwarded to start.sh (default: 8787).
#   --native            Use lightweight native Termux mode (no proot-distro; ML wheels unavailable).
#   --with-python-libs  (native mode) Install Termux python-pillow/numpy/cryptography/lxml.
#   --with-build-deps   (native mode) Install clang/rust and native headers.
#   -h, --help          Show this help.
set -eu

MODE="proot-ubuntu"
SKIP_ML=0
WITH_OSV5M=0
SETUP_STORAGE=0
NO_START=0
WITH_PY_LIBS=0
WITH_BUILD_DEPS=0
PASS_ARGS_FILE=""

cleanup() {
    if [ -n "${BOOTSTRAP_PY:-}" ] && [ -f "$BOOTSTRAP_PY" ]; then
        rm -f "$BOOTSTRAP_PY"
    fi
    if [ -n "$PASS_ARGS_FILE" ] && [ -f "$PASS_ARGS_FILE" ]; then
        rm -f "$PASS_ARGS_FILE"
    fi
}
trap cleanup EXIT INT TERM

for arg in "$@"; do
    case "$arg" in
        --native) MODE="native" ;;
        --skip-ml) SKIP_ML=1 ;;
        --with-osv5m) WITH_OSV5M=1 ;;
        --storage) SETUP_STORAGE=1 ;;
        --no-start) NO_START=1 ;;
        --with-python-libs) WITH_PY_LIBS=1 ;;
        --with-build-deps) WITH_BUILD_DEPS=1 ;;
        -h|--help)
            sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        --no-browser|--no-auto-install|--port=*)
            if [ -z "$PASS_ARGS_FILE" ]; then
                PASS_ARGS_FILE="$(mktemp)"
            fi
            printf '%s\n' "$arg" >> "$PASS_ARGS_FILE"
            ;;
        *)
            echo "Unknown option: $arg (run with --help for usage)" >&2
            exit 2
            ;;
    esac
done

if [ -z "${TERMUX_VERSION:-}" ] && ! printf '%s' "${PREFIX:-}" | grep -q '^/data/data/com\.termux/'; then
    echo "Error: This script is intended to run inside Termux on Android." >&2
    exit 1
fi

if ! command -v pkg >/dev/null 2>&1; then
    echo "Error: Termux 'pkg' command not found." >&2
    exit 1
fi

TERMUX_PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
DATA_DIR="$SCRIPT_DIR/data"
MODE_FILE="$DATA_DIR/.termux-mode"
STORAGE_FILE="$DATA_DIR/.termux-storage"

case "$SCRIPT_DIR" in
    /sdcard*|/storage/emulated*|/mnt/shared*)
        echo "Error: $SCRIPT_DIR is on Android shared storage (usually mounted noexec)." >&2
        echo "Copy this repository into Termux home first, then re-run:" >&2
        echo "  cp -r \"$SCRIPT_DIR\" \"\$HOME/osint-workbench\"" >&2
        echo "  cd \"\$HOME/osint-workbench\" && sh termux-setup.sh" >&2
        exit 1
        ;;
esac

mkdir -p "$DATA_DIR"

FREE_MB="$(df -Pm "$SCRIPT_DIR" 2>/dev/null | awk 'NR==2 {print $4}' || true)"
if [ -n "$FREE_MB" ] && [ "$FREE_MB" -eq "$FREE_MB" ] 2>/dev/null; then
    if [ "$MODE" = "proot-ubuntu" ] && [ "$SKIP_ML" -eq 0 ] && [ "$FREE_MB" -lt 6144 ]; then
        echo "Warning: Low free storage (${FREE_MB} MB). Ubuntu + GeoCLIP/RapidOCR/faster-whisper typically need 6+ GB." >&2
    elif [ "$MODE" = "proot-ubuntu" ] && [ "$FREE_MB" -lt 2560 ]; then
        echo "Warning: Low free storage (${FREE_MB} MB). Ubuntu base setup typically needs 2.5+ GB." >&2
    fi
fi

if [ "$SETUP_STORAGE" -eq 1 ]; then
    if command -v termux-setup-storage >/dev/null 2>&1; then
        termux-setup-storage
        printf '1\n' > "$STORAGE_FILE"
    else
        echo "Warning: termux-setup-storage not found; skipping shared storage setup." >&2
    fi
fi

if [ "$MODE" = "native" ]; then
    echo "Setting up OSINT Workbench in lightweight native Termux mode..."
    pkg update -y
    pkg install -y \
        python \
        git \
        perl \
        ca-certificates \
        ttf-dejavu \
        exiftool \
        ffmpeg \
        golang \
        termux-tools

    if [ "$WITH_PY_LIBS" -eq 1 ]; then
        pkg install -y \
            python-pillow \
            python-numpy \
            python-cryptography \
            python-lxml
    fi

    if [ "$WITH_BUILD_DEPS" -eq 1 ]; then
        pkg install -y \
            clang \
            rust \
            make \
            pkg-config \
            libjpeg-turbo \
            libpng \
            zlib \
            libffi \
            openssl
    fi

    printf 'native\n' > "$MODE_FILE"
    echo ""
    echo "Native Termux setup complete."
    echo "Note: GeoCLIP, OSV-5M, RapidOCR, and faster-whisper need glibc wheels."
    echo "Run 'sh termux-setup.sh' (without --native) to enable all 4 via Ubuntu ARM64."
else
    DISTRO="ubuntu"
    PROOT_DATA="$DATA_DIR/proot-ubuntu"
    ROOTFS_DIR="$TERMUX_PREFIX/var/lib/proot-distro/installed-rootfs/$DISTRO"
    mkdir -p "$PROOT_DATA"

    echo "Step 1/4: Installing Termux host packages (proot-distro, termux-tools)..."
    pkg update -y
    pkg install -y proot-distro termux-tools ca-certificates curl

    echo "Step 2/4: Preparing Ubuntu 24.04 ARM64 environment (glibc + Python 3.12)..."
    if [ ! -d "$ROOTFS_DIR" ] && ! proot-distro login "$DISTRO" -- /usr/bin/true >/dev/null 2>&1; then
        proot-distro install "$DISTRO"
    else
        echo "Ubuntu rootfs already installed; reusing existing container."
    fi

    echo "Step 3/4: Installing Ubuntu system packages and native ML runtime libraries..."
    proot-distro login \
        --bind "$SCRIPT_DIR:/opt/osint" \
        --bind "$PROOT_DATA:/opt/osint/data" \
        --work-dir /opt/osint \
        "$DISTRO" -- /usr/bin/env \
        -u TERMUX_VERSION \
        -u PREFIX \
        -u LD_PRELOAD \
        -u ANDROID_ROOT \
        -u ANDROID_DATA \
        DEBIAN_FRONTEND=noninteractive \
        /bin/sh -eu -c '
            apt-get update
            apt-get install -y --no-install-recommends \
                python3 \
                python3-venv \
                python3-pip \
                python3-dev \
                build-essential \
                cmake \
                pkg-config \
                git \
                perl \
                ca-certificates \
                curl \
                fonts-dejavu-core \
                golang-go \
                ffmpeg \
                libimage-exiftool-perl \
                libgomp1 \
                libopenblas0 \
                libgl1 \
                libglib2.0-0 \
                libjpeg-dev \
                zlib1g-dev \
                libffi-dev \
                libssl-dev
            python3 -c "import sys; assert sys.version_info >= (3, 10), sys.version"
        '

    printf 'proot-ubuntu\n' > "$MODE_FILE"

    if [ "$SKIP_ML" -eq 0 ]; then
        echo "Step 4/4: Installing and verifying GeoCLIP (OSV-5M deps), RapidOCR, and faster-whisper..."
        BOOTSTRAP_PY="$PROOT_DATA/.bootstrap_ml.py"
        cat > "$BOOTSTRAP_PY" <<'PYEOF'
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import time

os.environ.setdefault("PIP_DISABLE_PIP_VERSION_CHECK", "1")
os.environ.setdefault("PIP_NO_INPUT", "1")
os.environ.setdefault("PIP_PROGRESS_BAR", "off")
sys.path.insert(0, "/opt/osint")

from app.geophoto import GeoPhotoManager
from app.geophoto_ocr import RAPIDOCR_PACKAGE, detect_rapidocr_status
from app.installer import ToolManager
from app.platform_utils import build_sanitized_env, remove_tree_robust, venv_bin
from app.registry import get_tool, resolve_tool_pin

DATA_DIR = Path("/opt/osint/data")
WITH_OSV5M = os.environ.get("OSINT_WITH_OSV5M") == "1"
PIP_ENV = build_sanitized_env(
    extra={"PIP_CACHE_DIR": str(DATA_DIR / "cache" / "pip"), "PYTHONUNBUFFERED": "1"},
    allow_network=True,
    for_installer=True,
)


def _run(cmd: list[str], *, timeout: int = 900) -> None:
    print("$ " + " ".join(cmd), flush=True)
    proc = subprocess.run(cmd, env=PIP_ENV, timeout=timeout, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed (exit {proc.returncode}): {' '.join(cmd)}")


def _can_import(py_exe: Path, modules: tuple[str, ...]) -> bool:
    if not py_exe.is_file():
        return False
    code = "import " + ", ".join(modules)
    proc = subprocess.run(
        [str(py_exe), "-c", code],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=build_sanitized_env(allow_network=False),
        timeout=60,
        check=False,
    )
    return proc.returncode == 0


def _ensure_venv(venv_dir: Path) -> Path:
    py_exe = venv_bin(venv_dir, "python")
    if not py_exe.is_file():
        venv_dir.parent.mkdir(parents=True, exist_ok=True)
        _run([sys.executable, "-m", "venv", str(venv_dir)], timeout=180)
    _run([str(py_exe), "-m", "pip", "install", "--no-input", "--upgrade", "pip", "wheel"], timeout=240)
    return py_exe


def _record_installed(mgr: ToolManager, tool_id: str, info: dict[str, object]) -> None:
    tool = get_tool(tool_id)
    if tool is None:
        raise RuntimeError(f"Unknown tool: {tool_id}")
    verified = mgr._verify_installed_tool(tool, dict(info), record_baseline=True)
    with mgr._lock:
        mgr._state[tool_id] = {
            **verified,
            "status": "installed",
            "installed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "error": "",
        }
        mgr._save_state()


def install_geoclip(mgr: ToolManager) -> None:
    tool = get_tool("geoclip")
    if tool is None:
        raise RuntimeError("Missing geoclip spec in registry.")
    venv_dir = DATA_DIR / "tools" / "geoclip" / "venv"
    py_exe = venv_bin(venv_dir, "python")
    osv_mods = ("torch", "torchvision", "geoclip", "transformers", "pandas", "huggingface_hub")
    if mgr.get_status("geoclip").get("status") == "installed" and _can_import(py_exe, osv_mods):
        print("[ok] GeoCLIP + OSV-5M Python runtime already ready.", flush=True)
        return

    remove_tree_robust(DATA_DIR / "tools" / "geoclip")
    py_exe = _ensure_venv(venv_dir)
    pin = resolve_tool_pin(tool.install_spec, py_version=(sys.version_info.major, sys.version_info.minor))
    pkg_spec = f"geoclip=={pin['version']}" if pin["version"] else "geoclip"

    try:
        _run(
            [
                str(py_exe), "-m", "pip", "install", "--no-input", "--prefer-binary", "--default-timeout=180",
                "--index-url", "https://download.pytorch.org/whl/cpu",
                "torch", "torchvision",
            ],
            timeout=1200,
        )
    except RuntimeError as exc:
        print(f"[warn] PyTorch CPU index failed ({exc}); retrying via default PyPI...", flush=True)
        _run(
            [str(py_exe), "-m", "pip", "install", "--no-input", "--prefer-binary", "--default-timeout=180", "torch", "torchvision"],
            timeout=1200,
        )

    _run(
        [str(py_exe), "-m", "pip", "install", "--no-input", "--prefer-binary", "--default-timeout=180", pkg_spec],
        timeout=900,
    )
    missing = [m for m in ("transformers", "pandas", "huggingface_hub") if not _can_import(py_exe, (m,))]
    if missing:
        _run(
            [str(py_exe), "-m", "pip", "install", "--no-input", "--prefer-binary", "--default-timeout=180", *missing],
            timeout=600,
        )
    if not _can_import(py_exe, osv_mods):
        raise RuntimeError("GeoCLIP venv finished installing, but import verification failed.")
    ver = mgr._probe_pip_version(py_exe, "geoclip") or pin["version"] or "installed"
    _record_installed(
        mgr,
        "geoclip",
        {"version": ver, "latest_version": ver, "executable": str(py_exe), "python": str(py_exe), "src_dir": ""},
    )


def install_rapidocr() -> None:
    cur = detect_rapidocr_status(DATA_DIR)
    if cur.get("installed") and cur.get("python"):
        if _can_import(Path(str(cur["python"])), (str(cur.get("module") or "rapidocr_onnxruntime"),)):
            print("[ok] RapidOCR already ready.", flush=True)
            return
    venv_dir = DATA_DIR / "tools" / "rapidocr" / "venv"
    remove_tree_robust(DATA_DIR / "tools" / "rapidocr")
    py_exe = _ensure_venv(venv_dir)
    _run(
        [str(py_exe), "-m", "pip", "install", "--no-input", "--prefer-binary", "--default-timeout=180", RAPIDOCR_PACKAGE],
        timeout=900,
    )
    if not _can_import(py_exe, ("rapidocr_onnxruntime",)):
        raise RuntimeError("RapidOCR installed, but importing rapidocr_onnxruntime failed.")


def install_faster_whisper(mgr: ToolManager) -> None:
    tool = get_tool("faster-whisper")
    if tool is None:
        raise RuntimeError("Missing faster-whisper spec in registry.")
    py_exe = venv_bin(DATA_DIR / "tools" / "faster-whisper" / "venv", "python")
    if mgr.get_status("faster-whisper").get("status") == "installed" and _can_import(
        py_exe, ("faster_whisper", "ctranslate2", "onnxruntime")
    ):
        print("[ok] faster-whisper already ready.", flush=True)
        return
    info = mgr._install_tool(tool, force=True)
    py_exe = Path(str(info.get("python") or py_exe))
    if not _can_import(py_exe, ("faster_whisper", "ctranslate2", "onnxruntime")):
        raise RuntimeError("faster-whisper installed, but import verification failed.")
    _record_installed(mgr, "faster-whisper", info)


def main() -> int:
    mgr = ToolManager(DATA_DIR)
    results: dict[str, str] = {}
    try:
        for label, fn in (
            ("GeoCLIP + OSV-5M runtime", lambda: install_geoclip(mgr)),
            ("RapidOCR", install_rapidocr),
            ("faster-whisper", lambda: install_faster_whisper(mgr)),
        ):
            print(f"\n--- {label} ---", flush=True)
            try:
                fn()
                results[label] = "OK"
            except Exception as exc:
                results[label] = f"FAILED: {exc}"
                print(f"[warn] {label} failed: {exc}", file=sys.stderr, flush=True)

        if WITH_OSV5M and results.get("GeoCLIP + OSV-5M runtime") == "OK":
            print("\n--- OSV-5M MIT weights ---", flush=True)
            geo = GeoPhotoManager(DATA_DIR, mgr, lambda _fid: None)
            try:
                geo.start_osv5m_install()
                while True:
                    st = geo.get_capabilities(refresh=False).get("install_state", {}).get("osv5m", {})
                    status = st.get("status")
                    if status == "installed":
                        results["OSV-5M weights"] = "OK"
                        break
                    if status == "failed":
                        results["OSV-5M weights"] = f"FAILED: {st.get('message', '')}"
                        break
                    time.sleep(2.0)
            finally:
                geo.shutdown()
    finally:
        mgr.shutdown()

    print("\n=== Termux ML Setup Summary ===")
    failed = 0
    for name, status in results.items():
        print(f"  {name}: {status}")
        if status != "OK":
            failed += 1
    if not WITH_OSV5M and results.get("GeoCLIP + OSV-5M runtime") == "OK":
        print("  OSV-5M weights: runtime ready (download weights with one click in Geo-Photo or pass --with-osv5m)")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
PYEOF

        proot-distro login \
            --bind "$SCRIPT_DIR:/opt/osint" \
            --bind "$PROOT_DATA:/opt/osint/data" \
            --work-dir /opt/osint \
            "$DISTRO" -- /usr/bin/env \
            -u TERMUX_VERSION \
            -u PREFIX \
            -u LD_PRELOAD \
            -u ANDROID_ROOT \
            -u ANDROID_DATA \
            "OSINT_WITH_OSV5M=$WITH_OSV5M" \
            python3 /opt/osint/data/.bootstrap_ml.py || {
                echo ""
                echo "Warning: One or more optional ML engines failed to install. Check output above." >&2
                echo "Base Ubuntu environment is ready; you can retry failed engines later or re-run sh termux-setup.sh." >&2
            }
        rm -f "$BOOTSTRAP_PY"
        BOOTSTRAP_PY=""
    else
        echo "Step 4/4: Skipped ML venv pre-install (--skip-ml)."
    fi

    echo ""
    echo "Termux Ubuntu ARM64 setup complete."
    echo "Data directory (isolated glibc venvs & DB): $PROOT_DATA"
    echo "Start anytime with: sh start.sh"
fi

if [ "$NO_START" -eq 0 ]; then
    echo ""
    echo "Launching OSINT Workbench..."
    if [ -n "$PASS_ARGS_FILE" ] && [ -s "$PASS_ARGS_FILE" ]; then
        set --
        while IFS= read -r pass_arg; do
            set -- "$@" "$pass_arg"
        done < "$PASS_ARGS_FILE"
        rm -f "$PASS_ARGS_FILE"
        PASS_ARGS_FILE=""
        exec sh "$SCRIPT_DIR/start.sh" "$@"
    fi
    exec sh "$SCRIPT_DIR/start.sh"
fi
