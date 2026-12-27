"""OSINT entrypoint.

Starts the web GUI on 127.0.0.1, opens the browser when a desktop session
is available, and automatically installs pinned core open-source tools after Lawful Use acceptance when enabled.
BYOK tools are never auto-downloaded without explicit user confirmation.
"""

from __future__ import annotations

import argparse
import os
import signal
import sys
import threading
import time
from pathlib import Path

from app.platform_utils import (
    can_open_browser,
    is_android_shared_storage,
    is_within,
    open_browser,
    termux_prefix,
)
from app.server import ALLOWED_BIND_HOSTS, create_server

_CONFINED_DIR_ENV_KEYS = (
    "HOME",
    "TMPDIR",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "PIP_CACHE_DIR",
    "GOPATH",
    "GOMODCACHE",
    "GOCACHE",
)


def _ensure_confined_dirs(data_dir: Path) -> None:
    """Create container home/temp/cache directories when configured inside data_dir."""
    data_dir.mkdir(parents=True, exist_ok=True)
    for key in _CONFINED_DIR_ENV_KEYS:
        raw = os.environ.get(key, "").strip()
        if not raw:
            continue
        cand = Path(raw)
        if is_within(cand, data_dir):
            cand.mkdir(parents=True, exist_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="OSINT — web GUI launcher for open-source OSINT tools.")
    parser.add_argument("--host", choices=ALLOWED_BIND_HOSTS, default="127.0.0.1", help="Bind address (default: 127.0.0.1; use 0.0.0.0 only inside Docker).")
    parser.add_argument("--port", type=int, default=8787, help="Preferred loopback port (default: 8787).")
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-open the web browser.")
    parser.add_argument("--no-auto-install", action="store_true", help="Skip auto-installing missing core tools on startup.")
    args = parser.parse_args()

    if sys.version_info < (3, 10):  # noqa: UP036
        print(f"Error: Python 3.10+ is required (detected {sys.version.split()[0]}).", file=sys.stderr)
        return 1

    in_docker = os.environ.get("OSINT_IN_DOCKER") == "1"
    if args.host != "127.0.0.1" and not in_docker:
        print(
            f"Warning: Binding to {args.host} outside Docker exposes this server beyond loopback.",
            file=sys.stderr,
        )

    root = Path(__file__).resolve().parent
    data_dir = root / "data"
    prefix = termux_prefix()
    if prefix is not None:
        tmp_dir = prefix / "tmp"
        if tmp_dir.is_dir():
            os.environ.setdefault("TMPDIR", str(tmp_dir))
        cert_pem = prefix / "etc" / "tls" / "cert.pem"
        if cert_pem.is_file():
            os.environ.setdefault("SSL_CERT_FILE", str(cert_pem))
        if is_android_shared_storage(data_dir):
            print(
                f"Warning: {data_dir} is on Android shared storage (usually mounted noexec). "
                "Move this project into Termux home (e.g. ~/osint-workbench) so installed tools can execute.",
                file=sys.stderr,
            )
    if in_docker:
        _ensure_confined_dirs(data_dir)
    try:
        server, ctx = create_server(
            data_dir,
            port=args.port,
            auto_install_allowed=not args.no_auto_install,
            host=args.host,
        )
    except Exception as exc:
        print(f"Error: Failed to start OSINT server: {exc}", file=sys.stderr)
        return 1

    url = f"http://127.0.0.1:{ctx.port}/"
    print(f"OSINT running at {url}")
    if args.host != "127.0.0.1":
        print(f"Listening on {args.host}:{ctx.port} (publish only to host 127.0.0.1).")
    print(f"Downloaded tools directory: {data_dir / 'tools'}")
    print("Press Ctrl+C to stop.")

    stop_once = threading.Event()

    def _request_shutdown(_signum: int, _frame: object) -> None:
        if not stop_once.is_set():
            stop_once.set()
            threading.Thread(target=server.shutdown, daemon=True).start()

    for sig_name in ("SIGTERM", "SIGINT"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _request_shutdown)
            except (ValueError, OSError):
                pass

    if not args.no_auto_install and ctx.settings.get().get("auto_install_on_startup", True):
        if ctx.security.is_lawful_use_accepted():
            queued = ctx.maybe_auto_install_core()
            if queued:
                print(f"Auto-installing {len(queued)} core tools in background: {', '.join(queued)}")
        else:
            print("Waiting for Lawful Use acceptance before auto-installing core tools.")

    if not args.no_browser and not in_docker and can_open_browser():
        def _open() -> None:
            time.sleep(0.4)
            open_browser(url)
        threading.Thread(target=_open, daemon=True).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down OSINT...")
    finally:
        server.server_close()
        ctx.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
