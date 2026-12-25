"""OSINT entrypoint.

Starts the web GUI on 127.0.0.1, opens the browser when a desktop session
is available, and automatically installs pinned core open-source tools after Lawful Use acceptance when enabled.
BYOK tools are never auto-downloaded without explicit user confirmation.
"""

from __future__ import annotations

import argparse
import signal
import sys
import threading
import time
import webbrowser
from pathlib import Path

from app.platform_utils import can_open_browser
from app.server import create_server


def main() -> int:
    parser = argparse.ArgumentParser(description="OSINT — web GUI launcher for open-source OSINT tools.")
    parser.add_argument("--port", type=int, default=8787, help="Preferred loopback port (default: 8787).")
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-open the web browser.")
    parser.add_argument("--no-auto-install", action="store_true", help="Skip auto-installing missing core tools on startup.")
    args = parser.parse_args()

    if sys.version_info < (3, 10):
        print(f"Error: Python 3.10+ is required (detected {sys.version.split()[0]}).", file=sys.stderr)
        return 1

    root = Path(__file__).resolve().parent
    data_dir = root / "data"
    try:
        server, ctx = create_server(data_dir, port=args.port, auto_install_allowed=not args.no_auto_install)
    except Exception as exc:
        print(f"Error: Failed to start OSINT server: {exc}", file=sys.stderr)
        return 1

    url = f"http://127.0.0.1:{ctx.port}/"
    print(f"OSINT running at {url}")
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

    if not args.no_browser and can_open_browser():
        def _open() -> None:
            time.sleep(0.4)
            try:
                webbrowser.open(url)
            except Exception:
                pass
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
