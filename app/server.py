"""HTTP + SSE server for OSINT (Python stdlib only).

Binds strictly to 127.0.0.1 and protects mutating endpoints with a per-session CSRF token
plus Host/Origin validation so arbitrary websites cannot drive local tools.
"""

from __future__ import annotations

from contextlib import contextmanager
import gzip
import hashlib
import json
import logging
import mimetypes
import queue
import re
import secrets
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .aggregator import SearchAggregator
from .cases import CaseStore
from .geophoto import GeoPhotoManager
from .installer import ToolManager
from .model_runtime import ModelRuntimeManager
from .offline_geo import close_geonames_cache
from .platform_utils import is_within, load_json_safe, write_private_json
from .probability import extract_entities_from_text
from .reporting import ReportTemplateStore
from .runner import RunManager
from .scheduler import SchedulerManager
from .secrets_store import KeyStore, VaultError, VaultLockedError
from .security import SecurityPolicyError, SecurityPolicyStore
from .server_routes_cases import (
    dispatch_cases_delete,
    dispatch_cases_get,
    dispatch_cases_patch,
    dispatch_cases_post,
)
from .server_routes_core import (
    MAX_UPLOAD_BYTES,
    dispatch_core_delete,
    dispatch_core_get,
    dispatch_core_post,
)
from .server_routes_media import (
    dispatch_media_delete,
    dispatch_media_get,
    dispatch_media_post,
)
from .storage import SQLiteStore
from .telegram_osint import TelegramManager
from .video_osint import VideoOsintManager
from .workflows import WorkflowEngine

logger = logging.getLogger(__name__)
STATIC_DIR = Path(__file__).resolve().parent.parent / "web"
__all__ = ["ALLOWED_BIND_HOSTS", "AppContext", "MAX_UPLOAD_BYTES", "OSINTRequestHandler", "QuietThreadingHTTPServer", "SettingsStore", "create_server", "make_handler"]
# 0.0.0.0 is opt-in for container port forwarding to host 127.0.0.1.
ALLOWED_BIND_HOSTS: tuple[str, ...] = ("127.0.0.1", "0.0.0.0")  # nosec B104
_BENIGN_DISCONNECT_ERRORS = (ConnectionAbortedError, ConnectionResetError, BrokenPipeError, TimeoutError)
_COMPRESSIBLE_CT_PREFIXES = ("text/", "application/json", "application/javascript", "image/svg+xml")
_STATIC_CACHE_LOCK = threading.Lock()
_STATIC_CACHE: dict[Path, tuple[int, int, bytes, bytes | None, str, str]] = {}
_INDEX_CACHE: tuple[int, int, str] | None = None


def _is_benign_disconnect(exc: BaseException | None) -> bool:
    if isinstance(exc, _BENIGN_DISCONNECT_ERRORS):
        return True
    return isinstance(exc, OSError) and getattr(exc, "winerror", None) in (10053, 10054)


class QuietThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer that suppresses tracebacks from browser-aborted keep-alive sockets."""

    # On Windows, SO_REUSEADDR lets a second server silently share 127.0.0.1:port with a stale process.
    allow_reuse_address = sys.platform != "win32"

    def handle_error(self, request: Any, client_address: Any) -> None:
        if _is_benign_disconnect(sys.exc_info()[1]):
            return
        super().handle_error(request, client_address)


class SettingsStore:
    DEFAULTS = {
        "auto_install_on_startup": True,
        "install_concurrency": 2,
    }

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._data = dict(self.DEFAULTS)
        raw = load_json_safe(path, {})
        if isinstance(raw, dict):
            self._data.update(raw)

    def get(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._data)

    def reset(self) -> dict[str, Any]:
        with self._lock:
            self._data = dict(self.DEFAULTS)
            write_private_json(self.path, self._data)
            return dict(self._data)

    def update(self, patch: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if "auto_install_on_startup" in patch:
                self._data["auto_install_on_startup"] = bool(patch["auto_install_on_startup"])
            if "install_concurrency" in patch:
                try:
                    self._data["install_concurrency"] = max(1, min(8, int(patch["install_concurrency"])))
                except (TypeError, ValueError):
                    pass
            write_private_json(self.path, self._data)
            return dict(self._data)


class AppContext:
    def __init__(self, data_dir: Path, port: int, *, auto_install_allowed: bool = False) -> None:
        self.data_dir = data_dir
        self.uploads_dir = data_dir / "uploads"
        self.uploads_dir.mkdir(parents=True, exist_ok=True)
        self.port = port
        self.csrf_token = secrets.token_urlsafe(24)
        self._reset_lock = threading.RLock()
        self._op_lock = threading.Lock()
        self._active_starts = 0
        self._reset_in_progress = False
        self._auto_install_allowed = bool(auto_install_allowed)
        self._auto_install_triggered = False
        self.settings = SettingsStore(data_dir / "settings.json")
        self.security = SecurityPolicyStore(data_dir / "security.json")
        self.keys = KeyStore(data_dir / "api_keys.json")
        self.installer = ToolManager(data_dir, key_store=self.keys, security=self.security)
        self.installer.set_concurrency(self.settings.get().get("install_concurrency", 2))
        self.model_runtime = ModelRuntimeManager(data_dir / "model_runtime.json")
        self.storage = SQLiteStore(data_dir / "osint.db")
        self.cases = CaseStore(data_dir / "cases.json", installer=self.installer, key_store=self.keys, storage=self.storage)
        self.report_templates = ReportTemplateStore(data_dir / "report_templates.json")
        self.runner = RunManager(data_dir, self.installer, key_store=self.keys, security=self.security, on_complete=self._on_run_complete, storage=self.storage)
        self.telegram = TelegramManager(
            data_dir,
            key_store=self.keys,
            security=self.security,
            on_complete=self._on_telegram_complete,
            storage=self.storage,
        )
        self.aggregator = SearchAggregator(
            data_dir,
            self.installer,
            self.runner.resolve_upload,
            key_store=self.keys,
            security=self.security,
            telegram=self.telegram,
            model_runtime=self.model_runtime,
            on_complete=self._on_search_complete,
            storage=self.storage,
        )
        self.workflows = WorkflowEngine(
            data_dir,
            self.installer,
            self.runner.resolve_upload,
            key_store=self.keys,
            security=self.security,
            on_complete=self._on_workflow_complete,
            storage=self.storage,
        )
        self.scheduler = SchedulerManager(
            data_dir,
            aggregator=self.aggregator,
            workflows=self.workflows,
            runner=self.runner,
            cases=self.cases,
            security=self.security,
        )
        self.keys.set_on_change(self._on_vault_changed)
        self.geophoto = GeoPhotoManager(
            data_dir,
            self.installer,
            self.runner.resolve_upload,
            key_store=self.keys,
            security=self.security,
            model_runtime=self.model_runtime,
            on_complete=self._on_geophoto_complete,
            storage=self.storage,
        )
        self.video = VideoOsintManager(
            data_dir,
            self.installer,
            self.runner.resolve_upload,
            geophoto=self.geophoto,
            security=self.security,
            on_complete=self._on_video_complete,
            storage=self.storage,
        )

    def _on_vault_changed(self, vault_status: dict[str, Any]) -> None:
        self.scheduler._broadcast({"type": "vault_updated", "vault": vault_status})

    def _on_video_complete(self, job: dict[str, Any]) -> None:
        cid = str(job.get("case_id") or "")
        if not cid:
            return
        ents = job.get("entities") or []
        if ents:
            findings = [
                {"value": e["value"], "kind": f"Speech {e['type'].upper()}", "meta": str(job.get("label") or ""), "sources": ["faster-whisper"]}
                for e in ents[:100]
                if e.get("value")
            ]
            if findings:
                self.cases.ingest_findings(cid, findings, "video", job["id"])
        self.scheduler._broadcast({"type": "case_updated", "case_id": cid})

    def _on_telegram_complete(self, run: dict[str, Any]) -> None:
        cid = str(run.get("case_id") or "")
        if not cid:
            return
        items = run.get("results") or []
        if items:
            self.cases.ingest_findings(cid, items[:250], "telegram", run["id"])
        self.scheduler._broadcast({"type": "case_updated", "case_id": cid})

    def _on_geophoto_complete(self, job: dict[str, Any]) -> None:
        cid = str(job.get("case_id") or "")
        if not cid:
            return
        findings: list[dict[str, Any]] = []
        for it in job.get("items") or []:
            exif_loc = it.get("exif_location")
            if exif_loc:
                findings.append({
                    "value": exif_loc.get("address") or f"{exif_loc['lat']:.5f}, {exif_loc['lon']:.5f}",
                    "kind": "EXIF GPS",
                    "meta": f"{it.get('filename', '')} · {exif_loc['lat']:.5f}, {exif_loc['lon']:.5f}",
                    "confidence": 1.0,
                    "ai_scored": False,
                    "links": exif_loc.get("links"),
                    "sources": ["Image Locator", "ExifTool"],
                })
            for p in (it.get("predictions") or [])[:3]:
                findings.append({
                    "value": p.get("address") or f"{p['lat']:.5f}, {p['lon']:.5f}",
                    "kind": f"AI {p['probability_pct']}%",
                    "meta": f"{it.get('filename', '')} · {p.get('source', 'GeoCLIP (MIT)')} · {p['lat']:.5f}, {p['lon']:.5f}",
                    "confidence": float(p["confidence"]),
                    "ai_scored": True,
                    "links": p.get("links"),
                    "sources": [p.get("source", "GeoCLIP (MIT)")],
                })
        if findings:
            self.cases.ingest_findings(cid, findings[:250], "geophoto", job["id"])
        self.scheduler._broadcast({"type": "case_updated", "case_id": cid})

    def _ingest_run_findings(self, cid: str, run: dict[str, Any]) -> None:
        logs = run.get("logs") or []
        tool_id = str(run.get("tool_id") or "").lower()
        tool_name = run.get("tool_name") or run.get("tool_id") or "Tool"
        extracted_findings: list[dict[str, Any]] = []
        ig_owner = ""
        if tool_id == "instaloader":
            raw_u = str((run.get("params") or {}).get("username") or "").strip().lstrip("@")
            ig_owner = raw_u
        for ln in logs[:400]:
            s = str(ln or "").strip()
            if not s or s.startswith(("$ ", "[info]", "[debug]", "[-]")):
                continue
            if tool_id == "instaloader":
                m_prof = re.match(r"^\[\+\]\s*Profile:\s*(https?://\S+)", s, re.I)
                if m_prof:
                    u = m_prof.group(1).rstrip(".,;:!?)\"'")
                    m_handle = re.search(r"instagram\.com/([^/?#]+)", u, re.I)
                    if m_handle:
                        ig_owner = m_handle.group(1)
                    extracted_findings.append({"value": u[:300], "kind": "instagram.com", "meta": f"instagram:@{ig_owner}" if ig_owner else tool_name, "sources": [tool_name], "ai_scored": False})
                    continue
                m_ig = re.match(r"^\[\+\]\s*(Bio Link|Bio Email|Bio Mention|Post Location)\s*\(([^)]+)\):\s*(.+)$", s, re.I)
                if m_ig:
                    kind_lbl = m_ig.group(1)
                    owner_meta = m_ig.group(2).strip()
                    val = m_ig.group(3).strip()
                    entry: dict[str, Any] = {"value": val[:300], "kind": kind_lbl, "meta": owner_meta, "sources": [tool_name], "ai_scored": False}
                    if kind_lbl.lower() == "post location":
                        m_coord = re.search(r"\((-?\d+(?:\.\d+)?),\s*(-?\d+(?:\.\d+)?)\)", val)
                        if m_coord:
                            lat, lon = float(m_coord.group(1)), float(m_coord.group(2))
                            if -90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0:
                                entry["links"] = {
                                    "openstreetmap": f"https://www.openstreetmap.org/?mlat={lat:.5f}&mlon={lon:.5f}#map=15/{lat:.5f}/{lon:.5f}",
                                    "google_maps": f"https://www.google.com/maps?q={lat:.5f},{lon:.5f}",
                                    "bing_maps": f"https://www.bing.com/maps?cp={lat:.5f}~{lon:.5f}&lvl=15",
                                }
                    extracted_findings.append(entry)
                    continue
                m_ext = re.match(r"^External URL:\s*(https?://\S+)", s, re.I)
                if m_ext:
                    extracted_findings.append({"value": m_ext.group(1).rstrip(".,;:!?)\"'")[:300], "kind": "Bio Link", "meta": f"instagram:@{ig_owner}" if ig_owner else tool_name, "sources": [tool_name], "ai_scored": False})
                    continue
                continue
            if s.startswith(("http://", "https://")):
                extracted_findings.append({"value": s[:300], "kind": "URL", "meta": tool_name, "sources": [tool_name]})
            elif s.startswith("[+]"):
                extracted_findings.append({"value": s[3:].strip()[:300], "kind": "Hit", "meta": tool_name, "sources": [tool_name]})
            else:
                for ent in extract_entities_from_text(s):
                    if ent["type"] in ("email", "ip", "phone"):
                        extracted_findings.append({"value": ent["value"], "kind": ent["type"].upper(), "meta": tool_name, "sources": [tool_name]})
        if extracted_findings:
            self.cases.ingest_findings(cid, extracted_findings[:250], "run", run["id"])

    def _on_run_complete(self, run: dict[str, Any]) -> None:
        cid = str(run.get("case_id") or "")
        if not cid:
            return
        self.cases.attach(cid, run_id=run["id"])
        self._ingest_run_findings(cid, run)
        self.scheduler._broadcast({"type": "case_updated", "case_id": cid})

    def _on_search_complete(self, session: dict[str, Any]) -> None:
        cid = str(session.get("case_id") or "")
        if not cid:
            return
        self.cases.attach(cid, search_id=session["id"])
        results = session.get("results") or []
        if results:
            self.cases.ingest_findings(cid, results[:500], "search", session["id"])
        self.scheduler._broadcast({"type": "case_updated", "case_id": cid})

    def _on_workflow_complete(self, wr: dict[str, Any]) -> None:
        cid = str(wr.get("case_id") or "")
        if not cid:
            return
        self.cases.attach(cid, workflow_run_id=wr["id"])
        findings = wr.get("findings") or []
        if findings:
            self.cases.ingest_findings(cid, findings[:500], "workflow", wr["id"])
        self.scheduler._broadcast({"type": "case_updated", "case_id": cid})

    def maybe_auto_install_core(self) -> list[str]:
        """Queue missing core tools once after Lawful Use is accepted, when auto-install is enabled."""
        if not self._auto_install_allowed:
            return []
        if not self.settings.get().get("auto_install_on_startup", True):
            return []
        if not self.security.is_lawful_use_accepted():
            return []
        with self._op_lock:
            if self._reset_in_progress or self._auto_install_triggered:
                return []
            self._auto_install_triggered = True
            self._active_starts += 1
        try:
            return self.installer.queue_missing_core()
        finally:
            with self._op_lock:
                self._active_starts -= 1

    @contextmanager
    def guard_start(self):
        """Serialize job/install start endpoints against concurrent clear_data()/factory_reset()."""
        with self._op_lock:
            if self._reset_in_progress:
                raise RuntimeError("A clear or factory reset operation is currently in progress. Retry shortly.")
            self._active_starts += 1
        try:
            yield
        finally:
            with self._op_lock:
                self._active_starts -= 1

    def _has_active_work(self) -> bool:
        return (
            self.runner.has_active_runs()
            or self.aggregator.has_active_searches()
            or self.workflows.has_active_runs()
            or self.geophoto.has_active_jobs()
            or self.video.has_active_jobs()
        )

    def _clear_data_unlocked(self, scope: str = "all") -> dict[str, Any]:
        if self._has_active_work():
            raise RuntimeError("Stop running jobs, searches, workflows, Geo-Photo, and Video jobs before clearing data.")
        result: dict[str, Any] = {}
        if scope in ("all", "runs"):
            result.update(self.runner.clear_all_runs())
            result["install_logs_cleared"] = self.installer.clear_logs()
        if scope in ("all", "searches"):
            result["searches_cleared"] = self.aggregator.clear_all_searches()
        if scope in ("all", "workflows"):
            result["workflow_runs_cleared"] = self.workflows.clear_runs()
        if scope in ("all", "geophoto"):
            result["geophoto_jobs_cleared"] = self.geophoto.clear_all()
            result["video_jobs_cleared"] = self.video.clear_all()
        if scope in ("all", "telegram"):
            result["telegram_runs_cleared"] = self.telegram.clear_all()
        if scope == "cases":
            result["cases_cleared"] = self.cases.clear_all()
        if scope == "schedules":
            result["schedules_cleared"] = self.scheduler.clear_all()
        return result

    def clear_data(self, scope: str = "all") -> dict[str, Any]:
        if not self._reset_lock.acquire(blocking=False):
            raise RuntimeError("Another clear or factory reset operation is already in progress.")
        try:
            with self._op_lock:
                if self._active_starts > 0:
                    raise RuntimeError("Wait for in-flight job/install start requests to finish before clearing data.")
                self._reset_in_progress = True
            try:
                result = self._clear_data_unlocked(scope)
            finally:
                with self._op_lock:
                    self._reset_in_progress = False
        finally:
            self._reset_lock.release()
        if scope == "cases":
            self.scheduler._broadcast({"type": "case_updated", "case_id": ""})
        elif scope == "schedules":
            self.scheduler._broadcast({"type": "notifications_updated"})
        return result

    def factory_reset(self, *, remove_tools: bool = False) -> dict[str, Any]:
        if not self._reset_lock.acquire(blocking=False):
            raise RuntimeError("Another clear or factory reset operation is already in progress.")
        try:
            with self._op_lock:
                if self._active_starts > 0:
                    raise RuntimeError("Wait for in-flight job/install start requests to finish before resetting.")
                self._reset_in_progress = True
            try:
                if self._has_active_work():
                    raise RuntimeError("Stop running jobs, searches, workflows, Geo-Photo, and Video jobs before resetting.")
                if remove_tools and (self.installer.has_active_installs() or self.geophoto.has_active_installs()):
                    raise RuntimeError("Wait for active tool/model installs to finish before resetting with tool removal.")
                summary = self._clear_data_unlocked("all")
                summary["cases_cleared"] = self.cases.clear_all()
                summary["workflows_cleared"] = self.workflows.clear_custom()
                summary["schedules_cleared"] = self.scheduler.clear_all()
                summary["report_templates_cleared"] = self.report_templates.clear_custom()
                summary["keys_cleared"] = self.keys.clear_all()
                summary["settings"] = self.settings.reset()
                summary["security"] = self.security.reset()
                with self._op_lock:
                    self._auto_install_triggered = False
                self.geophoto.vlm.reset()
                self.model_runtime.reset_config()
                self.telegram.config.reset()
                self.installer.set_concurrency(summary["settings"].get("install_concurrency", 2))
                try:
                    if remove_tools:
                        close_geonames_cache()
                        self.geophoto.clear_install_state()
                        summary["tools_removed"] = self.installer.reset_all_tools()
                        self.model_runtime.invalidate_probe_cache()
                    else:
                        summary["tools_removed"] = 0
                finally:
                    self.storage.vacuum()
            finally:
                with self._op_lock:
                    self._reset_in_progress = False
        finally:
            self._reset_lock.release()
        self.scheduler._broadcast({"type": "security_updated", "security": summary["security"]})
        self.scheduler._broadcast({"type": "notifications_updated"})
        self.scheduler._broadcast({"type": "case_updated", "case_id": ""})
        self.geophoto._broadcast({"type": "geophoto_caps_updated"})
        return summary

    def shutdown(self) -> None:
        self.video.shutdown()
        self.geophoto.shutdown()
        self.model_runtime.shutdown()
        self.scheduler.shutdown()
        self.workflows.shutdown()
        self.aggregator.shutdown()
        self.runner.shutdown()
        self.installer.shutdown()
        self.keys.shutdown()
        self.storage.close()


class OSINTRequestHandler(BaseHTTPRequestHandler):
    """HTTP/1.1 + SSE request handler delegating API endpoints to cohesive route modules."""

    protocol_version = "HTTP/1.1"
    timeout = 60
    ctx: AppContext
    _body_consumed: bool

    def handle(self) -> None:
        try:
            super().handle()
        except BaseException as exc:
            if _is_benign_disconnect(exc):
                return
            raise

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        pass

    def _safe_write(self, data: bytes) -> bool:
        try:
            self.wfile.write(data)
            return True
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            return False

    def _write_security_headers(self, hdrs: dict[str, str]) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        if "Referrer-Policy" not in hdrs:
            self.send_header("Referrer-Policy", "no-referrer")
        if "X-Frame-Options" not in hdrs:
            self.send_header("X-Frame-Options", "SAMEORIGIN")
        if "Cross-Origin-Resource-Policy" not in hdrs:
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        if "Permissions-Policy" not in hdrs:
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
        for k, v in hdrs.items():
            self.send_header(k, v)

    def _send_bytes(
        self,
        body: bytes,
        content_type: str,
        status: int = 200,
        extra_headers: dict[str, str] | None = None,
        *,
        precompressed_gzip: bytes | None = None,
    ) -> None:
        try:
            hdrs = extra_headers or {}
            send_body = body
            use_gzip = False
            if (
                len(body) >= 1024
                and not any(k.lower() == "content-encoding" for k in hdrs)
                and content_type.startswith(_COMPRESSIBLE_CT_PREFIXES)
                and "gzip" in (self.headers.get("Accept-Encoding") or "").lower()
            ):
                send_body = precompressed_gzip if precompressed_gzip is not None else gzip.compress(body, compresslevel=5)
                use_gzip = True
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            if use_gzip:
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Vary", "Accept-Encoding")
            self.send_header("Content-Length", str(len(send_body)))
            self._write_security_headers(hdrs)
            self.end_headers()
            self._safe_write(send_body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass

    def _send_file(
        self,
        path: Path,
        content_type: str,
        status: int = 200,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        try:
            hdrs = extra_headers or {}
            file_size = path.stat().st_size
            with open(path, "rb") as fh:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(file_size))
                self._write_security_headers(hdrs)
                self.end_headers()
                sent = 0
                while sent < file_size:
                    chunk = fh.read(min(131_072, file_size - sent))
                    if not chunk:
                        break
                    if not self._safe_write(chunk):
                        return
                    sent += len(chunk)
                if sent < file_size:
                    self.close_connection = True
        except FileNotFoundError:
            self._send_error_json("Not found.", status=404)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            self.close_connection = True

    def _send_json(self, payload: Any, status: int = 200) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self._send_bytes(body, "application/json; charset=utf-8", status=status, extra_headers={"Cache-Control": "no-store"})

    def _send_error_json(self, message: str, status: int = 400, extra: dict[str, Any] | None = None) -> None:
        if self.command in ("POST", "PUT", "PATCH") and not getattr(self, "_body_consumed", False):
            try:
                pending = int(self.headers.get("Content-Length") or 0)
                if 0 < pending <= 1_048_576:
                    self.rfile.read(pending)
            except (ValueError, OSError) as exc:
                logger.debug("Failed to drain unread request body before error response: %s", exc)
            self._body_consumed = True
        payload: dict[str, Any] = {"error": message}
        if extra:
            payload.update(extra)
        body = json.dumps(payload).encode("utf-8")
        self._send_bytes(
            body,
            "application/json; charset=utf-8",
            status=status,
            extra_headers={"Cache-Control": "no-store", "Connection": "close"},
        )
        self.close_connection = True

    def _read_json(self) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return {}
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header.") from exc
        if length < 0 or length > 2_000_000:
            raise ValueError("Payload too large.")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        self._body_consumed = True
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Invalid JSON request body.") from exc
        if not isinstance(data, dict):
            raise ValueError("Expected JSON object.")
        return data

    def _check_host(self) -> bool:
        raw_host = (self.headers.get("Host") or "").strip().lower()
        if ":" in raw_host:
            host, port_s = raw_host.rsplit(":", 1)
            if not port_s.isdigit() or int(port_s) != self.ctx.port:
                self._send_error_json("Forbidden host header.", status=403)
                return False
        else:
            host = raw_host
        if host not in ("127.0.0.1", "localhost"):
            self._send_error_json("Forbidden host header.", status=403)
            return False
        return True

    def _check_fetch_site(self, path: str) -> bool:
        if path.startswith("/api/"):
            sec_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
            if sec_site == "cross-site":
                self._send_error_json("Forbidden cross-site API request.", status=403)
                return False
        return True

    def _check_origin(self) -> bool:
        origin = self.headers.get("Origin")
        if origin:
            try:
                parsed = urllib.parse.urlparse(origin)
                origin_port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
            except ValueError:
                self._send_error_json("Forbidden cross-origin request.", status=403)
                return False
            if (
                parsed.scheme not in ("http", "https")
                or (parsed.hostname or "").lower() not in ("127.0.0.1", "localhost")
                or origin_port != self.ctx.port
            ):
                self._send_error_json("Forbidden cross-origin request.", status=403)
                return False
        return True

    def _check_origin_and_csrf(self, path: str = "") -> bool:
        if not self._check_host() or not self._check_origin() or not self._check_fetch_site(path):
            return False
        token = self.headers.get("X-CSRF-Token") or ""
        if not secrets.compare_digest(token, self.ctx.csrf_token):
            self._send_error_json("Invalid or missing CSRF token. Refresh the page.", status=403)
            return False
        return True

    def _serve_static(self, rel_path: str) -> None:
        global _INDEX_CACHE
        safe_rel = rel_path.lstrip("/") or "index.html"
        if safe_rel == "index.html":
            index_file = STATIC_DIR / "index.html"
            st = index_file.stat()
            with _STATIC_CACHE_LOCK:
                if _INDEX_CACHE and _INDEX_CACHE[0] == st.st_mtime_ns and _INDEX_CACHE[1] == st.st_size:
                    html_tpl = _INDEX_CACHE[2]
                else:
                    html_tpl = index_file.read_text(encoding="utf-8")
                    _INDEX_CACHE = (st.st_mtime_ns, st.st_size, html_tpl)
            html = html_tpl.replace("__CSRF_TOKEN__", self.ctx.csrf_token)
            self._send_bytes(
                html.encode("utf-8"),
                "text/html; charset=utf-8",
                extra_headers={
                    "Cache-Control": "no-store",
                    "X-Frame-Options": "SAMEORIGIN",
                    "Content-Security-Policy": (
                        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                        "img-src 'self' data: blob: https://tile.openstreetmap.org https://server.arcgisonline.com https://tile.opentopomap.org; "
                        "connect-src 'self'; font-src 'self' data:; frame-src 'self' http://127.0.0.1:*; "
                        "object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
                    ),
                },
            )
            return
        target = (STATIC_DIR / safe_rel).resolve()
        if not is_within(target, STATIC_DIR) or not target.is_file():
            self._send_error_json("Not found.", status=404)
            return
        st = target.stat()
        with _STATIC_CACHE_LOCK:
            cached = _STATIC_CACHE.get(target)
        if cached and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
            data, gz_data, etag, ctype = cached[2], cached[3], cached[4], cached[5]
        else:
            data = target.read_bytes()
            etag = f'"{hashlib.sha256(data).hexdigest()[:16]}"'
            ctype_opt, _ = mimetypes.guess_type(str(target))
            if target.suffix == ".js":
                ctype = "application/javascript; charset=utf-8"
            elif target.suffix == ".css":
                ctype = "text/css; charset=utf-8"
            else:
                ctype = ctype_opt or "application/octet-stream"
            gz_data = gzip.compress(data, compresslevel=5) if (len(data) >= 1024 and ctype.startswith(_COMPRESSIBLE_CT_PREFIXES)) else None
            with _STATIC_CACHE_LOCK:
                _STATIC_CACHE[target] = (st.st_mtime_ns, st.st_size, data, gz_data, etag, ctype)
        if self.headers.get("If-None-Match") == etag:
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            return
        self._send_bytes(
            data,
            ctype,
            extra_headers={"Cache-Control": "no-cache", "ETag": etag},
            precompressed_gzip=gz_data,
        )

    def _handle_sse(self) -> None:
        if not self._check_host() or not self._check_origin() or not self._check_fetch_site("/api/events"):
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()

        # Single shared blocking queue across all managers = 0% idle CPU.
        ctx = self.ctx
        shared_q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=2000)
        managers = (
            ctx.installer,
            ctx.runner,
            ctx.aggregator,
            ctx.workflows,
            ctx.scheduler,
            ctx.geophoto,
            ctx.video,
            ctx.model_runtime,
            ctx.telegram,
        )
        for mgr in managers:
            mgr.subscribe(shared_q)
        try:
            hello = json.dumps({"type": "hello", "statuses": ctx.installer.get_all_statuses()})
            if not self._safe_write(f"data: {hello}\n\n".encode()):
                return
            self.wfile.flush()
            while True:
                try:
                    event = shared_q.get(timeout=15.0)
                    chunks = [f"data: {json.dumps(event, separators=(',', ':'))}\n\n".encode()]
                    # Drain queued events in a single batched write.
                    for _ in range(128):
                        try:
                            nxt = shared_q.get_nowait()
                            chunks.append(f"data: {json.dumps(nxt, separators=(',', ':'))}\n\n".encode())
                        except queue.Empty:
                            break
                    if not self._safe_write(b"".join(chunks)):
                        return
                    self.wfile.flush()
                except queue.Empty:
                    if not self._safe_write(b": keepalive\n\n"):
                        break
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass
        finally:
            for mgr in managers:
                mgr.unsubscribe(shared_q)

    def _send_policy_error(self, exc: SecurityPolicyError) -> None:
        self._send_error_json(str(exc), status=exc.status, extra={"policy_blocked": True, "policy_code": exc.code, **exc.details})

    def do_GET(self) -> None:  # noqa: N802
        if not self._check_host():
            return
        try:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if not self._check_fetch_site(path):
                return
            for dispatcher in (dispatch_core_get, dispatch_cases_get, dispatch_media_get):
                if dispatcher(self, self.ctx, path, parsed):
                    return
            if path.startswith("/api/"):
                self._send_error_json("API endpoint not found.", 404)
                return
            self._serve_static(path)
        except SecurityPolicyError as exc:
            self._send_policy_error(exc)
        except VaultLockedError as exc:
            self._send_error_json(str(exc), status=exc.status, extra={"vault_locked": True, "vault_code": exc.code})
        except VaultError as exc:
            self._send_error_json(str(exc), status=exc.status, extra={"vault_code": exc.code, **exc.extra})
        except ValueError as exc:
            self._send_error_json(str(exc), status=400)
        except Exception:
            logger.exception("Unhandled error on %s %s", self.command, self.path)
            self._send_error_json("Internal server error.", status=500)

    def do_POST(self) -> None:  # noqa: N802
        self._body_consumed = False
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if not self._check_origin_and_csrf(path):
            return
        try:
            for dispatcher in (dispatch_core_post, dispatch_cases_post, dispatch_media_post):
                if dispatcher(self, self.ctx, path, parsed):
                    return
            self._send_error_json("API endpoint not found.", 404)
        except SecurityPolicyError as exc:
            self._send_policy_error(exc)
        except VaultLockedError as exc:
            self._send_error_json(str(exc), status=exc.status, extra={"vault_locked": True, "vault_code": exc.code})
        except VaultError as exc:
            self._send_error_json(str(exc), status=exc.status, extra={"vault_code": exc.code, **exc.extra})
        except RuntimeError as exc:
            self._send_error_json(str(exc), status=409)
        except ValueError as exc:
            self._send_error_json(str(exc), status=400)
        except Exception:
            logger.exception("Unhandled error on %s %s", self.command, self.path)
            self._send_error_json("Internal server error.", status=500)

    def do_PATCH(self) -> None:  # noqa: N802
        self._body_consumed = False
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if not self._check_origin_and_csrf(path):
            return
        try:
            body = self._read_json()
            if dispatch_cases_patch(self, self.ctx, path, body):
                return
            self._send_error_json("API endpoint not found.", 404)
        except SecurityPolicyError as exc:
            self._send_policy_error(exc)
        except VaultLockedError as exc:
            self._send_error_json(str(exc), status=exc.status, extra={"vault_locked": True, "vault_code": exc.code})
        except VaultError as exc:
            self._send_error_json(str(exc), status=exc.status, extra={"vault_code": exc.code, **exc.extra})
        except RuntimeError as exc:
            self._send_error_json(str(exc), status=409)
        except ValueError as exc:
            self._send_error_json(str(exc), status=400)
        except Exception:
            logger.exception("Unhandled error on %s %s", self.command, self.path)
            self._send_error_json("Internal server error.", status=500)

    def do_DELETE(self) -> None:  # noqa: N802
        try:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if not self._check_origin_and_csrf(path):
                return
            for dispatcher in (dispatch_cases_delete, dispatch_media_delete, dispatch_core_delete):
                if dispatcher(self, self.ctx, path):
                    return
            self._send_error_json("Not found.", 404)
        except SecurityPolicyError as exc:
            self._send_policy_error(exc)
        except VaultLockedError as exc:
            self._send_error_json(str(exc), status=exc.status, extra={"vault_locked": True, "vault_code": exc.code})
        except VaultError as exc:
            self._send_error_json(str(exc), status=exc.status, extra={"vault_code": exc.code, **exc.extra})
        except RuntimeError as exc:
            self._send_error_json(str(exc), status=409)
        except ValueError as exc:
            self._send_error_json(str(exc), status=400)
        except Exception:
            logger.exception("Unhandled error on %s %s", self.command, self.path)
            self._send_error_json("Internal server error.", status=500)


def make_handler(ctx: AppContext) -> type[OSINTRequestHandler]:
    class BoundHandler(OSINTRequestHandler):
        pass

    BoundHandler.ctx = ctx
    return BoundHandler


def create_server(
    data_dir: Path,
    port: int = 8787,
    *,
    auto_install_allowed: bool = False,
    host: str = "127.0.0.1",
) -> tuple[QuietThreadingHTTPServer, AppContext]:
    if host not in ALLOWED_BIND_HOSTS:
        raise ValueError(f"Unsupported bind host: {host!r}. Allowed: {', '.join(ALLOWED_BIND_HOSTS)}.")
    chosen_port = port
    candidates = (port, 8788, 8789, 8790, 0) if host == "127.0.0.1" else (port,)
    server: QuietThreadingHTTPServer | None = None
    for cand in candidates:
        try:
            server = QuietThreadingHTTPServer((host, cand), BaseHTTPRequestHandler)
            break
        except OSError:
            continue
    if server is None:
        raise RuntimeError(f"Unable to bind server on {host}:{chosen_port}.")
    server.daemon_threads = True
    chosen_port = server.server_address[1]
    try:
        ctx = AppContext(data_dir, chosen_port, auto_install_allowed=auto_install_allowed)
    except Exception:
        server.server_close()
        raise
    server.RequestHandlerClass = make_handler(ctx)
    return server, ctx
