"""Subprocess execution runner, live SSE streaming, run history, and SpiderFoot service host."""

from __future__ import annotations

import logging
import queue
import re
import socket
import sqlite3
import subprocess
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from .builtin_recon import run_builtin_lookup
from .geolocate import run_geoclip_predict, run_image_locator
from .installer import ToolManager
from .platform_utils import (
    build_sanitized_env,
    is_within,
    load_json_safe,
    popen_kwargs,
    remove_tree_robust,
    terminate_process_tree,
    write_private_json,
)
from .registry import ToolSpec, build_command, get_tool

logger = logging.getLogger(__name__)
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
UPLOAD_ID_RE = re.compile(r"^[a-f0-9]{32}$")
UPLOAD_SUFFIX_RE = re.compile(r"^(?:\.[A-Za-z0-9]{1,15})?$")
DEFAULT_RUN_TIMEOUT_S = 600
_SPIDERFOOT_PORT_ERR_TOKENS = (
    "address already in use",
    "only one usage of each socket address",
    "errno 48",
    "errno 98",
    "errno 10048",
    "could not bind",
    "cannot assign requested address",
)


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _find_free_port(preferred: int = 5001, *, exclude: set[int] | None = None) -> int:
    blocked = exclude or set()
    candidates = [p for p in (preferred, 5002, 5003, 5008) if p not in blocked]
    for port in candidates:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return int(s.getsockname()[1])
            except OSError:
                continue
    for _ in range(5):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", 0))
                port = int(s.getsockname()[1])
                if port not in blocked:
                    return port
            except OSError:
                continue
    raise RuntimeError("Could not find a free local port for SpiderFoot UI.")


def _redact_secrets(line: str, key_store: Any = None, extra_secrets: tuple[str, ...] = ()) -> str:
    out = key_store.redact(line) if key_store is not None else line
    for sec in sorted({s for s in extra_secrets if s and len(s) >= 6}, key=len, reverse=True):
        if sec in out:
            out = out.replace(sec, "[REDACTED_KEY]")
    return out


def _isolated_env(env_keys: dict[str, str], extra: dict[str, str] | None = None) -> dict[str, str]:
    return build_sanitized_env(extra=extra, inject_keys=env_keys, allow_network=True)


class RunManager:
    def __init__(self, data_dir: Path, installer: ToolManager, key_store: Any = None, security: Any = None, on_complete: Any = None, storage: Any = None) -> None:
        self.data_dir = data_dir
        self.uploads_dir = data_dir / "uploads"
        self.outputs_dir = data_dir / "outputs"
        self.temp_dir = data_dir / "tmp"
        self.history_file = data_dir / "history.json"
        self.uploads_index_file = data_dir / "uploads_index.json"
        self.installer = installer
        self.key_store = key_store
        self.security = security
        self.on_complete = on_complete
        self.storage = storage
        self.uploads_dir.mkdir(parents=True, exist_ok=True)
        self.outputs_dir.mkdir(parents=True, exist_ok=True)
        self.temp_dir.mkdir(parents=True, exist_ok=True)

        self._lock = threading.Lock()
        self._runs: dict[str, dict[str, Any]] = {}
        self._run_logs: dict[str, list[str]] = {}
        self._procs: dict[str, subprocess.Popen[str]] = {}
        self._subscribers: list[queue.Queue[dict[str, Any]]] = []
        self._uploads: dict[str, dict[str, str]] = {}
        self._service_proc: subprocess.Popen[str] | None = None
        self._service_starting = False
        self._service_stop_seq = 0
        self._service_info: dict[str, Any] = {"running": False, "url": "", "port": 0, "tool_id": "spiderfoot", "logs": []}
        self._load_uploads()
        self._load_history()

    @staticmethod
    def _run_fts_text(item: dict[str, Any]) -> tuple[str, str]:
        title = f"{item.get('tool_name', '')} {item.get('tool_id', '')}".strip()
        body = f"{item.get('command', '')} {item.get('params', {})} {item.get('status', '')}"
        return title, body

    def _persist_run(self, item: dict[str, Any]) -> None:
        if self.storage is not None:
            title, body = self._run_fts_text(item)
            self.storage.put("runs", item["id"], item, sort_key=str(item.get("started_at") or ""), title=title, body=body)
        else:
            self._save_history()

    def _load_history(self) -> None:
        if self.storage is not None:
            self.storage.migrate_json_if_needed(
                "runs",
                self.history_file,
                id_fn=lambda x: str(x.get("id") or ""),
                sort_fn=lambda x: str(x.get("started_at") or ""),
                text_fn=self._run_fts_text,
            )
            items = self.storage.list("runs", limit=500)
        else:
            items = load_json_safe(self.history_file, [])
        if isinstance(items, list):
            for item in items[-500:]:
                if isinstance(item, dict) and item.get("id"):
                    if item.get("status") == "running":
                        item["status"] = "interrupted"
                    self._runs[item["id"]] = item

    def _save_history(self) -> None:
        items = sorted(self._runs.values(), key=lambda r: r.get("started_at", ""), reverse=True)[:200]
        write_private_json(self.history_file, items)

    def _load_uploads(self) -> None:
        raw = load_json_safe(self.uploads_index_file, {})
        if not isinstance(raw, dict):
            return
        loaded: dict[str, dict[str, str]] = {}
        for fid, entry in raw.items():
            if not isinstance(fid, str) or not UPLOAD_ID_RE.match(fid) or not isinstance(entry, dict):
                continue
            path_str = str(entry.get("path") or "")
            if not path_str:
                continue
            cand = Path(path_str)
            if cand.is_symlink() or not cand.is_file() or not is_within(cand, self.uploads_dir):
                continue
            loaded[fid] = {"name": str(entry.get("name") or cand.name), "path": str(cand)}
        self._uploads = loaded

    def _save_uploads(self) -> None:
        write_private_json(self.uploads_index_file, self._uploads)

    def register_upload(self, file_id: str, original_name: str, stored_path: Path) -> None:
        if not file_id or not UPLOAD_ID_RE.match(file_id):
            raise ValueError("Invalid upload file_id.")
        if stored_path.is_symlink() or not is_within(stored_path, self.uploads_dir):
            raise ValueError("Invalid upload path.")
        with self._lock:
            self._uploads[file_id] = {"name": original_name, "path": str(stored_path)}
            self._save_uploads()

    def resolve_upload(self, file_id: str) -> Path | None:
        if not file_id or not UPLOAD_ID_RE.match(file_id):
            return None
        with self._lock:
            entry = self._uploads.get(file_id)
        if entry:
            candidate = Path(entry["path"])
            if not candidate.is_symlink() and is_within(candidate, self.uploads_dir):
                return candidate
        # Fallback to disk scan so uploads remain usable after restarts even without an index entry.
        direct = self.uploads_dir / file_id
        matches = [direct] if direct.exists() else []
        matches.extend(self.uploads_dir.glob(f"{file_id}.*"))
        for cand in sorted(matches, key=lambda p: p.name):
            if cand.is_symlink() or not cand.is_file() or not is_within(cand, self.uploads_dir):
                continue
            if cand.name == file_id or (cand.stem == file_id and UPLOAD_SUFFIX_RE.match(cand.suffix)):
                with self._lock:
                    self._uploads[file_id] = {"name": cand.name, "path": str(cand)}
                    try:
                        self._save_uploads()
                    except OSError:
                        pass
                return cand
        return None

    def subscribe(self, q: queue.Queue[dict[str, Any]] | None = None) -> queue.Queue[dict[str, Any]]:
        sub = q if q is not None else queue.Queue(maxsize=1000)
        with self._lock:
            if sub not in self._subscribers:
                self._subscribers.append(sub)
        return sub

    def unsubscribe(self, q: queue.Queue[dict[str, Any]]) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def _broadcast(self, event: dict[str, Any]) -> None:
        with self._lock:
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait(event)
            except queue.Full:
                pass

    def _emit_line(self, run_id: str, line: str, *, extra_secrets: tuple[str, ...] = ()) -> None:
        clean = ANSI_RE.sub("", line).rstrip("\r\n")
        clean = _redact_secrets(clean, self.key_store, extra_secrets)
        with self._lock:
            buf = self._run_logs.setdefault(run_id, [])
            buf.append(clean)
            if len(buf) > 5000:
                del buf[: len(buf) - 5000]
        self._broadcast({"type": "run_log", "run_id": run_id, "line": clean})

    def list_runs(self) -> list[dict[str, Any]]:
        with self._lock:
            return sorted(
                (dict(v) for v in self._runs.values()),
                key=lambda r: r.get("started_at", ""),
                reverse=True,
            )[:100]

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        with self._lock:
            info = self._runs.get(run_id)
            if not info:
                return None
            out = dict(info)
            logs = self._run_logs.get(run_id)
        if logs is None:
            log_file = self.outputs_dir / f"{run_id}.log"
            if log_file.exists() and is_within(log_file, self.outputs_dir):
                logs = log_file.read_text(encoding="utf-8", errors="replace").splitlines()
            else:
                logs = []
        out["logs"] = logs
        out["artifacts"] = self._list_artifacts(run_id)
        return out

    def get_run_summary(self, run_id: str) -> dict[str, Any] | None:
        with self._lock:
            info = self._runs.get(run_id)
            if not info:
                return None
            out = dict(info)
            mem_logs = self._run_logs.get(run_id)
            mem_count = len(mem_logs) if mem_logs is not None else None
        if mem_count is not None:
            log_count = mem_count
        else:
            log_file = self.outputs_dir / f"{run_id}.log"
            log_count = 0
            if log_file.is_file() and is_within(log_file, self.outputs_dir):
                try:
                    last_byte = b""
                    saw_any = False
                    with open(log_file, "rb") as fh:
                        while True:
                            chunk = fh.read(65_536)
                            if not chunk:
                                break
                            saw_any = True
                            log_count += chunk.count(b"\n")
                            last_byte = chunk[-1:]
                    if saw_any and last_byte != b"\n":
                        log_count += 1
                except OSError:
                    log_count = 0
        out["log_count"] = log_count
        out["artifacts"] = self._list_artifacts(run_id)
        return out

    def _list_artifacts(self, run_id: str) -> list[dict[str, Any]]:
        folder = self.outputs_dir / run_id
        if not folder.exists() or not folder.is_dir() or not is_within(folder, self.outputs_dir):
            return []
        result = []
        for p in sorted(folder.rglob("*")):
            if p.is_symlink() or not p.is_file() or not is_within(p, folder):
                continue
            rel = p.relative_to(folder).as_posix()
            try:
                size = p.stat().st_size
            except OSError:
                size = 0
            result.append({"name": rel, "size": size, "url": f"/api/runs/{run_id}/artifacts/{rel}"})
        return result

    def has_active_runs(self) -> bool:
        with self._lock:
            return any(r.get("status") == "running" for r in self._runs.values()) or bool(
                self._service_proc and self._service_proc.poll() is None
            )

    def clear_all_runs(self) -> dict[str, int]:
        """Delete run history, saved logs/artifacts, uploaded files, and temp files."""
        with self._lock:
            if any(r.get("status") == "running" for r in self._runs.values()) or bool(
                self._service_proc and self._service_proc.poll() is None
            ):
                raise RuntimeError("Stop running tools (and SpiderFoot UI) before clearing data.")
            runs_count = len(self._runs)
            uploads_count = len(self._uploads)
            self._runs.clear()
            self._run_logs.clear()
            self._uploads.clear()
            self.uploads_index_file.unlink(missing_ok=True)
            if self.storage is not None:
                self.storage.clear("runs")
                self.history_file.unlink(missing_ok=True)
            else:
                self._save_history()

        for folder in (self.outputs_dir, self.uploads_dir, self.temp_dir):
            if folder.exists():
                for child in list(folder.iterdir()):
                    if child.is_symlink():
                        child.unlink(missing_ok=True)
                    elif is_within(child, folder):
                        if child.is_dir():
                            remove_tree_robust(child)
                        else:
                            child.unlink(missing_ok=True)
        return {"runs_cleared": runs_count, "uploads_cleared": uploads_count}

    def delete_run(self, run_id: str) -> bool:
        with self._lock:
            if run_id not in self._runs:
                return False
            if self._runs[run_id].get("status") == "running":
                raise RuntimeError("Stop the running job before deleting it.")
            del self._runs[run_id]
            self._run_logs.pop(run_id, None)
            if self.storage is not None:
                self.storage.delete("runs", run_id)
            else:
                self._save_history()
        log_file = self.outputs_dir / f"{run_id}.log"
        if is_within(log_file, self.outputs_dir):
            log_file.unlink(missing_ok=True)
        out_dir = self.outputs_dir / run_id
        if out_dir.exists() and is_within(out_dir, self.outputs_dir):
            remove_tree_robust(out_dir)
        return True

    def start_run(self, tool_id: str, params: dict[str, Any], case_id: str = "") -> dict[str, Any]:
        tool = get_tool(tool_id)
        if not tool:
            raise ValueError(f"Unknown tool: {tool_id}")

        if self.security is not None:
            self.security.check_tool_params(tool_id, params)

        if tool.install_type != "builtin":
            status = self.installer.verify_before_run(tool_id) if hasattr(self.installer, "verify_before_run") else self.installer.get_status(tool_id)
        else:
            status = self.installer.get_status(tool_id)
        if tool.install_type != "builtin" and status.get("status") != "installed":
            raise RuntimeError(f"{tool.name} is not installed yet. Install it first from the tool page or Downloads tab.")

        # Validate BYOK required keys before launching subprocess
        env_keys: dict[str, str] = {}
        if self.key_store is not None and tool.byok_keys:
            env_keys = self.key_store.env_for_keys(tool.byok_keys)
        if tool.byok_required and tool.byok_keys and not env_keys:
            needed = ", ".join(tool.byok_keys[:3])
            if self.key_store is not None and hasattr(self.key_store, "is_locked") and self.key_store.is_locked():
                raise ValueError(f"{tool.name} requires a BYOK API key ({needed}), but the API key vault is locked. Unlock it in Settings → API Keys first.")
            raise ValueError(f"{tool.name} requires a BYOK API key ({needed}). Configure it in Settings → API Keys first.")

        run_id = uuid.uuid4().hex[:12]
        cmd: list[str] = []
        cwd: Path | None = None
        if tool.install_type != "builtin" and tool.id != "geoclip":
            cmd, cwd = build_command(
                tool,
                params,
                status,
                run_id=run_id,
                temp_dir=self.temp_dir,
                outputs_dir=self.outputs_dir,
                upload_resolver=self.resolve_upload,
            )
            if not cmd or not cmd[0]:
                raise RuntimeError(f"{tool.name} executable path is missing. Reinstall it from Downloads.")
        elif tool.id in ("image-locator", "geoclip"):
            p = self.resolve_upload(str(params.get("file_id") or ""))
            if not p or not p.exists():
                raise ValueError("Upload an image file first.")

        display_cmd = f"python -m {tool.id} (BYOK)" if tool.id in ("shodan", "greynoise") else (" ".join(cmd) if cmd else f"builtin:{tool.id}({params.get('target', '')})")
        display_cmd = _redact_secrets(display_cmd, self.key_store, tuple(env_keys.values()))
        record = {
            "id": run_id,
            "tool_id": tool.id,
            "tool_name": tool.name,
            "repo_url": tool.repo_url,
            "case_id": str(case_id or ""),
            "params": params,
            "command": display_cmd,
            "status": "running",
            "exit_code": None,
            "started_at": _now_iso(),
            "finished_at": None,
            "duration_s": None,
        }
        with self._lock:
            self._runs[run_id] = record
            self._run_logs[run_id] = []
            self._persist_run(record)
        self._broadcast({"type": "run_state", "run": dict(record)})

        thread = threading.Thread(
            target=self._exec_worker,
            args=(run_id, tool, params, cmd, cwd, env_keys),
            name=f"run-{run_id}",
            daemon=True,
        )
        thread.start()
        return dict(record)

    def _exec_worker(
        self,
        run_id: str,
        tool: ToolSpec,
        params: dict[str, Any],
        cmd: list[str],
        cwd: Path | None,
        env_keys: dict[str, str],
    ) -> None:
        t0 = time.time()
        exit_code = -1
        final_status = "completed"
        temp_targets = self.temp_dir / f"targets_{run_id}.txt"
        extra_secrets = tuple(env_keys.values())
        emit = lambda line: self._emit_line(run_id, line, extra_secrets=extra_secrets)  # noqa: E731
        try:
            if tool.id == "image-locator":
                img_path = self.resolve_upload(str(params.get("file_id") or ""))
                if not img_path or not img_path.exists():
                    raise ValueError("Upload an image file first.")
                run_image_locator(
                    img_path,
                    self.installer.get_status("exiftool"),
                    emit,
                )
                exit_code = 0
            elif tool.id == "geoclip":
                img_path = self.resolve_upload(str(params.get("file_id") or ""))
                if not img_path or not img_path.exists():
                    raise ValueError("Upload an image file first.")
                run_geoclip_predict(
                    img_path,
                    self.installer.get_status("geoclip"),
                    int(params.get("top_k") or 5),
                    emit,
                )
                exit_code = 0
            elif tool.install_type == "builtin":
                exit_code = run_builtin_lookup(params, emit, security=self.security)
            else:
                if tool.id in ("shodan", "greynoise"):
                    emit(f"$ {tool.id} ({params.get('action', '')}) [BYOK env injected]")
                else:
                    emit(f"$ {' '.join(cmd)}")
                env = _isolated_env(env_keys, {"PYTHONUNBUFFERED": "1", "NO_COLOR": "1"})
                try:
                    proc = subprocess.Popen(
                        cmd,
                        cwd=str(cwd) if cwd else None,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        env=env,
                        **popen_kwargs(),
                    )
                except FileNotFoundError as fnf:
                    raise RuntimeError(f"Executable not found ({fnf}). Reinstall {tool.name} from Downloads.") from fnf
                except PermissionError as pe:
                    raise RuntimeError(f"Permission denied launching {tool.name} ({pe}).") from pe

                with self._lock:
                    self._procs[run_id] = proc
                stdout = proc.stdout
                if stdout is None:
                    terminate_process_tree(proc)
                    raise RuntimeError(f"Failed to capture output stream for {tool.name}.")

                timed_out = False
                deadline = t0 + DEFAULT_RUN_TIMEOUT_S

                def _pump() -> None:
                    try:
                        for line in stdout:
                            emit(line)
                    except (OSError, ValueError):
                        pass

                pump = threading.Thread(target=_pump, name=f"run-{run_id}-out", daemon=True)
                pump.start()
                while proc.poll() is None:
                    remaining = deadline - time.time()
                    if remaining <= 0:
                        timed_out = True
                        terminate_process_tree(proc)
                        emit(f"[error] Run timed out after {DEFAULT_RUN_TIMEOUT_S}s.")
                        break
                    try:
                        proc.wait(timeout=min(0.5, remaining))
                    except subprocess.TimeoutExpired:
                        continue

                if timed_out:
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        try:
                            proc.kill()
                            proc.wait(timeout=2)
                        except Exception:
                            pass
                    pump.join(timeout=1.0)
                else:
                    pump.join(timeout=5.0)
                try:
                    stdout.close()
                except Exception:
                    pass
                exit_code = proc.returncode if proc.returncode is not None else -1
                if timed_out and exit_code == 0:
                    exit_code = -1
                with self._lock:
                    was_stopped = self._runs.get(run_id, {}).get("status") == "stopped"
                    self._procs.pop(run_id, None)
                if was_stopped:
                    final_status = "stopped"
            if final_status != "stopped" and exit_code != 0:
                final_status = "failed"
        except Exception as exc:
            final_status = "failed"
            emit(f"[error] {exc}")
        finally:
            temp_targets.unlink(missing_ok=True)
            dur = round(time.time() - t0, 2)
            snapshot: dict[str, Any] | None
            with self._lock:
                rec = self._runs.get(run_id)
                if rec:
                    rec["status"] = final_status
                    rec["exit_code"] = exit_code
                    rec["finished_at"] = _now_iso()
                    rec["duration_s"] = dur
                    saved_logs = list(self._run_logs.get(run_id, []))
                    self._persist_run(rec)
                    snapshot = dict(rec)
                else:
                    saved_logs = []
                    snapshot = None
            try:
                (self.outputs_dir / f"{run_id}.log").write_text("\n".join(saved_logs), encoding="utf-8")
            except OSError:
                pass
            if snapshot:
                self._broadcast({"type": "run_state", "run": snapshot})
                if self.on_complete is not None:
                    try:
                        self.on_complete({**snapshot, "logs": saved_logs[-500:]})
                    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, RuntimeError) as exc:
                        logger.warning("Run %s on_complete callback failed: %s", run_id, exc)

    def stop_run(self, run_id: str) -> bool:
        with self._lock:
            rec = self._runs.get(run_id)
            proc = self._procs.get(run_id)
            if not rec or not proc:
                return False
            rec["status"] = "stopped"
        self._emit_line(run_id, "[info] Stop requested by user.")
        threading.Thread(target=terminate_process_tree, args=(proc,), daemon=True).start()
        return True

    # --- SpiderFoot Web UI Service ---
    def _service_status_unlocked(self) -> dict[str, Any]:
        proc = self._service_proc
        running = bool(proc and proc.poll() is None)
        self._service_info["running"] = running
        return {
            "running": running,
            "url": self._service_info["url"] if running else "",
            "port": self._service_info["port"] if running else 0,
            "tool_id": "spiderfoot",
            "logs": list(self._service_info["logs"][-100:]),
        }

    def get_service_status(self) -> dict[str, Any]:
        with self._lock:
            return self._service_status_unlocked()

    def start_spiderfoot_ui(self) -> dict[str, Any]:
        if self.security is not None:
            self.security.ensure_lawful_use()
        with self._lock:
            if self._service_proc and self._service_proc.poll() is None:
                return self._service_status_unlocked()
            if self._service_starting:
                raise RuntimeError("SpiderFoot UI is already starting.")
            self._service_starting = True
            stop_seq = self._service_stop_seq
        try:
            status = self.installer.verify_before_run("spiderfoot") if hasattr(self.installer, "verify_before_run") else self.installer.get_status("spiderfoot")
            if status.get("status") != "installed":
                raise RuntimeError("SpiderFoot is not installed yet.")
            py = status.get("python")
            src = Path(status.get("src_dir") or "")
            sf_py = src / "sf.py"
            if not py or not Path(py).exists() or not sf_py.exists():
                raise RuntimeError("SpiderFoot installation is incomplete (sf.py or python missing).")

            env_keys: dict[str, str] = {}
            if self.key_store is not None:
                env_keys = self.key_store.env_for_keys(
                    ["SHODAN_API_KEY", "CENSYS_API_ID", "CENSYS_API_SECRET", "HUNTER_API_KEY", "HIBP_API_KEY", "GREYNOISE_API_KEY", "OTX_API_KEY"]
                )
            env = _isolated_env(env_keys, {"PYTHONUNBUFFERED": "1", "NO_COLOR": "1"})
            extra_secrets = tuple(env_keys.values())

            tried_ports: set[int] = set()
            last_err = ""
            for attempt in range(3):
                with self._lock:
                    if self._service_stop_seq != stop_seq:
                        return self._service_status_unlocked()
                port = _find_free_port(5001, exclude=tried_ports)
                tried_ports.add(port)
                proc = subprocess.Popen(
                    [py, str(sf_py), "-l", f"127.0.0.1:{port}"],
                    cwd=str(src),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=env,
                    **popen_kwargs(),
                )
                stdout = proc.stdout
                if stdout is None:
                    terminate_process_tree(proc)
                    raise RuntimeError("Failed to capture SpiderFoot UI output stream.")

                with self._lock:
                    if self._service_stop_seq != stop_seq:
                        terminate_process_tree(proc, timeout=2.0)
                        try:
                            stdout.close()
                        except Exception:
                            pass
                        return self._service_status_unlocked()
                    self._service_proc = proc
                    self._service_info = {
                        "running": True,
                        "url": f"http://127.0.0.1:{port}/",
                        "port": port,
                        "tool_id": "spiderfoot",
                        "logs": [f"Starting SpiderFoot UI on http://127.0.0.1:{port}/"],
                    }

                def _reader(p: subprocess.Popen[str] = proc, out_stream: Any = stdout) -> None:
                    try:
                        for line in out_stream:
                            clean = ANSI_RE.sub("", line).rstrip("\r\n")
                            clean = _redact_secrets(clean, self.key_store, extra_secrets)
                            if clean:
                                with self._lock:
                                    if self._service_proc is p:
                                        self._service_info["logs"].append(clean)
                                        if len(self._service_info["logs"]) > 200:
                                            del self._service_info["logs"][:100]
                    except (OSError, ValueError):
                        pass
                    finally:
                        try:
                            out_stream.close()
                        except Exception:
                            pass
                        with self._lock:
                            if self._service_proc is p:
                                self._service_info["running"] = False

                reader = threading.Thread(target=_reader, name="spiderfoot-ui-logs", daemon=True)
                reader.start()

                # Briefly detect immediate bind conflicts or startup crashes without holding self._lock.
                early_exit = False
                startup_deadline = time.time() + 0.6
                while time.time() < startup_deadline:
                    if proc.poll() is not None:
                        early_exit = True
                        break
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                        probe.settimeout(0.1)
                        try:
                            probe.connect(("127.0.0.1", port))
                            break
                        except OSError:
                            pass
                    time.sleep(0.05)

                if not early_exit:
                    return self.get_service_status()

                reader.join(timeout=0.5)
                with self._lock:
                    if self._service_proc is proc:
                        logs = list(self._service_info["logs"])
                        self._service_proc = None
                        self._service_info["running"] = False
                        self._service_info["url"] = ""
                        self._service_info["port"] = 0
                    else:
                        return self._service_status_unlocked()
                joined_low = "\n".join(logs).lower()
                is_port_conflict = any(tok in joined_low for tok in _SPIDERFOOT_PORT_ERR_TOKENS)
                last_err = logs[-1] if len(logs) > 1 else f"SpiderFoot exited with code {proc.returncode}."
                if is_port_conflict and attempt < 2:
                    continue
                raise RuntimeError(f"SpiderFoot failed to start: {last_err}")

            raise RuntimeError(f"SpiderFoot failed to bind a free port: {last_err}")
        finally:
            with self._lock:
                self._service_starting = False

    def stop_spiderfoot_ui(self) -> dict[str, Any]:
        with self._lock:
            self._service_stop_seq += 1
            proc = self._service_proc
        if proc and proc.poll() is None:
            terminate_process_tree(proc, timeout=4.0)
        with self._lock:
            if self._service_proc is proc:
                self._service_proc = None
            self._service_info["running"] = False
            self._service_info["url"] = ""
            self._service_info["port"] = 0
            return self._service_status_unlocked()

    def shutdown(self) -> None:
        with self._lock:
            procs = list(self._procs.values())
        for p in procs:
            terminate_process_tree(p, timeout=2.0)
        self.stop_spiderfoot_ui()
