"""Automated OSINT workflow chains, built-in presets, custom visual workflows, and runner."""

from __future__ import annotations

import json
import logging
import queue
import re
import sqlite3
import subprocess
import threading
import time
import urllib.parse
import uuid
from collections import deque
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .builtin_recon import run_builtin_lookup
from .installer import ToolManager
from .platform_utils import build_sanitized_env, load_json_safe, popen_kwargs, terminate_process_tree, write_private_json
from .probability import (
    canonical_finding_key,
    extract_subdomains,
    get_source_info,
    sort_findings,
)
from .registry import DOMAIN_RE, EMAIL_RE, USERNAME_RE, build_command, get_tool
from .security import SecurityPolicyError, safe_get_json

logger = logging.getLogger(__name__)
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
URL_RE = re.compile(r"https?://[^\s'\"<>)\]\},;]+", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
STEP_TIMEOUT_S = 180

IGNORED_URL_FRAGMENTS = (
    "github.com/sherlock-project",
    "github.com/soxoj",
    "github.com/theyahya",
    "github.com/megadose",
    "github.com/iojw",
    "github.com/khast3x",
    "github.com/instaloader",
    "pypi.org/project/",
    "docs.projectdiscovery.io",
    "github.com/projectdiscovery",
    "github.com/laramies",
)

PRESET_WORKFLOWS: list[dict[str, Any]] = [
    {
        "id": "domain-recon-chain",
        "name": "Domain Recon Chain",
        "description": "domain → subfinder → dnsx → httpx → tlsx. Classic passive-to-live surface pipeline.",
        "target_type": "domain",
        "is_preset": True,
        "steps": [
            {"id": "s1", "tool_id": "subfinder", "label": "Subfinder", "input_mode": "target", "max_inputs": 50, "params": {"silent": True}, "continue_on_error": True, "skip_if_missing": True, "x": 60, "y": 140},
            {"id": "s2", "tool_id": "dnsx", "label": "dnsx", "input_mode": "from_prev_hosts", "max_inputs": 50, "params": {"rec_a": True, "rec_aaaa": True, "rec_cname": True}, "continue_on_error": True, "skip_if_missing": True, "x": 270, "y": 140},
            {"id": "s3", "tool_id": "httpx", "label": "httpx", "input_mode": "from_prev_hosts", "max_inputs": 40, "params": {"status_code": True, "title": True, "tech_detect": True, "follow_redirects": True}, "continue_on_error": True, "skip_if_missing": True, "x": 480, "y": 140},
            {"id": "s4", "tool_id": "tlsx", "label": "tlsx", "input_mode": "from_prev_hosts", "max_inputs": 25, "params": {"port": 443, "san": True, "cn": True}, "continue_on_error": True, "skip_if_missing": True, "x": 690, "y": 140},
        ],
        "edges": [
            {"from": "s1", "to": "s2", "transform": "hosts"},
            {"from": "s2", "to": "s3", "transform": "hosts"},
            {"from": "s3", "to": "s4", "transform": "hosts"},
        ],
    },
    {
        "id": "domain-full-surface",
        "name": "Full Attack Surface",
        "description": "crt.sh + subfinder + assetfinder merged into dnsx → httpx → tlsx + cdncheck.",
        "target_type": "domain",
        "is_preset": True,
        "steps": [
            {"id": "s1", "tool_id": "crtsh", "label": "crt.sh (CT)", "input_mode": "target", "max_inputs": 50, "params": {}, "continue_on_error": True, "skip_if_missing": True, "x": 50, "y": 60},
            {"id": "s2", "tool_id": "subfinder", "label": "Subfinder", "input_mode": "target", "max_inputs": 50, "params": {"silent": True}, "continue_on_error": True, "skip_if_missing": True, "x": 50, "y": 180},
            {"id": "s3", "tool_id": "assetfinder", "label": "Assetfinder", "input_mode": "target", "max_inputs": 50, "params": {"subs_only": True}, "continue_on_error": True, "skip_if_missing": True, "x": 50, "y": 300},
            {"id": "s4", "tool_id": "dnsx", "label": "dnsx", "input_mode": "from_prev_hosts", "max_inputs": 60, "params": {"rec_a": True, "rec_cname": True, "rec_mx": True}, "continue_on_error": True, "skip_if_missing": True, "x": 290, "y": 180},
            {"id": "s5", "tool_id": "httpx", "label": "httpx", "input_mode": "from_prev_hosts", "max_inputs": 40, "params": {"status_code": True, "title": True, "tech_detect": True}, "continue_on_error": True, "skip_if_missing": True, "x": 500, "y": 110},
            {"id": "s6", "tool_id": "cdncheck", "label": "cdncheck", "input_mode": "from_prev_hosts", "max_inputs": 40, "params": {"resp": True}, "continue_on_error": True, "skip_if_missing": True, "x": 500, "y": 250},
            {"id": "s7", "tool_id": "tlsx", "label": "tlsx", "input_mode": "from_prev_hosts", "max_inputs": 25, "params": {"port": 443, "san": True, "cn": True}, "continue_on_error": True, "skip_if_missing": True, "x": 710, "y": 110},
        ],
        "edges": [
            {"from": "s1", "to": "s4", "transform": "hosts"},
            {"from": "s2", "to": "s4", "transform": "hosts"},
            {"from": "s3", "to": "s4", "transform": "hosts"},
            {"from": "s4", "to": "s5", "transform": "hosts"},
            {"from": "s4", "to": "s6", "transform": "hosts"},
            {"from": "s5", "to": "s7", "transform": "hosts"},
        ],
    },
    {
        "id": "web-endpoint-chain",
        "name": "Web Endpoint Discovery",
        "description": "domain → subfinder → httpx → katana + gau for live URLs and archives.",
        "target_type": "domain",
        "is_preset": True,
        "steps": [
            {"id": "s1", "tool_id": "subfinder", "label": "Subfinder", "input_mode": "target", "max_inputs": 40, "params": {"silent": True}, "continue_on_error": True, "skip_if_missing": True, "x": 60, "y": 140},
            {"id": "s2", "tool_id": "httpx", "label": "httpx", "input_mode": "from_prev_hosts", "max_inputs": 25, "params": {"status_code": True, "title": True}, "continue_on_error": True, "skip_if_missing": True, "x": 280, "y": 140},
            {"id": "s3", "tool_id": "katana", "label": "Katana", "input_mode": "from_prev_urls", "max_inputs": 5, "params": {"depth": 2, "js_crawl": True}, "continue_on_error": True, "skip_if_missing": True, "x": 510, "y": 80},
            {"id": "s4", "tool_id": "gau", "label": "GAU", "input_mode": "target", "max_inputs": 1, "params": {"subs": True, "threads": 3}, "continue_on_error": True, "skip_if_missing": True, "x": 510, "y": 210},
        ],
        "edges": [
            {"from": "s1", "to": "s2", "transform": "hosts"},
            {"from": "s2", "to": "s3", "transform": "urls"},
            {"from": "s1", "to": "s4", "transform": "target"},
        ],
    },
    {
        "id": "username-pivot-chain",
        "name": "Username Pivot Chain",
        "description": "username → sherlock → maigret → enola → socialscan merged and deduplicated.",
        "target_type": "username",
        "is_preset": True,
        "steps": [
            {"id": "s1", "tool_id": "sherlock", "label": "Sherlock", "input_mode": "target", "max_inputs": 1, "params": {"timeout": 12, "print_found": True}, "continue_on_error": True, "skip_if_missing": True, "x": 60, "y": 140},
            {"id": "s2", "tool_id": "maigret", "label": "Maigret", "input_mode": "target", "max_inputs": 1, "params": {"top_sites": 120, "timeout": 12, "html_report": False}, "continue_on_error": True, "skip_if_missing": True, "x": 270, "y": 140},
            {"id": "s3", "tool_id": "enola", "label": "Enola", "input_mode": "target", "max_inputs": 1, "params": {}, "continue_on_error": True, "skip_if_missing": True, "x": 480, "y": 140},
            {"id": "s4", "tool_id": "socialscan", "label": "Socialscan", "input_mode": "target", "max_inputs": 1, "params": {"show_urls": True}, "continue_on_error": True, "skip_if_missing": True, "x": 690, "y": 140},
        ],
        "edges": [
            {"from": "s1", "to": "s2", "transform": "target"},
            {"from": "s2", "to": "s3", "transform": "target"},
            {"from": "s3", "to": "s4", "transform": "target"},
        ],
    },
    {
        "id": "email-footprint-chain",
        "name": "Email Footprint Chain",
        "description": "email → holehe → socialscan → h8mail merged and deduplicated.",
        "target_type": "email",
        "is_preset": True,
        "steps": [
            {"id": "s1", "tool_id": "holehe", "label": "Holehe", "input_mode": "target", "max_inputs": 1, "params": {"only_used": True, "timeout": 10}, "continue_on_error": True, "skip_if_missing": True, "x": 80, "y": 140},
            {"id": "s2", "tool_id": "socialscan", "label": "Socialscan", "input_mode": "target", "max_inputs": 1, "params": {"show_urls": True}, "continue_on_error": True, "skip_if_missing": True, "x": 310, "y": 140},
            {"id": "s3", "tool_id": "h8mail", "label": "h8mail", "input_mode": "target", "max_inputs": 1, "params": {"loose": False}, "continue_on_error": True, "skip_if_missing": True, "x": 540, "y": 140},
        ],
        "edges": [
            {"from": "s1", "to": "s2", "transform": "target"},
            {"from": "s2", "to": "s3", "transform": "target"},
        ],
    },
]

AVAILABLE_STEP_TOOLS = [
    "crtsh", "subfinder", "assetfinder", "amass", "theharvester", "chaos",
    "dnsx", "httpx", "tlsx", "cdncheck", "rdap-inspector", "uncover",
    "gau", "katana", "photon",
    "sherlock", "maigret", "enola", "socialscan", "instaloader",
    "holehe", "h8mail", "mosint", "phoneinfoga", "shodan", "greynoise",
]


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _canonical_url(raw_url: str) -> str:
    return raw_url.rstrip(".,;:!?)\"'")


def _topo_sort(steps: list[dict[str, Any]], edges: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_id = {s["id"]: s for s in steps}
    indeg = {s["id"]: 0 for s in steps}
    adj: dict[str, list[str]] = {s["id"]: [] for s in steps}
    seen_edges: set[tuple[str, str]] = set()
    for e in edges:
        u, v = e.get("from"), e.get("to")
        if isinstance(u, str) and isinstance(v, str) and u in by_id and v in by_id and u != v and (u, v) not in seen_edges:
            seen_edges.add((u, v))
            adj[u].append(v)
            indeg[v] += 1
    q = deque([s["id"] for s in steps if indeg[s["id"]] == 0])
    order: list[dict[str, Any]] = []
    while q:
        cur = q.popleft()
        order.append(by_id[cur])
        for nxt in adj[cur]:
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                q.append(nxt)
    # Append any remaining nodes (cycle safety fallback)
    if len(order) < len(steps):
        seen = {s["id"] for s in order}
        for s in steps:
            if s["id"] not in seen:
                order.append(s)
    return order


def _has_cycle(steps: list[dict[str, Any]], edges: list[dict[str, Any]]) -> bool:
    by_id = {s["id"] for s in steps}
    indeg = {sid: 0 for sid in by_id}
    adj: dict[str, list[str]] = {sid: [] for sid in by_id}
    seen_edges: set[tuple[str, str]] = set()
    for e in edges:
        u, v = e.get("from"), e.get("to")
        if isinstance(u, str) and isinstance(v, str) and u in by_id and v in by_id and u != v and (u, v) not in seen_edges:
            seen_edges.add((u, v))
            adj[u].append(v)
            indeg[v] += 1
    q = deque([sid for sid, deg in indeg.items() if deg == 0])
    visited = 0
    while q:
        cur = q.popleft()
        visited += 1
        for nxt in adj[cur]:
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                q.append(nxt)
    return visited < len(by_id)


class WorkflowEngine:
    """Stores preset & custom workflows and executes multi-step pipelines with data piping."""

    def __init__(
        self,
        data_dir: Path,
        installer: ToolManager,
        upload_resolver: Any,
        key_store: Any = None,
        security: Any = None,
        on_complete: Callable[[dict[str, Any]], None] | None = None,
        storage: Any = None,
    ) -> None:
        self.data_dir = data_dir
        self.workflows_file = data_dir / "workflows.json"
        self.runs_file = data_dir / "workflow_runs.json"
        self.temp_dir = data_dir / "tmp"
        self.outputs_dir = data_dir / "outputs"
        self.installer = installer
        self.upload_resolver = upload_resolver
        self.key_store = key_store
        self.security = security
        self.on_complete = on_complete
        self.storage = storage

        self._lock = threading.Lock()
        self._custom: dict[str, dict[str, Any]] = {}
        self._runs: dict[str, dict[str, Any]] = {}
        self._stop_flags: dict[str, threading.Event] = {}
        self._procs: dict[str, list[subprocess.Popen[str]]] = {}
        self._subscribers: list[queue.Queue[dict[str, Any]]] = []
        self._load()

    @staticmethod
    def _wf_fts_text(wf: dict[str, Any]) -> tuple[str, str]:
        return str(wf.get("name") or ""), str(wf.get("description") or "")

    @staticmethod
    def _wrun_fts_text(r: dict[str, Any]) -> tuple[str, str]:
        title = f"{r.get('workflow_name', '')} {r.get('target', '')}".strip()
        vals = " ".join(str(f.get("value") or "") for f in (r.get("findings") or [])[:200])
        return title, f"{r.get('status', '')} {vals}"

    def _persist_workflow(self, wf: dict[str, Any]) -> None:
        if self.storage is not None:
            title, body = self._wf_fts_text(wf)
            self.storage.put("workflows", wf["id"], wf, sort_key=str(wf.get("updated_at") or ""), title=title, body=body)
        else:
            self._save_workflows()

    def _persist_run(self, r: dict[str, Any]) -> None:
        if self.storage is not None:
            copy = dict(r)
            copy["findings"] = (r.get("findings") or [])[:500]
            steps_copy = {}
            for sid, st in (r.get("step_states") or {}).items():
                sc = dict(st)
                sc["logs"] = (st.get("logs") or [])[-120:]
                sc["extracted"] = {k: (v[:100] if isinstance(v, list) else v) for k, v in (st.get("extracted") or {}).items()}
                steps_copy[sid] = sc
            copy["step_states"] = steps_copy
            title, body = self._wrun_fts_text(copy)
            self.storage.put("workflow_runs", copy["id"], copy, sort_key=str(copy.get("started_at") or ""), title=title, body=body)
        else:
            self._save_runs()

    def _load(self) -> None:
        if self.storage is not None:
            self.storage.migrate_json_if_needed(
                "workflows",
                self.workflows_file,
                id_fn=lambda x: str(x.get("id") or ""),
                sort_fn=lambda x: str(x.get("updated_at") or ""),
                text_fn=self._wf_fts_text,
            )
            raw_wf = self.storage.list("workflows", limit=500)
            self.storage.migrate_json_if_needed(
                "workflow_runs",
                self.runs_file,
                id_fn=lambda x: str(x.get("id") or ""),
                sort_fn=lambda x: str(x.get("started_at") or ""),
                text_fn=self._wrun_fts_text,
            )
            raw_runs = self.storage.list("workflow_runs", limit=500)
        else:
            raw_wf = load_json_safe(self.workflows_file, [])
            raw_runs = load_json_safe(self.runs_file, [])
        if isinstance(raw_wf, list):
            for wf in raw_wf:
                if isinstance(wf, dict) and wf.get("id"):
                    wf["is_preset"] = False
                    self._custom[wf["id"]] = wf
        if isinstance(raw_runs, list):
            for r in raw_runs[-500:]:
                if isinstance(r, dict) and r.get("id"):
                    if r.get("status") == "running":
                        r["status"] = "interrupted"
                    r["findings"] = sort_findings(r.get("findings") or [])
                    self._runs[r["id"]] = r

    def _save_workflows(self) -> None:
        write_private_json(self.workflows_file, list(self._custom.values()))

    def _save_runs(self) -> None:
        items = sorted(self._runs.values(), key=lambda x: x.get("started_at", ""), reverse=True)[:60]
        compact = []
        for r in items:
            copy = dict(r)
            copy["findings"] = (r.get("findings") or [])[:500]
            steps_copy = {}
            for sid, st in (r.get("step_states") or {}).items():
                sc = dict(st)
                sc["logs"] = (st.get("logs") or [])[-120:]
                sc["extracted"] = {k: (v[:100] if isinstance(v, list) else v) for k, v in (st.get("extracted") or {}).items()}
                steps_copy[sid] = sc
            copy["step_states"] = steps_copy
            compact.append(copy)
        write_private_json(self.runs_file, compact)

    def subscribe(self, q: queue.Queue[dict[str, Any]]) -> None:
        with self._lock:
            if q not in self._subscribers:
                self._subscribers.append(q)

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

    def _enrich_workflow(self, wf: dict[str, Any]) -> dict[str, Any]:
        out = json.loads(json.dumps(wf))
        for st in out.get("steps") or []:
            info = get_source_info(st.get("tool_id", ""))
            st["repo_url"] = info["repo_url"] if info else ""
        return out

    def list_workflows(self) -> list[dict[str, Any]]:
        with self._lock:
            all_wf = [self._enrich_workflow(w) for w in PRESET_WORKFLOWS] + [
                self._enrich_workflow(w) for w in self._custom.values()
            ]
            return all_wf

    def get_workflow(self, workflow_id: str) -> dict[str, Any] | None:
        for w in PRESET_WORKFLOWS:
            if w["id"] == workflow_id:
                return self._enrich_workflow(w)
        with self._lock:
            custom_wf = self._custom.get(workflow_id)
            return self._enrich_workflow(custom_wf) if custom_wf else None

    def save_workflow(self, payload: dict[str, Any]) -> dict[str, Any]:
        name = str(payload.get("name") or "").strip()[:100]
        if not name:
            raise ValueError("Workflow name is required.")
        raw_steps = payload.get("steps") or []
        if not isinstance(raw_steps, list) or not raw_steps:
            raise ValueError("Add at least one step node to the workflow.")

        clean_steps: list[dict[str, Any]] = []
        step_ids: set[str] = set()
        for idx, st in enumerate(raw_steps[:25]):
            if not isinstance(st, dict):
                continue
            tid = str(st.get("tool_id") or "").strip().lower()
            if tid != "crtsh" and not get_tool(tid):
                raise ValueError(f"Unknown tool in step {idx + 1}: {tid}")
            sid = re.sub(r"[^a-zA-Z0-9_-]", "", str(st.get("id") or f"s{idx + 1}"))[:24] or f"s{idx + 1}"
            while sid in step_ids:
                sid = f"{sid}_{idx}"
            step_ids.add(sid)
            info = get_source_info(tid)
            clean_steps.append({
                "id": sid,
                "tool_id": tid,
                "label": str(st.get("label") or (info["name"] if info else tid)).strip()[:48],
                "input_mode": str(st.get("input_mode") or "target") if str(st.get("input_mode") or "target") in (
                    "target", "from_prev_hosts", "from_prev_urls", "from_prev_ips"
                ) else "target",
                "max_inputs": max(1, min(200, int(st.get("max_inputs") or 50))),
                "params": st.get("params") if isinstance(st.get("params"), dict) else {},
                "continue_on_error": bool(st.get("continue_on_error", True)),
                "skip_if_missing": bool(st.get("skip_if_missing", True)),
                "x": max(0, min(2000, int(raw_x) if (raw_x := st.get("x")) is not None else 60 + idx * 210)),
                "y": max(0, min(1200, int(raw_y) if (raw_y := st.get("y")) is not None else 120)),
            })

        clean_edges: list[dict[str, str]] = []
        seen_edges: set[tuple[str, str]] = set()
        for e in (payload.get("edges") or [])[:60]:
            if not isinstance(e, dict):
                continue
            u, v = str(e.get("from") or ""), str(e.get("to") or "")
            if u in step_ids and v in step_ids and u != v and (u, v) not in seen_edges:
                seen_edges.add((u, v))
                tr = str(e.get("transform") or "hosts")
                if tr not in ("target", "hosts", "urls", "ips"):
                    tr = "hosts"
                clean_edges.append({"from": u, "to": v, "transform": tr})
        if _has_cycle(clean_steps, clean_edges):
            raise ValueError("Workflow contains a cycle; edges must form a DAG.")

        wid = str(payload.get("id") or "").strip().lower()
        if not wid or any(w["id"] == wid for w in PRESET_WORKFLOWS):
            wid = f"wf-{uuid.uuid4().hex[:8]}"
        else:
            wid = re.sub(r"[^a-z0-9_-]", "-", wid)[:48]

        tt = str(payload.get("target_type") or "domain").lower()
        if tt not in ("domain", "username", "email", "ip", "phone", "url", "any"):
            tt = "domain"

        wf = {
            "id": wid,
            "name": name,
            "description": str(payload.get("description") or "").strip()[:300],
            "target_type": tt,
            "is_preset": False,
            "steps": clean_steps,
            "edges": clean_edges,
            "updated_at": _now_iso(),
        }
        with self._lock:
            self._custom[wid] = wf
            self._persist_workflow(wf)
        return self._enrich_workflow(wf)

    def delete_workflow(self, workflow_id: str) -> bool:
        with self._lock:
            if workflow_id not in self._custom:
                return False
            del self._custom[workflow_id]
            if self.storage is not None:
                self.storage.delete("workflows", workflow_id)
            else:
                self._save_workflows()
            return True

    def list_runs(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {
                    "id": r["id"],
                    "workflow_id": r["workflow_id"],
                    "workflow_name": r["workflow_name"],
                    "target": r["target"],
                    "case_id": r.get("case_id", ""),
                    "status": r["status"],
                    "findings_count": len(r.get("findings") or []),
                    "steps_total": len(r.get("steps") or []),
                    "steps_completed": sum(1 for st in (r.get("step_states") or {}).values() if st.get("status") == "completed"),
                    "started_at": r.get("started_at"),
                    "finished_at": r.get("finished_at"),
                    "duration_s": r.get("duration_s"),
                }
                for r in sorted(self._runs.values(), key=lambda x: x.get("started_at", ""), reverse=True)[:40]
            ]

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        with self._lock:
            r = self._runs.get(run_id)
            return json.loads(json.dumps(r)) if r else None

    def has_active_runs(self) -> bool:
        with self._lock:
            return any(r.get("status") == "running" for r in self._runs.values())

    def stop_run(self, run_id: str) -> bool:
        with self._lock:
            ev = self._stop_flags.get(run_id)
            procs = list(self._procs.get(run_id, []))
        if not ev:
            return False
        ev.set()
        for p in procs:
            threading.Thread(target=terminate_process_tree, args=(p,), daemon=True).start()
        return True

    def start_run(self, workflow_id: str, target: str, *, case_id: str = "") -> dict[str, Any]:
        wf = self.get_workflow(workflow_id)
        if not wf:
            raise ValueError(f"Unknown workflow: {workflow_id}")
        clean_target = str(target or "").strip()
        if not clean_target:
            raise ValueError("Enter a target for this workflow.")
        tt = wf.get("target_type", "domain")
        if tt == "domain":
            clean_target = clean_target.lower()
            if clean_target.startswith(("http://", "https://")):
                clean_target = (urllib.parse.urlparse(clean_target).hostname or clean_target).lower()
            if not DOMAIN_RE.match(clean_target):
                raise ValueError("Enter a valid domain name (e.g. example.com).")
        elif tt == "email" and not EMAIL_RE.match(clean_target):
            raise ValueError("Enter a valid email address.")
        elif tt == "username" and not USERNAME_RE.match(clean_target):
            raise ValueError("Enter a valid username.")

        if self.security is not None:
            self.security.check_workflow_target(tt, clean_target)

        run_id = uuid.uuid4().hex[:12]
        ordered = _topo_sort(wf.get("steps") or [], wf.get("edges") or [])
        step_states = {
            s["id"]: {
                "id": s["id"],
                "tool_id": s["tool_id"],
                "label": s["label"],
                "repo_url": s.get("repo_url", ""),
                "status": "queued",
                "input_count": 0,
                "output_count": 0,
                "reason": "",
                "duration_s": None,
                "logs": [],
                "extracted": {"hosts": [], "urls": [], "ips": []},
            }
            for s in ordered
        }
        rec: dict[str, Any] = {
            "id": run_id,
            "workflow_id": wf["id"],
            "workflow_name": wf["name"],
            "target": clean_target,
            "case_id": case_id,
            "status": "running",
            "steps": ordered,
            "edges": wf.get("edges") or [],
            "step_states": step_states,
            "findings": [],
            "started_at": _now_iso(),
            "finished_at": None,
            "duration_s": None,
        }
        stop_ev = threading.Event()
        with self._lock:
            self._persist_run(rec)
            self._runs[run_id] = rec
            self._stop_flags[run_id] = stop_ev
            self._procs[run_id] = []
        self._broadcast({"type": "workflow_run_state", "run": self.get_run(run_id)})

        threading.Thread(
            target=self._run_worker,
            args=(run_id, ordered, wf.get("edges") or [], clean_target, stop_ev),
            name=f"wf-{run_id}",
            daemon=True,
        ).start()
        return self.get_run(run_id) or rec

    def _emit_run(self, run_id: str) -> None:
        snap = self.get_run(run_id)
        if snap:
            self._broadcast({"type": "workflow_run_state", "run": snap})

    def _append_step_log(self, run_id: str, step_id: str, line: str) -> None:
        clean = ANSI_RE.sub("", line).rstrip("\r\n")
        if self.key_store is not None:
            clean = self.key_store.redact(clean)
        with self._lock:
            r = self._runs.get(run_id)
            if not r:
                return
            buf = r["step_states"][step_id]["logs"]
            buf.append(clean)
            if len(buf) > 400:
                del buf[: len(buf) - 400]
        self._broadcast({"type": "workflow_step_log", "run_id": run_id, "step_id": step_id, "line": clean})

    def _collect_inputs(
        self,
        step: dict[str, Any],
        edges: list[dict[str, Any]],
        step_outputs: dict[str, dict[str, list[str]]],
        root_target: str,
    ) -> list[str]:
        mode = step.get("input_mode", "target")
        max_n = int(step.get("max_inputs") or 50)
        if mode == "target":
            return [root_target]

        parent_edges = [e for e in edges if e.get("to") == step["id"]]
        items: list[str] = []
        seen: set[str] = set()
        key = "hosts" if mode == "from_prev_hosts" else "urls" if mode == "from_prev_urls" else "ips"

        sources = [e["from"] for e in parent_edges] if parent_edges else list(step_outputs.keys())
        for pid in sources:
            out = step_outputs.get(pid) or {}
            vals = out.get(key) or []
            # Smart fallback: if urls requested and only hosts exist, wrap with https://
            if not vals and key == "urls" and out.get("hosts"):
                vals = [f"https://{h}" for h in out["hosts"]]
            # If hosts requested and only urls exist, extract hostnames
            if not vals and key == "hosts" and out.get("urls"):
                vals = [
                    (urllib.parse.urlparse(u).hostname or "").lower()
                    for u in out["urls"]
                    if urllib.parse.urlparse(u).hostname
                ]
            for v in vals:
                lv = v.lower().strip()
                if lv and lv not in seen:
                    seen.add(lv)
                    items.append(v.strip())
                    if len(items) >= max_n:
                        return items
        if not items:
            # Always keep pipeline useful by falling back to root target if upstream step skipped/empty
            return [root_target]
        return items

    def _build_step_params(self, tool_id: str, inputs: list[str], overrides: dict[str, Any], root_target: str) -> dict[str, Any]:
        params = dict(overrides or {})
        primary = inputs[0] if inputs else root_target
        if tool_id in ("subfinder", "assetfinder", "amass", "theharvester", "chaos"):
            params.setdefault("domain", primary)
        elif tool_id == "gau":
            dom = (urllib.parse.urlparse(primary).hostname if primary.lower().startswith(("http://", "https://")) else primary) or root_target
            params.setdefault("domain", dom)
        elif tool_id == "dnsx":
            params.setdefault("targets", "\n".join(inputs))
            params.setdefault("rec_a", True)
        elif tool_id == "httpx":
            targets = [x if x.lower().startswith(("http://", "https://")) else f"https://{x}" for x in inputs]
            params.setdefault("targets", "\n".join(targets))
            params.setdefault("status_code", True)
            params.setdefault("title", True)
        elif tool_id == "tlsx":
            # tlsx accepts one host cleanly; run against first resolved host (or loop handled in worker)
            host = (urllib.parse.urlparse(primary).hostname if primary.lower().startswith(("http://", "https://")) else primary) or root_target
            params.setdefault("host", host)
            params.setdefault("port", 443)
            params.setdefault("san", True)
            params.setdefault("cn", True)
        elif tool_id == "cdncheck":
            params.setdefault("targets", "\n".join(inputs))
            params.setdefault("resp", True)
        elif tool_id in ("katana", "photon"):
            url = primary if primary.lower().startswith(("http://", "https://")) else f"https://{primary}"
            params.setdefault("url", url)
        elif tool_id == "rdap-inspector":
            params.setdefault("target", primary)
            params.setdefault("mode", "all")
        elif tool_id in ("sherlock", "maigret", "enola"):
            params.setdefault("username", primary)
        elif tool_id == "instaloader":
            params.setdefault("username", primary)
            params.setdefault("mode", "profile")
        elif tool_id == "socialscan":
            params.setdefault("query", primary)
        elif tool_id in ("holehe", "h8mail", "mosint"):
            params.setdefault("email", primary)
        elif tool_id == "phoneinfoga":
            params.setdefault("number", primary)
        elif tool_id == "uncover":
            params.setdefault("query", f"hostname:{primary}")
        elif tool_id == "shodan":
            params.setdefault("target", primary)
        elif tool_id == "greynoise":
            params.setdefault("ip", primary)
        return params

    def _extract_step_output(self, tool_id: str, line: str, root_target: str, extracted: dict[str, set[str]]) -> list[dict[str, Any]]:
        clean = line.strip()
        if not clean or clean.startswith("$ "):
            return []
        findings: list[dict[str, Any]] = []
        info = get_source_info(tool_id)
        src_name = info["name"] if info else tool_id
        dom = root_target.lower().strip(".") if DOMAIN_RE.match(root_target.lower()) else ""

        if tool_id in ("crtsh", "subfinder", "assetfinder", "amass", "chaos", "theharvester"):
            if dom:
                for h in extract_subdomains(clean, dom):
                    extracted["hosts"].add(h)
                    findings.append({"value": h, "kind": "Host", "meta": "", "sources": [src_name]})
            for ip in IPV4_RE.findall(clean):
                if not ip.startswith(("0.", "127.")):
                    extracted["ips"].add(ip)
                    findings.append({"value": ip, "kind": "IP", "meta": "", "sources": [src_name]})
            return findings

        if tool_id == "dnsx":
            if dom:
                for h in extract_subdomains(clean, dom):
                    extracted["hosts"].add(h)
            for ip in IPV4_RE.findall(clean):
                if not ip.startswith(("0.", "127.")):
                    extracted["ips"].add(ip)
                    findings.append({"value": ip, "kind": "IP", "meta": clean[:120], "sources": [src_name]})
            if "[" in clean and "." in clean:
                findings.append({"value": clean[:200], "kind": "Record", "meta": "", "sources": [src_name]})
            return findings

        if tool_id == "httpx":
            for raw in URL_RE.findall(clean):
                if any(bad in raw.lower() for bad in IGNORED_URL_FRAGMENTS):
                    continue
                u = _canonical_url(raw)
                extracted["urls"].add(u)
                host = (urllib.parse.urlparse(u).hostname or "").lower()
                if host:
                    extracted["hosts"].add(host)
                findings.append({"value": u, "kind": "HTTP", "meta": clean.replace(raw, "").strip()[:140], "sources": [src_name]})
            return findings

        if tool_id == "tlsx":
            if "[" in clean or "." in clean:
                findings.append({"value": clean[:200], "kind": "TLS", "meta": "", "sources": [src_name]})
                if dom:
                    for h in extract_subdomains(clean, dom):
                        extracted["hosts"].add(h)
            return findings

        if tool_id == "cdncheck":
            if "[" in clean or "cdn" in clean.lower() or "waf" in clean.lower() or "cloud" in clean.lower():
                findings.append({"value": clean[:200], "kind": "CDN / WAF", "meta": "", "sources": [src_name]})
            return findings

        if tool_id in ("gau", "katana", "photon"):
            for raw in URL_RE.findall(clean):
                if any(bad in raw.lower() for bad in IGNORED_URL_FRAGMENTS):
                    continue
                u = _canonical_url(raw)
                extracted["urls"].add(u)
                findings.append({"value": u, "kind": "URL", "meta": "", "sources": [src_name]})
            return findings

        if tool_id == "instaloader":
            m_prof = re.match(r"^\[\+\]\s*Profile:\s*(https?://\S+)", clean, re.I)
            if m_prof:
                u = _canonical_url(m_prof.group(1))
                extracted["urls"].add(u)
                findings.append({"value": u, "kind": "instagram.com", "meta": "", "sources": [src_name]})
                return findings
            m_bio = re.match(r"^\[\+\]\s*(Bio Link|Bio Email|Bio Mention|Post Location)\s*\(([^)]+)\):\s*(.+)$", clean, re.I)
            if m_bio:
                kind_lbl = m_bio.group(1)
                owner_meta = m_bio.group(2).strip()
                val = m_bio.group(3).strip()
                if val.lower().startswith(("http://", "https://")):
                    val = _canonical_url(val)
                    extracted["urls"].add(val)
                findings.append({"value": val[:300], "kind": kind_lbl, "meta": owner_meta, "sources": [src_name]})
                return findings
            m_ext = re.match(r"^External URL:\s*(https?://\S+)", clean, re.I)
            if m_ext:
                u = _canonical_url(m_ext.group(1))
                extracted["urls"].add(u)
                findings.append({"value": u, "kind": "Bio Link", "meta": f"instagram:@{root_target.lstrip('@')}", "sources": [src_name]})
            return findings

        if tool_id in ("sherlock", "maigret", "enola", "socialscan"):
            for raw in URL_RE.findall(clean):
                if any(bad in raw.lower() for bad in IGNORED_URL_FRAGMENTS) or "not found" in clean.lower() or clean.startswith("[-]"):
                    continue
                u = _canonical_url(raw)
                extracted["urls"].add(u)
                host = (urllib.parse.urlparse(u).hostname or "").lower().removeprefix("www.")
                findings.append({"value": u, "kind": host or "Profile", "meta": "", "sources": [src_name]})
            if tool_id == "socialscan" and "unavailable" in clean.lower():
                m = re.match(r"^\s*([A-Za-z0-9._-]+)\s*:\s*Unavailable", clean, re.I)
                if m:
                    findings.append({"value": f"{m.group(1)} (registered)", "kind": "Registered", "meta": "Signup API match", "sources": [src_name]})
            return findings

        if tool_id == "holehe" and clean.startswith("[+]"):
            svc = clean[3:].strip().split()[0].lower()
            if svc and "." in svc and "email" not in svc:
                findings.append({"value": svc, "kind": "Registered", "meta": "holehe", "sources": [src_name]})
            return findings

        if tool_id in ("h8mail", "mosint"):
            if any(k in clean.lower() for k in ("found", "breach", "registered")) and not clean.startswith("[~]"):
                findings.append({"value": clean[:180], "kind": "Mention", "meta": tool_id, "sources": [src_name]})
            return findings

        if tool_id == "rdap-inspector":
            for ip in IPV4_RE.findall(clean):
                if not ip.startswith(("0.", "127.")):
                    extracted["ips"].add(ip)
                    findings.append({"value": ip, "kind": "IP", "meta": "", "sources": [src_name]})
            if any(clean.startswith(p) for p in ("nameserver:", "A ", "AAAA ", "MX ", "NS ", "TXT ", "subject:", "issuer:")):
                findings.append({"value": clean[:200], "kind": "Record", "meta": "", "sources": [src_name]})
            return findings

        # Generic fallback
        for raw in URL_RE.findall(clean):
            extracted["urls"].add(_canonical_url(raw))
            findings.append({"value": _canonical_url(raw), "kind": "URL", "meta": "", "sources": [src_name]})
        for ip in IPV4_RE.findall(clean):
            if not ip.startswith(("0.", "127.")):
                extracted["ips"].add(ip)
                findings.append({"value": ip, "kind": "IP", "meta": "", "sources": [src_name]})
        return findings

    def _run_worker(
        self,
        run_id: str,
        ordered: list[dict[str, Any]],
        edges: list[dict[str, Any]],
        root_target: str,
        stop_ev: threading.Event,
    ) -> None:
        t0 = time.time()
        step_outputs: dict[str, dict[str, list[str]]] = {}
        findings_map: dict[str, dict[str, Any]] = {}

        def merge_finding(f: dict[str, Any]) -> None:
            k = canonical_finding_key(f)
            if not k or k.endswith(":"):
                return
            if k in findings_map:
                cur = findings_map[k]
                for s in f.get("sources") or []:
                    if s not in cur["sources"]:
                        cur["sources"].append(s)
            else:
                findings_map[k] = dict(f)

        failed_fatal = False
        for step in ordered:
            if stop_ev.is_set():
                with self._lock:
                    self._runs[run_id]["step_states"][step["id"]]["status"] = "skipped"
                    self._runs[run_id]["step_states"][step["id"]]["reason"] = "Stopped"
                continue

            sid = step["id"]
            tid = step["tool_id"]
            inputs = self._collect_inputs(step, edges, step_outputs, root_target)
            if self.security is not None and inputs:
                inp_kind = "url" if step.get("input_mode") == "from_prev_urls" else ("ip" if step.get("input_mode") == "from_prev_ips" else "auto")
                if tid in ("subfinder", "assetfinder", "amass", "theharvester", "chaos", "gau", "crtsh"):
                    inp_kind = "domain"
                elif tid in ("sherlock", "maigret", "enola"):
                    inp_kind = "username"
                elif tid in ("holehe", "h8mail", "mosint"):
                    inp_kind = "email"
                elif tid == "phoneinfoga":
                    inp_kind = "phone"
                allowed_inputs, blocked_inputs = self.security.filter_targets(inputs, kind=inp_kind)
                for bv in blocked_inputs[:25]:
                    self._append_step_log(run_id, sid, f"[policy] Skipped blocked target '{bv['target']}': {bv['reason']}")
                inputs = allowed_inputs
                if not inputs:
                    with self._lock:
                        st_rec = self._runs[run_id]["step_states"][sid]
                        st_rec["status"] = "skipped"
                        st_rec["reason"] = "Blocked by security policy"
                        st_rec["duration_s"] = 0.0
                    self._emit_run(run_id)
                    continue
            st_t0 = time.time()
            extracted: dict[str, set[str]] = {"hosts": set(), "urls": set(), "ips": set()}

            with self._lock:
                st_rec = self._runs[run_id]["step_states"][sid]
                st_rec["status"] = "running"
                st_rec["input_count"] = len(inputs)
            self._emit_run(run_id)

            try:
                if tid == "crtsh":
                    dom = ((urllib.parse.urlparse(inputs[0]).hostname or "") if inputs[0].lower().startswith(("http://", "https://")) else inputs[0]).lower().rstrip(".")
                    if not DOMAIN_RE.match(dom):
                        raise ValueError(f"Invalid domain for crt.sh: {dom}")
                    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(dom)}&output=json"
                    self._append_step_log(run_id, sid, f"$ GET {url}")
                    status_code, raw_body = safe_get_json(
                        url,
                        headers={"User-Agent": "OSINT/1.0"},
                        timeout=20.0,
                        security=None,
                        allow_allowlist_bypass=True,
                        allow_loopback_direct=False,
                    )
                    if status_code != 200:
                        raise RuntimeError(f"crt.sh returned HTTP {status_code}")
                    data = json.loads(raw_body.decode("utf-8", errors="replace"))
                    if not isinstance(data, list):
                        raise RuntimeError("crt.sh returned an unexpected JSON payload.")
                    for entry in data:
                        if stop_ev.is_set():
                            break
                        if not isinstance(entry, dict):
                            continue
                        for name in str(entry.get("name_value") or "").splitlines():
                            host = name.strip().lower().lstrip("*.").rstrip(".")
                            if host and (host == dom or host.endswith("." + dom)):
                                extracted["hosts"].add(host)
                                merge_finding({"value": host, "kind": "Host", "meta": "CT Log", "sources": ["crt.sh"]})
                    self._append_step_log(run_id, sid, f"[+] Found {len(extracted['hosts'])} unique hosts from crt.sh")
                    final_step_status = "stopped" if stop_ev.is_set() else "completed"
                elif tid == "rdap-inspector":
                    params = self._build_step_params(tid, inputs, step.get("params") or {}, root_target)
                    if self.security is not None:
                        try:
                            self.security.check_tool_params(tid, params)
                        except SecurityPolicyError as exc:
                            self._append_step_log(run_id, sid, f"[policy] Skipped {tid} params: {exc}")
                            with self._lock:
                                st_rec = self._runs[run_id]["step_states"][sid]
                                st_rec["status"] = "skipped"
                                st_rec["reason"] = "Blocked by security policy"
                                st_rec["duration_s"] = round(time.time() - st_t0, 2)
                            self._emit_run(run_id)
                            continue
                    def _emit(
                        line: str,
                        _sid: str = sid,
                        _tid: str = tid,
                        _ext: dict[str, set[str]] = extracted,
                    ) -> None:
                        self._append_step_log(run_id, _sid, line)
                        for f in self._extract_step_output(_tid, line, root_target, _ext):
                            merge_finding(f)
                    run_builtin_lookup(params, _emit, security=self.security)
                    final_step_status = "stopped" if stop_ev.is_set() else "completed"
                else:
                    spec = get_tool(tid)
                    if not spec:
                        raise ValueError(f"Unknown tool: {tid}")
                    st_info = self.installer.get_status(tid)
                    if spec.install_type != "builtin" and st_info.get("status") != "installed":
                        if step.get("skip_if_missing", True):
                            self._append_step_log(run_id, sid, f"[warn] {spec.name} is not installed — skipping step.")
                            with self._lock:
                                st_rec = self._runs[run_id]["step_states"][sid]
                                st_rec["status"] = "skipped"
                                st_rec["reason"] = "Not installed"
                                st_rec["duration_s"] = round(time.time() - st_t0, 2)
                            self._emit_run(run_id)
                            continue
                        raise RuntimeError(f"{spec.name} is not installed.")
                    if spec.install_type != "builtin" and hasattr(self.installer, "verify_before_run"):
                        st_info = self.installer.verify_before_run(tid)
                    configured = self.key_store.configured_set() if self.key_store is not None else set()
                    if spec.byok_required and spec.byok_keys and not any(k in configured for k in spec.byok_keys):
                        vault_locked = bool(self.key_store is not None and hasattr(self.key_store, "is_locked") and self.key_store.is_locked())
                        msg = (
                            f"[warn] {spec.name} requires BYOK key, but API key vault is locked — skipping step."
                            if vault_locked
                            else f"[warn] {spec.name} requires BYOK key — skipping step."
                        )
                        self._append_step_log(run_id, sid, msg)
                        with self._lock:
                            st_rec = self._runs[run_id]["step_states"][sid]
                            st_rec["status"] = "skipped"
                            st_rec["reason"] = "Vault locked" if vault_locked else "API key not set"
                            st_rec["duration_s"] = round(time.time() - st_t0, 2)
                        self._emit_run(run_id)
                        continue

                    # For single-target tools when multiple inputs arrive (like tlsx/katana), cap cleanly.
                    if tid in ("tlsx", "katana", "photon") and len(inputs) > 1:
                        cap = 6 if tid == "tlsx" else 3
                        batch_inputs = inputs[:cap]
                    else:
                        batch_inputs = [inputs[0]] if tid not in ("dnsx", "httpx", "cdncheck") else inputs

                    env_keys = self.key_store.env_for_keys(spec.byok_keys) if (self.key_store is not None and spec.byok_keys) else None
                    env = build_sanitized_env(extra={"PYTHONUNBUFFERED": "1", "NO_COLOR": "1"}, inject_keys=env_keys, allow_network=True)

                    rc_any_ok = False
                    last_rc = 0
                    ran_any = False
                    blocked_any = False
                    timed_out = False
                    for bi, inp in enumerate(batch_inputs):
                        if stop_ev.is_set():
                            break
                        cur_inputs = inputs if tid in ("dnsx", "httpx", "cdncheck") else [inp]
                        params = self._build_step_params(tid, cur_inputs, step.get("params") or {}, root_target)
                        if self.security is not None:
                            try:
                                self.security.check_tool_params(tid, params)
                            except SecurityPolicyError as exc:
                                blocked_any = True
                                self._append_step_log(run_id, sid, f"[policy] Skipped {tid} params: {exc}")
                                continue
                        ran_any = True
                        run_tag = f"wf_{run_id}_{sid}_{bi}"
                        temp_targets = self.temp_dir / f"targets_{run_tag}.txt"
                        try:
                            cmd, cwd = build_command(
                                spec,
                                params,
                                st_info,
                                run_id=run_tag,
                                temp_dir=self.temp_dir,
                                outputs_dir=self.outputs_dir,
                                upload_resolver=self.upload_resolver,
                            )
                            self._append_step_log(run_id, sid, f"$ {' '.join(cmd)}")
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
                            with self._lock:
                                self._procs.setdefault(run_id, []).append(proc)
                            remaining_s = max(0.1, STEP_TIMEOUT_S - (time.time() - st_t0))
                            timed_out_ev = threading.Event()
                            if stop_ev.is_set():
                                terminate_process_tree(proc)

                            def _on_step_timeout(p: subprocess.Popen[str] = proc, ev: threading.Event = timed_out_ev) -> None:
                                ev.set()
                                terminate_process_tree(p)

                            timer = threading.Timer(remaining_s, _on_step_timeout)
                            timer.daemon = True
                            if not stop_ev.is_set():
                                timer.start()
                            try:
                                if proc.stdout is None:
                                    raise RuntimeError("Failed to capture tool stdout.")
                                if not stop_ev.is_set():
                                    for line in proc.stdout:
                                        if stop_ev.is_set():
                                            terminate_process_tree(proc)
                                            break
                                        if timed_out_ev.is_set() or time.time() - st_t0 > STEP_TIMEOUT_S:
                                            timed_out_ev.set()
                                            terminate_process_tree(proc)
                                            break
                                        clean = ANSI_RE.sub("", line).rstrip("\r\n")
                                        if not clean:
                                            continue
                                        self._append_step_log(run_id, sid, clean)
                                        for f in self._extract_step_output(tid, clean, root_target, extracted):
                                            merge_finding(f)
                                if timed_out_ev.is_set() and not stop_ev.is_set():
                                    timed_out = True
                                    self._append_step_log(run_id, sid, f"[warn] Step timed out after {STEP_TIMEOUT_S}s.")
                                try:
                                    last_rc = proc.wait(timeout=10)
                                except subprocess.TimeoutExpired:
                                    terminate_process_tree(proc)
                                    last_rc = proc.wait(timeout=5)
                            finally:
                                timer.cancel()
                                if proc.poll() is None:
                                    terminate_process_tree(proc)
                                if proc.stdout is not None:
                                    try:
                                        proc.stdout.close()
                                    except OSError:
                                        pass
                            if last_rc == 0 and not timed_out_ev.is_set():
                                rc_any_ok = True
                        finally:
                            temp_targets.unlink(missing_ok=True)
                    if stop_ev.is_set():
                        final_step_status = "stopped"
                    elif blocked_any and not ran_any:
                        with self._lock:
                            st_rec = self._runs[run_id]["step_states"][sid]
                            st_rec["status"] = "skipped"
                            st_rec["reason"] = "Blocked by security policy"
                            st_rec["duration_s"] = round(time.time() - st_t0, 2)
                        self._emit_run(run_id)
                        continue
                    elif timed_out and not rc_any_ok:
                        final_step_status = "failed"
                    else:
                        final_step_status = "completed" if (rc_any_ok or (ran_any and last_rc == 0 and not timed_out)) else "failed"
            except Exception as exc:
                self._append_step_log(run_id, sid, f"[error] {exc}")
                final_step_status = "failed"
                if not step.get("continue_on_error", True):
                    failed_fatal = True

            out_dict = {
                "hosts": sorted(extracted["hosts"]),
                "urls": sorted(extracted["urls"]),
                "ips": sorted(extracted["ips"]),
            }
            step_outputs[sid] = out_dict
            out_count = len(out_dict["hosts"]) + len(out_dict["urls"]) + len(out_dict["ips"])
            with self._lock:
                st_rec = self._runs[run_id]["step_states"][sid]
                st_rec["status"] = final_step_status
                st_rec["output_count"] = out_count
                st_rec["extracted"] = out_dict
                st_rec["duration_s"] = round(time.time() - st_t0, 2)
                self._runs[run_id]["findings"] = sort_findings(list(findings_map.values()))
                self._persist_run(self._runs[run_id])
            self._emit_run(run_id)
            if failed_fatal:
                break

        with self._lock:
            r = self._runs.get(run_id)
            if r:
                r["status"] = "stopped" if stop_ev.is_set() else ("failed" if failed_fatal else "completed")
                r["finished_at"] = _now_iso()
                r["duration_s"] = round(time.time() - t0, 2)
                r["findings"] = sort_findings(list(findings_map.values()))
                self._persist_run(r)
                final_snap = json.loads(json.dumps(r))
            else:
                final_snap = None
            self._stop_flags.pop(run_id, None)
            self._procs.pop(run_id, None)
        self._emit_run(run_id)
        if final_snap and self.on_complete is not None:
            try:
                self.on_complete(final_snap)
            except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, RuntimeError) as exc:
                logger.warning("Workflow run %s on_complete callback failed: %s", run_id, exc)

    def clear_custom(self) -> int:
        with self._lock:
            if any(r.get("status") == "running" for r in self._runs.values()):
                raise RuntimeError("Stop active workflow runs first.")
            n = len(self._custom)
            self._custom.clear()
            if self.storage is not None:
                self.storage.clear("workflows")
                self.workflows_file.unlink(missing_ok=True)
            else:
                self._save_workflows()
            return n

    def clear_runs(self) -> int:
        with self._lock:
            if any(r.get("status") == "running" for r in self._runs.values()):
                raise RuntimeError("Stop active workflow runs first.")
            n = len(self._runs)
            self._runs.clear()
            if self.storage is not None:
                self.storage.clear("workflow_runs")
                self.runs_file.unlink(missing_ok=True)
            else:
                self._save_runs()
            return n

    def shutdown(self) -> None:
        with self._lock:
            ids = list(self._stop_flags.keys())
        for rid in ids:
            self.stop_run(rid)
