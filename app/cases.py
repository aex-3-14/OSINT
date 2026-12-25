"""Cases / Investigations store, entity relationship graph builder, and cross-history search."""

from __future__ import annotations

import ipaddress
import math
import re
import threading
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Any

from .correlation import correlate_case_graph
from .platform_utils import load_json_safe, write_private_json
from .probability import (
    canonical_finding_key,
    detect_target_type,
    enrich_finding,
    get_pivot_catalog,
    is_ai_finding,
    safe_http_url,
    sort_findings,
)

IPV4_FULL_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_MAX_FINDINGS_PER_CASE = 2000
_MAX_NOTES_PER_CASE = 500
_MAX_LINKS_PER_CASE = 500


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _finite_conf(val: Any, fallback: float | None = None) -> float | None:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return fallback
    f = float(val)
    if not math.isfinite(f):
        return fallback
    if f > 1.0:
        f = f / 100.0
    return max(0.0, min(1.0, f))


def _clean_sources(raw: Any, *, default: list[str] | None = None, limit: int = 30) -> list[str]:
    if not isinstance(raw, (list, tuple, set)):
        return list(default) if default is not None else []
    seen: set[str] = set()
    out: list[str] = []
    for item in raw:
        s = str(item or "").strip()[:80]
        if s and s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= limit:
                break
    if not out and default is not None:
        return list(default)
    return out


def _sanitize_links(raw: Any) -> dict[str, str] | None:
    if not isinstance(raw, dict):
        return None
    out: dict[str, str] = {}
    for k, v in raw.items():
        if len(out) >= 12:
            break
        key = str(k or "").strip()[:40]
        url = safe_http_url(str(v or ""))
        if key and url:
            out[key] = url
    return out or None


def _normalize_finding(raw_f: dict[str, Any], *, default_sources: list[str] | None = None) -> dict[str, Any]:
    entry = dict(raw_f)
    entry["value"] = str(raw_f.get("value") or "").strip()[:2000]
    entry["kind"] = str(raw_f.get("kind") or "hit").strip()[:60]
    entry["meta"] = str(raw_f.get("meta") or "").strip()[:1000]
    entry["sources"] = _clean_sources(raw_f.get("sources"), default=default_sources)
    conf = _finite_conf(raw_f.get("confidence"))
    if conf is not None:
        entry["confidence"] = conf
    else:
        entry.pop("confidence", None)
    if raw_f.get("ai_scored") is True or raw_f.get("is_ai_probability") is True or is_ai_finding(raw_f):
        entry["ai_scored"] = True
    elif raw_f.get("ai_scored") is False or raw_f.get("is_ai_probability") is False:
        entry["ai_scored"] = False
    links = _sanitize_links(raw_f.get("links"))
    if links:
        entry["links"] = links
    else:
        entry.pop("links", None)
    if "target_url" in entry:
        t_url = safe_http_url(str(entry.get("target_url") or ""))
        if t_url:
            entry["target_url"] = t_url
        else:
            entry.pop("target_url", None)
    return entry


def _valid_ipv4(raw: str) -> str:
    try:
        return str(ipaddress.IPv4Address(str(raw or "").strip()))
    except ipaddress.AddressValueError:
        return ""


def _extract_domain(raw: str) -> str:
    text = str(raw or "").strip()
    if text.lower().startswith(("http://", "https://")):
        try:
            host = (urllib.parse.urlparse(text).hostname or "").lower().removeprefix("www.").rstrip(".")
            return host
        except ValueError:
            return ""
    return text.lower().removeprefix("*.").rstrip(".")


def _normalize_tags(raw: Any) -> list[str]:
    if isinstance(raw, str):
        items = re.split(r"[,;\s]+", raw)
    elif isinstance(raw, list):
        items = [str(x) for x in raw]
    else:
        items = []
    out: list[str] = []
    seen: set[str] = set()
    for it in items:
        t = re.sub(r"[^a-zA-Z0-9._\-]", "", it.strip().lstrip("#")).lower()[:32]
        if t and t not in seen:
            seen.add(t)
            out.append(t)
    return out[:25]


class CaseStore:
    """Manages investigations, linked runs/searches/workflows, notes, tags, findings, and entity graphs."""

    def __init__(self, path: Path, installer: Any = None, key_store: Any = None, storage: Any = None) -> None:
        self.path = path
        self.installer = installer
        self.key_store = key_store
        self.storage = storage
        self._lock = threading.Lock()
        self._cases: dict[str, dict[str, Any]] = {}
        self._load()

    @staticmethod
    def _fts_text(c: dict[str, Any]) -> tuple[str, str]:
        title = f"{c.get('title', '')} {c.get('target', '')}".strip()
        notes = " ".join(str(n.get("text") or "") for n in (c.get("notes") or []))
        findings = " ".join(str(f.get("value") or "") for f in (c.get("findings") or [])[:200])
        tags = " ".join(str(t) for t in (c.get("tags") or []))
        body = " ".join(p for p in [c.get("description", ""), tags, notes, findings] if p)
        return title, body

    def _persist_case(self, c: dict[str, Any]) -> None:
        if self.storage is not None:
            title, body = self._fts_text(c)
            self.storage.put("cases", c["id"], c, sort_key=str(c.get("updated_at") or ""), title=title, body=body)
        else:
            self._save()

    def _load(self) -> None:
        if self.storage is not None:
            self.storage.migrate_json_if_needed(
                "cases",
                self.path,
                id_fn=lambda x: str(x.get("id") or ""),
                sort_fn=lambda x: str(x.get("updated_at") or ""),
                text_fn=self._fts_text,
            )
            raw = self.storage.list("cases", limit=2000)
        else:
            raw = load_json_safe(self.path, [])
        if isinstance(raw, list):
            for item in raw:
                if isinstance(item, dict) and item.get("id"):
                    for list_key in ("tags", "notes", "run_ids", "search_ids", "workflow_run_ids", "findings"):
                        if not isinstance(item.get(list_key), list):
                            item[list_key] = []
                    item.setdefault("status", "active")
                    self._cases[item["id"]] = item

    def _save(self) -> None:
        items = sorted(self._cases.values(), key=lambda c: c.get("updated_at", ""), reverse=True)
        write_private_json(self.path, items)

    def create_case(self, payload: dict[str, Any]) -> dict[str, Any]:
        target = str(payload.get("target") or "").strip()[:256]
        title = str(payload.get("title") or "").strip()[:140]
        if not title and not target:
            raise ValueError("Provide a case title or target.")
        if not title:
            title = f"Investigation: {target}"
        target_type = str(payload.get("target_type") or "").strip().lower()
        if target_type not in ("person", "domain", "email", "username", "ip", "phone", "other"):
            target_type = detect_target_type(target)
        now = _now_iso()
        cid = uuid.uuid4().hex[:12]
        case: dict[str, Any] = {
            "id": cid,
            "title": title,
            "target": target,
            "target_type": target_type,
            "status": str(payload.get("status") or "active").lower() if str(payload.get("status") or "active").lower() in ("active", "closed", "archived") else "active",
            "tags": _normalize_tags(payload.get("tags")),
            "description": str(payload.get("description") or "").strip()[:4000],
            "notes": [],
            "run_ids": [],
            "search_ids": [],
            "workflow_run_ids": [],
            "findings": [],
            "created_at": now,
            "updated_at": now,
        }
        initial_note = str(payload.get("initial_note") or "").strip()[:4000]
        if initial_note:
            case["notes"].append({
                "id": uuid.uuid4().hex[:8],
                "text": initial_note,
                "pinned": True,
                "created_at": now,
                "updated_at": now,
            })
        with self._lock:
            self._cases[cid] = case
            self._persist_case(case)
            return self._summary(case)

    def _summary(self, c: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": c["id"],
            "title": c["title"],
            "target": c["target"],
            "target_type": c["target_type"],
            "status": c["status"],
            "tags": list(c.get("tags") or []),
            "description": c.get("description") or "",
            "notes_count": len(c.get("notes") or []),
            "runs_count": len(c.get("run_ids") or []),
            "searches_count": len(c.get("search_ids") or []),
            "workflow_runs_count": len(c.get("workflow_run_ids") or []),
            "findings_count": len(c.get("findings") or []),
            "created_at": c.get("created_at"),
            "updated_at": c.get("updated_at"),
        }

    def list_cases(self, *, query: str = "", tag: str = "", status: str = "") -> list[dict[str, Any]]:
        q = query.strip().lower()
        tg = tag.strip().lstrip("#").lower()
        st = status.strip().lower()
        with self._lock:
            out = []
            for c in sorted(self._cases.values(), key=lambda x: x.get("updated_at", ""), reverse=True):
                if st and st != "all" and c.get("status") != st:
                    continue
                if tg and tg not in [t.lower() for t in (c.get("tags") or [])]:
                    continue
                if q:
                    hay = " ".join([
                        c.get("title", ""),
                        c.get("target", ""),
                        c.get("description", ""),
                        " ".join(c.get("tags") or []),
                        " ".join(n.get("text", "") for n in (c.get("notes") or [])),
                        " ".join(f.get("value", "") for f in (c.get("findings") or [])[:200]),
                    ]).lower()
                    if q not in hay:
                        continue
                out.append(self._summary(c))
            return out

    def all_tags(self) -> list[str]:
        with self._lock:
            tags: set[str] = set()
            for c in self._cases.values():
                for t in c.get("tags") or []:
                    tags.add(t)
            return sorted(tags)

    def get_case_raw(self, case_id: str) -> dict[str, Any] | None:
        with self._lock:
            c = self._cases.get(case_id)
            if not c:
                return None
            return json_clone(c)

    def get_case_hydrated(
        self,
        case_id: str,
        *,
        runner: Any = None,
        aggregator: Any = None,
        workflows: Any = None,
    ) -> dict[str, Any] | None:
        raw = self.get_case_raw(case_id)
        if not raw:
            return None

        runs = []
        if runner is not None:
            use_summary = hasattr(runner, "get_run_summary")
            for rid in raw.get("run_ids") or []:
                if use_summary:
                    rs = runner.get_run_summary(rid)
                    if rs:
                        runs.append(rs)
                else:
                    r = runner.get_run(rid)
                    if r:
                        runs.append({k: v for k, v in r.items() if k != "logs"} | {"log_count": len(r.get("logs") or [])})
        searches = []
        if aggregator is not None:
            for sid in raw.get("search_ids") or []:
                try:
                    s = aggregator.get_search(sid, include_logs=False)
                except TypeError:
                    s = aggregator.get_search(sid)
                if s:
                    searches.append({k: v for k, v in s.items() if k != "logs"})
        wruns = []
        if workflows is not None:
            for wid in raw.get("workflow_run_ids") or []:
                wr = workflows.get_run(wid)
                if wr:
                    wruns.append(wr)

        merged_findings = self._merge_findings(raw.get("findings") or [], searches=searches, wruns=wruns)
        raw["runs"] = runs
        raw["searches"] = searches
        raw["workflow_runs"] = wruns
        raw["findings"] = merged_findings
        # Keep pinned first, then newest first within each group.
        notes = [n for n in (raw.get("notes") or []) if isinstance(n, dict)]
        pinned = sorted([n for n in notes if n.get("pinned")], key=lambda n: str(n.get("created_at") or ""), reverse=True)
        unpinned = sorted([n for n in notes if not n.get("pinned")], key=lambda n: str(n.get("created_at") or ""), reverse=True)
        raw["notes"] = pinned + unpinned
        raw["graph"] = self.build_graph(raw)
        return raw

    def _merge_findings(
        self,
        stored: list[dict[str, Any]],
        *,
        searches: list[dict[str, Any]] | None = None,
        wruns: list[dict[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        by_key: dict[str, dict[str, Any]] = {}

        def ingest(f: Any, origin_type: str = "", origin_id: str = "") -> None:
            if not isinstance(f, dict):
                return
            key = canonical_finding_key(f)
            if not key or key.endswith(":"):
                return
            srcs = _clean_sources(f.get("sources"))
            f_conf = _finite_conf(f.get("confidence"))
            if key in by_key:
                cur = by_key[key]
                cur_srcs = _clean_sources(cur.get("sources"))
                for s in srcs:
                    if s not in cur_srcs and len(cur_srcs) < 30:
                        cur_srcs.append(s)
                cur["sources"] = cur_srcs
                cur_conf = _finite_conf(cur.get("confidence"), 0.0) or 0.0
                if f_conf is not None and f_conf > cur_conf:
                    cur["confidence"] = f_conf
                if f.get("ai_scored") is True or f.get("is_ai_probability") is True or is_ai_finding(f):
                    cur["ai_scored"] = True
                if not cur.get("meta") and f.get("meta"):
                    cur["meta"] = str(f["meta"]).strip()[:1000]
                if not cur.get("links") and f.get("links"):
                    links = _sanitize_links(f.get("links"))
                    if links:
                        cur["links"] = links
            else:
                entry = _normalize_finding(f)
                entry.setdefault("id", uuid.uuid4().hex[:8])
                entry["sources"] = srcs
                if origin_type and not entry.get("origin_type"):
                    entry["origin_type"] = origin_type
                if origin_id and not entry.get("origin_id"):
                    entry["origin_id"] = origin_id
                by_key[key] = entry

        for f in stored:
            ingest(f)
        for s in searches or []:
            for r in s.get("results") or []:
                ingest(r, "search", s.get("id", ""))
        for wr in wruns or []:
            for r in wr.get("findings") or []:
                ingest(r, "workflow", wr.get("id", ""))

        return sort_findings(list(by_key.values()))

    def update_case(self, case_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        with self._lock:
            c = self._cases.get(case_id)
            if not c:
                return None
            if "title" in patch:
                t = str(patch["title"] or "").strip()[:140]
                if t:
                    c["title"] = t
            if "target" in patch:
                tgt = str(patch["target"] or "").strip()[:256]
                c["target"] = tgt
                if "target_type" not in patch:
                    c["target_type"] = detect_target_type(tgt)
            if "target_type" in patch:
                tt = str(patch["target_type"] or "").strip().lower()
                if tt in ("person", "domain", "email", "username", "ip", "phone", "other"):
                    c["target_type"] = tt
            if "status" in patch:
                st = str(patch["status"] or "").strip().lower()
                if st in ("active", "closed", "archived"):
                    c["status"] = st
            if "tags" in patch:
                c["tags"] = _normalize_tags(patch["tags"])
            if "description" in patch:
                c["description"] = str(patch["description"] or "").strip()[:4000]
            c["updated_at"] = _now_iso()
            self._persist_case(c)
            return self._summary(c)

    def delete_case(self, case_id: str) -> bool:
        with self._lock:
            if case_id not in self._cases:
                return False
            del self._cases[case_id]
            if self.storage is not None:
                self.storage.delete("cases", case_id)
            else:
                self._save()
            return True

    def add_note(self, case_id: str, text: str, pinned: bool = False) -> dict[str, Any] | None:
        clean = str(text or "").strip()[:4000]
        if not clean:
            raise ValueError("Note text cannot be empty.")
        now = _now_iso()
        note = {"id": uuid.uuid4().hex[:8], "text": clean, "pinned": bool(pinned), "created_at": now, "updated_at": now}
        with self._lock:
            c = self._cases.get(case_id)
            if not c:
                return None
            notes = c.setdefault("notes", [])
            if len(notes) >= _MAX_NOTES_PER_CASE:
                raise ValueError(f"Maximum of {_MAX_NOTES_PER_CASE} notes per case reached.")
            notes.append(note)
            c["updated_at"] = now
            self._persist_case(c)
            return dict(note)

    def update_note(self, case_id: str, note_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        with self._lock:
            c = self._cases.get(case_id)
            if not c:
                return None
            for n in c.get("notes") or []:
                if n.get("id") == note_id:
                    if "text" in patch:
                        txt = str(patch["text"] or "").strip()[:4000]
                        if not txt:
                            raise ValueError("Note text cannot be empty.")
                        n["text"] = txt
                    if "pinned" in patch:
                        n["pinned"] = bool(patch["pinned"])
                    n["updated_at"] = _now_iso()
                    c["updated_at"] = n["updated_at"]
                    self._persist_case(c)
                    return dict(n)
            return None

    def delete_note(self, case_id: str, note_id: str) -> bool:
        with self._lock:
            c = self._cases.get(case_id)
            if not c:
                return False
            before = len(c.get("notes") or [])
            c["notes"] = [n for n in (c.get("notes") or []) if n.get("id") != note_id]
            if len(c["notes"]) == before:
                return False
            c["updated_at"] = _now_iso()
            self._persist_case(c)
            return True

    def attach(
        self,
        case_id: str,
        *,
        run_id: str = "",
        search_id: str = "",
        workflow_run_id: str = "",
        finding: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        with self._lock:
            c = self._cases.get(case_id)
            if not c:
                return None
            if run_id and run_id not in c["run_ids"] and len(c["run_ids"]) < _MAX_LINKS_PER_CASE:
                c["run_ids"].append(run_id)
            if search_id and search_id not in c["search_ids"] and len(c["search_ids"]) < _MAX_LINKS_PER_CASE:
                c["search_ids"].append(search_id)
            if workflow_run_id and workflow_run_id not in c["workflow_run_ids"] and len(c["workflow_run_ids"]) < _MAX_LINKS_PER_CASE:
                c["workflow_run_ids"].append(workflow_run_id)
            if isinstance(finding, dict) and str(finding.get("value") or "").strip():
                f_obj = enrich_finding({
                    "id": uuid.uuid4().hex[:8],
                    "value": str(finding.get("value")).strip()[:500],
                    "kind": str(finding.get("kind") or "Manual").strip()[:40],
                    "meta": str(finding.get("meta") or "").strip()[:300],
                    "sources": _clean_sources(finding.get("sources"), default=["Manual"]),
                    "ai_scored": False,
                    "origin_type": "manual",
                    "origin_id": "",
                    "created_at": _now_iso(),
                })
                existing_keys = {canonical_finding_key(x): idx for idx, x in enumerate(c["findings"]) if isinstance(x, dict)}
                k = canonical_finding_key(f_obj)
                if k in existing_keys:
                    cur = dict(c["findings"][existing_keys[k]])
                    cur_srcs = _clean_sources(cur.get("sources"))
                    for s in _clean_sources(f_obj.get("sources")):
                        if s not in cur_srcs and len(cur_srcs) < 30:
                            cur_srcs.append(s)
                    cur["sources"] = cur_srcs
                    cur_conf = _finite_conf(cur.get("confidence"), 0.0) or 0.0
                    new_conf = _finite_conf(f_obj.get("confidence"), 0.0) or 0.0
                    if new_conf > cur_conf:
                        cur["confidence"] = new_conf
                    if f_obj.get("meta") and not cur.get("meta"):
                        cur["meta"] = f_obj["meta"]
                    c["findings"][existing_keys[k]] = enrich_finding(cur)
                else:
                    c["findings"].append(f_obj)
                c["findings"] = sort_findings(c["findings"])[:_MAX_FINDINGS_PER_CASE]
            c["updated_at"] = _now_iso()
            self._persist_case(c)
            return self._summary(c)

    def detach(
        self,
        case_id: str,
        *,
        run_id: str = "",
        search_id: str = "",
        workflow_run_id: str = "",
        finding_id: str = "",
    ) -> dict[str, Any] | None:
        with self._lock:
            c = self._cases.get(case_id)
            if not c:
                return None
            if run_id:
                c["run_ids"] = [x for x in c["run_ids"] if x != run_id]
            if search_id:
                c["search_ids"] = [x for x in c["search_ids"] if x != search_id]
            if workflow_run_id:
                c["workflow_run_ids"] = [x for x in c["workflow_run_ids"] if x != workflow_run_id]
            if finding_id:
                c["findings"] = [f for f in c["findings"] if f.get("id") != finding_id]
            c["updated_at"] = _now_iso()
            self._persist_case(c)
            return self._summary(c)

    def ingest_findings(self, case_id: str, findings: list[dict[str, Any]], origin_type: str, origin_id: str) -> int:
        """Persist extracted findings into a case with dedupe, bounds, and probability sorting."""
        if not case_id or not findings:
            return 0
        with self._lock:
            c = self._cases.get(case_id)
            if not c:
                return 0
            existing = [f for f in (c.get("findings") or []) if isinstance(f, dict)]
            existing_ids = {f.get("id") for f in existing if f.get("id")}
            by_key = {canonical_finding_key(f): f for f in existing}
            now = _now_iso()
            changed = False
            new_ids: set[str] = set()
            for raw_f in findings:
                if not isinstance(raw_f, dict):
                    continue
                norm = _normalize_finding(raw_f)
                key = canonical_finding_key(norm)
                if not key or key.endswith(":"):
                    continue
                srcs = norm["sources"]
                raw_conf = _finite_conf(norm.get("confidence"))
                if key in by_key:
                    cur = by_key[key]
                    cur_srcs = _clean_sources(cur.get("sources"))
                    for s in srcs:
                        if s not in cur_srcs and len(cur_srcs) < 30:
                            cur_srcs.append(s)
                            changed = True
                    cur["sources"] = cur_srcs
                    cur_conf = _finite_conf(cur.get("confidence"), 0.0) or 0.0
                    if raw_conf is not None and raw_conf > cur_conf:
                        cur["confidence"] = raw_conf
                        changed = True
                    if norm.get("ai_scored") is True and not cur.get("ai_scored"):
                        cur["ai_scored"] = True
                        changed = True
                    if not cur.get("meta") and norm.get("meta"):
                        cur["meta"] = norm["meta"]
                        changed = True
                    if not cur.get("links") and norm.get("links"):
                        cur["links"] = norm["links"]
                        changed = True
                else:
                    entry = dict(norm)
                    eid = uuid.uuid4().hex[:8]
                    entry["id"] = eid
                    entry["origin_type"] = str(origin_type or "")[:40]
                    entry["origin_id"] = str(origin_id or "")[:64]
                    entry["created_at"] = now
                    by_key[key] = entry
                    new_ids.add(eid)
                    changed = True
            if not changed:
                return 0
            capped = sort_findings(list(by_key.values()))[:_MAX_FINDINGS_PER_CASE]
            c["findings"] = capped
            c["updated_at"] = now
            self._persist_case(c)
            kept_new = sum(1 for f in capped if f.get("id") in new_ids and f.get("id") not in existing_ids)
        return kept_new

    def build_graph(self, hydrated_case: dict[str, Any]) -> dict[str, Any]:
        """Build low-noise correlated entity relationship graph with evidence tiers and pivot tools."""
        statuses = self.installer.get_all_statuses() if self.installer is not None else {}
        cfg_keys = self.key_store.configured_set() if self.key_store is not None else set()
        pivot_catalog = get_pivot_catalog(statuses, cfg_keys)
        return correlate_case_graph(hydrated_case, pivot_catalog=pivot_catalog)

    def search_all_history(
        self,
        query: str,
        *,
        runner: Any = None,
        aggregator: Any = None,
        workflows: Any = None,
        geophoto: Any = None,
        telegram: Any = None,
        storage: Any = None,
    ) -> dict[str, Any]:
        """Search across cases, notes, findings, runs, unified searches, workflows, Geo-Photo, and Telegram."""
        q_raw = str(query or "").strip()
        q = q_raw.lower()
        store = storage if storage is not None else self.storage
        fts_hits: dict[str, set[str]] = {}
        if q_raw and store is not None:
            for h in store.search(q_raw, limit=200):
                fts_hits.setdefault(h["collection"], set()).add(h["id"])

        if not q:
            cases = self.list_cases()
        elif fts_hits.get("cases"):
            ids = fts_hits["cases"]
            with self._lock:
                matched = [c for cid, c in self._cases.items() if cid in ids]
                matched.sort(key=lambda c: str(c.get("updated_at") or ""), reverse=True)
                cases = [self._summary(c) for c in matched]
        else:
            cases = self.list_cases(query=q)

        runs = []
        if runner is not None:
            for r in runner.list_runs():
                if not q or r.get("id") in fts_hits.get("runs", set()):
                    runs.append(r)
                    continue
                hay = f"{r.get('tool_name','')} {r.get('tool_id','')} {r.get('command','')} {r.get('params',{})}".lower()
                if q in hay:
                    runs.append(r)
        searches = []
        if aggregator is not None:
            for s in aggregator.list_searches():
                if not q or s.get("id") in fts_hits.get("searches", set()):
                    searches.append(s)
                    continue
                hay = f"{s.get('goal_label','')} {s.get('goal','')} {s.get('target','')}".lower()
                if q in hay:
                    searches.append(s)
                else:
                    try:
                        full = aggregator.get_search(s["id"], include_logs=False)
                    except TypeError:
                        full = aggregator.get_search(s["id"])
                    if full and any(q in str(it.get("value", "")).lower() for it in (full.get("results") or [])[:200]):
                        searches.append(s)
        wruns = []
        if workflows is not None:
            for wr in workflows.list_runs():
                if not q or wr.get("id") in fts_hits.get("workflow_runs", set()):
                    wruns.append(wr)
                    continue
                hay = f"{wr.get('workflow_name','')} {wr.get('target','')} {wr.get('status','')}".lower()
                if q in hay:
                    wruns.append(wr)
        gjobs = []
        if geophoto is not None:
            for gj in geophoto.list_jobs():
                if not q or gj.get("id") in fts_hits.get("geophoto_jobs", set()):
                    gjobs.append(gj)
                    continue
                if q in f"{gj.get('label', '')} {gj.get('mode', '')}".lower():
                    gjobs.append(gj)
        truns = []
        if telegram is not None:
            for tr in telegram.list_runs():
                if not q or tr.get("id") in fts_hits.get("telegram_runs", set()):
                    truns.append(tr)
                    continue
                if q in f"{tr.get('query', '')} {' '.join(tr.get('providers') or [])}".lower():
                    truns.append(tr)
        return {
            "query": query,
            "cases": cases[:50],
            "runs": runs[:50],
            "searches": searches[:50],
            "workflow_runs": wruns[:50],
            "geophoto_jobs": gjobs[:50],
            "telegram_runs": truns[:50],
            "tags": self.all_tags(),
            "fts_enabled": bool(getattr(store, "has_fts", False)) if store is not None else False,
        }

    def clear_all(self) -> int:
        with self._lock:
            n = len(self._cases)
            self._cases.clear()
            if self.storage is not None:
                self.storage.clear("cases")
                self.path.unlink(missing_ok=True)
            else:
                self._save()
            return n


def json_clone(obj: Any) -> Any:
    import json
    return json.loads(json.dumps(obj))
