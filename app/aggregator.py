"""Multi-tool unified search & deduplication engine.

Runs all selected matching OSINT tools concurrently for a chosen search goal
(usernames, emails, subdomains, urls, domain_intel, image_location), normalizes
findings, removes duplicates, and tracks which tool(s) reported each unique result.
"""

from __future__ import annotations

import csv
import io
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
from pathlib import Path
from typing import Any

from .builtin_recon import run_builtin_lookup
from .geolocate import map_links, run_geoclip_predict, run_image_locator
from .geophoto import detect_osv5m_status, fuse_geoclip_and_osv5m, reverse_geocode_offline, run_osv5m_batch
from .installer import ToolManager
from .platform_utils import build_sanitized_env, csv_safe_row, load_json_safe, popen_kwargs, terminate_process_tree, write_private_json
from .probability import extract_subdomains, get_source_info, sort_findings
from .registry import DOMAIN_RE, EMAIL_RE, HOST_OR_URL_RE, PHONE_RE, USERNAME_RE, build_command, get_tool
from .security import safe_get_json

logger = logging.getLogger(__name__)
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
URL_RE = re.compile(r"https?://[^\s'\"<>)\]\},;]+", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
PER_TOOL_TIMEOUT_S = 180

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
    "lens.google.com",
    "yandex.com/images",
    "bing.com/visualsearch",
    "tineye.com",
    "nominatim.openstreetmap.org",
)

GOALS: list[dict[str, Any]] = [
    {
        "id": "usernames",
        "label": "Usernames & Profiles",
        "description": "Search one username across all installed profile finders plus configured Telegram connectors and merge duplicate links.",
        "input_kind": "text",
        "placeholder": "octocat",
        "tools": ["sherlock", "maigret", "enola", "socialscan", "instaloader", "telegram"],
    },
    {
        "id": "emails",
        "label": "Email Footprint",
        "description": "Check an email across all installed email tools (including Mosint BYOK if installed) and deduplicate hits.",
        "input_kind": "text",
        "placeholder": "name@example.com",
        "tools": ["holehe", "socialscan", "h8mail", "mosint"],
    },
    {
        "id": "phones",
        "label": "Phone Numbers",
        "description": "Parse carrier/region offline with PhoneInfoga and check account registrations with Ignorant.",
        "input_kind": "text",
        "placeholder": "+14155552671",
        "tools": ["phoneinfoga", "ignorant"],
    },
    {
        "id": "subdomains",
        "label": "Subdomains",
        "description": "Discover subdomains via crt.sh + all installed subdomain tools (including Chaos BYOK if configured).",
        "input_kind": "text",
        "placeholder": "example.com",
        "tools": ["subfinder", "assetfinder", "amass", "theharvester", "gau", "chaos"],
        "builtin_source": "crt.sh",
    },
    {
        "id": "urls",
        "label": "URLs & Endpoints",
        "description": "Gather archived and live crawled URLs from all installed crawlers, deduplicated.",
        "input_kind": "text",
        "placeholder": "example.com",
        "tools": ["gau", "katana", "photon"],
    },
    {
        "id": "domain_intel",
        "label": "Domain / IP Intel",
        "description": "Combine RDAP/DNS/TLS, dnsx, httpx, tlsx, cdncheck, ASNmap, and Uncover (BYOK) into one deduplicated view.",
        "input_kind": "text",
        "placeholder": "example.com",
        "tools": ["rdap-inspector", "dnsx", "httpx", "tlsx", "cdncheck", "asnmap", "uncover"],
    },
    {
        "id": "image_location",
        "label": "Locate Image",
        "description": "Extract EXIF GPS and run GeoCLIP + OSV-5M (MIT weights only) locally with zero backend OSM requests, merging nearby coordinates.",
        "input_kind": "file",
        "placeholder": "",
        "tools": ["image-locator", "geoclip", "osv5m"],
    },
]

GOAL_MAP: dict[str, dict[str, Any]] = {g["id"]: g for g in GOALS}


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _canonical_url(raw_url: str) -> tuple[str, str]:
    clean = raw_url.rstrip(".,;:!?)\"'")
    try:
        parsed = urllib.parse.urlparse(clean)
    except Exception:
        return clean.lower(), clean
    host = (parsed.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    port = parsed.port
    default_port = 443 if parsed.scheme.lower() == "https" else 80
    if port and port != default_port:
        host = f"{host}:{port}"
    path = parsed.path or ""
    if path != "/":
        path = path.rstrip("/")
    query = f"?{parsed.query}" if parsed.query else ""
    key = f"{host}{path.lower()}{query.lower()}"
    return key, clean


def _platform_from_url(url: str) -> str:
    try:
        host = (urllib.parse.urlparse(url).hostname or "").lower()
        if host.startswith("www."):
            host = host[4:]
        return host
    except Exception:
        return ""


def _build_goal_params(goal_id: str, tool_id: str, target: str, file_id: str) -> dict[str, Any]:
    if goal_id == "usernames":
        if tool_id == "sherlock":
            return {"username": target, "timeout": 12, "print_found": True}
        if tool_id == "maigret":
            return {"username": target, "top_sites": 150, "timeout": 12, "html_report": False}
        if tool_id == "enola":
            return {"username": target}
        if tool_id == "socialscan":
            return {"query": target, "show_urls": True}
        if tool_id == "instaloader":
            return {"username": target, "mode": "profile", "max_posts": 0, "include_bio_links": True}
    if goal_id == "emails":
        if tool_id == "holehe":
            return {"email": target, "only_used": True, "timeout": 10}
        if tool_id == "socialscan":
            return {"query": target, "show_urls": True}
        if tool_id == "instaloader":
            return {"username": target, "mode": "profile", "max_posts": 0, "include_bio_links": True}
        if tool_id == "h8mail":
            return {"email": target, "loose": False}
        if tool_id == "mosint":
            return {"email": target}
    if goal_id == "phones":
        if tool_id == "phoneinfoga":
            return {"number": target}
        if tool_id == "ignorant":
            return {"number": target, "country_code": ""}
    if goal_id == "subdomains":
        if tool_id == "subfinder":
            return {"domain": target, "silent": True}
        if tool_id == "assetfinder":
            return {"domain": target, "subs_only": True}
        if tool_id == "amass":
            return {"domain": target, "passive": True, "timeout": 2}
        if tool_id == "theharvester":
            return {"domain": target, "sources": "crtsh,hackertarget,rapiddns", "limit": 200}
        if tool_id == "gau":
            return {"domain": target, "subs": True, "threads": 3}
        if tool_id == "chaos":
            return {"domain": target, "silent": True, "count": False}
    if goal_id == "urls":
        url = target if target.lower().startswith(("http://", "https://")) else f"https://{target}"
        domain = (urllib.parse.urlparse(url).hostname or target).lower()
        if tool_id == "gau":
            return {"domain": domain, "subs": False, "threads": 3}
        if tool_id == "katana":
            return {"url": url, "depth": 2, "js_crawl": True}
        if tool_id == "photon":
            return {"url": url, "level": 1, "only_urls": True}
    if goal_id == "domain_intel":
        if tool_id == "rdap-inspector":
            return {"target": target, "mode": "all", "port": 443}
        if tool_id == "dnsx":
            return {"targets": target, "rec_a": True, "rec_aaaa": True, "rec_mx": True, "rec_ns": True, "rec_txt": True, "rec_cname": True}
        if tool_id == "httpx":
            url = target if target.lower().startswith(("http://", "https://")) else f"https://{target}"
            return {"targets": url, "status_code": True, "title": True, "tech_detect": True, "follow_redirects": True}
        if tool_id == "tlsx":
            host = (urllib.parse.urlparse(target).hostname if target.lower().startswith(("http://", "https://")) else target) or target
            return {"host": host, "port": 443, "san": True, "cn": True}
        if tool_id == "cdncheck":
            return {"targets": target, "resp": True}
        if tool_id == "asnmap":
            is_ip = bool(IPV4_RE.fullmatch(target.strip()))
            return {"target_kind": "ip" if is_ip else "domain", "target": target, "silent": True, "json_out": False}
        if tool_id == "uncover":
            return {"query": f"hostname:{target}", "engines": "shodan", "limit": 50, "silent": True}
    if goal_id == "image_location":
        return {"file_id": file_id, "top_k": 5}
    return {}


def _extract_findings(goal_id: str, tool_id: str, line: str, target: str) -> list[dict[str, Any]]:
    clean = line.strip()
    if not clean or clean.startswith("$ "):
        return []
    out: list[dict[str, Any]] = []

    if goal_id == "usernames":
        if tool_id == "instaloader":
            m_prof = re.match(r"^\[\+\]\s*Profile:\s*(https?://\S+)", clean, re.I)
            if m_prof:
                key, val = _canonical_url(m_prof.group(1))
                out.append({"key": key, "value": val, "kind": "instagram.com", "meta": "", "ai_scored": False})
                return out
            m_ig = re.match(r"^\[\+\]\s*(Bio Link|Bio Email|Bio Mention|Post Location)\s*\(([^)]+)\):\s*(.+)$", clean, re.I)
            if m_ig:
                kind_lbl = m_ig.group(1)
                owner_meta = m_ig.group(2).strip()
                raw_val = m_ig.group(3).strip()
                if raw_val.lower().startswith(("http://", "https://")):
                    key, val = _canonical_url(raw_val)
                    out.append({"key": key, "value": val, "kind": kind_lbl, "meta": owner_meta, "ai_scored": False})
                elif kind_lbl.lower() == "bio email":
                    em = raw_val.lower()
                    out.append({"key": f"email:{em}", "value": em, "kind": kind_lbl, "meta": owner_meta, "ai_scored": False})
                else:
                    entry: dict[str, Any] = {"key": f"ig:{kind_lbl.lower()}:{raw_val.lower()[:120]}", "value": raw_val[:220], "kind": kind_lbl, "meta": owner_meta, "ai_scored": False}
                    if kind_lbl.lower() == "post location":
                        m_coord = re.search(r"\((-?\d+(?:\.\d+)?),\s*(-?\d+(?:\.\d+)?)\)", raw_val)
                        if m_coord:
                            lat, lon = float(m_coord.group(1)), float(m_coord.group(2))
                            if -90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0:
                                entry["links"] = map_links(lat, lon)
                    out.append(entry)
                return out
            return out
        for raw in URL_RE.findall(clean):
            low = raw.lower()
            if any(bad in low for bad in IGNORED_URL_FRAGMENTS):
                continue
            if "not found" in clean.lower() or clean.startswith("[-]"):
                continue
            key, val = _canonical_url(raw)
            if not key or "/" not in key:
                continue
            out.append({"key": key, "value": val, "kind": _platform_from_url(val), "meta": ""})
        if tool_id == "socialscan" and "unavailable" in clean.lower():
            m = re.match(r"^\s*([A-Za-z0-9._-]+)\s*:\s*Unavailable", clean, re.I)
            if m:
                plat = m.group(1).lower()
                out.append({"key": f"platform:{plat}", "value": f"{m.group(1)} (registered)", "kind": plat, "meta": "Signup API match"})
        return out

    if goal_id == "emails":
        if tool_id == "holehe" and clean.startswith("[+]"):
            svc = clean[3:].strip().split()[0].lower()
            if svc and "." in svc and "email" not in svc:
                out.append({"key": svc, "value": svc, "kind": "Registered", "meta": "holehe"})
        elif tool_id == "socialscan" and "unavailable" in clean.lower():
            m = re.match(r"^\s*([A-Za-z0-9._-]+)\s*:\s*Unavailable", clean, re.I)
            if m:
                svc = m.group(1).lower()
                out.append({"key": svc, "value": svc, "kind": "Registered", "meta": "Signup API match"})
        elif tool_id == "h8mail" and ("found" in clean.lower() or "breach" in clean.lower()) and not clean.startswith("[~]"):
            k = re.sub(r"\s+", " ", clean.lower())[:120]
            if len(k) > 4:
                out.append({"key": k, "value": clean[:160], "kind": "Mention", "meta": "h8mail"})
        elif tool_id == "mosint" and any(tag in clean.lower() for tag in ("found", "breach", "registered", "http://", "https://")):
            k = re.sub(r"\s+", " ", clean.lower())[:120]
            if len(k) > 4:
                out.append({"key": f"mosint:{k}", "value": clean[:180], "kind": "Mosint", "meta": "BYOK"})
        return out

    if goal_id == "phones":
        if tool_id == "ignorant" and clean.startswith("[+]"):
            svc = clean[3:].strip().split()[0].lower()
            if svc and "phone" not in svc and "number" not in svc:
                out.append({"key": f"phone_svc:{svc}", "value": svc, "kind": "Registered", "meta": "Ignorant"})
        elif tool_id == "phoneinfoga" and ":" in clean and not clean.startswith(("[info]", "running")):
            k_part, v_part = clean.split(":", 1)
            val = v_part.strip()
            if val and any(tag in k_part.lower() for tag in ("country", "carrier", "international", "local", "line", "valid")):
                out.append({"key": f"pi:{k_part.strip().lower()}:{val.lower()[:80]}", "value": f"{k_part.strip()}: {val}"[:180], "kind": "Phone Info", "meta": "PhoneInfoga"})
        return out

    if goal_id == "subdomains":
        for host in extract_subdomains(clean, target):
            out.append({"key": host, "value": host, "kind": "Host", "meta": ""})
        return out

    if goal_id == "urls":
        base_host = ((urllib.parse.urlparse(target).hostname or "") if target.lower().startswith(("http://", "https://")) else target).lower().strip(".")
        for raw in URL_RE.findall(clean):
            if any(bad in raw.lower() for bad in IGNORED_URL_FRAGMENTS):
                continue
            key, val = _canonical_url(raw)
            host = _platform_from_url(val)
            if base_host and (host == base_host or host.endswith("." + base_host)):
                out.append({"key": key, "value": val, "kind": "URL", "meta": host})
        return out

    if goal_id == "domain_intel":
        if tool_id == "asnmap" and not clean.startswith("["):
            if "/" in clean or clean.upper().startswith("AS"):
                out.append({"key": f"asn:{clean.lower()[:120]}", "value": clean[:180], "kind": "ASN / CIDR", "meta": "ASNmap"})
            return out
        for ip in IPV4_RE.findall(clean):
            if not ip.startswith(("127.", "0.")):
                out.append({"key": f"ip:{ip}", "value": ip, "kind": "IP", "meta": ""})
        if clean.startswith(("http://", "https://")) or "[200]" in clean or "[301]" in clean or "[302]" in clean:
            out.append({"key": f"http:{clean.lower()[:120]}", "value": clean[:200], "kind": "HTTP", "meta": ""})
        if tool_id == "rdap-inspector" and any(clean.startswith(p) for p in ("nameserver:", "A ", "AAAA ", "MX ", "NS ", "TXT ", "subject:", "issuer:")):
            out.append({"key": f"rec:{clean.lower()[:140]}", "value": clean[:220], "kind": "Record", "meta": ""})
        if tool_id == "cdncheck" and ("[" in clean or "cdn" in clean.lower() or "waf" in clean.lower() or "cloud" in clean.lower()):
            out.append({"key": f"cdn:{clean.lower()[:120]}", "value": clean[:180], "kind": "CDN / WAF", "meta": ""})
        if tool_id == "tlsx" and ("[" in clean or "." in clean):
            out.append({"key": f"tls:{clean.lower()[:120]}", "value": clean[:180], "kind": "TLS", "meta": ""})
        if tool_id == "uncover" and (":" in clean or IPV4_RE.search(clean)):
            out.append({"key": f"unc:{clean.lower()[:120]}", "value": clean[:180], "kind": "Exposed Host", "meta": "Uncover"})
        return out

    return out


class SearchAggregator:
    """Runs multi-tool unified searches and merges/deduplicates findings in real time."""

    def __init__(
        self,
        data_dir: Path,
        installer: ToolManager,
        upload_resolver: Any,
        key_store: Any = None,
        security: Any = None,
        telegram: Any = None,
        model_runtime: Any = None,
        on_complete: Any = None,
        storage: Any = None,
    ) -> None:
        self.data_dir = data_dir
        self.temp_dir = data_dir / "tmp"
        self.outputs_dir = data_dir / "outputs"
        self.searches_file = data_dir / "searches.json"
        self.installer = installer
        self.upload_resolver = upload_resolver
        self.key_store = key_store
        self.security = security
        self.telegram = telegram
        self.model_runtime = model_runtime
        self.on_complete = on_complete
        self.storage = storage
        self._lock = threading.Lock()
        self._sessions: dict[str, dict[str, Any]] = {}
        self._items_map: dict[str, dict[str, dict[str, Any]]] = {}
        self._results_dirty: set[str] = set()
        self._sorted_cache: dict[str, list[dict[str, Any]]] = {}
        self._tool_logs: dict[str, dict[str, list[str]]] = {}
        self._procs: dict[str, list[subprocess.Popen[str]]] = {}
        self._stop_flags: dict[str, threading.Event] = {}
        self._geo_raw: dict[str, dict[str, Any]] = {}
        self._subscribers: list[queue.Queue[dict[str, Any]]] = []
        self._load_history()

    @staticmethod
    def _search_fts_text(s: dict[str, Any]) -> tuple[str, str]:
        title = f"{s.get('goal_label', '')} {s.get('target', '')}".strip()
        vals = " ".join(str(it.get("value") or "") for it in (s.get("results") or [])[:250])
        return title, f"{s.get('goal', '')} {vals}"

    def _persist_search(self, s: dict[str, Any]) -> None:
        if self.storage is not None:
            copy = {k: v for k, v in s.items() if k != "results"}
            copy["results"] = (s.get("results") or [])[:500]
            title, body = self._search_fts_text(copy)
            self.storage.put("searches", copy["id"], copy, sort_key=str(copy.get("started_at") or ""), title=title, body=body)
        else:
            self._save_history()

    def _load_history(self) -> None:
        if self.storage is not None:
            self.storage.migrate_json_if_needed(
                "searches",
                self.searches_file,
                id_fn=lambda x: str(x.get("id") or ""),
                sort_fn=lambda x: str(x.get("started_at") or ""),
                text_fn=self._search_fts_text,
            )
            raw = self.storage.list("searches", limit=500)
        else:
            raw = load_json_safe(self.searches_file, [])
        if isinstance(raw, list):
            for s in raw[-500:]:
                if isinstance(s, dict) and s.get("id"):
                    if s.get("status") == "running":
                        s["status"] = "interrupted"
                    # Re-enrich and sort stored results by highest probability first.
                    if isinstance(s.get("results"), list):
                        s["results"] = sort_findings(s["results"])
                    for tid, ts in (s.get("tool_states") or {}).items():
                        if isinstance(ts, dict) and not ts.get("repo_url"):
                            info = get_source_info(tid)
                            if info:
                                ts["repo_url"] = info["repo_url"]
                    self._sessions[s["id"]] = s

    def _save_history(self) -> None:
        compact = []
        for s in sorted(self._sessions.values(), key=lambda x: x.get("started_at", ""), reverse=True)[:60]:
            copy = {k: v for k, v in s.items() if k != "results"}
            copy["results"] = (s.get("results") or [])[:500]
            compact.append(copy)
        write_private_json(self.searches_file, compact)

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

    def _virtual_tool_info(self, tid: str) -> dict[str, Any] | None:
        if tid == "osv5m":
            osv = detect_osv5m_status(self.data_dir)
            geo_ready = self.installer.get_status("geoclip").get("status") == "installed"
            ready = bool(osv.get("installed") and geo_ready)
            return {
                "id": "osv5m",
                "name": "OSV-5M (MIT weights)",
                "status": "installed" if ready else "not_installed",
                "byok": False,
                "needs_key": False,
                "virtual": True,
                "repo_url": "https://huggingface.co/osv5m/baseline",
                "hint": "" if ready else ("Install GeoCLIP first" if not geo_ready else "Download MIT weights in Geo → Models"),
            }
        if tid == "telegram":
            if self.telegram is None:
                return {
                    "id": "telegram",
                    "name": "Telegram",
                    "status": "not_installed",
                    "byok": True,
                    "needs_key": True,
                    "virtual": True,
                    "repo_url": "https://github.com/JustJuice55/tgden-api",
                    "hint": "Telegram module unavailable",
                }
            st = self.telegram.get_status()
            provs = [p for p in (st.get("providers") or []) if p.get("is_api", True)]
            ready_provs = [p["name"] for p in provs if p.get("ready")]
            return {
                "id": "telegram",
                "name": f"Telegram ({len(ready_provs)}/{len(provs)})",
                "status": "installed",
                "byok": True,
                "needs_key": len(ready_provs) == 0,
                "virtual": True,
                "repo_url": "https://github.com/JustJuice55/tgden-api",
                "hint": ", ".join(ready_provs) if ready_provs else "Configure a Telegram connector key/URL",
            }
        return None

    def list_goals(self) -> list[dict[str, Any]]:
        statuses = self.installer.get_all_statuses()
        configured = self.key_store.configured_set() if self.key_store is not None else set()
        out = []
        for g in GOALS:
            tool_infos = []
            for tid in g["tools"]:
                vinfo = self._virtual_tool_info(tid)
                if vinfo is not None:
                    tool_infos.append(vinfo)
                    continue
                t = get_tool(tid)
                if not t:
                    continue
                st = statuses.get(tid, {"status": "not_installed"}).get("status", "not_installed")
                needs_key = bool(t.byok_required and t.byok_keys and not any(k in configured for k in t.byok_keys))
                tool_infos.append(
                    {
                        "id": tid,
                        "name": t.name,
                        "status": st,
                        "byok": t.keyless_status == "byok",
                        "needs_key": needs_key,
                        "repo_url": t.repo_url,
                    }
                )
            out.append({**g, "tool_infos": tool_infos})
        return out

    def list_searches(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {
                    "id": s["id"],
                    "goal": s["goal"],
                    "goal_label": s["goal_label"],
                    "target": s["target"],
                    "status": s["status"],
                    "raw_count": s["raw_count"],
                    "unique_count": s["unique_count"],
                    "duplicates_removed": s["duplicates_removed"],
                    "started_at": s["started_at"],
                    "duration_s": s.get("duration_s"),
                }
                for s in sorted(self._sessions.values(), key=lambda x: x.get("started_at", ""), reverse=True)[:40]
            ]

    def get_search(self, search_id: str, *, include_logs: bool = True) -> dict[str, Any] | None:
        with self._lock:
            s = self._sessions.get(search_id)
            if not s:
                return None
            out = dict(s)
            out["tool_states"] = {k: dict(v) for k, v in (s.get("tool_states") or {}).items()}
            if search_id in self._items_map:
                out["results"] = list(self._sorted_results(search_id))
            else:
                stored_res = s.get("results") or []
                if stored_res and all(isinstance(it, dict) and "source_urls" in it for it in stored_res):
                    out["results"] = list(stored_res)
                else:
                    out["results"] = sort_findings(stored_res)
            if include_logs:
                out["logs"] = {k: list(v[-300:]) for k, v in self._tool_logs.get(search_id, {}).items()}
            return out

    def export_search(self, search_id: str, fmt: str) -> tuple[bytes, str, str] | None:
        data = self.get_search(search_id)
        if not data:
            return None
        rows = sort_findings(data.get("results") or [])
        norm_fmt = fmt.lower()
        if norm_fmt == "json":
            payload = {
                "goal": data["goal"],
                "target": data["target"],
                "unique": len(rows),
                "duplicates_removed": data.get("duplicates_removed", 0),
                "results": rows,
            }
            return json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8", f"osint-{data['goal']}-{search_id}.json"
        has_ai = (data.get("goal") == "image_location") or any(r.get("is_ai_probability") for r in rows)
        if norm_fmt == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            if has_ai:
                writer.writerow(["ai_probability_pct", "value", "type", "meta", "found_by", "target_url", "source_code_urls"])
                for r in rows:
                    src_urls = "; ".join(su["url"] for su in (r.get("source_urls") or []))
                    pct_cell = r.get("probability_pct", "") if r.get("is_ai_probability") else ""
                    writer.writerow(csv_safe_row([pct_cell, r.get("value", ""), r.get("kind", ""), r.get("meta", ""), "; ".join(r.get("sources") or []), r.get("target_url", ""), src_urls]))
            else:
                writer.writerow(["value", "type", "meta", "found_by", "sources_count", "target_url", "source_code_urls"])
                for r in rows:
                    src_urls = "; ".join(su["url"] for su in (r.get("source_urls") or []))
                    srcs = r.get("sources") or []
                    writer.writerow(csv_safe_row([r.get("value", ""), r.get("kind", ""), r.get("meta", ""), "; ".join(srcs), len(srcs), r.get("target_url", ""), src_urls]))
            return buf.getvalue().encode("utf-8-sig"), "text/csv; charset=utf-8", f"osint-{data['goal']}-{search_id}.csv"
        lines = [
            f"[{r['probability_pct']}% AI] {r.get('value', '')}  [{', '.join(r.get('sources') or [])}]"
            if r.get("is_ai_probability") and r.get("probability_pct") is not None
            else f"{r.get('value', '')}  [{', '.join(r.get('sources') or [])}]"
            for r in rows
        ]
        return "\n".join(lines).encode("utf-8"), "text/plain; charset=utf-8", f"osint-{data['goal']}-{search_id}.txt"

    def _sorted_results(self, search_id: str) -> list[dict[str, Any]]:
        if search_id not in self._results_dirty and search_id in self._sorted_cache:
            return self._sorted_cache[search_id]
        items = list(self._items_map.get(search_id, {}).values())
        sorted_items = sort_findings(items)
        self._sorted_cache[search_id] = sorted_items
        self._results_dirty.discard(search_id)
        return sorted_items

    def _add_finding(self, search_id: str, tool_label: str, item: dict[str, Any]) -> None:
        with self._lock:
            s = self._sessions.get(search_id)
            imap = self._items_map.get(search_id)
            if s is None or imap is None:
                return
            s["raw_count"] += 1
            key = item["key"]
            if key in imap:
                s["duplicates_removed"] += 1
                if tool_label not in imap[key]["sources"]:
                    imap[key]["sources"].append(tool_label)
                if isinstance(item.get("confidence"), (int, float)):
                    prev_c = imap[key].get("confidence")
                    if prev_c is None or float(item["confidence"]) > float(prev_c):
                        imap[key]["confidence"] = float(item["confidence"])
                if item.get("ai_scored") is True:
                    imap[key]["ai_scored"] = True
            else:
                entry = {
                    "value": item["value"],
                    "kind": item.get("kind", ""),
                    "meta": item.get("meta", ""),
                    "links": item.get("links"),
                    "sources": [tool_label],
                    "ai_scored": bool(item.get("ai_scored") is True),
                }
                if isinstance(item.get("confidence"), (int, float)):
                    entry["confidence"] = float(item["confidence"])
                imap[key] = entry
                s["unique_count"] = len(imap)
            self._results_dirty.add(search_id)

    def _append_log(self, search_id: str, tool_id: str, line: str) -> None:
        clean = ANSI_RE.sub("", line).rstrip("\r\n")
        if self.key_store is not None:
            clean = self.key_store.redact(clean)
        with self._lock:
            buf = self._tool_logs.setdefault(search_id, {}).setdefault(tool_id, [])
            buf.append(clean)
            if len(buf) > 500:
                del buf[: len(buf) - 500]

    def _emit_snapshot(self, search_id: str) -> None:
        with self._lock:
            s = self._sessions.get(search_id)
            if not s:
                return
            payload = {
                **s,
                "tool_states": {k: dict(v) for k, v in (s.get("tool_states") or {}).items()},
                "results": self._sorted_results(search_id)[:500] if search_id in self._items_map else sort_findings(s.get("results") or [])[:500],
            }
        self._broadcast({"type": "search_state", "search": payload})

    def start_search(self, goal_id: str, target: str, file_id: str = "", selected_tools: list[str] | None = None, case_id: str = "") -> dict[str, Any]:
        goal = GOAL_MAP.get(goal_id)
        if not goal:
            raise ValueError(f"Unknown search goal: {goal_id}")

        clean_target = str(target or "").strip()
        if goal_id == "usernames":
            if not USERNAME_RE.match(clean_target):
                raise ValueError("Enter a valid username (letters, digits, ., _, -).")
        elif goal_id == "emails":
            if not EMAIL_RE.match(clean_target):
                raise ValueError("Enter a valid email address.")
        elif goal_id == "phones":
            if not PHONE_RE.match(clean_target):
                raise ValueError("Enter a valid phone number (e.g. +14155552671).")
        elif goal_id == "subdomains":
            clean_target = clean_target.lower()
            if not DOMAIN_RE.match(clean_target):
                raise ValueError("Enter a valid domain name.")
        elif goal_id == "urls":
            if not HOST_OR_URL_RE.match(clean_target):
                raise ValueError("Enter a valid domain or URL.")
        elif goal_id == "domain_intel":
            if not HOST_OR_URL_RE.match(clean_target):
                raise ValueError("Enter a valid domain, host, or IP.")
        elif goal_id == "image_location":
            p = self.upload_resolver(file_id)
            if not p or not p.exists():
                raise ValueError("Upload an image file first.")
            clean_target = p.name

        if self.security is not None:
            self.security.check_search(goal_id, clean_target)

        allowed = list(goal["tools"])
        if selected_tools is not None:
            allowed = [tid for tid in allowed if tid in selected_tools]

        statuses = self.installer.get_all_statuses()
        configured = self.key_store.configured_set() if self.key_store is not None else set()
        tool_states: dict[str, dict[str, Any]] = {}
        runnable: list[str] = []
        for tid in allowed:
            vinfo = self._virtual_tool_info(tid)
            if vinfo is not None:
                if vinfo["status"] != "installed":
                    tool_states[tid] = {"name": vinfo["name"], "status": "skipped", "hits": 0, "reason": vinfo.get("hint") or "Not installed", "repo_url": vinfo["repo_url"]}
                elif vinfo["needs_key"]:
                    tool_states[tid] = {"name": vinfo["name"], "status": "skipped", "hits": 0, "reason": vinfo.get("hint") or "API key not set", "repo_url": vinfo["repo_url"]}
                else:
                    tool_states[tid] = {"name": vinfo["name"], "status": "queued", "hits": 0, "repo_url": vinfo["repo_url"]}
                    runnable.append(tid)
                continue
            spec = get_tool(tid)
            if not spec:
                continue
            st = statuses.get(tid, {"status": "not_installed"}).get("status", "not_installed")
            if spec.install_type != "builtin" and st != "installed":
                tool_states[tid] = {"name": spec.name, "status": "skipped", "hits": 0, "reason": "Not installed", "repo_url": spec.repo_url}
            elif spec.byok_required and spec.byok_keys and not any(k in configured for k in spec.byok_keys):
                reason = "Vault locked" if (self.key_store is not None and hasattr(self.key_store, "is_locked") and self.key_store.is_locked()) else "API key not set"
                tool_states[tid] = {"name": spec.name, "status": "skipped", "hits": 0, "reason": reason, "repo_url": spec.repo_url}
            else:
                tool_states[tid] = {"name": spec.name, "status": "queued", "hits": 0, "repo_url": spec.repo_url}
                runnable.append(tid)

        if goal.get("builtin_source"):
            tool_states["crtsh"] = {"name": "crt.sh", "status": "queued", "hits": 0, "repo_url": "https://crt.sh/"}

        if not runnable and not goal.get("builtin_source"):
            raise RuntimeError("No matching tools are installed/configured yet. Install a tool from Downloads.")

        search_id = uuid.uuid4().hex[:12]
        stop_ev = threading.Event()
        session = {
            "id": search_id,
            "goal": goal_id,
            "goal_label": goal["label"],
            "target": clean_target,
            "case_id": str(case_id or ""),
            "status": "running",
            "tool_states": tool_states,
            "raw_count": 0,
            "unique_count": 0,
            "duplicates_removed": 0,
            "started_at": _now_iso(),
            "finished_at": None,
            "duration_s": None,
            "results": [],
        }
        with self._lock:
            self._persist_search(session)
            self._sessions[search_id] = session
            self._items_map[search_id] = {}
            self._tool_logs[search_id] = {}
            self._procs[search_id] = []
            self._stop_flags[search_id] = stop_ev
            self._geo_raw[search_id] = {}

        self._emit_snapshot(search_id)
        threading.Thread(
            target=self._run_coordinator,
            args=(search_id, goal, clean_target, file_id, runnable, stop_ev),
            name=f"search-{search_id}",
            daemon=True,
        ).start()
        return self.get_search(search_id) or session

    def _run_coordinator(
        self,
        search_id: str,
        goal: dict[str, Any],
        target: str,
        file_id: str,
        runnable: list[str],
        stop_ev: threading.Event,
    ) -> None:
        t0 = time.time()
        threads: list[threading.Thread] = []

        if goal.get("builtin_source") == "crt.sh":
            th = threading.Thread(target=self._run_crtsh, args=(search_id, target, stop_ev), daemon=True)
            threads.append(th)
            th.start()

        for tid in runnable:
            th = threading.Thread(target=self._run_one_tool, args=(search_id, goal["id"], tid, target, file_id, stop_ev), daemon=True)
            threads.append(th)
            th.start()

        for th in threads:
            th.join()

        if goal["id"] == "image_location" and not stop_ev.is_set():
            with self._lock:
                raw_geo = dict(self._geo_raw.get(search_id) or {})
            geo_locs = raw_geo.get("geoclip")
            osv_pred = raw_geo.get("osv5m")
            if isinstance(geo_locs, list) and geo_locs and isinstance(osv_pred, dict) and osv_pred:
                fused_preds, _fus_meta = fuse_geoclip_and_osv5m(geo_locs, osv_pred, data_dir=self.data_dir)
                with self._lock:
                    s_cur = self._sessions.get(search_id)
                    imap = self._items_map.get(search_id)
                    if s_cur is not None and imap is not None and fused_preds:
                        kept = {k: v for k, v in imap.items() if not v.get("ai_scored")}
                        replaced_ai = len(imap) - len(kept)
                        imap.clear()
                        imap.update(kept)
                        for p in fused_preds:
                            lat, lon = float(p["lat"]), float(p["lon"])
                            key = f"geo:{round(lat, 3)},{round(lon, 3)}"
                            src_lbl = str(p.get("source") or "")
                            has_geo = "GeoCLIP" in src_lbl
                            has_osv = "OSV-5M" in src_lbl
                            if has_geo and has_osv:
                                sources = ["GeoCLIP (AI Geo)", "OSV-5M (MIT weights)"]
                            elif has_osv:
                                sources = ["OSV-5M (MIT weights)"]
                            else:
                                sources = ["GeoCLIP (AI Geo)"]
                            addr = str(p.get("address") or "")
                            val = f"{addr} ({lat:.5f}, {lon:.5f})" if addr else f"{lat:.5f}, {lon:.5f}"
                            meta_parts = [f"{lat:.5f}, {lon:.5f}"]
                            if p.get("centroid_blended"):
                                meta_parts.append("centroid refined")
                            if p.get("osv5m_agreement") not in (None, "unavailable", "backup"):
                                meta_parts.append(str(p["osv5m_agreement"]).replace("_", " "))
                            elif p.get("osv5m_agreement") == "backup":
                                meta_parts.append("MIT weights only")
                            entry = {
                                "value": val,
                                "kind": f"AI {int(p['probability_pct'])}%",
                                "meta": " · ".join(meta_parts),
                                "links": p.get("links"),
                                "sources": sources,
                                "ai_scored": True,
                                "confidence": float(p["confidence"]),
                            }
                            if key in imap:
                                for src_name in sources:
                                    if src_name not in imap[key]["sources"]:
                                        imap[key]["sources"].append(src_name)
                                if not imap[key].get("ai_scored"):
                                    s_cur["duplicates_removed"] += 1
                            else:
                                imap[key] = entry
                        if replaced_ai > len(fused_preds):
                            s_cur["duplicates_removed"] += replaced_ai - len(fused_preds)
                        s_cur["unique_count"] = len(imap)
                        self._results_dirty.add(search_id)

        dur = round(time.time() - t0, 2)
        final_snap = None
        with self._lock:
            s = self._sessions.get(search_id)
            if s:
                s["status"] = "stopped" if stop_ev.is_set() else "completed"
                s["finished_at"] = _now_iso()
                s["duration_s"] = dur
                s["results"] = self._sorted_results(search_id)
                self._persist_search(s)
                final_snap = dict(s)
            self._items_map.pop(search_id, None)
            self._results_dirty.discard(search_id)
            self._sorted_cache.pop(search_id, None)
            self._procs.pop(search_id, None)
            self._stop_flags.pop(search_id, None)
            self._geo_raw.pop(search_id, None)
        self._emit_snapshot(search_id)
        if final_snap and self.on_complete is not None:
            try:
                self.on_complete(final_snap)
            except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, RuntimeError) as exc:
                logger.warning("Search %s on_complete callback failed: %s", search_id, exc)

    def _run_crtsh(self, search_id: str, domain: str, stop_ev: threading.Event) -> None:
        self._set_tool_state(search_id, "crtsh", "running")
        hits = 0
        try:
            url = f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json"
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
            seen_local: set[str] = set()
            for entry in data:
                if stop_ev.is_set():
                    break
                if not isinstance(entry, dict):
                    continue
                for name in str(entry.get("name_value") or "").splitlines():
                    host = name.strip().lower().lstrip("*.").rstrip(".")
                    if host and (host == domain or host.endswith("." + domain)) and host not in seen_local:
                        seen_local.add(host)
                        self._add_finding(search_id, "crt.sh", {"key": host, "value": host, "kind": "Host", "meta": "CT Log"})
                        hits += 1
            self._append_log(search_id, "crtsh", f"Found {hits} unique hosts in crt.sh Certificate Transparency logs.")
            self._set_tool_state(search_id, "crtsh", "stopped" if stop_ev.is_set() else "completed", hits)
        except Exception as exc:
            self._append_log(search_id, "crtsh", f"[warn] crt.sh query failed: {exc}")
            self._set_tool_state(search_id, "crtsh", "failed", hits, str(exc))
        self._emit_snapshot(search_id)

    def _set_tool_state(self, search_id: str, tid: str, status: str, hits: int | None = None, reason: str = "") -> None:
        with self._lock:
            s = self._sessions.get(search_id)
            if not s or tid not in s["tool_states"]:
                return
            s["tool_states"][tid]["status"] = status
            if hits is not None:
                s["tool_states"][tid]["hits"] = hits
            if reason:
                s["tool_states"][tid]["reason"] = reason

    def _run_one_tool(self, search_id: str, goal_id: str, tid: str, target: str, file_id: str, stop_ev: threading.Event) -> None:
        if tid == "osv5m":
            self._run_osv5m_find(search_id, file_id, stop_ev)
            return
        if tid == "telegram":
            self._run_telegram_find(search_id, target, stop_ev)
            return
        spec = get_tool(tid)
        if not spec:
            return
        self._set_tool_state(search_id, tid, "running")
        self._emit_snapshot(search_id)
        hits = 0
        run_tag = f"s_{search_id}_{tid}"
        temp_targets = self.temp_dir / f"targets_{run_tag}.txt"
        t0 = time.time()
        try:
            params = _build_goal_params(goal_id, tid, target, file_id)
            if tid == "rdap-inspector":
                def _emit(line: str) -> None:
                    nonlocal hits
                    self._append_log(search_id, tid, line)
                    for item in _extract_findings(goal_id, tid, line, target):
                        self._add_finding(search_id, spec.name, item)
                        hits += 1
                run_builtin_lookup(params, _emit, security=self.security)
                self._set_tool_state(search_id, tid, "stopped" if stop_ev.is_set() else "completed", hits)
                self._emit_snapshot(search_id)
                return

            if tid == "image-locator":
                img = self.upload_resolver(file_id)
                exif_st = self.installer.verify_before_run("exiftool") if hasattr(self.installer, "verify_before_run") else self.installer.get_status("exiftool")
                res = run_image_locator(img, exif_st, lambda ln: self._append_log(search_id, tid, ln))
                for loc in res.get("locations", []):
                    key = f"geo:{round(loc['lat'], 3)},{round(loc['lon'], 3)}"
                    val = loc.get("address") or f"{loc['lat']:.5f}, {loc['lon']:.5f}"
                    self._add_finding(search_id, spec.name, {"key": key, "value": val, "kind": "EXIF GPS", "meta": f"{loc['lat']:.5f}, {loc['lon']:.5f}", "confidence": 1.0, "ai_scored": False, "links": loc.get("links")})
                    hits += 1
                self._set_tool_state(search_id, tid, "stopped" if stop_ev.is_set() else "completed", hits)
                self._emit_snapshot(search_id)
                return

            if tid == "geoclip":
                img = self.upload_resolver(file_id)
                geo_st = self.installer.verify_before_run("geoclip") if hasattr(self.installer, "verify_before_run") else self.installer.get_status("geoclip")
                res = run_geoclip_predict(
                    img,
                    geo_st,
                    5,
                    lambda ln: self._append_log(search_id, tid, ln),
                    model_runtime=self.model_runtime,
                    stop_ev=stop_ev,
                )
                locs = res.get("locations", [])
                with self._lock:
                    bucket = self._geo_raw.get(search_id)
                    if bucket is not None:
                        bucket["geoclip"] = list(locs)
                for loc in locs:
                    key = f"geo:{round(loc['lat'], 3)},{round(loc['lon'], 3)}"
                    val = loc.get("address") or f"{loc['lat']:.5f}, {loc['lon']:.5f}"
                    self._add_finding(search_id, spec.name, {"key": key, "value": val, "kind": f"AI {int(loc['confidence'] * 100)}%", "meta": f"{loc['lat']:.5f}, {loc['lon']:.5f}", "confidence": float(loc["confidence"]), "ai_scored": True, "links": loc.get("links")})
                    hits += 1
                self._set_tool_state(search_id, tid, "stopped" if stop_ev.is_set() else "completed", hits)
                self._emit_snapshot(search_id)
                return

            install_info = self.installer.verify_before_run(tid) if hasattr(self.installer, "verify_before_run") else self.installer.get_status(tid)
            cmd, cwd = build_command(
                spec,
                params,
                install_info,
                run_id=run_tag,
                temp_dir=self.temp_dir,
                outputs_dir=self.outputs_dir,
                upload_resolver=self.upload_resolver,
            )
            self._append_log(search_id, tid, "$ " + " ".join(cmd))
            env_keys = self.key_store.env_for_keys(spec.byok_keys) if (self.key_store is not None and spec.byok_keys) else None
            env = build_sanitized_env(extra={"PYTHONUNBUFFERED": "1", "NO_COLOR": "1"}, inject_keys=env_keys, allow_network=True)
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
                self._procs.setdefault(search_id, []).append(proc)
            last_push = time.time()
            timed_out_ev = threading.Event()
            if stop_ev.is_set():
                terminate_process_tree(proc)

            def _on_timeout() -> None:
                timed_out_ev.set()
                terminate_process_tree(proc)

            timer = threading.Timer(PER_TOOL_TIMEOUT_S, _on_timeout)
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
                        if timed_out_ev.is_set() or time.time() - t0 > PER_TOOL_TIMEOUT_S:
                            timed_out_ev.set()
                            terminate_process_tree(proc)
                            break
                        clean = ANSI_RE.sub("", line).rstrip("\r\n")
                        if not clean:
                            continue
                        self._append_log(search_id, tid, clean)
                        for item in _extract_findings(goal_id, tid, clean, target):
                            self._add_finding(search_id, spec.name, item)
                            hits += 1
                        if time.time() - last_push > 0.65:
                            self._set_tool_state(search_id, tid, "running", hits)
                            self._emit_snapshot(search_id)
                            last_push = time.time()
                if timed_out_ev.is_set() and not stop_ev.is_set():
                    self._append_log(search_id, tid, f"[warn] Timed out after {PER_TOOL_TIMEOUT_S}s.")
                try:
                    rc = proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    terminate_process_tree(proc)
                    rc = proc.wait(timeout=5)
            finally:
                timer.cancel()
                if proc.poll() is None:
                    terminate_process_tree(proc)
                if proc.stdout is not None:
                    try:
                        proc.stdout.close()
                    except OSError:
                        pass
            if stop_ev.is_set():
                self._set_tool_state(search_id, tid, "stopped", hits)
            elif timed_out_ev.is_set():
                self._set_tool_state(search_id, tid, "failed", hits, f"Timed out ({PER_TOOL_TIMEOUT_S}s)")
            elif rc == 0:
                self._set_tool_state(search_id, tid, "completed", hits)
            else:
                self._set_tool_state(search_id, tid, "failed", hits, f"Exit {rc}")
        except Exception as exc:
            self._append_log(search_id, tid, f"[error] {exc}")
            self._set_tool_state(search_id, tid, "failed", hits, str(exc))
        finally:
            temp_targets.unlink(missing_ok=True)
        self._emit_snapshot(search_id)

    def has_active_searches(self) -> bool:
        with self._lock:
            return any(s.get("status") == "running" for s in self._sessions.values())

    def _run_osv5m_find(self, search_id: str, file_id: str, stop_ev: threading.Event) -> None:
        self._set_tool_state(search_id, "osv5m", "running")
        self._emit_snapshot(search_id)
        hits = 0
        try:
            img = self.upload_resolver(file_id)
            if not img or not img.exists():
                raise RuntimeError("Uploaded image file not found.")
            geo_st = self.installer.get_status("geoclip")
            geo_py = geo_st.get("python") if geo_st.get("status") == "installed" else ""
            osv_st = detect_osv5m_status(self.data_dir)
            if not geo_py or not osv_st.get("installed"):
                raise RuntimeError("OSV-5M MIT weights are not downloaded yet (Geo → Models & Smart VLM).")
            rt_meta: dict[str, Any] = {}
            self._append_log(search_id, "osv5m", f"Running OSV-5M (MIT weights only, HF_HUB_OFFLINE=1) on {img.name}…")
            pred_map = run_osv5m_batch(
                [img],
                geo_py,
                Path(osv_st["weights_dir"]),
                stop_ev=stop_ev,
                model_runtime=self.model_runtime,
                runtime_meta_out=rt_meta,
            )
            if rt_meta.get("device"):
                self._append_log(search_id, "osv5m", f"device: {rt_meta['device']}")
            if rt_meta.get("warning"):
                self._append_log(search_id, "osv5m", f"[warn] {rt_meta['warning']}")
            pred = pred_map.get(str(img))
            if pred and "lat" in pred and "lon" in pred:
                with self._lock:
                    bucket = self._geo_raw.get(search_id)
                    if bucket is not None:
                        bucket["osv5m"] = dict(pred)
                lat, lon = float(pred["lat"]), float(pred["lon"])
                links = map_links(lat, lon)
                addr = reverse_geocode_offline(lat, lon, self.data_dir)
                key = f"geo:{round(lat, 3)},{round(lon, 3)}"
                val = f"{addr} ({lat:.5f}, {lon:.5f})" if addr else f"{lat:.5f}, {lon:.5f}"
                self._add_finding(search_id, "OSV-5M (MIT weights)", {
                    "key": key,
                    "value": val,
                    "kind": "OSV-5M Backup",
                    "meta": f"{lat:.5f}, {lon:.5f} · MIT weights only",
                    "confidence": float(pred.get("confidence") or 0.58),
                    "ai_scored": True,
                    "links": links,
                })
                hits = 1
                self._append_log(search_id, "osv5m", f"[+] Street-level prediction: {lat:.5f}, {lon:.5f}")
            else:
                self._append_log(search_id, "osv5m", "[warn] OSV-5M returned no coordinate for this image.")
            self._set_tool_state(search_id, "osv5m", "stopped" if stop_ev.is_set() else "completed", hits)
        except Exception as exc:
            self._append_log(search_id, "osv5m", f"[warn] {exc}")
            self._set_tool_state(search_id, "osv5m", "failed", hits, str(exc)[:200])
        self._emit_snapshot(search_id)

    def _run_telegram_find(self, search_id: str, username: str, stop_ev: threading.Event) -> None:
        self._set_tool_state(search_id, "telegram", "running")
        self._emit_snapshot(search_id)
        hits = 0
        try:
            if self.telegram is None:
                raise RuntimeError("Telegram module not initialized.")
            st = self.telegram.get_status()
            ready_ids = [p["id"] for p in (st.get("providers") or []) if p.get("ready") and p.get("is_api", True)]
            if not ready_ids:
                raise RuntimeError("No Telegram API connectors configured yet (open Telegram → Connectors & AI).")
            mode_map = {
                "tgscan": "messages",
                "tgden": "lookup",
                "tgstat": "channels_search",
                "chatcrawler": "username_history",
                "telemetry": "fulltext",
            }
            self._append_log(search_id, "telegram", f"Querying Telegram connectors ({', '.join(ready_ids)}) for @{username}…")
            rec = self.telegram.execute_search(
                providers=ready_ids,
                query=username,
                mode_map={pid: mode_map.get(pid, "lookup") for pid in ready_ids},
                limit=15,
                author=username,
                channel=username,
            )
            for pid, pst in (rec.get("provider_statuses") or {}).items():
                self._append_log(search_id, "telegram", f"{pid}: {pst.get('status')} ({pst.get('result_count', 0)} hits) {pst.get('error') or ''}".strip())
            for item in rec.get("results") or []:
                if stop_ev.is_set():
                    break
                url = str(item.get("target_url") or "")
                val = url or str(item.get("value") or "")
                if not val:
                    continue
                key, _ = _canonical_url(url) if url.startswith(("http://", "https://")) else (f"tg:{val.lower()[:120]}", val)
                srcs = [str(s) for s in (item.get("sources") or []) if s]
                lbl = f"Telegram ({', '.join(srcs)})" if srcs else "Telegram"
                self._add_finding(search_id, lbl, {
                    "key": key,
                    "value": val,
                    "kind": str(item.get("kind") or "Telegram"),
                    "meta": str(item.get("meta") or "")[:180],
                    "ai_scored": False,
                    "links": item.get("links"),
                })
                hits += 1
            # Mark failed only if every provider errored and zero hits came back.
            p_stats = list((rec.get("provider_statuses") or {}).values())
            all_err = bool(p_stats) and all(ps.get("status") == "error" for ps in p_stats)
            if stop_ev.is_set():
                self._set_tool_state(search_id, "telegram", "stopped", hits)
            elif all_err and hits == 0:
                err_msg = "; ".join(f"{pid}: {ps.get('error', '')}" for pid, ps in (rec.get("provider_statuses") or {}).items())[:220]
                self._set_tool_state(search_id, "telegram", "failed", hits, err_msg)
            else:
                self._set_tool_state(search_id, "telegram", "completed", hits)
        except Exception as exc:
            self._append_log(search_id, "telegram", f"[warn] {exc}")
            self._set_tool_state(search_id, "telegram", "failed", hits, str(exc)[:200])
        self._emit_snapshot(search_id)

    def clear_all_searches(self) -> int:
        """Delete all saved unified search history and logs."""
        with self._lock:
            if any(s.get("status") == "running" for s in self._sessions.values()):
                raise RuntimeError("Stop active searches before clearing search history.")
            count = len(self._sessions)
            self._sessions.clear()
            self._items_map.clear()
            self._results_dirty.clear()
            self._sorted_cache.clear()
            self._tool_logs.clear()
            if self.storage is not None:
                self.storage.clear("searches")
                self.searches_file.unlink(missing_ok=True)
            else:
                self._save_history()
            return count

    def stop_search(self, search_id: str) -> bool:
        with self._lock:
            ev = self._stop_flags.get(search_id)
            procs = list(self._procs.get(search_id, []))
        if not ev:
            return False
        ev.set()
        for p in procs:
            threading.Thread(target=terminate_process_tree, args=(p,), daemon=True).start()
        return True

    def shutdown(self) -> None:
        with self._lock:
            ids = list(self._stop_flags.keys())
        for sid in ids:
            self.stop_search(sid)
