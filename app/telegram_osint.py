"""Telegram OSINT module — BYOK connectors for ChatCrawler, Telemetry, and tgden (MCP/REST).

Design & compliance:
- Zero scraping, zero CAPTCHA bypass, zero spoofed headers, zero auto-downloaded packages.
- ChatCrawler & Telemetry are proprietary commercial platforms: users configure their own
  official API endpoint URL and BYOK API key (`CHATCRAWLER_API_KEY`, `TELEMETRY_API_KEY`).
  No undocumented private endpoint URLs are guessed or hardcoded.
- tgden provides an MIT open-source client (`JustJuice55/tgden-api`) and a hosted keyless MCP
  endpoint (`https://tgden.com/api/mcp`, optional `TGDEN_API_KEY`).
- All outbound calls enforce Lawful Use, private/metadata IP blocking (unless Lab Mode / CIDR
  exception is enabled), IP pinning, zero proxies, and disabled HTTP redirects via `safe_post_json` /
  `safe_get_json`.
- Optional AI synthesis (local Ollama loopback or BYOK OpenAI-compatible endpoint reusing
  `VLM_API_KEY`) is OFF by default and runs only on explicit manual trigger.
"""

from __future__ import annotations

import concurrent.futures
import csv
import io
import json
import logging
import queue
import re
import sqlite3
import threading
import time
import urllib.parse
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .platform_utils import csv_safe_row, load_json_safe, write_private_json
from .probability import extract_entities_from_text, safe_http_url
from .security import _is_internal_hostname, _parse_ip, is_non_public_ip, safe_get_json, safe_post_json

logger = logging.getLogger(__name__)
DEFAULT_TGDEN_MCP_URL = "https://tgden.com/api/mcp"
DEFAULT_TGSTAT_API_URL = "https://api.tgstat.ru"
DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_OLLAMA_MODEL = "qwen3-vl:2b"
DEFAULT_AI_BYOK_ENDPOINT = "https://api.openai.com/v1/chat/completions"
DEFAULT_AI_BYOK_MODEL = "gpt-4o-mini"

TGSTAT_MODE_PATHS: dict[str, str] = {
    "posts_search": "/posts/search",
    "channels_search": "/channels/search",
    "channel_get": "/channels/get",
    "channel_posts": "/channels/posts",
    "channel_mentions": "/channels/mentions",
    "channel_forwards": "/channels/forwards",
    "words_by_channels": "/words/mentions-by-channels",
}
TGSTAT_CHANNEL_MODES = frozenset({"channel_get", "channel_posts", "channel_mentions", "channel_forwards"})

TGDEN_MODES = (
    "groups",
    "channels",
    "bots",
    "lookup",
    "channel-posts",
    "classifieds",
    "buyer-preview",
    "post-search",
)

PROVIDER_META: dict[str, dict[str, Any]] = {
    "chatcrawler": {
        "id": "chatcrawler",
        "name": "ChatCrawler",
        "tagline": "Author posts across public Telegram spaces, username history & group activity.",
        "license": "Proprietary (BYOK)",
        "key_env": "CHATCRAWLER_API_KEY",
        "key_required": True,
        "website_url": "https://chatcrawler.app",
        "docs_url": "https://chatcrawler.app",
        "source_url": "",
        "modes": [
            {"id": "author_posts", "label": "Author Posts"},
            {"id": "username_history", "label": "Username History"},
            {"id": "group_activity", "label": "Public Group Activity"},
        ],
    },
    "telemetry": {
        "id": "telemetry",
        "name": "Telemetry",
        "tagline": "Full-text boolean search across public Telegram messages & informational links.",
        "license": "Proprietary (BYOK)",
        "key_env": "TELEMETRY_API_KEY",
        "key_required": True,
        "website_url": "https://www.telemetryapp.io",
        "docs_url": "https://www.telemetryapp.io",
        "source_url": "",
        "modes": [
            {"id": "fulltext", "label": "Boolean Full-Text"},
            {"id": "mentions_graph", "label": "Mentions & Forwards"},
            {"id": "channel_analytics", "label": "Channel Analytics"},
        ],
    },
    "tgden": {
        "id": "tgden",
        "name": "tgden",
        "tagline": "Search large public Telegram group chats, channels, bots, posts & classifieds.",
        "license": "MIT client (JustJuice55/tgden-api) · Hosted MCP",
        "key_env": "TGDEN_API_KEY",
        "key_required": False,
        "website_url": "https://tgden.com",
        "docs_url": "https://github.com/JustJuice55/tgden-api",
        "source_url": "https://github.com/JustJuice55/tgden-api",
        "modes": [
            {"id": "groups", "label": "Public Groups"},
            {"id": "channels", "label": "Channels"},
            {"id": "post-search", "label": "Post Search"},
            {"id": "channel-posts", "label": "Channel Posts"},
            {"id": "lookup", "label": "Username Lookup"},
            {"id": "bots", "label": "Bots"},
            {"id": "classifieds", "label": "Classifieds"},
            {"id": "buyer-preview", "label": "Buyer Preview"},
        ],
    },
    "tgstat": {
        "id": "tgstat",
        "name": "TGStat",
        "tagline": "Official API: post search, channel stats, mentions/forwards graph & keyword breakdown.",
        "license": "Proprietary (BYOK · Official API)",
        "key_env": "TGSTAT_API_KEY",
        "key_required": True,
        "website_url": "https://tgstat.ru",
        "docs_url": "https://api.tgstat.ru/docs/ru/start/intro.html",
        "source_url": "",
        "modes": [
            {"id": "posts_search", "label": "Posts Search (/posts/search)"},
            {"id": "channels_search", "label": "Channel Search (/channels/search)"},
            {"id": "channel_get", "label": "Channel Info (/channels/get)"},
            {"id": "channel_posts", "label": "Channel Posts (/channels/posts)"},
            {"id": "channel_mentions", "label": "Mentions (/channels/mentions)"},
            {"id": "channel_forwards", "label": "Forwards (/channels/forwards)"},
            {"id": "words_by_channels", "label": "Mentions by Channel"},
        ],
    },
}

DEFAULT_CONFIG: dict[str, Any] = {
    "chatcrawler": {
        "endpoint": "",
        "method": "POST",
        "auth_header": "bearer",  # bearer | x-api-key | query_token | none
        "query_param": "query",
        "limit_param": "limit",
    },
    "telemetry": {
        "endpoint": "",
        "method": "POST",
        "auth_header": "bearer",  # bearer | x-api-key | query_token | none
        "query_param": "query",
        "limit_param": "limit",
    },
    "tgden": {
        "transport": "mcp",  # mcp | rest
        "endpoint": DEFAULT_TGDEN_MCP_URL,
        "method": "POST",
        "auth_header": "none",  # none | bearer | x-api-key | query_token
        "query_param": "query",
        "limit_param": "limit",
    },
    "tgstat": {
        "endpoint": DEFAULT_TGSTAT_API_URL,
        "method": "GET",
        "auth_header": "query_token",  # ?token=<TGSTAT_API_KEY>
        "query_param": "q",
        "limit_param": "limit",
    },
    "ai": {
        "enabled": False,
        "provider": "ollama",  # ollama | byok
        "ollama_url": DEFAULT_OLLAMA_URL,
        "ollama_model": DEFAULT_OLLAMA_MODEL,
        "byok_endpoint": DEFAULT_AI_BYOK_ENDPOINT,
        "byok_model": DEFAULT_AI_BYOK_MODEL,
    },
}

_TG_HANDLE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{3,31}$")
_TG_MENTION_RE = re.compile(r"(?<![A-Za-z0-9_.])@([A-Za-z][A-Za-z0-9_]{3,31})\b")
_TG_LINK_RE = re.compile(r"(?:https?://)?t\.me/(?:s/)?([A-Za-z][A-Za-z0-9_]{3,31})", re.I)
_PARAM_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]{0,40}$")
_RESERVED_TG_SLUGS = frozenset({"joinchat", "addstickers", "addemoji", "share", "proxy", "socks", "iv", "login"})


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _is_loopback_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception:
        return False
    return parsed.scheme in ("http", "https") and (parsed.hostname or "").lower() in ("127.0.0.1", "localhost", "::1")


def _private_allowed_by_policy(host: str, ip: Any, security: Any) -> bool:
    if security is None:
        return False
    with security._lock:
        if security._data.get("allow_private_ranges"):
            return True
        exceptions = list(security._data.get("allowed_private_cidrs") or [])
    return bool(security._private_allowed_by_exception(host, ip, None, exceptions))


def _validate_api_endpoint(url: str, *, security: Any = None, allow_empty: bool = False) -> str:
    clean = str(url or "").strip()
    if not clean:
        if allow_empty:
            return ""
        raise ValueError("Endpoint URL cannot be empty.")
    parsed = urllib.parse.urlparse(clean)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if scheme not in ("http", "https") or not host:
        raise ValueError("API endpoint must be a valid HTTPS URL (or loopback HTTP when allowed by Lab policy).")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("API endpoint URL must not embed credentials.")
    ip_lit = _parse_ip(host)
    if ip_lit is not None:
        if is_non_public_ip(ip_lit) and not _private_allowed_by_policy(str(ip_lit), ip_lit, security):
            raise ValueError(f"Endpoint IP '{ip_lit}' is blocked by private-range policy. Enable Lab Mode or add a Lab Exception CIDR first.")
    elif _is_internal_hostname(host) and not _private_allowed_by_policy(host, None, security):
        raise ValueError(f"Internal endpoint hostname '{host}' is blocked by private-range policy. Enable Lab Mode or add a Lab Exception CIDR first.")
    if scheme == "http" and not _is_loopback_url(clean):
        raise ValueError("API endpoint must use HTTPS (HTTP is allowed only for loopback servers permitted by Lab policy).")
    if scheme == "http" and _is_loopback_url(clean):
        loop_ip = ip_lit if ip_lit is not None else _parse_ip("127.0.0.1")
        if not _private_allowed_by_policy(host, loop_ip, security):
            raise ValueError("Loopback HTTP API endpoint requires Lab Mode or a matching Lab Exception CIDR (e.g. 127.0.0.1/32).")
    return clean


def _validate_ollama_url(url: str) -> str:
    clean = str(url or DEFAULT_OLLAMA_URL).strip().rstrip("/")
    parsed = urllib.parse.urlparse(clean)
    host = (parsed.hostname or "").strip().lower()
    if (
        (parsed.scheme or "").lower() not in ("http", "https")
        or host not in ("127.0.0.1", "localhost", "::1")
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Ollama URL must point strictly to localhost / 127.0.0.1.")
    return clean


def _clean_tg_handle(raw: str) -> str:
    s = str(raw or "").strip()
    m = _TG_LINK_RE.match(s)
    if m:
        s = m.group(1)
    s = s.lstrip("@").strip()
    return s if _TG_HANDLE_RE.match(s) and s.lower() not in _RESERVED_TG_SLUGS else ""


def _build_auth_headers(auth_mode: str, api_key: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    if api_key:
        if auth_mode == "x-api-key":
            headers["x-api-key"] = api_key
        elif auth_mode == "bearer":
            headers["Authorization"] = f"Bearer {api_key}"
    return headers


def _extract_records(payload: Any) -> list[dict[str, Any]]:
    """Extract list of result dicts from REST envelopes or MCP JSON-RPC responses."""
    if payload is None:
        return []
    # Unwrap MCP JSON-RPC envelope
    if isinstance(payload, dict) and "result" in payload and isinstance(payload["result"], dict):
        res = payload["result"]
        if isinstance(res.get("structuredContent"), (dict, list)):
            return _extract_records(res["structuredContent"])
        content = res.get("content")
        if isinstance(content, list):
            records: list[dict[str, Any]] = []
            for block in content:
                if not isinstance(block, dict):
                    continue
                if isinstance(block.get("json"), (dict, list)):
                    records.extend(_extract_records(block["json"]))
                elif isinstance(block.get("text"), str) and block["text"].strip():
                    txt = block["text"].strip()
                    try:
                        parsed = json.loads(txt)
                        records.extend(_extract_records(parsed))
                    except json.JSONDecodeError:
                        records.append({"text": txt})
            return records
    if isinstance(payload, list):
        return [x if isinstance(x, dict) else {"text": str(x)} for x in payload]
    if isinstance(payload, dict):
        # Unwrap TGStat API envelope (`{"status": "ok", "response": ...}`)
        if "response" in payload and isinstance(payload["response"], (dict, list)):
            nested = _extract_records(payload["response"])
            if nested:
                return nested
        for key in ("results", "items", "data", "messages", "posts", "channels", "groups", "bots", "hits", "matches", "listings"):
            val = payload.get(key)
            if isinstance(val, list):
                return [x if isinstance(x, dict) else {"text": str(x)} for x in val]
            if isinstance(val, dict):
                nested = _extract_records(val)
                if nested:
                    return nested
        if any(k in payload for k in ("username", "handle", "title", "name", "text", "message", "snippet", "description", "url", "link", "channel_id", "about")):
            return [payload]
    return []


def normalize_provider_results(
    provider_id: str,
    mode: str,
    raw_payload: Any,
    query: str,
    *,
    limit: int = 20,
) -> list[dict[str, Any]]:
    """Normalize arbitrary BYOK REST or tgden MCP records into probability-ranked findings."""
    meta = PROVIDER_META[provider_id]
    q_tokens = [t.lower() for t in re.split(r"[\s,;|()\"']+", query) if len(t) >= 2 and t.upper() not in ("AND", "OR", "NOT")]
    raw_items = _extract_records(raw_payload)[: max(1, min(200, int(limit or 20)))]
    out: list[dict[str, Any]] = []

    for idx, rec in enumerate(raw_items):
        if not isinstance(rec, dict):
            continue
        username_raw = (
            rec.get("username")
            or rec.get("handle")
            or rec.get("channel_username")
            or rec.get("author_username")
            or rec.get("author")
            or ""
        )
        handle = _clean_tg_handle(str(username_raw))
        title = str(
            rec.get("title")
            or rec.get("name")
            or rec.get("channel")
            or rec.get("group_name")
            or (f"@{handle}" if handle else "")
            or ""
        ).strip()
        snippet = str(
            rec.get("text")
            or rec.get("message")
            or rec.get("snippet")
            or rec.get("content")
            or rec.get("description")
            or rec.get("about")
            or rec.get("bio")
            or ""
        ).strip()
        url_raw = str(rec.get("url") or rec.get("link") or rec.get("post_url") or rec.get("telegram_url") or "").strip()
        if not handle and url_raw:
            m = _TG_LINK_RE.search(url_raw)
            if m and m.group(1).lower() not in _RESERVED_TG_SLUGS:
                handle = m.group(1)
        target_url = safe_http_url(url_raw) or (f"https://t.me/{handle}" if handle else "")
        posted_raw = rec.get("date") or rec.get("timestamp") or rec.get("posted_at") or rec.get("created_at") or ""
        if isinstance(posted_raw, (int, float)) and posted_raw > 1_000_000_000:
            posted_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(float(posted_raw)))
        else:
            posted_at = str(posted_raw)[:32]
        kind = str(rec.get("type") or rec.get("peer_type") or rec.get("kind") or mode or "entry").strip()[:32]
        members_raw = rec.get("members") or rec.get("subscribers") or rec.get("member_count") or rec.get("participants_count")
        members: int | None = None
        if isinstance(members_raw, (int, float)):
            members = int(members_raw)
        elif isinstance(members_raw, str) and members_raw.replace(",", "").isdigit():
            members = int(members_raw.replace(",", ""))

        # Confidence / relevance scoring (0.20..0.96), sorted highest first
        score_raw = rec.get("score") or rec.get("relevance") or rec.get("confidence") or rec.get("trust_score")
        conf: float
        if isinstance(score_raw, (int, float)):
            sv = float(score_raw)
            if sv > 1.0:
                sv = min(1.0, sv / 100.0)
            conf = max(0.15, min(0.96, sv))
        else:
            hay = f"{title} {handle} {snippet}".lower()
            base = 0.64 - min(0.24, idx * 0.015)
            if q_tokens:
                hits = sum(1 for tok in q_tokens if tok in hay)
                base += (hits / len(q_tokens)) * 0.18
            conf = max(0.15, min(0.86, base))
            if handle and any(handle.lower() == tok.lstrip("@") for tok in q_tokens):
                conf = max(conf, 0.94)

        # Extract entities mentioned inside text for relationship graph
        combined = f"{title} {snippet} {url_raw}"
        mentions = sorted({
            m.group(1)
            for m in _TG_MENTION_RE.finditer(combined)
            if m.group(1).lower() not in _RESERVED_TG_SLUGS
        })[:20]
        linked_tg = sorted({
            m.group(1)
            for m in _TG_LINK_RE.finditer(combined)
            if m.group(1).lower() not in _RESERVED_TG_SLUGS
        })[:20]
        raw_entities = extract_entities_from_text(combined)[:20]

        value = title or (snippet[:120] if snippet else f"Result #{idx + 1}")
        meta_parts = [p for p in [f"@{handle}" if handle else "", f"{members:,} members" if members is not None else "", posted_at] if p]
        source_urls = []
        if meta.get("source_url"):
            source_urls.append({"name": f"{meta['name']} code", "url": meta["source_url"]})
        elif meta.get("website_url"):
            source_urls.append({"name": meta["name"], "url": meta["website_url"]})

        out.append({
            "id": uuid.uuid4().hex[:10],
            "provider": provider_id,
            "provider_name": meta["name"],
            "mode": mode,
            "kind": kind,
            "title": value[:180],
            "value": value[:240],
            "handle": handle,
            "author": str(rec.get("author") or rec.get("sender") or "")[:80],
            "snippet": snippet[:600],
            "meta": " · ".join(meta_parts)[:200],
            "members": members,
            "posted_at": posted_at,
            "target_url": target_url,
            "confidence": round(conf, 4),
            "probability_pct": int(round(conf * 100)),
            "sources": [meta["name"]],
            "source_urls": source_urls,
            "mentions": mentions,
            "linked_channels": linked_tg,
            "entities": raw_entities,
        })

    out.sort(key=lambda r: (-float(r["confidence"]), r["title"].lower()))
    return out


def build_relationship_graph(items: list[dict[str, Any]], query: str) -> dict[str, Any]:
    """Build lightweight node/edge relationship graph linking query, channels, mentions, domains, emails & phones."""
    nodes: dict[str, dict[str, Any]] = {}
    edges: dict[tuple[str, str, str], dict[str, Any]] = {}

    def add_node(nid: str, label: str, ntype: str, *, is_root: bool = False, url: str = "", conf: float = 0.7) -> None:
        if nid not in nodes:
            nodes[nid] = {
                "id": nid,
                "label": label[:48],
                "value": label[:180],
                "type": ntype,
                "is_root": is_root,
                "url": safe_http_url(url),
                "confidence": round(conf, 2),
                "weight": 1,
            }
        else:
            nodes[nid]["weight"] += 1
            if conf > nodes[nid]["confidence"]:
                nodes[nid]["confidence"] = round(conf, 2)

    def add_edge(src: str, dst: str, label: str) -> None:
        if src == dst or src not in nodes or dst not in nodes:
            return
        key = (src, dst, label)
        if key not in edges:
            edges[key] = {"from": src, "to": dst, "label": label, "weight": 1}
        else:
            edges[key]["weight"] += 1

    root_label = (query or "Telegram Query").strip()[:60]
    root_id = "root"
    add_node(root_id, root_label, "query", is_root=True, conf=1.0)

    for it in items[:120]:
        conf = float(it.get("confidence") or 0.6)
        handle = str(it.get("handle") or "").strip()
        if handle:
            ch_id = f"tg:{handle.lower()}"
            add_node(ch_id, f"@{handle}", "channel", url=f"https://t.me/{handle}", conf=conf)
            add_edge(root_id, ch_id, it.get("provider_name") or "hit")
            src_id = ch_id
        else:
            src_id = root_id

        for m_handle in (it.get("mentions") or [])[:12]:
            mid = f"tg:{m_handle.lower()}"
            add_node(mid, f"@{m_handle}", "username", url=f"https://t.me/{m_handle}", conf=max(0.45, conf - 0.1))
            add_edge(src_id, mid, "mentions")

        for l_ch in (it.get("linked_channels") or [])[:12]:
            lid = f"tg:{l_ch.lower()}"
            add_node(lid, f"@{l_ch}", "channel", url=f"https://t.me/{l_ch}", conf=max(0.5, conf - 0.08))
            add_edge(src_id, lid, "links")

        for ent in (it.get("entities") or [])[:10]:
            etype = str(ent.get("type") or "")
            eval_s = str(ent.get("value") or "").strip()
            if not eval_s or etype not in ("domain", "email", "phone", "ip"):
                continue
            eid = f"{etype}:{eval_s.lower()}"
            add_node(eid, eval_s, etype, conf=max(0.45, conf - 0.12))
            add_edge(src_id, eid, etype)

    node_list = sorted(nodes.values(), key=lambda n: (not n["is_root"], -n["weight"], -n["confidence"]))[:80]
    keep_ids = {n["id"] for n in node_list}
    edge_list = [e for e in edges.values() if e["from"] in keep_ids and e["to"] in keep_ids][:140]
    counts: dict[str, int] = {}
    for n in node_list:
        if not n["is_root"]:
            counts[n["type"]] = counts.get(n["type"], 0) + 1
    return {"root_id": root_id, "nodes": node_list, "edges": edge_list, "counts": counts}


class TelegramConfigStore:
    """Thread-safe BYOK endpoint and optional AI synthesis settings (secrets live in KeyStore)."""

    def __init__(self, path: Path, key_store: Any = None, security: Any = None) -> None:
        self.path = path
        self.key_store = key_store
        self.security = security
        self._lock = threading.Lock()
        self._data: dict[str, Any] = self._fresh_defaults()
        self._load()

    @staticmethod
    def _fresh_defaults() -> dict[str, Any]:
        return json.loads(json.dumps(DEFAULT_CONFIG))

    def _load(self) -> None:
        raw = load_json_safe(self.path, {})
        if not isinstance(raw, dict):
            return
        for section, defaults in DEFAULT_CONFIG.items():
            incoming = raw.get(section)
            if not isinstance(incoming, dict):
                continue
            for k, dv in defaults.items():
                if k not in incoming:
                    continue
                if isinstance(dv, bool):
                    self._data[section][k] = bool(incoming[k])
                else:
                    self._data[section][k] = str(incoming[k] if incoming[k] is not None else dv).strip()

    def _save(self) -> None:
        write_private_json(self.path, self._data)

    def get(self) -> dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self._data))

    def update(self, patch: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(patch, dict):
            raise ValueError("Expected JSON object.")
        with self._lock:
            next_data = json.loads(json.dumps(self._data))
            for pid in ("chatcrawler", "telemetry", "tgden", "tgstat"):
                sec = patch.get(pid)
                if not isinstance(sec, dict):
                    continue
                if "endpoint" in sec:
                    next_data[pid]["endpoint"] = _validate_api_endpoint(
                        str(sec["endpoint"] or ""),
                        security=self.security,
                        allow_empty=(pid in ("chatcrawler", "telemetry")),
                    )
                if "method" in sec:
                    m = str(sec["method"] or "POST").strip().upper()
                    if m not in ("POST", "GET"):
                        raise ValueError(f"{pid}.method must be GET or POST.")
                    next_data[pid]["method"] = m
                if "auth_header" in sec:
                    ah = str(sec["auth_header"] or "bearer").strip().lower()
                    if ah not in ("bearer", "x-api-key", "query_token", "none"):
                        raise ValueError(f"{pid}.auth_header must be 'bearer', 'x-api-key', 'query_token', or 'none'.")
                    next_data[pid]["auth_header"] = ah
                if "query_param" in sec:
                    qp = str(sec["query_param"] or "query").strip()
                    if not _PARAM_NAME_RE.match(qp):
                        raise ValueError(f"Invalid {pid}.query_param name.")
                    next_data[pid]["query_param"] = qp
                if "limit_param" in sec:
                    lp = str(sec["limit_param"] or "limit").strip()
                    if not _PARAM_NAME_RE.match(lp):
                        raise ValueError(f"Invalid {pid}.limit_param name.")
                    next_data[pid]["limit_param"] = lp
                if pid == "tgden" and "transport" in sec:
                    tr = str(sec["transport"] or "mcp").strip().lower()
                    if tr not in ("mcp", "rest"):
                        raise ValueError("tgden.transport must be 'mcp' or 'rest'.")
                    next_data[pid]["transport"] = tr

            ai_sec = patch.get("ai")
            if isinstance(ai_sec, dict):
                if "enabled" in ai_sec:
                    next_data["ai"]["enabled"] = bool(ai_sec["enabled"])
                if "provider" in ai_sec:
                    ap = str(ai_sec["provider"] or "ollama").strip().lower()
                    if ap not in ("ollama", "byok"):
                        raise ValueError("ai.provider must be 'ollama' or 'byok'.")
                    next_data["ai"]["provider"] = ap
                if "ollama_url" in ai_sec:
                    next_data["ai"]["ollama_url"] = _validate_ollama_url(str(ai_sec["ollama_url"]))
                if "ollama_model" in ai_sec:
                    next_data["ai"]["ollama_model"] = str(ai_sec["ollama_model"] or DEFAULT_OLLAMA_MODEL).strip()[:120]
                if "byok_endpoint" in ai_sec:
                    next_data["ai"]["byok_endpoint"] = _validate_api_endpoint(
                        str(ai_sec["byok_endpoint"] or DEFAULT_AI_BYOK_ENDPOINT),
                        security=self.security,
                        allow_empty=False,
                    )
                if "byok_model" in ai_sec:
                    next_data["ai"]["byok_model"] = str(ai_sec["byok_model"] or DEFAULT_AI_BYOK_MODEL).strip()[:120]

            self._data = next_data
            self._save()
            return json.loads(json.dumps(self._data))

    def reset(self) -> dict[str, Any]:
        with self._lock:
            self._data = self._fresh_defaults()
            self._save()
            return json.loads(json.dumps(self._data))


class TelegramManager:
    """Executes lawful, IP-pinned Telegram OSINT queries across tgden (MCP/REST) and BYOK platforms."""

    def __init__(
        self,
        data_dir: Path,
        *,
        key_store: Any = None,
        security: Any = None,
        on_complete: Callable[[dict[str, Any]], None] | None = None,
        storage: Any = None,
    ) -> None:
        self.data_dir = data_dir
        self.runs_file = data_dir / "telegram_runs.json"
        self.key_store = key_store
        self.security = security
        self.on_complete = on_complete
        self.storage = storage
        self.config = TelegramConfigStore(data_dir / "telegram_config.json", key_store=key_store, security=security)
        self._lock = threading.Lock()
        self._runs: dict[str, dict[str, Any]] = {}
        self._subscribers: list[queue.Queue[dict[str, Any]]] = []
        self._load_runs()

    @staticmethod
    def _run_fts_text(r: dict[str, Any]) -> tuple[str, str]:
        title = str(r.get("query") or r.get("author") or r.get("channel") or "").strip()
        snippets = " ".join(
            f"{it.get('title', '')} {it.get('handle', '')} {it.get('snippet', '')}"
            for it in (r.get("results") or [])[:150]
        )
        body = f"{r.get('author', '')} {r.get('channel', '')} {' '.join(r.get('providers') or [])} {snippets}"
        return title, body

    def _persist_run(self, r: dict[str, Any]) -> None:
        if self.storage is not None:
            title, body = self._run_fts_text(r)
            self.storage.put("telegram_runs", r["id"], r, sort_key=str(r.get("started_at") or ""), title=title, body=body)
        else:
            self._save_runs()

    def _load_runs(self) -> None:
        if self.storage is not None:
            self.storage.migrate_json_if_needed(
                "telegram_runs",
                self.runs_file,
                id_fn=lambda x: str(x.get("id") or ""),
                sort_fn=lambda x: str(x.get("started_at") or ""),
                text_fn=self._run_fts_text,
            )
            items = self.storage.list("telegram_runs", limit=500)
        else:
            items = load_json_safe(self.runs_file, [])
        if isinstance(items, list):
            for it in items[-500:]:
                if isinstance(it, dict) and it.get("id"):
                    self._runs[it["id"]] = it

    def _save_runs(self) -> None:
        ordered = sorted(self._runs.values(), key=lambda r: r.get("started_at", ""), reverse=True)[:100]
        write_private_json(self.runs_file, ordered)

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

    def _redact(self, text: str, limit: int = 260) -> str:
        clean = str(text or "")
        if self.key_store is not None:
            clean = self.key_store.redact(clean)
        return clean[:limit]

    def get_status(self) -> dict[str, Any]:
        cfg = self.config.get()
        configured_keys = self.key_store.configured_set() if self.key_store is not None else set()
        providers: list[dict[str, Any]] = []
        for pid in ("chatcrawler", "telemetry", "tgden", "tgstat"):
            meta = PROVIDER_META[pid]
            pcfg = cfg[pid]
            has_key = meta["key_env"] in configured_keys
            has_ep = bool(pcfg.get("endpoint"))
            ready = has_ep and (has_key or not meta["key_required"])
            providers.append({
                **meta,
                "config": pcfg,
                "key_configured": has_key,
                "endpoint_configured": has_ep,
                "ready": ready,
            })
        return {
            "providers": providers,
            "config": cfg,
            "ai_key_configured": "VLM_API_KEY" in configured_keys,
        }

    def list_runs(self) -> list[dict[str, Any]]:
        with self._lock:
            ordered = sorted(self._runs.values(), key=lambda r: r.get("started_at", ""), reverse=True)[:100]
            return [
                {
                    "id": r["id"],
                    "query": r.get("query", ""),
                    "mode_map": r.get("mode_map") or {},
                    "providers": r.get("providers") or [],
                    "status": r.get("status", "completed"),
                    "result_count": len(r.get("results") or []),
                    "case_id": r.get("case_id", ""),
                    "started_at": r.get("started_at", ""),
                    "duration_s": r.get("duration_s", 0.0),
                    "provider_statuses": r.get("provider_statuses") or {},
                }
                for r in ordered
            ]

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        with self._lock:
            rec = self._runs.get(run_id)
            return json.loads(json.dumps(rec)) if rec else None

    def delete_run(self, run_id: str) -> bool:
        with self._lock:
            if run_id not in self._runs:
                return False
            del self._runs[run_id]
            if self.storage is not None:
                self.storage.delete("telegram_runs", run_id)
            else:
                self._save_runs()
            return True

    def clear_all(self) -> int:
        with self._lock:
            n = len(self._runs)
            self._runs.clear()
            if self.storage is not None:
                self.storage.clear("telegram_runs")
                self.runs_file.unlink(missing_ok=True)
            else:
                self._save_runs()
            return n

    def probe_tgden_mcp(self) -> tuple[dict[str, Any], int]:
        """Run read-only JSON-RPC `tools/list` against configured tgden MCP endpoint."""
        if self.security is not None:
            self.security.ensure_lawful_use()
        cfg = self.config.get()["tgden"]
        endpoint = _validate_api_endpoint(cfg.get("endpoint") or DEFAULT_TGDEN_MCP_URL, security=self.security)
        api_key = self.key_store.get("TGDEN_API_KEY") if self.key_store else ""
        headers = {
            "Accept": "application/json, text/event-stream",
            **_build_auth_headers(cfg.get("auth_header") or "none", api_key),
        }
        payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
        try:
            status_code, raw_body = safe_post_json(
                endpoint,
                payload,
                headers=headers,
                timeout=15.0,
                security=self.security,
                allow_allowlist_bypass=True,
            )
        except Exception as exc:
            return {"ok": False, "endpoint": endpoint, "error": self._redact(str(exc), 300)}, 502

        body_txt = raw_body.decode("utf-8", errors="replace")
        if status_code >= 400:
            return {
                "ok": False,
                "endpoint": endpoint,
                "http_status": status_code,
                "error": self._redact(f"MCP endpoint returned HTTP {status_code}: {body_txt}", 300),
            }, status_code if 400 <= status_code < 600 else 502
        try:
            parsed = self._parse_mcp_response(body_txt)
            tools = (((parsed.get("result") or {}).get("tools")) or []) if isinstance(parsed, dict) else []
        except Exception as exc:
            return {"ok": False, "endpoint": endpoint, "error": self._redact(str(exc), 240)}, 502
        return {
            "ok": True,
            "endpoint": endpoint,
            "tool_count": len(tools),
            "tools": [{"name": t.get("name"), "description": str(t.get("description") or "")[:160]} for t in tools if isinstance(t, dict)],
        }, 200

    @staticmethod
    def _parse_mcp_response(body_txt: str) -> Any:
        txt = body_txt.strip()
        if not txt:
            return {}
        try:
            return json.loads(txt)
        except json.JSONDecodeError:
            pass
        # Handle SSE-framed JSON-RPC responses (`data: {...}`)
        for ln in txt.splitlines():
            if ln.startswith("data:"):
                chunk = ln[5:].strip()
                if chunk:
                    try:
                        return json.loads(chunk)
                    except json.JSONDecodeError:
                        continue
        raise ValueError("Unparseable MCP response payload.")

    def probe_tgstat_usage(self) -> tuple[dict[str, Any], int]:
        """Run free TGStat `/usage/stat` check (does not consume API quota; token redacted from errors)."""
        if self.security is not None:
            self.security.ensure_lawful_use()
        api_key = self.key_store.get("TGSTAT_API_KEY") if self.key_store else ""
        if not api_key:
            return {"ok": False, "error": "Add TGSTAT_API_KEY in Settings → API Keys first."}, 428
        cfg = self.config.get()["tgstat"]
        base_ep = _validate_api_endpoint(cfg.get("endpoint") or DEFAULT_TGSTAT_API_URL, security=self.security).rstrip("/")
        full_url = f"{base_ep}/usage/stat?{urllib.parse.urlencode({'token': api_key})}"
        try:
            status_code, raw_body = safe_get_json(
                full_url,
                timeout=15.0,
                security=self.security,
                allow_allowlist_bypass=True,
            )
        except Exception as exc:
            return {"ok": False, "endpoint": base_ep, "error": self._redact(str(exc), 300)}, 502
        body_txt = raw_body.decode("utf-8", errors="replace")
        if status_code >= 400:
            return {
                "ok": False,
                "endpoint": base_ep,
                "http_status": status_code,
                "error": self._redact(f"TGStat returned HTTP {status_code}: {body_txt}", 300),
            }, status_code if 400 <= status_code < 600 else 502
        try:
            parsed = json.loads(body_txt)
        except json.JSONDecodeError as exc:
            return {"ok": False, "endpoint": base_ep, "error": self._redact(str(exc), 240)}, 502
        if isinstance(parsed, dict) and parsed.get("status") == "error":
            return {
                "ok": False,
                "endpoint": base_ep,
                "error": self._redact(str(parsed.get("error") or "TGStat API error."), 260),
            }, 400
        return {
            "ok": True,
            "endpoint": base_ep,
            "usage": parsed.get("response") if isinstance(parsed, dict) else parsed,
        }, 200

    def _call_provider(
        self,
        pid: str,
        mode: str,
        query: str,
        limit: int,
        author: str,
        channel: str,
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        t0 = time.time()
        meta = PROVIDER_META[pid]
        pcfg = self.config.get()[pid]
        endpoint = str(pcfg.get("endpoint") or "").strip()
        api_key = self.key_store.get(meta["key_env"]) if self.key_store else ""

        if not endpoint:
            return (
                {
                    "status": "not_configured",
                    "error": f"Configure official {meta['name']} API endpoint in BYOK & Models.",
                    "result_count": 0,
                    "duration_s": 0.0,
                },
                [],
            )
        if meta["key_required"] and not api_key:
            return (
                {
                    "status": "missing_key",
                    "error": f"Add {meta['key_env']} in Settings → API Keys first.",
                    "result_count": 0,
                    "duration_s": 0.0,
                },
                [],
            )

        try:
            safe_ep = _validate_api_endpoint(endpoint, security=self.security)
        except ValueError as exc:
            return (
                {
                    "status": "error",
                    "error": self._redact(str(exc), 260),
                    "result_count": 0,
                    "duration_s": round(time.time() - t0, 2),
                },
                [],
            )

        auth_mode = str(pcfg.get("auth_header") or ("none" if pid == "tgden" else "bearer")).lower()
        headers = _build_auth_headers(auth_mode, api_key)
        qp = str(pcfg.get("query_param") or "query")
        lp = str(pcfg.get("limit_param") or "limit")

        try:
            if pid == "tgstat":
                ep_path = TGSTAT_MODE_PATHS.get(mode, "/posts/search")
                base_ep = safe_ep.rstrip("/")
                qdict_ts: dict[str, Any] = {"token": api_key}
                if mode in TGSTAT_CHANNEL_MODES:
                    raw_ch = (channel or query or author).strip()
                    handle_ts = _clean_tg_handle(raw_ch)
                    qdict_ts["channelId"] = f"@{handle_ts}" if handle_ts else raw_ch
                else:
                    qdict_ts["q"] = query or author or channel
                if mode not in ("channel_get", "words_by_channels"):
                    qdict_ts["limit"] = max(1, min(50, limit))
                full_url = f"{base_ep}{ep_path}?{urllib.parse.urlencode(qdict_ts)}"
                status_code, raw_body = safe_get_json(
                    full_url,
                    timeout=25.0,
                    security=self.security,
                    allow_allowlist_bypass=True,
                )
                body_txt = raw_body.decode("utf-8", errors="replace")
                if status_code >= 400:
                    return (
                        {
                            "status": "error",
                            "http_status": status_code,
                            "error": self._redact(f"TGStat returned HTTP {status_code}: {body_txt}", 260),
                            "result_count": 0,
                            "duration_s": round(time.time() - t0, 2),
                        },
                        [],
                    )
                parsed = json.loads(body_txt)
                if isinstance(parsed, dict) and parsed.get("status") == "error":
                    return (
                        {
                            "status": "error",
                            "http_status": status_code,
                            "error": self._redact(str(parsed.get("error") or "TGStat API error."), 260),
                            "result_count": 0,
                            "duration_s": round(time.time() - t0, 2),
                        },
                        [],
                    )
            elif pid == "tgden" and (pcfg.get("transport") or "mcp") == "mcp":
                tool_name = mode if mode in TGDEN_MODES else "groups"
                args: dict[str, Any] = {"limit": limit}
                if tool_name in ("channel-posts", "lookup"):
                    args["username"] = _clean_tg_handle(channel or query) or query.lstrip("@").strip()
                elif tool_name != "buyer-preview":
                    args["query"] = query
                headers["Accept"] = "application/json, text/event-stream"
                rpc = {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": tool_name, "arguments": args},
                }
                status_code, raw_body = safe_post_json(
                    safe_ep,
                    rpc,
                    headers=headers,
                    timeout=25.0,
                    security=self.security,
                    allow_allowlist_bypass=True,
                )
                body_txt = raw_body.decode("utf-8", errors="replace")
                if status_code >= 400:
                    return (
                        {
                            "status": "error",
                            "http_status": status_code,
                            "error": self._redact(f"{meta['name']} returned HTTP {status_code}: {body_txt}", 260),
                            "result_count": 0,
                            "duration_s": round(time.time() - t0, 2),
                        },
                        [],
                    )
                parsed = self._parse_mcp_response(body_txt)
                if isinstance(parsed, dict) and parsed.get("error"):
                    return (
                        {
                            "status": "error",
                            "error": self._redact(json.dumps(parsed["error"]), 260),
                            "result_count": 0,
                            "duration_s": round(time.time() - t0, 2),
                        },
                        [],
                    )
            else:
                method = str(pcfg.get("method") or "POST").upper()
                if method == "GET":
                    qdict: dict[str, Any] = {qp: query, lp: limit}
                    if auth_mode == "query_token" and api_key:
                        qdict["token"] = api_key
                    if mode:
                        qdict["mode"] = mode
                    if author:
                        qdict["author"] = author
                    if channel:
                        qdict["channel"] = channel
                    sep = "&" if "?" in safe_ep else "?"
                    full_url = f"{safe_ep}{sep}{urllib.parse.urlencode(qdict)}"
                    status_code, raw_body = safe_get_json(
                        full_url,
                        headers=headers,
                        timeout=25.0,
                        security=self.security,
                        allow_allowlist_bypass=True,
                    )
                else:
                    body_payload: dict[str, Any] = {qp: query, lp: limit}
                    if mode:
                        body_payload["mode"] = mode
                    if author:
                        body_payload["author"] = author
                    if channel:
                        body_payload["channel"] = channel
                    status_code, raw_body = safe_post_json(
                        safe_ep,
                        body_payload,
                        headers=headers,
                        timeout=25.0,
                        security=self.security,
                        allow_allowlist_bypass=True,
                    )
                body_txt = raw_body.decode("utf-8", errors="replace")
                if status_code >= 400:
                    return (
                        {
                            "status": "error",
                            "http_status": status_code,
                            "error": self._redact(f"{meta['name']} returned HTTP {status_code}: {body_txt}", 260),
                            "result_count": 0,
                            "duration_s": round(time.time() - t0, 2),
                        },
                        [],
                    )
                parsed = json.loads(body_txt)

            items = normalize_provider_results(pid, mode, parsed, query or author or channel, limit=limit)
            return (
                {
                    "status": "ok",
                    "http_status": status_code,
                    "error": "",
                    "result_count": len(items),
                    "duration_s": round(time.time() - t0, 2),
                },
                items,
            )
        except Exception as exc:
            return (
                {
                    "status": "error",
                    "error": self._redact(str(exc), 260),
                    "result_count": 0,
                    "duration_s": round(time.time() - t0, 2),
                },
                [],
            )

    def execute_search(
        self,
        *,
        providers: list[str],
        query: str,
        mode_map: dict[str, str] | None = None,
        limit: int = 20,
        author: str = "",
        channel: str = "",
        case_id: str = "",
    ) -> dict[str, Any]:
        """Run one or more Telegram OSINT connectors synchronously and persist normalized results."""
        if self.security is not None:
            self.security.ensure_lawful_use()
        q = str(query or "").strip()
        auth_s = str(author or "").strip()
        ch_s = str(channel or "").strip()
        if not (q or auth_s or ch_s):
            raise ValueError("Enter a search query, author handle, or public channel username.")
        chosen = [p for p in providers if p in PROVIDER_META]
        if not chosen:
            raise ValueError("Select at least one provider (ChatCrawler, Telemetry, tgden, or TGStat).")
        lim = max(1, min(100, int(limit or 20)))
        mmap = {k: str(v or "") for k, v in (mode_map or {}).items() if k in PROVIDER_META}

        # Check allowlist strictly when enabled and query is a bare handle/domain/URL.
        if self.security is not None:
            with self.security._lock:
                al_on = bool(self.security._data.get("allowlist_enabled"))
            if al_on:
                for probe in (auth_s, ch_s):
                    if probe:
                        self.security.check_target(probe.lstrip("@"), "username", check_lawful_use=False)
                if q and " " not in q and (q.startswith("@") or q.startswith("http") or "." in q):
                    kind = "username" if q.startswith("@") else ("url" if q.startswith("http") else "domain")
                    self.security.check_target(q.lstrip("@") if kind == "username" else q, kind, check_lawful_use=False)

        t0 = time.time()
        statuses: dict[str, dict[str, Any]] = {}
        merged: list[dict[str, Any]] = []

        def _run_one(pid: str) -> tuple[str, dict[str, Any], list[dict[str, Any]]]:
            default_mode = PROVIDER_META[pid]["modes"][0]["id"]
            mode = mmap.get(pid) or default_mode
            try:
                st, items = self._call_provider(pid, mode, q, lim, auth_s, ch_s)
                return pid, st, items
            except Exception as exc:
                return (
                    pid,
                    {
                        "status": "error",
                        "error": self._redact(str(exc), 260),
                        "result_count": 0,
                        "duration_s": round(time.time() - t0, 2),
                    },
                    [],
                )

        if len(chosen) == 1:
            pid, st, items = _run_one(chosen[0])
            statuses[pid] = st
            merged.extend(items)
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(6, len(chosen)))) as pool:
                futures = [pool.submit(_run_one, pid) for pid in chosen]
                results_by_pid = {}
                for fut in concurrent.futures.as_completed(futures):
                    pid, st, items = fut.result()
                    results_by_pid[pid] = (st, items)
                for pid in chosen:
                    st, items = results_by_pid[pid]
                    statuses[pid] = st
                    merged.extend(items)

        merged.sort(key=lambda r: (-float(r["confidence"]), r["title"].lower()))
        graph = build_relationship_graph(merged, q or auth_s or ch_s)
        any_ok = any(st["status"] == "ok" for st in statuses.values())
        any_err = any(st["status"] == "error" for st in statuses.values())
        run_status = "completed" if any_ok else ("failed" if any_err else "unconfigured")

        run_id = uuid.uuid4().hex[:12]
        record: dict[str, Any] = {
            "id": run_id,
            "query": q,
            "author": auth_s,
            "channel": ch_s,
            "providers": chosen,
            "mode_map": mmap,
            "limit": lim,
            "case_id": str(case_id or ""),
            "status": run_status,
            "provider_statuses": statuses,
            "results": merged[:300],
            "graph": graph,
            "ai_synthesis": None,
            "started_at": _now_iso(),
            "duration_s": round(time.time() - t0, 2),
        }
        with self._lock:
            self._runs[run_id] = record
            self._persist_run(record)
        self._broadcast({"type": "telegram_run_state", "run": self.get_run(run_id)})
        if self.on_complete is not None and merged:
            try:
                self.on_complete(record)
            except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, RuntimeError) as exc:
                logger.warning("Telegram run %s on_complete callback failed: %s", run_id, exc)
        return self.get_run(run_id) or record

    def synthesize_run(self, run_id: str) -> tuple[dict[str, Any], int]:
        """Manual-only BYOK/Ollama AI synthesis over normalized Telegram hits & extracted links."""
        if self.security is not None:
            self.security.ensure_lawful_use()
        ai_cfg = self.config.get()["ai"]
        if not ai_cfg.get("enabled"):
            return (
                {
                    "error": "AI synthesis is OFF by default. Enable it in BYOK & Models first.",
                    "ai_disabled": True,
                },
                428,
            )
        run = self.get_run(run_id)
        if not run:
            return {"error": "Telegram run not found."}, 404
        items = (run.get("results") or [])[:30]
        if not items:
            return {"error": "No results in this run to synthesize."}, 400

        lines = [
            f"- [{it['provider_name']} | {it['probability_pct']}%] {it['title']} ({it.get('handle') or 'no-handle'}): {it.get('snippet', '')[:220]}"
            for it in items
        ]
        graph_counts = (run.get("graph") or {}).get("counts") or {}
        prompt = (
            "You are an OSINT analyst summarizing public Telegram search results. "
            "Do NOT invent claims beyond the supplied items.\n\n"
            f"Query: {run.get('query') or run.get('author') or run.get('channel')}\n"
            f"Extracted link counts: {json.dumps(graph_counts)}\n"
            "Items:\n" + "\n".join(lines) + "\n\n"
            "Provide a concise plain-text summary covering: key actors/channels, recurring topics, "
            "notable cross-channel links or entities, and verification caveats."
        )

        t0 = time.time()
        prov = ai_cfg.get("provider") or "ollama"
        try:
            if prov == "ollama":
                url = f"{_validate_ollama_url(ai_cfg.get('ollama_url') or DEFAULT_OLLAMA_URL)}/api/chat"
                model = str(ai_cfg.get("ollama_model") or DEFAULT_OLLAMA_MODEL)
                payload = {"model": model, "stream": False, "messages": [{"role": "user", "content": prompt}], "options": {"temperature": 0.1}}
                status_code, raw_body = safe_post_json(url, payload, timeout=90.0, allow_loopback_direct=True)
                if status_code >= 400:
                    return {"error": self._redact(f"Ollama HTTP {status_code}: {raw_body.decode('utf-8', 'replace')}", 260)}, 502
                parsed = json.loads(raw_body.decode("utf-8", errors="replace"))
                text = str(((parsed.get("message") or {}).get("content")) or parsed.get("response") or "")
            else:
                api_key = self.key_store.get("VLM_API_KEY") if self.key_store else ""
                if not api_key:
                    raise ValueError("Configure VLM_API_KEY in Settings → API Keys for BYOK AI synthesis.")
                endpoint = _validate_api_endpoint(ai_cfg.get("byok_endpoint") or DEFAULT_AI_BYOK_ENDPOINT, security=self.security)
                model = str(ai_cfg.get("byok_model") or DEFAULT_AI_BYOK_MODEL)
                payload = {"model": model, "temperature": 0.1, "max_tokens": 700, "messages": [{"role": "user", "content": prompt}]}
                headers = {"Authorization": f"Bearer {api_key}"}
                status_code, raw_body = safe_post_json(
                    endpoint,
                    payload,
                    headers=headers,
                    timeout=90.0,
                    security=self.security,
                    allow_allowlist_bypass=True,
                )
                if status_code >= 400:
                    return {"error": self._redact(f"BYOK AI HTTP {status_code}: {raw_body.decode('utf-8', 'replace')}", 260)}, 502
                parsed = json.loads(raw_body.decode("utf-8", errors="replace"))
                choices = parsed.get("choices") or []
                text = str((((choices[0] if choices else {}).get("message") or {}).get("content")) or "")
        except ValueError:
            raise
        except Exception as exc:
            err_status = int(getattr(exc, "status", 502) or 502)
            if not (400 <= err_status < 600):
                err_status = 502
            return {"error": self._redact(str(exc), 260)}, err_status

        synthesis = {
            "provider": prov,
            "model": model,
            "summary": self._redact(text.strip(), 3000),
            "duration_s": round(time.time() - t0, 2),
            "ran_at": _now_iso(),
        }
        with self._lock:
            if run_id in self._runs:
                self._runs[run_id]["ai_synthesis"] = synthesis
                self._persist_run(self._runs[run_id])
        updated = self.get_run(run_id)
        self._broadcast({"type": "telegram_run_state", "run": updated})
        return {"synthesis": synthesis, "run": updated}, 200

    def export_run(self, run_id: str, fmt: str) -> tuple[bytes, str, str] | None:
        run = self.get_run(run_id)
        if not run:
            return None
        if fmt.lower() == "json":
            return json.dumps(run, indent=2, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8", f"telegram-{run_id}.json"
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["probability_pct", "provider", "mode", "kind", "title", "handle", "members", "posted_at", "snippet", "url", "mentions", "source_url"])
        for it in run.get("results") or []:
            src_u = "; ".join(su["url"] for su in (it.get("source_urls") or []) if safe_http_url(su.get("url", "")))
            w.writerow(csv_safe_row([
                it.get("probability_pct", 0),
                it.get("provider_name", ""),
                it.get("mode", ""),
                it.get("kind", ""),
                it.get("title", ""),
                it.get("handle", ""),
                it.get("members", ""),
                it.get("posted_at", ""),
                it.get("snippet", ""),
                it.get("target_url", ""),
                " ".join(f"@{m}" for m in (it.get("mentions") or [])),
                src_u,
            ]))
        return buf.getvalue().encode("utf-8-sig"), "text/csv; charset=utf-8", f"telegram-{run_id}.csv"
