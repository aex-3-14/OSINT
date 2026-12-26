"""Probability/confidence scoring, entity extraction, pivot mapping, and source-code link helpers."""

from __future__ import annotations

import logging
import math
import re
import urllib.parse
from functools import lru_cache
from typing import Any

from .registry import DOMAIN_RE, EMAIL_RE, PHONE_RE, TOOLS, get_tool

logger = logging.getLogger(__name__)
PCT_RE = re.compile(r"(\d+(?:\.\d+)?)\s*%")
HTTP_STATUS_RE = re.compile(r"\b(?:HTTP\s*)?([1-5]\d{2})\b", re.I)
URL_RE = re.compile(r"https?://[^\s'\"<>)\]\},;]+", re.IGNORECASE)
IPV4_RE = re.compile(r"(?<!\d\.)\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b(?!\.\d)")
EMAIL_FIND_RE = re.compile(r"(?<![A-Za-z0-9._%+\-@])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}\b")
PHONE_FIND_RE = re.compile(r"(?<![A-Za-z0-9])\+[1-9][0-9()\-\s.]{6,20}[0-9](?![A-Za-z0-9])")
HOST_FIND_RE = re.compile(r"(?<![A-Za-z0-9.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I)

IGNORED_DOMAINS = {
    "github.com",
    "pypi.org",
    "docs.projectdiscovery.io",
    "openstreetmap.org",
    "nominatim.openstreetmap.org",
    "google.com",
    "bing.com",
    "yandex.com",
    "tineye.com",
    "w3.org",
    "schema.org",
    "example.com",
}

BUILTIN_SOURCE_URLS: dict[str, str] = {
    "crt.sh": "https://crt.sh/",
    "crtsh": "https://crt.sh/",
    "rdap-inspector": "https://about.rdap.org/",
    "image-locator": "https://github.com/exiftool/exiftool",
    "osv5m": "https://huggingface.co/osv5m/baseline",
    "osv-5m (mit weights)": "https://huggingface.co/osv5m/baseline",
    "telegram": "https://github.com/JustJuice55/tgden-api",
    "tgscan": "https://github.com/tgscan/tgscan",
    "telegago": "https://cse.google.com/cse?cx=006368593537057042503:efxu7xprihg",
    "tgden": "https://github.com/JustJuice55/tgden-api",
    "tgstat": "https://api.tgstat.ru/docs/ru/start/intro.html",
    "chatcrawler": "https://chatcrawler.app",
    "telemetry": "https://www.telemetryapp.io",
}

# Maps canonical node types to tools, unified goals, and default workflow pivots.
PIVOT_CATALOG: dict[str, dict[str, Any]] = {
    "domain": {
        "label": "Domain",
        "goals": ["subdomains", "domain_intel", "urls"],
        "tools": [
            {"id": "subfinder", "param": "domain"},
            {"id": "assetfinder", "param": "domain"},
            {"id": "dnsx", "param": "targets"},
            {"id": "httpx", "param": "targets"},
            {"id": "tlsx", "param": "host"},
            {"id": "cdncheck", "param": "targets"},
            {"id": "asnmap", "param": "target", "extra": {"target_kind": "domain"}},
            {"id": "rdap-inspector", "param": "target"},
            {"id": "gau", "param": "domain"},
            {"id": "katana", "param": "url"},
            {"id": "photon", "param": "url"},
            {"id": "theharvester", "param": "domain"},
            {"id": "amass", "param": "domain"},
            {"id": "chaos", "param": "domain"},
            {"id": "uncover", "param": "query", "prefix": "hostname:"},
            {"id": "spiderfoot", "param": "target"},
        ],
        "workflows": ["domain-recon-chain", "domain-full-surface", "web-endpoint-chain"],
    },
    "ip": {
        "label": "IP Address",
        "goals": ["domain_intel"],
        "tools": [
            {"id": "rdap-inspector", "param": "target"},
            {"id": "cdncheck", "param": "targets"},
            {"id": "asnmap", "param": "target", "extra": {"target_kind": "ip"}},
            {"id": "tlsx", "param": "host"},
            {"id": "shodan", "param": "target", "extra": {"action": "host"}},
            {"id": "greynoise", "param": "ip", "extra": {"action": "quick"}},
            {"id": "uncover", "param": "query", "prefix": "ip:"},
            {"id": "spiderfoot", "param": "target"},
        ],
        "workflows": [],
    },
    "email": {
        "label": "Email",
        "goals": ["emails"],
        "tools": [
            {"id": "holehe", "param": "email"},
            {"id": "socialscan", "param": "query"},
            {"id": "h8mail", "param": "email"},
            {"id": "mosint", "param": "email"},
            {"id": "spiderfoot", "param": "target"},
        ],
        "workflows": ["email-footprint-chain"],
    },
    "username": {
        "label": "Username",
        "goals": ["usernames"],
        "tools": [
            {"id": "sherlock", "param": "username"},
            {"id": "maigret", "param": "username"},
            {"id": "enola", "param": "username"},
            {"id": "socialscan", "param": "query"},
            {"id": "instaloader", "param": "username"},
            {"id": "spiderfoot", "param": "target"},
        ],
        "workflows": ["username-pivot-chain"],
    },
    "account": {
        "label": "Social Account",
        "goals": ["usernames"],
        "tools": [
            {"id": "instaloader", "param": "username"},
            {"id": "sherlock", "param": "username"},
            {"id": "maigret", "param": "username"},
            {"id": "enola", "param": "username"},
            {"id": "socialscan", "param": "query"},
            {"id": "spiderfoot", "param": "target"},
        ],
        "workflows": ["username-pivot-chain"],
    },
    "phone": {
        "label": "Phone",
        "goals": ["phones"],
        "tools": [
            {"id": "phoneinfoga", "param": "number"},
            {"id": "ignorant", "param": "number"},
        ],
        "workflows": [],
    },
}


def safe_http_url(url: str) -> str:
    """Return URL only if it is a well-formed http/https URL with a host and no control chars."""
    raw = str(url or "").strip()
    if not raw or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return ""
    if not raw.lower().startswith(("http://", "https://")):
        return ""
    try:
        parsed = urllib.parse.urlparse(raw)
    except ValueError:
        return ""
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return ""
    return raw


@lru_cache(maxsize=64)
def _subdomain_pattern(dom: str) -> re.Pattern[str]:
    return re.compile(
        rf"(?<![A-Za-z0-9_@.\-])(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.)*{re.escape(dom)}(?![A-Za-z0-9\-])(?!\.[A-Za-z0-9])",
        re.I,
    )


def extract_subdomains(text: str, domain: str) -> list[str]:
    """Extract normalized hostnames equal to or under `domain` with strict boundary checks."""
    dom = str(domain or "").strip().lower().rstrip(".")
    if not dom or not text or dom not in text.lower():
        return []
    out: list[str] = []
    for match in _subdomain_pattern(dom).findall(text):
        host = match.lower().lstrip("*.").rstrip(".")
        if host and (host == dom or host.endswith("." + dom)):
            out.append(host)
    return out


def _build_name_lookup() -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for t in TOOLS:
        info = {
            "id": t.id,
            "name": t.name,
            "repo_url": safe_http_url(t.repo_url),
            "homepage_url": safe_http_url(t.homepage_url),
            "install_source": str(t.install_spec.get("source_label") or t.repo_url),
        }
        out[t.id.lower()] = info
        out[t.name.lower()] = info
    out["crt.sh"] = {
        "id": "crtsh",
        "name": "crt.sh",
        "repo_url": "https://crt.sh/",
        "homepage_url": "https://crt.sh/",
        "install_source": "Certificate Transparency (crt.sh)",
    }
    out["osv-5m (mit weights)"] = {
        "id": "osv5m",
        "name": "OSV-5M (MIT weights)",
        "repo_url": "https://huggingface.co/osv5m/baseline",
        "homepage_url": "https://huggingface.co/osv5m/baseline",
        "install_source": "MIT weights only (osv5m/baseline)",
    }
    out["osv-5m (mit backup)"] = out["osv-5m (mit weights)"]
    out["osv5m"] = out["osv-5m (mit weights)"]
    out["osv-5m + geoclip (mit)"] = out["osv-5m (mit weights)"]
    out["geoclip + osv-5m (mit)"] = out["geoclip (ai geo)"] if "geoclip (ai geo)" in out else out["osv-5m (mit weights)"]
    out["telegram"] = {
        "id": "telegram",
        "name": "Telegram",
        "repo_url": "https://github.com/JustJuice55/tgden-api",
        "homepage_url": "https://tgden.com",
        "install_source": "tgscan / Telegago / TGStat / Telemetry / tgden / ChatCrawler",
    }
    out["tgscan"] = {
        "id": "tgscan",
        "name": "tgscan",
        "repo_url": "https://github.com/tgscan/tgscan",
        "homepage_url": "https://github.com/tgscan/tgscan",
        "install_source": "GPL-3.0 self-hosted (tgscan/tgscan)",
    }
    out["telegago"] = {
        "id": "telegago",
        "name": "Telegago",
        "repo_url": "https://cse.google.com/cse?cx=006368593537057042503:efxu7xprihg",
        "homepage_url": "https://cse.google.com/cse?cx=006368593537057042503:efxu7xprihg",
        "install_source": "Public Google CSE (zero scraping)",
    }
    out["tgden"] = {
        "id": "tgden",
        "name": "tgden",
        "repo_url": "https://github.com/JustJuice55/tgden-api",
        "homepage_url": "https://tgden.com",
        "install_source": "MIT client (JustJuice55/tgden-api)",
    }
    out["tgstat"] = {
        "id": "tgstat",
        "name": "TGStat",
        "repo_url": "https://api.tgstat.ru/docs/ru/start/intro.html",
        "homepage_url": "https://tgstat.ru",
        "install_source": "Official API (BYOK)",
    }
    out["chatcrawler"] = {
        "id": "chatcrawler",
        "name": "ChatCrawler",
        "repo_url": "https://chatcrawler.app",
        "homepage_url": "https://chatcrawler.app",
        "install_source": "Proprietary API (BYOK)",
    }
    out["telemetry"] = {
        "id": "telemetry",
        "name": "Telemetry",
        "repo_url": "https://www.telemetryapp.io",
        "homepage_url": "https://www.telemetryapp.io",
        "install_source": "Proprietary API (BYOK)",
    }
    out["crtsh"] = out["crt.sh"]
    return out


_TOOL_SOURCE_LOOKUP = _build_name_lookup()


def get_source_info(tool_id_or_name: str) -> dict[str, str] | None:
    key = str(tool_id_or_name or "").strip().lower()
    if not key:
        return None
    if key in _TOOL_SOURCE_LOOKUP:
        return dict(_TOOL_SOURCE_LOOKUP[key])
    spec = get_tool(key)
    if spec:
        return {
            "id": spec.id,
            "name": spec.name,
            "repo_url": safe_http_url(spec.repo_url),
            "homepage_url": safe_http_url(spec.homepage_url),
            "install_source": str(spec.install_spec.get("source_label") or spec.repo_url),
        }
    return None


def tool_source_urls(sources: list[str] | None) -> list[dict[str, str]]:
    """Resolve list of tool names/ids into deduplicated [{name, id, url}]."""
    seen: set[str] = set()
    out: list[dict[str, str]] = []
    for src in sources or []:
        info = get_source_info(src)
        if not info or not info.get("repo_url"):
            continue
        k = info["id"].lower()
        if k in seen:
            continue
        seen.add(k)
        out.append({"id": info["id"], "name": info["name"], "url": info["repo_url"]})
    return out


def get_pivot_catalog(installed_statuses: dict[str, dict[str, Any]] | None = None, configured_keys: set[str] | None = None) -> dict[str, Any]:
    """Return pivot tool definitions enriched with install/BYOK state and source code URLs."""
    statuses = installed_statuses or {}
    cfg = configured_keys or set()
    result: dict[str, Any] = {}
    for ntype, meta in PIVOT_CATALOG.items():
        tools_out = []
        for entry in meta["tools"]:
            spec = get_tool(entry["id"])
            if not spec:
                continue
            st = statuses.get(spec.id, {"status": "not_installed"}).get("status", "not_installed")
            if spec.install_type == "builtin":
                st = "installed"
            needs_key = bool(spec.byok_required and spec.byok_keys and not any(k in cfg for k in spec.byok_keys))
            tools_out.append({
                "id": spec.id,
                "name": spec.name,
                "category": spec.category,
                "param": entry["param"],
                "prefix": entry.get("prefix", ""),
                "extra": entry.get("extra", {}),
                "status": st,
                "needs_key": needs_key,
                "repo_url": safe_http_url(spec.repo_url),
                "byok": spec.keyless_status == "byok",
            })
        result[ntype] = {
            "label": meta["label"],
            "goals": list(meta["goals"]),
            "workflows": list(meta["workflows"]),
            "tools": tools_out,
        }
    return result


def parse_explicit_confidence(item: dict[str, Any]) -> tuple[float | None, bool]:
    """Extract explicit probability (0..1) and exact-flag from an item if present."""
    raw_conf = item.get("confidence")
    if isinstance(raw_conf, (int, float)) and not isinstance(raw_conf, bool):
        val = float(raw_conf)
        if not math.isfinite(val):
            return None, False
        if val > 1.0:
            val = val / 100.0
        val = max(0.0, min(1.0, val))
        kind_low = str(item.get("kind") or "").lower()
        return val, ("exif gps" in kind_low or "exact" in kind_low)

    kind = str(item.get("kind") or "")
    kind_low = kind.lower()
    if "exif gps" in kind_low or "exact gps" in kind_low:
        return 1.0, True

    m = PCT_RE.search(kind)
    if m:
        return max(0.0, min(1.0, float(m.group(1)) / 100.0)), False

    badge = str(item.get("badge") or "")
    if "exact gps" in badge.lower():
        return 1.0, True
    m2 = PCT_RE.search(badge)
    if m2:
        return max(0.0, min(1.0, float(m2.group(1)) / 100.0)), False

    return None, False


def compute_confidence(item: dict[str, Any]) -> tuple[float, int]:
    """Compute normalized (confidence_float_0_1, probability_pct_0_100) for ranking."""
    sources = item.get("sources") or []
    n_src = max(1, len(sources)) if isinstance(sources, list) else 1
    explicit, is_exact = parse_explicit_confidence(item)
    if explicit is not None:
        if is_exact:
            score = 1.0
        else:
            # Preserve exact AI model probability when 1 tool reports it; slight boost if corroborated.
            boost = min(0.20, 0.05 * max(0, n_src - 1))
            score = min(0.99, explicit + boost)
        return round(score, 4), int(round(score * 100))

    kind_low = str(item.get("kind") or "").lower()
    val = str(item.get("value") or "")
    meta_low = str(item.get("meta") or "").lower()

    if kind_low in ("registered", "confirmed"):
        base = 0.72
    elif kind_low in ("breach", "mention", "exposed host", "secret"):
        base = 0.68
    elif kind_low == "http":
        m = HTTP_STATUS_RE.search(val) or HTTP_STATUS_RE.search(meta_low)
        if m:
            code = int(m.group(1))
            if 200 <= code < 300:
                base = 0.74
            elif 300 <= code < 400:
                base = 0.64
            else:
                base = 0.45
        else:
            base = 0.60
    elif kind_low in ("ip", "record", "tls", "cdn / waf", "dns", "cert"):
        base = 0.66
    elif kind_low in ("email", "phone"):
        base = 0.65
    elif kind_low in ("host", "subdomain"):
        base = 0.56
    elif kind_low == "url":
        base = 0.54
    elif "." in kind_low and "http" not in kind_low:
        # Username profile platform match (e.g. github.com)
        base = 0.58
    elif kind_low in ("manual", "note"):
        base = 0.80
    else:
        base = 0.50

    # Consensus bonus across independent tools.
    if n_src >= 2:
        bonus = 0.14 + (0.08 if n_src >= 3 else 0.0) + max(0, n_src - 3) * 0.05
    else:
        bonus = 0.0
    score = min(0.98, base + bonus)
    return round(score, 4), int(round(score * 100))


def is_ai_finding(item: dict[str, Any]) -> bool:
    """Return True only when a finding's probability comes from an AI model (e.g. GeoCLIP, OSV-5M, VLM)."""
    kind_low = str(item.get("kind") or "").lower()
    if "exif gps" in kind_low or "exact gps" in kind_low:
        return False
    if item.get("ai_scored") is True or item.get("is_ai_probability") is True:
        return True
    if item.get("ai_scored") is False:
        return False
    if kind_low.startswith("ai ") or kind_low in ("osv-5m backup", "geoclip", "osv-5m", "ai geolocation"):
        return True
    sources = item.get("sources") or []
    if isinstance(sources, list):
        for s in sources:
            sl = str(s or "").lower()
            if any(tok in sl for tok in ("geoclip", "osv-5m", "osv5m", "vlm")):
                return True
    return False


def enrich_finding(item: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of finding with internal confidence, AI-only probability_pct, source_urls, and safe target_url."""
    out = dict(item)
    conf, pct = compute_confidence(out)
    ai_flag = is_ai_finding(out)
    out["confidence"] = conf
    out["is_ai_probability"] = ai_flag
    if ai_flag:
        out["probability_pct"] = pct
    else:
        out.pop("probability_pct", None)
    sources = out.get("sources") or []
    if isinstance(sources, list):
        out["source_urls"] = tool_source_urls(sources)
    else:
        out["source_urls"] = []
    existing_target_url = safe_http_url(str(out.get("target_url") or ""))
    if existing_target_url:
        out["target_url"] = existing_target_url
    else:
        out.pop("target_url", None)
        val = str(out.get("value") or "").strip()
        safe_val_url = safe_http_url(val)
        if safe_val_url:
            out["target_url"] = safe_val_url
        elif str(out.get("kind") or "").lower() in ("host", "subdomain") and DOMAIN_RE.match(val):
            out["target_url"] = f"https://{val.lower()}"
        elif isinstance(out.get("links"), dict):
            osm = safe_http_url(out["links"].get("openstreetmap", ""))
            if osm:
                out["target_url"] = osm
    return out


def finding_sort_key(item: dict[str, Any]) -> tuple[Any, ...]:
    """Sort key placing highest probability / confidence findings FIRST."""
    conf = item.get("confidence")
    if not isinstance(conf, (int, float)) or isinstance(conf, bool) or not math.isfinite(float(conf)):
        conf, _ = compute_confidence(item)
    n_src = len(item.get("sources") or [])
    return (-round(float(conf), 4), -n_src, str(item.get("kind") or "").lower(), str(item.get("value") or "").lower())


def sort_findings(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    enriched = [enrich_finding(it) for it in items]
    enriched.sort(key=finding_sort_key)
    return enriched


def detect_target_type(target: str) -> str:
    """Infer entity type for a target string."""
    t = str(target or "").strip()
    if not t:
        return "other"
    if EMAIL_RE.match(t):
        return "email"
    if PHONE_RE.match(t) and sum(ch.isdigit() for ch in t) >= 7:
        return "phone"
    if IPV4_RE.fullmatch(t):
        return "ip"
    if t.lower().startswith(("http://", "https://")):
        return "domain"
    if DOMAIN_RE.match(t.lower()) and "." in t:
        return "domain"
    if re.match(r"^[A-Za-z0-9._-]{2,40}$", t) and " " not in t:
        return "username"
    if " " in t:
        return "person"
    return "other"


def canonical_finding_key(item: dict[str, Any]) -> str:
    val = str(item.get("value") or "").strip().lower()
    kind = str(item.get("kind") or "").strip().lower()
    if val.startswith(("http://", "https://")):
        try:
            p = urllib.parse.urlparse(val)
            host = (p.hostname or "").lower()
            if host.startswith("www."):
                host = host[4:]
            port = p.port
            default_port = 443 if p.scheme.lower() == "https" else 80
            if port and port != default_port:
                host = f"{host}:{port}"
            path = (p.path or "").rstrip("/")
            q = f"?{p.query}" if p.query else ""
            return f"url:{host}{path}{q}"
        except ValueError as exc:
            logger.debug("Failed to canonicalize URL %r: %s", val[:120], exc)
    if IPV4_RE.fullmatch(val):
        return f"ip:{val}"
    if EMAIL_RE.match(val):
        return f"email:{val}"
    if kind in ("exif gps",) or kind.startswith("ai "):
        meta = str(item.get("meta") or "").strip().lower()
        return f"geo:{meta or val}"
    if kind in ("host", "subdomain"):
        return f"host:{val.lstrip('*.').rstrip('.')}"
    return f"{kind}:{val[:160]}"


def extract_entities_from_text(text: str, *, include_ignored: bool = False) -> list[dict[str, str]]:
    """Extract typed OSINT entities (email, ip, phone, domain, url) from free text."""
    raw = str(text or "")
    if not raw:
        return []
    found: list[dict[str, str]] = []
    seen: set[str] = set()

    def push(ntype: str, val: str) -> None:
        v = val.strip()
        if not v:
            return
        k = f"{ntype}:{v.lower()}"
        if k in seen:
            return
        seen.add(k)
        found.append({"type": ntype, "value": v})

    for em in EMAIL_FIND_RE.findall(raw):
        push("email", em.lower())

    for ph in PHONE_FIND_RE.findall(raw):
        digits = "".join(ch for ch in ph if ch.isdigit())
        if 7 <= len(digits) <= 15:
            push("phone", re.sub(r"[\s()\-]+", "", ph))

    for ip in IPV4_RE.findall(raw):
        if not ip.startswith(("0.", "127.", "255.")):
            push("ip", ip)

    for u in URL_RE.findall(raw):
        clean = u.rstrip(".,;:!?)\"'")
        try:
            host = (urllib.parse.urlparse(clean).hostname or "").lower().removeprefix("www.")
        except Exception:
            host = ""
        if host and (include_ignored or host not in IGNORED_DOMAINS):
            push("domain", host)

    for host in HOST_FIND_RE.findall(raw):
        h = host.lower().strip(".")
        # Filter out obvious file extensions or emails already matched
        if h.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".js", ".json", ".txt", ".log", ".pdf", ".zip", ".exe", ".py", ".go", ".md", ".html")):
            continue
        if h in IGNORED_DOMAINS and not include_ignored:
            continue
        push("domain", h)

    return found
