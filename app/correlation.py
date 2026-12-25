"""Low-noise OSINT correlation and typed entity relationship graph engine.

Correlates case targets, tool findings, Instaloader bio/post provenance, searches,
workflows, and notes into a deterministic evidence-tiered graph with noise suppression
(free email domains, public platforms, CDN/tracker infrastructure, generic handles).
Pure Python stdlib only.
"""

from __future__ import annotations

import ipaddress
import re
import urllib.parse
from collections import Counter, deque
from typing import Any

from .probability import (
    detect_target_type,
    extract_entities_from_text,
    is_ai_finding,
    safe_http_url,
    sort_findings,
    tool_source_urls,
)
from .registry import DOMAIN_RE, EMAIL_RE, PHONE_RE, USERNAME_RE

IPV4_FULL_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
IG_OWNER_RE = re.compile(r"instagram:@([A-Za-z0-9._]{1,30})", re.I)
COORD_PAIR_RE = re.compile(r"\((-?\d+(?:\.\d+)?),\s*(-?\d+(?:\.\d+)?)\)")

TIER_RANK: dict[str, int] = {
    "weak": 0,
    "observed": 1,
    "corroborated": 2,
    "verified": 3,
}

# Sources created locally from metadata/heuristics that must NOT count as independent tools.
NON_INDEPENDENT_SOURCES = frozenset({
    "case target",
    "note",
    "manual",
    "email domain",
    "email local part",
    "search",
    "workflow",
})

FREE_EMAIL_DOMAINS = frozenset({
    "gmail.com", "googlemail.com", "yahoo.com", "ymail.com", "rocketmail.com",
    "outlook.com", "hotmail.com", "live.com", "msn.com", "icloud.com", "me.com",
    "mac.com", "proton.me", "protonmail.com", "protonmail.ch", "tutanota.com",
    "tuta.io", "tuta.com", "mail.ru", "inbox.ru", "list.ru", "bk.ru",
    "internet.ru", "yandex.ru", "yandex.com", "yandex.uz", "ya.ru", "rambler.ru",
    "gmx.com", "gmx.de", "gmx.net", "web.de", "freenet.de", "zoho.com",
    "aol.com", "fastmail.com", "hey.com", "qq.com", "163.com", "126.com",
    "sina.com", "ukr.net", "i.ua", "meta.ua", "mail.com", "email.com",
    "inbox.com", "pm.me", "duck.com", "tutamail.com",
})

# Known social / public profile platforms: domain -> canonical platform slug.
PUBLIC_PLATFORM_DOMAINS: dict[str, str] = {
    "instagram.com": "instagram",
    "instagr.am": "instagram",
    "github.com": "github",
    "gitlab.com": "gitlab",
    "twitter.com": "twitter",
    "x.com": "twitter",
    "t.me": "telegram",
    "telegram.me": "telegram",
    "facebook.com": "facebook",
    "fb.com": "facebook",
    "linkedin.com": "linkedin",
    "youtube.com": "youtube",
    "youtu.be": "youtube",
    "tiktok.com": "tiktok",
    "reddit.com": "reddit",
    "pinterest.com": "pinterest",
    "twitch.tv": "twitch",
    "medium.com": "medium",
    "vk.com": "vk",
    "ok.ru": "ok",
    "snapchat.com": "snapchat",
    "threads.net": "threads",
    "linktr.ee": "linktree",
    "keybase.io": "keybase",
    "hackerone.com": "hackerone",
    "stackoverflow.com": "stackoverflow",
    "dev.to": "devto",
    "dribbble.com": "dribbble",
    "behance.net": "behance",
    "soundcloud.com": "soundcloud",
    "spotify.com": "spotify",
    "steamcommunity.com": "steam",
    "patreon.com": "patreon",
    "substack.com": "substack",
    "tumblr.com": "tumblr",
    "flickr.com": "flickr",
    "vimeo.com": "vimeo",
    "quora.com": "quora",
    "discord.gg": "discord",
    "discord.com": "discord",
    "wa.me": "whatsapp",
    "whatsapp.com": "whatsapp",
    "gravatar.com": "gravatar",
    "wikipedia.org": "wikipedia",
    "archive.org": "archive",
}

NOISE_INFRA_DOMAINS = frozenset({
    "w3.org", "schema.org", "googleapis.com", "gstatic.com", "googleusercontent.com",
    "googletagmanager.com", "google-analytics.com", "doubleclick.net", "fbcdn.net",
    "cdninstagram.com", "cloudflare.com", "cloudflare-dns.com", "fastly.net",
    "akamaihd.net", "akamaized.net", "twimg.com", "ytimg.com", "jsdelivr.net",
    "unpkg.com", "cdnjs.cloudflare.com", "bit.ly", "t.co", "tinyurl.com",
    "openstreetmap.org", "nominatim.openstreetmap.org", "maps.google.com",
    "google.com", "bing.com", "yandex.com", "tineye.com", "pypi.org",
    "docs.projectdiscovery.io", "fonts.googleapis.com", "fonts.gstatic.com",
    "ajax.googleapis.com", "platform.twitter.com", "connect.facebook.net",
})

PUBLIC_SHARED_SUFFIXES = frozenset({
    "github.io", "gitlab.io", "pages.dev", "vercel.app", "netlify.app",
    "herokuapp.com", "appspot.com", "cloudfront.net", "s3.amazonaws.com",
    "azurewebsites.net", "blogspot.com", "wordpress.com", "wixsite.com",
    "tumblr.com", "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au",
    "net.au", "com.br", "co.jp", "co.kr", "co.in", "com.tr", "co.nz",
})

GENERIC_HANDLES = frozenset({
    "admin", "administrator", "root", "info", "support", "contact", "sales",
    "noreply", "no-reply", "postmaster", "webmaster", "security", "abuse",
    "hello", "team", "office", "mail", "test", "user", "guest", "api",
    "www", "home", "login", "signup", "register", "search", "explore",
    "about", "help", "privacy", "terms", "legal", "developer", "developers",
    "p", "reel", "reels", "stories", "tv", "channel", "joinchat", "share",
    "watch", "status", "posts", "tags", "tag", "hashtag", "in", "company",
    "pub", "accounts", "direct", "settings", "feed", "discover", "trending",
    "news", "blog", "docs", "wiki", "forum", "community", "index", "null",
    "none", "anonymous", "billing", "hr", "jobs", "careers", "press", "media",
    "marketing", "service", "services", "noreply2", "mailer-daemon",
})

SHARED_CDN_HINTS = (
    "cloudflare", "fastly", "akamai", "cloudfront", "incapsula", "imperva",
    "sucuri", "ddos-guard", "vercel", "netlify", "github pages", "bunnycdn",
)

_MAX_NODES = 150
_MAX_EDGES = 400
_NODE_TYPES = ("domain", "ip", "email", "username", "account", "phone", "location")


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
    return text.lower().removeprefix("*.").removeprefix("www.").rstrip(".")


def _clean_sources(raw: Any, *, limit: int = 30) -> list[str]:
    if not isinstance(raw, (list, tuple, set)):
        return []
    seen: set[str] = set()
    out: list[str] = []
    for item in raw:
        s = str(item or "").strip()[:80]
        if s and s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= limit:
                break
    return out


def _independent_count(sources: list[str]) -> int:
    seen: set[str] = set()
    for s in sources:
        low = s.strip().lower()
        if low and low not in NON_INDEPENDENT_SOURCES:
            seen.add(low)
    return len(seen)


def _promote_tier(current: str, candidate: str) -> str:
    return candidate if TIER_RANK.get(candidate, 0) > TIER_RANK.get(current, 0) else current


def _is_generic_handle(handle: str) -> bool:
    h = str(handle or "").strip().lstrip("@").lower()
    if not h or len(h) < 4:
        return True
    if h in GENERIC_HANDLES:
        return True
    if h.isdigit():
        return True
    return False


def _platform_for_host(host: str) -> str:
    h = host.lower().removeprefix("www.").rstrip(".")
    if h in PUBLIC_PLATFORM_DOMAINS:
        return PUBLIC_PLATFORM_DOMAINS[h]
    for dom, slug in PUBLIC_PLATFORM_DOMAINS.items():
        if h.endswith("." + dom):
            return slug
    return ""


def _parse_platform_account(url: str) -> tuple[str, str, str] | None:
    """Return (platform_slug, handle, canonical_url) for a profile URL, or None if non-profile."""
    try:
        parsed = urllib.parse.urlparse(url.strip())
    except ValueError:
        return None
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return None
    host = parsed.hostname.lower().removeprefix("www.").rstrip(".")
    platform = _platform_for_host(host)
    if not platform:
        return None
    parts = [p for p in (parsed.path or "").split("/") if p]
    if not parts:
        return None
    first = parts[0]
    low_first = first.lower()
    handle = ""
    if platform == "instagram":
        if len(parts) == 1 and low_first not in GENERIC_HANDLES and re.match(r"^[A-Za-z0-9._]{2,30}$", first):
            handle = first
    elif platform == "github":
        if len(parts) == 1 and low_first not in GENERIC_HANDLES and USERNAME_RE.match(first):
            handle = first
    elif platform == "gitlab":
        if len(parts) == 1 and low_first not in GENERIC_HANDLES and USERNAME_RE.match(first):
            handle = first
    elif platform == "twitter":
        clean_h = first.lstrip("@")
        if len(parts) == 1 and clean_h.lower() not in GENERIC_HANDLES and USERNAME_RE.match(clean_h):
            handle = clean_h
    elif platform == "telegram":
        if len(parts) == 1 and low_first not in ("s", "share", "joinchat", "addstickers", "proxy", "iv", "login") and re.match(r"^[A-Za-z0-9_]{3,32}$", first):
            handle = first
        elif len(parts) == 2 and low_first == "s" and re.match(r"^[A-Za-z0-9_]{3,32}$", parts[1]):
            handle = parts[1]
    elif platform == "reddit":
        if len(parts) == 2 and low_first in ("u", "user") and USERNAME_RE.match(parts[1]):
            handle = parts[1]
    elif platform == "linkedin":
        if len(parts) == 2 and low_first in ("in", "company") and USERNAME_RE.match(parts[1]):
            handle = parts[1]
    elif platform == "youtube":
        if parts[0].startswith("@") and USERNAME_RE.match(parts[0][1:]):
            handle = parts[0][1:]
        elif len(parts) == 2 and low_first in ("user", "c") and USERNAME_RE.match(parts[1]):
            handle = parts[1]
    elif platform == "tiktok":
        if parts[0].startswith("@") and USERNAME_RE.match(parts[0][1:]):
            handle = parts[0][1:]
    else:
        cand = first.lstrip("@")
        if len(parts) == 1 and cand.lower() not in GENERIC_HANDLES and USERNAME_RE.match(cand) and len(cand) >= 3:
            handle = cand
    if not handle:
        return None
    canonical = safe_http_url(url.strip()) or ""
    return platform, handle, canonical


def _is_under_domain(host: str, root_dom: str) -> bool:
    if not root_dom or not host:
        return False
    return host == root_dom or host.endswith("." + root_dom)


def _has_cdn_hint(text: str) -> bool:
    low = str(text or "").lower()
    return any(tok in low for tok in SHARED_CDN_HINTS)


class _CorrelationGraphBuilder:
    """Stateful builder that turns a hydrated case into a low-noise correlated entity graph."""

    def __init__(
        self,
        hydrated_case: dict[str, Any],
        *,
        pivot_catalog: dict[str, Any] | None = None,
    ) -> None:
        self.hydrated_case = hydrated_case
        self.catalog = pivot_catalog or {}
        self.nodes: dict[str, dict[str, Any]] = {}
        self.edges: dict[tuple[str, str], dict[str, Any]] = {}
        self.suppressed_counts: Counter[str] = Counter()
        self.suppressed_samples: list[str] = []
        self.seen_samples: set[str] = set()
        self.shared_cdn_ips: set[str] = set()
        self.domain_backlinks: set[tuple[str, str]] = set()
        self.account_to_bio_domains: set[tuple[str, str]] = set()
        self.ip_host_pairs: list[tuple[str, str, str, list[str]]] = []
        self.root_id = ""

        # Determine explicit root domain first so root target is never suppressed.
        self.target = str(hydrated_case.get("target") or "").strip()
        self.ttype = str(hydrated_case.get("target_type") or "")
        self.root_domain = ""
        if self.target:
            inferred_t = self.ttype if self.ttype in ("email", "username", "domain", "ip", "phone") else detect_target_type(self.target)
            if inferred_t == "domain":
                self.root_domain = _extract_domain(self.target)

    def record_noise(self, reason: str, sample: str) -> None:
        self.suppressed_counts[reason] += 1
        key = f"{reason}:{sample.lower()}"
        if sample and key not in self.seen_samples and len(self.suppressed_samples) < 12:
            self.seen_samples.add(key)
            self.suppressed_samples.append(f"{sample} ({reason})")

    @staticmethod
    def _add_reason(target_list: list[str], text: str) -> None:
        clean = str(text or "").strip()[:140]
        if clean and clean not in target_list and len(target_list) < 12:
            target_list.append(clean)

    def domain_noise_reason(self, dom: str) -> str:
        d = dom.lower().rstrip(".")
        if not d or not DOMAIN_RE.match(d):
            return "invalid_domain"
        if _is_under_domain(d, self.root_domain):
            return ""
        if d in FREE_EMAIL_DOMAINS:
            return "free_email_domain"
        if _platform_for_host(d):
            return "public_platform_domain"
        if d in NOISE_INFRA_DOMAINS:
            return "noise_infra_domain"
        for nd in NOISE_INFRA_DOMAINS:
            if d.endswith("." + nd):
                return "noise_infra_domain"
        return ""

    def add_node(
        self,
        ntype: str,
        value: str,
        *,
        tier: str = "observed",
        sources: list[str] | None = None,
        reason: str = "",
        is_root: bool = False,
        target_url: str = "",
        platform: str = "",
        pivot_value: str = "",
        sort_score: float = 0.55,
        ai_probability_pct: int | None = None,
        links: dict[str, str] | None = None,
    ) -> str:
        if ntype not in _NODE_TYPES:
            return ""
        val = str(value or "").strip()
        if ntype == "domain":
            val = _extract_domain(val)
            if not is_root and self.domain_noise_reason(val):
                return ""
        elif ntype == "email":
            val = val.lower().removeprefix("*.").rstrip(".")
            if not EMAIL_RE.match(val):
                return ""
        elif ntype == "ip":
            val = _valid_ipv4(val)
            if not val:
                return ""
        elif ntype == "phone":
            val = re.sub(r"[\s()\-]+", "", val)
            if sum(c.isdigit() for c in val) < 7:
                return ""
        elif ntype == "username":
            val = val.lstrip("@").strip()
            if not val:
                return ""
        elif ntype == "account":
            plat = platform.strip().lower()
            handle = (pivot_value or val).lstrip("@").strip()
            if not plat or not handle:
                return ""
            val = f"{plat}:@{handle}"
            pivot_value = handle
        elif ntype == "location":
            if not val:
                return ""
        if not val:
            return ""

        nid = f"{ntype}:{val.lower()}" if ntype != "account" else f"account:{platform.strip().lower()}:{pivot_value.lower()}"
        srcs = _clean_sources(sources)
        safe_turl = safe_http_url(target_url) or (f"https://{val}" if ntype == "domain" and DOMAIN_RE.match(val) else "")
        disp_label = val if len(val) <= 32 else f"{val[:29]}…"

        if nid in self.nodes:
            cur = self.nodes[nid]
            cur["tier"] = _promote_tier(cur["tier"], tier)
            cur["sort_score"] = max(cur["sort_score"], float(sort_score))
            if is_root:
                cur["is_root"] = True
                cur["tier"] = "verified"
            for s in srcs:
                if s not in cur["sources"] and len(cur["sources"]) < 30:
                    cur["sources"].append(s)
            cur["source_urls"] = tool_source_urls(cur["sources"])
            cur["evidence_count"] = _independent_count(cur["sources"])
            if reason:
                self._add_reason(cur["reasons"], reason)
            if not cur.get("target_url") and safe_turl:
                cur["target_url"] = safe_turl
            if ai_probability_pct is not None:
                prev_ai = cur.get("probability_pct")
                cur["is_ai_probability"] = True
                cur["probability_pct"] = max(int(prev_ai or 0), int(ai_probability_pct))
            if links and not cur.get("links"):
                cur["links"] = dict(links)
        else:
            pivot_key = "username" if ntype == "account" else ntype
            pivot_info = self.catalog.get(pivot_key, {"label": ntype, "goals": [], "workflows": [], "tools": []})
            node: dict[str, Any] = {
                "id": nid,
                "type": ntype,
                "value": val,
                "label": disp_label,
                "is_root": is_root,
                "tier": "verified" if is_root else tier,
                "evidence_count": _independent_count(srcs),
                "sources": srcs,
                "source_urls": tool_source_urls(srcs),
                "reasons": [reason] if reason else [],
                "target_url": safe_turl,
                "sort_score": float(sort_score),
                "pivot": pivot_info,
            }
            if ntype == "account":
                node["platform"] = platform.strip().lower()
                node["pivot_value"] = pivot_value
            if ai_probability_pct is not None:
                node["is_ai_probability"] = True
                node["probability_pct"] = int(max(0, min(100, ai_probability_pct)))
            else:
                node["is_ai_probability"] = False
            if links:
                node["links"] = dict(links)
            self.nodes[nid] = node
        return nid

    def add_edge(
        self,
        src: str,
        dst: str,
        *,
        relation: str = "found",
        label: str = "",
        tier: str = "observed",
        sources: list[str] | None = None,
        reason: str = "",
    ) -> None:
        if not src or not dst or src == dst or src not in self.nodes or dst not in self.nodes:
            return
        pair = (src, dst) if src < dst else (dst, src)
        srcs = _clean_sources(sources)
        if pair in self.edges:
            cur = self.edges[pair]
            cur["tier"] = _promote_tier(cur["tier"], tier)
            if relation and (not cur["relation"] or cur["relation"] == "found"):
                cur["relation"] = relation
            if label and (not cur["label"] or cur["label"] == "found"):
                cur["label"] = label
            for s in srcs:
                if s not in cur["sources"] and len(cur["sources"]) < 30:
                    cur["sources"].append(s)
            cur["evidence_count"] = _independent_count(cur["sources"])
            if reason:
                self._add_reason(cur["reasons"], reason)
        else:
            self.edges[pair] = {
                "id": f"{pair[0]}|{pair[1]}",
                "from": pair[0],
                "to": pair[1],
                "relation": relation or "found",
                "label": label or relation.replace("_", " "),
                "tier": tier,
                "evidence_count": _independent_count(srcs),
                "sources": srcs,
                "reasons": [reason] if reason else [],
            }

    def _add_root_target(self) -> None:
        if self.target:
            inferred = self.ttype if self.ttype in ("email", "username", "domain", "ip", "phone") else detect_target_type(self.target)
            if inferred in ("email", "username", "domain", "ip", "phone"):
                self.root_id = self.add_node(
                    inferred,
                    self.target,
                    tier="verified",
                    sources=["Case Target"],
                    reason="Case investigation target",
                    is_root=True,
                    sort_score=1.0,
                )

        if self.root_id.startswith("email:"):
            em_val = self.root_id[6:]
            if "@" in em_val:
                local, dom = em_val.split("@", 1)
                nr = self.domain_noise_reason(dom)
                if not nr and DOMAIN_RE.match(dom):
                    d_id = self.add_node(
                        "domain",
                        dom,
                        tier="verified",
                        sources=["Email Domain"],
                        reason=f"Private email domain of {em_val}",
                        sort_score=0.95,
                    )
                    self.add_edge(self.root_id, d_id, relation="private_email_domain", label="email domain", tier="verified", reason=f"Custom domain extracted from {em_val}")
                elif nr:
                    self.record_noise(nr, dom)
                if USERNAME_RE.match(local) and not _is_generic_handle(local):
                    u_id = self.add_node(
                        "username",
                        local,
                        tier="weak",
                        sources=["Email Local Part"],
                        reason=f"Handle candidate derived from {em_val} local part",
                        sort_score=0.60,
                    )
                    self.add_edge(self.root_id, u_id, relation="email_local_handle", label="handle hint", tier="weak", reason="Derived from email local part — verify ownership")
                elif local and _is_generic_handle(local):
                    self.record_noise("generic_handle", local)

    def _ingest_instaloader_finding(
        self,
        f: dict[str, Any],
        ig_user: str,
        val: str,
        kind_low: str,
        srcs: list[str],
        score_hint: float,
        n_ind: int,
    ) -> None:
        acct_id = self.add_node(
            "account",
            ig_user,
            tier="verified" if n_ind >= 2 else "corroborated",
            sources=srcs,
            reason=f"Instagram profile @{ig_user} inspected",
            target_url=f"https://www.instagram.com/{ig_user}/",
            platform="instagram",
            pivot_value=ig_user,
            sort_score=max(score_hint, 0.85),
        )
        if self.root_id and acct_id != self.root_id:
            self.add_edge(self.root_id, acct_id, relation="profile_match", label="instagram", tier="corroborated", sources=srcs, reason=f"Matched Instagram profile @{ig_user}")

        if kind_low == "bio link" and val.lower().startswith(("http://", "https://")):
            acct_hit = _parse_platform_account(val)
            if acct_hit:
                plat, handle, canon = acct_hit
                linked_id = self.add_node(
                    "account",
                    handle,
                    tier="verified",
                    sources=srcs,
                    reason=f"Self-declared link in Instagram @{ig_user} bio",
                    target_url=canon,
                    platform=plat,
                    pivot_value=handle,
                    sort_score=0.88,
                )
                self.add_edge(acct_id, linked_id, relation="bio_link", label="bio link", tier="verified", sources=srcs, reason=f"Linked directly from Instagram @{ig_user} bio")
            else:
                dom = _extract_domain(val)
                nr = self.domain_noise_reason(dom)
                if nr:
                    self.record_noise(nr, dom)
                else:
                    d_id = self.add_node("domain", dom, tier="verified", sources=srcs, reason=f"Self-declared URL in Instagram @{ig_user} bio", target_url=val, sort_score=0.88)
                    if d_id:
                        self.account_to_bio_domains.add((acct_id, d_id))
                        self.add_edge(acct_id, d_id, relation="bio_link", label="bio link", tier="verified", sources=srcs, reason=f"Self-declared website in Instagram @{ig_user} bio")
            return

        if kind_low == "bio email" and EMAIL_RE.match(val):
            em_val = val.lower()
            e_id = self.add_node("email", em_val, tier="verified", sources=srcs, reason=f"Self-declared email in Instagram @{ig_user} bio", sort_score=0.88)
            self.add_edge(acct_id, e_id, relation="bio_email", label="bio email", tier="verified", sources=srcs, reason=f"Published directly in Instagram @{ig_user} bio")
            _, dom = em_val.split("@", 1)
            nr = self.domain_noise_reason(dom)
            if nr:
                self.record_noise(nr, dom)
            else:
                d_id = self.add_node("domain", dom, tier="corroborated", sources=srcs, reason=f"Private email domain of {em_val}", sort_score=0.80)
                self.add_edge(e_id, d_id, relation="private_email_domain", label="email domain", tier="verified", sources=srcs, reason=f"Custom domain of {em_val}")
            return

        if kind_low == "bio mention":
            m_hit = _parse_platform_account(val)
            if m_hit:
                plat, handle, canon = m_hit
                m_id = self.add_node("account", handle, tier="corroborated", sources=srcs, reason=f"Mentioned by Instagram @{ig_user}", target_url=canon, platform=plat, pivot_value=handle, sort_score=0.72)
                self.add_edge(acct_id, m_id, relation="bio_mention", label="mentions", tier="corroborated", sources=srcs, reason=f"Explicit @mention in Instagram @{ig_user} bio/caption")
            return

        if kind_low == "post location":
            loc_links = f.get("links") if isinstance(f.get("links"), dict) else None
            m_coord = COORD_PAIR_RE.search(val)
            label_txt = val.split("|", 1)[0].strip()
            loc_url = (loc_links or {}).get("openstreetmap", "")
            l_id = self.add_node("location", label_txt, tier="verified", sources=srcs, reason=f"Public post geotag on Instagram @{ig_user}", target_url=loc_url, links=loc_links, sort_score=0.84)
            self.add_edge(acct_id, l_id, relation="post_location", label="geotag", tier="verified", sources=srcs, reason=f"Public post geotag on Instagram @{ig_user}" + (f" ({m_coord.group(1)}, {m_coord.group(2)})" if m_coord else ""))

    def _ingest_geo_finding(
        self,
        f: dict[str, Any],
        val: str,
        srcs: list[str],
        score_hint: float,
    ) -> None:
        is_ai = is_ai_finding(f)
        loc_links = f.get("links") if isinstance(f.get("links"), dict) else None
        loc_url = (loc_links or {}).get("openstreetmap", "")
        ai_pct = int(f["probability_pct"]) if (is_ai and isinstance(f.get("probability_pct"), (int, float))) else None
        l_id = self.add_node(
            "location",
            val,
            tier="observed" if is_ai else "verified",
            sources=srcs,
            reason="AI geolocation estimate" if is_ai else "Exact EXIF GPS metadata",
            target_url=loc_url,
            sort_score=score_hint,
            ai_probability_pct=ai_pct,
            links=loc_links,
        )
        if self.root_id and l_id and l_id != self.root_id:
            self.add_edge(self.root_id, l_id, relation="geo_estimate" if is_ai else "exif_gps", label="AI geo" if is_ai else "EXIF GPS", tier="observed" if is_ai else "verified", sources=srcs, reason="AI geolocation candidate" if is_ai else "Exact GPS coordinates in image EXIF")

    def _ingest_email_finding(
        self,
        val: str,
        kind: str,
        base_tier: str,
        srcs: list[str],
        score_hint: float,
    ) -> None:
        em_val = val.lower()
        nid = self.add_node("email", em_val, tier=base_tier, sources=srcs, reason=f"Found by {', '.join(srcs) or 'tool'}", sort_score=score_hint)
        if self.root_id and nid and nid != self.root_id:
            self.add_edge(self.root_id, nid, relation="found_email", label=kind or "email", tier=base_tier, sources=srcs, reason=f"Reported by {', '.join(srcs) or 'tool'}")
        _, dom = em_val.split("@", 1)
        nr = self.domain_noise_reason(dom)
        if nr:
            self.record_noise(nr, dom)
        elif DOMAIN_RE.match(dom):
            did = self.add_node("domain", dom, tier=base_tier, sources=srcs, reason=f"Private email domain of {em_val}", sort_score=max(0.55, score_hint - 0.05))
            if nid and did:
                self.add_edge(nid, did, relation="private_email_domain", label="email domain", tier="verified", sources=srcs, reason=f"Custom domain extracted from {em_val}")

    def _ingest_ip_finding(
        self,
        val: str,
        kind: str,
        meta: str,
        base_tier: str,
        srcs: list[str],
        score_hint: float,
    ) -> None:
        m_ip = re.search(r"(?:\d{1,3}\.){3}\d{1,3}", val)
        if not m_ip:
            return
        valid_ip = _valid_ipv4(m_ip.group(0))
        if not valid_ip:
            return
        is_cdn = _has_cdn_hint(f"{val} {meta}")
        if is_cdn:
            self.shared_cdn_ips.add(valid_ip)
        ip_tier = "weak" if is_cdn else base_tier
        nid = self.add_node(
            "ip",
            valid_ip,
            tier=ip_tier,
            sources=srcs,
            reason="Shared CDN/WAF IP — weak attribution" if is_cdn else f"Resolved IP ({', '.join(srcs) or 'tool'})",
            sort_score=max(score_hint, 0.70 if not is_cdn else 0.40),
        )
        if meta:
            for ent in extract_entities_from_text(meta):
                if ent["type"] == "domain":
                    self.ip_host_pairs.append((valid_ip, ent["value"], "Shared CDN resolution" if is_cdn else f"DNS resolution from {meta[:80]}", srcs))
        if self.root_id and nid and nid != self.root_id:
            self.add_edge(
                self.root_id,
                nid,
                relation="cdn_ip" if is_cdn else "dns_resolution",
                label="CDN IP" if is_cdn else (kind or "IP"),
                tier=ip_tier,
                sources=srcs,
                reason="Shared CDN/WAF infrastructure IP" if is_cdn else f"Reported by {', '.join(srcs) or 'tool'}",
            )

    def _ingest_url_finding(
        self,
        val: str,
        kind: str,
        meta: str,
        base_tier: str,
        srcs: list[str],
        score_hint: float,
    ) -> None:
        acct_hit = _parse_platform_account(val)
        if acct_hit:
            plat, handle, canon = acct_hit
            is_gen = _is_generic_handle(handle)
            acct_tier = "weak" if is_gen else base_tier
            a_id = self.add_node(
                "account",
                handle,
                tier=acct_tier,
                sources=srcs,
                reason="Generic/short handle — verify ownership" if is_gen else f"{plat} profile found by {', '.join(srcs) or 'tool'}",
                target_url=canon,
                platform=plat,
                pivot_value=handle,
                sort_score=0.40 if is_gen else max(score_hint, 0.72),
            )
            u_id = self.add_node(
                "username",
                handle,
                tier="weak" if is_gen else "observed",
                sources=srcs,
                reason="Generic/short handle — high collision risk" if is_gen else f"Username observed on {plat}",
                sort_score=0.35 if is_gen else 0.65,
            )
            if a_id and u_id:
                self.add_edge(a_id, u_id, relation="platform_profile", label="handle", tier="weak" if is_gen else "observed", sources=srcs, reason="Short or generic handle — high false-positive risk" if is_gen else f"Account on {plat} matches handle '{handle}'")
            if self.root_id and a_id and a_id != self.root_id:
                self.add_edge(self.root_id, a_id, relation="profile_match", label=plat, tier=acct_tier, sources=srcs, reason=f"Matched {plat} profile via {', '.join(srcs) or 'tool'}")
            return

        dom = _extract_domain(val)
        nr = self.domain_noise_reason(dom)
        if nr:
            self.record_noise(nr, dom)
            return
        d_id = self.add_node("domain", dom, tier=base_tier, sources=srcs, reason=f"Host extracted from URL ({', '.join(srcs) or 'tool'})", target_url=val, sort_score=score_hint)
        if self.root_id and d_id and d_id != self.root_id:
            self.add_edge(self.root_id, d_id, relation="found_url", label=kind or "URL", tier=base_tier, sources=srcs, reason=f"Reported by {', '.join(srcs) or 'tool'}")
        # Detect mutual backlink if a website URL/meta mentions an instagram handle
        if d_id and meta:
            m_back = re.search(r"instagram\.com/([A-Za-z0-9._]{2,30})", f"{val} {meta}", re.I)
            if m_back:
                ig_ref = m_back.group(1).lower()
                if ig_ref not in GENERIC_HANDLES:
                    self.domain_backlinks.add((f"account:instagram:{ig_ref}", d_id))

    def _ingest_generic_finding(
        self,
        val: str,
        kind: str,
        kind_low: str,
        meta: str,
        base_tier: str,
        srcs: list[str],
        score_hint: float,
    ) -> None:
        if kind_low in ("cdn / waf",) or _has_cdn_hint(f"{val} {meta}"):
            for ip_m in re.findall(r"(?:\d{1,3}\.){3}\d{1,3}", f"{val} {meta}"):
                vip = _valid_ipv4(ip_m)
                if vip:
                    self.shared_cdn_ips.add(vip)

        ents = extract_entities_from_text(f"{val} {meta}")
        created: list[str] = []
        for ent in ents:
            if ent["type"] == "domain":
                nr = self.domain_noise_reason(ent["value"])
                if nr:
                    self.record_noise(nr, ent["value"])
                    continue
            nid = self.add_node(ent["type"], ent["value"], tier=base_tier, sources=srcs, reason=f"Extracted from finding ({', '.join(srcs) or 'tool'})", sort_score=score_hint)
            if nid:
                created.append(nid)
        for idx, nid in enumerate(created):
            if self.root_id and nid != self.root_id:
                self.add_edge(self.root_id, nid, relation="found", label=kind or "found", tier=base_tier, sources=srcs, reason=f"Mentioned in finding from {', '.join(srcs) or 'tool'}")
            if idx > 0:
                self.add_edge(created[0], nid, relation="co_occurred", label="co-occurred", tier="weak", sources=srcs, reason="Co-occurred in same raw output line")

    def _ingest_findings(self) -> None:
        findings = sort_findings([f for f in (self.hydrated_case.get("findings") or []) if isinstance(f, dict)])[:220]
        for f in findings:
            val = str(f.get("value") or "").strip()
            kind = str(f.get("kind") or "").strip()
            kind_low = kind.lower()
            meta = str(f.get("meta") or "").strip()
            srcs = _clean_sources(f.get("sources"))
            score_hint = float(f.get("confidence") or 0.55)
            n_ind = _independent_count(srcs)
            base_tier = "verified" if n_ind >= 3 else "corroborated" if n_ind == 2 else "observed"

            # Instaloader bio/post structured provenance
            m_ig_owner = IG_OWNER_RE.search(meta)
            if m_ig_owner and kind_low in ("bio link", "bio email", "bio mention", "post location"):
                self._ingest_instaloader_finding(f, m_ig_owner.group(1), val, kind_low, srcs, score_hint, n_ind)
                continue

            # Geo findings (EXIF exact vs AI predictions)
            if kind_low == "exif gps" or is_ai_finding(f):
                self._ingest_geo_finding(f, val, srcs, score_hint)
                continue

            # Direct email finding
            if EMAIL_RE.match(val):
                self._ingest_email_finding(val, kind, base_tier, srcs, score_hint)
                continue

            # IPv4 finding (with CDN hint and hostname resolution linking)
            if IPV4_FULL_RE.match(val) or kind_low == "ip":
                self._ingest_ip_finding(val, kind, meta, base_tier, srcs, score_hint)
                continue

            # Phone finding
            if PHONE_RE.match(val) and sum(c.isdigit() for c in val) >= 7:
                nid = self.add_node("phone", val, tier=base_tier, sources=srcs, reason=f"Reported by {', '.join(srcs) or 'tool'}", sort_score=score_hint)
                if self.root_id and nid and nid != self.root_id:
                    self.add_edge(self.root_id, nid, relation="found_phone", label=kind or "phone", tier=base_tier, sources=srcs, reason=f"Reported by {', '.join(srcs) or 'tool'}")
                continue

            # Host / subdomain finding
            if kind_low in ("host", "subdomain") and DOMAIN_RE.match(val.lower().removeprefix("*.")):
                dom = _extract_domain(val)
                nr = self.domain_noise_reason(dom)
                if nr:
                    self.record_noise(nr, dom)
                else:
                    nid = self.add_node("domain", dom, tier=base_tier, sources=srcs, reason=f"Discovered by {', '.join(srcs) or 'tool'}", sort_score=score_hint)
                    if self.root_id and nid and nid != self.root_id:
                        self.add_edge(self.root_id, nid, relation="subdomain" if self.root_domain and _is_under_domain(dom, self.root_domain) else "found_domain", label=kind or "domain", tier=base_tier, sources=srcs, reason=f"Reported by {', '.join(srcs) or 'tool'}")
                continue

            # URL finding — convert public platform profiles into `account` nodes!
            if val.lower().startswith(("http://", "https://")):
                self._ingest_url_finding(val, kind, meta, base_tier, srcs, score_hint)
                continue

            # Generic text entity extraction with noise filtering
            self._ingest_generic_finding(val, kind, kind_low, meta, base_tier, srcs, score_hint)

    def _ingest_linked_artifacts(self) -> None:
        for s in self.hydrated_case.get("searches") or []:
            st = str(s.get("target") or "").strip()
            tp = detect_target_type(st)
            if tp in ("email", "username", "domain", "ip", "phone"):
                if tp == "domain":
                    nr = self.domain_noise_reason(_extract_domain(st))
                    if nr:
                        self.record_noise(nr, st)
                        continue
                nid = self.add_node(tp, st, tier="corroborated", sources=[s.get("goal_label") or "Search"], reason="Linked unified search target", sort_score=0.85)
                if self.root_id and nid and nid != self.root_id:
                    self.add_edge(self.root_id, nid, relation="search", label="search", tier="corroborated", reason="Linked unified search target")

        for wr in self.hydrated_case.get("workflow_runs") or []:
            wt = str(wr.get("target") or "").strip()
            tp = detect_target_type(wt)
            if tp in ("email", "username", "domain", "ip", "phone"):
                if tp == "domain":
                    nr = self.domain_noise_reason(_extract_domain(wt))
                    if nr:
                        self.record_noise(nr, wt)
                        continue
                nid = self.add_node(tp, wt, tier="corroborated", sources=[wr.get("workflow_name") or "Workflow"], reason="Linked workflow target", sort_score=0.90)
                if self.root_id and nid and nid != self.root_id:
                    self.add_edge(self.root_id, nid, relation="workflow", label="workflow", tier="corroborated", reason="Linked workflow target")

        for note in self.hydrated_case.get("notes") or []:
            for ent in extract_entities_from_text(note.get("text") or ""):
                if ent["type"] == "domain":
                    nr = self.domain_noise_reason(ent["value"])
                    if nr:
                        self.record_noise(nr, ent["value"])
                        continue
                nid = self.add_node(ent["type"], ent["value"], tier="observed", sources=["Note"], reason="Referenced in investigation note", sort_score=0.72)
                if self.root_id and nid and nid != self.root_id:
                    self.add_edge(self.root_id, nid, relation="note", label="note", tier="observed", reason="Referenced in investigation note")

    def _link_ip_host_pairs(self) -> None:
        for ip_val, host_val, why, srcs in self.ip_host_pairs:
            ip_id = f"ip:{ip_val}"
            dom_id = f"domain:{_extract_domain(host_val)}"
            if ip_id in self.nodes and dom_id in self.nodes:
                is_cdn = ip_val in self.shared_cdn_ips
                self.add_edge(dom_id, ip_id, relation="cdn_ip" if is_cdn else "dns_resolution", label="CDN IP" if is_cdn else "resolves to", tier="weak" if is_cdn else "verified", sources=srcs, reason=why)

    def _demote_cdn_ips(self) -> None:
        for cdn_ip in self.shared_cdn_ips:
            ip_id = f"ip:{cdn_ip}"
            if ip_id in self.nodes:
                self.nodes[ip_id]["is_shared_cdn"] = True
                if not self.nodes[ip_id]["is_root"] and self.nodes[ip_id]["tier"] != "weak":
                    self.nodes[ip_id]["tier"] = "weak"
                    self._add_reason(self.nodes[ip_id]["reasons"], "Shared CDN/WAF infrastructure IP — excluded from bridges")
            for pair, e in self.edges.items():
                if ip_id in pair and e["tier"] != "weak":
                    e["tier"] = "weak"
                    self._add_reason(e["reasons"], "Shared CDN/WAF IP — high false-positive link risk")

    def _verify_mutual_backlinks(self) -> None:
        for acct_id, dom_id in self.account_to_bio_domains & self.domain_backlinks:
            pair = (acct_id, dom_id) if acct_id < dom_id else (dom_id, acct_id)
            if pair in self.edges:
                self.edges[pair]["tier"] = "verified"
                self._add_reason(self.edges[pair]["reasons"], "Mutual backlink verified")

    def _build_subdomain_hierarchy(self) -> None:
        domain_nodes = [n for n in self.nodes.values() if n["type"] == "domain"]
        domain_ids = {n["value"]: n["id"] for n in domain_nodes}
        direct_parent_of: dict[str, str] = {}
        for n in domain_nodes:
            parts = n["value"].split(".")
            if len(parts) <= 2:
                continue
            for depth in range(1, len(parts) - 1):
                cand = ".".join(parts[depth:])
                if cand in PUBLIC_SHARED_SUFFIXES:
                    break
                if cand in domain_ids and domain_ids[cand] != n["id"]:
                    parent_id = domain_ids[cand]
                    direct_parent_of[n["id"]] = parent_id
                    self.add_edge(parent_id, n["id"], relation="subdomain", label="subdomain", tier="verified", sources=n["sources"], reason=f"Subdomain hierarchy under {cand}")
                    break

        # Remove redundant root -> deep subdomain star edges when an intermediate parent already links to root.
        if self.root_id and self.root_id.startswith("domain:"):
            for child_id, parent_id in list(direct_parent_of.items()):
                if parent_id == self.root_id:
                    continue
                star_pair = (self.root_id, child_id) if self.root_id < child_id else (child_id, self.root_id)
                if star_pair in self.edges and self.edges[star_pair]["relation"] in ("subdomain", "found_domain", "found_url"):
                    del self.edges[star_pair]

    def _upgrade_corroboration(self) -> Counter[str]:
        user_acct_count: Counter[str] = Counter()
        for e in self.edges.values():
            if e["relation"] == "platform_profile":
                if e["from"].startswith("username:"):
                    user_acct_count[e["from"]] += 1
                elif e["to"].startswith("username:"):
                    user_acct_count[e["to"]] += 1

        for nid, n in self.nodes.items():
            ind = _independent_count(n["sources"])
            n["evidence_count"] = ind
            if not n["is_root"] and not n.get("is_shared_cdn"):
                if ind >= 3:
                    n["tier"] = _promote_tier(n["tier"], "verified")
                    self._add_reason(n["reasons"], f"Confirmed by {ind} independent tools")
                elif ind == 2:
                    n["tier"] = _promote_tier(n["tier"], "corroborated")
                    self._add_reason(n["reasons"], "Corroborated by 2 independent tools")
            if nid.startswith("username:") and user_acct_count[nid] >= 2 and not _is_generic_handle(n["value"]):
                n["tier"] = _promote_tier(n["tier"], "corroborated")
                self._add_reason(n["reasons"], f"Shared across {user_acct_count[nid]} platform accounts")
        return user_acct_count

    def _bridge_email_usernames(self, user_acct_count: Counter[str]) -> None:
        username_nodes = {n["value"].lower(): nid for nid, n in self.nodes.items() if n["type"] == "username"}
        for nid, n in list(self.nodes.items()):
            if n["type"] != "email" or "@" not in n["value"]:
                continue
            local, dom = n["value"].split("@", 1)
            u_nid = username_nodes.get(local.lower())
            if not u_nid or _is_generic_handle(local):
                continue
            acct_cnt = user_acct_count[u_nid]
            is_private_dom = dom.lower() not in FREE_EMAIL_DOMAINS and not _platform_for_host(dom)
            if acct_cnt >= 1:
                bridge_tier = "corroborated" if (is_private_dom or acct_cnt >= 2) else "weak"
                why = "Private email matches confirmed username" if is_private_dom else (
                    f"Email local part matches handle across {acct_cnt} platforms" if acct_cnt >= 2 else "Matching handle string — verify manually"
                )
                self.add_edge(nid, u_nid, relation="email_username_match", label="same handle", tier=bridge_tier, reason=why)

    def _apply_correlation_rules(self) -> None:
        self._link_ip_host_pairs()
        self._demote_cdn_ips()
        self._verify_mutual_backlinks()
        self._build_subdomain_hierarchy()
        user_acct_count = self._upgrade_corroboration()
        self._bridge_email_usernames(user_acct_count)

    def build(self) -> dict[str, Any]:
        self._add_root_target()
        self._ingest_findings()
        self._ingest_linked_artifacts()
        self._apply_correlation_rules()

        # Retention & anti-hairball caps
        node_list = sorted(
            self.nodes.values(),
            key=lambda n: (not n["is_root"], -TIER_RANK.get(n["tier"], 0), -n["evidence_count"], -n["sort_score"], n["type"], n["value"]),
        )[:_MAX_NODES]
        kept_ids = {n["id"] for n in node_list}

        # Drop internal sort_score before returning clean JSON
        for n in node_list:
            n.pop("sort_score", None)

        edge_list = sorted(
            (e for e in self.edges.values() if e["from"] in kept_ids and e["to"] in kept_ids),
            key=lambda e: (-TIER_RANK.get(e["tier"], 0), -e["evidence_count"], e["from"], e["to"]),
        )[:_MAX_EDGES]

        insights = _compute_graph_analytics(
            self.nodes,
            node_list,
            edge_list,
            self.root_id,
            self.suppressed_counts,
            self.suppressed_samples,
        )
        return {
            "nodes": node_list,
            "edges": edge_list,
            "root_id": self.root_id,
            "insights": insights,
        }


def _compute_graph_analytics(
    nodes: dict[str, dict[str, Any]],
    node_list: list[dict[str, Any]],
    edge_list: list[dict[str, Any]],
    root_id: str,
    suppressed_counts: Counter[str],
    suppressed_samples: list[str],
) -> dict[str, Any]:
    """Compute connected clusters, bridge nodes, corroborated IDs, noise summary, and tier counts."""
    adj: dict[str, set[str]] = {n["id"]: set() for n in node_list}
    for e in edge_list:
        adj[e["from"]].add(e["to"])
        adj[e["to"]].add(e["from"])

    visited: set[str] = set()
    clusters: list[dict[str, Any]] = []
    for n in node_list:
        nid = n["id"]
        if nid in visited:
            continue
        comp: list[str] = []
        q: deque[str] = deque([nid])
        visited.add(nid)
        while q:
            cur = q.popleft()
            comp.append(cur)
            for nb in adj.get(cur, ()):
                if nb not in visited:
                    visited.add(nb)
                    q.append(nb)
        clusters.append({
            "size": len(comp),
            "sample": [nodes[cid]["label"] for cid in comp[:4]],
            "contains_root": root_id in comp,
        })
    clusters.sort(key=lambda c: (not c["contains_root"], -c["size"]))

    bridges: list[dict[str, Any]] = []
    for n in node_list:
        if n["is_root"] or n.get("is_shared_cdn"):
            continue
        nbs = adj.get(n["id"], set())
        if len(nbs) < 2:
            continue
        nb_types = {nodes[nb]["type"] for nb in nbs if nb in nodes}
        bridges.append({
            "id": n["id"],
            "label": n["label"],
            "type": n["type"],
            "tier": n["tier"],
            "degree": len(nbs),
            "type_span": len(nb_types),
        })
    bridges.sort(key=lambda b: (-b["type_span"], -b["degree"], -TIER_RANK.get(b["tier"], 0), b["label"]))

    corroborated_nodes = [
        n["id"]
        for n in node_list
        if not n["is_root"] and (n["evidence_count"] >= 2 or n["tier"] in ("verified", "corroborated"))
    ]
    node_tier_counts = dict(Counter(n["tier"] for n in node_list))
    edge_tier_counts = dict(Counter(e["tier"] for e in edge_list))

    return {
        "clusters": {"count": len(clusters), "top": clusters[:5]},
        "bridges": bridges[:8],
        "corroborated_nodes": corroborated_nodes,
        "suppressed_noise": {
            "total": sum(suppressed_counts.values()),
            "by_reason": dict(suppressed_counts),
            "samples": suppressed_samples,
        },
        "tier_counts": {
            "nodes": node_tier_counts,
            "edges": edge_tier_counts,
        },
    }


def correlate_case_graph(
    hydrated_case: dict[str, Any],
    *,
    pivot_catalog: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build low-noise correlated entity graph with deterministic evidence tiers and insights."""
    return _CorrelationGraphBuilder(hydrated_case, pivot_catalog=pivot_catalog).build()
