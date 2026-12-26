"""Security, lawful-use acceptance, private IP range protection, and target allowlist engine.

Pure Python stdlib. Persists to data/security.json.
Defaults:
  - Lawful use acceptance required on first launch (and enforced on target-running APIs).
  - Private, loopback, link-local, CGNAT, multicast, reserved, and local hostnames are BLOCKED by default.
  - Users may manually allow specific lab CIDRs/hosts or explicitly enable full private-range lab mode.
  - Optional target allowlist restricts runs to explicitly approved domains, IPs, CIDRs, URLs, emails, usernames, or phones.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import logging
import re
import socket
import ssl
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

from .platform_utils import load_json_safe, write_private_json

logger = logging.getLogger(__name__)
LAWFUL_USE_VERSION = "1.0"

PRIVATE_SUFFIXES = (
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".home.arpa",
    ".lan",
    ".arpa",
)

# Explicit non-public / special-use IPv4 & IPv6 ranges (complements ip.is_global / ip.is_private across Python versions).
NON_PUBLIC_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),      # CGNAT (RFC 6598)
    ipaddress.ip_network("127.0.0.0/8"),        # Loopback
    ipaddress.ip_network("169.254.0.0/16"),     # Link-local / cloud metadata
    ipaddress.ip_network("172.16.0.0/12"),      # RFC 1918
    ipaddress.ip_network("192.0.0.0/24"),       # IETF protocol assignments
    ipaddress.ip_network("192.0.2.0/24"),       # TEST-NET-1
    ipaddress.ip_network("192.168.0.0/16"),     # RFC 1918
    ipaddress.ip_network("198.18.0.0/15"),      # Benchmarking
    ipaddress.ip_network("198.51.100.0/24"),    # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),     # TEST-NET-3
    ipaddress.ip_network("224.0.0.0/4"),        # Multicast
    ipaddress.ip_network("240.0.0.0/4"),        # Reserved
    ipaddress.ip_network("255.255.255.255/32"), # Broadcast
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),           # IPv6 ULA
    ipaddress.ip_network("fe80::/10"),          # IPv6 link-local
    ipaddress.ip_network("ff00::/8"),           # IPv6 multicast
    ipaddress.ip_network("2001:db8::/32"),      # IPv6 documentation
)

FILE_ONLY_TOOLS = frozenset({"image-locator", "geoclip", "exiftool", "gitleaks", "ffmpeg", "faster-whisper", "imagehash"})
_OBFUSCATED_IPV4_RE = re.compile(r"^[0-9a-fAxX.]+$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_PHONE_RE = re.compile(r"^\+?[0-9()\-\s.]{5,25}$")
_IPV4_OR_CIDR_TOKEN_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
_QUERY_QUALIFIER_RE = re.compile(r"\b(?:hostname|host|ip|net|cidr|domain|ssl\.cert\.subject\.cn)\s*:\s*\"?([^\s\"')]+)\"?", re.I)

_DNS_CACHE: dict[str, tuple[float, list[str]]] = {}
_DNS_LOCK = threading.Lock()
_DNS_TTL_S = 30.0
_DNS_TIMEOUT_S = 1.5
_SSL_CTX_LOCK = threading.Lock()
_DEFAULT_SSL_CONTEXT: ssl.SSLContext | None = None


def _get_default_ssl_context() -> ssl.SSLContext:
    global _DEFAULT_SSL_CONTEXT
    with _SSL_CTX_LOCK:
        if _DEFAULT_SSL_CONTEXT is None:
            _DEFAULT_SSL_CONTEXT = ssl.create_default_context()
        return _DEFAULT_SSL_CONTEXT


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class SecurityPolicyError(ValueError):
    """Structured policy block error returned cleanly over HTTP."""

    def __init__(self, message: str, *, code: str, status: int = 403, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.status = status
        self.details = details or {}


def _parse_ip(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    s = raw.strip().strip("[]")
    if "%" in s and ":" in s:
        s = s.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(s)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        return ip
    except ValueError:
        pass
    # Catch shorthand/octal/hex/integer IPv4 forms such as 127.1, 0177.0.0.1, 0x7f000001, 2130706433.
    if s and _OBFUSCATED_IPV4_RE.match(s) and not s.endswith(".") and ".." not in s:
        try:
            packed = socket.inet_aton(s)
            return ipaddress.IPv4Address(packed)
        except OSError:
            pass
    return None


def _parse_network(raw: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    s = raw.strip()
    if "/" not in s:
        return None
    try:
        net = ipaddress.ip_network(s, strict=False)
        if isinstance(net, ipaddress.IPv6Network) and net.prefixlen >= 96:
            mapped_start = net.network_address.ipv4_mapped
            if mapped_start is not None:
                return ipaddress.ip_network(f"{mapped_start}/{net.prefixlen - 96}", strict=False)
        return net
    except ValueError:
        return None


def is_non_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    ):
        return True
    for net in NON_PUBLIC_NETWORKS:
        if net.version == ip.version and ip in net:
            return True
    return False


def is_non_public_network(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    if is_non_public_ip(net.network_address) or is_non_public_ip(net.broadcast_address):
        return True
    for pnet in NON_PUBLIC_NETWORKS:
        if pnet.version == net.version and net.overlaps(pnet):
            return True
    return False


def _is_internal_hostname(host: str) -> bool:
    h = host.strip().lower().rstrip(".")
    if not h:
        return False
    if h == "localhost" or any(h.endswith(suf) for suf in PRIVATE_SUFFIXES):
        return True
    if "." not in h and ":" not in h:
        return True
    return False


def _redact_url_for_error(raw_url: str) -> str:
    """Strip userinfo, query string, and fragment from a URL before placing it in errors."""
    try:
        parsed = urllib.parse.urlparse(str(raw_url or "").strip())
        if not parsed.scheme or not parsed.hostname:
            return str(raw_url or "").split("?", 1)[0].split("#", 1)[0]
        host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
        port = f":{parsed.port}" if parsed.port is not None else ""
        return f"{parsed.scheme.lower()}://{host}{port}{parsed.path or ''}"
    except Exception:
        return str(raw_url or "").split("?", 1)[0].split("#", 1)[0]


def _extract_host_from_target(raw: str) -> str:
    s = raw.strip()
    if not s:
        return ""
    if s.lower().startswith(("http://", "https://")):
        try:
            parsed = urllib.parse.urlparse(s)
            return (parsed.hostname or "").strip().lower().rstrip(".")
        except Exception:
            return ""
    if "/" in s and _parse_network(s) is None:
        # Host with path (e.g. example.com/login)
        try:
            parsed = urllib.parse.urlparse(f"http://{s}")
            return (parsed.hostname or "").strip().lower().rstrip(".")
        except Exception:
            return ""
    if s.startswith("[") and "]" in s:
        return s[1 : s.index("]")].strip().lower()
    if s.count(":") == 1 and not s.startswith(":"):
        host_part, port_part = s.rsplit(":", 1)
        if port_part.isdigit():
            return host_part.strip().lower().rstrip(".")
    return s.lower().rstrip(".")


def _extract_url_host_path(raw: str) -> tuple[str, str]:
    s = raw.strip()
    if s.lower().startswith(("http://", "https://")):
        parsed = urllib.parse.urlparse(s)
        return (parsed.hostname or "").lower().rstrip("."), parsed.path or "/"
    if "/" in s and _parse_network(s) is None:
        parsed = urllib.parse.urlparse(f"http://{s}")
        return (parsed.hostname or "").lower().rstrip("."), parsed.path or "/"
    return _extract_host_from_target(s), ""


def _resolve_host_ips(host: str) -> list[str]:
    """Best-effort cached DNS lookup for target checks.

    Intentionally fails open after _DNS_TIMEOUT_S so passive/offline OSINT checks
    are not blocked by slow or absent resolvers. Outbound HTTP POST endpoints use
    `check_outbound_endpoint()`, which always fails closed on DNS errors.
    """
    h = host.strip().lower().rstrip(".")
    if not h or _parse_ip(h) is not None or _parse_network(h) is not None:
        return []
    now = time.time()
    with _DNS_LOCK:
        cached = _DNS_CACHE.get(h)
        if cached and now - cached[0] < _DNS_TTL_S:
            return list(cached[1])

    done = threading.Event()
    result_box: dict[str, list[str]] = {"ips": []}

    def _lookup() -> None:
        local_ips: list[str] = []
        try:
            infos = socket.getaddrinfo(h, None, type=socket.SOCK_STREAM)
            seen: set[str] = set()
            for info in infos:
                addr = str(info[4][0]).split("%", 1)[0]
                if addr and addr not in seen:
                    seen.add(addr)
                    local_ips.append(addr)
        except (socket.gaierror, OSError, UnicodeError) as exc:
            logger.debug("DNS resolution failed for host %r: %s", h, exc)
        result_box["ips"] = local_ips
        done.set()

    th = threading.Thread(target=_lookup, daemon=True)
    th.start()
    th.join(timeout=_DNS_TIMEOUT_S)
    finished = done.is_set()
    resolved = list(result_box["ips"]) if finished else []
    if finished:
        # Only cache completed lookups; never cache timed-out empty results that force fail-open.
        with _DNS_LOCK:
            if len(_DNS_CACHE) > 512:
                _DNS_CACHE.clear()
            _DNS_CACHE[h] = (now, list(resolved))
    return resolved


def classify_rule(rule: str) -> str:
    r = rule.strip()
    if not r:
        return "invalid"
    if r.startswith("user:"):
        return "username"
    if _parse_network(r) is not None:
        return "cidr"
    if _parse_ip(r) is not None:
        return "ip"
    if r.lower().startswith(("http://", "https://")):
        return "url"
    if r.startswith(("@", "*@")):
        return "email_domain"
    if _EMAIL_RE.match(r):
        return "email"
    if r.startswith("+") and re.match(r"^\+[0-9()\-\s.*]+$", r):
        return "phone"
    if r.startswith("*.") and len(r) > 2:
        return "domain"
    if "." in r and " " not in r:
        return "domain"
    return "username"


def normalize_rule(raw: str, *, allow_usernames: bool = True) -> str:
    s = str(raw or "").strip()
    if not s:
        raise ValueError("Rule cannot be empty.")
    if len(s) > 260:
        raise ValueError("Rule is too long.")
    if any(ch in s for ch in ("\r", "\n", "\t")):
        raise ValueError("Rule must be a single line.")
    low = s.lower()
    if low in ("*", "*.*", "all", "any", "0.0.0.0/0", "::/0", "*@*", "@"):
        raise ValueError(f"Overly broad rule '{s}' is not permitted.")

    if low.startswith("user:"):
        u = s[5:].strip()
        if not allow_usernames:
            raise ValueError("Private lab exceptions only accept IPs, CIDRs, or hostnames.")
        if not u or not re.match(r"^[A-Za-z0-9._-]{1,64}$", u):
            raise ValueError(f"Invalid username rule: {s}")
        return f"user:{u.lower()}"

    net = _parse_network(low)
    if net is not None:
        if net.prefixlen == 0:
            raise ValueError(f"Overly broad CIDR '{s}' is not permitted.")
        return str(net)

    ip = _parse_ip(low)
    if ip is not None:
        return str(ip)

    if low.startswith(("http://", "https://")):
        parsed = urllib.parse.urlparse(s)
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            raise ValueError(f"Invalid URL rule: {s}")
        if not allow_usernames:
            return host
        path = parsed.path or ""
        fmt_host = f"[{host}]" if ":" in host else host
        return f"{parsed.scheme.lower()}://{fmt_host}{path}"

    if low.startswith("*@") or low.startswith("@"):
        if not allow_usernames:
            raise ValueError("Email domain rules belong in the Target Allowlist, not private lab CIDRs.")
        dom = low.split("@", 1)[1].strip().lstrip(".").rstrip(".")
        if not dom or "." not in dom or not re.match(r"^[a-z0-9.-]+$", dom):
            raise ValueError(f"Invalid email domain rule: {s}")
        return f"@{dom}"

    if _EMAIL_RE.match(low):
        if not allow_usernames:
            raise ValueError("Email rules belong in the Target Allowlist, not private lab CIDRs.")
        return low

    if low.startswith("+"):
        if not allow_usernames:
            raise ValueError("Phone rules belong in the Target Allowlist, not private lab CIDRs.")
        cleaned = "+" + re.sub(r"[^0-9*]", "", low[1:])
        if len(cleaned) < 4:
            raise ValueError(f"Invalid phone rule: {s}")
        return cleaned

    if low.startswith("*."):
        dom = low[2:].rstrip(".")
        if not dom or not re.match(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$", dom):
            raise ValueError(f"Invalid wildcard domain rule: {s}")
        return f"*.{dom}"

    if "." in low or (not allow_usernames and re.match(r"^[a-z0-9][a-z0-9-]{0,62}$", low)):
        dom = low.rstrip(".")
        if not re.match(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$", dom):
            raise ValueError(f"Invalid domain/host rule: {s}")
        return dom

    if not allow_usernames:
        raise ValueError(f"Invalid lab CIDR, IP, or hostname: {s}")
    if not re.match(r"^[a-z0-9._-]{1,64}$", low):
        raise ValueError(f"Invalid allowlist rule: {s}")
    return low


def _match_host_rule(host: str, ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None, rule: str) -> bool:
    r = rule.strip().lower()
    if not r:
        return False
    net = _parse_network(r)
    if net is not None:
        if ip is not None and ip.version == net.version and ip in net:
            return True
        return False
    rip = _parse_ip(r)
    if rip is not None:
        return ip is not None and ip == rip
    if r.startswith("*."):
        base = r[2:].rstrip(".")
        return host == base or host.endswith("." + base)
    if r.startswith(("http://", "https://")):
        rhost, _ = _extract_url_host_path(r)
        return host == rhost or host.endswith("." + rhost)
    if r.startswith(("@", "user:", "+")) or "@" in r:
        return False
    return host == r or host.endswith("." + r)


def _match_rule(target: str, kind: str, rule: str, resolved_ips: list[str] | None = None) -> bool:
    t = target.strip()
    tl = t.lower()
    r = rule.strip().lower()
    if not t or not r:
        return False

    if kind == "phone":
        if not r.startswith("+"):
            return False
        tn = "+" + re.sub(r"[^0-9]", "", t)
        if r.endswith("*"):
            return tn.startswith(r[:-1])
        return tn == r

    if kind == "username":
        if r.startswith("user:"):
            return tl == r[5:]
        return tl == r

    if kind == "email":
        if "@" not in tl:
            return False
        edom = tl.split("@", 1)[1]
        if r.startswith("@"):
            base = r[1:]
            return edom == base or edom.endswith("." + base)
        if "@" in r:
            return tl == r
        return edom == r or edom.endswith("." + r)

    # host / domain / url / ip / cidr
    tnet = _parse_network(t)
    rnet = _parse_network(r)
    if tnet is not None:
        if rnet is not None:
            if isinstance(tnet, ipaddress.IPv4Network) and isinstance(rnet, ipaddress.IPv4Network):
                return tnet.subnet_of(rnet)
            if isinstance(tnet, ipaddress.IPv6Network) and isinstance(rnet, ipaddress.IPv6Network):
                return tnet.subnet_of(rnet)
        return False

    tip = _parse_ip(t)
    if tip is not None:
        return _match_host_rule(str(tip), tip, r)

    thost, tpath = _extract_url_host_path(t)
    if r.startswith(("http://", "https://")):
        rhost, rpath = _extract_url_host_path(r)
        if not (thost == rhost or thost.endswith("." + rhost)):
            return False
        if rpath and rpath != "/":
            return (tpath or "/").startswith(rpath)
        return True

    if _match_host_rule(thost, None, r):
        return True
    if resolved_ips and (rnet is not None or _parse_ip(r) is not None):
        for addr in resolved_ips:
            rip_val = _parse_ip(addr)
            if rip_val is not None and _match_host_rule(thost, rip_val, r):
                return True
    return False


def infer_target_kind(target: str) -> str:
    t = target.strip()
    if not t:
        return "host"
    if t.lower().startswith(("http://", "https://")):
        return "url"
    if _EMAIL_RE.match(t):
        return "email"
    if _parse_network(t) is not None:
        return "cidr"
    if _parse_ip(t) is not None:
        return "ip"
    if t.startswith("+") and _PHONE_RE.match(t):
        return "phone"
    if t.startswith("[") and "]" in t:
        return "host"
    if ":" in t and not t.lower().startswith("user:"):
        host_part, port_part = t.rsplit(":", 1)
        if host_part and port_part.isdigit():
            return "host"
    if "/" in t and not t.startswith(("@", "+")):
        first_seg = t.split("/", 1)[0].strip().lower()
        if first_seg == "localhost" or "." in first_seg:
            return "host"
    if "." in t or t.lower() == "localhost":
        return "domain"
    return "username"


def extract_query_targets(query: str) -> list[tuple[str, str]]:
    """Extract IP/CIDR/hostname qualifiers from Shodan/Uncover search queries."""
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    q = str(query or "").strip()
    for m in _QUERY_QUALIFIER_RE.finditer(q):
        val = m.group(1).strip()
        if val and val.lower() not in seen:
            seen.add(val.lower())
            kind = "cidr" if _parse_network(val) is not None else ("ip" if _parse_ip(val) is not None else "domain")
            out.append((val, kind))
    for m in _IPV4_OR_CIDR_TOKEN_RE.finditer(q):
        val = m.group(0)
        if val not in seen:
            seen.add(val)
            out.append((val, "cidr" if "/" in val else "ip"))
    return out


class SecurityPolicyStore:
    """Persistent security policy with thread-safe enforcement across OSINT runners."""

    DEFAULTS: dict[str, Any] = {
        "lawful_use": {
            "accepted": False,
            "accepted_at": "",
            "version": "",
        },
        "allow_private_ranges": False,
        "allowed_private_cidrs": [],
        "private_lab_note": "",
        "private_lab_enabled_at": "",
        "allowlist_enabled": False,
        "allowlist": [],
        "resolve_dns": True,
        "require_verified_checksums": False,
    }

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._data: dict[str, Any] = self._fresh_defaults()
        raw = load_json_safe(path, {})
        if isinstance(raw, dict):
            self._merge_loaded(raw)

    def _fresh_defaults(self) -> dict[str, Any]:
        return {
            "lawful_use": dict(self.DEFAULTS["lawful_use"]),
            "allow_private_ranges": False,
            "allowed_private_cidrs": [],
            "private_lab_note": "",
            "private_lab_enabled_at": "",
            "allowlist_enabled": False,
            "allowlist": [],
            "resolve_dns": True,
            "require_verified_checksums": False,
        }

    def _merge_loaded(self, raw: dict[str, Any]) -> None:
        lu = raw.get("lawful_use")
        if isinstance(lu, dict):
            self._data["lawful_use"] = {
                "accepted": bool(lu.get("accepted", False)),
                "accepted_at": str(lu.get("accepted_at") or ""),
                "version": str(lu.get("version") or ""),
            }
        self._data["allow_private_ranges"] = bool(raw.get("allow_private_ranges", False))
        self._data["private_lab_note"] = str(raw.get("private_lab_note") or "")[:200]
        self._data["private_lab_enabled_at"] = str(raw.get("private_lab_enabled_at") or "")
        self._data["allowlist_enabled"] = bool(raw.get("allowlist_enabled", False))
        self._data["resolve_dns"] = bool(raw.get("resolve_dns", True))
        self._data["require_verified_checksums"] = bool(raw.get("require_verified_checksums", False))
        if isinstance(raw.get("allowed_private_cidrs"), list):
            clean: list[str] = []
            for item in raw["allowed_private_cidrs"]:
                try:
                    n = normalize_rule(str(item), allow_usernames=False)
                    if n not in clean:
                        clean.append(n)
                except ValueError:
                    continue
            self._data["allowed_private_cidrs"] = clean[:200]
        if isinstance(raw.get("allowlist"), list):
            clean_al: list[str] = []
            for item in raw["allowlist"]:
                try:
                    n = normalize_rule(str(item), allow_usernames=True)
                    if n not in clean_al:
                        clean_al.append(n)
                except ValueError:
                    continue
            self._data["allowlist"] = clean_al[:500]

    def _save(self) -> None:
        write_private_json(self.path, self._data)

    def get(self) -> dict[str, Any]:
        with self._lock:
            lu = dict(self._data["lawful_use"])
            accepted_current = bool(lu.get("accepted") and lu.get("version") == LAWFUL_USE_VERSION)
            return {
                "lawful_use": {
                    **lu,
                    "accepted_current": accepted_current,
                    "current_version": LAWFUL_USE_VERSION,
                },
                "allow_private_ranges": bool(self._data["allow_private_ranges"]),
                "allowed_private_cidrs": list(self._data["allowed_private_cidrs"]),
                "allowed_private_entries": [
                    {"value": x, "kind": classify_rule(x)} for x in self._data["allowed_private_cidrs"]
                ],
                "private_lab_note": self._data["private_lab_note"],
                "private_lab_enabled_at": self._data["private_lab_enabled_at"],
                "allowlist_enabled": bool(self._data["allowlist_enabled"]),
                "allowlist": list(self._data["allowlist"]),
                "allowlist_entries": [
                    {"value": x, "kind": classify_rule(x)} for x in self._data["allowlist"]
                ],
                "resolve_dns": bool(self._data["resolve_dns"]),
                "require_verified_checksums": bool(self._data["require_verified_checksums"]),
            }

    def accept_lawful_use(self, *, accepted: bool = True) -> dict[str, Any]:
        with self._lock:
            if accepted:
                self._data["lawful_use"] = {
                    "accepted": True,
                    "accepted_at": _now_iso(),
                    "version": LAWFUL_USE_VERSION,
                }
            else:
                self._data["lawful_use"] = {
                    "accepted": False,
                    "accepted_at": "",
                    "version": "",
                }
            self._save()
        return self.get()

    def update(self, patch: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if "allow_private_ranges" in patch:
                want = bool(patch["allow_private_ranges"])
                if want and not self._data["allow_private_ranges"]:
                    if not patch.get("confirm_lab_override"):
                        raise SecurityPolicyError(
                            "Explicit confirmation is required before enabling private IP ranges for lab/testbed use.",
                            code="lab_confirm_required",
                            status=428,
                        )
                    self._data["private_lab_enabled_at"] = _now_iso()
                elif not want:
                    self._data["private_lab_enabled_at"] = ""
                self._data["allow_private_ranges"] = want

            if "private_lab_note" in patch:
                self._data["private_lab_note"] = str(patch.get("private_lab_note") or "").strip()[:200]

            if "allowlist_enabled" in patch:
                self._data["allowlist_enabled"] = bool(patch["allowlist_enabled"])

            if "resolve_dns" in patch:
                self._data["resolve_dns"] = bool(patch["resolve_dns"])

            if "require_verified_checksums" in patch:
                self._data["require_verified_checksums"] = bool(patch["require_verified_checksums"])

            if "allowed_private_cidrs" in patch:
                raw_list = patch["allowed_private_cidrs"]
                if not isinstance(raw_list, list):
                    raise ValueError("allowed_private_cidrs must be a list.")
                cleaned: list[str] = []
                for item in raw_list[:200]:
                    norm = normalize_rule(str(item), allow_usernames=False)
                    if norm not in cleaned:
                        cleaned.append(norm)
                self._data["allowed_private_cidrs"] = cleaned

            if "allowlist" in patch:
                raw_list = patch["allowlist"]
                if not isinstance(raw_list, list):
                    raise ValueError("allowlist must be a list.")
                cleaned_al: list[str] = []
                for item in raw_list[:500]:
                    norm = normalize_rule(str(item), allow_usernames=True)
                    if norm not in cleaned_al:
                        cleaned_al.append(norm)
                self._data["allowlist"] = cleaned_al

            self._save()
        return self.get()

    def add_rule(self, list_name: str, raw_entries: list[str], *, also_allowlist: bool = False) -> tuple[dict[str, Any], list[str], list[str]]:
        if list_name not in ("allowlist", "allowed_private_cidrs"):
            raise ValueError("Invalid rule list.")
        allow_user = list_name == "allowlist"
        added: list[str] = []
        errors: list[str] = []
        with self._lock:
            target_list: list[str] = self._data[list_name]
            limit = 500 if list_name == "allowlist" else 200
            for raw in raw_entries:
                s = str(raw or "").strip()
                if not s:
                    continue
                try:
                    norm = normalize_rule(s, allow_usernames=allow_user)
                    if norm not in target_list and len(target_list) < limit:
                        target_list.append(norm)
                        added.append(norm)
                    if also_allowlist and list_name == "allowed_private_cidrs":
                        if norm not in self._data["allowlist"] and len(self._data["allowlist"]) < 500:
                            self._data["allowlist"].append(norm)
                except ValueError as exc:
                    errors.append(str(exc))
            self._save()
        return self.get(), added, errors

    def remove_rule(self, list_name: str, value: str) -> dict[str, Any]:
        if list_name not in ("allowlist", "allowed_private_cidrs"):
            raise ValueError("Invalid rule list.")
        val = str(value or "").strip().lower()
        with self._lock:
            self._data[list_name] = [x for x in self._data[list_name] if x.lower() != val]
            self._save()
        return self.get()

    def reset(self) -> dict[str, Any]:
        with self._lock:
            self._data = self._fresh_defaults()
            self._save()
        return self.get()

    def is_lawful_use_accepted(self) -> bool:
        with self._lock:
            lu = self._data["lawful_use"]
            return bool(lu.get("accepted") and lu.get("version") == LAWFUL_USE_VERSION)

    def is_strict_checksums_enabled(self) -> bool:
        with self._lock:
            return bool(self._data.get("require_verified_checksums", False))

    def ensure_lawful_use(self) -> None:
        if not self.is_lawful_use_accepted():
            raise SecurityPolicyError(
                "Please review and accept the Lawful Use statement before downloading or running tools.",
                code="lawful_use_required",
                status=428,
                details={"lawful_use_required": True, "version": LAWFUL_USE_VERSION},
            )

    def _private_allowed_by_exception(
        self,
        host: str,
        ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
        net: ipaddress.IPv4Network | ipaddress.IPv6Network | None,
        exceptions: list[str],
    ) -> str:
        for rule in exceptions:
            if net is not None:
                rnet = _parse_network(rule)
                if (
                    rnet is not None
                    and (
                        (isinstance(net, ipaddress.IPv4Network) and isinstance(rnet, ipaddress.IPv4Network) and net.subnet_of(rnet))
                        or (isinstance(net, ipaddress.IPv6Network) and isinstance(rnet, ipaddress.IPv6Network) and net.subnet_of(rnet))
                    )
                ):
                    return rule
                continue
            if _match_host_rule(host, ip, rule):
                return rule
        return ""

    def evaluate_target(self, raw_target: str, kind: str = "auto", *, check_lawful_use: bool = True) -> dict[str, Any]:
        """Return detailed allow/block decision for a single target without raising."""
        target = str(raw_target or "").strip()
        if not target:
            return {"allowed": True, "target": "", "kind": kind, "code": "empty", "reason": "No target provided."}

        with self._lock:
            lu = dict(self._data["lawful_use"])
            lawful_ok = bool(lu.get("accepted") and lu.get("version") == LAWFUL_USE_VERSION)
            allow_private = bool(self._data["allow_private_ranges"])
            priv_exceptions = list(self._data["allowed_private_cidrs"])
            allowlist_enabled = bool(self._data["allowlist_enabled"])
            allowlist = list(self._data["allowlist"])
            resolve_dns = bool(self._data["resolve_dns"])

        if check_lawful_use and not lawful_ok:
            return {
                "allowed": False,
                "target": target,
                "kind": kind,
                "code": "lawful_use_required",
                "reason": "Lawful Use agreement has not been accepted yet.",
                "resolved_ips": [],
            }

        eff_kind = infer_target_kind(target) if kind in ("", "auto") else kind.lower()
        resolved_ips: list[str] = []
        matched_lab_rule = ""
        matched_allow_rule = ""

        # 1) Private / internal range check for network-addressable targets (domain, host, url, ip, cidr, email domain optional)
        if eff_kind in ("domain", "host", "url", "ip", "cidr"):
            net = _parse_network(target)
            if net is not None:
                if is_non_public_network(net):
                    if allow_private:
                        matched_lab_rule = "global_lab_override"
                    else:
                        exc = self._private_allowed_by_exception(str(net), None, net, priv_exceptions)
                        if not exc:
                            return {
                                "allowed": False,
                                "target": target,
                                "kind": eff_kind,
                                "code": "private_range_blocked",
                                "reason": f"Private or reserved network '{net}' is blocked by default. Enable Lab Mode or add a CIDR exception in Settings -> Security & Scope.",
                                "resolved_ips": [],
                            }
                        matched_lab_rule = exc
            else:
                ip = _parse_ip(target)
                host = _extract_host_from_target(target)
                if ip is None and host:
                    ip = _parse_ip(host)

                if ip is not None:
                    if is_non_public_ip(ip):
                        if allow_private:
                            matched_lab_rule = "global_lab_override"
                        else:
                            exc = self._private_allowed_by_exception(str(ip), ip, None, priv_exceptions)
                            if not exc:
                                return {
                                    "allowed": False,
                                    "target": target,
                                    "kind": eff_kind,
                                    "code": "private_range_blocked",
                                    "reason": f"Private, loopback, or reserved IP '{ip}' is blocked by default. Enable Lab Mode or add '{ip}/32' to Lab Exceptions in Settings -> Security & Scope.",
                                    "resolved_ips": [str(ip)],
                                }
                            matched_lab_rule = exc
                    resolved_ips = [str(ip)]
                elif host:
                    if _is_internal_hostname(host):
                        if allow_private:
                            matched_lab_rule = "global_lab_override"
                        else:
                            exc = self._private_allowed_by_exception(host, None, None, priv_exceptions)
                            if not exc:
                                return {
                                    "allowed": False,
                                    "target": target,
                                    "kind": eff_kind,
                                    "code": "private_range_blocked",
                                    "reason": f"Internal/local hostname '{host}' is blocked by default. Enable Lab Mode or add '{host}' to Lab Exceptions in Settings -> Security & Scope.",
                                    "resolved_ips": [],
                                }
                            matched_lab_rule = exc

                    if resolve_dns:
                        # Intentional fail-open on 1.5s DNS timeout for OSINT target checks (outbound POSTs fail closed).
                        resolved_ips = _resolve_host_ips(host)
                        for addr in resolved_ips:
                            rip = _parse_ip(addr)
                            if rip is not None and is_non_public_ip(rip):
                                if allow_private:
                                    matched_lab_rule = matched_lab_rule or "global_lab_override"
                                else:
                                    exc = self._private_allowed_by_exception(host, rip, None, priv_exceptions)
                                    if not exc:
                                        return {
                                            "allowed": False,
                                            "target": target,
                                            "kind": eff_kind,
                                            "code": "private_range_blocked",
                                            "reason": f"Host '{host}' resolves to private/internal IP '{rip}', which is blocked by default. Enable Lab Mode or add a Lab Exception in Settings -> Security & Scope.",
                                            "resolved_ips": resolved_ips,
                                        }
                                    matched_lab_rule = exc

        # 2) Target allowlist check (if enabled)
        if allowlist_enabled:
            if not allowlist:
                return {
                    "allowed": False,
                    "target": target,
                    "kind": eff_kind,
                    "code": "allowlist_blocked",
                    "reason": "Target Allowlist is enabled but empty. Add approved targets in Settings -> Security & Scope or disable the allowlist.",
                    "resolved_ips": resolved_ips,
                }
            for rule in allowlist:
                if _match_rule(target, eff_kind, rule, resolved_ips):
                    matched_allow_rule = rule
                    break
            if not matched_allow_rule:
                return {
                    "allowed": False,
                    "target": target,
                    "kind": eff_kind,
                    "code": "allowlist_blocked",
                    "reason": f"Target '{target}' is not in your Target Allowlist. Add it in Settings -> Security & Scope to permit this scan.",
                    "resolved_ips": resolved_ips,
                }

        return {
            "allowed": True,
            "target": target,
            "kind": eff_kind,
            "code": "allowed",
            "reason": "Allowed by current security policy.",
            "matched_lab_rule": matched_lab_rule,
            "matched_allowlist_rule": matched_allow_rule,
            "resolved_ips": resolved_ips,
        }

    def check_target(self, raw_target: str, kind: str = "auto", *, check_lawful_use: bool = True) -> dict[str, Any]:
        verdict = self.evaluate_target(raw_target, kind=kind, check_lawful_use=check_lawful_use)
        if not verdict["allowed"]:
            code = verdict["code"]
            status = 428 if code == "lawful_use_required" else 403
            details = {"policy_blocked": True, "policy_code": code, "target": verdict["target"]}
            if code == "lawful_use_required":
                details["lawful_use_required"] = True
            raise SecurityPolicyError(verdict["reason"], code=code, status=status, details=details)
        return verdict

    def filter_targets(self, targets: list[str], kind: str = "auto") -> tuple[list[str], list[dict[str, Any]]]:
        """Partition targets into (allowed_list, blocked_verdicts) for workflow piping."""
        allowed: list[str] = []
        blocked: list[dict[str, Any]] = []
        for t in targets:
            v = self.evaluate_target(t, kind=kind, check_lawful_use=False)
            if v["allowed"]:
                allowed.append(t)
            else:
                blocked.append(v)
        return allowed, blocked

    def check_tool_params(self, tool_id: str, params: dict[str, Any]) -> None:
        """Validate tool run parameters against Lawful Use, private range policy, and allowlist."""
        self.ensure_lawful_use()
        if tool_id in FILE_ONLY_TOOLS:
            return

        if tool_id == "sherlock":
            for u in str(params.get("username") or "").split():
                self.check_target(u, "username", check_lawful_use=False)
            return
        if tool_id in ("maigret", "enola"):
            self.check_target(str(params.get("username") or ""), "username", check_lawful_use=False)
            return
        if tool_id == "instaloader":
            raw_u = str(params.get("username") or "").strip()
            if "instagram.com/" in raw_u.lower():
                probe = raw_u if raw_u.lower().startswith(("http://", "https://")) else f"https://{raw_u}"
                parts = [p for p in urllib.parse.urlparse(probe).path.split("/") if p]
                raw_u = parts[0] if parts else raw_u
            self.check_target(raw_u.lstrip("@"), "username", check_lawful_use=False)
            return
        if tool_id in ("holehe", "h8mail", "mosint"):
            self.check_target(str(params.get("email") or ""), "email", check_lawful_use=False)
            return
        if tool_id == "socialscan":
            q = str(params.get("query") or "").strip()
            self.check_target(q, "email" if "@" in q else "username", check_lawful_use=False)
            return
        if tool_id in ("phoneinfoga", "ignorant"):
            raw_num = str(params.get("number") or "").strip()
            cc = re.sub(r"\D", "", str(params.get("country_code") or ""))
            digits = re.sub(r"\D", "", raw_num)
            chk = raw_num if raw_num.startswith("+") else (f"+{cc}{digits}" if cc else raw_num)
            self.check_target(chk, "phone", check_lawful_use=False)
            return
        if tool_id == "yt-dlp":
            self.check_target(str(params.get("url") or ""), "url", check_lawful_use=False)
            return
        if tool_id == "asnmap":
            tkind = str(params.get("target_kind") or "domain").strip().lower()
            tval = str(params.get("target") or "").strip()
            if tkind == "domain":
                self.check_target(tval, "domain", check_lawful_use=False)
            elif tkind == "ip":
                self.check_target(tval, "ip", check_lawful_use=False)
            else:
                with self._lock:
                    al_on = bool(self._data["allowlist_enabled"])
                if al_on:
                    self.check_target(tval, "auto", check_lawful_use=False)
            return
        if tool_id in ("subfinder", "assetfinder", "gau", "theharvester", "amass", "chaos"):
            self.check_target(str(params.get("domain") or ""), "domain", check_lawful_use=False)
            return
        if tool_id in ("dnsx", "httpx", "cdncheck"):
            lines = [ln.strip() for ln in str(params.get("targets") or "").splitlines() if ln.strip()]
            for ln in lines:
                self.check_target(ln, "url" if "://" in ln else "host", check_lawful_use=False)
            return
        if tool_id in ("katana", "photon"):
            self.check_target(str(params.get("url") or ""), "url", check_lawful_use=False)
            return
        if tool_id == "tlsx":
            self.check_target(str(params.get("host") or ""), "host", check_lawful_use=False)
            return
        if tool_id == "rdap-inspector":
            self.check_target(str(params.get("target") or ""), "auto", check_lawful_use=False)
            return
        if tool_id == "greynoise":
            self.check_target(str(params.get("ip") or ""), "ip", check_lawful_use=False)
            return
        if tool_id == "spiderfoot":
            self.check_target(str(params.get("target") or ""), "auto", check_lawful_use=False)
            return
        if tool_id == "uncover":
            extracted = extract_query_targets(str(params.get("query") or ""))
            for val, kind in extracted:
                self.check_target(val, kind, check_lawful_use=False)
            with self._lock:
                al_on = bool(self._data["allowlist_enabled"])
            if al_on and not extracted:
                self.check_target(str(params.get("query") or ""), "auto", check_lawful_use=False)
            return
        if tool_id == "shodan":
            action = str(params.get("action") or "host").lower()
            target = str(params.get("target") or "").strip()
            if action in ("host", "domain"):
                self.check_target(target, "ip" if _parse_ip(target) else "domain", check_lawful_use=False)
            else:
                extracted = extract_query_targets(target)
                for val, kind in extracted:
                    self.check_target(val, kind, check_lawful_use=False)
                with self._lock:
                    al_on = bool(self._data["allowlist_enabled"])
                if al_on and not extracted:
                    self.check_target(target, "auto", check_lawful_use=False)
            return

    def check_search(self, goal_id: str, target: str) -> None:
        self.ensure_lawful_use()
        if goal_id == "image_location":
            return
        kind_map = {
            "usernames": "username",
            "emails": "email",
            "phones": "phone",
            "subdomains": "domain",
            "urls": "url",
            "domain_intel": "auto",
        }
        self.check_target(target, kind_map.get(goal_id, "auto"), check_lawful_use=False)

    def check_workflow_target(self, target_type: str, target: str) -> None:
        self.ensure_lawful_use()
        kind = target_type if target_type in ("domain", "url", "ip", "email", "username", "phone") else "auto"
        self.check_target(target, kind, check_lawful_use=False)

    def check_outbound_endpoint(self, raw_url: str, *, allow_allowlist_bypass: bool = True) -> dict[str, Any]:
        """Validate an outbound HTTP/HTTPS POST endpoint and return a pinned IP for connection.

        Blocks private, loopback, link-local, metadata, multicast, and reserved IPs unless
        allowed by Lab Mode or a matching `allowed_private_cidrs` exception.
        Fails closed when a hostname cannot be resolved.
        """
        url = str(raw_url or "").strip()
        safe_url = _redact_url_for_error(url)
        parsed = urllib.parse.urlparse(url)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        if scheme not in ("http", "https") or not host:
            raise SecurityPolicyError(
                f"Outbound endpoint '{safe_url}' must be a valid http:// or https:// URL.",
                code="invalid_endpoint",
                status=400,
            )
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        with self._lock:
            allow_private = bool(self._data["allow_private_ranges"])
            priv_exceptions = list(self._data["allowed_private_cidrs"])
            allowlist_enabled = bool(self._data["allowlist_enabled"])
            allowlist = list(self._data["allowlist"])

        ip_literal = _parse_ip(host)
        resolved_ips: list[str] = []
        if ip_literal is not None:
            if is_non_public_ip(ip_literal) and not allow_private:
                exc = self._private_allowed_by_exception(str(ip_literal), ip_literal, None, priv_exceptions)
                if not exc:
                    raise SecurityPolicyError(
                        f"Outbound endpoint IP '{ip_literal}' is blocked by private-range policy.",
                        code="private_range_blocked",
                        status=403,
                        details={"target": safe_url},
                    )
            resolved_ips = [str(ip_literal)]
            pinned_ip = str(ip_literal)
        else:
            if _is_internal_hostname(host) and not allow_private:
                exc = self._private_allowed_by_exception(host, None, None, priv_exceptions)
                if not exc:
                    raise SecurityPolicyError(
                        f"Internal outbound hostname '{host}' is blocked by private-range policy.",
                        code="private_range_blocked",
                        status=403,
                        details={"target": safe_url},
                    )
            # Fail closed on DNS lookup failure for outbound HTTP POST endpoints.
            try:
                infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
                seen: set[str] = set()
                for info in infos:
                    addr = str(info[4][0]).split("%", 1)[0]
                    if addr and addr not in seen:
                        seen.add(addr)
                        resolved_ips.append(addr)
            except OSError:
                resolved_ips = []
            if not resolved_ips:
                raise SecurityPolicyError(
                    f"Unable to resolve outbound endpoint hostname '{host}'.",
                    code="dns_resolution_failed",
                    status=403,
                    details={"target": safe_url},
                )
            for addr in resolved_ips:
                rip = _parse_ip(addr)
                if rip is not None and is_non_public_ip(rip) and not allow_private:
                    exc = self._private_allowed_by_exception(host, rip, None, priv_exceptions)
                    if not exc:
                        raise SecurityPolicyError(
                            f"Outbound hostname '{host}' resolves to blocked private/internal IP '{rip}'.",
                            code="private_range_blocked",
                            status=403,
                            details={"target": safe_url},
                        )
            pinned_ip = resolved_ips[0]

        if not allow_allowlist_bypass and allowlist_enabled:
            if not allowlist:
                raise SecurityPolicyError(
                    "Target Allowlist is enabled but empty; outbound endpoint blocked.",
                    code="allowlist_blocked",
                    status=403,
                    details={"target": safe_url},
                )
            if not any(_match_rule(url, "url", rule, resolved_ips) for rule in allowlist):
                raise SecurityPolicyError(
                    f"Outbound endpoint '{safe_url}' is not in your Target Allowlist.",
                    code="allowlist_blocked",
                    status=403,
                    details={"target": safe_url},
                )

        return {
            "url": url,
            "scheme": scheme,
            "host": host,
            "port": port,
            "path": path,
            "pinned_ip": pinned_ip,
            "resolved_ips": resolved_ips,
        }


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that dials a pre-validated pinned IP while keeping the original Host header."""

    def __init__(self, host: str, port: int, pinned_ip: str, timeout: float = 15.0) -> None:
        super().__init__(host, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip.strip("[]")

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, getattr(self, "source_address", None))
        try:
            raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        self.sock = raw_sock


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that dials a pre-validated pinned IP with full SNI and certificate verification."""

    def __init__(self, host: str, port: int, pinned_ip: str, timeout: float = 15.0) -> None:
        super().__init__(host, port=port, timeout=timeout, context=_get_default_ssl_context())
        self._pinned_ip = pinned_ip.strip("[]")

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, getattr(self, "source_address", None))
        try:
            raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        ssl_ctx: ssl.SSLContext = self._context  # type: ignore[attr-defined]
        try:
            self.sock = ssl_ctx.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            try:
                raw_sock.close()
            except OSError:
                pass
            raise


def _resolve_pinned_request(
    url: str,
    *,
    security: SecurityPolicyStore | None = None,
    allow_allowlist_bypass: bool = False,
    allow_loopback_direct: bool = False,
) -> tuple[str, str, int, str, str]:
    """Validate an outbound HTTP/HTTPS URL and return (scheme, host, port, path, pinned_ip)."""
    parsed = urllib.parse.urlparse(str(url or "").strip())
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if scheme not in ("http", "https") or not host:
        raise ValueError(f"Invalid outbound URL: {_redact_url_for_error(url)}")
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    if allow_loopback_direct:
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise SecurityPolicyError(
                "Loopback-only endpoint must target 127.0.0.1, localhost, or ::1.",
                code="private_range_blocked",
                status=403,
            )
        pinned_ip = "::1" if host == "::1" else "127.0.0.1"
    elif security is not None:
        ep = security.check_outbound_endpoint(url, allow_allowlist_bypass=allow_allowlist_bypass)
        scheme = ep["scheme"]
        host = ep["host"]
        port = ep["port"]
        path = ep["path"]
        pinned_ip = ep["pinned_ip"]
    else:
        # Fallback validation when SecurityPolicyStore is not passed (e.g., isolated unit tests).
        ip_lit = _parse_ip(host)
        if ip_lit is not None:
            if is_non_public_ip(ip_lit):
                raise SecurityPolicyError(
                    f"Outbound endpoint IP '{ip_lit}' is blocked by private-range policy.",
                    code="private_range_blocked",
                    status=403,
                )
            pinned_ip = str(ip_lit)
        else:
            if _is_internal_hostname(host):
                raise SecurityPolicyError(
                    f"Internal outbound hostname '{host}' is blocked by private-range policy.",
                    code="private_range_blocked",
                    status=403,
                )
            try:
                infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise SecurityPolicyError(
                    f"Unable to resolve outbound endpoint hostname '{host}'.",
                    code="dns_resolution_failed",
                    status=403,
                ) from exc
            ips = list(dict.fromkeys(str(info[4][0]).split("%", 1)[0] for info in infos if info[4][0]))
            if not ips:
                raise SecurityPolicyError(
                    f"Unable to resolve outbound endpoint hostname '{host}'.",
                    code="dns_resolution_failed",
                    status=403,
                )
            for addr in ips:
                rip = _parse_ip(addr)
                if rip is not None and is_non_public_ip(rip):
                    raise SecurityPolicyError(
                        f"Outbound hostname '{host}' resolves to blocked private/internal IP '{rip}'.",
                        code="private_range_blocked",
                        status=403,
                    )
            pinned_ip = ips[0]
    return scheme, host, port, path, pinned_ip


def _send_pinned_request(
    method: str,
    url: str,
    body: bytes | None = None,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
    security: SecurityPolicyStore | None = None,
    allow_allowlist_bypass: bool = False,
    allow_loopback_direct: bool = False,
) -> tuple[int, bytes]:
    scheme, host, port, path, pinned_ip = _resolve_pinned_request(
        url,
        security=security,
        allow_allowlist_bypass=allow_allowlist_bypass,
        allow_loopback_direct=allow_loopback_direct,
    )
    req_headers: dict[str, str] = {"Accept": "application/json"}
    if body is not None:
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)
    # Use literal bracketed IPv6 Host header when targeting an IPv6 literal.
    host_header = f"[{host}]" if ":" in host and not host.startswith("[") else host
    default_port = 443 if scheme == "https" else 80
    if port != default_port:
        host_header = f"{host_header}:{port}"
    req_headers.setdefault("Host", host_header)
    if body is not None:
        req_headers["Content-Length"] = str(len(body))

    conn_cls = _PinnedHTTPSConnection if scheme == "https" else _PinnedHTTPConnection
    conn = conn_cls(host, port=port, pinned_ip=pinned_ip, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        status = resp.status
        if 300 <= status < 400:
            resp.read(4096)
            raise RuntimeError(f"Blocked HTTP {status} redirect from outbound endpoint (redirects disabled).")
        data = resp.read(2_000_000)
        return status, data
    finally:
        try:
            conn.close()
        except Exception:
            pass


def safe_post_json(
    url: str,
    payload: dict[str, Any],
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
    security: SecurityPolicyStore | None = None,
    allow_allowlist_bypass: bool = False,
    allow_loopback_direct: bool = False,
) -> tuple[int, bytes]:
    """Send a JSON POST to a pinned IP directly (no system proxies, no redirects followed)."""
    body = json.dumps(payload).encode("utf-8")
    return _send_pinned_request(
        "POST",
        url,
        body=body,
        headers=headers,
        timeout=timeout,
        security=security,
        allow_allowlist_bypass=allow_allowlist_bypass,
        allow_loopback_direct=allow_loopback_direct,
    )


def safe_get_json(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
    security: SecurityPolicyStore | None = None,
    allow_allowlist_bypass: bool = False,
    allow_loopback_direct: bool = False,
) -> tuple[int, bytes]:
    """Send a JSON GET to a pinned IP directly (no system proxies, no redirects followed)."""
    return _send_pinned_request(
        "GET",
        url,
        body=None,
        headers=headers,
        timeout=timeout,
        security=security,
        allow_allowlist_bypass=allow_allowlist_bypass,
        allow_loopback_direct=allow_loopback_direct,
    )
