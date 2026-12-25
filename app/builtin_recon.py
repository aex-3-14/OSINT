"""Built-in pure-stdlib keyless RDAP, DNS-over-HTTPS, WHOIS, and TLS inspector."""

from __future__ import annotations

from collections.abc import Callable
import http.client
import ipaddress
import json
import logging
import re
import socket
import ssl
import urllib.error
import urllib.parse
from typing import Any

from .security import _PinnedHTTPSConnection, _resolve_pinned_request

logger = logging.getLogger(__name__)

USER_AGENT = "OSINT/1.0 (+https://about.rdap.org/)"
DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
DNS_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA")
_MAX_HTTP_BYTES = 2_000_000
_MAX_REDIRECTS = 5


def _resolve_pinned_ip(host: str, port: int, *, security: Any = None) -> str:
    fmt_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    _, _, _, _, pinned_ip = _resolve_pinned_request(
        f"https://{fmt_host}:{port}/",
        security=security,
        allow_allowlist_bypass=True,
        allow_loopback_direct=False,
    )
    return pinned_ip


def _http_json(url: str, headers: dict[str, str] | None = None, timeout: int = 12) -> dict:
    current = url
    req_headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    for _ in range(_MAX_REDIRECTS + 1):
        # Enforce HTTPS + public-only IP pinning on every hop so redirects cannot reach private/loopback IPs even in Lab Mode.
        scheme, host, port, path, pinned_ip = _resolve_pinned_request(
            current,
            security=None,
            allow_allowlist_bypass=True,
            allow_loopback_direct=False,
        )
        if scheme != "https":
            raise RuntimeError(f"Blocked non-HTTPS URL in built-in lookup: {scheme}://{host}")
        hdrs = dict(req_headers)
        host_header = f"[{host}]" if ":" in host and not host.startswith("[") else host
        if port != 443:
            host_header = f"{host_header}:{port}"
        hdrs["Host"] = host_header
        conn = _PinnedHTTPSConnection(host, port=port, pinned_ip=pinned_ip, timeout=float(timeout))
        try:
            conn.request("GET", path, headers=hdrs)
            resp = conn.getresponse()
            status = resp.status
            if status in (301, 302, 303, 307, 308):
                loc = resp.getheader("Location") or ""
                resp.read(4096)
                if not loc:
                    raise RuntimeError(f"HTTP {status} redirect missing Location header.")
                current = urllib.parse.urljoin(current, loc)
                continue
            raw = resp.read(_MAX_HTTP_BYTES + 1)
            if len(raw) > _MAX_HTTP_BYTES:
                raise RuntimeError("Response exceeded 2 MB safety limit.")
            if status >= 400:
                raise urllib.error.HTTPError(current, status, resp.reason or f"HTTP {status}", resp.headers, None)
            return json.loads(raw.decode("utf-8", errors="replace"))
        finally:
            try:
                conn.close()
            except Exception:
                pass
    raise RuntimeError("Too many redirects from remote endpoint.")


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _run_rdap(target: str, emit: Callable[[str], None]) -> None:
    emit("=== RDAP Registration Data (rdap.org) ===")
    kind = "ip" if _is_ip(target) else "domain"
    url = f"https://rdap.org/{kind}/{urllib.parse.quote(target)}"
    try:
        data = _http_json(url, headers={"Accept": "application/rdap+json, application/json"})
    except urllib.error.HTTPError as exc:
        emit(f"[warn] RDAP HTTP {exc.code}: {exc.reason}")
        return
    except Exception as exc:
        emit(f"[error] RDAP request failed: {exc}")
        return

    for key in ("ldhName", "handle", "name", "type", "country", "startAddress", "endAddress", "ipVersion"):
        if key in data and data[key]:
            emit(f"{key}: {data[key]}")
    if data.get("status"):
        emit(f"status: {', '.join(str(s) for s in data['status'])}")
    for ev in data.get("events", []):
        emit(f"event[{ev.get('eventAction', 'unknown')}]: {ev.get('eventDate', '')}")
    for ns in data.get("nameservers", []):
        name = ns.get("ldhName")
        if name:
            emit(f"nameserver: {name}")
    for ent in data.get("entities", []):
        roles = ",".join(ent.get("roles", []))
        handle = ent.get("handle", "")
        fn = ""
        vcard = ent.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) == 2:
            for item in vcard[1]:
                if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                    fn = str(item[3])
                    break
        summary = " | ".join(part for part in (roles, fn, handle) if part)
        if summary:
            emit(f"entity: {summary}")
    emit("")


def _run_dns(target: str, emit: Callable[[str], None]) -> None:
    emit("=== DNS Records (System + Cloudflare/Google DoH) ===")
    if _is_ip(target):
        try:
            host, aliases, _ = socket.gethostbyaddr(target)
            emit(f"PTR (system): {host}" + (f" (aliases: {', '.join(aliases)})" if aliases else ""))
        except Exception as exc:
            emit(f"PTR (system): no reverse record ({exc})")
        emit("")
        return

    for rtype in DNS_TYPES:
        answers = []
        for endpoint in (
            f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(target)}&type={rtype}",
            f"https://dns.google/resolve?name={urllib.parse.quote(target)}&type={rtype}",
        ):
            try:
                data = _http_json(endpoint, headers={"Accept": "application/dns-json"}, timeout=8)
                for ans in data.get("Answer", []):
                    val = ans.get("data")
                    ttl = ans.get("TTL")
                    if val is not None:
                        answers.append(f"{val} (TTL {ttl})")
                break
            except (OSError, ValueError, RuntimeError, urllib.error.URLError, http.client.HTTPException) as exc:
                logger.debug("DoH endpoint failed (%s): %s", endpoint, exc)
                continue
        if answers:
            for item in answers:
                emit(f"{rtype:5s} -> {item}")
    emit("")


def _run_tls(target: str, port: int, emit: Callable[[str], None], *, security: Any = None) -> None:
    emit(f"=== TLS Certificate ({target}:{port}) ===")
    ctx = ssl.create_default_context()
    try:
        pinned_ip = _resolve_pinned_ip(target, port, security=security)
        with socket.create_connection((pinned_ip, port), timeout=10) as raw_sock:
            sni = None if _is_ip(target) else target
            with ctx.wrap_socket(raw_sock, server_hostname=sni) as tls_sock:
                cert = tls_sock.getpeercert()
                emit(f"protocol: {tls_sock.version()}")
                cipher = tls_sock.cipher()
                if cipher:
                    emit(f"cipher: {cipher[0]} ({cipher[2]} bits)")
                if cert:
                    subject_rdns: Any = cert.get("subject", ())
                    issuer_rdns: Any = cert.get("issuer", ())
                    san_entries: Any = cert.get("subjectAltName", ())
                    subject = ", ".join(f"{k}={v}" for rdn in subject_rdns for k, v in rdn)
                    issuer = ", ".join(f"{k}={v}" for rdn in issuer_rdns for k, v in rdn)
                    emit(f"subject: {subject}")
                    emit(f"issuer: {issuer}")
                    emit(f"notBefore: {cert.get('notBefore', '')}")
                    emit(f"notAfter: {cert.get('notAfter', '')}")
                    sans = [f"{k}:{v}" for k, v in san_entries]
                    if sans:
                        emit(f"SAN ({len(sans)}): {', '.join(sans[:40])}")
                        if len(sans) > 40:
                            emit(f"... and {len(sans) - 40} more SAN entries")
    except Exception as exc:
        emit(f"[warn] TLS handshake failed: {exc}")
    emit("")


def _whois_query(server: str, query: str, timeout: int = 10) -> str:
    clean_server = server.strip().lower().rstrip(".")
    if not clean_server or not DOMAIN_RE.match(clean_server):
        raise ValueError(f"Blocked invalid WHOIS server: {server}")
    if any(ch in query for ch in ("\r", "\n", "\x00")):
        raise ValueError("Invalid characters in WHOIS query.")
    # Always pass security=None so WHOIS referrals can never hit private/loopback IPs even in Lab Mode.
    pinned_ip = _resolve_pinned_ip(clean_server, 43, security=None)
    with socket.create_connection((pinned_ip, 43), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall((query + "\r\n").encode("utf-8"))
        chunks = []
        total = 0
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
            total += len(data)
            if total > 128_000:
                break
    return b"".join(chunks).decode("utf-8", errors="replace")


def _run_whois(target: str, emit: Callable[[str], None]) -> None:
    emit("=== WHOIS (IANA referral, port 43) ===")
    try:
        initial = _whois_query("whois.iana.org", target)
        refer_server = ""
        for line in initial.splitlines():
            low = line.lower()
            if low.startswith("refer:") or low.startswith("whois:"):
                cand = line.split(":", 1)[1].strip().lower().rstrip(".")
                if cand and cand != "whois.iana.org" and not _is_ip(cand) and DOMAIN_RE.match(cand):
                    refer_server = cand
                    break
        if refer_server:
            emit(f"[info] Referred to {refer_server}")
            body = _whois_query(refer_server, target)
        else:
            body = initial
        lines = [ln for ln in body.splitlines() if ln.strip() and not ln.strip().startswith("%")]
        for ln in lines[:120]:
            emit(ln)
        if len(lines) > 120:
            emit(f"... truncated ({len(lines) - 120} additional lines)")
    except Exception as exc:
        emit(f"[warn] WHOIS query failed: {exc}")
    emit("")


def run_builtin_lookup(params: dict, emit: Callable[[str], None], *, security: Any = None) -> int:
    target = str(params.get("target") or "").strip().lower().rstrip(".")
    if not target:
        emit("[error] Target domain or IP is required.")
        return 1
    if not _is_ip(target) and not DOMAIN_RE.match(target):
        emit(f"[error] Invalid domain or IP: {target}")
        return 1
    mode = str(params.get("mode") or "all").strip().lower()
    try:
        port = max(1, min(65535, int(params.get("port") or 443)))
    except (TypeError, ValueError):
        port = 443

    try:
        _resolve_pinned_ip(target, port, security=security)
    except Exception as exc:
        emit(f"[error] Target blocked by security policy: {exc}")
        return 1

    emit(f"Target: {target} | Mode: {mode}")
    emit("")
    if mode in ("all", "rdap"):
        _run_rdap(target, emit)
    if mode in ("all", "dns"):
        _run_dns(target, emit)
    if mode in ("all", "tls"):
        _run_tls(target, port, emit, security=security)
    if mode in ("all", "whois"):
        _run_whois(target, emit)
    emit("Done.")
    return 0
