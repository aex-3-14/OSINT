"""Automatic cross-platform downloader, installer, updater, and isolated-venv manager for OSINT.

All third-party tools are fetched at runtime from official upstream sources:
- GitHub Releases archives (OS/arch-aware, with HTML redirect fallback if API is rate-limited
  and optional `go install` fallback)
- Official ExifTool package from exiftool.org / SourceForge (ZIP on Windows, Perl tar.gz on Linux/macOS)
- PyPI packages inside isolated per-tool virtual environments
- Official Git repositories cloned with --depth 1 into isolated per-tool virtual environments
"""

from __future__ import annotations

import concurrent.futures
import errno
import hashlib
import hmac
import html as html_mod
import http.client
import logging
import lzma
import os
import platform
import queue
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import zipfile
import zlib
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

from .platform_utils import (
    IS_WINDOWS,
    SYSTEM,
    build_sanitized_env,
    chmod_executable,
    exe_filename,
    find_best_python,
    is_android,
    is_incompatible_linux_elf,
    is_termux,
    is_within,
    load_json_safe,
    normalized_arch,
    popen_kwargs,
    release_asset_patterns,
    remove_tree_robust,
    run_hidden_kwargs,
    terminate_process_tree,
    venv_bin,
    write_private_json,
)
from .registry import TOOLS, ToolSpec, get_tool, pinned_version_label, resolve_tool_pin
from .security import (
    _PinnedHTTPSConnection,
    _is_internal_hostname,
    _parse_ip,
    _redact_url_for_error,
    is_non_public_ip,
)

logger = logging.getLogger(__name__)
USER_AGENT = "OSINT/1.0 (+https://github.com/)"
MAX_ARCHIVE_MEMBERS = 10_000
MAX_ARCHIVE_BYTES = 500 * 1024 * 1024  # 500 MB safety ceiling
MAX_ARCHIVE_RATIO = 100
MAX_ZIP_RATIO_MIN_BYTES = 1 * 1024 * 1024  # Check zip ratio for entries >= 1 MB
MAX_TAR_RATIO_MIN_BYTES = 10 * 1024 * 1024  # Check tar ratio when total >= 10 MB
MAX_HTTP_GET_BYTES = 10 * 1024 * 1024  # 10 MB ceiling for metadata API/HTML fetches
MAX_REDIRECTS = 10
GITHUB_DOWNLOAD_HOSTS: tuple[str, ...] = ("api.github.com", "github.com", "*.githubusercontent.com")
EXIFTOOL_DOWNLOAD_HOSTS: tuple[str, ...] = (
    "exiftool.org",
    "www.exiftool.org",
    "sourceforge.net",
    "downloads.sourceforge.net",
    "*.dl.sourceforge.net",
)
GEONAMES_DOWNLOAD_HOSTS: tuple[str, ...] = ("download.geonames.org",)
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_SKIP_ASSET_TOKENS = ("sha256", "sha512", "checksum", ".sig", ".asc", ".md5", ".pem", ".sbom")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_CHECKSUM_ASSET_NAMES = ("checksums.txt", "sha256sums.txt", "sha256sums", "checksums.sha256", "sha256.txt")
_CHECKSUM_SKIP_SUFFIXES = (".sig", ".asc", ".pem")
_CONTENT_RANGE_PROBE_RE = re.compile(r"^bytes\s+0-0/(\d+)$", re.I)
_PIN_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+\-]{0,127}$")
_GIT_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
_GIT_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/\-]{0,127}$")
_MACHO_MAGICS = (
    b"\xcf\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xca\xfe\xba\xbe",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xce",
)


class _DownloadIntegrityError(OSError):
    """Retryable integrity failure detected before committing a downloaded file."""
_WRONG_ARCH_RES = {
    "amd64": re.compile(r"(?:^|[_.\-])(?:arm64|aarch64|armv[67l]?|winarm64|linuxarm64|386|i[36]86|win32)(?:$|[_.\-])", re.I),
    "arm64": re.compile(r"(?:^|[_.\-])(?:amd64|x86_64|x64|win64|linux64|386|i[36]86|win32)(?:$|[_.\-])", re.I),
    "386": re.compile(r"(?:^|[_.\-])(?:amd64|x86_64|x64|arm64|aarch64|win64|linux64|winarm64|linuxarm64)(?:$|[_.\-])", re.I),
}


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _validate_pin_version(ver: str) -> str:
    s = str(ver or "").strip()
    if not s or not _PIN_VERSION_RE.match(s) or ".." in s:
        raise RuntimeError(f"Invalid pinned package version: {ver!r}")
    return s


def _validate_git_ref(ref: str) -> str:
    s = str(ref or "").strip()
    if not s or not _GIT_REF_RE.match(s) or ".." in s or "@{" in s or s.endswith(".lock") or s.endswith("/"):
        raise RuntimeError(f"Invalid pinned Git ref: {ref!r}")
    return s


def _validate_git_commit(commit: str) -> str:
    s = str(commit or "").strip().lower()
    if not _GIT_COMMIT_RE.match(s):
        raise RuntimeError(f"Invalid pinned Git commit SHA: {commit!r}")
    return s


def _python_minor_version(py_exe: str | Path) -> tuple[int, int]:
    """Return (major, minor) for a Python interpreter without spawning when matching sys.executable."""
    try:
        if Path(py_exe).resolve() == Path(sys.executable).resolve():
            return (sys.version_info.major, sys.version_info.minor)
    except OSError:
        pass
    try:
        proc = subprocess.run(
            [str(py_exe), "-c", "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}')"],
            capture_output=True,
            text=True,
            timeout=5,
            env=build_sanitized_env(allow_network=False),
            **run_hidden_kwargs(),
        )
        if proc.returncode == 0:
            parts = proc.stdout.strip().split(".")
            if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
                return (int(parts[0]), int(parts[1]))
    except (OSError, subprocess.SubprocessError):
        pass
    return (sys.version_info.major, sys.version_info.minor)


def _friendly_net_error(exc: Exception, url: str = "") -> str:
    if isinstance(exc, urllib.error.HTTPError):
        if exc.code == 403 and "rate" in str(exc.reason).lower():
            return "GitHub API rate limit exceeded (403). Add a GITHUB_TOKEN in Settings → API Keys or retry later."
        if exc.code == 429:
            return f"Rate limited (HTTP 429) by {urllib.parse.urlparse(url).hostname or 'upstream'}. Retry shortly."
        return f"HTTP {exc.code}: {exc.reason}"
    if isinstance(exc, OSError) and exc.errno == errno.ENOSPC:
        return "Insufficient disk space while downloading or extracting."
    if isinstance(exc, TimeoutError):
        return "Connection timed out. Check network stability and retry."
    return str(exc)


def _validate_archive_member_path(name: str, dest_root: Path) -> Path:
    if not name or "\x00" in name:
        raise RuntimeError("Invalid empty or NUL path inside archive.")
    norm = name.replace("\\", "/")
    if os.path.isabs(name) or norm.startswith("/") or _WIN_DRIVE_RE.match(norm):
        raise RuntimeError(f"Absolute path blocked inside archive: {name}")
    parts = [p for p in norm.split("/") if p not in ("", ".")]
    if ".." in parts:
        raise RuntimeError(f"Path traversal blocked inside archive: {name}")
    if not parts:
        return dest_root
    member_path = (dest_root / Path(*parts)).resolve()
    if not is_within(member_path, dest_root):
        raise RuntimeError(f"Unsafe path detected inside archive: {name}")
    return member_path


def _commit_staged_dir(stage_root: Path, dest_root: Path) -> None:
    dest_root.mkdir(parents=True, exist_ok=True)
    for item in list(stage_root.iterdir()):
        target = dest_root / item.name
        if target.exists() or target.is_symlink():
            if target.is_dir() and not target.is_symlink():
                remove_tree_robust(target)
            else:
                target.unlink(missing_ok=True)
        shutil.move(str(item), str(target))


def _safe_extract_zip(
    zip_path: Path,
    dest_dir: Path,
    *,
    max_bytes: int | None = None,
    only_basenames: set[str] | None = None,
) -> None:
    """Extract a ZIP archive safely with atomic staging, zip-slip, symlink, and zip-bomb protection."""
    limit = MAX_ARCHIVE_BYTES if max_bytes is None else max_bytes
    want_names = {n.lower() for n in only_basenames} if only_basenames else None
    dest_root = dest_dir.resolve()
    dest_root.parent.mkdir(parents=True, exist_ok=True)
    stage_root = Path(tempfile.mkdtemp(dir=str(dest_root.parent), prefix=f".extract_{dest_root.name}_")).resolve()
    total_size = 0
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ARCHIVE_MEMBERS:
                raise RuntimeError(f"Archive contains too many entries ({len(infos)}).")
            validated: list[tuple[zipfile.ZipInfo, Path, int]] = []
            declared_total = 0
            for member in infos:
                member_path = _validate_archive_member_path(member.filename, stage_root)
                unix_mode = (member.external_attr >> 16) & 0o170000
                if unix_mode != 0 and unix_mode not in (0o100000, 0o040000):
                    raise RuntimeError(f"Refusing unsafe entry inside archive: {member.filename}")
                if member.compress_size == 0 and member.file_size > 0:
                    raise RuntimeError(f"Suspicious compression metadata inside archive: {member.filename}")
                if (
                    member.compress_size > 0
                    and member.file_size >= MAX_ZIP_RATIO_MIN_BYTES
                    and (member.file_size / member.compress_size) > MAX_ARCHIVE_RATIO
                ):
                    raise RuntimeError(f"Archive entry exceeds {MAX_ARCHIVE_RATIO}:1 compression ratio: {member.filename}")
                is_dir = member_path == stage_root or member.is_dir() or member.filename.endswith(("/", "\\"))
                if want_names is not None and (is_dir or member_path.name.lower() not in want_names):
                    continue
                declared_total += max(0, member.file_size)
                if declared_total > limit:
                    raise RuntimeError(f"Archive exceeds {limit // (1024 * 1024)} MB extracted size limit.")
                validated.append((member, member_path, (member.external_attr >> 16) & 0o755))

            for member, member_path, perm_bits in validated:
                if member_path == stage_root or member.is_dir() or member.filename.endswith(("/", "\\")):
                    member_path.mkdir(parents=True, exist_ok=True)
                    continue
                member_path.parent.mkdir(parents=True, exist_ok=True)
                written = 0
                with zf.open(member, "r") as src, open(member_path, "wb") as out:
                    while True:
                        chunk = src.read(262_144)
                        if not chunk:
                            break
                        written += len(chunk)
                        total_size += len(chunk)
                        if total_size > limit:
                            raise RuntimeError(f"Archive exceeds {limit // (1024 * 1024)} MB extracted size limit.")
                        if (
                            member.compress_size > 0
                            and written >= MAX_ZIP_RATIO_MIN_BYTES
                            and (written / member.compress_size) > MAX_ARCHIVE_RATIO
                        ):
                            raise RuntimeError(f"Archive entry exceeds {MAX_ARCHIVE_RATIO}:1 compression ratio: {member.filename}")
                        out.write(chunk)
                if not IS_WINDOWS and perm_bits:
                    try:
                        member_path.chmod(perm_bits | 0o600)
                    except OSError:
                        pass
        _commit_staged_dir(stage_root, dest_root)
    finally:
        remove_tree_robust(stage_root)


def _safe_extract_archive(
    archive_path: Path,
    dest_dir: Path,
    *,
    max_bytes: int | None = None,
    only_basenames: set[str] | None = None,
) -> None:
    """Extract a .zip, .tar.gz, .tgz, or .tar.xz archive safely with atomic staging on Windows and POSIX."""
    name = archive_path.name.lower()
    if not name.endswith((".tar.gz", ".tgz", ".tar.xz", ".txz")):
        _safe_extract_zip(archive_path, dest_dir, max_bytes=max_bytes, only_basenames=only_basenames)
        return

    limit = MAX_ARCHIVE_BYTES if max_bytes is None else max_bytes
    want_names = {n.lower() for n in only_basenames} if only_basenames else None
    dest_root = dest_dir.resolve()
    dest_root.parent.mkdir(parents=True, exist_ok=True)
    stage_root = Path(tempfile.mkdtemp(dir=str(dest_root.parent), prefix=f".extract_{dest_root.name}_")).resolve()
    compressed_size = archive_path.stat().st_size if archive_path.exists() else 0
    total_size = 0
    tar_mode: Literal["r:xz", "r:gz"] = "r:xz" if name.endswith((".tar.xz", ".txz")) else "r:gz"
    try:
        with tarfile.open(archive_path, tar_mode) as tf:
            members = tf.getmembers()
            if len(members) > MAX_ARCHIVE_MEMBERS:
                raise RuntimeError(f"Archive contains too many entries ({len(members)}).")
            validated: list[tuple[tarfile.TarInfo, Path]] = []
            declared_total = 0
            for member in members:
                if member.issym() or member.islnk() or member.isdev() or member.isfifo() or not (member.isdir() or member.isfile()):
                    raise RuntimeError(f"Refusing unsafe entry inside archive: {member.name}")
                member_path = _validate_archive_member_path(member.name, stage_root)
                if want_names is not None and (member_path == stage_root or member.isdir() or member_path.name.lower() not in want_names):
                    continue
                declared_total += max(0, member.size)
                if declared_total > limit:
                    raise RuntimeError(f"Archive exceeds {limit // (1024 * 1024)} MB extracted size limit.")
                validated.append((member, member_path))

            for member, member_path in validated:
                if member_path == stage_root or member.isdir():
                    member_path.mkdir(parents=True, exist_ok=True)
                    continue
                member_path.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(member)
                if src is None:
                    raise RuntimeError(f"Could not read regular file inside archive: {member.name}")
                with src, open(member_path, "wb") as out:
                    while True:
                        chunk = src.read(262_144)
                        if not chunk:
                            break
                        total_size += len(chunk)
                        if total_size > limit:
                            raise RuntimeError(f"Archive exceeds {limit // (1024 * 1024)} MB extracted size limit.")
                        if (
                            compressed_size > 0
                            and total_size >= MAX_TAR_RATIO_MIN_BYTES
                            and (total_size / compressed_size) > MAX_ARCHIVE_RATIO
                        ):
                            raise RuntimeError(f"Archive exceeds {MAX_ARCHIVE_RATIO}:1 compression ratio ceiling.")
                        out.write(chunk)
                if not IS_WINDOWS:
                    try:
                        member_path.chmod((member.mode & 0o755) | 0o600)
                    except OSError:
                        pass
        _commit_staged_dir(stage_root, dest_root)
    finally:
        remove_tree_robust(stage_root)


def _host_matches_allowlist(host: str, allowed_hosts: tuple[str, ...]) -> bool:
    h = host.strip().lower().rstrip(".")
    if not h:
        return False
    for pat in allowed_hosts:
        p = pat.strip().lower().rstrip(".")
        if not p:
            continue
        if p.startswith("*."):
            suffix = p[2:]
            if suffix and h.endswith("." + suffix) and len(h) > len(suffix) + 1:
                return True
        elif h == p:
            return True
    return False


def _validate_git_repo_url(repo_url: str) -> str:
    clean = str(repo_url or "").strip()
    parsed = urllib.parse.urlparse(clean)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if scheme != "https" or host != "github.com":
        raise RuntimeError(f"Blocked untrusted Git repository URL: {_redact_url_for_error(clean)}")
    if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise RuntimeError(f"Git repository URL must not include credentials, query, or fragment: {_redact_url_for_error(clean)}")
    if not re.match(r"^/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+(?:\.git)?\Z", parsed.path):
        raise RuntimeError(f"Invalid GitHub repository path: {_redact_url_for_error(clean)}")
    segs = [s for s in parsed.path.split("/") if s]
    if len(segs) != 2 or any(s in (".", "..") for s in segs):
        raise RuntimeError(f"Invalid GitHub repository path: {_redact_url_for_error(clean)}")
    return clean


def _lookup_pinned_sha256(spec: dict[str, Any], asset_name: str) -> str:
    pins = spec.get("pinned_sha256")
    if not isinstance(pins, dict):
        return ""
    keys = (asset_name, asset_name.lower(), f"{SYSTEM}_{normalized_arch()}")
    for k in keys:
        if k in pins:
            parsed = _parse_sha256_digest(pins[k])
            if parsed:
                return parsed
    return ""


def _validate_and_pin_https_url(url: str, *, allowed_hosts: tuple[str, ...] | None = None) -> tuple[str, int, str, str]:
    parsed = urllib.parse.urlparse(str(url or "").strip())
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if scheme != "https" or not host:
        raise RuntimeError(f"Blocked non-HTTPS or invalid URL: {_redact_url_for_error(url)}")
    if allowed_hosts is not None and not _host_matches_allowlist(host, allowed_hosts):
        raise RuntimeError(f"Blocked untrusted download host '{host}' for {_redact_url_for_error(url)}")
    port = parsed.port or 443
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    ip_lit = _parse_ip(host)
    if ip_lit is not None:
        if is_non_public_ip(ip_lit):
            raise RuntimeError(f"Blocked non-public download IP: {ip_lit}")
        return host, port, path, str(ip_lit)
    if _is_internal_hostname(host):
        raise RuntimeError(f"Blocked internal download hostname: {host}")
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise urllib.error.URLError(f"DNS lookup failed for {host}: {exc}") from exc
    resolved_ips = list(dict.fromkeys(str(info[4][0]).split("%", 1)[0] for info in infos if info[4][0]))
    if not resolved_ips:
        raise urllib.error.URLError(f"DNS lookup returned no addresses for {host}")
    for addr in resolved_ips:
        rip = _parse_ip(addr)
        if rip is not None and is_non_public_ip(rip):
            raise RuntimeError(f"Blocked download hostname '{host}' resolving to non-public IP '{rip}'.")
    return host, port, path, resolved_ips[0]


def _open_pinned_https(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    timeout: int = 30,
    max_redirects: int = MAX_REDIRECTS,
    allowed_hosts: tuple[str, ...] | None = None,
) -> tuple[str, _PinnedHTTPSConnection, http.client.HTTPResponse]:
    cur_url = str(url or "").strip()
    cur_method = method.upper()
    req_headers = {"User-Agent": USER_AGENT, "Connection": "close"}
    if headers:
        req_headers.update(headers)
    orig_parsed = urllib.parse.urlparse(cur_url)
    orig_origin = ((orig_parsed.hostname or "").strip().lower().rstrip("."), orig_parsed.port or 443)

    for _ in range(max_redirects + 1):
        host, port, path, pinned_ip = _validate_and_pin_https_url(cur_url, allowed_hosts=allowed_hosts)
        if (host, port) != orig_origin:
            for hk in [k for k in req_headers if k.lower() == "authorization"]:
                req_headers.pop(hk, None)
        host_header = f"[{host}]" if ":" in host else host
        if port != 443:
            host_header = f"{host_header}:{port}"
        send_headers = {**req_headers, "Host": host_header}
        conn = _PinnedHTTPSConnection(host, port=port, pinned_ip=pinned_ip, timeout=timeout)
        try:
            conn.request(cur_method, path, headers=send_headers)
            resp = conn.getresponse()
        except Exception:
            conn.close()
            raise
        if resp.status in (301, 302, 303, 307, 308):
            location = resp.getheader("Location")
            try:
                resp.read(4096)
            except Exception:
                pass
            conn.close()
            if not location:
                raise urllib.error.HTTPError(cur_url, resp.status, "Redirect missing Location header", resp.headers, None)
            cur_url = urllib.parse.urljoin(cur_url, location.strip())
            if resp.status == 303:
                cur_method = "GET"
            continue
        if resp.status >= 400:
            status, reason, resp_hdrs = resp.status, resp.reason, resp.headers
            conn.close()
            raise urllib.error.HTTPError(cur_url, status, reason, resp_hdrs, None)
        return cur_url, conn, resp
    raise RuntimeError(f"Too many redirects while fetching {_redact_url_for_error(url)}")


def _parse_sha256_digest(raw: Any) -> str:
    s = str(raw or "").strip().lower()
    if s.startswith("sha256:"):
        s = s[len("sha256:") :].strip()
    return s if _SHA256_HEX_RE.match(s) else ""


def _find_checksum_asset(assets: list[dict[str, Any]], asset_name: str) -> tuple[dict[str, Any] | None, bool]:
    target_low = str(asset_name or "").strip().lower()
    if not target_low:
        return None, False
    exact_candidates = (f"{target_low}.sha256", f"{target_low}.sha256sum")
    for asset in assets:
        name_low = str(asset.get("name") or "").strip().lower()
        if name_low in exact_candidates:
            return asset, True
    for asset in assets:
        name_low = str(asset.get("name") or "").strip().lower()
        if not name_low or name_low.endswith(_CHECKSUM_SKIP_SUFFIXES):
            continue
        if name_low in _CHECKSUM_ASSET_NAMES or name_low.endswith(("_checksums.txt", "-checksums.txt", "checksums.txt", "sha256sums.txt", "sha256sums")):
            return asset, False
    return None, False


def _extract_sha256_from_checksums(text: str, filename: str, *, single_file: bool = False) -> str:
    want = Path(str(filename or "").replace("\\", "/")).name.lower()
    if not want or not text:
        return ""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    for ln in lines:
        m_gnu = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", ln)
        if m_gnu:
            cand_name = Path(m_gnu.group(2).strip().replace("\\", "/")).name.lower()
            if cand_name == want:
                return m_gnu.group(1).lower()
            continue
        m_bsd = re.match(r"^SHA256\s*\(([^)]+)\)\s*=\s*([0-9a-fA-F]{64})$", ln, re.I)
        if m_bsd:
            cand_name = Path(m_bsd.group(1).strip().replace("\\", "/")).name.lower()
            if cand_name == want:
                return m_bsd.group(2).lower()
    if single_file and len(lines) == 1:
        tok = lines[0].split()[0]
        parsed = _parse_sha256_digest(tok)
        if parsed:
            return parsed
    return ""


def _verify_archive_structure(archive_path: Path) -> None:
    if not archive_path.is_file():
        raise ValueError("Downloaded archive file is missing.")
    size = archive_path.stat().st_size
    if size <= 0:
        raise ValueError("Downloaded archive is empty (0 bytes).")
    with open(archive_path, "rb") as fh:
        head = fh.read(512)
    stripped = head.lstrip().lower()
    if stripped.startswith((b"<!doctype", b"<html", b"<?xml")):
        raise ValueError("Downloaded an HTML/XML page instead of an archive.")
    low_name = archive_path.name.lower().removesuffix(".part")
    if low_name.endswith((".tar.gz", ".tgz")):
        if not head.startswith(b"\x1f\x8b"):
            raise ValueError("Downloaded file is missing a valid gzip header.")
        with tarfile.open(archive_path, "r:gz") as tf:
            if tf.next() is None:
                raise ValueError("Downloaded tar.gz archive is empty.")
        return
    if low_name.endswith((".tar.xz", ".txz")):
        if not head.startswith(b"\xfd7zXZ\x00"):
            raise ValueError("Downloaded file is missing a valid xz header.")
        with tarfile.open(archive_path, "r:xz") as tf:
            if tf.next() is None:
                raise ValueError("Downloaded tar.xz archive is empty.")
        return
    if not zipfile.is_zipfile(archive_path):
        raise ValueError("Downloaded file is not a valid ZIP archive.")
    with zipfile.ZipFile(archive_path, "r") as zf:
        if not zf.infolist():
            raise ValueError("Downloaded ZIP archive is empty.")


def _sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(262_144)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def _verify_executable_file(exe_path: Path) -> str:
    if not exe_path.is_file():
        raise RuntimeError(f"Executable missing on disk: {exe_path.name}")
    size = exe_path.stat().st_size
    if size <= 0:
        raise RuntimeError(f"Executable is empty (0 bytes): {exe_path.name}")
    with open(exe_path, "rb") as fh:
        magic = fh.read(4)
    if IS_WINDOWS and exe_path.suffix.lower() == ".exe":
        if size < 1024 or not magic.startswith(b"MZ"):
            raise RuntimeError(f"Executable failed Windows PE header check: {exe_path.name}")
    elif not IS_WINDOWS:
        if not os.access(exe_path, os.X_OK):
            raise RuntimeError(f"Executable is not marked executable: {exe_path.name}")
        if not (magic.startswith(b"\x7fELF") or magic in _MACHO_MAGICS or magic.startswith(b"#!")):
            raise RuntimeError(f"Executable failed binary header check: {exe_path.name}")
        if is_android() or is_termux():
            bad_interp = is_incompatible_linux_elf(exe_path)
            if bad_interp:
                raise RuntimeError(
                    f"Binary {exe_path.name} requires dynamic linker '{bad_interp}', which is unavailable on Android/Termux."
                )
    return _sha256_file(exe_path)


def _venv_site_packages_dirs(venv_py: Path) -> list[Path]:
    venv_root = venv_py.parent.parent
    sp_dirs: list[Path] = []
    if IS_WINDOWS:
        cand = venv_root / "Lib" / "site-packages"
        if cand.is_dir():
            sp_dirs.append(cand)
    else:
        lib_dir = venv_root / "lib"
        if lib_dir.is_dir():
            sp_dirs.extend(p for p in lib_dir.glob("python*/site-packages") if p.is_dir())
    return sp_dirs


def _normalize_dist_name(name: str) -> str:
    return re.sub(r"[-_.]+", "_", str(name or "").strip().lower())


def _venv_package_version_fast(venv_py: Path, package: str) -> str:
    want = _normalize_dist_name(package)
    if not want:
        return ""
    for sp in _venv_site_packages_dirs(venv_py):
        for entry in sp.glob("*.dist-info"):
            stem = entry.name[: -len(".dist-info")]
            if "-" not in stem:
                continue
            dist_name, dist_ver = stem.rsplit("-", 1)
            if _normalize_dist_name(dist_name) != want:
                continue
            meta = entry / "METADATA"
            if meta.is_file():
                try:
                    with open(meta, encoding="utf-8", errors="replace") as fh:
                        for _ in range(40):
                            line = fh.readline()
                            if not line:
                                break
                            if line.lower().startswith("version:"):
                                return line.split(":", 1)[1].strip()
                except OSError:
                    pass
            return dist_ver
    return ""


def _venv_pip_version_tuple(venv_py: Path) -> tuple[int, ...] | None:
    ver = _venv_package_version_fast(venv_py, "pip")
    if not ver:
        return None
    parts: list[int] = []
    for tok in ver.split(".")[:3]:
        m = re.match(r"^(\d+)", tok)
        if not m:
            break
        parts.append(int(m.group(1)))
    return tuple(parts) if parts else None


def _venv_has_module_fast(venv_py: Path, module_name: str) -> bool:
    mod = str(module_name or "").strip()
    if not mod or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", mod):
        return False
    for sp in _venv_site_packages_dirs(venv_py):
        mod_dir = sp / mod
        if mod_dir.is_dir() and ((mod_dir / "__init__.py").exists() or any(mod_dir.iterdir())):
            return True
        if (sp / f"{mod}.py").is_file():
            return True
        if any(sp.glob(f"{mod}.*.pyd")) or any(sp.glob(f"{mod}.*.so")):
            return True
    return False


def _http_get_bytes(
    url: str,
    headers: dict[str, str] | None = None,
    timeout: int = 30,
    retries: int = 2,
    max_bytes: int = MAX_HTTP_GET_BYTES,
    *,
    allowed_hosts: tuple[str, ...] | None = None,
) -> bytes:
    last_exc: Exception | None = None
    req_hdrs = dict(headers or {})
    if not any(k.lower() == "accept-encoding" for k in req_hdrs):
        req_hdrs["Accept-Encoding"] = "gzip"
    for attempt in range(retries + 1):
        try:
            open_kw: dict[str, Any] = {"method": "GET", "headers": req_hdrs, "timeout": timeout}
            if allowed_hosts is not None:
                open_kw["allowed_hosts"] = allowed_hosts
            final_url, conn, resp = _open_pinned_https(url, **open_kw)
            try:
                try:
                    expected_len = int(resp.getheader("Content-Length") or 0)
                except ValueError:
                    expected_len = 0
                encoding = (resp.getheader("Content-Encoding") or "").strip().lower()
                is_gzip = "gzip" in encoding
                decomp = zlib.decompressobj(16 + zlib.MAX_WBITS) if is_gzip else None
                chunks: list[bytes] = []
                raw_total = 0
                out_total = 0
                while True:
                    chunk = resp.read(65_536)
                    if not chunk:
                        break
                    raw_total += len(chunk)
                    if decomp is not None:
                        try:
                            data_chunk = decomp.decompress(chunk, max_length=max_bytes - out_total + 1)
                            if decomp.unconsumed_tail:
                                raise RuntimeError(
                                    f"Response from {_redact_url_for_error(final_url)} exceeded {max_bytes // (1024 * 1024)} MB limit."
                                )
                        except zlib.error as zerr:
                            raise OSError(f"Corrupt gzip response from {_redact_url_for_error(final_url)}: {zerr}") from zerr
                    else:
                        data_chunk = chunk
                    out_total += len(data_chunk)
                    if out_total > max_bytes:
                        raise RuntimeError(
                            f"Response from {_redact_url_for_error(final_url)} exceeded {max_bytes // (1024 * 1024)} MB limit."
                        )
                    chunks.append(data_chunk)
                if expected_len > 0 and raw_total != expected_len:
                    raise http.client.IncompleteRead(b"", max(0, expected_len - raw_total))
                if decomp is not None:
                    try:
                        tail = decomp.flush()
                    except zlib.error as zerr:
                        raise OSError(f"Corrupt gzip stream from {_redact_url_for_error(final_url)}: {zerr}") from zerr
                    if tail:
                        out_total += len(tail)
                        if out_total > max_bytes:
                            raise RuntimeError(
                                f"Response from {_redact_url_for_error(final_url)} exceeded {max_bytes // (1024 * 1024)} MB limit."
                            )
                        chunks.append(tail)
                return b"".join(chunks)
            finally:
                conn.close()
        except urllib.error.HTTPError as exc:
            last_exc = exc
            # Do not retry 4xx client errors (except 429)
            if exc.code < 500 and exc.code != 429:
                raise
        except (urllib.error.URLError, TimeoutError, http.client.IncompleteRead, OSError) as exc:
            last_exc = exc
        if attempt < retries:
            time.sleep(1.0 * (2**attempt))
    if last_exc is not None:
        raise last_exc
    raise RuntimeError(f"Request failed for {_redact_url_for_error(url)}")


def _resolve_redirect_url(
    url: str,
    timeout: int = 20,
    *,
    allowed_hosts: tuple[str, ...] | None = None,
) -> str:
    """Resolve HTTPS redirect chain via pinned IPs to get final URL (zero GitHub API quota)."""
    open_kw: dict[str, Any] = {"timeout": timeout}
    if allowed_hosts is not None:
        open_kw["allowed_hosts"] = allowed_hosts
    try:
        final_url, conn, _resp = _open_pinned_https(url, method="HEAD", **open_kw)
        conn.close()
        return final_url
    except urllib.error.HTTPError as exc:
        if exc.code in (403, 405):
            exc.close()
            final_url, conn, _resp = _open_pinned_https(url, method="GET", **open_kw)
            conn.close()
            return final_url
        raise


def _try_parallel_range_download(
    url: str,
    part_path: Path,
    expected_size: int,
    max_bytes: int,
    log_cb: Callable[[str], None],
    headers: dict[str, str] | None = None,
    timeout: int = 60,
    streams: int = 4,
    *,
    allowed_hosts: tuple[str, ...] | None = None,
) -> tuple[int, str] | None:
    if expected_size <= 0 or expected_size > max_bytes:
        return None
    probe_hdrs = {**(headers or {}), "Range": "bytes=0-0"}
    probe_kw: dict[str, Any] = {"method": "GET", "headers": probe_hdrs, "timeout": min(timeout, 20)}
    if allowed_hosts is not None:
        probe_kw["allowed_hosts"] = allowed_hosts
    try:
        final_url, conn, resp = _open_pinned_https(url, **probe_kw)
        try:
            if resp.status != 206:
                return None
            enc = (resp.getheader("Content-Encoding") or "").strip().lower()
            if enc not in ("", "identity"):
                return None
            cr = resp.getheader("Content-Range") or ""
            m = _CONTENT_RANGE_PROBE_RE.match(cr.strip())
            if not m:
                return None
            total = int(m.group(1))
            if total != expected_size or total > max_bytes:
                return None
            resp.read(16)
        finally:
            conn.close()
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError, RuntimeError):
        return None

    num_streams = max(2, min(streams, 4))
    chunk_size = (total + num_streams - 1) // num_streams
    ranges: list[tuple[int, int, int, Path]] = []
    for idx in range(num_streams):
        start = idx * chunk_size
        if start >= total:
            break
        end = min(total - 1, start + chunk_size - 1)
        ranges.append((idx, start, end, part_path.with_name(f"{part_path.name}.c{idx}")))

    done_lock = threading.Lock()
    done_box = {"bytes": 0, "last_pct": -20}

    def _fetch_range(spec: tuple[int, int, int, Path]) -> None:
        _idx, start, end, cpath = spec
        want_len = end - start + 1
        r_hdrs = {**(headers or {}), "Range": f"bytes={start}-{end}"}
        last_err: Exception | None = None
        for attempt in range(3):
            added = 0
            try:
                range_kw: dict[str, Any] = {"method": "GET", "headers": r_hdrs, "timeout": timeout}
                if allowed_hosts is not None:
                    range_kw["allowed_hosts"] = allowed_hosts
                _u, rconn, rresp = _open_pinned_https(final_url, **range_kw)
                try:
                    if rresp.status != 206:
                        raise _DownloadIntegrityError(f"Expected HTTP 206 for range {start}-{end}, got {rresp.status}.")
                    renc = (rresp.getheader("Content-Encoding") or "").strip().lower()
                    if renc not in ("", "identity"):
                        raise _DownloadIntegrityError(f"Unexpected Content-Encoding '{renc}' for range {start}-{end}.")
                    rcr = (rresp.getheader("Content-Range") or "").strip().lower()
                    expected_cr = f"bytes {start}-{end}/{total}"
                    if rcr != expected_cr:
                        raise _DownloadIntegrityError(f"Content-Range mismatch for range {start}-{end}: got '{rcr}'.")
                    with open(cpath, "wb", buffering=524_288) as out:
                        while True:
                            buf = rresp.read(524_288)
                            if not buf:
                                break
                            added += len(buf)
                            if added > want_len:
                                raise _DownloadIntegrityError(f"Range {start}-{end} exceeded expected size.")
                            out.write(buf)
                            with done_lock:
                                done_box["bytes"] += len(buf)
                                pct = int(done_box["bytes"] * 100 / total)
                                if pct >= done_box["last_pct"] + 20 or pct == 100:
                                    done_box["last_pct"] = pct
                                    log_cb(f"Downloaded {done_box['bytes'] / (1024 * 1024):.1f} / {total / (1024 * 1024):.1f} MB ({min(100, pct)}%)")
                    if added != want_len:
                        raise http.client.IncompleteRead(b"", want_len - added)
                    return
                finally:
                    rconn.close()
            except (urllib.error.URLError, TimeoutError, http.client.IncompleteRead, OSError) as exc:
                last_err = exc
                cpath.unlink(missing_ok=True)
                with done_lock:
                    done_box["bytes"] = max(0, done_box["bytes"] - added)
                if attempt < 2:
                    time.sleep(0.5 * (2**attempt))
        raise _DownloadIntegrityError(f"Parallel range {start}-{end} failed: {last_err}")

    try:
        log_cb(f"Downloading in {len(ranges)} parallel streams ({total / (1024 * 1024):.1f} MB)...")
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(ranges)) as pool:
            futs = [pool.submit(_fetch_range, spec) for spec in ranges]
            for fut in concurrent.futures.as_completed(futs):
                fut.result()
        hasher = hashlib.sha256()
        merged = 0
        with open(part_path, "wb", buffering=524_288) as out:
            for _idx, _start, _end, cpath in ranges:
                with open(cpath, "rb") as src:
                    while True:
                        buf = src.read(524_288)
                        if not buf:
                            break
                        merged += len(buf)
                        hasher.update(buf)
                        out.write(buf)
        if merged != total:
            raise _DownloadIntegrityError(f"Merged parallel download size mismatch ({merged} != {total}).")
        return merged, hasher.hexdigest()
    except Exception:
        part_path.unlink(missing_ok=True)
        return None
    finally:
        for _idx, _start, _end, cpath in ranges:
            cpath.unlink(missing_ok=True)


def _download_file(
    url: str,
    dest: Path,
    log_cb: Callable[[str], None],
    headers: dict[str, str] | None = None,
    timeout: int = 60,
    retries: int = 2,
    max_bytes: int = MAX_ARCHIVE_BYTES,
    *,
    expected_sha256: str = "",
    expected_size: int = 0,
    validator: Callable[[Path], None] | None = None,
    parallel_threshold: int = 8 * 1024 * 1024,
    allowed_hosts: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    part_path = dest.with_suffix(dest.suffix + ".part")
    dest.parent.mkdir(parents=True, exist_ok=True)
    last_exc: Exception | None = None
    norm_sha = _parse_sha256_digest(expected_sha256)

    for attempt in range(retries + 1):
        try:
            used_parallel = False
            total = 0
            content_encoding = ""
            actual_sha = ""
            done = 0

            if attempt == 0 and expected_size >= parallel_threshold > 0 and expected_size <= max_bytes:
                par_kw: dict[str, Any] = {"headers": headers, "timeout": timeout}
                if allowed_hosts is not None:
                    par_kw["allowed_hosts"] = allowed_hosts
                par = _try_parallel_range_download(
                    url,
                    part_path,
                    expected_size,
                    max_bytes,
                    log_cb,
                    **par_kw,
                )
                if par is not None:
                    done, actual_sha = par
                    total = expected_size
                    used_parallel = True

            if not used_parallel:
                get_kw: dict[str, Any] = {"method": "GET", "headers": headers, "timeout": timeout}
                if allowed_hosts is not None:
                    get_kw["allowed_hosts"] = allowed_hosts
                final_url, conn, resp = _open_pinned_https(url, **get_kw)
                try:
                    try:
                        total = int(resp.getheader("Content-Length") or 0)
                    except ValueError:
                        total = 0
                    content_encoding = (resp.getheader("Content-Encoding") or "").strip().lower()
                    if total > max_bytes:
                        raise RuntimeError(f"Download from {_redact_url_for_error(final_url)} exceeds {max_bytes // (1024 * 1024)} MB limit.")
                    hasher = hashlib.sha256()
                    last_pct = -20
                    with open(part_path, "wb", buffering=524_288) as out:
                        while True:
                            chunk = resp.read(524_288)
                            if not chunk:
                                break
                            done += len(chunk)
                            if done > max_bytes:
                                raise RuntimeError(f"Download from {_redact_url_for_error(final_url)} exceeds {max_bytes // (1024 * 1024)} MB limit.")
                            hasher.update(chunk)
                            out.write(chunk)
                            if total > 0:
                                pct = int(done * 100 / total)
                                if pct >= last_pct + 20 or pct == 100:
                                    last_pct = pct
                                    log_cb(f"Downloaded {done / (1024 * 1024):.1f} / {total / (1024 * 1024):.1f} MB ({pct}%)")
                    actual_sha = hasher.hexdigest()
                    if total == 0:
                        log_cb(f"Downloaded {done / (1024 * 1024):.1f} MB")
                finally:
                    conn.close()

            if done == 0:
                raise _DownloadIntegrityError("Downloaded file is empty (0 bytes).")
            if total > 0 and content_encoding in ("", "identity") and done != total:
                raise http.client.IncompleteRead(b"", max(0, total - done))
            if expected_size > 0 and done != expected_size:
                raise _DownloadIntegrityError(f"Downloaded size mismatch ({done} != {expected_size} bytes).")
            if norm_sha and not hmac.compare_digest(actual_sha, norm_sha):
                raise _DownloadIntegrityError(f"SHA-256 mismatch (got {actual_sha[:12]}…, expected {norm_sha[:12]}…).")
            if validator is not None:
                try:
                    validator(part_path)
                except RuntimeError:
                    raise
                except (ValueError, zipfile.BadZipFile, tarfile.TarError, zlib.error, lzma.LZMAError, EOFError) as verr:
                    raise _DownloadIntegrityError(f"Archive integrity check failed: {verr}") from verr

            part_path.replace(dest)
            return {
                "bytes": done,
                "sha256": actual_sha,
                "content_length_verified": bool(total > 0 and done == total and content_encoding in ("", "identity")),
                "sha256_verified": bool(norm_sha),
                "parallel": used_parallel,
            }
        except _DownloadIntegrityError as exc:
            last_exc = exc
            part_path.unlink(missing_ok=True)
            if attempt < retries:
                log_cb(f"Integrity check failed ({exc}); retrying…")
                time.sleep(1.5 * (2**attempt))
                continue
        except RuntimeError:
            part_path.unlink(missing_ok=True)
            raise
        except urllib.error.HTTPError as exc:
            last_exc = exc
            part_path.unlink(missing_ok=True)
            if exc.code < 500 and exc.code != 429:
                raise RuntimeError(_friendly_net_error(exc, url)) from exc
        except (urllib.error.URLError, TimeoutError, http.client.IncompleteRead, OSError) as exc:
            last_exc = exc
            part_path.unlink(missing_ok=True)
            if isinstance(exc, OSError) and exc.errno == errno.ENOSPC:
                raise RuntimeError(_friendly_net_error(exc, url)) from exc
        if attempt < retries:
            log_cb(f"Transient download error ({last_exc}); retrying…")
            time.sleep(1.5 * (2**attempt))

    if last_exc is not None:
        raise RuntimeError(_friendly_net_error(last_exc, url)) from last_exc
    raise RuntimeError(f"Download failed for {_redact_url_for_error(url)}")


class ToolManager:
    """Manages installation state, background install queue, updates, and logs."""

    def __init__(self, data_dir: Path, key_store: Any = None, security: Any = None) -> None:
        self.data_dir = data_dir
        self.tools_dir = data_dir / "tools"
        self.cache_dir = data_dir / "cache"
        self.pip_cache_dir = self.cache_dir / "pip"
        self.uv_cache_dir = self.cache_dir / "uv"
        self.state_file = data_dir / "tool_state.json"
        self.key_store = key_store
        self.security = security
        self.tools_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._state: dict[str, dict[str, Any]] = {}
        self._logs: dict[str, list[str]] = {}
        self._job_queue: queue.Queue[tuple[str, bool]] = queue.Queue()
        self._queued: set[str] = set()
        self._active: set[str] = set()
        self._resetting = False
        self._batching_state = False
        self._workers: list[threading.Thread] = []
        self._release_cache: dict[str, tuple[float, dict[str, Any]]] = {}
        self._subscribers: list[queue.Queue[dict[str, Any]]] = []
        self._stop_event = threading.Event()
        self._load_state()
        self._ensure_workers(2)

    def _strict_checksums_enabled(self) -> bool:
        if self.security is None:
            return False
        if hasattr(self.security, "is_strict_checksums_enabled"):
            return bool(self.security.is_strict_checksums_enabled())
        return False

    def _github_headers(self) -> dict[str, str]:
        hdrs = {"Accept": "application/vnd.github+json"}
        if self.key_store is not None:
            token = self.key_store.get("GITHUB_TOKEN")
            if token:
                hdrs["Authorization"] = f"Bearer {token}"
        return hdrs

    def _load_state(self) -> None:
        loaded = load_json_safe(self.state_file, {})
        if isinstance(loaded, dict):
            self._state = loaded
        for tool in TOOLS:
            entry = self._state.get(tool.id, {})
            if tool.install_type == "builtin":
                self._state[tool.id] = {
                    "status": "installed",
                    "version": "stdlib",
                    "latest_version": "stdlib",
                    "installed_at": entry.get("installed_at") or _now_iso(),
                    "executable": "",
                    "python": sys.executable,
                    "src_dir": "",
                    "error": "",
                }
                continue
            status = entry.get("status", "not_installed")
            if status in ("installing", "queued"):
                status = "not_installed"
                entry["status"] = status
            if status == "installed":
                exe = entry.get("executable", "")
                src = entry.get("src_dir", "")
                py = entry.get("python", "")
                exe_ok = bool(exe and Path(exe).is_file() and Path(exe).stat().st_size > 0)
                py_ok = bool(src and Path(src).exists() and py and Path(py).is_file() and Path(py).stat().st_size > 0)
                valid = exe_ok or py_ok
                if not valid:
                    entry["status"] = "not_installed"
                    entry["error"] = "Installed files missing or empty on disk."
            if tool.id not in self._state:
                self._state[tool.id] = {"status": "not_installed", "version": "", "latest_version": "", "error": ""}
        self._save_state()

    def _save_state(self) -> None:
        if self._batching_state:
            return
        write_private_json(self.state_file, self._state)

    def _flush_state(self) -> None:
        with self._lock:
            self._batching_state = False
            write_private_json(self.state_file, self._state)

    def _ensure_workers(self, count: int) -> None:
        with self._lock:
            for idx in range(len(self._workers), count):
                t = threading.Thread(target=self._worker_loop, name=f"installer-{idx}", daemon=True)
                t.start()
                self._workers.append(t)

    def set_concurrency(self, count: int) -> None:
        self._ensure_workers(max(1, min(8, int(count))))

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

    def _append_log(self, tool_id: str, line: str) -> None:
        safe_line = self.key_store.redact(line) if self.key_store is not None else line
        ts = time.strftime("%H:%M:%S")
        formatted = f"[{ts}] {safe_line}"
        with self._lock:
            buf = self._logs.setdefault(tool_id, [])
            buf.append(formatted)
            if len(buf) > 500:
                del buf[: len(buf) - 500]
        self._broadcast({"type": "install_log", "tool_id": tool_id, "line": formatted})

    def get_logs(self, tool_id: str) -> list[str]:
        with self._lock:
            return list(self._logs.get(tool_id, []))

    def get_status(self, tool_id: str) -> dict[str, Any]:
        with self._lock:
            return dict(self._state.get(tool_id, {"status": "not_installed"}))

    def get_all_statuses(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            return {k: dict(v) for k, v in self._state.items()}

    def queue_install(self, tool_id: str, *, force: bool = False) -> bool:
        tool = get_tool(tool_id)
        if not tool or tool.install_type == "builtin":
            return False
        with self._lock:
            if self._resetting or tool_id in self._queued or tool_id in self._active:
                return False
            cur = self._state.get(tool_id, {})
            if cur.get("status") == "installed" and not force:
                return False
            self._logs[tool_id] = []
            self._state[tool_id] = {**cur, "status": "queued", "error": ""}
            self._queued.add(tool_id)
            self._save_state()
        self._broadcast({"type": "install_state", "tool_id": tool_id, "state": self.get_status(tool_id)})
        self._job_queue.put((tool_id, force))
        return True

    def queue_missing_core(self) -> list[str]:
        """Auto-queue only core keyless-friendly tools; never touch BYOK consent tools."""
        queued_ids: list[str] = []
        with self._lock:
            self._batching_state = True
        try:
            for tool in TOOLS:
                if tool.core and not tool.ask_before_download and tool.install_type != "builtin":
                    if self.get_status(tool.id).get("status") != "installed":
                        if self.queue_install(tool.id, force=False):
                            queued_ids.append(tool.id)
        finally:
            self._flush_state()
        return queued_ids

    def queue_missing_optional(self) -> list[str]:
        """Queue all missing non-BYOK optional tools; never touch BYOK consent tools."""
        queued_ids: list[str] = []
        with self._lock:
            self._batching_state = True
        try:
            for tool in TOOLS:
                if not tool.core and not tool.ask_before_download and tool.install_type != "builtin":
                    if self.get_status(tool.id).get("status") != "installed":
                        if self.queue_install(tool.id, force=False):
                            queued_ids.append(tool.id)
        finally:
            self._flush_state()
        return queued_ids

    def has_active_installs(self) -> bool:
        with self._lock:
            return bool(self._active or self._queued)

    def clear_logs(self) -> int:
        with self._lock:
            count = sum(len(v) for v in self._logs.values())
            self._logs.clear()
        return count

    def reset_all_tools(self) -> int:
        """Remove all downloaded third-party tools and helper dirs under data/tools/ and sync tool_state.json."""
        with self._lock:
            if self._resetting:
                raise RuntimeError("A tool reset is already in progress.")
            if self._active or self._queued:
                raise RuntimeError("Wait for active installs to finish before resetting tools.")
            self._resetting = True
        removed = 0
        failed: list[str] = []
        try:
            if self.tools_dir.exists():
                for child in sorted(self.tools_dir.iterdir(), key=lambda p: p.name.lower()):
                    if child.is_symlink():
                        try:
                            child.unlink(missing_ok=True)
                        except OSError:
                            pass
                    elif not is_within(child, self.tools_dir):
                        continue
                    elif child.is_dir():
                        remove_tree_robust(child)
                    else:
                        try:
                            child.unlink(missing_ok=True)
                        except OSError:
                            pass
                    if child.exists() or child.is_symlink():
                        failed.append(child.name)
                    else:
                        removed += 1
            with self._lock:
                self._logs.clear()
                self._release_cache.clear()
                for tool in TOOLS:
                    if tool.install_type == "builtin":
                        continue
                    target_dir = self.tools_dir / tool.id
                    if not target_dir.exists():
                        self._state[tool.id] = {
                            "status": "not_installed",
                            "version": "",
                            "latest_version": "",
                            "executable": "",
                            "python": "",
                            "src_dir": "",
                            "error": "",
                        }
                    else:
                        cur = dict(self._state.get(tool.id, {}))
                        exe = str(cur.get("executable") or "")
                        src = str(cur.get("src_dir") or "")
                        py = str(cur.get("python") or "")
                        valid = (exe and Path(exe).exists()) or (src and Path(src).exists() and py and Path(py).exists())
                        if not valid:
                            self._state[tool.id] = {
                                **cur,
                                "status": "failed",
                                "executable": "",
                                "python": "",
                                "src_dir": "",
                                "error": "Tool folder is still locked and partially removed. Close running processes and retry.",
                            }
                self._save_state()
        finally:
            with self._lock:
                self._resetting = False
        self._broadcast({"type": "hello", "statuses": self.get_all_statuses()})
        if failed:
            raise RuntimeError(
                f"Some tool folders are still locked and could not be removed: {', '.join(failed)}. "
                "Close running processes and retry Reset OSINT."
            )
        return removed

    def uninstall(self, tool_id: str) -> bool:
        tool = get_tool(tool_id)
        if not tool or tool.install_type == "builtin":
            return False
        with self._lock:
            if tool_id in self._active or tool_id in self._queued:
                raise RuntimeError("Cannot uninstall while tool is queued or actively installing.")
        target_dir = self.tools_dir / tool_id
        if target_dir.exists() and is_within(target_dir, self.tools_dir):
            remove_tree_robust(target_dir)
        with self._lock:
            self._state[tool_id] = {
                "status": "not_installed",
                "version": "",
                "latest_version": self._state.get(tool_id, {}).get("latest_version", ""),
                "executable": "",
                "python": "",
                "src_dir": "",
                "error": "",
            }
            self._save_state()
        self._append_log(tool_id, "Uninstalled tool files.")
        self._broadcast({"type": "install_state", "tool_id": tool_id, "state": self.get_status(tool_id)})
        return True

    def _worker_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                tool_id, force = self._job_queue.get(timeout=0.5)
            except queue.Empty:
                continue
            tool = get_tool(tool_id)
            if not tool:
                self._job_queue.task_done()
                continue
            with self._lock:
                self._queued.discard(tool_id)
                self._active.add(tool_id)
                self._state[tool_id] = {**self._state.get(tool_id, {}), "status": "installing", "error": ""}
                self._save_state()
            self._broadcast({"type": "install_state", "tool_id": tool_id, "state": self.get_status(tool_id)})
            try:
                info = self._install_tool(tool, force=force)
                with self._lock:
                    self._state[tool_id] = {
                        **info,
                        "status": "installed",
                        "installed_at": _now_iso(),
                        "error": "",
                    }
                    self._save_state()
                self._append_log(tool_id, f"Ready ({info.get('version') or 'installed'}).")
            except Exception as exc:
                err_msg = _friendly_net_error(exc)
                self._append_log(tool_id, f"ERROR: {err_msg}")
                with self._lock:
                    self._state[tool_id] = {
                        **self._state.get(tool_id, {}),
                        "status": "failed",
                        "error": err_msg,
                    }
                    self._save_state()
            finally:
                with self._lock:
                    self._active.discard(tool_id)
                self._broadcast({"type": "install_state", "tool_id": tool_id, "state": self.get_status(tool_id)})
                self._job_queue.task_done()

    def _run_cmd(
        self,
        tool_id: str,
        cmd: list[str],
        cwd: Path | None = None,
        timeout: int = 360,
        env_extra: dict[str, str] | None = None,
    ) -> tuple[int, str]:
        self._append_log(tool_id, "$ " + " ".join(cmd))
        extra_env = {
            "PIP_CACHE_DIR": str(self.pip_cache_dir),
            "PYTHONUNBUFFERED": "1",
        }
        if env_extra:
            extra_env.update(env_extra)
        env = build_sanitized_env(extra=extra_env, allow_network=True, for_installer=True)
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
        stdout = proc.stdout
        if stdout is None:
            terminate_process_tree(proc)
            raise RuntimeError(f"Failed to capture output stream for {tool_id}.")

        deadline = time.time() + timeout
        last_line_box = {"value": ""}
        timed_out = False

        def _pump() -> None:
            try:
                for line in stdout:
                    clean = line.rstrip()
                    if clean:
                        last_line_box["value"] = clean
                        self._append_log(tool_id, clean)
            except (OSError, ValueError):
                pass

        pump = threading.Thread(target=_pump, name=f"installer-{tool_id}-out", daemon=True)
        pump.start()
        while proc.poll() is None:
            remaining = deadline - time.time()
            if remaining <= 0:
                timed_out = True
                terminate_process_tree(proc)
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
            try:
                stdout.close()
            except Exception:
                pass
            raise RuntimeError(f"Command timed out after {timeout}s.")

        pump.join(timeout=5.0)
        try:
            stdout.close()
        except Exception:
            pass
        return (proc.returncode if proc.returncode is not None else -1), last_line_box["value"]

    def _get_github_release(self, repo: str, tag: str | None = None) -> dict[str, Any]:
        cache_key = f"{repo}@{tag}" if tag else repo
        with self._lock:
            cached = self._release_cache.get(cache_key)
            if cached and time.time() - cached[0] < 600:
                return cached[1]
        if tag:
            url = f"https://api.github.com/repos/{repo}/releases/tags/{urllib.parse.quote(tag, safe='')}"
        else:
            url = f"https://api.github.com/repos/{repo}/releases/latest"
        raw = _http_get_bytes(url, headers=self._github_headers(), allowed_hosts=GITHUB_DOWNLOAD_HOSTS)
        data = load_json_from_bytes(raw)
        if isinstance(data.get("assets"), list) and len(data["assets"]) > 0:
            with self._lock:
                self._release_cache[cache_key] = (time.time(), data)
        return data

    def _get_github_release_recent(self, repo: str) -> list[dict[str, Any]]:
        """Fetch recent published non-empty releases for rolling repositories."""
        import json

        url = f"https://api.github.com/repos/{repo}/releases?per_page=5"
        raw = _http_get_bytes(
            url,
            headers=self._github_headers(),
            timeout=20,
            retries=1,
            allowed_hosts=GITHUB_DOWNLOAD_HOSTS,
        )
        items = json.loads(raw.decode("utf-8", errors="replace"))
        if not isinstance(items, list):
            return []
        return [
            r
            for r in items
            if isinstance(r, dict) and not r.get("draft") and isinstance(r.get("assets"), list) and r["assets"]
        ]

    def _get_github_release_via_html(self, repo: str, tag: str | None = None) -> dict[str, Any]:
        """Fallback using github.com HTML redirect + expanded_assets (zero API quota)."""
        target_url = (
            f"https://github.com/{repo}/releases/tag/{urllib.parse.quote(tag, safe='')}"
            if tag
            else f"https://github.com/{repo}/releases/latest"
        )
        final_url = _resolve_redirect_url(target_url, timeout=20, allowed_hosts=GITHUB_DOWNLOAD_HOSTS)
        parsed_final = urllib.parse.urlparse(final_url)
        if (parsed_final.scheme or "").lower() != "https" or (parsed_final.hostname or "").lower() != "github.com":
            raise RuntimeError(f"Unexpected release redirect host for {repo}.")
        m = re.match(r"^/([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)/releases/tag/([^/?#]+)$", parsed_final.path.rstrip("/"))
        if not m:
            raise RuntimeError(f"No published release found for {repo}.")
        canonical_repo = m.group(1)
        if any(seg in (".", "..") for seg in canonical_repo.split("/")):
            raise RuntimeError(f"Invalid redirected repository path for {repo}.")
        tag = urllib.parse.unquote(m.group(2))
        assets_url = f"https://github.com/{canonical_repo}/releases/expanded_assets/{urllib.parse.quote(tag, safe='')}"
        allowed_prefixes = (f"/{canonical_repo.lower()}/releases/download/", f"/{repo.lower()}/releases/download/")

        def _parse_release_hrefs(html_text: str) -> list[dict[str, Any]]:
            hrefs = re.findall(
                r"""href=["']((?:https://github\.com)?/[^"'#?]+/releases/download/[^"'#?]+)["']""",
                html_text,
                re.IGNORECASE,
            )
            found: list[dict[str, Any]] = []
            seen: set[str] = set()
            for raw_href in hrefs:
                href = html_mod.unescape(raw_href).strip()
                if href.lower().startswith("https://github.com"):
                    rel = href[len("https://github.com") :]
                else:
                    rel = href
                if not rel.startswith("/") or "?" in rel or "#" in rel or rel in seen:
                    continue
                if not rel.lower().startswith(allowed_prefixes):
                    continue
                raw_segs = rel.split("/")
                if ".." in raw_segs or any("\\" in seg for seg in raw_segs):
                    continue
                if any(
                    (dec := urllib.parse.unquote(seg)) in (".", "..") or "/" in dec or "\\" in dec
                    for seg in raw_segs[1:]
                ):
                    continue
                name = urllib.parse.unquote(raw_segs[-1])
                if not name or "/" in name or "\\" in name or name in (".", ".."):
                    continue
                seen.add(rel)
                found.append({"name": name, "browser_download_url": f"https://github.com{rel}"})
            return found

        html = _http_get_bytes(
            assets_url,
            headers={"Accept": "text/html", "X-Requested-With": "XMLHttpRequest"},
            timeout=20,
            allowed_hosts=GITHUB_DOWNLOAD_HOSTS,
        ).decode("utf-8", errors="replace")
        assets = _parse_release_hrefs(html)
        if not assets:
            try:
                page_html = _http_get_bytes(
                    final_url,
                    headers={"Accept": "text/html"},
                    timeout=20,
                    allowed_hosts=GITHUB_DOWNLOAD_HOSTS,
                ).decode("utf-8", errors="replace")
                assets = _parse_release_hrefs(page_html)
            except (OSError, http.client.HTTPException, RuntimeError, ValueError) as exc:
                logger.debug("GitHub release page HTML fallback failed for %s: %s", repo, exc)
        return {"tag_name": tag, "assets": assets}

    def _select_release_asset(self, assets: list[dict[str, Any]], patterns: list[str]) -> dict[str, Any] | None:
        arch = normalized_arch()
        wrong_arch_rx = _WRONG_ARCH_RES.get(arch)
        for pattern in patterns:
            rx = re.compile(pattern, re.IGNORECASE)
            for asset in assets:
                name = str(asset.get("name") or "")
                low = name.lower()
                if any(skip in low for skip in _SKIP_ASSET_TOKENS):
                    continue
                if wrong_arch_rx is not None and wrong_arch_rx.search(name):
                    continue
                if rx.search(name):
                    return asset
        return None

    def _install_github_release_zip(self, tool: ToolSpec) -> dict[str, Any]:
        spec = tool.install_spec
        repo = spec["repo"]
        pin = resolve_tool_pin(spec)
        pinned_tag = _validate_git_ref(pin["tag"]) if pin["tag"] else None
        exe_name = exe_filename(spec["exe_name"])
        install_dir = self.tools_dir / tool.id
        bin_dir = install_dir / "bin"
        remove_tree_robust(install_dir)
        bin_dir.mkdir(parents=True, exist_ok=True)

        # On Termux, prefer native package binaries (e.g. `pkg install ffmpeg`) over glibc Linux archives.
        if is_termux() and spec.get("prefer_system_fallback") and not self._strict_checksums_enabled():
            sys_exe = shutil.which(exe_name) or shutil.which(exe_name.replace(".exe", ""))
            if sys_exe:
                self._append_log(tool.id, f"Termux detected; using system binary at {sys_exe}.")
                return {
                    "version": "system",
                    "latest_version": "system",
                    "executable": sys_exe,
                    "python": "",
                    "src_dir": str(Path(sys_exe).parent),
                }

        patterns = release_asset_patterns(spec)
        if normalized_arch() == "arm64":
            arm_patterns = [
                p.replace("win64", "winarm64").replace("linux64", "linuxarm64")
                for p in patterns
                if "win64" in p or "linux64" in p
            ]
            if arm_patterns:
                patterns = arm_patterns + patterns
        if pinned_tag:
            self._append_log(tool.id, f"Fetching pinned release {pinned_tag} for {repo}...")
        else:
            self._append_log(tool.id, f"Checking latest release for {repo}...")
        try:
            used_html = False
            try:
                release = self._get_github_release(repo, tag=pinned_tag) if pinned_tag else self._get_github_release(repo)
            except urllib.error.HTTPError as api_exc:
                if api_exc.code in (403, 429):
                    self._append_log(tool.id, "GitHub API rate-limited; switching to direct release page fallback...")
                    release = self._get_github_release_via_html(repo, tag=pinned_tag) if pinned_tag else self._get_github_release_via_html(repo)
                    used_html = True
                else:
                    raise

            tag = str(release.get("tag_name") or pinned_tag or "latest")
            assets = release.get("assets", [])
            chosen = self._select_release_asset(assets, patterns)
            if not chosen and (not assets or (not pinned_tag and spec.get("fallback_recent_releases"))):
                if not used_html and not pinned_tag:
                    try:
                        for recent in self._get_github_release_recent(repo):
                            cand = self._select_release_asset(recent.get("assets", []), patterns)
                            if cand:
                                tag = str(recent.get("tag_name") or tag)
                                assets = recent.get("assets", [])
                                chosen = cand
                                self._append_log(tool.id, f"Latest release had no matching asset; using recent release {tag}...")
                                break
                    except (OSError, http.client.HTTPException, RuntimeError, ValueError) as exc:
                        logger.debug("GitHub recent releases lookup failed for %s: %s", repo, exc)
                if not chosen and not used_html:
                    try:
                        html_rel = self._get_github_release_via_html(repo, tag=pinned_tag) if pinned_tag else self._get_github_release_via_html(repo)
                        cand = self._select_release_asset(html_rel.get("assets", []), patterns)
                        if cand:
                            tag = str(html_rel.get("tag_name") or tag)
                            assets = html_rel.get("assets", [])
                            chosen = cand
                    except (OSError, http.client.HTTPException, RuntimeError, ValueError) as exc:
                        logger.debug("GitHub HTML release lookup failed for %s: %s", repo, exc)
            used_direct_fallback = False
            if not chosen and spec.get("direct_fallback_urls"):
                direct_url = (spec.get("direct_fallback_urls") or {}).get(f"{SYSTEM}_{normalized_arch()}")
                if direct_url:
                    fname = urllib.parse.unquote(direct_url.rsplit("/", 1)[-1])
                    chosen = {"name": fname, "browser_download_url": direct_url}
                    used_direct_fallback = True
                    self._append_log(tool.id, "Release listing returned no matching asset; trying official direct release URL...")
            if not chosen:
                names = ", ".join(a.get("name", "") for a in assets[:8])
                raise RuntimeError(f"No matching archive for {platform.system()}/{platform.machine()} in {tag} (assets: {names})")

            dl_url = str(chosen.get("browser_download_url") or "")
            raw_asset_name = str(chosen.get("name") or "")
            safe_asset_name = Path(raw_asset_name.replace("\\", "/")).name
            if not safe_asset_name or safe_asset_name in (".", ".."):
                raise RuntimeError(f"Unsafe release asset filename: {raw_asset_name}")
            archive_path = (install_dir / safe_asset_name).resolve()
            if not is_within(archive_path, install_dir.resolve()):
                raise RuntimeError(f"Unsafe release asset path: {raw_asset_name}")

            try:
                expected_size = int(chosen.get("size") or 0)
            except (TypeError, ValueError):
                expected_size = 0
            pinned_sha = _lookup_pinned_sha256(spec, safe_asset_name)
            if used_direct_fallback and self._strict_checksums_enabled() and not pinned_sha:
                raise RuntimeError(
                    f"Strict checksum policy blocked {tool.name}: direct fallback URL has no pinned SHA-256 for {safe_asset_name}."
                )
            if pinned_sha:
                expected_sha256 = pinned_sha
                checksum_source = "pinned_sha256"
            else:
                expected_sha256 = _parse_sha256_digest(chosen.get("digest"))
                checksum_source = "github_digest" if expected_sha256 else ""
            if not expected_sha256:
                cs_asset, is_single = _find_checksum_asset(assets, safe_asset_name)
                cs_url = str((cs_asset or {}).get("browser_download_url") or "")
                if cs_url:
                    try:
                        raw_cs = _http_get_bytes(
                            cs_url,
                            timeout=15,
                            retries=1,
                            max_bytes=512 * 1024,
                            allowed_hosts=GITHUB_DOWNLOAD_HOSTS,
                        )
                        parsed_sha = _extract_sha256_from_checksums(
                            raw_cs.decode("utf-8", errors="replace"),
                            safe_asset_name,
                            single_file=is_single,
                        )
                        if parsed_sha:
                            expected_sha256 = parsed_sha
                            checksum_source = "checksums_asset"
                        else:
                            self._append_log(tool.id, f"[warn] Checksum asset did not contain a SHA-256 entry for {safe_asset_name}.")
                    except (OSError, http.client.HTTPException, RuntimeError, ValueError) as exc:
                        self._append_log(tool.id, f"[warn] Checksum asset fetch failed for {safe_asset_name}: {exc}")
                        logger.debug("Checksum asset fetch failed for %s: %s", tool.id, exc)
            if self._strict_checksums_enabled() and not expected_sha256:
                raise RuntimeError(
                    f"Strict checksum policy blocked {tool.name}: no verified SHA-256 checksum available for {safe_asset_name}."
                )

            extract_kwargs: dict[str, Any] = {}
            if spec.get("max_extracted_bytes"):
                extract_kwargs["max_bytes"] = int(spec["max_extracted_bytes"])
            if spec.get("extract_only_exes"):
                extract_kwargs["only_basenames"] = {exe_name.lower()} | {
                    exe_filename(x).lower() for x in (spec.get("also_copy_exes") or [])
                }

            extract_dir = install_dir / "extracted"
            self._append_log(tool.id, f"Downloading {safe_asset_name} ({tag})...")
            dl_meta: dict[str, Any] = {}
            try:
                for dl_attempt in range(2):
                    dl_meta = _download_file(
                        dl_url,
                        archive_path,
                        lambda m: self._append_log(tool.id, m),
                        expected_sha256=expected_sha256,
                        expected_size=expected_size,
                        validator=_verify_archive_structure,
                        allowed_hosts=GITHUB_DOWNLOAD_HOSTS,
                    )
                    if expected_sha256:
                        self._append_log(tool.id, f"Verified SHA-256 checksum ({checksum_source}).")
                    else:
                        self._append_log(tool.id, "Archive structure & size verified.")
                    self._append_log(tool.id, "Extracting archive...")
                    try:
                        _safe_extract_archive(archive_path, extract_dir, **extract_kwargs)
                        break
                    except (zipfile.BadZipFile, tarfile.TarError, zlib.error, lzma.LZMAError, EOFError) as ext_err:
                        archive_path.unlink(missing_ok=True)
                        remove_tree_robust(extract_dir)
                        if dl_attempt == 0:
                            self._append_log(tool.id, f"Corrupt archive detected during extraction ({ext_err}); re-downloading…")
                            continue
                        raise RuntimeError(f"Archive extraction failed after retry: {ext_err}") from ext_err
                archive_path.unlink(missing_ok=True)

                found_exe_path: Path | None = None
                for cand_path in extract_dir.rglob(exe_name):
                    if cand_path.is_file():
                        found_exe_path = cand_path
                        break
                if not found_exe_path and IS_WINDOWS:
                    exes = [p for p in extract_dir.rglob("*.exe") if p.is_file()]
                    if len(exes) == 1:
                        found_exe_path = exes[0]
                if not found_exe_path:
                    # POSIX fallback: single executable/binary file matching tool id
                    base = exe_name.lower()
                    cands = [p for p in extract_dir.rglob("*") if p.is_file() and p.name.lower() == base]
                    if cands:
                        found_exe_path = cands[0]
                if not found_exe_path:
                    raise RuntimeError(f"Executable '{exe_name}' not found inside downloaded archive.")

                dest_exe = bin_dir / exe_name
                shutil.copy2(found_exe_path, dest_exe)
                chmod_executable(dest_exe)
                bad_interp = is_incompatible_linux_elf(dest_exe)
                if bad_interp:
                    raise RuntimeError(
                        f"Downloaded binary '{exe_name}' requires dynamic linker '{bad_interp}', which is unavailable on Android/Termux."
                    )
                for extra_name in spec.get("also_copy_exes") or []:
                    extra_file = exe_filename(extra_name)
                    extra_hit = next((p for p in extract_dir.rglob(extra_file) if p.is_file()), None)
                    if extra_hit:
                        extra_dest = bin_dir / extra_file
                        shutil.copy2(extra_hit, extra_dest)
                        chmod_executable(extra_dest)
                        extra_interp = is_incompatible_linux_elf(extra_dest)
                        if extra_interp:
                            raise RuntimeError(
                                f"Downloaded binary '{extra_file}' requires dynamic linker '{extra_interp}', which is unavailable on Android/Termux."
                            )
            finally:
                archive_path.unlink(missing_ok=True)
                remove_tree_robust(extract_dir)
            return {
                "version": tag,
                "latest_version": tag,
                "executable": str(dest_exe),
                "python": "",
                "src_dir": "",
                "checksum_source": checksum_source or "archive_crc",
                "archive_sha256": str((dl_meta or {}).get("sha256") or ""),
            }
        except Exception as primary_exc:
            if self._strict_checksums_enabled():
                raise primary_exc
            if spec.get("prefer_system_fallback"):
                sys_exe = shutil.which(exe_name) or shutil.which(exe_name.replace(".exe", ""))
                if sys_exe:
                    self._append_log(tool.id, f"Release download unavailable ({primary_exc}); using system binary at {sys_exe}.")
                    return {
                        "version": "system",
                        "latest_version": "system",
                        "executable": sys_exe,
                        "python": "",
                        "src_dir": str(Path(sys_exe).parent),
                    }
            go_pkg = spec.get("go_package")
            go_exe = shutil.which("go")
            if go_pkg and go_exe:
                self._append_log(tool.id, f"Release download failed ({primary_exc}). Falling back to `go install`...")
                rc, _ = self._run_cmd(
                    tool.id,
                    [go_exe, "install", "-v", go_pkg],
                    timeout=360,
                    env_extra={"GOBIN": str(bin_dir)},
                )
                dest_exe = bin_dir / exe_name
                if rc == 0 and dest_exe.exists():
                    chmod_executable(dest_exe)
                    go_ver = pinned_tag or (go_pkg.rsplit("@", 1)[1] if "@" in go_pkg else "go-latest")
                    return {
                        "version": go_ver,
                        "latest_version": go_ver,
                        "executable": str(dest_exe),
                        "python": "",
                        "src_dir": "",
                    }
            if is_termux():
                if tool.id == "ffmpeg":
                    raise RuntimeError(f"{primary_exc} On Termux, install FFmpeg via: pkg install ffmpeg") from primary_exc
                if go_pkg and not go_exe:
                    raise RuntimeError(f"{primary_exc} On Termux, install Go for native builds via: pkg install golang") from primary_exc
            raise primary_exc

    def _install_exiftool_zip(self, tool: ToolSpec) -> dict[str, Any]:
        spec = tool.install_spec
        pin = resolve_tool_pin(spec)
        pinned_ver = pin["version"]
        if pinned_ver and not re.match(r"^\d+\.\d+$", pinned_ver):
            raise RuntimeError(f"Invalid pinned ExifTool version: {pinned_ver}")
        install_dir = self.tools_dir / tool.id
        remove_tree_robust(install_dir)
        install_dir.mkdir(parents=True, exist_ok=True)

        # On Linux/macOS prefer system exiftool or pure-Perl Image-ExifTool tarball.
        if not IS_WINDOWS:
            sys_exif = shutil.which("exiftool")
            if sys_exif:
                ver = ""
                try:
                    proc = subprocess.run(
                        [sys_exif, "-ver"],
                        capture_output=True,
                        text=True,
                        timeout=5,
                        env=build_sanitized_env(allow_network=False),
                        **run_hidden_kwargs(),
                    )
                    if proc.returncode == 0:
                        ver = proc.stdout.strip()
                except (OSError, subprocess.SubprocessError) as exc:
                    logger.debug("System ExifTool version probe failed: %s", exc)
                self._append_log(tool.id, f"Using system ExifTool at {sys_exif} ({ver or 'installed'}).")
                return {
                    "version": ver or "system",
                    "latest_version": ver or "system",
                    "executable": sys_exif,
                    "python": "",
                    "src_dir": str(Path(sys_exif).parent),
                }
            if not shutil.which("perl"):
                if is_termux():
                    raise RuntimeError("Perl or ExifTool is required on Termux. Install via: pkg install exiftool perl")
                raise RuntimeError("Perl (or system package `libimage-exiftool-perl`) is required to run ExifTool on Linux/macOS.")
            if pinned_ver:
                ver = pinned_ver
                self._append_log(tool.id, f"Installing pinned ExifTool {ver}...")
            else:
                ver = _http_get_bytes("https://exiftool.org/ver.txt", timeout=15, allowed_hosts=EXIFTOOL_DOWNLOAD_HOSTS).decode("utf-8", errors="replace").strip()
                if not re.match(r"^\d+\.\d+$", ver):
                    raise RuntimeError("Could not determine latest ExifTool version.")
            tar_name = f"Image-ExifTool-{ver}.tar.gz"
            pinned_sha = _lookup_pinned_sha256(spec, tar_name)
            if self._strict_checksums_enabled() and not pinned_sha:
                raise RuntimeError(f"Strict checksum policy blocked {tool.name}: no pinned SHA-256 configured for {tar_name}.")
            candidates = [
                f"https://sourceforge.net/projects/exiftool/files/{tar_name}/download",
                f"https://exiftool.org/{tar_name}",
            ]
            tar_path = install_dir / tar_name
            extract_dir = install_dir / "app"
            last_err: Exception | None = None
            for dl_url in candidates:
                try:
                    self._append_log(tool.id, f"Downloading {dl_url}...")
                    _download_file(
                        dl_url,
                        tar_path,
                        lambda m: self._append_log(tool.id, m),
                        expected_sha256=pinned_sha,
                        validator=_verify_archive_structure,
                        allowed_hosts=EXIFTOOL_DOWNLOAD_HOSTS,
                    )
                    _safe_extract_archive(tar_path, extract_dir)
                    tar_path.unlink(missing_ok=True)
                    last_err = None
                    break
                except Exception as exc:
                    tar_path.unlink(missing_ok=True)
                    remove_tree_robust(extract_dir)
                    last_err = exc
            if last_err is not None:
                raise last_err
            exe_path = next((p for p in extract_dir.rglob("exiftool") if p.is_file() and p.parent.name.startswith("Image-ExifTool-")), None)
            if not exe_path:
                raise RuntimeError("exiftool script not found in downloaded tarball.")
            chmod_executable(exe_path)
            return {
                "version": ver,
                "latest_version": ver,
                "executable": str(exe_path),
                "python": "",
                "src_dir": str(exe_path.parent),
                "checksum_source": "pinned_sha256" if pinned_sha else "archive_crc",
            }

        # Windows standalone ZIP
        version = ""
        is_64 = "64" in platform.machine() or platform.architecture()[0] == "64bit"
        arch = "64" if is_64 else "32"
        candidates = []

        if pinned_ver:
            version = pinned_ver
            self._append_log(tool.id, f"Installing pinned ExifTool {version} (Windows {arch}-bit)...")
        else:
            self._append_log(tool.id, "Checking latest ExifTool Windows package at exiftool.org...")
            try:
                html = _http_get_bytes("https://exiftool.org/", timeout=20, allowed_hosts=EXIFTOOL_DOWNLOAD_HOSTS).decode("utf-8", errors="replace")
                sf_matches = re.findall(
                    rf'href=["\'](https://sourceforge\.net/projects/exiftool/files/exiftool-(\d+\.\d+)_{arch}\.zip/download)["\']',
                    html,
                    re.IGNORECASE,
                )
                if sf_matches:
                    candidates.append(sf_matches[0][0])
                    version = sf_matches[0][1]
            except Exception as exc:
                self._append_log(tool.id, f"exiftool.org index check failed ({exc}); trying ver.txt...")

            if not version:
                try:
                    ver_txt = _http_get_bytes("https://exiftool.org/ver.txt", timeout=15, allowed_hosts=EXIFTOOL_DOWNLOAD_HOSTS).decode("utf-8", errors="replace").strip()
                    if re.match(r"^\d+\.\d+$", ver_txt):
                        version = ver_txt
                except Exception as exc:
                    self._append_log(tool.id, f"ver.txt lookup failed ({exc}).")

        win_zip_name = f"exiftool-{version}_{arch}.zip" if version else ""
        pinned_sha = _lookup_pinned_sha256(spec, win_zip_name) if win_zip_name else ""
        if self._strict_checksums_enabled() and not pinned_sha:
            raise RuntimeError(f"Strict checksum policy blocked {tool.name}: no pinned SHA-256 configured for {win_zip_name or 'Windows ZIP'}.")

        if version:
            sf_url = f"https://sourceforge.net/projects/exiftool/files/{win_zip_name}/download"
            if sf_url not in candidates:
                candidates.append(sf_url)
            candidates.append(f"https://exiftool.org/{win_zip_name}")

        if not candidates:
            raise RuntimeError("Could not locate ExifTool Windows ZIP URL on exiftool.org.")

        zip_path = install_dir / f"exiftool-{version or 'latest'}.zip"
        extract_dir = install_dir / "app"
        last_err = None
        for dl_url in candidates:
            try:
                self._append_log(tool.id, f"Downloading {dl_url}...")
                _download_file(
                    dl_url,
                    zip_path,
                    lambda m: self._append_log(tool.id, m),
                    expected_sha256=pinned_sha,
                    validator=_verify_archive_structure,
                    allowed_hosts=EXIFTOOL_DOWNLOAD_HOSTS,
                )
                self._append_log(tool.id, "Extracting ExifTool archive...")
                _safe_extract_zip(zip_path, extract_dir)
                zip_path.unlink(missing_ok=True)
                last_err = None
                break
            except Exception as exc:
                zip_path.unlink(missing_ok=True)
                remove_tree_robust(extract_dir)
                last_err = exc
                self._append_log(tool.id, f"Download attempt failed ({exc}); trying next mirror...")
        if last_err is not None:
            raise last_err

        exe_path = None
        for name in ("exiftool(-k).exe", "exiftool.exe"):
            for cand in extract_dir.rglob(name):
                if cand.is_file():
                    exe_path = cand
                    break
            if exe_path:
                break
        if not exe_path:
            raise RuntimeError("exiftool executable not found in downloaded ZIP.")

        if exe_path.name == "exiftool(-k).exe":
            renamed = exe_path.with_name("exiftool.exe")
            exe_path.rename(renamed)
            exe_path = renamed

        return {
            "version": version,
            "latest_version": version,
            "executable": str(exe_path),
            "python": "",
            "src_dir": str(exe_path.parent),
            "checksum_source": "pinned_sha256" if pinned_sha else "archive_crc",
        }

    def _create_venv(self, tool_id: str, venv_dir: Path, prefer_older: bool = False, *, py_base: str | None = None) -> Path:
        py_exec = py_base or find_best_python(prefer_older=prefer_older)
        uv_exe = shutil.which("uv")
        rc = 1
        last_line = ""
        termux = is_termux()
        if uv_exe:
            self._append_log(tool_id, f"Creating isolated Python venv using uv + {py_exec}...")
            uv_venv_cmd = [uv_exe, "venv", "--seed"]
            if termux:
                uv_venv_cmd.append("--system-site-packages")
            uv_venv_cmd.extend(["--python", py_exec, str(venv_dir)])
            rc, last_line = self._run_cmd(
                tool_id,
                uv_venv_cmd,
                timeout=120,
                env_extra={"UV_CACHE_DIR": str(self.uv_cache_dir)},
            )
            if rc != 0:
                remove_tree_robust(venv_dir)
        if rc != 0:
            self._append_log(tool_id, f"Creating isolated Python venv using {py_exec}...")
            py_venv_cmd = [py_exec, "-m", "venv"]
            if termux:
                py_venv_cmd.append("--system-site-packages")
            py_venv_cmd.append(str(venv_dir))
            rc, last_line = self._run_cmd(tool_id, py_venv_cmd, timeout=150)
        if rc != 0:
            hint = "On Termux run: pkg install python" if termux else "On Debian/Ubuntu install python3-venv."
            raise RuntimeError(f"Failed to create virtual environment ({last_line or f'exit {rc}'}). {hint}")
        venv_py = venv_bin(venv_dir, "python")
        if not venv_py.exists():
            raise RuntimeError(f"Virtual environment python missing at {venv_py}")
        pip_ver = _venv_pip_version_tuple(venv_py)
        if pip_ver is None or pip_ver < (23, 0):
            self._run_cmd(tool_id, [str(venv_py), "-m", "pip", "install", "--no-input", "--upgrade", "pip", "wheel"], timeout=180)
        return venv_py

    def _install_pypi_venv(self, tool: ToolSpec) -> dict[str, Any]:
        spec = tool.install_spec
        package = spec["package"]
        exe_name = spec["exe_name"]
        install_timeout = int(spec.get("install_timeout") or 420)
        install_dir = self.tools_dir / tool.id
        venv_dir = install_dir / "venv"
        remove_tree_robust(install_dir)
        install_dir.mkdir(parents=True, exist_ok=True)

        py_base = find_best_python(prefer_older=bool(spec.get("prefer_older_python")))
        py_ver = _python_minor_version(py_base)
        pin = resolve_tool_pin(spec, py_version=py_ver)
        pinned_ver = _validate_pin_version(pin["version"]) if pin["version"] else ""
        if self._strict_checksums_enabled() and not pinned_ver:
            raise RuntimeError(f"Strict checksum policy blocked {tool.name}: package version must be pinned.")
        pkg_spec = f"{package}=={pinned_ver}" if pinned_ver else package

        venv_py = self._create_venv(tool.id, venv_dir, py_base=py_base)
        uv_exe = shutil.which("uv")
        rc = 1
        last_line = ""
        if uv_exe:
            self._append_log(tool.id, f"Installing {pkg_spec} via uv pip (timeout {install_timeout}s)...")
            uv_cmd = [uv_exe, "pip", "install", "--python", str(venv_py)]
            if not pinned_ver:
                uv_cmd.append("--upgrade")
            uv_cmd.append(pkg_spec)
            rc, last_line = self._run_cmd(
                tool.id,
                uv_cmd,
                timeout=install_timeout,
                env_extra={"UV_CACHE_DIR": str(self.uv_cache_dir)},
            )
        if rc != 0:
            self._append_log(tool.id, f"Installing {pkg_spec} from PyPI (timeout {install_timeout}s)...")
            pip_cmd = [str(venv_py), "-m", "pip", "install", "--no-input", "--prefer-binary", "--default-timeout=120"]
            if not pinned_ver:
                pip_cmd.append("--upgrade")
            pip_cmd.append(pkg_spec)
            rc, last_line = self._run_cmd(tool.id, pip_cmd, timeout=install_timeout)
        if rc != 0:
            hint = ""
            if is_termux():
                hint = (
                    " On Termux, many ML/native wheels (torch, onnxruntime, ctranslate2) lack Android ARM64 builds; "
                    "run `sh termux-setup.sh` to auto-configure Ubuntu ARM64 (proot-distro) with full wheel support."
                )
            raise RuntimeError(f"pip install {pkg_spec} failed (exit {rc}): {last_line}{hint}")

        exe_path = venv_bin(venv_dir, exe_name)
        version = self._probe_pip_version(venv_py, package) or pinned_ver
        return {
            "version": version or "installed",
            "latest_version": version or "installed",
            "executable": str(exe_path) if exe_path.exists() else "",
            "python": str(venv_py),
            "src_dir": "",
        }

    def _probe_pip_version(self, venv_py: Path, package: str) -> str:
        fast_ver = _venv_package_version_fast(venv_py, package)
        if fast_ver:
            return fast_ver
        try:
            proc = subprocess.run(
                [str(venv_py), "-m", "pip", "show", package],
                capture_output=True,
                text=True,
                timeout=10,
                env=build_sanitized_env(allow_network=False),
                **run_hidden_kwargs(),
            )
            for line in proc.stdout.splitlines():
                if line.lower().startswith("version:"):
                    return line.split(":", 1)[1].strip()
        except (OSError, subprocess.SubprocessError) as exc:
            logger.debug("pip show version probe failed for %s: %s", package, exc)
        return ""

    def _install_git_venv(self, tool: ToolSpec) -> dict[str, Any]:
        spec = tool.install_spec
        git_exe = shutil.which("git")
        if not git_exe:
            raise RuntimeError("Git is required to clone this tool but was not found on PATH.")

        install_dir = self.tools_dir / tool.id
        src_dir = install_dir / "src"
        venv_dir = install_dir / "venv"
        remove_tree_robust(install_dir)
        install_dir.mkdir(parents=True, exist_ok=True)

        repo_url = _validate_git_repo_url(spec["repo_url"])
        py_base = find_best_python(prefer_older=bool(spec.get("prefer_older_python")))
        py_ver = _python_minor_version(py_base)
        pin = resolve_tool_pin(spec, py_version=py_ver)
        pinned_ref = _validate_git_ref(pin["ref"]) if pin["ref"] else ""
        pinned_commit = _validate_git_commit(pin["commit"]) if pin["commit"] else ""
        if self._strict_checksums_enabled() and not pinned_commit:
            raise RuntimeError(f"Strict checksum policy blocked {tool.name}: an exact 40-hex commit pin is required.")
        git_prefix = [
            git_exe,
            "-c", "protocol.file.allow=never",
            "-c", "protocol.ext.allow=never",
            "-c", "core.fsmonitor=false",
            "-c", "core.symlinks=false",
            "-c", "submodule.recurse=false",
            "-c", f"core.hooksPath={os.devnull}",
            "-c", "credential.helper=",
        ]
        if IS_WINDOWS:
            git_prefix.extend(["-c", "core.longpaths=true"])

        last_err = ""
        rc = 1
        for attempt in range(2):
            if pinned_ref:
                self._append_log(tool.id, f"Cloning {repo_url} at pinned ref {pinned_ref} (--depth 1)...")
                clone_cmd = [*git_prefix, "clone", "--depth", "1", "--branch", pinned_ref, "--single-branch", "--", repo_url, str(src_dir)]
                rc, last_err = self._run_cmd(tool.id, clone_cmd, timeout=240)
            elif pinned_commit:
                self._append_log(tool.id, f"Fetching {repo_url} at pinned commit {pinned_commit[:12]} (--depth 1)...")
                rc, last_err = self._run_cmd(tool.id, [*git_prefix, "init", str(src_dir)], timeout=60)
                if rc == 0:
                    rc, last_err = self._run_cmd(tool.id, [*git_prefix, "-C", str(src_dir), "remote", "add", "origin", repo_url], timeout=60)
                if rc == 0:
                    rc, last_err = self._run_cmd(tool.id, [*git_prefix, "-C", str(src_dir), "fetch", "--depth", "1", "origin", pinned_commit], timeout=240)
                if rc == 0:
                    rc, last_err = self._run_cmd(tool.id, [*git_prefix, "-C", str(src_dir), "checkout", "--detach", "FETCH_HEAD"], timeout=120)
            else:
                self._append_log(tool.id, f"Cloning {repo_url} (--depth 1)...")
                clone_cmd = [*git_prefix, "clone", "--depth", "1", "--single-branch", "--", repo_url, str(src_dir)]
                rc, last_err = self._run_cmd(tool.id, clone_cmd, timeout=240)
            if rc == 0:
                break
            if attempt == 0:
                remove_tree_robust(src_dir)
                self._append_log(tool.id, "Retrying git clone after transient error…")
                time.sleep(2)
        if rc != 0:
            raise RuntimeError(f"git clone failed (exit {rc}): {last_err or 'check network / proxy / Git SSL settings'}")

        full_commit = ""
        try:
            cproc = subprocess.run(
                [*git_prefix, "-C", str(src_dir), "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                timeout=10,
                env=build_sanitized_env(allow_network=False),
                **run_hidden_kwargs(),
            )
            if cproc.returncode == 0 and cproc.stdout.strip():
                full_commit = cproc.stdout.strip().lower()
        except (OSError, subprocess.SubprocessError) as exc:
            logger.debug("git rev-parse failed for %s: %s", tool.id, exc)

        if pinned_commit:
            if full_commit != pinned_commit:
                raise RuntimeError(
                    f"Pinned commit mismatch for {tool.name}: got {full_commit[:12] or 'unknown'}, expected {pinned_commit[:12]}."
                )
            self._append_log(tool.id, f"Verified pinned commit {pinned_commit[:12]}.")

        if src_dir.is_dir():
            src_root = src_dir.resolve()
            for item in src_dir.rglob("*"):
                if item.is_symlink() and not is_within(item.resolve(), src_root):
                    raise RuntimeError(f"Unsafe symlink escaping repository detected in {tool.name}: {item.name}")
            entry_cfg = spec.get("entry_script", "")
            if entry_cfg and (src_dir / entry_cfg).is_symlink():
                raise RuntimeError(f"Refusing symlinked entry script in {tool.name}: {entry_cfg}")

        version_label = pinned_ref or (full_commit[:7] if full_commit else "latest")

        venv_py = self._create_venv(tool.id, venv_dir, prefer_older=bool(spec.get("prefer_older_python")), py_base=py_base)
        mode = spec.get("pip_install_mode")
        exe_path = Path("")
        if mode == "requirements":
            req_file = src_dir / spec.get("requirements_file", "requirements.txt")
            if req_file.exists():
                self._append_log(tool.id, f"Installing dependencies from {req_file.name}...")
                rc, last_err = self._run_cmd(
                    tool.id,
                    [str(venv_py), "-m", "pip", "install", "--no-input", "--prefer-binary", "--default-timeout=120", "-r", str(req_file)],
                    cwd=src_dir,
                    timeout=480,
                )
                if rc != 0:
                    if self._strict_checksums_enabled():
                        raise RuntimeError(
                            f"Strict checksum policy blocked unpinned dependency fallback for {tool.name} (exit {rc}): {last_err}"
                        )
                    self._append_log(tool.id, "Pinned requirements failed; retrying with unpinned package names...")
                    relaxed = self._relax_requirements(req_file)
                    relaxed_path = install_dir / "requirements_relaxed.txt"
                    relaxed_path.write_text("\n".join(relaxed) + "\n", encoding="utf-8")
                    rc2, last_err2 = self._run_cmd(
                        tool.id,
                        [str(venv_py), "-m", "pip", "install", "--no-input", "--prefer-binary", "--default-timeout=120", "-r", str(relaxed_path)],
                        cwd=src_dir,
                        timeout=480,
                    )
                    if rc2 != 0:
                        raise RuntimeError(
                            f"Dependency install failed (exit {rc2}): {last_err2}. "
                            f"On Python {platform.python_version()}, consider installing Python 3.11 or 3.12."
                        )
            entry_script = spec.get("entry_script", "")
            if entry_script:
                exe_path = src_dir / entry_script
        else:
            self._append_log(tool.id, "Installing package into isolated venv...")
            rc, last_err = self._run_cmd(
                tool.id,
                [str(venv_py), "-m", "pip", "install", "--no-input", "--prefer-binary", "--default-timeout=120", "."],
                cwd=src_dir,
                timeout=480,
            )
            if rc != 0:
                req_file = src_dir / "requirements.txt"
                if req_file.exists():
                    rc, last_err = self._run_cmd(
                        tool.id,
                        [str(venv_py), "-m", "pip", "install", "--no-input", "--prefer-binary", "--default-timeout=120", "-r", str(req_file)],
                        cwd=src_dir,
                        timeout=480,
                    )
                if rc != 0:
                    raise RuntimeError(f"pip install failed (exit {rc}): {last_err}")
            exe_name = spec.get("exe_name", "")
            if exe_name:
                exe_path = venv_bin(venv_dir, exe_name)

        return {
            "version": version_label,
            "latest_version": version_label,
            "executable": str(exe_path) if exe_path.exists() else "",
            "python": str(venv_py),
            "src_dir": str(src_dir),
            "commit": full_commit,
            "checksum_source": "git_commit_sha" if pinned_commit else "venv_module",
        }

    def _relax_requirements(self, req_file: Path) -> list[str]:
        out: list[str] = []
        for raw in req_file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            pkg = re.split(r"[=<>!~;]", line, maxsplit=1)[0].strip()
            if pkg:
                out.append(pkg)
        return out

    def _install_go_package(self, tool: ToolSpec) -> dict[str, Any]:
        spec = tool.install_spec
        go_pkg = spec["go_package"]
        exe_name = exe_filename(spec["exe_name"])
        go_exe = shutil.which("go")
        if not go_exe:
            raise RuntimeError("Go is required to install this tool but was not found on PATH.")
        install_dir = self.tools_dir / tool.id
        bin_dir = install_dir / "bin"
        remove_tree_robust(install_dir)
        bin_dir.mkdir(parents=True, exist_ok=True)
        self._append_log(tool.id, f"Installing {go_pkg} via go install...")
        rc, last_err = self._run_cmd(
            tool.id,
            [go_exe, "install", "-v", go_pkg],
            timeout=360,
            env_extra={"GOBIN": str(bin_dir)},
        )
        dest_exe = bin_dir / exe_name
        if rc != 0 or not dest_exe.exists():
            raise RuntimeError(f"go install failed (exit {rc}): {last_err}")
        chmod_executable(dest_exe)
        pin = resolve_tool_pin(spec)
        ver = pin["version"] or (go_pkg.rsplit("@", 1)[1] if "@" in go_pkg else "go-latest")
        return {
            "version": ver,
            "latest_version": ver,
            "executable": str(dest_exe),
            "python": "",
            "src_dir": "",
        }

    def _verify_installed_tool(
        self,
        tool: ToolSpec,
        info: dict[str, Any],
        *,
        record_baseline: bool = False,
    ) -> dict[str, Any]:
        spec = tool.install_spec
        is_system = info.get("version") == "system"
        if tool.install_type in ("github_release_zip", "go_install", "exiftool_zip"):
            exe_str = str(info.get("executable") or "")
            if not exe_str:
                raise RuntimeError(f"{tool.name} executable path is missing.")
            exe_path = Path(exe_str)
            if not is_system and exe_path.is_symlink():
                raise RuntimeError(f"{tool.name} executable must not be a symlink: {exe_path.name}")
            sha = _verify_executable_file(exe_path)
            recorded_sha = _parse_sha256_digest(info.get("binary_sha256"))
            if not record_baseline and recorded_sha and not hmac.compare_digest(sha, recorded_sha):
                raise RuntimeError(
                    f"{tool.name} binary integrity check failed (SHA-256 mismatch — file modified after install). Reinstall from Downloads."
                )
            bin_dir = exe_path.parent
            raw_extras = info.get("extra_binary_sha256")
            recorded_extras: dict[str, Any] = raw_extras if isinstance(raw_extras, dict) else {}
            extra_hashes: dict[str, str] = {}
            for extra_name in spec.get("also_copy_exes") or []:
                extra_file = exe_filename(extra_name)
                extra_path = bin_dir / extra_file
                if extra_path.exists() or extra_path.is_symlink():
                    if not is_system and extra_path.is_symlink():
                        raise RuntimeError(f"{tool.name} helper binary must not be a symlink: {extra_file}")
                    extra_sha = _verify_executable_file(extra_path)
                    rec_extra = _parse_sha256_digest(recorded_extras.get(extra_file))
                    if not record_baseline and rec_extra and not hmac.compare_digest(extra_sha, rec_extra):
                        raise RuntimeError(
                            f"{tool.name} helper binary {extra_file} integrity check failed (SHA-256 mismatch). Reinstall from Downloads."
                        )
                    extra_hashes[extra_file] = extra_sha
            updated = {
                **info,
                "verified": True,
                "verified_at": _now_iso(),
                "binary_sha256": sha,
            }
            if extra_hashes:
                updated["extra_binary_sha256"] = extra_hashes
            return updated
        if tool.install_type in ("pypi_venv", "git_venv"):
            py_str = str(info.get("python") or "")
            if not py_str:
                raise RuntimeError(f"{tool.name} virtual environment Python is missing.")
            py_path = Path(py_str)
            _verify_executable_file(py_path)
            exe_str = str(info.get("executable") or "")
            if exe_str:
                ep = Path(exe_str)
                if not ep.is_file() or ep.stat().st_size <= 0:
                    raise RuntimeError(f"{tool.name} entry executable missing or empty: {ep.name}")
            entry_script = spec.get("entry_script", "")
            src_str = str(info.get("src_dir") or "")
            entry_sha = ""
            if entry_script:
                es = Path(src_str) / entry_script if src_str else Path(entry_script)
                if es.is_symlink():
                    raise RuntimeError(f"{tool.name} entry script must not be a symlink: {entry_script}")
                if not es.is_file() or es.stat().st_size <= 0:
                    raise RuntimeError(f"{tool.name} entry script missing or empty: {entry_script}")
                entry_sha = _sha256_file(es)
                recorded_es = _parse_sha256_digest(info.get("entry_script_sha256"))
                if not record_baseline and recorded_es and not hmac.compare_digest(entry_sha, recorded_es):
                    raise RuntimeError(
                        f"{tool.name} entry script integrity check failed (SHA-256 mismatch — file modified after install). Reinstall from Downloads."
                    )
            mod_name = str(spec.get("module") or "").strip()
            if mod_name:
                has_mod = _venv_has_module_fast(py_path, mod_name)
                if not has_mod:
                    try:
                        proc = subprocess.run(
                            [str(py_path), "-c", "import importlib.util, sys; sys.exit(0 if importlib.util.find_spec(sys.argv[1]) else 1)", mod_name],
                            capture_output=True,
                            timeout=10,
                            env=build_sanitized_env(allow_network=False),
                            **run_hidden_kwargs(),
                        )
                        has_mod = proc.returncode == 0
                    except Exception:
                        has_mod = False
                if not has_mod:
                    raise RuntimeError(f"{tool.name} module '{mod_name}' is missing in its isolated venv.")
            updated = {
                **info,
                "verified": True,
                "verified_at": _now_iso(),
                "checksum_source": info.get("checksum_source") or "venv_module",
            }
            if entry_sha:
                updated["entry_script_sha256"] = entry_sha
            return updated
        return {**info, "verified": True, "verified_at": _now_iso()}

    def verify_before_run(self, tool_id: str) -> dict[str, Any]:
        """Fail-closed tamper and containment check invoked before executing an installed tool."""
        tool = get_tool(tool_id)
        if not tool:
            raise ValueError(f"Unknown tool: {tool_id}")
        cur = self.get_status(tool_id)
        if tool.install_type == "builtin":
            return cur
        if cur.get("status") != "installed":
            raise RuntimeError(f"{tool.name} is not installed yet. Install it first from the tool page or Downloads tab.")

        def _mark_tampered(msg: str) -> None:
            with self._lock:
                self._state[tool_id] = {**self._state.get(tool_id, {}), "status": "failed", "verified": False, "error": msg}
                self._save_state()
                failed_state = dict(self._state[tool_id])
            self._broadcast({"type": "install_state", "tool_id": tool_id, "state": failed_state})
            raise RuntimeError(msg)

        is_system = cur.get("version") == "system"
        tool_root = (self.tools_dir / tool.id).resolve()
        exe_str = str(cur.get("executable") or "")
        exe_path = Path(exe_str) if exe_str else None
        spec = tool.install_spec
        entry_script = str(spec.get("entry_script") or "")
        src_str = str(cur.get("src_dir") or "")
        es_path = (Path(src_str) / entry_script if src_str else Path(entry_script)) if entry_script else None

        if not is_system and tool_root.exists():
            if tool.install_type in ("github_release_zip", "go_install", "exiftool_zip") and exe_path is not None:
                if exe_path.is_symlink() or not is_within(exe_path, tool_root):
                    _mark_tampered(f"{tool.name} executable escapes its isolated tool directory or is a symlink.")
            if es_path is not None:
                if es_path.is_symlink() or not is_within(es_path, tool_root):
                    _mark_tampered(f"{tool.name} entry script escapes its isolated tool directory or is a symlink.")

        recorded_bin = _parse_sha256_digest(cur.get("binary_sha256"))
        if recorded_bin:
            if exe_path is None or exe_path.is_symlink() or not exe_path.is_file():
                _mark_tampered(f"{tool.name} executable is missing or replaced with a symlink. Reinstall from Downloads.")
            assert_exe = exe_path
            if assert_exe is not None and not hmac.compare_digest(_sha256_file(assert_exe), recorded_bin):
                _mark_tampered(
                    f"{tool.name} binary integrity check failed (SHA-256 mismatch — file modified after install). Reinstall from Downloads."
                )

        recorded_extras = cur.get("extra_binary_sha256")
        if isinstance(recorded_extras, dict) and exe_path is not None:
            for extra_name, raw_hash in recorded_extras.items():
                want_hash = _parse_sha256_digest(raw_hash)
                if not want_hash:
                    continue
                extra_path = exe_path.parent / str(extra_name)
                if extra_path.is_symlink() or not extra_path.is_file() or not hmac.compare_digest(_sha256_file(extra_path), want_hash):
                    _mark_tampered(
                        f"{tool.name} helper binary {extra_name} integrity check failed (SHA-256 mismatch). Reinstall from Downloads."
                    )

        recorded_es = _parse_sha256_digest(cur.get("entry_script_sha256"))
        if recorded_es:
            if es_path is None or es_path.is_symlink() or not es_path.is_file() or not hmac.compare_digest(_sha256_file(es_path), recorded_es):
                _mark_tampered(
                    f"{tool.name} entry script integrity check failed (SHA-256 mismatch — file modified after install). Reinstall from Downloads."
                )

        if self._strict_checksums_enabled() and not is_system:
            if tool.install_type in ("github_release_zip", "go_install", "exiftool_zip") and not recorded_bin:
                raise RuntimeError(f"{tool.name} has no recorded integrity baseline under strict checksum policy. Run Verify Files or Reinstall.")
            if tool.install_type == "git_venv" and entry_script and not recorded_es:
                raise RuntimeError(f"{tool.name} has no recorded integrity baseline under strict checksum policy. Run Verify Files or Reinstall.")
        return cur

    def verify_installed(self, tool_id: str | None = None) -> dict[str, Any]:
        targets = [get_tool(tool_id)] if tool_id else list(TOOLS)
        ok_list: list[str] = []
        failed: dict[str, str] = {}
        checked = 0
        updates: list[tuple[str, dict[str, Any]]] = []
        for tool in targets:
            if not tool or tool.install_type == "builtin":
                continue
            cur = self.get_status(tool.id)
            if cur.get("status") != "installed":
                continue
            checked += 1
            try:
                verified_info = self._verify_installed_tool(tool, cur)
                verified_info["error"] = ""
                updates.append((tool.id, verified_info))
                ok_list.append(tool.id)
            except Exception as exc:
                err_msg = str(exc)
                updates.append((tool.id, {**cur, "status": "failed", "verified": False, "error": err_msg}))
                failed[tool.id] = err_msg
        if updates:
            with self._lock:
                for tid, new_state in updates:
                    cur_now = self._state.get(tid, {})
                    if cur_now.get("status") != "installed" or tid in self._active or tid in self._queued:
                        continue
                    self._state[tid] = new_state
                self._save_state()
            self._broadcast({"type": "hello", "statuses": self.get_all_statuses()})
        return {"checked": checked, "ok": ok_list, "failed": failed}

    def _install_tool(self, tool: ToolSpec, *, force: bool = False) -> dict[str, Any]:
        t = tool.install_type
        if t == "github_release_zip":
            info = self._install_github_release_zip(tool)
        elif t == "go_install":
            info = self._install_go_package(tool)
        elif t == "exiftool_zip":
            info = self._install_exiftool_zip(tool)
        elif t == "pypi_venv":
            info = self._install_pypi_venv(tool)
        elif t == "git_venv":
            info = self._install_git_venv(tool)
        else:
            raise RuntimeError(f"Unsupported install type: {t}")
        self._append_log(tool.id, "Verifying installed files...")
        return self._verify_installed_tool(tool, info, record_baseline=True)

    def check_updates(self) -> dict[str, Any]:
        """Check upstream latest versions for GitHub Release tools and ExifTool concurrently."""
        targets = [t for t in TOOLS if t.install_type in ("github_release_zip", "exiftool_zip")]

        def _fetch_one(tool: ToolSpec) -> tuple[str, str, str]:
            if tool.install_type == "github_release_zip":
                repo = tool.install_spec["repo"]
                try:
                    rel = self._get_github_release(repo)
                except urllib.error.HTTPError as api_exc:
                    if api_exc.code in (403, 429):
                        rel = self._get_github_release_via_html(repo)
                    else:
                        raise
                return tool.id, str(rel.get("tag_name") or ""), ""
            ver = _http_get_bytes("https://exiftool.org/ver.txt", timeout=10, allowed_hosts=EXIFTOOL_DOWNLOAD_HOSTS).decode("utf-8", errors="replace").strip()
            return tool.id, (ver if re.match(r"^\d+\.\d+$", ver) else ""), ""

        results: dict[str, tuple[str, str]] = {}
        if targets:
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(targets))) as pool:
                fut_map = {pool.submit(_fetch_one, t): t for t in targets}
                for fut in concurrent.futures.as_completed(fut_map):
                    tool = fut_map[fut]
                    try:
                        tid, latest, err = fut.result()
                        results[tid] = (latest, err)
                    except Exception as exc:
                        results[tool.id] = ("", _friendly_net_error(exc))

        updates: dict[str, dict[str, Any]] = {}
        changed = False
        with self._lock:
            for tool in targets:
                latest, err = results.get(tool.id, ("", ""))
                if err:
                    updates[tool.id] = {"error": err}
                    continue
                if tool.install_type == "exiftool_zip" and not latest:
                    continue
                cur = self._state.get(tool.id, {})
                pin = resolve_tool_pin(tool.install_spec)
                pinned_target = pin["tag"] or pin["version"]
                target_ver = pinned_target or latest
                cur["latest_version"] = target_ver
                cur["upstream_version"] = latest
                self._state[tool.id] = cur
                changed = True
                updates[tool.id] = {
                    "current": cur.get("version", ""),
                    "latest": target_ver,
                    "upstream": latest,
                    "pinned": pinned_version_label(tool.install_spec),
                    "has_update": bool(cur.get("status") == "installed" and target_ver and cur.get("version") != target_ver),
                }
            if changed:
                self._save_state()
        return updates

    def shutdown(self) -> None:
        self._stop_event.set()


def load_json_from_bytes(raw: bytes) -> dict[str, Any]:
    import json

    data = json.loads(raw.decode("utf-8", errors="replace"))
    if not isinstance(data, dict):
        raise RuntimeError("Unexpected non-object JSON response from upstream.")
    return data
