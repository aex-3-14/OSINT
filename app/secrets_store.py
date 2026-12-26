"""Local BYOK (Bring Your Own Key) API key vault.

Keys are stored strictly locally in data/api_keys.json (gitignored, chmod 0600 on POSIX).
GET endpoints expose only masked hints — never plaintext secrets.
Keys are injected exclusively as environment variables into matching tool subprocesses.
"""

from __future__ import annotations

import base64
import ctypes
import json
import logging
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

from .platform_utils import load_json_safe, write_private_json

logger = logging.getLogger(__name__)
_DPAPI_PREFIX = "dpapi:v1:"
_CRYPTPROTECT_UI_FORBIDDEN = 0x01


def _make_dpapi_fns():
    if sys.platform != "win32":
        return None, None
    try:
        from ctypes import wintypes

        class _DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        crypt32.CryptProtectData.argtypes = [
            ctypes.POINTER(_DATA_BLOB),
            wintypes.LPCWSTR,
            ctypes.POINTER(_DATA_BLOB),
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(_DATA_BLOB),
        ]
        crypt32.CryptProtectData.restype = wintypes.BOOL
        crypt32.CryptUnprotectData.argtypes = [
            ctypes.POINTER(_DATA_BLOB),
            ctypes.POINTER(wintypes.LPWSTR),
            ctypes.POINTER(_DATA_BLOB),
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(_DATA_BLOB),
        ]
        crypt32.CryptUnprotectData.restype = wintypes.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p

        def _encrypt(plaintext: str) -> str:
            raw = plaintext.encode("utf-8")
            buf = ctypes.create_string_buffer(raw, len(raw))
            in_blob = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
            out_blob = _DATA_BLOB()
            ok = crypt32.CryptProtectData(
                ctypes.byref(in_blob),
                "OSINT API Key",
                None,
                None,
                None,
                _CRYPTPROTECT_UI_FORBIDDEN,
                ctypes.byref(out_blob),
            )
            if not ok:
                raise OSError("CryptProtectData failed.")
            try:
                cipher = ctypes.string_at(out_blob.pbData, out_blob.cbData)
            finally:
                kernel32.LocalFree(out_blob.pbData)
            return _DPAPI_PREFIX + base64.b64encode(cipher).decode("ascii")

        def _decrypt(stored: str) -> str:
            cipher = base64.b64decode(stored[len(_DPAPI_PREFIX) :].encode("ascii"))
            buf = ctypes.create_string_buffer(cipher, len(cipher))
            in_blob = _DATA_BLOB(len(cipher), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
            out_blob = _DATA_BLOB()
            ok = crypt32.CryptUnprotectData(
                ctypes.byref(in_blob),
                None,
                None,
                None,
                None,
                _CRYPTPROTECT_UI_FORBIDDEN,
                ctypes.byref(out_blob),
            )
            if not ok:
                raise OSError("CryptUnprotectData failed.")
            try:
                plain = ctypes.string_at(out_blob.pbData, out_blob.cbData)
            finally:
                kernel32.LocalFree(out_blob.pbData)
            return plain.decode("utf-8")

        # Verify DPAPI works in current process token without side effects.
        probe = _encrypt("dpapi-probe")
        if _decrypt(probe) != "dpapi-probe":
            return None, None
        return _encrypt, _decrypt
    except Exception:
        return None, None


_dpapi_encrypt_fn, _dpapi_decrypt_fn = _make_dpapi_fns()
DPAPI_ENABLED = _dpapi_encrypt_fn is not None and _dpapi_decrypt_fn is not None

KEY_SPECS: list[dict[str, Any]] = [
    {
        "env": "GITHUB_TOKEN",
        "label": "GitHub Personal Token",
        "provider": "GitHub",
        "url": "https://github.com/settings/tokens",
        "note": "Raises GitHub API download limit from 60 to 5,000 req/hr and enriches Mosint/Subfinder.",
        "group": "Core & Rate Limits",
    },
    {
        "env": "SHODAN_API_KEY",
        "label": "Shodan API Key",
        "provider": "Shodan",
        "url": "https://account.shodan.io/",
        "note": "Used by Shodan CLI, Uncover, Subfinder, theHarvester, and SpiderFoot.",
        "group": "Network & Exposure",
    },
    {
        "env": "CENSYS_API_ID",
        "label": "Censys API ID",
        "provider": "Censys",
        "url": "https://search.censys.io/account/api",
        "note": "Pair with Censys API Secret for Uncover, theHarvester, and SpiderFoot.",
        "group": "Network & Exposure",
    },
    {
        "env": "CENSYS_API_SECRET",
        "label": "Censys API Secret",
        "provider": "Censys",
        "url": "https://search.censys.io/account/api",
        "note": "Pair with Censys API ID.",
        "group": "Network & Exposure",
    },
    {
        "env": "GREYNOISE_API_KEY",
        "label": "GreyNoise Community Key",
        "provider": "GreyNoise",
        "url": "https://viz.greynoise.io/account/api-key",
        "note": "Classifies IPs as benign noise/RIOT or suspicious scanners in GreyNoise CLI.",
        "group": "Network & Exposure",
    },
    {
        "env": "PDCP_API_KEY",
        "label": "ProjectDiscovery Chaos Key",
        "provider": "ProjectDiscovery",
        "url": "https://cloud.projectdiscovery.io/",
        "note": "Free account key required by Chaos Client for passive subdomain datasets.",
        "group": "Network & Exposure",
    },
    {
        "env": "FOFA_EMAIL",
        "label": "FOFA Email",
        "provider": "FOFA",
        "url": "https://en.fofa.info/",
        "note": "Optional engine credentials for Uncover.",
        "group": "Network & Exposure",
    },
    {
        "env": "FOFA_KEY",
        "label": "FOFA API Key",
        "provider": "FOFA",
        "url": "https://en.fofa.info/",
        "note": "Pair with FOFA Email for Uncover.",
        "group": "Network & Exposure",
    },
    {
        "env": "ZOOMEYE_API_KEY",
        "label": "ZoomEye API Key",
        "provider": "ZoomEye",
        "url": "https://www.zoomeye.ai/",
        "note": "Optional engine key for Uncover.",
        "group": "Network & Exposure",
    },
    {
        "env": "NETLAS_API_KEY",
        "label": "Netlas API Key",
        "provider": "Netlas",
        "url": "https://app.netlas.io/",
        "note": "Optional engine key for Uncover.",
        "group": "Network & Exposure",
    },
    {
        "env": "CRIMINALIP_API_KEY",
        "label": "CriminalIP API Key",
        "provider": "CriminalIP",
        "url": "https://www.criminalip.io/",
        "note": "Optional engine key for Uncover.",
        "group": "Network & Exposure",
    },
    {
        "env": "HUNTER_API_KEY",
        "label": "Hunter.io API Key",
        "provider": "Hunter.io",
        "url": "https://hunter.io/api-keys",
        "note": "Used by Mosint, theHarvester, and SpiderFoot for email discovery.",
        "group": "Email & Identity",
    },
    {
        "env": "HIBP_API_KEY",
        "label": "Have I Been Pwned Key",
        "provider": "HIBP",
        "url": "https://haveibeenpwned.com/API/Key",
        "note": "Optional breach lookup key for Mosint and h8mail.",
        "group": "Email & Identity",
    },
    {
        "env": "EMAILREP_API_KEY",
        "label": "EmailRep API Key",
        "provider": "EmailRep",
        "url": "https://emailrep.io/key",
        "note": "Optional reputation lookup key for Mosint.",
        "group": "Email & Identity",
    },
    {
        "env": "LEAKCHECK_API_KEY",
        "label": "LeakCheck API Key",
        "provider": "LeakCheck",
        "url": "https://leakcheck.io/",
        "note": "Optional leak lookup key for Mosint.",
        "group": "Email & Identity",
    },
    {
        "env": "OTX_API_KEY",
        "label": "AlienVault OTX Key",
        "provider": "OTX",
        "url": "https://otx.alienvault.com/api",
        "note": "Free threat-intelligence key for theHarvester and SpiderFoot.",
        "group": "Threat Intel",
    },
    {
        "env": "NUMVERIFY_API_KEY",
        "label": "Numverify API Key",
        "provider": "Numverify",
        "url": "https://numverify.com/",
        "note": "Optional carrier enrichment key for PhoneInfoga.",
        "group": "Email & Identity",
    },
    {
        "env": "VLM_API_KEY",
        "label": "BYOK AI / VLM API Key",
        "provider": "OpenAI-compatible LLM/VLM",
        "url": "https://platform.openai.com/api-keys",
        "note": "Optional key used only when you manually trigger BYOK VLM cross-check in Geo-Photo Studio or BYOK AI synthesis in Telegram (OFF by default).",
        "group": "Optional BYOK AI / VLM",
    },
    {
        "env": "CHATCRAWLER_API_KEY",
        "label": "ChatCrawler API Key",
        "provider": "ChatCrawler",
        "url": "https://chatcrawler.app",
        "note": "BYOK key for your official ChatCrawler API access (author posts, username history, public group activity). Set endpoint URL in the Telegram tab.",
        "group": "Telegram OSINT (BYOK)",
    },
    {
        "env": "TELEMETRY_API_KEY",
        "label": "Telemetry Telegram Data API Key",
        "provider": "Telemetry",
        "url": "https://www.telemetryapp.io",
        "note": "BYOK key for Telemetry Pro/Enterprise Telegram Data API (boolean full-text search & analytics). Set endpoint URL in the Telegram tab.",
        "group": "Telegram OSINT (BYOK)",
    },
    {
        "env": "TGDEN_API_KEY",
        "label": "tgden API Key (Optional)",
        "provider": "tgden",
        "url": "https://tgden.com",
        "note": "Optional BYOK key for tgden commercial endpoints. Hosted MCP (https://tgden.com/api/mcp) is keyless by default.",
        "group": "Telegram OSINT (BYOK)",
    },
    {
        "env": "TGSCAN_API_KEY",
        "label": "tgscan API Key (Optional)",
        "provider": "tgscan",
        "url": "https://github.com/tgscan/tgscan",
        "note": "Optional token for your self-hosted tgscan full-text search API (https://github.com/tgscan/tgscan, GPL-3.0). Set endpoint URL in the Telegram tab.",
        "group": "Telegram OSINT (BYOK)",
    },
    {
        "env": "TGSTAT_API_KEY",
        "label": "TGStat API Token",
        "provider": "TGStat",
        "url": "https://api.tgstat.ru/docs/ru/start/intro.html",
        "note": "Personal token for official TGStat API (https://api.tgstat.ru): channel stats (free for 2 owned channels), post search, mentions/forwards, and free /usage/stat check.",
        "group": "Telegram OSINT (BYOK)",
    },
]

KEY_SPEC_MAP: dict[str, dict[str, Any]] = {k["env"]: k for k in KEY_SPECS}


def _mask_hint(secret: str) -> str:
    if not secret:
        return ""
    if len(secret) <= 6:
        return "••••"
    return f"••••{secret[-4:]}"


class KeyStore:
    """Thread-safe local BYOK API key store with masked inspection and log redaction."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._keys: dict[str, dict[str, str]] = {}
        self._unreadable: dict[str, dict[str, str]] = {}
        self._load()

    def _load(self) -> None:
        raw = load_json_safe(self.path, {})
        needs_resave = False
        if isinstance(raw, dict):
            for env_name, entry in raw.items():
                if env_name not in KEY_SPEC_MAP:
                    continue
                if isinstance(entry, str):
                    val_raw = entry.strip()
                    updated_at = ""
                elif isinstance(entry, dict):
                    val_raw = str(entry.get("value") or "").strip()
                    updated_at = str(entry.get("updated_at") or "")
                else:
                    continue
                if not val_raw:
                    continue
                if val_raw.startswith(_DPAPI_PREFIX):
                    if _dpapi_decrypt_fn is None:
                        self._unreadable[env_name] = {"value": val_raw, "updated_at": updated_at}
                        continue
                    try:
                        val = _dpapi_decrypt_fn(val_raw).strip()
                    except Exception:
                        self._unreadable[env_name] = {"value": val_raw, "updated_at": updated_at}
                        continue
                    if not val:
                        self._unreadable[env_name] = {"value": val_raw, "updated_at": updated_at}
                        continue
                else:
                    val = val_raw
                    if DPAPI_ENABLED:
                        needs_resave = True
                self._keys[env_name] = {"value": val, "updated_at": updated_at}
        if needs_resave:
            try:
                self._save()
            except (OSError, RuntimeError) as exc:
                # Leave the original file intact if DPAPI migration fails transiently.
                logger.warning("DPAPI migration resave failed transiently; leaving original key file intact: %s", exc)

    def _save(self) -> None:
        if DPAPI_ENABLED and _dpapi_encrypt_fn is not None:
            disk_data: dict[str, dict[str, str]] = dict(self._unreadable)
            for env_name, entry in self._keys.items():
                val = entry.get("value", "")
                if val:
                    try:
                        stored_val = _dpapi_encrypt_fn(val)
                    except Exception as exc:
                        raise RuntimeError(f"Failed to encrypt API key '{env_name}' with Windows DPAPI.") from exc
                else:
                    stored_val = ""
                disk_data[env_name] = {"value": stored_val, "updated_at": entry.get("updated_at", "")}
            write_private_json(self.path, disk_data, private=True)
        else:
            disk_data = dict(self._unreadable)
            disk_data.update(self._keys)
            write_private_json(self.path, disk_data, private=True)

    def list_public(self) -> list[dict[str, Any]]:
        """Return safe metadata with masked hints (never plaintext secret values)."""
        with self._lock:
            out: list[dict[str, Any]] = []
            for spec in KEY_SPECS:
                entry = self._keys.get(spec["env"])
                val = entry["value"] if entry else ""
                out.append(
                    {
                        **spec,
                        "configured": bool(val),
                        "hint": _mask_hint(val),
                        "updated_at": entry["updated_at"] if entry else "",
                    }
                )
            return out

    def configured_set(self) -> set[str]:
        with self._lock:
            return {k for k, v in self._keys.items() if v.get("value")}

    def get(self, env_name: str) -> str:
        with self._lock:
            entry = self._keys.get(env_name)
            return entry["value"] if entry else ""

    def env_for_keys(self, key_names: list[str]) -> dict[str, str]:
        """Return {ENV_NAME: value} strictly for the requested keys that are configured."""
        if not key_names:
            return {}
        with self._lock:
            out: dict[str, str] = {}
            for name in key_names:
                entry = self._keys.get(name)
                if entry and entry.get("value"):
                    out[name] = entry["value"]
            return out

    def update(self, patch: dict[str, Any]) -> list[dict[str, Any]]:
        """Update or clear keys. Empty string clears a key; non-empty replaces it."""
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with self._lock:
            prev_keys = dict(self._keys)
            prev_unreadable = dict(self._unreadable)
            try:
                for env_name, raw_val in patch.items():
                    if env_name not in KEY_SPEC_MAP:
                        raise ValueError(f"Unsupported API key name: {env_name}")
                    if raw_val is None:
                        continue
                    val = str(raw_val).strip()
                    if not val:
                        self._keys.pop(env_name, None)
                        self._unreadable.pop(env_name, None)
                    else:
                        if len(val) > 512:
                            raise ValueError(f"API key {env_name} is too long.")
                        if any(ch in val for ch in ("\n", "\r", "\x00")):
                            raise ValueError(f"Invalid characters in {env_name}.")
                        self._keys[env_name] = {"value": val, "updated_at": now}
                        self._unreadable.pop(env_name, None)
                self._save()
            except Exception:
                self._keys = prev_keys
                self._unreadable = prev_unreadable
                raise
        return self.list_public()

    def delete(self, env_name: str) -> bool:
        if env_name not in KEY_SPEC_MAP:
            raise ValueError(f"Unsupported API key name: {env_name}")
        with self._lock:
            existed = env_name in self._keys or env_name in self._unreadable
            if existed:
                prev_keys = dict(self._keys)
                prev_unreadable = dict(self._unreadable)
                self._keys.pop(env_name, None)
                self._unreadable.pop(env_name, None)
                try:
                    self._save()
                except Exception:
                    self._keys = prev_keys
                    self._unreadable = prev_unreadable
                    raise
            return existed

    def clear_all(self) -> int:
        """Delete all saved BYOK API keys from memory and disk."""
        with self._lock:
            prev_keys = dict(self._keys)
            prev_unreadable = dict(self._unreadable)
            count = len(self._keys) + len(self._unreadable)
            self._keys.clear()
            self._unreadable.clear()
            try:
                self._save()
            except Exception:
                self._keys = prev_keys
                self._unreadable = prev_unreadable
                raise
            return count

    def redact(self, line: str) -> str:
        """Mask configured API keys (raw, URL-encoded, JSON-escaped, or truncated prefixes) in logs."""
        if not line:
            return line
        with self._lock:
            secrets_list = sorted(
                {e["value"] for e in self._keys.values() if len(e.get("value", "")) >= 6},
                key=len,
                reverse=True,
            )
        out = line
        for sec in secrets_list:
            variants: list[str] = [sec]
            for enc in (
                urllib.parse.quote(sec, safe=""),
                urllib.parse.quote_plus(sec),
                json.dumps(sec)[1:-1],
            ):
                if enc and enc not in variants:
                    variants.append(enc)
            for v in sorted(variants, key=len, reverse=True):
                if v in out:
                    out = out.replace(v, "[REDACTED_KEY]")
            # Catch secrets truncated at an ellipsis or at the end of a clipped error line.
            if len(sec) > 12:
                for k in range(len(sec) - 1, 11, -1):
                    sub = sec[:k]
                    for suf in ("...", "…"):
                        if (sub + suf) in out:
                            out = out.replace(sub + suf, f"[REDACTED_KEY]{suf}")
                    if out.endswith(sub):
                        out = out[: -len(sub)] + "[REDACTED_KEY]"
                        break
        return out
