"""Local BYOK (Bring Your Own Key) API key vault.

Keys are stored strictly locally in data/api_keys.json (gitignored, chmod 0600 on POSIX).
Without a vault password, Windows uses OS DPAPI and POSIX relies on file permissions (0600).
When the user enables a vault password, the entire key map is encrypted with a scrypt-derived
key and HMAC-SHA256 authenticated encryption (Encrypt-then-MAC, pure Python stdlib), so
other programs running under the same OS user cannot read or tamper with saved keys while
the vault is locked.

GET endpoints expose only masked hints — never plaintext secrets.
Keys are injected exclusively as environment variables into matching tool subprocesses.
"""

from __future__ import annotations

import base64
import binascii
import ctypes
import hashlib
import hmac
import json
import logging
import secrets
import sys
import threading
import time
import urllib.parse
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .platform_utils import load_json_safe, write_private_json

logger = logging.getLogger(__name__)
_DPAPI_PREFIX = "dpapi:v1:"
_CRYPTPROTECT_UI_FORBIDDEN = 0x01

VAULT_FORMAT = "osint-key-vault"
VAULT_VERSION = 1
SCRYPT_N = 32768
SCRYPT_R = 8
SCRYPT_P = 1
_MIN_SCRYPT_N = 1024
_MAX_SCRYPT_N = 131072
_MIN_SCRYPT_R = 1
_MAX_SCRYPT_R = 16
_MIN_SCRYPT_P = 1
_MAX_SCRYPT_P = 4
_SALT_BYTES = 32
_NONCE_BYTES = 32
_KEY_BYTES = 32
_MAC_BYTES = 32
_MIN_PASSWORD_LEN = 8
_MAX_PASSWORD_LEN = 256
_DEFAULT_AUTO_LOCK_MINUTES = 15
_MAX_AUTO_LOCK_MINUTES = 1440
_FREE_AUTH_ATTEMPTS = 3
_MAX_BACKOFF_SECONDS = 60.0


class VaultError(ValueError):
    """Raised on invalid vault password, configuration, or corrupted vault state."""

    def __init__(self, message: str, *, status: int = 400, code: str = "vault_error", extra: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.extra = dict(extra or {})


class VaultLockedError(RuntimeError):
    """Raised when an operation requires unlocked keys while the password vault is locked."""

    status = 423
    code = "vault_locked"

    def __init__(self, message: str = "API key vault is locked. Unlock it in Settings → API Keys first.") -> None:
        super().__init__(message)


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _is_power_of_two(val: int) -> bool:
    return val > 0 and (val & (val - 1)) == 0


def _validate_kdf_params(n: Any, r: Any, p: Any) -> tuple[int, int, int]:
    if any(isinstance(x, bool) or not isinstance(x, int) for x in (n, r, p)):
        raise VaultError("Invalid vault KDF parameters.", status=400, code="vault_corrupted")
    if not (_MIN_SCRYPT_N <= n <= _MAX_SCRYPT_N and _is_power_of_two(n)):
        raise VaultError("Vault KDF parameter 'n' is out of allowed bounds.", status=400, code="vault_corrupted")
    if not (_MIN_SCRYPT_R <= r <= _MAX_SCRYPT_R):
        raise VaultError("Vault KDF parameter 'r' is out of allowed bounds.", status=400, code="vault_corrupted")
    if not (_MIN_SCRYPT_P <= p <= _MAX_SCRYPT_P):
        raise VaultError("Vault KDF parameter 'p' is out of allowed bounds.", status=400, code="vault_corrupted")
    return n, r, p


def _validate_auto_lock_minutes(minutes: Any) -> int:
    if isinstance(minutes, bool):
        raise VaultError("Auto-lock timeout must be a number of minutes (0 or 1-1440).")
    try:
        val = int(minutes)
    except (TypeError, ValueError) as exc:
        raise VaultError("Auto-lock timeout must be a number of minutes (0 or 1-1440).") from exc
    if val != 0 and not (1 <= val <= _MAX_AUTO_LOCK_MINUTES):
        raise VaultError(f"Auto-lock timeout must be 0 (never) or between 1 and {_MAX_AUTO_LOCK_MINUTES} minutes.")
    return val


def _validate_new_password(password: Any, confirm_password: Any = None) -> str:
    if not isinstance(password, str):
        raise VaultError("Vault password must be text.")
    if "\x00" in password:
        raise VaultError("Vault password contains invalid characters.")
    if len(password) < _MIN_PASSWORD_LEN:
        raise VaultError(f"Vault password must be at least {_MIN_PASSWORD_LEN} characters long.")
    if len(password) > _MAX_PASSWORD_LEN:
        raise VaultError(f"Vault password must be at most {_MAX_PASSWORD_LEN} characters long.")
    if not password.strip():
        raise VaultError("Vault password cannot be whitespace only.")
    if confirm_password is not None and (not isinstance(confirm_password, str) or not hmac.compare_digest(password.encode("utf-8"), confirm_password.encode("utf-8"))):
        raise VaultError("Vault passwords do not match.")
    return password


def _b64encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64decode_exact(text: Any, expected_len: int | None = None) -> bytes:
    if not isinstance(text, str) or not text:
        raise VaultError("Corrupted vault field encoding.", status=400, code="vault_corrupted")
    try:
        raw = base64.b64decode(text.encode("ascii"), validate=True)
    except (ValueError, binascii.Error, UnicodeEncodeError) as exc:
        raise VaultError("Corrupted vault field encoding.", status=400, code="vault_corrupted") from exc
    if expected_len is not None and len(raw) != expected_len:
        raise VaultError("Corrupted vault field length.", status=400, code="vault_corrupted")
    return raw


def _derive_master_key(password: str, salt: bytes, n: int, r: int, p: int) -> bytearray:
    maxmem = max(64 * 1024 * 1024, 256 * n * r * p)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, maxmem=maxmem, dklen=_KEY_BYTES)
    return bytearray(derived)


def _derive_subkeys(master_key: bytes | bytearray, nonce: bytes) -> tuple[bytes, bytes]:
    enc_key = hmac.new(master_key, b"osint-vault-v1:enc:" + nonce, hashlib.sha256).digest()
    mac_key = hmac.new(master_key, b"osint-vault-v1:mac:" + nonce, hashlib.sha256).digest()
    return enc_key, mac_key


def _xor_keystream(enc_key: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    offset = 0
    counter = 0
    while offset < len(data):
        block = hmac.new(enc_key, b"ctr:" + counter.to_bytes(8, "big"), hashlib.sha256).digest()
        chunk_len = min(len(block), len(data) - offset)
        for i in range(chunk_len):
            out[offset + i] = data[offset + i] ^ block[i]
        offset += chunk_len
        counter += 1
    return bytes(out)


def _build_aad(n: int, r: int, p: int, salt_b64: str, nonce_b64: str, auto_lock_minutes: int) -> bytes:
    meta = {
        "auto_lock_minutes": auto_lock_minutes,
        "kdf": "scrypt",
        "n": n,
        "nonce": nonce_b64,
        "p": p,
        "r": r,
        "salt": salt_b64,
        "v": VAULT_VERSION,
    }
    return json.dumps(meta, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _wipe_bytearray(buf: bytearray | None) -> None:
    if buf is None:
        return
    for i in range(len(buf)):
        buf[i] = 0


def _validate_envelope(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise VaultError("Vault file is malformed.", status=400, code="vault_corrupted")
    if raw.get("format") != VAULT_FORMAT:
        raise VaultError("Unsupported vault format.", status=400, code="vault_corrupted")
    if raw.get("version") != VAULT_VERSION or isinstance(raw.get("version"), bool):
        raise VaultError("Unsupported vault version.", status=400, code="vault_corrupted")
    if raw.get("kdf") != "scrypt":
        raise VaultError("Unsupported vault KDF.", status=400, code="vault_corrupted")
    n, r, p = _validate_kdf_params(raw.get("n"), raw.get("r"), raw.get("p"))
    salt_raw = _b64decode_exact(raw.get("salt"), _SALT_BYTES)
    nonce_raw = _b64decode_exact(raw.get("nonce"), _NONCE_BYTES)
    cipher_raw = _b64decode_exact(raw.get("ciphertext"))
    mac_raw = _b64decode_exact(raw.get("mac"), _MAC_BYTES)
    auto_lock = _validate_auto_lock_minutes(raw.get("auto_lock_minutes", _DEFAULT_AUTO_LOCK_MINUTES))
    return {
        "format": VAULT_FORMAT,
        "version": VAULT_VERSION,
        "kdf": "scrypt",
        "n": n,
        "r": r,
        "p": p,
        "salt": _b64encode(salt_raw),
        "nonce": _b64encode(nonce_raw),
        "ciphertext": _b64encode(cipher_raw),
        "mac": _b64encode(mac_raw),
        "auto_lock_minutes": auto_lock,
        "updated_at": str(raw.get("updated_at") or ""),
    }


def _encrypt_envelope(
    keys: dict[str, dict[str, str]],
    unreadable: dict[str, dict[str, str]],
    master_key: bytes | bytearray,
    *,
    salt: bytes,
    n: int,
    r: int,
    p: int,
    auto_lock_minutes: int,
) -> dict[str, Any]:
    nonce = secrets.token_bytes(_NONCE_BYTES)
    salt_b64 = _b64encode(salt)
    nonce_b64 = _b64encode(nonce)
    enc_key, mac_key = _derive_subkeys(master_key, nonce)
    payload_bytes = json.dumps({"keys": keys, "unreadable": unreadable}, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ciphertext = _xor_keystream(enc_key, payload_bytes)
    aad = _build_aad(n, r, p, salt_b64, nonce_b64, auto_lock_minutes)
    tag = hmac.new(mac_key, aad + b"|" + ciphertext, hashlib.sha256).digest()
    return {
        "format": VAULT_FORMAT,
        "version": VAULT_VERSION,
        "kdf": "scrypt",
        "n": n,
        "r": r,
        "p": p,
        "salt": salt_b64,
        "nonce": nonce_b64,
        "ciphertext": _b64encode(ciphertext),
        "mac": _b64encode(tag),
        "auto_lock_minutes": auto_lock_minutes,
        "updated_at": _now_iso(),
    }


def _sanitize_key_map(raw_map: Any) -> dict[str, dict[str, str]]:
    if not isinstance(raw_map, dict):
        return {}
    out: dict[str, dict[str, str]] = {}
    for env_name, entry in raw_map.items():
        if env_name not in KEY_SPEC_MAP:
            continue
        if isinstance(entry, str):
            val = entry.strip()
            updated_at = ""
        elif isinstance(entry, dict):
            val = str(entry.get("value") or "").strip()
            updated_at = str(entry.get("updated_at") or "")
        else:
            continue
        if val:
            out[env_name] = {"value": val, "updated_at": updated_at}
    return out


def _decrypt_envelope(
    envelope: dict[str, Any],
    master_key: bytes | bytearray,
) -> tuple[dict[str, dict[str, str]], dict[str, dict[str, str]]]:
    valid = _validate_envelope(envelope)
    nonce = _b64decode_exact(valid["nonce"], _NONCE_BYTES)
    ciphertext = _b64decode_exact(valid["ciphertext"])
    tag = _b64decode_exact(valid["mac"], _MAC_BYTES)
    enc_key, mac_key = _derive_subkeys(master_key, nonce)
    aad = _build_aad(valid["n"], valid["r"], valid["p"], valid["salt"], valid["nonce"], valid["auto_lock_minutes"])
    expected_tag = hmac.new(mac_key, aad + b"|" + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(expected_tag, tag):
        raise VaultError("Incorrect vault password or tampered vault file.", status=403, code="invalid_password")
    plaintext = _xor_keystream(enc_key, ciphertext)
    try:
        parsed = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VaultError("Vault payload could not be parsed after verification.", status=400, code="vault_corrupted") from exc
    if not isinstance(parsed, dict):
        raise VaultError("Vault payload structure is invalid.", status=400, code="vault_corrupted")
    return _sanitize_key_map(parsed.get("keys")), _sanitize_key_map(parsed.get("unreadable"))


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
    """Thread-safe local BYOK API key store with optional password-encrypted vault and log redaction."""

    def __init__(
        self,
        path: Path,
        *,
        kdf_params: tuple[int, int, int] | None = None,
        on_change: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._kdf_params = _validate_kdf_params(*(kdf_params or (SCRYPT_N, SCRYPT_R, SCRYPT_P)))
        self._on_change = on_change
        self._keys: dict[str, dict[str, str]] = {}
        self._unreadable: dict[str, dict[str, str]] = {}

        # Password vault state (never persisted in plaintext; derived key wiped on lock/shutdown).
        self._vault_enabled = False
        self._locked = False
        self._corrupted = False
        self._envelope: dict[str, Any] | None = None
        self._master_key: bytearray | None = None
        self._auto_lock_minutes = _DEFAULT_AUTO_LOCK_MINUTES
        self._locked_at = ""
        self._last_unlocked_at = ""
        self._last_activity = 0.0
        self._failed_attempts = 0
        self._cooldown_until = 0.0
        self._auto_lock_timer: threading.Timer | None = None
        self._shutdown = False

        self._load()

    def set_on_change(self, callback: Callable[[dict[str, Any]], None] | None) -> None:
        with self._lock:
            self._on_change = callback

    def _emit_change(self, callback: Callable[[dict[str, Any]], None] | None, status: dict[str, Any]) -> None:
        if callback is not None:
            try:
                callback(status)
            except Exception:
                logger.exception("Vault change listener failed.")

    def _cancel_timer_locked(self) -> None:
        timer = self._auto_lock_timer
        self._auto_lock_timer = None
        if timer is not None:
            timer.cancel()

    def _schedule_timer_locked(self, delay_s: float) -> None:
        self._cancel_timer_locked()
        if self._shutdown or not self._vault_enabled or self._locked or self._auto_lock_minutes <= 0:
            return
        timer = threading.Timer(max(0.05, delay_s), self._on_auto_lock_timer)
        timer.daemon = True
        self._auto_lock_timer = timer
        timer.start()

    def _on_auto_lock_timer(self) -> None:
        cb: Callable[[dict[str, Any]], None] | None = None
        status: dict[str, Any] | None = None
        with self._lock:
            if self._shutdown or not self._vault_enabled or self._locked or self._auto_lock_minutes <= 0:
                return
            remaining = (self._auto_lock_minutes * 60.0) - (time.monotonic() - self._last_activity)
            if remaining > 0.05:
                self._schedule_timer_locked(remaining)
                return
            self._lock_unlocked()
            cb = self._on_change
            status = self._vault_status_locked()
        if status is not None:
            self._emit_change(cb, status)

    def _check_auto_lock_locked(self) -> tuple[Callable[[dict[str, Any]], None] | None, dict[str, Any] | None]:
        if not self._vault_enabled or self._locked or self._auto_lock_minutes <= 0:
            return None, None
        if (time.monotonic() - self._last_activity) >= (self._auto_lock_minutes * 60.0):
            self._lock_unlocked()
            return self._on_change, self._vault_status_locked()
        return None, None

    def _lock_unlocked(self) -> None:
        self._cancel_timer_locked()
        _wipe_bytearray(self._master_key)
        self._master_key = None
        self._keys.clear()
        self._unreadable.clear()
        self._locked = True
        self._locked_at = _now_iso()

    def _load(self) -> None:
        raw = load_json_safe(self.path, {})
        if isinstance(raw, dict) and raw.get("format") == VAULT_FORMAT:
            self._vault_enabled = True
            self._locked = True
            self._locked_at = _now_iso()
            try:
                env = _validate_envelope(raw)
                self._envelope = env
                self._auto_lock_minutes = env["auto_lock_minutes"]
                self._corrupted = False
            except VaultError as exc:
                logger.warning("Encrypted API key vault failed validation: %s", exc)
                self._envelope = None
                self._corrupted = True
            return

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
        if self._vault_enabled:
            if self._locked or self._master_key is None or self._envelope is None:
                raise VaultLockedError()
            salt = _b64decode_exact(self._envelope["salt"], _SALT_BYTES)
            env = _encrypt_envelope(
                self._keys,
                self._unreadable,
                self._master_key,
                salt=salt,
                n=self._envelope["n"],
                r=self._envelope["r"],
                p=self._envelope["p"],
                auto_lock_minutes=self._auto_lock_minutes,
            )
            write_private_json(self.path, env, private=True)
            self._envelope = env
            return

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

    def _vault_status_locked(self) -> dict[str, Any]:
        now_m = time.monotonic()
        retry_after = max(0, int(round(self._cooldown_until - now_m))) if self._cooldown_until > now_m else 0
        if retry_after == 0 and self._cooldown_until > now_m:
            retry_after = 1
        return {
            "enabled": self._vault_enabled,
            "locked": self._locked,
            "corrupted": self._corrupted,
            "auto_lock_minutes": self._auto_lock_minutes,
            "locked_at": self._locked_at if self._locked else "",
            "last_unlocked_at": self._last_unlocked_at,
            "failed_attempts": self._failed_attempts,
            "retry_after_s": retry_after,
            "key_count": None if self._locked else sum(1 for v in self._keys.values() if v.get("value")),
            "protection": "password_vault_v1" if self._vault_enabled else ("dpapi" if DPAPI_ENABLED else "file_0600"),
        }

    def _check_cooldown_locked(self) -> None:
        now_m = time.monotonic()
        if self._cooldown_until > now_m:
            wait_s = max(1, int(self._cooldown_until - now_m + 0.999))
            raise VaultError(
                f"Too many failed password attempts. Wait {wait_s}s before trying again.",
                status=429,
                code="vault_rate_limited",
                extra={"retry_after_s": wait_s},
            )

    def _record_auth_failure_locked(self) -> None:
        self._failed_attempts += 1
        if self._failed_attempts > _FREE_AUTH_ATTEMPTS:
            delay = min(_MAX_BACKOFF_SECONDS, float(2 ** (self._failed_attempts - _FREE_AUTH_ATTEMPTS)))
            self._cooldown_until = time.monotonic() + delay

    def _record_auth_success_locked(self) -> None:
        self._failed_attempts = 0
        self._cooldown_until = 0.0

    def _read_current_envelope_locked(self) -> dict[str, Any]:
        if self._corrupted:
            raise VaultError("Encrypted vault file is corrupted. Restore from backup or wipe the vault.", status=400, code="vault_corrupted")
        raw = load_json_safe(self.path, None)
        if isinstance(raw, dict) and raw.get("format") == VAULT_FORMAT:
            env = _validate_envelope(raw)
            self._envelope = env
            return env
        if self._envelope is not None:
            return self._envelope
        raise VaultError("Encrypted vault file is missing or unreadable.", status=400, code="vault_corrupted")

    def vault_status(self) -> dict[str, Any]:
        cb: Callable[[dict[str, Any]], None] | None = None
        locked_evt: dict[str, Any] | None = None
        with self._lock:
            cb, locked_evt = self._check_auto_lock_locked()
            status = self._vault_status_locked()
        if locked_evt is not None:
            self._emit_change(cb, locked_evt)
        return status

    def is_locked(self) -> bool:
        cb: Callable[[dict[str, Any]], None] | None = None
        locked_evt: dict[str, Any] | None = None
        with self._lock:
            cb, locked_evt = self._check_auto_lock_locked()
            locked = self._locked
        if locked_evt is not None:
            self._emit_change(cb, locked_evt)
        return locked

    def setup_password(
        self,
        password: str,
        *,
        confirm_password: str | None = None,
        auto_lock_minutes: int | None = None,
    ) -> dict[str, Any]:
        """Encrypt the key store under a new user password (stays unlocked in current session)."""
        pw = _validate_new_password(password, confirm_password)
        minutes = _DEFAULT_AUTO_LOCK_MINUTES if auto_lock_minutes is None else _validate_auto_lock_minutes(auto_lock_minutes)
        n, r, p = self._kdf_params
        salt = secrets.token_bytes(_SALT_BYTES)
        master_key = _derive_master_key(pw, salt, n, r, p)
        cb: Callable[[dict[str, Any]], None] | None = None
        with self._lock:
            if self._shutdown:
                _wipe_bytearray(master_key)
                raise VaultError("Vault is shutting down.", status=503, code="vault_unavailable")
            if self._vault_enabled:
                _wipe_bytearray(master_key)
                raise VaultError("Password protection is already enabled. Use Change Password instead.", status=409, code="vault_already_enabled")
            env = _encrypt_envelope(
                self._keys,
                self._unreadable,
                master_key,
                salt=salt,
                n=n,
                r=r,
                p=p,
                auto_lock_minutes=minutes,
            )
            try:
                write_private_json(self.path, env, private=True)
            except Exception:
                _wipe_bytearray(master_key)
                raise
            self._vault_enabled = True
            self._locked = False
            self._corrupted = False
            self._envelope = env
            self._master_key = master_key
            self._auto_lock_minutes = minutes
            self._locked_at = ""
            self._last_unlocked_at = _now_iso()
            self._last_activity = time.monotonic()
            self._record_auth_success_locked()
            self._schedule_timer_locked(minutes * 60.0)
            status = self._vault_status_locked()
            cb = self._on_change
        self._emit_change(cb, status)
        return status

    def unlock(self, password: str) -> dict[str, Any]:
        """Verify the vault password and decrypt saved keys into memory."""
        if not isinstance(password, str) or not password or "\x00" in password:
            raise VaultError("Enter the vault password.", status=400, code="invalid_password")
        with self._lock:
            if not self._vault_enabled:
                raise VaultError("Password protection is not enabled on this vault.", status=400, code="vault_not_enabled")
            self._check_cooldown_locked()
            env = self._read_current_envelope_locked()
            env_snap = dict(env)
            salt = _b64decode_exact(env["salt"], _SALT_BYTES)
            n, r, p = env["n"], env["r"], env["p"]

        candidate_key = _derive_master_key(password, salt, n, r, p)
        try:
            keys, unreadable = _decrypt_envelope(env_snap, candidate_key)
        except VaultError as exc:
            _wipe_bytearray(candidate_key)
            if exc.code == "invalid_password":
                with self._lock:
                    if self._vault_enabled and not self._shutdown and self._envelope == env_snap:
                        self._record_auth_failure_locked()
                        retry_after = max(0, int(self._cooldown_until - time.monotonic() + 0.999)) if self._cooldown_until > time.monotonic() else 0
                    else:
                        retry_after = 0
                raise VaultError(
                    "Incorrect vault password.",
                    status=403,
                    code="invalid_password",
                    extra={"retry_after_s": retry_after},
                ) from exc
            raise

        cb: Callable[[dict[str, Any]], None] | None = None
        with self._lock:
            if self._shutdown or not self._vault_enabled or self._envelope != env_snap:
                _wipe_bytearray(candidate_key)
                raise VaultError("Vault state changed concurrently. Retry unlocking.", status=409, code="vault_state_changed")
            _wipe_bytearray(self._master_key)
            self._master_key = candidate_key
            self._keys = keys
            self._unreadable = unreadable
            self._locked = False
            self._corrupted = False
            self._auto_lock_minutes = env["auto_lock_minutes"]
            self._locked_at = ""
            self._last_unlocked_at = _now_iso()
            self._last_activity = time.monotonic()
            self._record_auth_success_locked()
            self._schedule_timer_locked(self._auto_lock_minutes * 60.0)
            status = self._vault_status_locked()
            cb = self._on_change
        self._emit_change(cb, status)
        return status

    def lock(self) -> dict[str, Any]:
        """Wipe decrypted keys and derived key from memory immediately."""
        cb: Callable[[dict[str, Any]], None] | None = None
        with self._lock:
            if not self._vault_enabled:
                raise VaultError("Set a vault password before locking.", status=400, code="vault_not_enabled")
            self._lock_unlocked()
            status = self._vault_status_locked()
            cb = self._on_change
        self._emit_change(cb, status)
        return status

    def change_password(
        self,
        current_password: str,
        new_password: str,
        *,
        confirm_password: str | None = None,
    ) -> dict[str, Any]:
        """Re-encrypt the vault with a new password and fresh salt/nonce."""
        if not isinstance(current_password, str) or not current_password or "\x00" in current_password:
            raise VaultError("Enter the current vault password.", status=400, code="invalid_password")
        new_pw = _validate_new_password(new_password, confirm_password)
        with self._lock:
            if not self._vault_enabled:
                raise VaultError("Password protection is not enabled on this vault.", status=400, code="vault_not_enabled")
            self._check_cooldown_locked()
            env = self._read_current_envelope_locked()
            env_snap = dict(env)
            old_salt = _b64decode_exact(env["salt"], _SALT_BYTES)
            old_n, old_r, old_p = env["n"], env["r"], env["p"]

        old_key = _derive_master_key(current_password, old_salt, old_n, old_r, old_p)
        try:
            dec_keys, dec_unreadable = _decrypt_envelope(env_snap, old_key)
        except VaultError as exc:
            _wipe_bytearray(old_key)
            if exc.code == "invalid_password":
                with self._lock:
                    if self._vault_enabled and not self._shutdown and self._envelope == env_snap:
                        self._record_auth_failure_locked()
                        retry_after = max(0, int(self._cooldown_until - time.monotonic() + 0.999)) if self._cooldown_until > time.monotonic() else 0
                    else:
                        retry_after = 0
                raise VaultError(
                    "Current vault password is incorrect.",
                    status=403,
                    code="invalid_password",
                    extra={"retry_after_s": retry_after},
                ) from exc
            raise
        finally:
            _wipe_bytearray(old_key)

        new_n, new_r, new_p = self._kdf_params
        new_salt = secrets.token_bytes(_SALT_BYTES)
        new_key = _derive_master_key(new_pw, new_salt, new_n, new_r, new_p)
        cb: Callable[[dict[str, Any]], None] | None = None
        with self._lock:
            if self._shutdown or not self._vault_enabled or self._envelope != env_snap:
                _wipe_bytearray(new_key)
                raise VaultError("Vault state changed concurrently. Retry changing password.", status=409, code="vault_state_changed")
            keys_to_save = self._keys if (not self._locked and self._master_key is not None) else dec_keys
            unreadable_to_save = self._unreadable if (not self._locked and self._master_key is not None) else dec_unreadable
            new_env = _encrypt_envelope(
                keys_to_save,
                unreadable_to_save,
                new_key,
                salt=new_salt,
                n=new_n,
                r=new_r,
                p=new_p,
                auto_lock_minutes=self._auto_lock_minutes,
            )
            try:
                write_private_json(self.path, new_env, private=True)
            except Exception:
                _wipe_bytearray(new_key)
                raise
            _wipe_bytearray(self._master_key)
            self._master_key = new_key
            self._keys = dict(keys_to_save)
            self._unreadable = dict(unreadable_to_save)
            self._envelope = new_env
            self._locked = False
            self._corrupted = False
            self._locked_at = ""
            self._last_unlocked_at = _now_iso()
            self._last_activity = time.monotonic()
            self._record_auth_success_locked()
            self._schedule_timer_locked(self._auto_lock_minutes * 60.0)
            status = self._vault_status_locked()
            cb = self._on_change
        self._emit_change(cb, status)
        return status

    def disable_password(self, current_password: str) -> dict[str, Any]:
        """Verify password, decrypt keys, and revert storage to OS-level DPAPI/0600."""
        if not isinstance(current_password, str) or not current_password or "\x00" in current_password:
            raise VaultError("Enter the current vault password.", status=400, code="invalid_password")
        with self._lock:
            if not self._vault_enabled:
                raise VaultError("Password protection is not enabled on this vault.", status=400, code="vault_not_enabled")
            self._check_cooldown_locked()
            env = self._read_current_envelope_locked()
            env_snap = dict(env)
            old_salt = _b64decode_exact(env["salt"], _SALT_BYTES)
            old_n, old_r, old_p = env["n"], env["r"], env["p"]

        old_key = _derive_master_key(current_password, old_salt, old_n, old_r, old_p)
        try:
            dec_keys, dec_unreadable = _decrypt_envelope(env_snap, old_key)
        except VaultError as exc:
            _wipe_bytearray(old_key)
            if exc.code == "invalid_password":
                with self._lock:
                    if self._vault_enabled and not self._shutdown and self._envelope == env_snap:
                        self._record_auth_failure_locked()
                        retry_after = max(0, int(self._cooldown_until - time.monotonic() + 0.999)) if self._cooldown_until > time.monotonic() else 0
                    else:
                        retry_after = 0
                raise VaultError(
                    "Current vault password is incorrect.",
                    status=403,
                    code="invalid_password",
                    extra={"retry_after_s": retry_after},
                ) from exc
            raise
        finally:
            _wipe_bytearray(old_key)

        cb: Callable[[dict[str, Any]], None] | None = None
        with self._lock:
            if self._shutdown or not self._vault_enabled or self._envelope != env_snap:
                raise VaultError("Vault state changed concurrently. Retry disabling password protection.", status=409, code="vault_state_changed")
            prev_state = (
                self._vault_enabled,
                self._locked,
                self._corrupted,
                self._envelope,
                self._master_key,
                dict(self._keys),
                dict(self._unreadable),
                self._auto_lock_minutes,
            )
            keys_to_save = self._keys if (not self._locked and self._master_key is not None) else dec_keys
            unreadable_to_save = self._unreadable if (not self._locked and self._master_key is not None) else dec_unreadable
            self._vault_enabled = False
            self._locked = False
            self._corrupted = False
            self._envelope = None
            self._master_key = None
            self._keys = dict(keys_to_save)
            self._unreadable = dict(unreadable_to_save)
            self._auto_lock_minutes = _DEFAULT_AUTO_LOCK_MINUTES
            try:
                self._save()
            except Exception:
                (
                    self._vault_enabled,
                    self._locked,
                    self._corrupted,
                    self._envelope,
                    self._master_key,
                    self._keys,
                    self._unreadable,
                    self._auto_lock_minutes,
                ) = prev_state
                raise
            self._cancel_timer_locked()
            _wipe_bytearray(prev_state[4])
            self._locked_at = ""
            self._record_auth_success_locked()
            status = self._vault_status_locked()
            cb = self._on_change
        self._emit_change(cb, status)
        return status

    def set_auto_lock(self, minutes: Any) -> dict[str, Any]:
        """Update auto-lock idle timeout (authenticated inside the vault envelope)."""
        val = _validate_auto_lock_minutes(minutes)
        cb: Callable[[dict[str, Any]], None] | None = None
        locked_evt: dict[str, Any] | None = None
        with self._lock:
            cb, locked_evt = self._check_auto_lock_locked()
            if self._vault_enabled and self._locked:
                if locked_evt is not None:
                    self._emit_change(cb, locked_evt)
                raise VaultLockedError()
            prev = self._auto_lock_minutes
            self._auto_lock_minutes = val
            if self._vault_enabled:
                try:
                    self._save()
                except Exception:
                    self._auto_lock_minutes = prev
                    raise
                self._last_activity = time.monotonic()
                self._schedule_timer_locked(val * 60.0)
            status = self._vault_status_locked()
            cb = self._on_change
        self._emit_change(cb, status)
        return status

    def shutdown(self) -> None:
        """Stop the auto-lock timer and wipe in-memory key material."""
        with self._lock:
            self._shutdown = True
            self._cancel_timer_locked()
            _wipe_bytearray(self._master_key)
            self._master_key = None
            self._keys.clear()
            self._unreadable.clear()
            if self._vault_enabled:
                self._locked = True
                self._locked_at = _now_iso()

    def list_public(self) -> list[dict[str, Any]]:
        """Return safe metadata with masked hints (never plaintext secret values)."""
        cb: Callable[[dict[str, Any]], None] | None = None
        locked_evt: dict[str, Any] | None = None
        with self._lock:
            cb, locked_evt = self._check_auto_lock_locked()
            locked = self._locked
            out: list[dict[str, Any]] = []
            for spec in KEY_SPECS:
                entry = None if locked else self._keys.get(spec["env"])
                val = entry["value"] if entry else ""
                out.append(
                    {
                        **spec,
                        "configured": bool(val),
                        "hint": _mask_hint(val),
                        "updated_at": entry["updated_at"] if entry else "",
                        "vault_locked": locked,
                    }
                )
        if locked_evt is not None:
            self._emit_change(cb, locked_evt)
        return out

    def configured_set(self) -> set[str]:
        cb: Callable[[dict[str, Any]], None] | None = None
        locked_evt: dict[str, Any] | None = None
        with self._lock:
            cb, locked_evt = self._check_auto_lock_locked()
            result = set() if self._locked else {k for k, v in self._keys.items() if v.get("value")}
        if locked_evt is not None:
            self._emit_change(cb, locked_evt)
        return result

    def get(self, env_name: str) -> str:
        cb: Callable[[dict[str, Any]], None] | None = None
        locked_evt: dict[str, Any] | None = None
        with self._lock:
            cb, locked_evt = self._check_auto_lock_locked()
            if self._locked:
                val = ""
            else:
                entry = self._keys.get(env_name)
                val = entry["value"] if entry else ""
        if locked_evt is not None:
            self._emit_change(cb, locked_evt)
        return val

    def env_for_keys(self, key_names: list[str]) -> dict[str, str]:
        """Return {ENV_NAME: value} strictly for the requested keys that are configured."""
        if not key_names:
            return {}
        cb: Callable[[dict[str, Any]], None] | None = None
        locked_evt: dict[str, Any] | None = None
        with self._lock:
            cb, locked_evt = self._check_auto_lock_locked()
            out: dict[str, str] = {}
            if not self._locked:
                for name in key_names:
                    entry = self._keys.get(name)
                    if entry and entry.get("value"):
                        out[name] = entry["value"]
        if locked_evt is not None:
            self._emit_change(cb, locked_evt)
        return out

    def update(self, patch: dict[str, Any]) -> list[dict[str, Any]]:
        """Update or clear keys. Empty string clears a key; non-empty replaces it."""
        now = _now_iso()
        cb: Callable[[dict[str, Any]], None] | None = None
        locked_evt: dict[str, Any] | None = None
        with self._lock:
            cb, locked_evt = self._check_auto_lock_locked()
            if self._vault_enabled and self._locked:
                locked = True
            else:
                locked = False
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
                    if self._vault_enabled:
                        self._last_activity = time.monotonic()
                        self._schedule_timer_locked(self._auto_lock_minutes * 60.0)
                except Exception:
                    self._keys = prev_keys
                    self._unreadable = prev_unreadable
                    raise
        if locked_evt is not None:
            self._emit_change(cb, locked_evt)
        if locked:
            raise VaultLockedError()
        return self.list_public()

    def delete(self, env_name: str) -> bool:
        if env_name not in KEY_SPEC_MAP:
            raise ValueError(f"Unsupported API key name: {env_name}")
        cb: Callable[[dict[str, Any]], None] | None = None
        locked_evt: dict[str, Any] | None = None
        with self._lock:
            cb, locked_evt = self._check_auto_lock_locked()
            if self._vault_enabled and self._locked:
                expired = True
                existed = False
            else:
                expired = False
                existed = env_name in self._keys or env_name in self._unreadable
                if existed:
                    prev_keys = dict(self._keys)
                    prev_unreadable = dict(self._unreadable)
                    self._keys.pop(env_name, None)
                    self._unreadable.pop(env_name, None)
                    try:
                        self._save()
                        if self._vault_enabled:
                            self._last_activity = time.monotonic()
                            self._schedule_timer_locked(self._auto_lock_minutes * 60.0)
                    except Exception:
                        self._keys = prev_keys
                        self._unreadable = prev_unreadable
                        raise
        if locked_evt is not None:
            self._emit_change(cb, locked_evt)
        if expired:
            raise VaultLockedError()
        return existed

    def clear_all(self) -> int:
        """Delete all saved BYOK API keys and reset any password vault envelope from memory and disk."""
        cb: Callable[[dict[str, Any]], None] | None = None
        with self._lock:
            prev_keys = dict(self._keys)
            prev_unreadable = dict(self._unreadable)
            prev_vault = (
                self._vault_enabled,
                self._locked,
                self._corrupted,
                self._envelope,
                self._master_key,
                self._auto_lock_minutes,
                self._locked_at,
                self._last_unlocked_at,
            )
            count = len(self._keys) + len(self._unreadable)
            if self._vault_enabled and self._locked and count == 0:
                count = 1 if self.path.exists() else 0
            self._keys.clear()
            self._unreadable.clear()
            self._vault_enabled = False
            self._locked = False
            self._corrupted = False
            self._envelope = None
            self._master_key = None
            self._auto_lock_minutes = _DEFAULT_AUTO_LOCK_MINUTES
            self._locked_at = ""
            self._last_unlocked_at = ""
            try:
                self._save()
            except Exception:
                self._keys = prev_keys
                self._unreadable = prev_unreadable
                (
                    self._vault_enabled,
                    self._locked,
                    self._corrupted,
                    self._envelope,
                    self._master_key,
                    self._auto_lock_minutes,
                    self._locked_at,
                    self._last_unlocked_at,
                ) = prev_vault
                raise
            self._cancel_timer_locked()
            _wipe_bytearray(prev_vault[4])
            self._record_auth_success_locked()
            status = self._vault_status_locked()
            cb = self._on_change
        self._emit_change(cb, status)
        return count

    def reset_vault(self) -> dict[str, Any]:
        """Wipe a locked or forgotten encrypted vault and return clean unprotected status."""
        self.clear_all()
        return self.vault_status()

    def redact(self, line: str) -> str:
        """Mask configured API keys (raw, URL-encoded, JSON-escaped, or truncated prefixes) in logs."""
        if not line:
            return line
        cb: Callable[[dict[str, Any]], None] | None = None
        locked_evt: dict[str, Any] | None = None
        with self._lock:
            cb, locked_evt = self._check_auto_lock_locked()
            secrets_list = (
                []
                if self._locked
                else sorted(
                    {e["value"] for e in self._keys.values() if len(e.get("value", "")) >= 6},
                    key=len,
                    reverse=True,
                )
            )
        if locked_evt is not None:
            self._emit_change(cb, locked_evt)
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
                prefix12 = sec[:12]
                if prefix12 not in out:
                    continue
                sec_len = len(sec)
                matched_ellipsis: set[str] = set()
                for suf in ("...", "…"):
                    if suf not in out:
                        continue
                    search_from = 0
                    while True:
                        idx = out.find(suf, search_from)
                        if idx == -1:
                            break
                        search_from = idx + len(suf)
                        win_start = max(0, idx - (sec_len - 1))
                        window = out[win_start:idx]
                        pos = window.find(prefix12)
                        while pos != -1:
                            k = len(window) - pos
                            if 12 <= k < sec_len and window[pos:] == sec[:k]:
                                matched_ellipsis.add(sec[:k] + suf)
                                break
                            pos = window.find(prefix12, pos + 1)
                for hit in sorted(matched_ellipsis, key=len, reverse=True):
                    if hit in out:
                        out = out.replace(hit, f"[REDACTED_KEY]{'...' if hit.endswith('...') else '…'}")
                tail_pos = out.rfind(prefix12)
                if tail_pos != -1:
                    rem = len(out) - tail_pos
                    if 12 <= rem < sec_len and out[tail_pos:] == sec[:rem]:
                        out = out[:tail_pos] + "[REDACTED_KEY]"
        return out
