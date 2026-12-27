"""Cross-platform OS helpers for Windows, Linux, macOS, and Termux/Android (Python stdlib only)."""

from __future__ import annotations

import json
import mimetypes
import os
import platform
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import webbrowser
from pathlib import Path
from typing import Any

SYSTEM = platform.system().lower()
IS_WINDOWS = SYSTEM == "windows"
IS_LINUX = SYSTEM == "linux"
IS_MACOS = SYSTEM == "darwin"

_TERMUX_DEFAULT_PREFIX = Path("/data/data/com.termux/files/usr")
_ANDROID_SHARED_PREFIXES = ("/sdcard", "/storage/emulated", "/mnt/shared")
_SAFE_SHEBANG_INTERPRETERS = frozenset({"perl", "sh", "bash", "python3", "python"})

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
CREATE_NEW_PROCESS_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)


def is_termux() -> bool:
    """Return True when running inside Termux on Android."""
    if os.environ.get("TERMUX_VERSION"):
        return True
    prefix = os.environ.get("PREFIX", "").replace("\\", "/")
    if prefix.startswith("/data/data/com.termux/"):
        return True
    if "com.termux" in str(sys.executable or "").replace("\\", "/"):
        return True
    return False


def is_android() -> bool:
    """Return True when running on Android (including Termux or PEP 738 Android Python)."""
    if platform.system().lower() == "android" or sys.platform == "android":
        return True
    if is_termux():
        return True
    return bool(os.environ.get("ANDROID_ROOT") and os.environ.get("ANDROID_DATA"))


def termux_prefix() -> Path | None:
    """Return the Termux $PREFIX path when running inside Termux, else None."""
    if not is_termux():
        return None
    raw = os.environ.get("PREFIX", "").strip()
    if raw:
        cand = Path(raw)
        if cand.is_dir():
            return cand
    if _TERMUX_DEFAULT_PREFIX.is_dir():
        return _TERMUX_DEFAULT_PREFIX
    return Path(raw) if raw else _TERMUX_DEFAULT_PREFIX


def is_android_shared_storage(path: Path) -> bool:
    """Return True if path resides on Android shared storage (commonly mounted noexec)."""
    raw = str(path).replace("\\", "/").lower()
    try:
        resolved = str(path.resolve()).replace("\\", "/").lower()
    except OSError:
        resolved = raw
    for candidate in (raw, resolved):
        for prefix in _ANDROID_SHARED_PREFIXES:
            if candidate == prefix or candidate.startswith(prefix + "/"):
                return True
    return False


IS_TERMUX = is_termux()
IS_ANDROID = is_android()


def normalized_arch() -> str:
    """Return normalized CPU architecture tag ('amd64', 'arm64', 'arm', or '386')."""
    raw = (platform.machine() or "").lower()
    if raw in ("x86_64", "amd64", "x64"):
        return "amd64"
    if raw in ("aarch64", "arm64"):
        return "arm64"
    if raw in ("armv7l", "armv8l", "armv6l", "armhf", "arm"):
        return "arm"
    if raw in ("i386", "i686", "x86"):
        return "386"
    return raw or "amd64"


def exe_filename(base: str) -> str:
    """Return OS-appropriate executable filename."""
    clean = base[:-4] if base.lower().endswith(".exe") else base
    return f"{clean}.exe" if IS_WINDOWS else clean


def is_within(child: Path, parent: Path) -> bool:
    """Safely check that `child` resolves inside `parent` using os.path.commonpath."""
    try:
        parent_res = os.path.normcase(str(parent.resolve()))
        child_res = os.path.normcase(str(child.resolve()))
        return os.path.commonpath([parent_res, child_res]) == parent_res
    except (ValueError, OSError):
        return False


def popen_kwargs() -> dict[str, Any]:
    """Return subprocess.Popen options for clean hidden process-group spawning."""
    if IS_WINDOWS:
        return {"creationflags": CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


def run_hidden_kwargs() -> dict[str, Any]:
    """Return subprocess.run options that suppress console windows on Windows."""
    if IS_WINDOWS:
        return {"creationflags": CREATE_NO_WINDOW}
    return {}


def terminate_process_tree(proc: subprocess.Popen[Any], timeout: float = 3.0) -> None:
    """Terminate a subprocess and all its children cleanly on Windows and POSIX."""
    if proc.poll() is not None:
        return
    try:
        if sys.platform == "win32":
            # Kill the whole process tree first; proc.terminate() only kills the parent and can orphan children.
            try:
                subprocess.run(  # nosec B607
                    ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                    capture_output=True,
                    timeout=5,
                    **run_hidden_kwargs(),
                )
            except Exception:
                proc.terminate()
            try:
                proc.wait(timeout=timeout)
                return
            except subprocess.TimeoutExpired:
                pass
            proc.kill()
        else:
            pgid: int | None = None
            try:
                pgid = os.getpgid(proc.pid)
                os.killpg(pgid, signal.SIGTERM)
            except ProcessLookupError:
                return
            except PermissionError:
                pgid = None
                proc.terminate()
            try:
                proc.wait(timeout=timeout)
                return
            except subprocess.TimeoutExpired:
                pass
            if pgid is not None:
                try:
                    os.killpg(pgid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    proc.kill()
            else:
                proc.kill()
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def chmod_executable(path: Path) -> None:
    """Ensure executable bit is set on POSIX systems."""
    if IS_WINDOWS or not path.exists():
        return
    try:
        mode = path.stat().st_mode
        path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    except OSError:
        pass


def chmod_private(path: Path) -> None:
    """Restrict file permissions to owner read/write on POSIX systems."""
    if IS_WINDOWS or not path.exists():
        return
    try:
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def write_private_json(path: Path, data: Any, *, private: bool = False) -> None:
    """Atomically write JSON to disk using a unique temp file, optionally enforcing 0600 permissions on POSIX."""
    path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(data, indent=2)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(serialized)
            fh.flush()
            os.fsync(fh.fileno())
        if private:
            chmod_private(tmp)
        for attempt in range(4):
            try:
                os.replace(tmp, path)
                break
            except PermissionError:
                if not IS_WINDOWS or attempt == 3:
                    raise
                time.sleep(0.025 * (attempt + 1))
        if private:
            chmod_private(path)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def load_json_safe(path: Path, fallback: Any) -> Any:
    """Read JSON safely; if corrupted, preserve a .corrupt backup and return fallback."""
    if not path.exists():
        return fallback
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        try:
            ts = time.strftime("%Y%m%d%H%M%S", time.gmtime())
            backup = path.with_suffix(f"{path.suffix}.corrupt.{ts}")
            shutil.copy2(path, backup)
        except OSError:
            pass
        return fallback


def remove_tree_robust(path: Path) -> None:
    """Remove a directory tree reliably on Windows (handles read-only .git files) and Linux."""
    if not path.exists():
        return

    def _clear_ro(func: Any, target: str, _exc: Any) -> None:
        try:
            os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
        try:
            func(target)
        except OSError:
            pass

    try:
        rmtree_kwargs: dict[str, Any] = {"onexc": _clear_ro}
        shutil.rmtree(path, **rmtree_kwargs)
    except TypeError:
        # Python <3.12 compatibility fallback
        def _onerror(func: Any, target: str, _exc_info: Any) -> None:
            _clear_ro(func, target, _exc_info)

        shutil.rmtree(path, onerror=_onerror)


def find_best_python(prefer_older: bool = False) -> str:
    """Find best Python interpreter for venvs on Windows, Linux, and macOS."""
    import sys

    if prefer_older:
        if IS_WINDOWS:
            py_launcher = shutil.which("py")
            if py_launcher:
                for ver in ("-3.12", "-3.11", "-3.10"):
                    try:
                        proc = subprocess.run(
                            [py_launcher, ver, "-c", "import sys; print(sys.executable)"],
                            capture_output=True,
                            text=True,
                            timeout=5,
                            **run_hidden_kwargs(),
                        )
                        exe = proc.stdout.strip()
                        if proc.returncode == 0 and exe and Path(exe).exists():
                            return exe
                    except (OSError, subprocess.SubprocessError):
                        continue  # nosec B112
        else:
            for cand in ("python3.12", "python3.11", "python3.10"):
                exe = shutil.which(cand)
                if exe:
                    return exe
    return sys.executable


def venv_bin(venv_dir: Path, name: str) -> Path:
    """Return path to an executable inside a virtual environment across platforms."""
    if IS_WINDOWS:
        cand = venv_dir / "Scripts" / (name if name.lower().endswith(".exe") else f"{name}.exe")
        if cand.exists():
            return cand
        return venv_dir / "Scripts" / name
    clean = name[:-4] if name.lower().endswith(".exe") else name
    return venv_dir / "bin" / clean


def release_asset_patterns(install_spec: dict[str, Any]) -> list[str]:
    """Return OS/arch-appropriate GitHub Release asset regexes."""
    arch = normalized_arch()
    if IS_WINDOWS:
        override = install_spec.get("asset_patterns_windows")
        if override:
            return list(override)
        if arch == "arm64":
            return [
                r"windows[_-]arm64\.(zip|tar\.gz|tgz)$",
                r"windows.*arm64\.(zip|tar\.gz|tgz)$",
            ]
        return install_spec.get("asset_patterns") or [
            r"windows[_-](amd64|x86_64|x64)\.(zip|tar\.gz|tgz)$",
            r"windows.*(amd64|x86_64|x64)\.(zip|tar\.gz|tgz)$",
            r"windows.*\.(zip|tar\.gz|tgz)$",
        ]
    if IS_LINUX or is_android() or is_termux():
        os_tok = "linux"
    elif IS_MACOS:
        os_tok = "darwin"
    else:
        os_tok = "linux"
    override = install_spec.get(f"asset_patterns_{os_tok}")
    if override:
        return list(override)
    if arch == "arm64":
        return [
            rf"{os_tok}[_-](arm64|aarch64)\.(tar\.gz|tgz|zip)$",
            rf"{os_tok}.*(arm64|aarch64)\.(tar\.gz|tgz|zip)$",
        ]
    if arch == "arm":
        return [
            rf"{os_tok}[_-](armv7|armv6|armhf|arm)\.(tar\.gz|tgz|zip)$",
            rf"{os_tok}.*(armv7|armv6|armhf|arm)\.(tar\.gz|tgz|zip)$",
        ]
    return [
        rf"{os_tok}[_-](amd64|x86_64|x64)\.(tar\.gz|tgz|zip)$",
        rf"{os_tok}.*(amd64|x86_64|x64)\.(tar\.gz|tgz|zip)$",
    ]


def elf_interpreter(path: Path) -> str | None:
    """Return ELF PT_INTERP dynamic linker path, or None for static/non-ELF binaries."""
    try:
        with open(path, "rb") as fh:
            ehdr = fh.read(64)
            if len(ehdr) < 52 or ehdr[:4] != b"\x7fELF":
                return None
            ei_class = ehdr[4]
            ei_data = ehdr[5]
            if ei_data not in (1, 2):
                return None
            endian = "<" if ei_data == 1 else ">"
            if ei_class == 2:
                if len(ehdr) < 64:
                    return None
                e_phoff = struct.unpack_from(f"{endian}Q", ehdr, 32)[0]
                e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", ehdr, 54)
                min_ph = 56
            elif ei_class == 1:
                e_phoff = struct.unpack_from(f"{endian}I", ehdr, 28)[0]
                e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", ehdr, 42)
                min_ph = 32
            else:
                return None
            if e_phnum == 0 or e_phnum > 128 or e_phentsize < min_ph or e_phentsize > 1024:
                return None
            fh.seek(e_phoff)
            for _ in range(e_phnum):
                phdr = fh.read(e_phentsize)
                if len(phdr) < min_ph:
                    return None
                p_type = struct.unpack_from(f"{endian}I", phdr, 0)[0]
                if p_type != 3:  # PT_INTERP
                    continue
                if ei_class == 2:
                    p_offset = struct.unpack_from(f"{endian}Q", phdr, 8)[0]
                    p_filesz = struct.unpack_from(f"{endian}Q", phdr, 32)[0]
                else:
                    p_offset = struct.unpack_from(f"{endian}I", phdr, 4)[0]
                    p_filesz = struct.unpack_from(f"{endian}I", phdr, 16)[0]
                if p_filesz == 0 or p_filesz > 512:
                    return None
                fh.seek(p_offset)
                raw = fh.read(p_filesz).split(b"\x00", 1)[0]
                interp = raw.decode("utf-8", errors="replace").strip()
                return interp or None
    except (OSError, struct.error):
        return None
    return None


def is_incompatible_linux_elf(path: Path) -> str | None:
    """On Android/Termux, return missing dynamic linker path if an ELF targets glibc/musl."""
    if IS_WINDOWS or not (is_android() or is_termux()):
        return None
    interp = elf_interpreter(path)
    if not interp:
        return None
    if interp.startswith("/system/bin/linker"):
        return None
    if Path(interp).exists():
        return None
    return interp


def wrap_script_command(cmd: list[str]) -> list[str]:
    """Invoke safe POSIX shebang scripts via PATH interpreter when the hardcoded path is missing.

    On Termux, `/usr/bin/perl` and `/usr/bin/env` do not exist when `LD_PRELOAD` (termux-exec)
    is stripped by `build_sanitized_env()`. Wrapping avoids mutating downloaded files or
    allowing arbitrary `LD_PRELOAD` injection.
    """
    if IS_WINDOWS or not cmd:
        return cmd
    exe = Path(cmd[0])
    try:
        if not exe.is_file():
            return cmd
        with open(exe, "rb") as fh:
            first_line = fh.readline(256)
    except OSError:
        return cmd
    if not first_line.startswith(b"#!"):
        return cmd
    shebang = first_line[2:].decode("utf-8", errors="ignore").strip()
    if not shebang:
        return cmd
    parts = shebang.split()
    interp_path = parts[0]
    interp_args = parts[1:]
    if Path(interp_path).exists():
        return cmd
    interp_name = Path(interp_path).name.lower()
    if interp_name == "env":
        if not interp_args:
            return cmd
        target_name = interp_args[0]
        extra_args = interp_args[1:]
    else:
        target_name = Path(interp_path).name
        extra_args = interp_args
    if target_name.lower() not in _SAFE_SHEBANG_INTERPRETERS:
        return cmd
    resolved = shutil.which(target_name)
    if not resolved:
        return cmd
    return [resolved, *extra_args, *cmd]


def can_open_browser() -> bool:
    """Return True if opening a local browser makes sense in this environment."""
    if IS_WINDOWS or IS_MACOS:
        return True
    if is_termux():
        return bool(shutil.which("termux-open-url") or shutil.which("xdg-open"))
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def open_browser(url: str) -> bool:
    """Open an http/https URL using termux-open-url on Termux or stdlib webbrowser elsewhere."""
    clean = str(url or "").strip()
    parsed = urllib.parse.urlparse(clean)
    if clean.startswith("-") or parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return False
    if is_termux():
        termux_open = shutil.which("termux-open-url")
        if termux_open:
            try:
                proc = subprocess.run(
                    [termux_open, clean],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=10,
                    env=build_sanitized_env(allow_network=False),
                )
                if proc.returncode == 0:
                    return True
            except (OSError, subprocess.SubprocessError):
                pass
    try:
        return bool(webbrowser.open(clean))
    except Exception:
        return False


_SYS_SUMMARY_LOCK = threading.Lock()
_SYS_SUMMARY_CACHE: tuple[float, dict[str, Any]] | None = None
_SYS_SUMMARY_TTL_S = 30.0


def system_summary() -> dict[str, Any]:
    """Return runtime diagnostics safe to display in Settings."""
    import sys

    global _SYS_SUMMARY_CACHE
    now = time.monotonic()
    with _SYS_SUMMARY_LOCK:
        if _SYS_SUMMARY_CACHE and (now - _SYS_SUMMARY_CACHE[0]) < _SYS_SUMMARY_TTL_S:
            return dict(_SYS_SUMMARY_CACHE[1])
    termux = is_termux()
    prefix = termux_prefix()
    summary = {
        "os": platform.system(),
        "arch": normalized_arch(),
        "python_version": platform.python_version(),
        "python_path": sys.executable,
        "git_available": bool(shutil.which("git")),
        "go_available": bool(shutil.which("go")),
        "perl_available": bool(shutil.which("perl")),
        "exiftool_system": bool(shutil.which("exiftool")),
        "ffmpeg_system": bool(shutil.which("ffmpeg")) if termux else False,
        "termux": termux,
        "android": is_android(),
        "termux_prefix": str(prefix) if prefix else "",
    }
    with _SYS_SUMMARY_LOCK:
        _SYS_SUMMARY_CACHE = (now, summary)
    return dict(summary)


_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")

_BASE_ENV_ALLOW = frozenset({
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LC_MESSAGES",
    "TZ",
    "TERM",
    "TMP",
    "TEMP",
    "TMPDIR",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "HOME",
    "USER",
    "LOGNAME",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_RUNTIME_DIR",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "PREFIX",
    "ANDROID_ROOT",
    "ANDROID_DATA",
    "ANDROID_TZDATA_ROOT",
    "ANDROID_I18N_ROOT",
    "ANDROID_ART_ROOT",
    "ANDROID_RUNTIME_ROOT",
    "TERMUX_VERSION",
    "EXTERNAL_STORAGE",
})

_WIN_ENV_ALLOW = frozenset({
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "SYSTEMDRIVE",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMW6432",
    "COMMONPROGRAMFILES",
    "COMMONPROGRAMFILES(X86)",
    "PROGRAMDATA",
    "OS",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "HOMEDRIVE",
    "HOMEPATH",
    "PUBLIC",
    "ALLUSERSPROFILE",
    "USERNAME",
    "USERDOMAIN",
    "COMPUTERNAME",
})

_NET_ENV_ALLOW = frozenset({
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "all_proxy",
})

_GPU_ENV_ALLOW = frozenset({
    "CUDA_VISIBLE_DEVICES",
    "CUDA_PATH",
    "CUDA_HOME",
    "CUDNN_PATH",
    "CUDA_DEVICE_ORDER",
    "HIP_VISIBLE_DEVICES",
    "ROCM_PATH",
    "HSA_OVERRIDE_GFX_VERSION",
    "PYTORCH_ENABLE_MPS_FALLBACK",
    "OMP_NUM_THREADS",
    "MKL_NUM_THREADS",
    "OPENBLAS_NUM_THREADS",
})

_INSTALLER_ENV_ALLOW = frozenset({
    "GOPATH",
    "GOMODCACHE",
    "GOCACHE",
    "GOPROXY",
    "GIT_SSL_CAINFO",
    "UV_PYTHON_PREFERENCE",
    "UV_LINK_MODE",
})


def _set_env_value(env: dict[str, str], key: str, value: str) -> None:
    if IS_WINDOWS:
        key_up = key.upper()
        for existing in [k for k in env if k.upper() == key_up and k != key]:
            del env[existing]
    env[key] = value


def build_sanitized_env(
    *,
    extra: dict[str, str] | None = None,
    inject_keys: dict[str, str] | None = None,
    allow_network: bool = True,
    allow_gpu: bool = False,
    for_installer: bool = False,
) -> dict[str, str]:
    """Build a minimal allowlist-based subprocess environment without host secrets or loader hooks."""
    allowed_exact: set[str] = set(_BASE_ENV_ALLOW)
    if IS_WINDOWS:
        allowed_exact.update(_WIN_ENV_ALLOW)
    if allow_network:
        allowed_exact.update(_NET_ENV_ALLOW)
    if allow_gpu:
        allowed_exact.update(_GPU_ENV_ALLOW)
        if not IS_WINDOWS:
            allowed_exact.add("LD_LIBRARY_PATH")
    if for_installer:
        allowed_exact.update(_INSTALLER_ENV_ALLOW)

    allowed_upper = {k.upper() for k in allowed_exact} if IS_WINDOWS else set()
    env: dict[str, str] = {}
    seen_upper: set[str] = set()
    for k, v in os.environ.items():
        if IS_WINDOWS:
            ku = k.upper()
            if ku in allowed_upper and ku not in seen_upper:
                env[k] = v
                seen_upper.add(ku)
        elif k in allowed_exact:
            env[k] = v

    _set_env_value(env, "PYTHONNOUSERSITE", "1")
    _set_env_value(env, "PYTHONIOENCODING", "utf-8")

    prefix = termux_prefix()
    if prefix is not None:
        env.setdefault("PREFIX", str(prefix))
        tmp_dir = prefix / "tmp"
        if "TMPDIR" not in env and tmp_dir.is_dir():
            env["TMPDIR"] = str(tmp_dir)
        cert_pem = prefix / "etc" / "tls" / "cert.pem"
        if "SSL_CERT_FILE" not in env and cert_pem.is_file():
            env["SSL_CERT_FILE"] = str(cert_pem)
        if for_installer and "GIT_SSL_CAINFO" not in env and cert_pem.is_file():
            env["GIT_SSL_CAINFO"] = str(cert_pem)

    if not allow_network:
        _set_env_value(env, "HF_HUB_OFFLINE", "1")
        _set_env_value(env, "TRANSFORMERS_OFFLINE", "1")
        _set_env_value(env, "HF_DATASETS_OFFLINE", "1")
        _set_env_value(env, "NO_PROXY", "*")
        if not IS_WINDOWS:
            _set_env_value(env, "no_proxy", "*")
        proxy_keys = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY") if IS_WINDOWS else ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")
        for proxy_key in proxy_keys:
            _set_env_value(env, proxy_key, "")

    if for_installer:
        _set_env_value(env, "PIP_DISABLE_PIP_VERSION_CHECK", "1")
        _set_env_value(env, "PIP_NO_INPUT", "1")
        _set_env_value(env, "PIP_PROGRESS_BAR", "off")
        _set_env_value(env, "PIP_USER", "0")
        _set_env_value(env, "GIT_TERMINAL_PROMPT", "0")
        _set_env_value(env, "GIT_ASKPASS", "")
        _set_env_value(env, "GOSUMDB", "sum.golang.org")

    if extra:
        for k, v in extra.items():
            _set_env_value(env, k, str(v))
    if inject_keys:
        for k, v in inject_keys.items():
            _set_env_value(env, k, str(v))
    return env


def csv_safe_cell(val: Any) -> Any:
    """Neutralize spreadsheet formula injection while preserving pure numeric values."""
    if val is None:
        return ""
    if isinstance(val, bool):
        return str(val)
    if isinstance(val, (int, float)):
        return val
    s = str(val)
    if s.startswith(_CSV_FORMULA_PREFIXES):
        return "'" + s
    return s


_IMAGE_MIME_FALLBACKS: dict[str, str] = {
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".tif": "image/tiff",
    ".tiff": "image/tiff",
    ".bmp": "image/bmp",
    ".heic": "image/heic",
    ".heif": "image/heif",
    ".avif": "image/avif",
    ".svg": "image/svg+xml",
}


def guess_image_mime(path: Path) -> str | None:
    """Return image MIME type with extension fallbacks for minimal OS/container MIME tables."""
    ctype, _ = mimetypes.guess_type(str(path))
    if ctype and ctype.startswith("image/"):
        return ctype
    return _IMAGE_MIME_FALLBACKS.get(path.suffix.lower())


def csv_safe_row(row: list[Any]) -> list[Any]:
    """Apply `csv_safe_cell()` to every cell in a CSV row."""
    return [csv_safe_cell(v) for v in row]
