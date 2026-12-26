"""Local ML compute device selection (GPU auto/manual) & idle model offload pool.

Manages persistent lightweight JSON-line worker subprocesses for:
  - GeoCLIP (MIT)
  - OSV-5M (`osv5m/baseline`, MIT weights ONLY — dataset excluded)
  - RapidOCR (Apache-2.0, strictly offline)

Features:
  - Hardware & framework probe (NVIDIA CUDA, AMD ROCm/HIP, Apple MPS, ONNX DirectML/CUDA/ROCm/CoreML).
  - `device_mode`: "auto" (uses GPU when supported, else CPU), "cuda", "rocm", "mps", "cpu".
  - Explicit warnings when user selects an unsupported GPU backend or has CPU-only PyTorch with an NVIDIA GPU.
  - Automatic idle offload after `offload_idle_minutes` (default 5 min, 1..60 min) to free RAM/VRAM.
  - Manual immediate offload (`offload_now()`), including loopback Ollama `keep_alive: 0` unload if running.
  - Stop-event aware: terminating mid-run kills the worker tree immediately.
"""

from __future__ import annotations

import http.client
import json
import logging
import platform
import queue
import shutil
import subprocess
import threading
import time
from pathlib import Path
from collections.abc import Callable
from typing import Any

from .platform_utils import (
    build_sanitized_env,
    load_json_safe,
    popen_kwargs,
    run_hidden_kwargs,
    terminate_process_tree,
    write_private_json,
)
from .security import safe_get_json, safe_post_json

logger = logging.getLogger(__name__)
VALID_DEVICE_MODES = ("auto", "cuda", "rocm", "mps", "cpu")
DEFAULT_RUNTIME_CONFIG: dict[str, Any] = {
    "device_mode": "auto",
    "offload_enabled": True,
    "offload_idle_minutes": 5,
}
_MIN_GPU_VRAM_FREE_GB = 1.5
_WATCHDOG_INTERVAL_S = 10.0

_GEOCLIP_WORKER_PY = r'''
import json, sys, traceback
import torch
if hasattr(torch, "jit") and not hasattr(torch.jit, "script"):
    torch.jit.script = lambda obj=None, *a, **kw: (lambda f: f) if obj is None else obj
from geoclip import GeoCLIP

req_device = sys.argv[1] if len(sys.argv) > 1 else "cpu"
effective_device = req_device
fallback_warning = ""
if req_device == "cuda":
    if not torch.cuda.is_available():
        effective_device = "cpu"
        fallback_warning = "CUDA unavailable inside GeoCLIP venv; fell back to CPU."
elif req_device == "mps":
    if not (hasattr(torch.backends, "mps") and torch.backends.mps.is_available()):
        effective_device = "cpu"
        fallback_warning = "MPS unavailable inside GeoCLIP venv; fell back to CPU."
elif req_device == "rocm":
    if not (torch.cuda.is_available() and getattr(torch.version, "hip", None)):
        effective_device = "cpu"
        fallback_warning = "ROCm/HIP unavailable inside GeoCLIP venv; fell back to CPU."
    else:
        effective_device = "cuda"

model = GeoCLIP()
if effective_device != "cpu":
    try:
        model = model.to(effective_device)
        if hasattr(model, "gps_gallery"):
            model.gps_gallery = model.gps_gallery.to(effective_device)
        if hasattr(model, "device"):
            model.device = effective_device
    except Exception as exc:
        fallback_warning = f"Failed to move GeoCLIP to {effective_device}: {exc}; fell back to CPU."
        effective_device = "cpu"
        model = model.to("cpu")
        if hasattr(model, "gps_gallery"):
            model.gps_gallery = model.gps_gallery.to("cpu")
        if hasattr(model, "device"):
            model.device = "cpu"

print("__READY__" + json.dumps({"device": effective_device, "warning": fallback_warning}), flush=True)

for raw_line in sys.stdin:
    line = raw_line.strip()
    if not line:
        continue
    try:
        req = json.loads(line)
    except Exception as exc:
        print("__RESP__" + json.dumps({"ok": False, "error": str(exc)}), flush=True)
        continue
    cmd = req.get("cmd")
    if cmd == "shutdown":
        print("__RESP__" + json.dumps({"ok": True}), flush=True)
        break
    if cmd == "ping":
        print("__RESP__" + json.dumps({"ok": True, "device": effective_device}), flush=True)
        continue
    if cmd == "predict":
        try:
            k = max(1, min(10, int(req.get("top_k") or 5)))
        except (TypeError, ValueError) as exc:
            print("__RESP__" + json.dumps({"ok": False, "error": f"Invalid top_k: {exc}"}), flush=True)
            continue
        paths = req.get("paths") or []
        if not isinstance(paths, list):
            print("__RESP__" + json.dumps({"ok": False, "error": "paths must be a list"}), flush=True)
            continue
        out = {}
        for p in paths:
            try:
                gps, probs = model.predict(p, top_k=k)
                out[p] = [
                    {"lat": float(g[0]), "lon": float(g[1]), "confidence": round(float(pr), 4)}
                    for g, pr in zip(gps, probs)
                ]
            except Exception as exc:
                out[p] = {"error": str(exc)}
        print("__RESP__" + json.dumps({"ok": True, "device": effective_device, "results": out}), flush=True)
        continue
    print("__RESP__" + json.dumps({"ok": False, "error": f"Unknown cmd: {cmd}"}), flush=True)
'''

_OSV5M_WORKER_PY = r'''
import json, math, os, sys
os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"
repo_dir, weights_dir, req_device = sys.argv[1], sys.argv[2], (sys.argv[3] if len(sys.argv) > 3 else "cpu")
sys.path.insert(0, repo_dir)
import torch
from PIL import Image
from models.huggingface import Geolocalizer

effective_device = req_device
fallback_warning = ""
if req_device == "cuda":
    if not torch.cuda.is_available():
        effective_device = "cpu"
        fallback_warning = "CUDA unavailable inside OSV-5M venv; fell back to CPU."
elif req_device == "mps":
    if not (hasattr(torch.backends, "mps") and torch.backends.mps.is_available()):
        effective_device = "cpu"
        fallback_warning = "MPS unavailable inside OSV-5M venv; fell back to CPU."
elif req_device == "rocm":
    if not (torch.cuda.is_available() and getattr(torch.version, "hip", None)):
        effective_device = "cpu"
        fallback_warning = "ROCm/HIP unavailable inside OSV-5M venv; fell back to CPU."
    else:
        effective_device = "cuda"

model = Geolocalizer.from_pretrained(weights_dir, local_files_only=True)
model.eval()
if effective_device != "cpu":
    try:
        model = model.to(effective_device)
    except Exception as exc:
        fallback_warning = f"Failed to move OSV-5M to {effective_device}: {exc}; fell back to CPU."
        effective_device = "cpu"
        model = model.to("cpu")

print("__READY__" + json.dumps({"device": effective_device, "warning": fallback_warning}), flush=True)

for raw_line in sys.stdin:
    line = raw_line.strip()
    if not line:
        continue
    try:
        req = json.loads(line)
    except Exception as exc:
        print("__RESP__" + json.dumps({"ok": False, "error": str(exc)}), flush=True)
        continue
    cmd = req.get("cmd")
    if cmd == "shutdown":
        print("__RESP__" + json.dumps({"ok": True}), flush=True)
        break
    if cmd == "ping":
        print("__RESP__" + json.dumps({"ok": True, "device": effective_device}), flush=True)
        continue
    if cmd == "predict":
        paths = req.get("paths") or []
        if not isinstance(paths, list):
            print("__RESP__" + json.dumps({"ok": False, "error": "paths must be a list"}), flush=True)
            continue
        out = {}
        with torch.no_grad():
            for p in paths:
                try:
                    with Image.open(p) as src_img:
                        img = src_img.convert("RGB")
                    x = model.transform(img).unsqueeze(0)
                    if effective_device != "cpu":
                        x = x.to(effective_device)
                    if hasattr(model, "predict_topk"):
                        gps_k, probs_k = model.predict_topk(x, top_k=5)
                        gps_list = gps_k[0].detach().cpu().tolist()
                        prob_list = probs_k[0].detach().cpu().tolist()
                        topk_out = []
                        for g_row, p_val in zip(gps_list, prob_list):
                            lv, lo = float(g_row[0]), float(g_row[1])
                            if abs(lv) <= math.pi / 2 + 0.05 and abs(lo) <= math.pi + 0.05:
                                lv, lo = math.degrees(lv), math.degrees(lo)
                            topk_out.append({"lat": round(lv, 6), "lon": round(lo, 6), "confidence": round(float(p_val), 4)})
                        if not topk_out:
                            raise ValueError("OSV-5M returned no top-k candidates.")
                        top1 = topk_out[0]
                        out[p] = {
                            "lat": top1["lat"],
                            "lon": top1["lon"],
                            "confidence": top1["confidence"],
                            "top_k": topk_out,
                            "source": "OSV-5M (MIT weights)",
                        }
                    else:
                        gps = model(x)[0].detach().cpu().tolist()
                        lat_v, lon_v = float(gps[0]), float(gps[1])
                        if abs(lat_v) <= math.pi / 2 + 0.05 and abs(lon_v) <= math.pi + 0.05:
                            lat_v, lon_v = math.degrees(lat_v), math.degrees(lon_v)
                        out[p] = {"lat": round(lat_v, 6), "lon": round(lon_v, 6), "source": "OSV-5M (MIT weights)"}
                except Exception as exc:
                    out[p] = {"error": str(exc)}
        print("__RESP__" + json.dumps({"ok": True, "device": effective_device, "results": out}), flush=True)
        continue
    print("__RESP__" + json.dumps({"ok": False, "error": f"Unknown cmd: {cmd}"}), flush=True)
'''

_RAPIDOCR_WORKER_PY = r'''
import json, os, sys
os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"
os.environ["NO_PROXY"] = "*"
mod_name = sys.argv[1] if len(sys.argv) > 1 else "rapidocr_onnxruntime"
use_cuda = (sys.argv[2] if len(sys.argv) > 2 else "0") == "1"

effective_device = "cpu"
fallback_warning = ""
if mod_name == "rapidocr_onnxruntime":
    from rapidocr_onnxruntime import RapidOCR
    if use_cuda:
        try:
            engine = RapidOCR(det_use_cuda=True, cls_use_cuda=True, rec_use_cuda=True)
            effective_device = "cuda"
        except Exception as exc:
            fallback_warning = f"RapidOCR CUDA init failed ({exc}); fell back to CPU."
            engine = RapidOCR()
    else:
        engine = RapidOCR()
else:
    from rapidocr import RapidOCR
    engine = RapidOCR()

print("__READY__" + json.dumps({"device": effective_device, "warning": fallback_warning}), flush=True)

for raw_line in sys.stdin:
    line = raw_line.strip()
    if not line:
        continue
    try:
        req = json.loads(line)
    except Exception as exc:
        print("__RESP__" + json.dumps({"ok": False, "error": str(exc)}), flush=True)
        continue
    cmd = req.get("cmd")
    if cmd == "shutdown":
        print("__RESP__" + json.dumps({"ok": True}), flush=True)
        break
    if cmd == "ping":
        print("__RESP__" + json.dumps({"ok": True, "device": effective_device}), flush=True)
        continue
    if cmd == "ocr":
        path = req.get("path") or ""
        try:
            if mod_name == "rapidocr_onnxruntime":
                res, _ = engine(path)
                lines = [str(row[1]).strip() for row in (res or []) if len(row) >= 2 and str(row[1]).strip()]
            else:
                res = engine(path)
                txts = getattr(res, "txts", None) or []
                lines = [str(t).strip() for t in txts if str(t).strip() and len(str(t).strip()) >= 2]
            print("__RESP__" + json.dumps({"ok": True, "device": effective_device, "lines": lines}, ensure_ascii=False), flush=True)
        except Exception as exc:
            print("__RESP__" + json.dumps({"ok": False, "error": str(exc)}), flush=True)
        continue
    print("__RESP__" + json.dumps({"ok": False, "error": f"Unknown cmd: {cmd}"}), flush=True)
'''


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _offline_runtime_env() -> dict[str, str]:
    return build_sanitized_env(
        allow_network=False,
        allow_gpu=True,
        extra={"PYTHONUNBUFFERED": "1"},
    )


def _probe_nvidia_smi() -> dict[str, Any]:
    nv_exe = shutil.which("nvidia-smi")
    if not nv_exe:
        return {"present": False, "gpus": []}
    try:
        proc = subprocess.run(
            [nv_exe, "--query-gpu=name,memory.total,memory.free", "--format=csv,noheader,nounits"],
            capture_output=True,
            text=True,
            timeout=3,
            env=build_sanitized_env(allow_network=False, allow_gpu=True),
            **run_hidden_kwargs(),
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return {"present": False, "gpus": []}
        gpus = []
        for ln in proc.stdout.strip().splitlines():
            parts = [p.strip() for p in ln.split(",")]
            if len(parts) >= 3:
                try:
                    total_mb = float(parts[1])
                    free_mb = float(parts[2])
                except ValueError:
                    continue
                gpus.append({
                    "name": parts[0],
                    "vram_total_gb": round(total_mb / 1024.0, 1),
                    "vram_free_gb": round(free_mb / 1024.0, 1),
                })
        return {"present": bool(gpus), "gpus": gpus}
    except Exception:
        return {"present": False, "gpus": []}


def _probe_rocm_smi() -> bool:
    rocm_exe = shutil.which("rocm-smi")
    if not rocm_exe:
        return False
    try:
        proc = subprocess.run(
            [rocm_exe, "--showproductname"],
            capture_output=True,
            text=True,
            timeout=3,
            env=build_sanitized_env(allow_network=False, allow_gpu=True),
            **run_hidden_kwargs(),
        )
        return proc.returncode == 0 and bool(proc.stdout.strip())
    except Exception:
        return False


def _probe_torch_venv(py_exe: str) -> dict[str, Any]:
    if not py_exe or not Path(py_exe).exists():
        return {"available": False, "version": "", "cuda": False, "mps": False, "rocm": False, "device_name": "", "vram_total_gb": 0.0}
    snippet = (
        "import json, torch\n"
        "cuda = bool(torch.cuda.is_available())\n"
        "hip = getattr(torch.version, 'hip', None)\n"
        "mps = bool(hasattr(torch.backends, 'mps') and torch.backends.mps.is_available())\n"
        "name = ''\n"
        "vram = 0.0\n"
        "if cuda:\n"
        "    try:\n"
        "        name = torch.cuda.get_device_name(0)\n"
        "        vram = round(torch.cuda.get_device_properties(0).total_memory / (1024**3), 1)\n"
        "    except Exception:\n"
        "        pass\n"
        "print('__TORCH__' + json.dumps({'version': str(torch.__version__), 'cuda': cuda, 'rocm': bool(cuda and hip), 'hip': str(hip or ''), 'mps': mps, 'device_name': name, 'vram_total_gb': vram}))\n"
    )
    try:
        proc = subprocess.run(
            [py_exe, "-c", snippet],
            capture_output=True,
            text=True,
            timeout=25,
            env=build_sanitized_env(allow_network=False, allow_gpu=True),
            **run_hidden_kwargs(),
        )
        for ln in (proc.stdout or "").splitlines():
            if ln.startswith("__TORCH__"):
                data = json.loads(ln[len("__TORCH__") :])
                data["available"] = True
                return data
    except (OSError, subprocess.SubprocessError, ValueError, TypeError) as exc:
        logger.debug("PyTorch venv probe failed: %s", exc)
    return {"available": False, "version": "", "cuda": False, "mps": False, "rocm": False, "device_name": "", "vram_total_gb": 0.0}


def _probe_onnx_venv(py_exe: str) -> dict[str, Any]:
    if not py_exe or not Path(py_exe).exists():
        return {"available": False, "providers": []}
    snippet = (
        "import json, onnxruntime as ort\n"
        "print('__ORT__' + json.dumps({'providers': list(ort.get_available_providers()), 'version': str(getattr(ort, '__version__', ''))}))\n"
    )
    try:
        proc = subprocess.run(
            [py_exe, "-c", snippet],
            capture_output=True,
            text=True,
            timeout=15,
            env=build_sanitized_env(allow_network=False, allow_gpu=True),
            **run_hidden_kwargs(),
        )
        for ln in (proc.stdout or "").splitlines():
            if ln.startswith("__ORT__"):
                data = json.loads(ln[len("__ORT__") :])
                data["available"] = True
                return data
    except (OSError, subprocess.SubprocessError, ValueError, TypeError) as exc:
        logger.debug("ONNX Runtime venv probe failed: %s", exc)
    return {"available": False, "providers": []}


def resolve_compute_device(mode: str, backends: dict[str, Any]) -> dict[str, Any]:
    """Resolve user device_mode against detected hardware and installed venv runtimes."""
    req = str(mode or "auto").strip().lower()
    if req not in VALID_DEVICE_MODES:
        req = "auto"

    nv = backends.get("nvidia") or {}
    nv_gpus = nv.get("gpus") or []
    nv_name = nv_gpus[0]["name"] if nv_gpus else ""
    nv_free = float(nv_gpus[0].get("vram_free_gb") or 0.0) if nv_gpus else 0.0
    rocm_hw = bool(backends.get("rocm_hardware"))
    torch_info = backends.get("torch") or {}
    ort_info = backends.get("onnxruntime") or {}
    ort_provs = ort_info.get("providers") or []

    torch_cuda = bool(torch_info.get("cuda")) and not bool(torch_info.get("rocm"))
    torch_rocm = bool(torch_info.get("rocm"))
    torch_mps = bool(torch_info.get("mps"))
    ort_cuda = "CUDAExecutionProvider" in ort_provs
    ort_dml = "DmlExecutionProvider" in ort_provs
    ort_rocm = "ROCMExecutionProvider" in ort_provs
    ort_coreml = "CoreMLExecutionProvider" in ort_provs

    effective_torch = "cpu"
    effective_ort = "CPUExecutionProvider"
    onnx_use_cuda = False
    supported = True
    fallback_used = False
    warning = ""

    if req == "cpu":
        effective_torch = "cpu"
        effective_ort = "CPUExecutionProvider"
    elif req == "auto":
        if torch_cuda:
            if nv_gpus and nv_free < _MIN_GPU_VRAM_FREE_GB:
                effective_torch = "cpu"
                fallback_used = True
                warning = f"NVIDIA GPU ({nv_name}) has low free VRAM ({nv_free} GB < {_MIN_GPU_VRAM_FREE_GB} GB); running GeoCLIP/OSV-5M on CPU."
            else:
                effective_torch = "cuda"
        elif torch_rocm:
            effective_torch = "rocm"
        elif torch_mps:
            effective_torch = "mps"
        else:
            effective_torch = "cpu"
            if nv_gpus and torch_info.get("available"):
                warning = (
                    f"NVIDIA GPU ({nv_name}) detected, but PyTorch in GeoCLIP venv is CPU-only "
                    f"({torch_info.get('version', '?')}). Reinstall CUDA-enabled PyTorch for GPU acceleration."
                )

        if ort_cuda and effective_torch == "cuda":
            effective_ort = "CUDAExecutionProvider"
            onnx_use_cuda = True
        elif ort_rocm and effective_torch == "rocm":
            effective_ort = "ROCMExecutionProvider"
        elif ort_dml:
            effective_ort = "DmlExecutionProvider"
        elif ort_coreml:
            effective_ort = "CoreMLExecutionProvider"
    elif req == "cuda":
        if torch_cuda:
            effective_torch = "cuda"
            if nv_gpus and nv_free < _MIN_GPU_VRAM_FREE_GB:
                warning = f"Selected CUDA ({nv_name}), but free VRAM is low ({nv_free} GB). Inference may OOM."
            if ort_cuda:
                effective_ort = "CUDAExecutionProvider"
                onnx_use_cuda = True
        else:
            supported = False
            fallback_used = True
            effective_torch = "cpu"
            if nv_gpus and torch_info.get("available"):
                warning = (
                    f"CUDA selected, but PyTorch inside GeoCLIP venv is CPU-only ({torch_info.get('version', '?')}) "
                    f"even though {nv_name} exists. Falling back to CPU."
                )
            elif not nv_gpus:
                warning = "CUDA GPU not detected on this system (falling back to CPU)."
            else:
                warning = "GeoCLIP PyTorch venv is not installed yet; CUDA cannot be verified (falling back to CPU)."
    elif req == "rocm":
        if torch_rocm:
            effective_torch = "rocm"
            if ort_rocm:
                effective_ort = "ROCMExecutionProvider"
        else:
            supported = False
            fallback_used = True
            effective_torch = "cpu"
            if rocm_hw:
                warning = "ROCm GPU detected, but PyTorch in GeoCLIP venv lacks ROCm/HIP support. Falling back to CPU."
            else:
                warning = "AMD ROCm GPU not detected or unsupported on this system (falling back to CPU)."
    elif req == "mps":
        if torch_mps:
            effective_torch = "mps"
            if ort_coreml:
                effective_ort = "CoreMLExecutionProvider"
        else:
            supported = False
            fallback_used = True
            effective_torch = "cpu"
            if platform.system() != "Darwin":
                warning = "Apple MPS is only available on Apple Silicon macOS (falling back to CPU)."
            else:
                warning = "Apple MPS backend is unavailable in GeoCLIP PyTorch venv (falling back to CPU)."

    return {
        "requested_mode": req,
        "effective_torch_device": effective_torch,
        "effective_onnx_provider": effective_ort,
        "onnx_use_cuda": onnx_use_cuda,
        "supported": supported,
        "fallback_used": fallback_used,
        "warning": warning,
    }


class _ResidentWorker:
    """Single newline-JSON worker subprocess for one ML model."""

    def __init__(self, key: str, cmd: list[str], *, env: dict[str, str] | None = None, device_tag: str = "cpu", sig: str = "") -> None:
        self.key = key
        self.sig = sig
        self.requested_device = device_tag
        self.device = device_tag
        self.warning = ""
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            bufsize=1,
            **popen_kwargs(),
        )
        self.io_lock = threading.Lock()
        self.busy_count = 0
        self.loaded_at = time.time()
        self.last_used_at = self.loaded_at
        self._stderr_lock = threading.Lock()
        self.stderr_tail: list[str] = []
        threading.Thread(target=self._drain_stderr, daemon=True).start()

    def _stderr_snippet(self) -> str:
        with self._stderr_lock:
            return " | ".join(self.stderr_tail[-6:])[-300:]

    def _drain_stderr(self) -> None:
        if self.proc.stderr is None:
            return
        try:
            for ln in self.proc.stderr:
                clean = ln.rstrip("\r\n")
                if clean:
                    with self._stderr_lock:
                        self.stderr_tail.append(clean)
                        if len(self.stderr_tail) > 40:
                            del self.stderr_tail[: len(self.stderr_tail) - 40]
        except (OSError, ValueError) as exc:
            logger.debug("%s worker stderr drain stopped: %s", self.key, exc)

    def alive(self) -> bool:
        return self.proc.poll() is None

    def _read_marker_line(self, prefix: str, timeout: float, stop_ev: threading.Event | None = None) -> str:
        stdout = self.proc.stdout
        if stdout is None:
            self.terminate(graceful=False)
            raise RuntimeError(f"{self.key} worker stdout pipe is unavailable.")
        out_q: queue.Queue[str | None] = queue.Queue()

        def _reader() -> None:
            try:
                while True:
                    ln = stdout.readline()
                    if not ln:
                        out_q.put(None)
                        return
                    if ln.startswith(prefix):
                        out_q.put(ln[len(prefix) :].rstrip("\r\n"))
                        return
            except Exception:
                out_q.put(None)

        threading.Thread(target=_reader, daemon=True).start()
        deadline = time.monotonic() + timeout
        while True:
            if stop_ev is not None and stop_ev.is_set():
                self.terminate()
                raise InterruptedError(f"{self.key} stopped by user.")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self.terminate()
                raise TimeoutError(f"{self.key} worker timed out after {int(timeout)}s.")
            try:
                res = out_q.get(timeout=min(0.25, remaining))
            except queue.Empty:
                if not self.alive():
                    raise RuntimeError(f"{self.key} worker exited unexpectedly ({self.proc.returncode}): {self._stderr_snippet()}") from None
                continue
            if res is None:
                raise RuntimeError(f"{self.key} worker closed stdout: {self._stderr_snippet()}")
            return res

    def wait_ready(self, timeout: float = 120.0, stop_ev: threading.Event | None = None) -> dict[str, Any]:
        raw = self._read_marker_line("__READY__", timeout=timeout, stop_ev=stop_ev)
        meta = json.loads(raw)
        if not isinstance(meta, dict):
            raise RuntimeError(f"{self.key} worker returned invalid ready payload.")
        self.device = str(meta.get("device") or self.requested_device)
        self.warning = str(meta.get("warning") or "")
        self.last_used_at = time.time()
        return meta

    def call(self, payload: dict[str, Any], *, timeout: float = 180.0, stop_ev: threading.Event | None = None) -> dict[str, Any]:
        with self.io_lock:
            if not self.alive():
                raise RuntimeError(f"{self.key} worker is not running.")
            stdin = self.proc.stdin
            if stdin is None:
                self.terminate(graceful=False)
                raise RuntimeError(f"{self.key} worker stdin pipe is unavailable.")
            try:
                stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
                stdin.flush()
                raw = self._read_marker_line("__RESP__", timeout=timeout, stop_ev=stop_ev)
                parsed = json.loads(raw)
                if not isinstance(parsed, dict):
                    raise ValueError(f"{self.key} worker returned non-object JSON response.")
            except (BrokenPipeError, OSError, json.JSONDecodeError, ValueError):
                # Kill poisoned worker so next request spawns a clean IPC stream.
                terminate_process_tree(self.proc)
                raise
            self.last_used_at = time.time()
            return parsed

    def terminate(self, graceful: bool = False) -> None:
        if not self.alive():
            return
        if graceful and self.proc.stdin is not None and self.io_lock.acquire(blocking=False):
            try:
                self.proc.stdin.write('{"cmd":"shutdown"}\n')
                self.proc.stdin.flush()
                self.proc.wait(timeout=2.0)
                if not self.alive():
                    return
            except Exception:
                pass
            finally:
                self.io_lock.release()
        terminate_process_tree(self.proc)


class ModelRuntimeManager:
    """Thread-safe GPU/CPU selector + idle-offloaded persistent ML worker manager."""

    def __init__(
        self,
        config_path: Path,
        *,
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.config_path = config_path
        self._lock = threading.Lock()
        self._config: dict[str, Any] = dict(DEFAULT_RUNTIME_CONFIG)
        self._workers: dict[str, _ResidentWorker] = {}
        self._spawn_locks: dict[str, threading.Lock] = {}
        self._last_offload_at = ""
        self._last_offload_reason = ""
        self._offload_count = 0
        self._subscribers: list[queue.Queue[dict[str, Any]]] = []
        self._on_event = on_event
        self._hw_cache: tuple[float, dict[str, Any]] | None = None
        self._torch_cache: dict[str, tuple[float, dict[str, Any]]] = {}
        self._ort_cache: dict[str, tuple[float, dict[str, Any]]] = {}
        self._probing = False
        self._stop_ev = threading.Event()
        self._load()
        self._watchdog = threading.Thread(target=self._watchdog_loop, name="model-offload-watchdog", daemon=True)
        self._watchdog.start()

    def _load(self) -> None:
        raw = load_json_safe(self.config_path, {})
        if isinstance(raw, dict):
            mode = str(raw.get("device_mode") or "auto").strip().lower()
            if mode in VALID_DEVICE_MODES:
                self._config["device_mode"] = mode
            if "offload_enabled" in raw:
                self._config["offload_enabled"] = bool(raw["offload_enabled"])
            if "offload_idle_minutes" in raw:
                try:
                    self._config["offload_idle_minutes"] = max(1, min(60, int(raw["offload_idle_minutes"])))
                except (TypeError, ValueError):
                    pass

    def _save(self) -> None:
        write_private_json(self.config_path, self._config)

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
        if self._on_event is not None:
            try:
                self._on_event(event)
            except (OSError, RuntimeError, ValueError, TypeError, KeyError) as exc:
                logger.warning("ModelRuntime event callback failed: %s", exc)

    def get_config(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._config)

    def get_ollama_keep_alive(self) -> str:
        cfg = self.get_config()
        if not cfg["offload_enabled"]:
            return "10m"
        return f"{int(cfg['offload_idle_minutes'])}m"

    def update_config(self, patch: dict[str, Any]) -> dict[str, Any]:
        device_changed = False
        with self._lock:
            nxt = dict(self._config)
            if "device_mode" in patch:
                mode = str(patch["device_mode"] or "auto").strip().lower()
                if mode not in VALID_DEVICE_MODES:
                    raise ValueError(f"device_mode must be one of: {', '.join(VALID_DEVICE_MODES)}.")
                device_changed = mode != nxt["device_mode"]
                nxt["device_mode"] = mode
            if "offload_enabled" in patch:
                nxt["offload_enabled"] = bool(patch["offload_enabled"])
            if "offload_idle_minutes" in patch:
                raw_min = patch["offload_idle_minutes"]
                if isinstance(raw_min, bool):
                    raise ValueError("offload_idle_minutes must be an integer between 1 and 60.")
                try:
                    val = int(raw_min)
                except (TypeError, ValueError) as exc:
                    raise ValueError("offload_idle_minutes must be an integer between 1 and 60.") from exc
                nxt["offload_idle_minutes"] = max(1, min(60, val))
            self._config = nxt
            self._save()
        if device_changed:
            self.offload_now(reason="device_mode_changed", include_ollama=False)
        else:
            self._broadcast({"type": "model_runtime_updated"})
        return self.get_config()

    def reset_config(self) -> dict[str, Any]:
        with self._lock:
            self._config = dict(DEFAULT_RUNTIME_CONFIG)
            self._save()
        self.offload_now(reason="factory_reset", include_ollama=False)
        return self.get_config()

    def invalidate_probe_cache(self) -> None:
        with self._lock:
            self._hw_cache = None
            self._torch_cache.clear()
            self._ort_cache.clear()

    def detect_backends(self, geoclip_py: str = "", rapidocr_py: str = "", *, force: bool = False) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            hw_cached = self._hw_cache
        if force or hw_cached is None or (now - hw_cached[0]) > 60.0:
            nv = _probe_nvidia_smi()
            rocm_hw = _probe_rocm_smi()
            hw = {"nvidia": nv, "rocm_hardware": rocm_hw}
            with self._lock:
                self._hw_cache = (time.time(), hw)
        else:
            hw = hw_cached[1]

        torch_info: dict[str, Any] = {"available": False, "version": "", "cuda": False, "rocm": False, "mps": False, "device_name": "", "vram_total_gb": 0.0}
        if geoclip_py and Path(geoclip_py).exists():
            try:
                mt = Path(geoclip_py).stat().st_mtime
            except OSError:
                mt = 0.0
            with self._lock:
                cached = self._torch_cache.get(geoclip_py)
            if force or not cached or cached[0] != mt:
                torch_info = _probe_torch_venv(geoclip_py)
                with self._lock:
                    self._torch_cache[geoclip_py] = (mt, torch_info)
            else:
                torch_info = cached[1]

        ort_info: dict[str, Any] = {"available": False, "providers": []}
        if rapidocr_py and Path(rapidocr_py).exists():
            try:
                mt = Path(rapidocr_py).stat().st_mtime
            except OSError:
                mt = 0.0
            with self._lock:
                cached = self._ort_cache.get(rapidocr_py)
            if force or not cached or cached[0] != mt:
                ort_info = _probe_onnx_venv(rapidocr_py)
                with self._lock:
                    self._ort_cache[rapidocr_py] = (mt, ort_info)
            else:
                ort_info = cached[1]

        return {
            "os": platform.system(),
            "arch": platform.machine(),
            "nvidia": hw["nvidia"],
            "rocm_hardware": hw["rocm_hardware"],
            "apple_silicon": platform.system() == "Darwin" and platform.machine().lower() in ("arm64", "aarch64"),
            "torch": torch_info,
            "onnxruntime": ort_info,
        }

    def _schedule_async_probe(self, geoclip_py: str, rapidocr_py: str) -> None:
        with self._lock:
            if self._probing or self._stop_ev.is_set():
                return
            self._probing = True

        def _probe_worker() -> None:
            try:
                if self._stop_ev.is_set():
                    return
                self.detect_backends(geoclip_py, rapidocr_py, force=False)
                if not self._stop_ev.is_set():
                    self._broadcast({"type": "model_runtime_updated"})
            except (OSError, subprocess.SubprocessError, RuntimeError, ValueError, TypeError, KeyError) as exc:
                logger.warning("Async backend probe failed: %s", exc)
            finally:
                with self._lock:
                    self._probing = False

        threading.Thread(target=_probe_worker, name="runtime-probe", daemon=True).start()

    def get_status(
        self,
        geoclip_py: str = "",
        rapidocr_py: str = "",
        *,
        force: bool = False,
        async_probe: bool = False,
    ) -> dict[str, Any]:
        cfg = self.get_config()
        probing = False
        if async_probe and not force:
            now = time.time()
            with self._lock:
                hw_cached = self._hw_cache
                torch_cached = self._torch_cache.get(geoclip_py) if geoclip_py else None
                ort_cached = self._ort_cache.get(rapidocr_py) if rapidocr_py else None
                currently_probing = self._probing
            need_probe = hw_cached is None or (now - hw_cached[0]) > 60.0
            hw = hw_cached[1] if hw_cached is not None else {"nvidia": {"present": False, "gpus": []}, "rocm_hardware": False}

            torch_info: dict[str, Any] = {"available": False, "version": "", "cuda": False, "rocm": False, "mps": False, "device_name": "", "vram_total_gb": 0.0}
            if geoclip_py and Path(geoclip_py).exists():
                try:
                    mt = Path(geoclip_py).stat().st_mtime
                except OSError:
                    mt = 0.0
                if torch_cached and torch_cached[0] == mt:
                    torch_info = torch_cached[1]
                else:
                    need_probe = True

            ort_info: dict[str, Any] = {"available": False, "providers": []}
            if rapidocr_py and Path(rapidocr_py).exists():
                try:
                    mt = Path(rapidocr_py).stat().st_mtime
                except OSError:
                    mt = 0.0
                if ort_cached and ort_cached[0] == mt:
                    ort_info = ort_cached[1]
                else:
                    need_probe = True

            if need_probe:
                probing = True
                self._schedule_async_probe(geoclip_py, rapidocr_py)
            else:
                probing = currently_probing

            backends = {
                "os": platform.system(),
                "arch": platform.machine(),
                "nvidia": hw["nvidia"],
                "rocm_hardware": hw["rocm_hardware"],
                "apple_silicon": platform.system() == "Darwin" and platform.machine().lower() in ("arm64", "aarch64"),
                "torch": torch_info,
                "onnxruntime": ort_info,
            }
        else:
            backends = self.detect_backends(geoclip_py, rapidocr_py, force=force)
        resolved = resolve_compute_device(cfg["device_mode"], backends)
        now = time.time()
        idle_limit_s = int(cfg["offload_idle_minutes"]) * 60
        models: dict[str, dict[str, Any]] = {}
        loaded_count = 0
        with self._lock:
            for key in ("geoclip", "osv5m", "rapidocr"):
                w = self._workers.get(key)
                if w and w.alive():
                    idle_s = max(0, int(now - w.last_used_at))
                    off_in = max(0, idle_limit_s - idle_s) if cfg["offload_enabled"] else None
                    models[key] = {
                        "loaded": True,
                        "device": w.device,
                        "warning": w.warning,
                        "idle_seconds": idle_s,
                        "offloads_in_seconds": off_in,
                        "busy": w.busy_count > 0,
                    }
                    loaded_count += 1
                else:
                    models[key] = {
                        "loaded": False,
                        "device": "",
                        "warning": "",
                        "idle_seconds": 0,
                        "offloads_in_seconds": None,
                        "busy": False,
                    }
            last_at = self._last_offload_at
            last_reason = self._last_offload_reason
            off_count = self._offload_count

        return {
            "config": cfg,
            "backends": backends,
            "resolved": resolved,
            "models": models,
            "loaded_count": loaded_count,
            "last_offload_at": last_at,
            "last_offload_reason": last_reason,
            "offload_count": off_count,
            "probing": probing,
        }

    def _get_spawn_lock(self, key: str) -> threading.Lock:
        with self._lock:
            lk = self._spawn_locks.get(key)
            if lk is None:
                lk = threading.Lock()
                self._spawn_locks[key] = lk
            return lk

    def _get_or_spawn(
        self,
        key: str,
        cmd: list[str],
        *,
        env: dict[str, str] | None,
        device_tag: str,
        sig: str,
        stop_ev: threading.Event | None = None,
    ) -> _ResidentWorker:
        spawn_lock = self._get_spawn_lock(key)
        with spawn_lock:
            old_to_kill: _ResidentWorker | None = None
            with self._lock:
                if self._stop_ev.is_set():
                    raise RuntimeError("Model runtime is shutting down.")
                existing = self._workers.get(key)
                if existing and existing.alive() and existing.sig == sig:
                    existing.busy_count += 1
                    existing.last_used_at = time.time()
                    return existing
                if existing:
                    old_to_kill = self._workers.pop(key, None)

            if old_to_kill is not None:
                old_to_kill.terminate(graceful=False)

            w = _ResidentWorker(key, cmd, env=env, device_tag=device_tag, sig=sig)
            try:
                w.wait_ready(timeout=120.0, stop_ev=stop_ev)
            except Exception:
                w.terminate(graceful=False)
                raise
            with self._lock:
                if self._stop_ev.is_set():
                    shutting_down = True
                else:
                    shutting_down = False
                    replaced = self._workers.get(key)
                    self._workers[key] = w
                    w.busy_count += 1
            if shutting_down:
                w.terminate(graceful=False)
                raise RuntimeError("Model runtime is shutting down.")
            if replaced is not None and replaced is not w:
                replaced.terminate(graceful=False)
            self._broadcast({"type": "model_runtime_updated"})
            return w

    def _release_busy(self, key: str, worker: _ResidentWorker) -> None:
        with self._lock:
            worker.busy_count = max(0, worker.busy_count - 1)
            if worker.alive():
                worker.last_used_at = time.time()
            elif self._workers.get(key) is worker:
                self._workers.pop(key, None)

    def run_geoclip(
        self,
        image_paths: list[Path],
        py_exe: str,
        top_k: int = 5,
        *,
        stop_ev: threading.Event | None = None,
    ) -> dict[str, Any]:
        cfg = self.get_config()
        resolved = resolve_compute_device(cfg["device_mode"], self.detect_backends(geoclip_py=py_exe))
        req_dev = resolved["effective_torch_device"]
        sig = f"geoclip:{py_exe}:{req_dev}"
        w = self._get_or_spawn(
            "geoclip",
            [py_exe, "-c", _GEOCLIP_WORKER_PY, req_dev],
            env=build_sanitized_env(allow_network=True, allow_gpu=True, extra={"PYTHONUNBUFFERED": "1"}),
            device_tag=req_dev,
            sig=sig,
            stop_ev=stop_ev,
        )
        try:
            resp = w.call(
                {"cmd": "predict", "top_k": int(top_k), "paths": [str(p) for p in image_paths]},
                timeout=max(180.0, len(image_paths) * 40.0),
                stop_ev=stop_ev,
            )
            if not resp.get("ok"):
                raise RuntimeError(resp.get("error") or "GeoCLIP worker error.")
            return {
                "results": {k: v for k, v in (resp.get("results") or {}).items() if isinstance(v, list)},
                "device": resp.get("device") or w.device,
                "warning": w.warning or resolved["warning"],
            }
        finally:
            self._release_busy("geoclip", w)

    def run_osv5m(
        self,
        image_paths: list[Path],
        py_exe: str,
        repo_dir: Path,
        weights_dir: Path,
        *,
        stop_ev: threading.Event | None = None,
    ) -> dict[str, Any]:
        cfg = self.get_config()
        resolved = resolve_compute_device(cfg["device_mode"], self.detect_backends(geoclip_py=py_exe))
        req_dev = resolved["effective_torch_device"]
        sig = f"osv5m:{py_exe}:{weights_dir}:{req_dev}"
        w = self._get_or_spawn(
            "osv5m",
            [py_exe, "-c", _OSV5M_WORKER_PY, str(repo_dir), str(weights_dir), req_dev],
            env=_offline_runtime_env(),
            device_tag=req_dev,
            sig=sig,
            stop_ev=stop_ev,
        )
        try:
            resp = w.call(
                {"cmd": "predict", "paths": [str(p) for p in image_paths]},
                timeout=max(180.0, len(image_paths) * 45.0),
                stop_ev=stop_ev,
            )
            if not resp.get("ok"):
                raise RuntimeError(resp.get("error") or "OSV-5M worker error.")
            return {
                "results": {k: v for k, v in (resp.get("results") or {}).items() if isinstance(v, dict) and "lat" in v and "lon" in v},
                "device": resp.get("device") or w.device,
                "warning": w.warning or resolved["warning"],
            }
        finally:
            self._release_busy("osv5m", w)

    def run_rapidocr(
        self,
        image_path: Path,
        py_exe: str,
        mod_name: str,
        *,
        stop_ev: threading.Event | None = None,
    ) -> dict[str, Any]:
        cfg = self.get_config()
        resolved = resolve_compute_device(cfg["device_mode"], self.detect_backends(rapidocr_py=py_exe))
        use_cuda = bool(resolved["onnx_use_cuda"])
        dev_tag = "cuda" if use_cuda else "cpu"
        sig = f"rapidocr:{py_exe}:{mod_name}:{dev_tag}"
        w = self._get_or_spawn(
            "rapidocr",
            [py_exe, "-c", _RAPIDOCR_WORKER_PY, mod_name, "1" if use_cuda else "0"],
            env=_offline_runtime_env(),
            device_tag=dev_tag,
            sig=sig,
            stop_ev=stop_ev,
        )
        try:
            resp = w.call({"cmd": "ocr", "path": str(image_path)}, timeout=60.0, stop_ev=stop_ev)
            if not resp.get("ok"):
                raise RuntimeError(resp.get("error") or "RapidOCR worker error.")
            return {
                "lines": [str(x).strip() for x in (resp.get("lines") or []) if str(x).strip()],
                "device": resp.get("device") or w.device,
                "warning": w.warning or resolved["warning"],
            }
        finally:
            self._release_busy("rapidocr", w)

    def _unload_ollama_models(self, ollama_url: str) -> list[str]:
        base = str(ollama_url or "").strip().rstrip("/")
        unloaded: list[str] = []
        try:
            status_code, raw_body = safe_get_json(
                f"{base}/api/ps",
                headers={"Accept": "application/json"},
                timeout=1.5,
                allow_loopback_direct=True,
            )
            if status_code >= 400:
                return unloaded
            data = json.loads(raw_body.decode("utf-8", errors="replace"))
            for m in (data.get("models") or []) if isinstance(data, dict) else []:
                if not isinstance(m, dict):
                    continue
                name = str(m.get("name") or m.get("model") or "").strip()
                if not name:
                    continue
                safe_post_json(
                    f"{base}/api/generate",
                    {"model": name, "keep_alive": 0, "prompt": ""},
                    headers={"Content-Type": "application/json"},
                    timeout=5.0,
                    allow_loopback_direct=True,
                )
                unloaded.append(name)
        except (OSError, http.client.HTTPException, ValueError, RuntimeError) as exc:
            logger.debug("Ollama model unload skipped/failed: %s", exc)
        return unloaded

    def offload_now(self, *, reason: str = "manual", include_ollama: bool = True, ollama_url: str = "http://127.0.0.1:11434") -> dict[str, Any]:
        to_stop: list[tuple[str, _ResidentWorker]] = []
        with self._lock:
            for key, w in list(self._workers.items()):
                if w.busy_count > 0 and reason == "idle_timeout":
                    continue
                to_stop.append((key, w))
                self._workers.pop(key, None)

        unloaded: list[str] = []
        for key, w in to_stop:
            if w.alive():
                unloaded.append(key)
            w.terminate(graceful=True)

        ollama_unloaded: list[str] = []
        if include_ollama and ollama_url:
            ollama_unloaded = self._unload_ollama_models(ollama_url)

        if unloaded or ollama_unloaded:
            with self._lock:
                self._offload_count += 1
                self._last_offload_at = _now_iso()
                self._last_offload_reason = reason
            self._broadcast({"type": "model_runtime_updated"})
        return {"unloaded": unloaded, "ollama_unloaded": ollama_unloaded, "reason": reason}

    def _watchdog_loop(self) -> None:
        while not self._stop_ev.wait(_WATCHDOG_INTERVAL_S):
            cfg = self.get_config()
            if not cfg["offload_enabled"]:
                continue
            limit_s = int(cfg["offload_idle_minutes"]) * 60
            now = time.time()
            stale: list[tuple[str, _ResidentWorker]] = []
            with self._lock:
                for key, w in list(self._workers.items()):
                    if w.busy_count > 0:
                        continue
                    if not w.alive():
                        self._workers.pop(key, None)
                        continue
                    if (now - w.last_used_at) >= limit_s:
                        stale.append((key, w))
                        self._workers.pop(key, None)
            if stale:
                for _key, w in stale:
                    w.terminate(graceful=True)
                with self._lock:
                    self._offload_count += 1
                    self._last_offload_at = _now_iso()
                    self._last_offload_reason = f"idle_{cfg['offload_idle_minutes']}m"
                self._broadcast({"type": "model_runtime_updated"})

    def shutdown(self) -> None:
        self._stop_ev.set()
        self.offload_now(reason="shutdown", include_ollama=False)
