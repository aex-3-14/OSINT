"""Geo-Photo intelligence engine — 100% local CPU-default cascade with zero backend OSM requests.

Base layer (CPU, 100% local):
  1. EXIF + NOAA solar/shadow pre-check & impossible-zone pruning (`app/geophoto_solar.py`).
  2. GeoCLIP (MIT) Top-5 hypotheses + OSV-5M (`osv5m/baseline`, MIT weights ONLY — dataset excluded)
     Top-5 probabilistic street-level fusion & offline reverse geocoding (`app/offline_geo.py`).
  3. RapidOCR strictly offline (Apache-2.0, `app/geophoto_ocr.py`) — zero network requests, zero cache.

Excluded by license guard:
  - StreetCLIP (CC BY-NC 4.0)
  - osv5m dataset (CC BY-SA 4.0)

Optional manual Smart VLM layer lives in `app/geophoto_vlm.py` (OFF by default).
"""

from __future__ import annotations

import concurrent.futures
import csv
import hashlib
import io
import json
import logging
import math
import os
import queue
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .geolocate import _extract_exif_with_exiftool, _parse_jpeg_exif_gps, map_links
from .installer import GITHUB_DOWNLOAD_HOSTS, _http_get_bytes, _sha256_file, _venv_package_version_fast
from .geophoto_ocr import (
    COUNTRY_TLDS,
    CURRENCY_HINTS,
    KNOWN_CITIES,
    PHONE_PREFIX_MAP,
    RAPIDOCR_PACKAGE,
    STREET_CLUES,
    _OCRStoppedError,
    _python_has_module,
    _run_rapidocr_offline as _run_rapidocr_offline,
    _venv_has_module,
    analyze_ocr_hints,
    detect_rapidocr_status,
    run_ocr,
)
from .geophoto_solar import (
    _elevation_to_phase as _elevation_to_phase,
    _evaluate_candidate_sun as _evaluate_candidate_sun,
    _fmt_minutes_hhmm as _fmt_minutes_hhmm,
    _parse_exif_datetime as _parse_exif_datetime,
    _parse_tz_offset as _parse_tz_offset,
    _solar_angles as _solar_angles,
    _solar_declination_and_eot as _solar_declination_and_eot,
    build_solar_precheck,
    check_sun_consistency,
    compute_solar_analysis,
    extract_exif_utc,
    prune_candidates_with_sun,
    resolve_capture_timestamp,
)
from .geophoto_vlm import VLMConfigStore, assert_model_allowed
from .offline_geo import (
    detect_geonames_status,
    install_geonames_cities500,
    reverse_geocode_offline,
)
from .platform_utils import (
    IS_WINDOWS,
    build_sanitized_env,
    csv_safe_row,
    is_termux,
    is_within,
    load_json_safe,
    popen_kwargs,
    run_hidden_kwargs,
    terminate_process_tree,
    termux_prefix,
    write_private_json,
)
from .probability import safe_http_url

logger = logging.getLogger(__name__)
IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".webp", ".tif", ".tiff", ".bmp", ".heic", ".heif"}
MAX_BATCH_FILES = 100

OSV5M_WEIGHTS_REPO = "osv5m/baseline"
OSV5M_WEIGHTS_LICENSE = "MIT (weights only — osv5m CC BY-SA 4.0 dataset excluded)"
OSV5M_QUADTREE_URL = "https://raw.githubusercontent.com/gastruc/osv5m/main/utils/quadtree_10_1000.csv"
OSV5M_QUADTREE_SHA256 = "c08a6f4f903bdfaf94c0c73bf7ae3a00d028a939a659089789703da4d877f796"
OSV5M_LICENSE_URL = "https://raw.githubusercontent.com/gastruc/osv5m/main/LICENSE"
OSV5M_LICENSE_SHA256 = "0fe7fdd59fa8aeadad8370eda2073f175a72be61a456c8f6a504bb627917bab2"
CUDA_PYTORCH_INDEX = "https://download.pytorch.org/whl/cu124"
BLOCKED_OSV5M_TOKENS = (
    "streetclip",
    "street-clip",
    "street_clip",
    "osv5m/osv5m",
    "datasets/osv5m",
    "osv-5m-dataset",
    "osv5m-dataset",
    "osv_5m_dataset",
)

# Minimal zero-hydra MIT inference wrapper matching gastruc/osv5m `models/huggingface.py`
# and `osv5m/baseline` config.json (Copyright (c) 2023 Guillaume Astruc, MIT License).
# Avoids pulling hydra-core / omegaconf / peft or a duplicate LAION CLIP weight download.
_OSV5M_WRAPPER_PY = '''"""Minimal offline MIT inference wrapper for osv5m/baseline (Copyright (c) 2023 Guillaume Astruc)."""
from pathlib import Path
import json
import numpy as np
import pandas as pd
import torch
from torch import nn
from torchvision import transforms
from transformers import CLIPVisionConfig, CLIPVisionModel


class _CLIPBackbone(nn.Module):
    def __init__(self, vision_cfg: CLIPVisionConfig):
        super().__init__()
        self.clip = CLIPVisionModel(vision_cfg)

    def forward(self, x):
        return self.clip(pixel_values=x["img"])["last_hidden_state"]


class _MLPCentroid(nn.Module):
    def __init__(self, initial_dim: int, hidden_dim: list[int], final_dim: int):
        super().__init__()
        self.classif = nn.Sequential(*self._layers([initial_dim] + list(hidden_dim) + [final_dim // 3]))
        self.reg = nn.Sequential(*self._layers([initial_dim] + list(hidden_dim) + [2 * final_dim // 3]))

    @staticmethod
    def _layers(dim: list[int]):
        args = [nn.LayerNorm(dim[0])]
        for i in range(len(dim) - 1):
            args.append(nn.Linear(dim[i], dim[i + 1]))
            if i < len(dim) - 2:
                args.append(nn.GroupNorm(4, dim[i + 1]))
                args.append(nn.GELU())
        return args

    def forward(self, x):
        feat = x[:, 0, :]
        return torch.cat([self.classif(feat), self.reg(feat)], dim=1)


class _HybridHeadCentroid(nn.Module):
    def __init__(self, final_dim: int, quadtree_path: str, use_tanh: bool = True, scale_tanh: float = 1.2):
        super().__init__()
        self.final_dim = final_dim
        self.use_tanh = use_tanh
        self.scale_tanh = scale_tanh
        qt = pd.read_csv(quadtree_path)
        qt[["min_lat", "max_lat", "mean_lat"]] /= 90.0
        qt[["min_lon", "max_lon", "mean_lon"]] /= 180.0
        self.register_buffer("cell_center", torch.tensor(qt[["mean_lat", "mean_lon"]].values, dtype=torch.float32), persistent=False)
        self.register_buffer("cell_size_up", torch.tensor(qt[["max_lat", "max_lon"]].values - qt[["mean_lat", "mean_lon"]].values, dtype=torch.float32), persistent=False)
        self.register_buffer("cell_size_down", torch.tensor(qt[["mean_lat", "mean_lon"]].values - qt[["min_lat", "min_lon"]].values, dtype=torch.float32), persistent=False)

    def _decode_cells(self, reg_raw: torch.Tensor, cls_idx: torch.Tensor) -> torch.Tensor:
        reg = self.scale_tanh * torch.tanh(reg_raw) if self.use_tanh else reg_raw
        reg = reg.view(reg.shape[0], -1, 2)
        if cls_idx.dim() == 1:
            sel = torch.gather(reg, 1, cls_idx.unsqueeze(-1).unsqueeze(-1).expand(reg.shape[0], 1, 2))[:, 0, :]
            size = torch.where(sel > 0, self.cell_size_up[cls_idx], self.cell_size_down[cls_idx])
            gps = torch.clamp(self.cell_center[cls_idx] + sel * size, -1.0, 1.0)
            scale = torch.tensor([np.pi * 0.5, np.pi], dtype=gps.dtype, device=gps.device).unsqueeze(0)
            return gps * scale
        k = cls_idx.shape[1]
        sel = torch.gather(reg, 1, cls_idx.unsqueeze(-1).expand(reg.shape[0], k, 2))
        size = torch.where(sel > 0, self.cell_size_up[cls_idx], self.cell_size_down[cls_idx])
        gps = torch.clamp(self.cell_center[cls_idx] + sel * size, -1.0, 1.0)
        scale = torch.tensor([np.pi * 0.5, np.pi], dtype=gps.dtype, device=gps.device).view(1, 1, 2)
        return gps * scale

    def forward(self, x, gt_label=None):
        logits = x[..., : self.final_dim]
        cls = logits.argmax(dim=-1)
        gps = self._decode_cells(x[..., self.final_dim :], cls)
        return {"label": logits, "gps": gps}

    def forward_topk(self, x, top_k: int = 5):
        logits = x[..., : self.final_dim]
        probs = torch.softmax(logits, dim=-1)
        k = max(1, min(int(top_k), logits.shape[-1]))
        vals, idxs = torch.topk(probs, k=k, dim=-1)
        gps = self._decode_cells(x[..., self.final_dim :], idxs)
        return {"gps": gps, "probs": vals, "indices": idxs}


class _BaselineNet(nn.Module):
    def __init__(self, cfg: dict, quadtree_path: str):
        super().__init__()
        mcfg = cfg.get("model", {})
        b_inst = (mcfg.get("backbone") or {}).get("instance") or {}
        b_path = str(b_inst.get("path") or "").lower()
        blocked_tokens = (
            "streetclip", "street-clip", "street_clip",
            "osv5m/osv5m", "datasets/osv5m", "osv-5m-dataset", "osv5m-dataset", "osv_5m_dataset",
        )
        if any(tok in b_path for tok in blocked_tokens):
            raise ValueError("Blocked: backbone references excluded StreetCLIP (CC BY-NC 4.0) or osv5m dataset (CC BY-SA 4.0).")
        # Derive vision config from config.json when present; fall back to verified LAION ViT-L/14 defaults.
        raw_vcfg = (mcfg.get("backbone") or {}).get("vision_config") or cfg.get("vision_config") or {}
        vcfg = CLIPVisionConfig(
            hidden_size=int(raw_vcfg.get("hidden_size", 1024)),
            intermediate_size=int(raw_vcfg.get("intermediate_size", 4096)),
            num_hidden_layers=int(raw_vcfg.get("num_hidden_layers", 24)),
            num_attention_heads=int(raw_vcfg.get("num_attention_heads", 16)),
            image_size=int(raw_vcfg.get("image_size", 224)),
            patch_size=int(raw_vcfg.get("patch_size", 14)),
            hidden_act=str(raw_vcfg.get("hidden_act", "gelu")),
            layer_norm_eps=float(raw_vcfg.get("layer_norm_eps", 1e-5)),
            projection_dim=int(raw_vcfg.get("projection_dim", 512)),
            num_channels=int(raw_vcfg.get("num_channels", 3)),
        )
        mid_inst = (mcfg.get("mid") or {}).get("instance") or {}
        head_inst = (mcfg.get("head") or {}).get("instance") or {}
        mid_final_dim = int(mid_inst.get("final_dim", 34197))
        head_final_dim = int(head_inst.get("final_dim", 11399))
        if mid_final_dim <= 0 or mid_final_dim % 3 != 0 or (mid_final_dim // 3) != head_final_dim:
            raise ValueError(
                f"Incompatible OSV-5M dimensions: mid.final_dim={mid_final_dim}, head.final_dim={head_final_dim}."
            )
        self.backbone = _CLIPBackbone(vcfg)
        self.mid = _MLPCentroid(
            int(mid_inst.get("initial_dim", 1024)),
            list(mid_inst.get("hidden_dim", [1024, 512])),
            mid_final_dim,
        )
        self.head = _HybridHeadCentroid(
            head_final_dim,
            quadtree_path,
            bool(head_inst.get("use_tanh", True)),
            float(head_inst.get("scale_tanh", 1.2)),
        )
        if int(self.head.cell_center.shape[0]) != head_final_dim:
            raise ValueError(
                f"Quadtree row count ({self.head.cell_center.shape[0]}) does not match head.final_dim ({head_final_dim})."
            )

    def forward(self, img: torch.Tensor):
        return self.head(self.mid(self.backbone({"img": img})), None)["gps"]

    def predict_topk(self, img: torch.Tensor, top_k: int = 5):
        out = self.head.forward_topk(self.mid(self.backbone({"img": img})), top_k=top_k)
        return out["gps"], out["probs"]


class Geolocalizer(nn.Module):
    def __init__(self, config: dict, quadtree_path: str):
        super().__init__()
        self.config = config
        self.model = _BaselineNet(config, quadtree_path)
        self.backbone = self.model.backbone
        self.mid = self.model.mid
        self.head = self.model.head
        self.transform = transforms.Compose([
            transforms.Resize(224, interpolation=transforms.InterpolationMode.BICUBIC, antialias=True),
            transforms.CenterCrop(224),
            transforms.ToTensor(),
            transforms.Normalize(
                mean=[0.48145466, 0.4578275, 0.40821073],
                std=[0.26862954, 0.26130258, 0.27577711],
            ),
        ])

    def forward(self, img: torch.Tensor):
        return self.model(img)

    def predict_topk(self, img: torch.Tensor, top_k: int = 5):
        return self.model.predict_topk(img, top_k=top_k)

    @classmethod
    def from_pretrained(cls, weights_dir: str, local_files_only: bool = True):
        del local_files_only
        wdir = Path(weights_dir)
        cfg_file = wdir / "config.json"
        raw = cfg_file.read_text(encoding="utf-8")
        raw_low = raw.lower()
        blocked_tokens = (
            "streetclip", "street-clip", "street_clip",
            "osv5m/osv5m", "datasets/osv5m", "osv-5m-dataset", "osv5m-dataset", "osv_5m_dataset",
        )
        if any(tok in raw_low for tok in blocked_tokens):
            raise ValueError("Blocked: config.json references excluded StreetCLIP (CC BY-NC 4.0) or osv5m dataset (CC BY-SA 4.0).")
        cfg = json.loads(raw)
        qt = wdir / "quadtree_10_1000.csv"
        if not qt.exists():
            raise FileNotFoundError(f"Missing quadtree centroids CSV: {qt}")
        inst = cls(cfg, str(qt))
        ckpt = wdir / "pytorch_model.bin"
        safe_ckpt = wdir / "model.safetensors"
        if ckpt.exists():
            sd = torch.load(str(ckpt), map_location="cpu", weights_only=True)
        elif safe_ckpt.exists():
            from safetensors.torch import load_file as safe_load_file
            sd = safe_load_file(str(safe_ckpt), device="cpu")
        else:
            raise FileNotFoundError(f"Missing weights file: {ckpt} (or {safe_ckpt})")
        if isinstance(sd, dict):
            if "state_dict" in sd and isinstance(sd["state_dict"], dict):
                sd = sd["state_dict"]
            elif "model" in sd and isinstance(sd["model"], dict) and all(isinstance(v, torch.Tensor) for v in sd["model"].values()):
                sd = sd["model"]
        if not isinstance(sd, dict) or not sd:
            raise RuntimeError("Invalid or empty OSV-5M checkpoint state_dict.")
        # Strip DDP `module.` prefix and bridge transformers v4/v5 CLIPVisionModel key layout.
        model_keys = set(inst.state_dict().keys())
        norm_sd = {}
        for k, v in sd.items():
            nk = k[len("module."):] if k.startswith("module.") else k
            if nk not in model_keys and ".clip.vision_model." in nk:
                cand = nk.replace(".clip.vision_model.", ".clip.", 1)
                if cand in model_keys:
                    nk = cand
            elif nk not in model_keys and ".clip." in nk and ".clip.vision_model." not in nk:
                cand = nk.replace(".clip.", ".clip.vision_model.", 1)
                if cand in model_keys:
                    nk = cand
            norm_sd[nk] = v
        missing, unexpected = inst.load_state_dict(norm_sd, strict=False)
        benign_suffixes = ("position_ids", "cell_center", "cell_size_up", "cell_size_down")
        real_missing = [
            k for k in missing
            if not k.endswith(benign_suffixes)
            and not (k.startswith(("backbone.", "mid.", "head.")) and ("model." + k) in norm_sd)
            and not (k.startswith("model.") and k[len("model."):] in norm_sd)
        ]
        if real_missing:
            raise RuntimeError(f"Incomplete OSV-5M checkpoint load ({len(real_missing)} missing keys): {real_missing[:5]}")
        real_unexpected = [
            k for k in unexpected
            if not k.endswith(benign_suffixes)
            and not (k.startswith(("backbone.", "mid.", "head.")) and ("model." + k) in model_keys)
            and not (k.startswith("model.") and k[len("model."):] in model_keys)
        ]
        if real_unexpected:
            raise RuntimeError(f"Unexpected OSV-5M checkpoint keys ({len(real_unexpected)}): {real_unexpected[:5]}")
        return inst
'''


def install_osv5m_wrapper(data_dir: Path) -> dict[str, Path]:
    """Write the minimal offline MIT OSV-5M inference wrapper into `data/tools/osv5m/repo`."""
    repo_dir = data_dir / "tools" / "osv5m" / "repo"
    models_dir = repo_dir / "models"
    models_dir.mkdir(parents=True, exist_ok=True)
    init_file = models_dir / "__init__.py"
    if not init_file.exists():
        init_file.write_text("", encoding="utf-8")
    wrapper_file = models_dir / "huggingface.py"
    wrapper_file.write_text(_OSV5M_WRAPPER_PY, encoding="utf-8")
    return {"repo_dir": repo_dir, "wrapper_file": wrapper_file}


OCR_SOURCE_URLS = {
    "rapidocr": "https://github.com/RapidAI/RapidOCR",
    "exiftool": "https://github.com/exiftool/exiftool",
    "geoclip": "https://github.com/VicenteVivan/geo-clip",
    "osv5m": "https://huggingface.co/osv5m/baseline",
    "qwen3_vl": "https://ollama.com/library/qwen3-vl",
    "geonames": "https://download.geonames.org/export/dump/cities500.zip",
}


def _offline_env() -> dict[str, str]:
    return build_sanitized_env(
        allow_network=False,
        allow_gpu=True,
        extra={"PYTHONUNBUFFERED": "1"},
    )


class _JobStoppedError(Exception):
    """Raised internally when stop_ev terminates an in-flight Geo-Photo subprocess."""


def _run_interruptible_subprocess(
    cmd: list[str],
    *,
    timeout: float,
    env: dict[str, str] | None = None,
    stop_ev: threading.Event | None = None,
) -> tuple[int, str, str]:
    if stop_ev is not None and stop_ev.is_set():
        raise _JobStoppedError()
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        **popen_kwargs(),
    )
    out_chunks: list[str] = []
    err_chunks: list[str] = []

    def _drain(stream: Any, bucket: list[str]) -> None:
        if stream is None:
            return
        try:
            for chunk in iter(stream.readline, ""):
                bucket.append(chunk)
        except (OSError, ValueError) as exc:
            logger.debug("Subprocess output drain stopped: %s", exc)
        finally:
            try:
                stream.close()
            except Exception:
                pass

    t_out = threading.Thread(target=_drain, args=(proc.stdout, out_chunks), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, err_chunks), daemon=True)
    t_out.start()
    t_err.start()

    start = time.time()
    while proc.poll() is None:
        if stop_ev is not None and stop_ev.is_set():
            terminate_process_tree(proc)
            t_out.join(timeout=2.0)
            t_err.join(timeout=2.0)
            raise _JobStoppedError()
        if time.time() - start > timeout:
            terminate_process_tree(proc)
            t_out.join(timeout=2.0)
            t_err.join(timeout=2.0)
            raise TimeoutError(f"Subprocess timed out after {timeout:.0f}s.")
        if stop_ev is not None:
            stop_ev.wait(0.2)
        else:
            time.sleep(0.2)

    t_out.join(timeout=5.0)
    t_err.join(timeout=5.0)
    return proc.returncode or 0, "".join(out_chunks), "".join(err_chunks)


def _merge_vlm_verifications(existing_items: list[dict[str, Any]], next_items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    saved_vlm = {
        str(it.get("id")): it["vlm_verification"]
        for it in (existing_items or [])
        if it.get("id") and it.get("vlm_verification") is not None
    }
    merged: list[dict[str, Any]] = []
    for it in next_items:
        iid = str(it.get("id") or "")
        if it.get("vlm_verification") is None and iid in saved_vlm:
            copy_it = dict(it)
            copy_it["vlm_verification"] = saved_vlm[iid]
            merged.append(copy_it)
        else:
            merged.append(it)
    return merged


_BLOCKED_HOME_TOP_DIRS = frozenset({
    ".ssh",
    ".gnupg",
    ".gnupg2",
    ".aws",
    ".azure",
    ".kube",
    ".docker",
    ".password-store",
    "appdata",
})


def _validate_batch_folder(folder_path: str, data_dir: Path) -> Path:
    raw = str(folder_path or "").strip().strip('"')
    if not raw or any(ch in raw for ch in ("\x00", "\r", "\n")):
        raise ValueError("Invalid folder path.")
    # Block UNC / Windows device paths BEFORE resolve()/exists() to prevent outbound SMB/NTLM leaks.
    if raw.startswith(("\\\\", "//")):
        raise ValueError("Network/UNC and device paths are blocked for Geo-Photo batch analysis.")
    folder = Path(raw).resolve()
    if not folder.exists() or not folder.is_dir():
        raise ValueError(f"Folder does not exist or is not a directory: {folder_path}")
    if folder == folder.parent:
        raise ValueError("Scanning a filesystem root directory is not allowed. Choose a specific subfolder.")
    home_res = Path.home().resolve()
    data_res = data_dir.resolve()
    temp_res = Path(tempfile.gettempdir()).resolve()
    allowed_roots = [home_res, data_res, Path.cwd().resolve(), temp_res]
    termux_shared_roots: list[Path] = []
    if is_termux():
        storage_home = home_res / "storage"
        for sub_name in ("dcim", "pictures", "downloads", "movies"):
            cand = storage_home / sub_name
            if cand.exists():
                try:
                    res = cand.resolve()
                except OSError:
                    continue
                if res != res.parent:
                    allowed_roots.append(res)
        shared_cand = storage_home / "shared"
        if shared_cand.exists():
            try:
                shared_res = shared_cand.resolve()
            except OSError:
                shared_res = None
            if shared_res is not None and shared_res != shared_res.parent:
                allowed_roots.append(shared_res)
                termux_shared_roots.append(shared_res)
    if not any(is_within(folder, root) for root in allowed_roots):
        raise ValueError("Batch folder must be inside your user profile, workspace, data, or temp directory.")
    if folder == home_res:
        raise ValueError("Scanning your entire home directory is not allowed. Choose a specific subfolder.")
    if folder in termux_shared_roots:
        raise ValueError("Scanning the entire Android shared storage root is not allowed. Choose a specific subfolder (e.g. ~/storage/dcim).")
    if folder == data_res:
        raise ValueError("Scanning the application data root directory is not allowed. Choose a specific subfolder.")
    if is_within(folder, home_res) and not is_within(folder, temp_res):
        rel = folder.relative_to(home_res)
        if rel.parts and rel.parts[0].lower() in _BLOCKED_HOME_TOP_DIRS:
            raise ValueError(f"Sensitive user directory '{folder}' is blocked for Geo-Photo batch analysis.")
        if len(rel.parts) >= 2 and rel.parts[0].lower() == "library" and rel.parts[1].lower() == "keychains":
            raise ValueError(f"Sensitive user directory '{folder}' is blocked for Geo-Photo batch analysis.")
    if IS_WINDOWS:
        sys_drive = os.environ.get("SystemDrive", "C:") + "\\"
        blocked = [
            Path(os.environ.get("WINDIR", sys_drive + "Windows")),
            Path(os.environ.get("ProgramFiles", sys_drive + "Program Files")),
            Path(os.environ.get("ProgramFiles(x86)", sys_drive + "Program Files (x86)")),
            Path(os.environ.get("ProgramData", sys_drive + "ProgramData")),
        ]
    else:
        blocked = [Path(p) for p in ("/etc", "/proc", "/sys", "/dev", "/var", "/usr", "/bin", "/sbin", "/boot")]
        prefix = termux_prefix()
        if prefix is not None:
            blocked.extend(prefix / sub for sub in ("bin", "etc", "include", "lib", "libexec", "share", "var"))
    for bad in blocked:
        try:
            bad_res = bad.resolve()
        except OSError:
            continue
        if is_within(folder, bad_res):
            raise ValueError(f"System directory '{folder}' is blocked for Geo-Photo batch analysis.")
    return folder


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0088
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(min(1.0, math.sqrt(a)))


def rich_map_links(lat: float, lon: float) -> dict[str, str]:
    base = map_links(lat, lon)
    lat_s = f"{lat:.6f}"
    lon_s = f"{lon:.6f}"
    base["street_view"] = f"https://www.google.com/maps/@?api=1&map_action=pano&viewpoint={lat_s},{lon_s}"
    base["esri_sat"] = f"https://www.arcgis.com/apps/mapviewer/index.html?center={lon_s},{lat_s}&level=17&basemap=satellite"
    return base


def _analyze_lighting_with_venv(
    image_path: Path,
    py_exe: str,
    *,
    stop_ev: threading.Event | None = None,
) -> dict[str, Any]:
    snippet = r"""
import json, sys
import numpy as np
from PIL import Image

with Image.open(sys.argv[1]) as src_img:
    img = src_img.convert('RGB')
img.thumbnail((320, 320))
arr = np.asarray(img, dtype=np.float32) / 255.0
h, w, _ = arr.shape
lum = 0.2126 * arr[:,:,0] + 0.7152 * arr[:,:,1] + 0.0722 * arr[:,:,2]
mean_lum = float(lum.mean())
p10, p90 = float(np.percentile(lum, 10)), float(np.percentile(lum, 90))
contrast = p90 - p10
dark_frac = float((lum < 0.16).mean())
bright_frac = float((lum > 0.82).mean())

top = arr[:max(1, h // 3), :, :]
top_r, top_g, top_b = float(top[:,:,0].mean()), float(top[:,:,1].mean()), float(top[:,:,2].mean())
warm_ratio = float(arr[:,:,0].mean() / max(0.01, arr[:,:,2].mean()))
sky_warmth = float(top_r / max(0.01, top_b))

bot = lum[h // 2:, :]
dark_mask = bot < max(0.18, float(np.percentile(bot, 22)))
left_dark = float(dark_mask[:, :w // 2].mean())
right_dark = float(dark_mask[:, w // 2:].mean())
if abs(left_dark - right_dark) < 0.06:
    shadow_dir = 'balanced / frontal or overhead'
elif left_dark > right_dark:
    shadow_dir = 'heavier shadows on LEFT (sun likely from RIGHT)'
else:
    shadow_dir = 'heavier shadows on RIGHT (sun likely from LEFT)'

gy, gx = np.gradient(lum)
grad_mag = np.sqrt(gx**2 + gy**2)
sharpness = float(np.percentile(grad_mag, 90))

r_c, g_c, b_c = arr[:,:,0], arr[:,:,1], arr[:,:,2]
cmax = np.maximum(np.maximum(r_c, g_c), b_c)
cmin = np.minimum(np.minimum(r_c, g_c), b_c)
delta = cmax - cmin
val = cmax
sat = np.where(cmax > 1e-6, delta / np.maximum(cmax, 1e-6), 0.0)
h_deg = np.zeros_like(cmax)
nz = delta > 1e-6
r_max = nz & (cmax == r_c)
g_max = nz & (cmax == g_c) & ~r_max
b_max = nz & ~r_max & ~g_max
h_deg[r_max] = (60.0 * ((g_c[r_max] - b_c[r_max]) / delta[r_max])) % 360.0
h_deg[g_max] = 60.0 * ((b_c[g_max] - r_c[g_max]) / delta[g_max]) + 120.0
h_deg[b_max] = 60.0 * ((r_c[b_max] - g_c[b_max]) / delta[b_max]) + 240.0

sky_h = max(1, int(round(h * 0.35)))
h_top, s_top, v_top = h_deg[:sky_h, :], sat[:sky_h, :], val[:sky_h, :]
sky_blue_mask = (v_top > 0.35) & (s_top > 0.12) & (h_top >= 185.0) & (h_top <= 255.0)
sky_overcast_mask = (v_top > 0.72) & (s_top < 0.18)
sky_warm_mask = (v_top > 0.42) & (s_top > 0.15) & ((h_top <= 55.0) | (h_top >= 325.0))
sky_frac = float((sky_blue_mask | sky_overcast_mask | sky_warm_mask).mean())
sky_blue_frac = float(sky_blue_mask.mean())
sky_overcast_frac = float(sky_overcast_mask.mean())

artificial_warm = (warm_ratio > 1.28 and sky_blue_frac < 0.01 and sky_frac < 0.04)
if sky_frac < 0.03 and bright_frac < 0.10 and (artificial_warm or (mean_lum < 0.40 and contrast < 0.50)):
    scene_env = 'indoor'
elif sky_frac >= 0.07:
    scene_env = 'outdoor'
else:
    scene_env = 'uncertain'

if scene_env == 'indoor':
    green_foliage_pct = 0.0
    snow_ground_pct = 0.0
    road_surface_pct = 0.0
    season_cue = 'unknown'
else:
    fol_y = int(h * 0.25)
    gnd_y = int(h * 0.35)
    road_y = int(h * 0.65)
    fol_mask = (h_deg[fol_y:, :] >= 65.0) & (h_deg[fol_y:, :] <= 165.0) & (sat[fol_y:, :] > 0.22) & (val[fol_y:, :] > 0.15) & (val[fol_y:, :] < 0.85)
    snow_mask = (val[gnd_y:, :] > 0.78) & (sat[gnd_y:, :] < 0.14) & (b_c[gnd_y:, :] >= r_c[gnd_y:, :] * 0.94)
    road_mask = (sat[road_y:, :] < 0.16) & (val[road_y:, :] >= 0.14) & (val[road_y:, :] <= 0.68)
    green_foliage_pct = round(float(fol_mask.mean()) * 100.0, 1)
    snow_ground_pct = round(float(snow_mask.mean()) * 100.0, 1)
    road_surface_pct = round(float(road_mask.mean()) * 100.0, 1)
    if snow_ground_pct >= 18.0 and green_foliage_pct < 6.0:
        season_cue = 'winter'
    elif green_foliage_pct >= 14.0:
        season_cue = 'warm_season'
    else:
        season_cue = 'unknown'

el_range = None
if scene_env == 'indoor':
    phase = 'indoor_dim' if mean_lum < 0.16 else 'indoor'
    implied_ratio = None
    time_hint = 'Indoor scene'
elif mean_lum < 0.16:
    phase = 'night'
    implied_ratio = None
    time_hint = 'Nighttime'
elif top_b > top_r * 1.28 and mean_lum < 0.36:
    phase = 'blue_hour'
    implied_ratio = 6.0
    el_range = [2.0, 12.0]
    time_hint = 'Dawn or dusk'
elif (warm_ratio > 1.22 or sky_warmth > 1.18) and sky_frac >= 0.03:
    phase = 'golden_hour'
    warm_t = max(0.0, min(1.0, (max(warm_ratio, sky_warmth) - 1.18) / 0.65))
    implied_ratio = round(2.4 + warm_t * 2.1, 2)
    el = float(np.degrees(np.arctan(1.0 / implied_ratio)))
    el_range = [round(max(4.0, el - 6.0), 1), round(min(28.0, el + 6.0), 1)]
    time_hint = 'Early morning or late afternoon'
elif contrast < 0.34 or (sky_overcast_frac > 0.45 and sharpness < 0.06):
    phase = 'overcast_or_diffuse'
    implied_ratio = None
    time_hint = 'Daytime'
elif contrast > 0.56 and sharpness > 0.08:
    phase = 'midday_high_sun'
    c_t = max(0.0, min(1.0, (contrast - 0.56) / 0.30))
    s_t = max(0.0, min(1.0, (sharpness - 0.08) / 0.18))
    strength = 0.5 * c_t + 0.5 * s_t
    implied_ratio = round(0.95 - strength * 0.40, 2)
    el = float(np.degrees(np.arctan(1.0 / implied_ratio)))
    el_range = [round(max(35.0, el - 10.0), 1), round(min(75.0, el + 10.0), 1)]
    time_hint = 'Late morning to early afternoon (midday)'
else:
    phase = 'daylight'
    c_t = max(0.0, min(1.0, (contrast - 0.34) / 0.22))
    b_t = max(0.0, min(1.0, sky_blue_frac / 0.50))
    strength = 0.6 * c_t + 0.4 * b_t
    implied_ratio = round(1.85 - strength * 0.80, 2)
    el = float(np.degrees(np.arctan(1.0 / implied_ratio)))
    el_range = [round(max(18.0, el - 9.0), 1), round(min(52.0, el + 9.0), 1)]
    time_hint = 'Morning or afternoon'

print('__LIGHT_JSON__' + json.dumps({
    'width': img.width, 'height': img.height,
    'mean_luminance': round(mean_lum, 3),
    'contrast_p90_p10': round(contrast, 3),
    'dark_pixel_pct': round(dark_frac * 100, 1),
    'bright_pixel_pct': round(bright_frac * 100, 1),
    'warmth_rb_ratio': round(warm_ratio, 3),
    'sky_warmth_rb': round(sky_warmth, 3),
    'shadow_direction_hint': shadow_dir,
    'shadow_edge_sharpness': round(sharpness, 3),
    'scene_environment': scene_env,
    'sky_fraction_pct': round(sky_frac * 100.0, 1),
    'green_foliage_pct': green_foliage_pct,
    'snow_ground_pct': snow_ground_pct,
    'road_surface_pct': road_surface_pct,
    'season_cue': season_cue,
    'elevation_range_deg': el_range,
    'detected_phase': phase,
    'suggested_shadow_ratio': implied_ratio,
    'time_of_day_hint': time_hint,
}))
"""
    rc, stdout, stderr = _run_interruptible_subprocess(
        [py_exe, "-c", snippet, str(image_path)],
        timeout=25.0,
        env=_offline_env(),
        stop_ev=stop_ev,
    )
    if rc != 0:
        detail = (stderr or stdout).strip()[-300:]
        raise RuntimeError(f"Lighting analysis failed (exit {rc}): {detail}")
    for line in stdout.splitlines():
        if line.startswith("__LIGHT_JSON__"):
            return json.loads(line[len("__LIGHT_JSON__") :])
    detail = (stderr or stdout).strip()[-300:]
    raise RuntimeError(f"Lighting analysis returned no result marker: {detail}")


# ===== Batched GeoCLIP (MIT) & OSV-5M (MIT weights ONLY) Cascade =====

def detect_osv5m_status(data_dir: Path) -> dict[str, Any]:
    assert_model_allowed(OSV5M_WEIGHTS_REPO)
    base_dir = data_dir / "tools" / "osv5m"
    weights_dir = base_dir / "weights"
    cfg_file = weights_dir / "config.json"
    bin_file = weights_dir / "pytorch_model.bin"
    safe_file = weights_dir / "model.safetensors"
    qt_file = weights_dir / "quadtree_10_1000.csv"
    wrapper_file = base_dir / "repo" / "models" / "huggingface.py"
    has_weights = cfg_file.exists() and (bin_file.exists() or safe_file.exists())
    size_mb = 0.0
    if has_weights:
        wfile = bin_file if bin_file.exists() else safe_file
        try:
            size_mb = round(wfile.stat().st_size / 1e6, 1)
        except OSError:
            pass
    return {
        "installed": has_weights and qt_file.exists() and wrapper_file.exists(),
        "weights_present": has_weights,
        "quadtree_present": qt_file.exists(),
        "wrapper_present": wrapper_file.exists(),
        "repo": OSV5M_WEIGHTS_REPO,
        "license": OSV5M_WEIGHTS_LICENSE,
        "weights_dir": str(weights_dir),
        "weights_size_mb": size_mb,
        "dataset_excluded": True,
        "streetclip_excluded": True,
        "source_url": OCR_SOURCE_URLS["osv5m"],
    }


def _valid_coord(lat_raw: Any, lon_raw: Any) -> tuple[float, float] | None:
    if isinstance(lat_raw, bool) or isinstance(lon_raw, bool):
        return None
    try:
        lat, lon = float(lat_raw), float(lon_raw)
    except (TypeError, ValueError):
        return None
    if not (math.isfinite(lat) and math.isfinite(lon) and -90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
        return None
    return lat, lon


def _valid_conf(conf_raw: Any, default: float = 0.0) -> float:
    if isinstance(conf_raw, bool):
        return default
    try:
        val = float(conf_raw)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(val):
        return default
    return max(0.0, min(1.0, val))


def _fetch_verified_file(
    target: Path,
    url: str,
    expected_sha: str,
    *,
    timeout: int = 60,
    max_bytes: int = 20 * 1024 * 1024,
    allowed_hosts: tuple[str, ...] | None = None,
) -> None:
    """Download a pinned HTTPS file, verify SHA-256, and atomically write to target."""
    if target.exists():
        try:
            if hashlib.sha256(target.read_bytes()).hexdigest() == expected_sha:
                return
        except OSError:
            pass
        target.unlink(missing_ok=True)
    get_kw: dict[str, Any] = {"timeout": timeout, "max_bytes": max_bytes}
    if allowed_hosts is not None:
        get_kw["allowed_hosts"] = allowed_hosts
    data = _http_get_bytes(url, **get_kw)
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected_sha:
        raise RuntimeError(f"SHA-256 mismatch for {target.name}: got {actual}, expected {expected_sha}")
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}-", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp_path, target)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _check_osv5m_config_safe(config_path: Path) -> None:
    raw = config_path.read_text(encoding="utf-8", errors="replace").lower()
    if any(tok in raw for tok in BLOCKED_OSV5M_TOKENS):
        config_path.unlink(missing_ok=True)
        raise ValueError("Blocked osv5m checkpoint: config.json references excluded StreetCLIP (CC BY-NC 4.0) or osv5m dataset (CC BY-SA 4.0).")


def run_geoclip_batch(
    image_paths: list[Path],
    py_exe: str,
    top_k: int = 5,
    *,
    stop_ev: threading.Event | None = None,
    model_runtime: Any = None,
    runtime_meta_out: dict[str, Any] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    if not image_paths or not py_exe or not Path(py_exe).exists():
        return {}
    if model_runtime is not None:
        try:
            res = model_runtime.run_geoclip(image_paths, py_exe, top_k=top_k, stop_ev=stop_ev)
        except InterruptedError as exc:
            raise _JobStoppedError(str(exc)) from exc
        if runtime_meta_out is not None:
            runtime_meta_out["device"] = res.get("device") or "cpu"
            runtime_meta_out["warning"] = res.get("warning") or ""
        return dict(res.get("results") or {})
    k = max(1, min(10, int(top_k)))
    snippet = (
        "import json, sys\n"
        "import torch\n"
        "if hasattr(torch, 'jit') and not hasattr(torch.jit, 'script'):\n"
        "    torch.jit.script = lambda obj=None, *a, **kw: (lambda f: f) if obj is None else obj\n"
        "from geoclip import GeoCLIP\n"
        "model = GeoCLIP()\n"
        "k = int(sys.argv[1])\n"
        "paths = json.loads(sys.argv[2])\n"
        "out = {}\n"
        "for p in paths:\n"
        "    try:\n"
        "        gps, probs = model.predict(p, top_k=k)\n"
        "        out[p] = [{'lat': float(g[0]), 'lon': float(g[1]), 'confidence': round(float(pr), 4)} for g, pr in zip(gps, probs)]\n"
        "    except Exception as exc:\n"
        "        out[p] = {'error': str(exc)}\n"
        "print('__GEOCLIP_BATCH__' + json.dumps(out))\n"
    )
    rc, stdout, stderr = _run_interruptible_subprocess(
        [py_exe, "-c", snippet, str(k), json.dumps([str(p) for p in image_paths])],
        timeout=max(180, len(image_paths) * 40),
        stop_ev=stop_ev,
    )
    if rc != 0:
        detail = (stderr or stdout).strip()[-300:]
        raise RuntimeError(f"GeoCLIP batch failed (exit {rc}): {detail}")
    for ln in stdout.splitlines():
        if ln.startswith("__GEOCLIP_BATCH__"):
            raw = json.loads(ln[len("__GEOCLIP_BATCH__") :])
            return {k_p: v for k_p, v in raw.items() if isinstance(v, list)}
    detail = (stderr or stdout).strip()[-300:]
    raise RuntimeError(f"GeoCLIP batch returned no output marker: {detail}")


def _verify_osv5m_integrity(weights_dir: Path) -> None:
    manifest_path = weights_dir / "weights_integrity.json"
    if not manifest_path.is_file():
        return
    manifest = load_json_safe(manifest_path, {})
    if not isinstance(manifest, dict):
        return
    for fname in ("config.json", "pytorch_model.bin"):
        want = str(manifest.get(fname) or "").strip().lower()
        if not want or not re.match(r"^[0-9a-f]{64}\Z", want):
            continue
        fpath = weights_dir / fname
        if not fpath.is_file():
            raise RuntimeError(f"OSV-5M integrity check failed: missing {fname}. Reinstall OSV-5M weights.")
        actual = _sha256_file(fpath)
        if actual != want:
            raise RuntimeError(f"OSV-5M integrity check failed: {fname} SHA-256 mismatch. Reinstall OSV-5M weights.")


def run_osv5m_batch(
    image_paths: list[Path],
    py_exe: str,
    weights_dir: Path,
    *,
    stop_ev: threading.Event | None = None,
    model_runtime: Any = None,
    runtime_meta_out: dict[str, Any] | None = None,
) -> dict[str, dict[str, Any]]:
    assert_model_allowed(OSV5M_WEIGHTS_REPO)
    if not image_paths or not py_exe or not Path(py_exe).exists():
        return {}
    cfg_path = weights_dir / "config.json"
    if not cfg_path.exists():
        return {}
    _check_osv5m_config_safe(cfg_path)
    _verify_osv5m_integrity(weights_dir)
    repo_dir = weights_dir.parent / "repo"
    if not (repo_dir / "models" / "huggingface.py").exists():
        return {}
    if model_runtime is not None:
        try:
            res = model_runtime.run_osv5m(image_paths, py_exe, repo_dir, weights_dir, stop_ev=stop_ev)
        except InterruptedError as exc:
            raise _JobStoppedError(str(exc)) from exc
        if runtime_meta_out is not None:
            runtime_meta_out["device"] = res.get("device") or "cpu"
            runtime_meta_out["warning"] = res.get("warning") or ""
        return dict(res.get("results") or {})

    snippet = (
        "import json, math, os, sys\n"
        "os.environ['HF_HUB_OFFLINE'] = '1'\n"
        "os.environ['TRANSFORMERS_OFFLINE'] = '1'\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "import torch\n"
        "from PIL import Image\n"
        "from models.huggingface import Geolocalizer\n"
        "model = Geolocalizer.from_pretrained(sys.argv[2], local_files_only=True)\n"
        "model.eval()\n"
        "paths = json.loads(sys.argv[3])\n"
        "out = {}\n"
        "with torch.no_grad():\n"
        "    for p in paths:\n"
        "        try:\n"
        "            with Image.open(p) as src_img:\n"
        "                img = src_img.convert('RGB')\n"
        "            x = model.transform(img).unsqueeze(0)\n"
        "            if hasattr(model, 'predict_topk'):\n"
        "                gps_k, probs_k = model.predict_topk(x, top_k=5)\n"
        "                topk = []\n"
        "                for g_row, pv in zip(gps_k[0].tolist(), probs_k[0].tolist()):\n"
        "                    lv, lo = float(g_row[0]), float(g_row[1])\n"
        "                    if abs(lv) <= math.pi / 2 + 0.05 and abs(lo) <= math.pi + 0.05:\n"
        "                        lv, lo = math.degrees(lv), math.degrees(lo)\n"
        "                    topk.append({'lat': round(lv, 6), 'lon': round(lo, 6), 'confidence': round(float(pv), 4)})\n"
        "                if not topk:\n"
        "                    raise ValueError('OSV-5M returned no top-k candidates.')\n"
        "                out[p] = {'lat': topk[0]['lat'], 'lon': topk[0]['lon'], 'confidence': topk[0]['confidence'], 'top_k': topk, 'source': 'OSV-5M (MIT weights)'}\n"
        "            else:\n"
        "                gps = model(x)[0].tolist()\n"
        "                lat_v, lon_v = float(gps[0]), float(gps[1])\n"
        "                if abs(lat_v) <= math.pi / 2 + 0.05 and abs(lon_v) <= math.pi + 0.05:\n"
        "                    lat_v, lon_v = math.degrees(lat_v), math.degrees(lon_v)\n"
        "                out[p] = {'lat': round(lat_v, 6), 'lon': round(lon_v, 6), 'source': 'OSV-5M (MIT weights)'}\n"
        "        except Exception as exc:\n"
        "            out[p] = {'error': str(exc)}\n"
        "print('__OSV5M_BATCH__' + json.dumps(out))\n"
    )
    rc, stdout, stderr = _run_interruptible_subprocess(
        [py_exe, "-c", snippet, str(repo_dir), str(weights_dir), json.dumps([str(p) for p in image_paths])],
        timeout=max(180, len(image_paths) * 45),
        env=_offline_env(),
        stop_ev=stop_ev,
    )
    if rc != 0:
        detail = (stderr or stdout).strip()[-300:]
        raise RuntimeError(f"OSV-5M batch failed (exit {rc}): {detail}")
    for ln in stdout.splitlines():
        if ln.startswith("__OSV5M_BATCH__"):
            raw = json.loads(ln[len("__OSV5M_BATCH__") :])
            return {k_p: v for k_p, v in raw.items() if isinstance(v, dict) and "lat" in v and "lon" in v}
    detail = (stderr or stdout).strip()[-300:]
    raise RuntimeError(f"OSV-5M batch returned no output marker: {detail}")


_GEOCLIP_CALIBRATION_TEMP = 0.90
_OSV5M_CALIBRATION_TEMP = 1.15
_MAX_CALIBRATED_MASS = 0.96
_FUSION_KERNEL_SIGMA_KM = 110.0
_FUSION_KERNEL_CUTOFF_KM = 300.0
_CENTROID_BLEND_MAX_KM = 25.0
_OSV5M_TOP1_INJECT_MIN_KM = 100.0
_AGREEMENT_TIER_RANK = {"exact_city": 3, "same_region": 2, "near_region": 1, "divergent": 0}


def _calibrate_model_probs(raw_confs: list[float], temperature: float) -> list[float]:
    """Temperature-scale a model's top-K probabilities while preserving a Cromwell ignorance floor."""
    cleaned = [max(0.0, min(1.0, float(c))) for c in raw_confs]
    total = sum(cleaned)
    if total <= 0.0:
        return [0.0] * len(cleaned)
    mass = min(_MAX_CALIBRATED_MASS, min(1.0, total) ** temperature)
    scaled = [(c ** (1.0 / temperature)) if c > 0.0 else 0.0 for c in cleaned]
    denom = sum(scaled)
    if denom <= 0.0:
        return [0.0] * len(cleaned)
    return [mass * (s / denom) for s in scaled]


def _spatial_support_kernel(dist_km: float) -> float:
    """Smooth Gaussian spatial kernel over Haversine distance with hard 300 km cutoff."""
    if dist_km > _FUSION_KERNEL_CUTOFF_KM:
        return 0.0
    return math.exp(-0.5 * (dist_km / _FUSION_KERNEL_SIGMA_KM) ** 2)


def _weighted_spherical_centroid(points: list[tuple[float, float, float]]) -> tuple[float, float]:
    """Compute confidence-weighted centroid on the unit sphere (safe across ±180° and high latitudes)."""
    sx = 0.0
    sy = 0.0
    sz = 0.0
    for lat, lon, w in points:
        if w <= 0.0:
            continue
        lat_r = math.radians(lat)
        lon_r = math.radians(lon)
        cos_lat = math.cos(lat_r)
        sx += w * cos_lat * math.cos(lon_r)
        sy += w * cos_lat * math.sin(lon_r)
        sz += w * math.sin(lat_r)
    norm = math.sqrt(sx * sx + sy * sy + sz * sz)
    if norm <= 1e-12:
        return (points[0][0], points[0][1])
    return (
        round(math.degrees(math.atan2(sz, math.hypot(sx, sy))), 6),
        round(math.degrees(math.atan2(sy, sx)), 6),
    )


def _finite_float_or(raw: Any, default: float | None) -> float | None:
    if isinstance(raw, bool) or raw is None:
        return default
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return default
    return val if math.isfinite(val) else default


def _scene_fusion_reliabilities(lighting: dict[str, Any] | None) -> tuple[float, float, str]:
    """Select (geoclip_reliability, osv5m_reliability, profile_name) from visual scene cues."""
    if not isinstance(lighting, dict) or not lighting:
        return (1.0, 1.0, "balanced")
    env = str(lighting.get("scene_environment") or "").strip().lower()
    phase = str(lighting.get("detected_phase") or "").strip().lower()
    sky_pct = _finite_float_or(lighting.get("sky_fraction_pct"), 0.0) or 0.0
    road_pct = _finite_float_or(lighting.get("road_surface_pct"), None)
    if env == "indoor" or phase in ("indoor", "indoor_dim"):
        return (1.0, 0.45, "indoor")
    if phase == "night":
        return (1.0, 0.72, "night")
    if env == "outdoor" and road_pct is not None and road_pct >= 18.0 and sky_pct >= 10.0:
        return (0.75, 1.0, "street_outdoor")
    if env == "outdoor":
        return (0.90, 1.0, "outdoor")
    return (1.0, 1.0, "balanced")


def _dempster_mixture_score(
    s_geo: float,
    c_geo_far: float,
    rel_geo: float,
    s_osv: float,
    c_osv_far: float,
    rel_osv: float,
) -> float:
    """Symmetric discounted Dempster-style combination with damped conflict normalization."""
    ag = min(1.0, max(0.0, rel_geo * s_geo))
    cg = min(max(0.0, 1.0 - ag), max(0.0, rel_geo * c_geo_far))
    ug = max(0.0, 1.0 - ag - cg)
    ao = min(1.0, max(0.0, rel_osv * s_osv))
    co = min(max(0.0, 1.0 - ao), max(0.0, rel_osv * c_osv_far))
    uo = max(0.0, 1.0 - ao - co)
    num = ag * ao + ag * uo + ug * ao
    if num <= 0.0:
        return 0.0
    conflict = ag * co + cg * ao
    val = num / max(1e-6, 1.0 - 0.5 * conflict)
    return round(min(0.98, max(0.01, val)), 4)


def fuse_geoclip_and_osv5m(
    geoclip_preds: list[dict[str, Any]],
    osv5m_pred: dict[str, Any] | None,
    *,
    data_dir: Path | None = None,
    lighting: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Combine GeoCLIP Top-5 and OSV-5M MIT Top-5 via calibrated mixture scoring and centroid blending."""
    geo_items: list[dict[str, float]] = []
    for p in geoclip_preds or []:
        if not isinstance(p, dict) or "lat" not in p or "lon" not in p:
            continue
        coords = _valid_coord(p["lat"], p["lon"])
        if coords is None:
            continue
        geo_items.append({
            "lat": coords[0],
            "lon": coords[1],
            "raw_conf": _valid_conf(p.get("confidence"), 0.0),
        })

    def _geoclip_only_result() -> tuple[list[dict[str, Any]], dict[str, Any]]:
        solo: list[dict[str, Any]] = []
        for g in geo_items:
            base_conf = round(g["raw_conf"], 4)
            solo.append({
                "lat": g["lat"],
                "lon": g["lon"],
                "base_confidence": base_conf,
                "confidence": base_conf,
                "probability_pct": int(round(base_conf * 100)),
                "address": reverse_geocode_offline(g["lat"], g["lon"], data_dir),
                "source": "GeoCLIP (MIT)",
                "osv5m_distance_km": None,
                "osv5m_agreement": "unavailable",
                "centroid_blended": False,
                "links": rich_map_links(g["lat"], g["lon"]),
            })
        solo.sort(key=lambda x: -float(x["confidence"]))
        for idx, c in enumerate(solo, start=1):
            c["rank"] = idx
        return solo, {"status": "not_run", "best_agreement": "unavailable", "min_distance_km": None, "boost_applied_pp": 0}

    if not isinstance(osv5m_pred, dict):
        return _geoclip_only_result()

    raw_topk = osv5m_pred.get("top_k")
    osv_items: list[dict[str, float]] = []
    if isinstance(raw_topk, list) and raw_topk:
        for entry in raw_topk[:5]:
            if isinstance(entry, dict) and "lat" in entry and "lon" in entry:
                coords = _valid_coord(entry["lat"], entry["lon"])
                if coords is None:
                    continue
                osv_items.append({
                    "lat": coords[0],
                    "lon": coords[1],
                    "raw_conf": _valid_conf(entry.get("confidence"), 0.2),
                })
    if not osv_items and "lat" in osv5m_pred and "lon" in osv5m_pred:
        coords = _valid_coord(osv5m_pred["lat"], osv5m_pred["lon"])
        if coords is not None:
            osv_items = [{
                "lat": coords[0],
                "lon": coords[1],
                "raw_conf": _valid_conf(osv5m_pred.get("confidence"), 0.5),
            }]
    if not osv_items:
        return _geoclip_only_result()

    geo_cal = _calibrate_model_probs([g["raw_conf"] for g in geo_items], _GEOCLIP_CALIBRATION_TEMP)
    for g, cp in zip(geo_items, geo_cal, strict=True):
        g["cal_prob"] = cp
    osv_cal = _calibrate_model_probs([o["raw_conf"] for o in osv_items], _OSV5M_CALIBRATION_TEMP)
    for o, cp in zip(osv_items, osv_cal, strict=True):
        o["cal_prob"] = cp
    rel_geo, rel_osv, scene_profile = _scene_fusion_reliabilities(lighting)

    union_entries: list[dict[str, Any]] = []
    absorbed_osv: set[int] = set()
    centroids_blended = 0
    osv1_owner_entry: dict[str, Any] | None = None

    for g in geo_items:
        dists: list[tuple[int, dict[str, float], float]] = []
        min_d: float | None = None
        for j, o in enumerate(osv_items):
            d = haversine_km(g["lat"], g["lon"], o["lat"], o["lon"])
            dists.append((j, o, d))
            if min_d is None or d < min_d:
                min_d = d
        min_d_val = min_d if min_d is not None else 0.0
        if min_d_val <= 25.0:
            ag = "exact_city"
        elif min_d_val <= 100.0:
            ag = "same_region"
        elif min_d_val <= _FUSION_KERNEL_CUTOFF_KM:
            ag = "near_region"
        else:
            ag = "divergent"

        near_osv = [(j, o, d) for j, o, d in dists if d <= _CENTROID_BLEND_MAX_KM]
        if near_osv:
            blend_pts = [(g["lat"], g["lon"], rel_geo * max(g["cal_prob"], 1e-4))]
            for j, o, d in near_osv:
                absorbed_osv.add(j)
                blend_pts.append((o["lat"], o["lon"], rel_osv * max(o["cal_prob"], 1e-4) * _spatial_support_kernel(d)))
            xlat, xlon = _weighted_spherical_centroid(blend_pts)
            centroid_blended = True
            centroids_blended += 1
        else:
            xlat, xlon = g["lat"], g["lon"]
            centroid_blended = False

        base_conf = round(g["raw_conf"], 4)
        cand: dict[str, Any] = {
            "lat": xlat,
            "lon": xlon,
            "base_confidence": base_conf,
            "osv5m_distance_km": round(min_d_val, 1),
            "osv5m_agreement": ag,
            "centroid_blended": centroid_blended,
            "_origin": "geoclip",
        }
        if osv1_owner_entry is None and any(j == 0 for j, _, _ in near_osv):
            osv1_owner_entry = cand
        union_entries.append(cand)

    for j, o in enumerate(osv_items):
        if j in absorbed_osv:
            continue
        min_geo_d = min((haversine_km(o["lat"], o["lon"], g["lat"], g["lon"]) for g in geo_items), default=None)
        cand = {
            "lat": o["lat"],
            "lon": o["lon"],
            "base_confidence": round(o["raw_conf"], 4),
            "osv5m_distance_km": 0.0,
            "osv5m_agreement": "backup",
            "geoclip_distance_km": round(min_geo_d, 1) if min_geo_d is not None else None,
            "centroid_blended": False,
            "_origin": "osv5m",
            "_osv_idx": j,
        }
        if j == 0:
            osv1_owner_entry = cand
        union_entries.append(cand)

    best_dist: float | None = None
    best_ag = "divergent"
    max_boost = 0.0
    matched_any = False

    for entry in union_entries:
        xlat, xlon = float(entry["lat"]), float(entry["lon"])
        s_geo = 0.0
        c_geo_far = 0.0
        for g in geo_items:
            d = haversine_km(xlat, xlon, g["lat"], g["lon"])
            k = _spatial_support_kernel(d)
            if k > 0.0:
                s_geo += g["cal_prob"] * k
            else:
                c_geo_far += g["cal_prob"]
        s_geo = min(1.0, s_geo)

        s_osv = 0.0
        c_osv_far = 0.0
        for o in osv_items:
            d = haversine_km(xlat, xlon, o["lat"], o["lon"])
            k = _spatial_support_kernel(d)
            if k > 0.0:
                s_osv += o["cal_prob"] * k
            else:
                c_osv_far += o["cal_prob"]
        s_osv = min(1.0, s_osv)

        conf = _dempster_mixture_score(s_geo, c_geo_far, rel_geo, s_osv, c_osv_far, rel_osv)
        entry["confidence"] = conf
        entry["probability_pct"] = int(round(conf * 100))
        entry["geoclip_support"] = round(s_geo, 4)
        entry["osv5m_support"] = round(s_osv, 4)
        entry["address"] = reverse_geocode_offline(xlat, xlon, data_dir)
        entry["links"] = rich_map_links(xlat, xlon)

        if entry["_origin"] == "geoclip":
            ag = str(entry["osv5m_agreement"])
            d_km = float(entry["osv5m_distance_km"])
            if best_dist is None or d_km < best_dist:
                best_dist = d_km
            if ag in ("exact_city", "same_region", "near_region"):
                matched_any = True
                entry["source"] = "GeoCLIP + OSV-5M (MIT)"
                actual_boost = round(max(0.0, conf - float(entry["base_confidence"])), 4)
                if actual_boost > max_boost:
                    max_boost = actual_boost
                if _AGREEMENT_TIER_RANK[ag] > _AGREEMENT_TIER_RANK[best_ag]:
                    best_ag = ag
            else:
                entry["source"] = "GeoCLIP (MIT)"
        else:
            gd = entry.get("geoclip_distance_km")
            if geo_items and gd is not None and float(gd) <= _FUSION_KERNEL_CUTOFF_KM:
                entry["source"] = "OSV-5M + GeoCLIP (MIT)"
            else:
                entry["source"] = "OSV-5M (MIT weights)"

    union_entries.sort(key=lambda x: (-float(x["confidence"]), -float(x["base_confidence"])))
    max_out = max(5, len(geo_items))
    selected = list(union_entries[:max_out])

    top1_dist_km = (
        haversine_km(geo_items[0]["lat"], geo_items[0]["lon"], osv_items[0]["lat"], osv_items[0]["lon"])
        if geo_items
        else None
    )
    must_keep_osv1 = top1_dist_km is None or top1_dist_km > _OSV5M_TOP1_INJECT_MIN_KM or not matched_any
    if must_keep_osv1 and osv1_owner_entry is not None and not any(x is osv1_owner_entry for x in selected):
        selected.append(osv1_owner_entry)

    osv5m_top1_injected = bool(
        osv1_owner_entry is not None
        and any(x is osv1_owner_entry for x in selected)
        and 0 not in absorbed_osv
    )

    fused: list[dict[str, Any]] = []
    for idx, entry in enumerate(selected, start=1):
        clean = {k: v for k, v in entry.items() if k not in ("_origin", "_osv_idx")}
        clean["rank"] = idx
        fused.append(clean)

    olat, olon = osv_items[0]["lat"], osv_items[0]["lon"]
    return fused, {
        "status": "fused",
        "osv5m_lat": olat,
        "osv5m_lon": olon,
        "osv5m_top_k_count": len(osv_items),
        "best_agreement": best_ag if matched_any else "divergent",
        "min_distance_km": best_dist,
        "boost_applied_pp": int(round(max_boost * 100)),
        "scene_profile": scene_profile,
        "model_weights": {"geoclip": round(rel_geo, 2), "osv5m": round(rel_osv, 2)},
        "centroids_blended": centroids_blended,
        "osv5m_top1_injected": osv5m_top1_injected,
    }


# ===== Confidence Card Computation =====

def _check_ocr_match(ocr: dict[str, Any] | None, address: str) -> dict[str, str]:
    if not ocr or not (ocr.get("hints") or []):
        return {"status": "none", "message": "No sign text clues extracted."}
    addr_low = str(address or "").lower()
    if not addr_low:
        regs = ", ".join((ocr.get("regions") or [])[:3])
        return {
            "status": "manual_check",
            "message": f"Offline RapidOCR suggests: {regs}. Click Search in browser next to sign text to verify manually (zero OSM backend calls).",
        }
    for h in ocr.get("hints") or []:
        tokens = [t.strip().lower() for t in re.split(r"[/,]", h.get("region", "")) if len(t.strip()) >= 4]
        val_low = str(h.get("value", "")).lower()
        if any(tok in addr_low for tok in tokens) or (h.get("kind") == "City / Place" and val_low in addr_low):
            return {"status": "match", "message": f"Matches '{h['value']}' ({h['region']})"}
    non_en = [h for h in (ocr.get("hints") or []) if h.get("confidence", 0) >= 0.85 and "english" not in str(h.get("value", "")).lower()]
    if non_en:
        return {"status": "conflict", "message": f"Sign suggests {non_en[0]['region']} vs {address}"}
    return {"status": "none", "message": "Inconclusive sign clues."}


def compute_confidence_card(
    exif_loc: dict[str, Any] | None,
    predictions: list[dict[str, Any]],
    ocr: dict[str, Any] | None,
    sun_consistency: dict[str, Any] | None,
    *,
    osv5m_fusion: dict[str, Any] | None = None,
    precheck: dict[str, Any] | None = None,
) -> dict[str, Any]:
    preds = sorted(predictions or [], key=lambda p: -_valid_conf(p.get("confidence"), 0.0))
    factors: list[dict[str, str]] = []

    if exif_loc and "lat" in exif_loc and "lon" in exif_loc:
        exif_err = None
        if preds:
            exif_err = round(haversine_km(exif_loc["lat"], exif_loc["lon"], preds[0]["lat"], preds[0]["lon"]), 2)
            factors.append({
                "label": "EXIF vs AI #1 Distance",
                "value": f"{exif_err} km",
                "tone": "ok" if exif_err < 10 else ("info" if exif_err < 100 else "warn"),
            })
        factors.insert(0, {"label": "EXIF GPS Metadata", "value": "Present (Exact Coordinates)", "tone": "ok"})
        return {
            "verdict": "exif_verified",
            "verdict_label": "EXIF Verified",
            "overall_pct": 100,
            "top1_pct": int(round(_valid_conf(preds[0].get("confidence"), 0.0) * 100)) if preds else 100,
            "margin_pp": None,
            "cluster_radius_km": None,
            "cluster_count_50km": None,
            "exif_error_km": exif_err,
            "ocr_match": _check_ocr_match(ocr, str(exif_loc.get("address") or "")),
            "factors": factors,
        }

    if not preds:
        return {
            "verdict": "none",
            "verdict_label": "No Location Data",
            "overall_pct": 0,
            "top1_pct": 0,
            "margin_pp": 0,
            "cluster_radius_km": None,
            "cluster_count_50km": 0,
            "exif_error_km": None,
            "ocr_match": _check_ocr_match(ocr, ""),
            "factors": [{"label": "Location Source", "value": "No EXIF GPS and no AI prediction", "tone": "neutral"}],
        }

    top1 = preds[0]
    top1_pct = int(round(_valid_conf(top1.get("confidence"), 0.0) * 100))
    top2_pct = int(round(_valid_conf(preds[1].get("confidence"), 0.0) * 100)) if len(preds) > 1 else 0
    margin_pp = top1_pct - top2_pct

    dists = [haversine_km(top1["lat"], top1["lon"], p["lat"], p["lon"]) for p in preds[1:]]
    within_50 = 1 + sum(1 for d in dists if d <= 50.0)
    top3_dists = sorted(dists[:2])
    cluster_km = round(sum(top3_dists) / len(top3_dists), 1) if top3_dists else None

    score = float(top1_pct)
    if margin_pp >= 25:
        score += 12
        factors.append({"label": "#1 vs #2 Separation", "value": f"+{margin_pp} pp (clear leader)", "tone": "ok"})
    elif margin_pp >= 10:
        score += 5
        factors.append({"label": "#1 vs #2 Separation", "value": f"+{margin_pp} pp (moderate)", "tone": "info"})
    else:
        factors.append({"label": "#1 vs #2 Separation", "value": f"+{margin_pp} pp (ambiguous)", "tone": "warn"})

    if cluster_km is not None:
        if cluster_km <= 25:
            score += 14
            factors.append({"label": "Top-3 Spatial Cluster", "value": f"{cluster_km} km avg ({within_50}/{len(preds)} within 50 km)", "tone": "ok"})
        elif cluster_km <= 100:
            score += 7
            factors.append({"label": "Top-3 Spatial Cluster", "value": f"{cluster_km} km avg ({within_50}/{len(preds)} within 50 km)", "tone": "info"})
        else:
            score -= 5
            factors.append({"label": "Top-3 Spatial Cluster", "value": f"{cluster_km} km spread (scattered)", "tone": "warn"})

    if osv5m_fusion and osv5m_fusion.get("status") == "fused":
        ag = osv5m_fusion.get("best_agreement", "divergent")
        dist_km = osv5m_fusion.get("min_distance_km")
        boost_pp = osv5m_fusion.get("boost_applied_pp", 0)
        boost_tag = f", +{boost_pp} pp" if boost_pp > 0 else ""
        blend_tag = ", centroid refined" if int(osv5m_fusion.get("centroids_blended") or 0) > 0 else ""
        if ag in ("exact_city", "same_region"):
            factors.append({"label": "OSV-5M Region Fusion", "value": f"{ag.replace('_', ' ')} ({dist_km} km{boost_tag}{blend_tag})", "tone": "ok"})
        elif ag == "near_region":
            factors.append({"label": "OSV-5M Region Fusion", "value": f"near region ({dist_km} km{boost_tag})", "tone": "info"})
        else:
            score -= 6
            dist_txt = f"{dist_km} km — " if dist_km is not None else ""
            factors.append({"label": "OSV-5M Region Fusion", "value": f"divergent ({dist_txt}OSV-5M added)", "tone": "warn"})
    else:
        reason = (osv5m_fusion or {}).get("reason", "")
        if reason == "error" or (osv5m_fusion or {}).get("note"):
            factors.append({"label": "OSV-5M Street Backup", "value": "Error — check stage error (GeoCLIP solo)", "tone": "warn"})
        elif reason == "disabled":
            factors.append({"label": "OSV-5M Street Backup", "value": "Disabled (GeoCLIP solo)", "tone": "neutral"})
        elif reason == "skipped_exif":
            factors.append({"label": "OSV-5M Street Backup", "value": "Skipped (EXIF GPS present)", "tone": "neutral"})
        else:
            factors.append({"label": "OSV-5M Street Backup", "value": "Weights not downloaded (GeoCLIP solo)", "tone": "neutral"})

    if precheck and precheck.get("pruned_count", 0) > 0:
        factors.append({
            "label": "Sun / Zone Pruning",
            "value": f"Pruned {precheck['pruned_count']} impossible zone(s)",
            "tone": "info",
        })

    if sun_consistency and sun_consistency.get("status") == "matches":
        score += 5
        factors.append({"label": "Sun / Time Check", "value": "Lighting consistent with EXIF time", "tone": "ok"})
    elif sun_consistency and sun_consistency.get("status") == "mismatch":
        factors.append({"label": "Sun / Time Check", "value": "Lighting disagrees with EXIF time", "tone": "warn"})

    ocr_match = _check_ocr_match(ocr, str(top1.get("address") or ""))
    overall = max(5, min(95, int(round(score))))
    if overall >= 68:
        verdict, vlabel = "high", "High Confidence"
    elif overall >= 40:
        verdict, vlabel = "medium", "Medium Confidence"
    else:
        verdict, vlabel = "low", "Low — Verify Manually"

    return {
        "verdict": verdict,
        "verdict_label": vlabel,
        "overall_pct": overall,
        "top1_pct": top1_pct,
        "margin_pp": margin_pp,
        "cluster_radius_km": cluster_km,
        "cluster_count_50km": within_50,
        "exif_error_km": None,
        "ocr_match": ocr_match,
        "factors": factors,
    }


# ===== GeoPhotoManager (100% Local Base Cascade + Manual VLM Hook) =====

class GeoPhotoManager:
    def __init__(
        self,
        data_dir: Path,
        installer: Any,
        upload_resolver: Any,
        *,
        key_store: Any = None,
        security: Any = None,
        model_runtime: Any = None,
        on_complete: Callable[[dict[str, Any]], None] | None = None,
        storage: Any = None,
    ) -> None:
        self.data_dir = data_dir
        self.jobs_file = data_dir / "geophoto_jobs.json"
        self.installer = installer
        self.upload_resolver = upload_resolver
        self.model_runtime = model_runtime
        self.on_complete = on_complete
        self.storage = storage
        self.vlm = VLMConfigStore(data_dir / "geophoto_vlm.json", key_store=key_store, security=security)
        self._lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}
        self._item_paths: dict[str, dict[str, Path]] = {}
        self._stop_flags: dict[str, threading.Event] = {}
        self._subscribers: list[queue.Queue[dict[str, Any]]] = []
        self._install_state: dict[str, Any] = {}
        self._load()

    @staticmethod
    def _job_fts_text(j: dict[str, Any]) -> tuple[str, str]:
        title = str(j.get("label") or j.get("id") or "")
        parts: list[str] = [str(j.get("mode") or "")]
        for it in (j.get("items") or [])[:50]:
            parts.append(str(it.get("filename") or ""))
            ocr = it.get("ocr") or {}
            parts.extend(str(ln) for ln in (ocr.get("lines") or [])[:40])
            for pr in (it.get("predictions") or [])[:5]:
                if pr.get("address"):
                    parts.append(str(pr["address"]))
            if (it.get("exif_location") or {}).get("address"):
                parts.append(str(it["exif_location"]["address"]))
            vlm = it.get("vlm_verification") or {}
            if vlm.get("suggested_region"):
                parts.append(str(vlm["suggested_region"]))
        return title, " ".join(p for p in parts if p)

    def _persist_job(self, j: dict[str, Any]) -> None:
        if self.storage is not None:
            title, body = self._job_fts_text(j)
            self.storage.put("geophoto_jobs", j["id"], j, sort_key=str(j.get("started_at") or ""), title=title, body=body)
        else:
            self._save()

    def _load(self) -> None:
        if self.storage is not None:
            self.storage.migrate_json_if_needed(
                "geophoto_jobs",
                self.jobs_file,
                id_fn=lambda x: str(x.get("id") or ""),
                sort_fn=lambda x: str(x.get("started_at") or ""),
                text_fn=self._job_fts_text,
            )
            raw = self.storage.list("geophoto_jobs", limit=250)
        else:
            raw = load_json_safe(self.jobs_file, [])
        if isinstance(raw, list):
            for j in raw[-250:]:
                if isinstance(j, dict) and j.get("id"):
                    if j.get("status") == "running":
                        j["status"] = "interrupted"
                    self._jobs[j["id"]] = j
                    for it in j.get("items") or []:
                        if not isinstance(it, dict):
                            continue
                        p = it.get("file_path")
                        if not p:
                            continue
                        try:
                            raw_p = str(p)
                            if raw_p.startswith(("\\\\", "//")) or "\x00" in raw_p:
                                continue
                            p_obj = Path(raw_p)
                            if p_obj.is_symlink() or p_obj.suffix.lower() not in IMAGE_EXTENSIONS:
                                continue
                            valid_parent = _validate_batch_folder(str(p_obj.parent), self.data_dir)
                            p_res = p_obj.resolve()
                            if p_res.is_file() and is_within(p_res, valid_parent):
                                self._item_paths.setdefault(j["id"], {})[it["id"]] = p_res
                        except (ValueError, OSError):
                            continue

    def _save(self) -> None:
        items = sorted(self._jobs.values(), key=lambda j: j.get("started_at", ""), reverse=True)[:40]
        write_private_json(self.jobs_file, items)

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

    def has_active_jobs(self) -> bool:
        with self._lock:
            return any(j.get("status") == "running" for j in self._jobs.values())

    def has_active_installs(self) -> bool:
        with self._lock:
            return any(v.get("status") == "installing" for v in self._install_state.values())

    def clear_install_state(self) -> None:
        with self._lock:
            self._install_state.clear()

    def get_runtime_status(self, *, force: bool = False, async_probe: bool = False) -> dict[str, Any] | None:
        if self.model_runtime is None:
            return None
        geo_st = self.installer.get_status("geoclip")
        geo_py = geo_st.get("python") if geo_st.get("status") == "installed" else ""
        ocr_st = detect_rapidocr_status(self.data_dir)
        ocr_py = ocr_st.get("python") if ocr_st.get("installed") else ""
        return self.model_runtime.get_status(
            geoclip_py=geo_py or "",
            rapidocr_py=ocr_py or "",
            force=force,
            async_probe=async_probe,
        )

    def get_capabilities(self, *, refresh: bool = False) -> dict[str, Any]:
        exif_st = self.installer.get_status("exiftool")
        geo_st = self.installer.get_status("geoclip")
        ocr_st = detect_rapidocr_status(self.data_dir)
        osv_st = detect_osv5m_status(self.data_dir)
        gn_st = detect_geonames_status(self.data_dir)
        runtime_st = self.get_runtime_status(force=refresh, async_probe=not refresh)
        with self._lock:
            inst_copy = json.loads(json.dumps(self._install_state))
        return {
            "exiftool": exif_st.get("status") == "installed",
            "geoclip": geo_st.get("status") == "installed",
            "pil_numpy": geo_st.get("status") == "installed",
            "osv5m": osv_st,
            "ocr": ocr_st,
            "geonames": gn_st,
            "osm_backend_requests": False,
            "runtime": runtime_st,
            "vlm": self.vlm.get_status(force=refresh),
            "install_state": inst_copy,
            "source_urls": OCR_SOURCE_URLS,
        }

    def start_rapidocr_install(self) -> dict[str, Any]:
        with self._lock:
            if self._install_state.get("rapidocr", {}).get("status") == "installing":
                return dict(self._install_state["rapidocr"])
            initial = {"status": "installing", "message": f"Installing {RAPIDOCR_PACKAGE}…"}
            self._install_state["rapidocr"] = initial
            ret = dict(initial)

        def _worker() -> None:
            try:
                geo_st = self.installer.get_status("geoclip")
                base_py = geo_st.get("python") if geo_st.get("status") == "installed" else shutil.which("python3") or sys.executable
                venv_dir = self.data_dir / "tools" / "rapidocr" / "venv"
                sub = "Scripts/python.exe" if IS_WINDOWS else "bin/python"
                py_exe = venv_dir / sub
                pip_env = build_sanitized_env(
                    extra={"PIP_CACHE_DIR": str(self.data_dir / "cache" / "pip")},
                    allow_network=True,
                    for_installer=True,
                )
                if not py_exe.exists():
                    if not base_py:
                        raise RuntimeError("Python interpreter not found to create RapidOCR venv.")
                    venv_dir.parent.mkdir(parents=True, exist_ok=True)
                    venv_cmd = [base_py, "-m", "venv"]
                    if is_termux():
                        venv_cmd.append("--system-site-packages")
                    venv_cmd.append(str(venv_dir))
                    subprocess.run(
                        venv_cmd,
                        check=True,
                        capture_output=True,
                        text=True,
                        timeout=120,
                        env=pip_env,
                        **run_hidden_kwargs(),
                    )
                proc = subprocess.run(
                    [str(py_exe), "-m", "pip", "install", "--no-input", "--prefer-binary", RAPIDOCR_PACKAGE],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=300,
                    env=pip_env,
                    **run_hidden_kwargs(),
                )
                if proc.returncode != 0:
                    tail = (proc.stderr or proc.stdout or "")[-400:]
                    raise RuntimeError(f"pip install failed (code {proc.returncode}): {tail}")
                if not (_venv_has_module(str(py_exe), "rapidocr_onnxruntime") or _venv_has_module(str(py_exe), "rapidocr")):
                    raise RuntimeError("RapidOCR package installed, but module files were not found in venv.")
                st = {"status": "installed", "message": "RapidOCR installed (Apache-2.0, offline ready)."}
            except Exception as exc:
                st = {"status": "failed", "message": str(exc)[:500]}
            with self._lock:
                self._install_state["rapidocr"] = st
            self._broadcast({"type": "geophoto_caps_updated"})

        threading.Thread(target=_worker, name="install-rapidocr", daemon=True).start()
        return ret

    def start_geonames_install(self) -> dict[str, Any]:
        """Explicit user-triggered download of GeoNames cities500 (CC BY 4.0) into local SQLite."""
        with self._lock:
            if self._install_state.get("geonames", {}).get("status") == "installing":
                return dict(self._install_state["geonames"])
            initial = {"status": "installing", "message": "Downloading GeoNames cities500 (CC BY 4.0)…"}
            self._install_state["geonames"] = initial
            ret = dict(initial)

        def _worker() -> None:
            try:
                res = install_geonames_cities500(self.data_dir)
                st = {
                    "status": "installed",
                    "message": f"GeoNames offline DB ready ({res['city_count']:,} cities · {res['db_size_mb']} MB).",
                }
            except Exception as exc:
                st = {"status": "failed", "message": str(exc)[:500]}
            with self._lock:
                self._install_state["geonames"] = st
            self._broadcast({"type": "geophoto_caps_updated"})

        threading.Thread(target=_worker, name="install-geonames", daemon=True).start()
        return ret

    def start_cuda_torch_install(self) -> dict[str, Any]:
        """Explicit user-triggered upgrade of GeoCLIP venv PyTorch to CUDA 12.4 wheel."""
        if self.has_active_jobs():
            raise RuntimeError("Stop running Geo-Photo jobs before reinstalling PyTorch.")
        with self._lock:
            if self._install_state.get("cuda_torch", {}).get("status") == "installing":
                return dict(self._install_state["cuda_torch"])
            initial = {"status": "installing", "message": "Unloading workers and installing CUDA PyTorch (cu124)…"}
            self._install_state["cuda_torch"] = initial
            ret = dict(initial)

        def _worker() -> None:
            try:
                geo_st = self.installer.get_status("geoclip")
                geo_py = geo_st.get("python") if geo_st.get("status") == "installed" else ""
                if not geo_py or not Path(geo_py).exists():
                    raise RuntimeError("Install GeoCLIP venv first.")
                geo_py_path = Path(geo_py)
                geoclip_root = (self.data_dir / "tools" / "geoclip").resolve()
                if geoclip_root.exists() and not is_within(geo_py_path.parent.parent, geoclip_root):
                    raise RuntimeError("GeoCLIP Python path escapes its isolated tool directory.")
                if self.model_runtime is not None:
                    # Verify NVIDIA hardware exists and release any open torch DLL locks on Windows.
                    backends = self.model_runtime.detect_backends(geoclip_py=geo_py, force=True)
                    if not (backends.get("nvidia") or {}).get("gpus"):
                        raise RuntimeError("No NVIDIA GPU detected via nvidia-smi.")
                    self.model_runtime.offload_now(reason="cuda_upgrade", include_ollama=False)
                torch_spec = "torch<3"
                tv_spec = "torchvision<1"
                cur_torch = _venv_package_version_fast(geo_py_path, "torch").split("+", 1)[0].strip()
                cur_tv = _venv_package_version_fast(geo_py_path, "torchvision").split("+", 1)[0].strip()
                if re.match(r"^\d+\.\d+(?:\.\d+)?\Z", cur_torch):
                    torch_spec = f"torch=={cur_torch}"
                if re.match(r"^\d+\.\d+(?:\.\d+)?\Z", cur_tv):
                    tv_spec = f"torchvision=={cur_tv}"
                pip_env = build_sanitized_env(
                    extra={"PIP_CACHE_DIR": str(self.data_dir / "cache" / "pip")},
                    allow_network=True,
                    for_installer=True,
                )
                proc = subprocess.run(
                    [
                        geo_py, "-m", "pip", "install", "--no-input", "--upgrade", "--force-reinstall",
                        torch_spec, tv_spec, "--index-url", CUDA_PYTORCH_INDEX,
                    ],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=900,
                    env=pip_env,
                    **run_hidden_kwargs(),
                )
                if proc.returncode != 0:
                    tail = (proc.stderr or proc.stdout or "")[-400:]
                    raise RuntimeError(f"CUDA PyTorch install failed (code {proc.returncode}): {tail}")
                if self.model_runtime is not None:
                    self.model_runtime.invalidate_probe_cache()
                st = {"status": "installed", "message": "CUDA PyTorch (cu124) installed. Hardware probe refreshed."}
            except Exception as exc:
                st = {"status": "failed", "message": str(exc)[:500]}
            with self._lock:
                self._install_state["cuda_torch"] = st
            self._broadcast({"type": "geophoto_caps_updated"})

        threading.Thread(target=_worker, name="install-cuda-torch", daemon=True).start()
        return ret

    def start_osv5m_install(self) -> dict[str, Any]:
        assert_model_allowed(OSV5M_WEIGHTS_REPO)
        with self._lock:
            if self._install_state.get("osv5m", {}).get("status") == "installing":
                return dict(self._install_state["osv5m"])
            initial = {"status": "installing", "message": f"Downloading {OSV5M_WEIGHTS_REPO} (MIT weights only)…"}
            self._install_state["osv5m"] = initial
            ret = dict(initial)

        def _worker() -> None:
            try:
                geo_st = self.installer.get_status("geoclip")
                geo_py = geo_st.get("python") if geo_st.get("status") == "installed" else ""
                if not geo_py or not Path(geo_py).exists():
                    raise RuntimeError("Install GeoCLIP (PyTorch venv) first.")
                req_mods = ("torch", "torchvision", "transformers", "pandas", "huggingface_hub")
                missing_mods = [m for m in req_mods if not (_venv_has_module(geo_py, m) or _python_has_module(geo_py, m))]
                if missing_mods:
                    raise RuntimeError(f"GeoCLIP venv missing required package(s) for OSV-5M: {', '.join(missing_mods)}.")
                free_gb = shutil.disk_usage(self.data_dir).free / 1e9
                if free_gb < 4.0:
                    raise RuntimeError(f"Need >= 4 GB free disk space (found {free_gb:.1f} GB).")

                weights_dir = self.data_dir / "tools" / "osv5m" / "weights"
                weights_dir.mkdir(parents=True, exist_ok=True)
                install_osv5m_wrapper(self.data_dir)
                cfg_snippet = (
                    "import sys\n"
                    "from pathlib import Path\n"
                    "from huggingface_hub import hf_hub_download\n"
                    "repo, dest = sys.argv[1], Path(sys.argv[2])\n"
                    "blocked = ('streetclip', 'street-clip', 'street_clip', 'osv5m/osv5m', 'datasets/osv5m', 'osv-5m-dataset', 'osv5m-dataset', 'osv_5m_dataset')\n"
                    "cfg_p = Path(hf_hub_download(repo_id=repo, filename='config.json', local_dir=str(dest)))\n"
                    "raw = cfg_p.read_text(encoding='utf-8', errors='replace').lower()\n"
                    "if any(tok in raw for tok in blocked):\n"
                    "    cfg_p.unlink(missing_ok=True)\n"
                    "    print('__ERR__Blocked: config.json references excluded StreetCLIP or osv5m dataset.')\n"
                    "    sys.exit(2)\n"
                    "print('__OK__')\n"
                )
                installer_env = build_sanitized_env(allow_network=True, for_installer=True)
                proc_cfg = subprocess.run(
                    [geo_py, "-c", cfg_snippet, OSV5M_WEIGHTS_REPO, str(weights_dir)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=180,
                    env=installer_env,
                    **run_hidden_kwargs(),
                )
                if proc_cfg.returncode != 0 or "__OK__" not in proc_cfg.stdout:
                    msg = (proc_cfg.stdout + "\n" + proc_cfg.stderr).strip()[-400:]
                    raise RuntimeError(msg or f"config.json download failed with exit code {proc_cfg.returncode}.")

                # Download quadtree CSV & LICENSE concurrently via pinned HTTPS + SHA-256 verification.
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    f_qt = pool.submit(
                        _fetch_verified_file,
                        weights_dir / "quadtree_10_1000.csv",
                        OSV5M_QUADTREE_URL,
                        OSV5M_QUADTREE_SHA256,
                        timeout=60,
                        allowed_hosts=GITHUB_DOWNLOAD_HOSTS,
                    )
                    f_lic = pool.submit(
                        _fetch_verified_file,
                        weights_dir.parent / "repo" / "LICENSE",
                        OSV5M_LICENSE_URL,
                        OSV5M_LICENSE_SHA256,
                        timeout=30,
                        allowed_hosts=GITHUB_DOWNLOAD_HOSTS,
                    )
                    f_qt.result()
                    f_lic.result()

                weights_snippet = (
                    "import sys\n"
                    "from pathlib import Path\n"
                    "from huggingface_hub import hf_hub_download\n"
                    "p = Path(hf_hub_download(repo_id=sys.argv[1], filename='pytorch_model.bin', local_dir=sys.argv[2]))\n"
                    "if not p.is_file() or p.stat().st_size < 1_000_000:\n"
                    "    p.unlink(missing_ok=True)\n"
                    "    print('__ERR__Downloaded weights file is missing or unexpectedly small.')\n"
                    "    sys.exit(3)\n"
                    "with open(p, 'rb') as _fh:\n"
                    "    head = _fh.read(64).lstrip().lower()\n"
                    "if head.startswith((b'<!doctype', b'<html', b'<?xml')):\n"
                    "    p.unlink(missing_ok=True)\n"
                    "    print('__ERR__Downloaded HTML/XML error page instead of model weights.')\n"
                    "    sys.exit(3)\n"
                    "print('__OK__')\n"
                )
                proc = subprocess.run(
                    [geo_py, "-c", weights_snippet, OSV5M_WEIGHTS_REPO, str(weights_dir)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=900,
                    env=installer_env,
                    **run_hidden_kwargs(),
                )
                if proc.returncode != 0 or "__OK__" not in proc.stdout:
                    msg = (proc.stdout + "\n" + proc.stderr).strip()[-400:]
                    raise RuntimeError(msg or f"Download failed with exit code {proc.returncode}.")
                cfg_file = weights_dir / "config.json"
                weights_file = weights_dir / "pytorch_model.bin"
                if cfg_file.is_file() and weights_file.is_file():
                    write_private_json(
                        weights_dir / "weights_integrity.json",
                        {
                            "config.json": _sha256_file(cfg_file),
                            "pytorch_model.bin": _sha256_file(weights_file),
                        },
                    )
                st = {"status": "installed", "message": "OSV-5M MIT weights + wrapper + quadtree CSV ready (dataset excluded)."}
            except Exception as exc:
                st = {"status": "failed", "message": str(exc)[:500]}
            with self._lock:
                self._install_state["osv5m"] = st
            self._broadcast({"type": "geophoto_caps_updated"})

        threading.Thread(target=_worker, name="install-osv5m", daemon=True).start()
        return ret

    def list_jobs(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {
                    "id": j["id"],
                    "mode": j.get("mode", "single"),
                    "label": j.get("label", ""),
                    "status": j.get("status", "completed"),
                    "total_items": j.get("total_items", 0),
                    "completed_items": j.get("completed_items", 0),
                    "case_id": j.get("case_id", ""),
                    "started_at": j.get("started_at"),
                    "duration_s": j.get("duration_s"),
                }
                for j in sorted(self._jobs.values(), key=lambda x: x.get("started_at", ""), reverse=True)[:200]
            ]

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            j = self._jobs.get(job_id)
            return json.loads(json.dumps(j)) if j else None

    def resolve_item_path(self, job_id: str, item_id: str) -> Path | None:
        with self._lock:
            p = self._item_paths.get(job_id, {}).get(item_id)
        if not p or p.is_symlink() or not p.is_file() or p.suffix.lower() not in IMAGE_EXTENSIONS:
            return None
        return p

    def verify_item_with_vlm(
        self,
        job_id: str,
        item_id: str,
        *,
        provider: str = "",
        model_override: str = "",
        confirm_heavy_vlm: bool = False,
    ) -> tuple[dict[str, Any], int]:
        path = self.resolve_item_path(job_id, item_id)
        if not path:
            return {"error": "Geo-Photo image item not found."}, 404
        with self._lock:
            job = self._jobs.get(job_id)
            item = next((it for it in (job or {}).get("items", []) if it.get("id") == item_id), None)
            item_copy = json.loads(json.dumps(item)) if item else None
        if not item_copy:
            return {"error": "Geo-Photo item not found."}, 404

        geo_st = self.installer.get_status("geoclip")
        geo_py = geo_st.get("python") if geo_st.get("status") == "installed" else ""
        keep_alive = self.model_runtime.get_ollama_keep_alive() if self.model_runtime is not None else "5m"
        res, status = self.vlm.verify_photo(
            path,
            item_copy,
            provider=provider,
            model_override=model_override,
            confirm_heavy_vlm=confirm_heavy_vlm,
            py_exe=geo_py or "",
            keep_alive=keep_alive,
        )
        if status == 200 and res.get("verification"):
            v = res["verification"]
            updated_solar: dict[str, Any] | None = None
            with self._lock:
                job = self._jobs.get(job_id)
                if job:
                    for it in job.get("items") or []:
                        if it.get("id") == item_id:
                            it["vlm_verification"] = v
                            cur_solar = it.get("solar") or {}
                            has_exact_ts = bool(cur_solar.get("exif_solar"))
                            v_season = v.get("estimated_season") or "unknown"
                            v_ratio = v.get("estimated_shadow_ratio")
                            v_scene = v.get("scene_environment") or "unknown"
                            ref_loc = it.get("exif_location") or ((it.get("predictions") or [None])[0])
                            if ref_loc and not has_exact_ts and (v_season != "unknown" or v_ratio is not None or v_scene == "indoor"):
                                lighting = it.get("lighting") or {}
                                cap_ts = it.get("capture_timestamp") or {}
                                use_ratio = None if v_scene == "indoor" else (v_ratio if v_ratio is not None else lighting.get("suggested_shadow_ratio"))
                                use_el_range = None if (v_scene == "indoor" or v_ratio is not None) else (
                                    tuple(lighting["elevation_range_deg"]) if lighting.get("elevation_range_deg") else None
                                )
                                use_season = v_season if v_season != "unknown" else (lighting.get("season_cue") or "")
                                updated_solar = compute_solar_analysis(
                                    ref_loc["lat"],
                                    ref_loc["lon"],
                                    date_str=str(cap_ts.get("date") or "") if not cap_ts.get("has_time") else "",
                                    exif_dt_str=cap_ts.get("datetime_str") or "",
                                    shadow_ratio=use_ratio,
                                    tz_offset_hours=cap_ts.get("tz_offset_hours"),
                                    data_dir=self.data_dir,
                                    timestamp_source=cap_ts.get("source") or "",
                                    timestamp_is_utc=bool(cap_ts.get("is_utc")),
                                    elevation_range_deg=use_el_range,
                                    season_cue=use_season,
                                )
                                it["solar"] = updated_solar
                                it["sun_consistency"] = check_sun_consistency(lighting, updated_solar)
                            break
                    self._persist_job(job)
            snap = self.get_job(job_id)
            self._broadcast({"type": "geophoto_job_state", "job": snap})
            res["job"] = snap
            if updated_solar is not None:
                res["solar"] = updated_solar
        return res, status

    def delete_job(self, job_id: str) -> bool:
        with self._lock:
            if job_id not in self._jobs:
                return False
            if self._jobs[job_id].get("status") == "running":
                raise RuntimeError("Stop running Geo-Photo job first.")
            del self._jobs[job_id]
            self._item_paths.pop(job_id, None)
            if self.storage is not None:
                self.storage.delete("geophoto_jobs", job_id)
            else:
                self._save()
            return True

    def stop_job(self, job_id: str) -> bool:
        with self._lock:
            ev = self._stop_flags.get(job_id)
        if not ev:
            return False
        ev.set()
        return True

    def start_job(
        self,
        *,
        mode: str = "single",
        file_ids: list[str] | None = None,
        folder_path: str = "",
        local_paths: list[tuple[str, Path]] | None = None,
        options: dict[str, Any] | None = None,
        case_id: str = "",
    ) -> dict[str, Any]:
        opts = options or {}
        targets: list[tuple[str, Path]] = []

        if local_paths:
            for name, p in local_paths[:MAX_BATCH_FILES]:
                raw_p = Path(p)
                if raw_p.is_symlink():
                    continue
                p_res = raw_p.resolve()
                if p_res.is_file() and p_res.suffix.lower() in IMAGE_EXTENSIONS and is_within(p_res, self.data_dir.resolve()):
                    targets.append((str(name or p_res.name), p_res))
            if not targets:
                raise ValueError("No valid keyframe images found for Geo-Photo analysis.")
            label = f"Video Keyframes ({len(targets)} frames)"
        elif folder_path:
            folder = _validate_batch_folder(folder_path, self.data_dir)
            for entry in sorted(folder.iterdir()):
                if len(targets) >= MAX_BATCH_FILES:
                    break
                if entry.is_symlink():
                    continue
                entry_res = entry.resolve()
                if entry_res.is_file() and entry_res.suffix.lower() in IMAGE_EXTENSIONS and is_within(entry_res, folder):
                    targets.append((entry.name, entry_res))
            if not targets:
                raise ValueError(f"No supported images found in {folder_path}.")
            mode = "batch_folder"
            label = folder.name or str(folder)
        else:
            for fid in (file_ids or [])[:MAX_BATCH_FILES]:
                p = self.upload_resolver(str(fid))
                if p and p.exists():
                    targets.append((p.name, p))
            if not targets:
                raise ValueError("Upload at least one image or provide a valid folder path.")
            label = targets[0][0] if len(targets) == 1 else f"Batch ({len(targets)} photos)"
            if len(targets) > 1:
                mode = "batch_upload"

        job_id = uuid.uuid4().hex[:12]
        stop_ev = threading.Event()
        job: dict[str, Any] = {
            "id": job_id,
            "mode": mode,
            "label": label,
            "status": "running",
            "case_id": str(case_id or ""),
            "options": {
                "run_exif": bool(opts.get("run_exif", True)),
                "run_sun": bool(opts.get("run_sun", True)),
                "run_geoclip": bool(opts.get("run_geoclip", True)),
                "run_osv5m": bool(opts.get("run_osv5m", True)),
                "run_ocr": bool(opts.get("run_ocr", True)),
                "skip_ml_on_exif": bool(opts.get("skip_ml_on_exif", True)),
                "top_k": max(1, min(10, 5 if isinstance(opts.get("top_k"), bool) else int(opts.get("top_k") or 5))),
            },
            "total_items": len(targets),
            "completed_items": 0,
            "current_file": targets[0][0],
            "items": [],
            "started_at": _now_iso(),
            "finished_at": None,
            "duration_s": None,
        }
        with self._lock:
            self._jobs[job_id] = job
            self._stop_flags[job_id] = stop_ev
            self._persist_job(job)
        self._broadcast({"type": "geophoto_job_state", "job": self.get_job(job_id)})

        threading.Thread(target=self._worker, args=(job_id, targets, job["options"], stop_ev), name=f"geo-{job_id}", daemon=True).start()
        return self.get_job(job_id) or job

    def _worker(self, job_id: str, targets: list[tuple[str, Path]], opts: dict[str, Any], stop_ev: threading.Event) -> None:
        t0 = time.time()
        results: list[dict[str, Any]] = []
        final_status = "completed"
        fatal_error = ""
        try:
            exif_st = self.installer.get_status("exiftool")
            if exif_st.get("status") == "installed" and hasattr(self.installer, "verify_before_run"):
                exif_st = self.installer.verify_before_run("exiftool")
            exif_exe = exif_st.get("executable") if exif_st.get("status") == "installed" else ""
            geo_st = self.installer.get_status("geoclip")
            geo_py = geo_st.get("python") if geo_st.get("status") == "installed" else ""
            ocr_status = detect_rapidocr_status(self.data_dir)
            osv_status = detect_osv5m_status(self.data_dir)

            # Stage 1: Instant EXIF + lighting + solar zone pre-check BEFORE loading ML models.
            pre_records: list[dict[str, Any]] = []
            ml_paths: list[Path] = []
            for display_name, path in targets:
                if stop_ev.is_set():
                    break
                exif_meta: dict[str, Any] = {}
                exif_loc: dict[str, Any] | None = None
                if opts.get("run_exif"):
                    try:
                        if exif_exe and Path(exif_exe).exists():
                            exif_meta = _extract_exif_with_exiftool(path, exif_exe)
                        else:
                            exif_meta = _parse_jpeg_exif_gps(path)
                    except Exception:
                        exif_meta = {}
                    if "lat" in exif_meta and "lon" in exif_meta:
                        coords = _valid_coord(exif_meta["lat"], exif_meta["lon"])
                        if coords is not None:
                            lat, lon = coords
                            exif_loc = {
                                "lat": lat,
                                "lon": lon,
                                "alt": exif_meta.get("alt"),
                                "address": reverse_geocode_offline(lat, lon, self.data_dir),
                                "confidence": 1.0,
                                "probability_pct": 100,
                                "links": rich_map_links(lat, lon),
                                "source": "EXIF GPS",
                            }

                lighting: dict[str, Any] | None = None
                item_errors: dict[str, str] = {}
                if opts.get("run_sun") and geo_py and Path(geo_py).exists():
                    try:
                        lighting = _analyze_lighting_with_venv(path, geo_py, stop_ev=stop_ev)
                    except _JobStoppedError:
                        break
                    except Exception as exc:
                        lighting = None
                        item_errors["lighting"] = str(exc)[:240]

                precheck = build_solar_precheck(exif_meta, lighting)
                skip_ml = bool(opts.get("skip_ml_on_exif", True) and exif_loc is not None)
                precheck["models_skipped_due_to_exif"] = skip_ml
                if not skip_ml:
                    ml_paths.append(path)
                pre_records.append({
                    "name": display_name,
                    "path": path,
                    "exif_meta": exif_meta,
                    "exif_loc": exif_loc,
                    "lighting": lighting,
                    "precheck": precheck,
                    "skip_ml": skip_ml,
                    "stage_errors": item_errors,
                })

            # Stage 2: Batched GeoCLIP (MIT) + optional OSV-5M (MIT weights ONLY) on non-EXIF photos.
            geoclip_map: dict[str, list[dict[str, Any]]] = {}
            geoclip_err = ""
            geoclip_rt: dict[str, Any] = {}
            if ml_paths and opts.get("run_geoclip") and geo_py and not stop_ev.is_set():
                try:
                    geoclip_map = run_geoclip_batch(
                        ml_paths,
                        geo_py,
                        top_k=opts.get("top_k", 5),
                        stop_ev=stop_ev,
                        model_runtime=self.model_runtime,
                        runtime_meta_out=geoclip_rt,
                    )
                except _JobStoppedError:
                    pass
                except Exception as exc:
                    geoclip_map = {}
                    geoclip_err = str(exc)[:240]

            osv5m_map: dict[str, dict[str, Any]] = {}
            osv5m_note = ""
            osv5m_rt: dict[str, Any] = {}
            if ml_paths and opts.get("run_osv5m") and geo_py and osv_status.get("installed") and not stop_ev.is_set():
                repo_dir = Path(osv_status["weights_dir"]).parent / "repo"
                if not (repo_dir / "models" / "huggingface.py").exists():
                    osv5m_note = "OSV-5M weights found, but MIT inference wrapper repo/models/huggingface.py is not present yet."
                else:
                    try:
                        osv5m_map = run_osv5m_batch(
                            ml_paths,
                            geo_py,
                            Path(osv_status["weights_dir"]),
                            stop_ev=stop_ev,
                            model_runtime=self.model_runtime,
                            runtime_meta_out=osv5m_rt,
                        )
                    except _JobStoppedError:
                        pass
                    except Exception as exc:
                        osv5m_note = str(exc)[:240]

            # Stage 3: Sun-zone pruning + GeoCLIP/OSV-5M Top-5 fusion + offline reverse geocode + RapidOCR.
            for idx, rec in enumerate(pre_records):
                if stop_ev.is_set():
                    break
                display_name, path = rec["name"], rec["path"]
                with self._lock:
                    j_cur = self._jobs.get(job_id)
                    if j_cur is not None:
                        j_cur["current_file"] = display_name
                self._broadcast({"type": "geophoto_job_state", "job": self.get_job(job_id)})

                item_id = uuid.uuid4().hex[:10]
                with self._lock:
                    self._item_paths.setdefault(job_id, {})[item_id] = path

                exif_meta = rec["exif_meta"]
                exif_loc = rec["exif_loc"]
                lighting = rec["lighting"]
                precheck = rec["precheck"]
                stage_errors = dict(rec.get("stage_errors") or {})
                if not rec.get("skip_ml"):
                    if geoclip_err:
                        stage_errors["geoclip"] = geoclip_err
                    if osv5m_note:
                        stage_errors["osv5m"] = osv5m_note

                fused_preds, osv_fusion = fuse_geoclip_and_osv5m(
                    geoclip_map.get(str(path)) or [],
                    osv5m_map.get(str(path)),
                    data_dir=self.data_dir,
                    lighting=lighting,
                )
                if osv_fusion.get("status") == "not_run":
                    if osv5m_note:
                        osv_fusion["note"] = osv5m_note
                        osv_fusion["reason"] = "error"
                    elif rec.get("skip_ml"):
                        osv_fusion["reason"] = "skipped_exif"
                    elif not opts.get("run_osv5m"):
                        osv_fusion["reason"] = "disabled"
                    elif not osv_status.get("installed"):
                        osv_fusion["reason"] = "not_downloaded"
                preds, pruned_preds = prune_candidates_with_sun(fused_preds, precheck) if fused_preds else ([], [])
                for rank, pr in enumerate(sorted(preds, key=lambda x: -_valid_conf(x.get("confidence"), 0.0)), start=1):
                    pr["rank"] = rank
                    if exif_loc:
                        pr["dist_from_exif_km"] = round(haversine_km(exif_loc["lat"], exif_loc["lon"], pr["lat"], pr["lon"]), 2)

                ocr_res: dict[str, Any] | None = None
                if opts.get("run_ocr"):
                    try:
                        ocr_res = run_ocr(path, ocr_status, stop_ev=stop_ev, model_runtime=self.model_runtime)
                    except (_JobStoppedError, _OCRStoppedError, InterruptedError):
                        break
                    if ocr_res and ocr_res.get("error") and ocr_res.get("engine") == "rapidocr":
                        stage_errors["rapidocr"] = str(ocr_res["error"])[:240]

                cap_ts = resolve_capture_timestamp(exif_meta, filename=display_name, ocr_lines=(ocr_res or {}).get("lines"))
                solar: dict[str, Any] | None = None
                sun_cons: dict[str, Any] | None = None
                if opts.get("run_sun"):
                    ref_loc = exif_loc or (preds[0] if preds else None)
                    if ref_loc:
                        el_range_raw = (lighting or {}).get("elevation_range_deg")
                        el_range = (
                            (float(el_range_raw[0]), float(el_range_raw[1]))
                            if isinstance(el_range_raw, list) and len(el_range_raw) == 2
                            else None
                        )
                        solar = compute_solar_analysis(
                            ref_loc["lat"],
                            ref_loc["lon"],
                            date_str=cap_ts["date"] if not cap_ts["has_time"] else "",
                            exif_dt_str=cap_ts["datetime_str"],
                            shadow_ratio=(lighting or {}).get("suggested_shadow_ratio"),
                            tz_offset_hours=cap_ts["tz_offset_hours"],
                            data_dir=self.data_dir,
                            timestamp_source=cap_ts["source"],
                            timestamp_is_utc=cap_ts["is_utc"],
                            elevation_range_deg=el_range,
                            season_cue=(lighting or {}).get("season_cue") or "",
                        )
                        sun_cons = check_sun_consistency(lighting, solar)

                conf_card = compute_confidence_card(
                    exif_loc,
                    preds,
                    ocr_res,
                    sun_cons,
                    osv5m_fusion=osv_fusion,
                    precheck=precheck,
                )
                try:
                    hasher = hashlib.sha256()
                    with open(path, "rb") as fh:
                        while True:
                            chunk = fh.read(262_144)
                            if not chunk:
                                break
                            hasher.update(chunk)
                    sha = hasher.hexdigest()[:16]
                    size_kb = round(path.stat().st_size / 1024.0, 1)
                except OSError:
                    sha, size_kb = "", 0.0

                src_urls = [
                    {"name": "GeoCLIP (MIT)", "url": OCR_SOURCE_URLS["geoclip"]},
                    {"name": "OSV-5M (MIT weights)", "url": OCR_SOURCE_URLS["osv5m"]},
                    {"name": "ExifTool", "url": OCR_SOURCE_URLS["exiftool"]},
                    {"name": "RapidOCR (Apache-2.0)", "url": OCR_SOURCE_URLS["rapidocr"]},
                ]
                item = {
                    "id": item_id,
                    "filename": display_name,
                    "file_path": str(path),
                    "image_url": f"/api/geophoto/image/{job_id}/{item_id}",
                    "size_kb": size_kb,
                    "sha256_short": sha,
                    "metadata": {k: v for k, v in exif_meta.items() if k not in ("lat", "lon", "alt")},
                    "precheck": precheck,
                    "exif_location": exif_loc,
                    "predictions": preds,
                    "pruned_predictions": pruned_preds,
                    "osv5m_fusion": osv_fusion,
                    "ocr": ocr_res,
                    "lighting": lighting,
                    "capture_timestamp": cap_ts,
                    "solar": solar,
                    "sun_consistency": sun_cons,
                    "confidence_card": conf_card,
                    "stage_errors": stage_errors,
                    "vlm_verification": None,
                    "osm_backend_requests": False,
                    "runtime_devices": {
                        "geoclip": geoclip_rt.get("device") or "",
                        "osv5m": osv5m_rt.get("device") or "",
                        "rapidocr": (ocr_res or {}).get("device") or "",
                        "warnings": [w for w in (geoclip_rt.get("warning"), osv5m_rt.get("warning"), (ocr_res or {}).get("runtime_warning")) if w],
                    },
                    "source_urls": src_urls,
                }
                results.append(item)
                results.sort(key=lambda it: -int((it.get("confidence_card") or {}).get("overall_pct") or 0))
                with self._lock:
                    j_cur = self._jobs.get(job_id)
                    if j_cur is not None:
                        cur_items = j_cur.get("items") or []
                        j_cur["items"] = _merge_vlm_verifications(cur_items, results)
                        j_cur["completed_items"] = idx + 1
                        self._persist_job(j_cur)
                self._broadcast({"type": "geophoto_job_state", "job": self.get_job(job_id)})
        except Exception as exc:
            final_status = "failed"
            fatal_error = str(exc)[:300]
        finally:
            final_snap = None
            with self._lock:
                j = self._jobs.get(job_id)
                if j:
                    j["status"] = "stopped" if stop_ev.is_set() else final_status
                    j["current_file"] = ""
                    j["finished_at"] = _now_iso()
                    j["duration_s"] = round(time.time() - t0, 2)
                    if fatal_error:
                        j["error"] = fatal_error
                    sorted_results = sorted(results, key=lambda it: -int((it.get("confidence_card") or {}).get("overall_pct") or 0))
                    j["items"] = _merge_vlm_verifications(j.get("items") or [], sorted_results)
                    self._persist_job(j)
                    final_snap = json.loads(json.dumps(j))
                self._stop_flags.pop(job_id, None)
            self._broadcast({"type": "geophoto_job_state", "job": final_snap})
            if final_snap and self.on_complete is not None:
                try:
                    self.on_complete(final_snap)
                except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, RuntimeError) as exc:
                    logger.warning("GeoPhoto job %s on_complete callback failed: %s", job_id, exc)

    def export_job(self, job_id: str, fmt: str) -> tuple[bytes, str, str] | None:
        job = self.get_job(job_id)
        if not job:
            return None
        items = job.get("items") or []
        norm = fmt.lower()
        if norm == "json":
            return json.dumps(job, indent=2, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8", f"geophoto-{job_id}.json"
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["filename", "verdict", "confidence_pct", "source", "address", "lat", "lon", "osv5m_agreement", "pruned_zones", "sun_phase", "ocr_text", "vlm_region", "osm_url", "source_code_urls"])
        for it in items:
            cc = it.get("confidence_card") or {}
            best = it.get("exif_location") or ((it.get("predictions") or [None])[0])
            ocr = it.get("ocr") or {}
            osv = it.get("osv5m_fusion") or {}
            pre = it.get("precheck") or {}
            vlm = it.get("vlm_verification") or {}
            src_urls = "; ".join(su["url"] for su in (it.get("source_urls") or []) if safe_http_url(su.get("url", "")))
            w.writerow(csv_safe_row([
                it.get("filename", ""),
                cc.get("verdict_label", ""),
                cc.get("overall_pct", 0),
                best.get("source", "") if best else "",
                best.get("address", "") if best else "",
                best.get("lat", "") if best else "",
                best.get("lon", "") if best else "",
                osv.get("best_agreement", ""),
                pre.get("pruned_count", 0),
                (it.get("lighting") or {}).get("detected_phase", ""),
                " | ".join((ocr.get("lines") or [])[:10]),
                vlm.get("suggested_region", ""),
                (best.get("links") or {}).get("openstreetmap", "") if best else "",
                src_urls,
            ]))
        return buf.getvalue().encode("utf-8-sig"), "text/csv; charset=utf-8", f"geophoto-{job_id}.csv"

    def clear_all(self) -> int:
        with self._lock:
            if any(j.get("status") == "running" for j in self._jobs.values()):
                raise RuntimeError("Stop running Geo-Photo jobs first.")
            n = len(self._jobs)
            self._jobs.clear()
            self._item_paths.clear()
            if self.storage is not None:
                self.storage.clear("geophoto_jobs")
                self.jobs_file.unlink(missing_ok=True)
            else:
                self._save()
            return n

    def shutdown(self) -> None:
        with self._lock:
            evs = list(self._stop_flags.values())
        for ev in evs:
            ev.set()


__all__ = [
    "BLOCKED_OSV5M_TOKENS",
    "COUNTRY_TLDS",
    "CURRENCY_HINTS",
    "GeoPhotoManager",
    "IMAGE_EXTENSIONS",
    "KNOWN_CITIES",
    "MAX_BATCH_FILES",
    "OCR_SOURCE_URLS",
    "OSV5M_WEIGHTS_LICENSE",
    "OSV5M_WEIGHTS_REPO",
    "PHONE_PREFIX_MAP",
    "RAPIDOCR_PACKAGE",
    "STREET_CLUES",
    "analyze_ocr_hints",
    "build_solar_precheck",
    "check_sun_consistency",
    "compute_confidence_card",
    "compute_solar_analysis",
    "detect_geonames_status",
    "detect_osv5m_status",
    "detect_rapidocr_status",
    "extract_exif_utc",
    "fuse_geoclip_and_osv5m",
    "haversine_km",
    "install_geonames_cities500",
    "install_osv5m_wrapper",
    "prune_candidates_with_sun",
    "reverse_geocode_offline",
    "rich_map_links",
    "run_geoclip_batch",
    "run_ocr",
    "run_osv5m_batch",
]
