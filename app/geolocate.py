"""Image geolocation engine using local EXIF parsing, ExifTool, and optional GeoCLIP.

100% local base pipeline: zero OpenStreetMap / Nominatim backend HTTP requests.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import struct
import subprocess
import time
from pathlib import Path
from collections.abc import Callable
from typing import Any

from .platform_utils import build_sanitized_env, popen_kwargs, run_hidden_kwargs, terminate_process_tree, wrap_script_command

logger = logging.getLogger(__name__)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _rat_to_float(num: int, den: int) -> float:
    return (num / den) if den else 0.0


def _parse_jpeg_exif_gps(path: Path) -> dict[str, Any]:
    """Minimal pure-stdlib fallback parser for JPEG EXIF GPS coordinates."""
    try:
        data = path.read_bytes()
    except Exception:
        return {}
    if len(data) < 4 or data[:2] != b"\xff\xd8":
        return {}

    pos = 2
    exif_bytes = None
    while pos + 4 <= len(data):
        marker = data[pos : pos + 2]
        if marker[0] != 0xFF:
            break
        if marker in (b"\xff\xda", b"\xff\xd9"):
            break
        seg_len = struct.unpack(">H", data[pos + 2 : pos + 4])[0]
        if seg_len < 2:
            break
        payload = data[pos + 4 : pos + 2 + seg_len]
        if marker == b"\xff\xe1" and payload.startswith(b"Exif\x00\x00"):
            exif_bytes = payload[6:]
            break
        pos += 2 + seg_len

    if not exif_bytes or len(exif_bytes) < 8:
        return {}
    endian = "<" if exif_bytes[:2] == b"II" else ">" if exif_bytes[:2] == b"MM" else ""
    if not endian:
        return {}
    ifd0_offset = struct.unpack(endian + "I", exif_bytes[4:8])[0]

    def read_ifd(offset: int) -> dict[int, tuple[int, int, bytes]]:
        out: dict[int, tuple[int, int, bytes]] = {}
        if offset + 2 > len(exif_bytes):
            return out
        count = struct.unpack(endian + "H", exif_bytes[offset : offset + 2])[0]
        for i in range(count):
            entry_off = offset + 2 + i * 12
            if entry_off + 12 > len(exif_bytes):
                break
            tag, ftype, fcount = struct.unpack(endian + "HHI", exif_bytes[entry_off : entry_off + 8])
            val_raw = exif_bytes[entry_off + 8 : entry_off + 12]
            out[tag] = (ftype, fcount, val_raw)
        return out

    def read_rationals(entry: tuple[int, int, bytes]) -> list[float] | None:
        ftype, fcount, val_raw = entry
        if ftype != 5 or fcount < 1 or fcount > 4:
            return None
        off = struct.unpack(endian + "I", val_raw)[0]
        vals: list[float] = []
        for i in range(fcount):
            p = off + i * 8
            if p + 8 > len(exif_bytes):
                return None
            n, d = struct.unpack(endian + "II", exif_bytes[p : p + 8])
            if d == 0:
                return None
            vals.append(_rat_to_float(n, d))
        return vals

    def read_byte(entry: tuple[int, int, bytes]) -> int | None:
        ftype, fcount, val_raw = entry
        if ftype in (1, 7) and fcount >= 1:
            return val_raw[0]
        return None

    def read_ascii(entry: tuple[int, int, bytes]) -> str:
        _, fcount, val_raw = entry
        if fcount <= 4:
            return val_raw[:fcount].split(b"\x00", 1)[0].decode("ascii", errors="ignore").strip()
        off = struct.unpack(endian + "I", val_raw)[0]
        if off + fcount > len(exif_bytes):
            return ""
        return exif_bytes[off : off + fcount].split(b"\x00", 1)[0].decode("ascii", errors="ignore").strip()

    ifd0 = read_ifd(ifd0_offset)
    result: dict[str, Any] = {}

    if 0x0132 in ifd0:
        mod_dt = read_ascii(ifd0[0x0132])
        if mod_dt:
            result["EXIF:ModifyDate"] = mod_dt

    exif_entry = ifd0.get(0x8769)
    if exif_entry:
        exif_off = struct.unpack(endian + "I", exif_entry[2])[0]
        exif_ifd = read_ifd(exif_off)
        for tag_id, key_name in (
            (0x9003, "EXIF:DateTimeOriginal"),
            (0x9004, "EXIF:CreateDate"),
            (0x9011, "EXIF:OffsetTimeOriginal"),
            (0x9010, "EXIF:OffsetTime"),
        ):
            if tag_id in exif_ifd:
                val = read_ascii(exif_ifd[tag_id])
                if val:
                    result[key_name] = val

    gps_entry = ifd0.get(0x8825)
    if gps_entry:
        gps_off = struct.unpack(endian + "I", gps_entry[2])[0]
        gps_ifd = read_ifd(gps_off)
        if 1 in gps_ifd and 2 in gps_ifd:
            ref = read_ascii(gps_ifd[1]).upper()
            dms = read_rationals(gps_ifd[2])
            if ref in ("N", "S") and dms is not None and len(dms) == 3:
                lat = dms[0] + dms[1] / 60.0 + dms[2] / 3600.0
                if math.isfinite(lat) and 0.0 <= lat <= 90.0:
                    result["lat"] = -lat if ref == "S" else lat
        if 3 in gps_ifd and 4 in gps_ifd:
            ref = read_ascii(gps_ifd[3]).upper()
            dms = read_rationals(gps_ifd[4])
            if ref in ("E", "W") and dms is not None and len(dms) == 3:
                lon = dms[0] + dms[1] / 60.0 + dms[2] / 3600.0
                if math.isfinite(lon) and 0.0 <= lon <= 180.0:
                    result["lon"] = -lon if ref == "W" else lon
        if 6 in gps_ifd:
            alt_vals = read_rationals(gps_ifd[6])
            if alt_vals:
                alt = alt_vals[0]
                if math.isfinite(alt):
                    alt_ref = read_byte(gps_ifd[5]) if 5 in gps_ifd else 0
                    if alt_ref == 1 and alt > 0:
                        alt = -alt
                    result["alt"] = round(alt, 2)
        if 29 in gps_ifd:
            gdate = read_ascii(gps_ifd[29])
            if gdate:
                result["EXIF:GPSDateStamp"] = gdate
        if 7 in gps_ifd:
            gt = read_rationals(gps_ifd[7])
            if gt is not None and len(gt) == 3 and all(math.isfinite(v) for v in gt):
                hh, mm, ss = int(gt[0]), int(gt[1]), int(round(gt[2]))
                if ss == 60:
                    ss = 0
                    mm += 1
                if mm == 60:
                    mm = 0
                    hh += 1
                if 0 <= hh < 24 and 0 <= mm < 60 and 0 <= ss < 60:
                    result["EXIF:GPSTimeStamp"] = f"{hh:02d}:{mm:02d}:{ss:02d}"
    return result


def map_links(lat: float, lon: float) -> dict[str, str]:
    lat_s = f"{lat:.6f}"
    lon_s = f"{lon:.6f}"
    return {
        "openstreetmap": f"https://www.openstreetmap.org/?mlat={lat_s}&mlon={lon_s}#map=16/{lat_s}/{lon_s}",
        "google_maps": f"https://www.google.com/maps?q={lat_s},{lon_s}",
        "bing_maps": f"https://www.bing.com/maps?cp={lat_s}~{lon_s}&lvl=16",
    }


def _extract_exif_with_exiftool(image_path: Path, exiftool_exe: str) -> dict[str, Any]:
    proc = subprocess.run(
        wrap_script_command([exiftool_exe, "-j", "-n", "-G", "--", str(image_path)]),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=25,
        env=build_sanitized_env(allow_network=False),
        **run_hidden_kwargs(),
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return {}
    try:
        arr = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return {}
    if not isinstance(arr, list) or not arr or not isinstance(arr[0], dict):
        return {}
    meta = arr[0]
    out: dict[str, Any] = {}

    def _valid_num(val: Any) -> float | None:
        if val is None or isinstance(val, bool) or not isinstance(val, (int, float)):
            return None
        f = float(val)
        return f if math.isfinite(f) else None

    comp_lat = _valid_num(meta.get("Composite:GPSLatitude"))
    comp_lon = _valid_num(meta.get("Composite:GPSLongitude"))
    lat = comp_lat if comp_lat is not None else _valid_num(meta.get("EXIF:GPSLatitude"))
    lon = comp_lon if comp_lon is not None else _valid_num(meta.get("EXIF:GPSLongitude"))
    if lat is not None and comp_lat is None and lat > 0:
        if str(meta.get("EXIF:GPSLatitudeRef") or "").strip().upper().startswith("S"):
            lat = -lat
    if lon is not None and comp_lon is None and lon > 0:
        if str(meta.get("EXIF:GPSLongitudeRef") or "").strip().upper().startswith("W"):
            lon = -lon
    if lat is not None and lon is not None and -90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0:
        out["lat"] = lat
        out["lon"] = lon

    comp_alt = _valid_num(meta.get("Composite:GPSAltitude"))
    alt = comp_alt if comp_alt is not None else _valid_num(meta.get("EXIF:GPSAltitude"))
    if alt is not None:
        if comp_alt is None and alt > 0 and str(meta.get("EXIF:GPSAltitudeRef") or "").strip().lower() in ("1", "below sea level"):
            alt = -alt
        out["alt"] = round(alt, 2)
    for key in (
        "EXIF:Make",
        "EXIF:Model",
        "EXIF:DateTimeOriginal",
        "EXIF:SubSecDateTimeOriginal",
        "EXIF:CreateDate",
        "EXIF:ModifyDate",
        "EXIF:OffsetTimeOriginal",
        "EXIF:OffsetTime",
        "EXIF:GPSDateStamp",
        "EXIF:GPSTimeStamp",
        "XMP:DateCreated",
        "XMP:CreateDate",
        "QuickTime:CreateDate",
        "QuickTime:MediaCreateDate",
        "IPTC:DateCreated",
        "IPTC:TimeCreated",
        "PNG:CreationTime",
        "EXIF:Software",
        "File:ImageWidth",
        "File:ImageHeight",
        "File:MIMEType",
    ):
        if key in meta and meta[key]:
            out[key] = str(meta[key])
    return out


def run_image_locator(
    image_path: Path,
    exiftool_status: dict[str, Any],
    emit: Callable[[str], None],
) -> dict[str, Any]:
    """Locate an image via local EXIF GPS parsing and offline map links (zero OSM backend requests)."""
    emit("=== Image Geolocation (100% Local EXIF — No OSM Backend Requests) ===")
    emit(f"file: {image_path.name} ({image_path.stat().st_size / 1024:.1f} KB)")
    digest = _sha256(image_path)
    emit(f"sha256: {digest}")

    info: dict[str, Any] = {}
    exif_exe = exiftool_status.get("executable") if exiftool_status.get("status") == "installed" else ""
    if exif_exe and Path(exif_exe).exists():
        emit("metadata reader: ExifTool")
        try:
            info = _extract_exif_with_exiftool(image_path, exif_exe)
        except Exception as exc:
            emit(f"[warn] ExifTool failed: {exc}")
    else:
        emit("metadata reader: built-in JPEG EXIF parser (install ExifTool for HEIC/PNG/RAW/PDF)")
        info = _parse_jpeg_exif_gps(image_path)

    for k, v in info.items():
        if k not in ("lat", "lon", "alt"):
            emit(f"{k}: {v}")

    result: dict[str, Any] = {"sha256": digest, "metadata": info, "locations": []}

    if "lat" in info and "lon" in info:
        lat, lon = info["lat"], info["lon"]
        emit("")
        emit(f"[+] GPS found: {lat:.6f}, {lon:.6f}" + (f" (alt: {info['alt']} m)" if "alt" in info else ""))
        loc: dict[str, Any] = {"lat": lat, "lon": lon, "source": "EXIF GPS", "confidence": 1.0, "links": map_links(lat, lon)}
        emit(f"OpenStreetMap: {loc['links']['openstreetmap']}")
        emit(f"Google Maps:   {loc['links']['google_maps']}")
        emit(f"Bing Maps:     {loc['links']['bing_maps']}")
        result["locations"].append(loc)
    else:
        emit("")
        emit("[warn] No embedded GPS coordinates found in image metadata.")
        emit("Tip: Use Geo-Photo Studio (EXIF + Sun/Shadow + GeoCLIP + OSV-5M MIT weights + Offline RapidOCR).")
        emit("")
        emit("=== Manual Reverse Image Search Portals (file NOT auto-uploaded) ===")
        emit("Google Lens:        https://lens.google.com/")
        emit("Yandex Images:      https://yandex.com/images/")
        emit("Bing Visual Search: https://www.bing.com/visualsearch")
        emit("TinEye:             https://tineye.com/")

    emit("")
    emit("Done.")
    return result


def run_geoclip_predict(
    image_path: Path,
    geoclip_status: dict[str, Any],
    top_k: int,
    emit: Callable[[str], None],
    *,
    model_runtime: Any = None,
    stop_ev: Any = None,
) -> dict[str, Any]:
    """Run installed GeoCLIP AI model locally (reusing resident GPU/CPU worker if provided; zero OSM backend requests)."""
    py_exe = geoclip_status.get("python")
    if not py_exe or not Path(py_exe).exists():
        raise RuntimeError("GeoCLIP is not installed yet.")
    k = max(1, min(10, int(top_k)))
    if model_runtime is not None:
        emit(f"=== GeoCLIP AI Worldwide Geolocation (top {k}, local — zero OSM requests) ===")
        emit(f"image: {image_path.name}")
        res = model_runtime.run_geoclip([image_path], py_exe, top_k=k, stop_ev=stop_ev)
        device_used = res.get("device") or "cpu"
        warn = res.get("warning") or ""
        emit(f"device: {device_used}")
        if warn:
            emit(f"[warn] {warn}")
        preds = (res.get("results") or {}).get(str(image_path)) or []
        locations: list[dict[str, Any]] = []
        emit("")
        for idx, item in enumerate(preds, start=1):
            lat, lon, prob = float(item["lat"]), float(item["lon"]), float(item["confidence"])
            links = map_links(lat, lon)
            emit(f"[+] #{idx}: {lat:.5f}, {lon:.5f}  (confidence: {prob * 100:.1f}%)")
            emit(f"    Map: {links['openstreetmap']}")
            locations.append({"lat": lat, "lon": lon, "confidence": round(prob, 4), "address": "", "source": "GeoCLIP", "links": links})
        emit("")
        emit("Done.")
        return {"locations": locations, "device": device_used, "warning": warn}
    emit(f"=== GeoCLIP AI Worldwide Geolocation (top {k}, local CPU — zero OSM requests) ===")
    emit(f"image: {image_path.name}")
    emit("Loading local model weights…")

    snippet = (
        "import json, sys\n"
        "import torch\n"
        "if hasattr(torch, 'jit') and not hasattr(torch.jit, 'script'):\n"
        "    # PyTorch 2.16+ removed torch.jit.script; GeoCLIP decorates pure-tensor RFF ops with it.\n"
        "    torch.jit.script = lambda obj=None, *a, **kw: (lambda f: f) if obj is None else obj\n"
        "from geoclip import GeoCLIP\n"
        "model = GeoCLIP()\n"
        "gps, probs = model.predict(sys.argv[1], top_k=int(sys.argv[2]))\n"
        "out = [{'lat': float(g[0]), 'lon': float(g[1]), 'prob': float(p)} for g, p in zip(gps, probs)]\n"
        "print('__GEOCLIP_JSON__' + json.dumps(out))\n"
    )
    proc = subprocess.Popen(
        [py_exe, "-c", snippet, str(image_path), str(k)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=build_sanitized_env(allow_network=True, allow_gpu=True),
        **popen_kwargs(),
    )
    if proc.stdout is None:
        terminate_process_tree(proc)
        raise RuntimeError("GeoCLIP stdout pipe is unavailable.")
    predictions: list[dict[str, Any]] = []
    start = time.monotonic()
    try:
        for line in proc.stdout:
            if stop_ev is not None and stop_ev.is_set():
                terminate_process_tree(proc)
                raise InterruptedError("GeoCLIP prediction stopped by user.")
            if time.monotonic() - start > 300:
                terminate_process_tree(proc)
                raise RuntimeError("GeoCLIP prediction timed out after 300s.")
            clean = line.rstrip("\r\n")
            if clean.startswith("__GEOCLIP_JSON__"):
                try:
                    parsed = json.loads(clean[len("__GEOCLIP_JSON__") :])
                    if isinstance(parsed, list):
                        predictions = parsed
                except (json.JSONDecodeError, ValueError, TypeError) as exc:
                    logger.warning("Failed to parse GeoCLIP JSON output: %s", exc)
            elif clean:
                emit(clean)
        rc = proc.wait()
    finally:
        if proc.poll() is None:
            terminate_process_tree(proc)
        try:
            proc.stdout.close()
        except Exception:
            pass
    if rc != 0:
        raise RuntimeError(f"GeoCLIP exited with code {rc}.")

    out_locations: list[dict[str, Any]] = []
    emit("")
    for idx, item in enumerate(predictions, start=1):
        lat, lon, prob = item["lat"], item["lon"], item["prob"]
        links = map_links(lat, lon)
        emit(f"[+] #{idx}: {lat:.5f}, {lon:.5f}  (confidence: {prob * 100:.1f}%)")
        emit(f"    Map: {links['openstreetmap']}")
        out_locations.append({"lat": lat, "lon": lon, "confidence": round(prob, 4), "address": "", "source": "GeoCLIP", "links": links})

    emit("")
    emit("Done.")
    return {"locations": out_locations}
