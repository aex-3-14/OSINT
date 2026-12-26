"""NOAA solar position, shadow time-of-day estimation, and astronomical zone pruning.

Pure Python stdlib only. When no EXIF date is supplied and a shadow ratio is unreachable
on the assumed date (common in winter at mid/high latitudes), computes seasonal
reachability across the 12 mid-month dates to provide a clear spring/summer/autumn hint.
"""

from __future__ import annotations

import datetime as dt
import math
import re
from pathlib import Path
from typing import Any

from .offline_geo import iana_offset_hours, resolve_tz_offset_hours

_MONTH_NAMES = ("", "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

_META_PRIMARY_DT_KEYS = (
    "EXIF:DateTimeOriginal",
    "EXIF:SubSecDateTimeOriginal",
    "EXIF:CreateDate",
)
_META_SECONDARY_DT_KEYS = (
    "XMP:DateCreated",
    "XMP:CreateDate",
    "QuickTime:CreateDate",
    "QuickTime:MediaCreateDate",
    "PNG:CreationTime",
)
_META_ALL_DT_KEYS = _META_PRIMARY_DT_KEYS + _META_SECONDARY_DT_KEYS + ("EXIF:ModifyDate",)
_EMBEDDED_TZ_RE = re.compile(r"(Z|[+\-]\d{2}:?\d{2})\s*$")
_TIME_RANGE_RE = re.compile(r"\b\d{1,2}:\d{2}\s*[-–—]\s*\d{1,2}:\d{2}\b")
_OPENING_HOURS_KW_RE = re.compile(
    r"\b(?:mon|tue|wed|thu|fri|sat|sun|monday|tuesday|wednesday|thursday|friday|saturday|sunday|open|hours|daily|пн|вт|ср|чт|пт|сб|вс|ежедневно|часы работы|режим работы)\b",
    re.I,
)
_YEAR_MIN = 1995


def _valid_year(y: int) -> bool:
    return _YEAR_MIN <= y <= dt.datetime.now(dt.timezone.utc).year + 1


def _build_valid_dt(y: int, mo: int, d: int, hh: int = 0, mm: int = 0, ss: int = 0) -> dt.datetime | None:
    if not _valid_year(y):
        return None
    try:
        return dt.datetime(y, mo, d, hh, mm, ss)
    except ValueError:
        return None


def _extract_embedded_tz(raw: str) -> tuple[float | None, bool]:
    s = str(raw or "").strip()
    m = _EMBEDDED_TZ_RE.search(s)
    if not m:
        return (None, False)
    tok = m.group(1)
    if tok.upper() == "Z":
        return (0.0, True)
    return (_parse_tz_offset(tok), False)


def _has_explicit_time(raw: str) -> bool:
    s = str(raw or "").strip()
    return bool(re.search(r"[ T]\d{2}:\d{2}", s))


def _format_ts_result(
    parsed: dt.datetime,
    *,
    has_time: bool,
    is_utc: bool,
    tz_offset_hours: float | None,
    source: str,
) -> dict[str, Any]:
    return {
        "datetime_str": parsed.strftime("%Y-%m-%d %H:%M:%S") if has_time else "",
        "date": parsed.date().isoformat(),
        "has_time": has_time,
        "is_utc": is_utc,
        "tz_offset_hours": tz_offset_hours,
        "source": source,
    }


def extract_filename_timestamp(filename: str) -> dict[str, Any] | None:
    """Parse capture date/time from common camera, phone, messenger, and screenshot filenames."""
    stem = Path(str(filename or "")).stem.strip()
    if not stem or re.fullmatch(r"[0-9a-fA-F]{24,}", stem):
        return None

    # 1. Compact camera/mobile datetime: PXL_20250714_113210123, IMG_20250714_163210, 20250714_163210
    m = re.search(
        r"(?:^|[^0-9])((?:PXL|IMG|VID|DSC|MVIMG|WIN|SIGNAL|PHOTO|SCR|SCREENSHOT)[_\-])?"
        r"(\d{4})(\d{2})(\d{2})[_\-T](\d{2})(\d{2})(\d{2})(?:\d{1,3})?(?:[^0-9]|$)",
        stem,
        re.I,
    )
    if m:
        prefix = (m.group(1) or "").upper()
        parsed = _build_valid_dt(
            int(m.group(2)), int(m.group(3)), int(m.group(4)),
            int(m.group(5)), int(m.group(6)), int(m.group(7)),
        )
        if parsed is not None:
            return _format_ts_result(
                parsed,
                has_time=True,
                is_utc=prefix.startswith("PXL"),
                tz_offset_hours=0.0 if prefix.startswith("PXL") else None,
                source="filename",
            )

    # 2. Separated datetime: photo_2025-07-14_16-32-10, Screenshot 2025-07-14 at 16.32.10, ISO
    m = re.search(
        r"(?:^|[^0-9])(\d{4})[\-_.](\d{2})[\-_.](\d{2})"
        r"(?:[\-_T ]+| +at +)(\d{2})[:\-_.](\d{2})(?:[:\-_.](\d{2}))?(?:[^0-9]|$)",
        stem,
        re.I,
    )
    if m:
        parsed = _build_valid_dt(
            int(m.group(1)), int(m.group(2)), int(m.group(3)),
            int(m.group(4)), int(m.group(5)), int(m.group(6) or 0),
        )
        if parsed is not None:
            return _format_ts_result(parsed, has_time=True, is_utc=False, tz_offset_hours=None, source="filename")

    # 3. Date-only fallback: WhatsApp IMG-20250714-WA0003, VID-20250714-WA..., or YYYY-MM-DD
    m_wa = re.search(r"(?:^|[^A-Za-z0-9])(?:IMG|VID|PTT|DOC)[_\-](\d{4})(\d{2})(\d{2})[_\-]WA\d+", stem, re.I)
    if m_wa:
        parsed = _build_valid_dt(int(m_wa.group(1)), int(m_wa.group(2)), int(m_wa.group(3)))
        if parsed is not None:
            return _format_ts_result(parsed, has_time=False, is_utc=False, tz_offset_hours=None, source="filename")

    m_date = re.search(r"(?:^|[^0-9])(\d{4})[\-_.](\d{2})[\-_.](\d{2})(?:[^0-9]|$)", stem)
    if m_date:
        parsed = _build_valid_dt(int(m_date.group(1)), int(m_date.group(2)), int(m_date.group(3)))
        if parsed is not None:
            return _format_ts_result(parsed, has_time=False, is_utc=False, tz_offset_hours=None, source="filename")

    return None


def _parse_ocr_date(line: str) -> dt.date | None:
    m_iso = re.search(r"(?:^|[^0-9])(\d{4})[\-/.\s](\d{2})[\-/.\s](\d{2})(?:[^0-9]|$)", line)
    if m_iso:
        d = _build_valid_dt(int(m_iso.group(1)), int(m_iso.group(2)), int(m_iso.group(3)))
        if d is not None:
            return d.date()
    m_dmy = re.search(r"(?:^|[^0-9])(\d{2})[./\-](\d{2})[./\-](\d{4})(?:[^0-9]|$)", line)
    if m_dmy:
        d = _build_valid_dt(int(m_dmy.group(3)), int(m_dmy.group(2)), int(m_dmy.group(1)))
        if d is not None:
            return d.date()
    return None


def _parse_ocr_clock(line: str) -> tuple[int, int, int] | None:
    m = re.search(r"(?:^|[^0-9:])([01]?\d|2[0-3]):([0-5]\d)(?::([0-5]\d))?(?:[^0-9:]|$)", line)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def extract_ocr_timestamp(ocr_lines: list[str] | None) -> dict[str, Any] | None:
    """Extract burned-in camera/CCTV/screenshot timestamp from OCR lines."""
    if not ocr_lines:
        return None
    lines = [str(ln or "").strip()[:200] for ln in ocr_lines[:50]]
    date_only: dt.date | None = None

    for idx, ln in enumerate(lines):
        if not ln:
            continue
        has_range = bool(_TIME_RANGE_RE.search(ln))
        d_hit = _parse_ocr_date(ln)
        if has_range and d_hit is None:
            continue
        if _OPENING_HOURS_KW_RE.search(ln) and d_hit is None:
            continue

        if d_hit is not None:
            # Strip the matched date before searching for time on the same line to avoid false hits.
            if not has_range:
                m_dt_iso = re.search(
                    r"(?:^|[^0-9])(\d{4})[\-/.\s](\d{2})[\-/.\s](\d{2})[ T,]+([01]?\d|2[0-3]):([0-5]\d)(?::([0-5]\d))?(?:[^0-9:]|$)",
                    ln,
                )
                if m_dt_iso:
                    parsed = _build_valid_dt(
                        int(m_dt_iso.group(1)), int(m_dt_iso.group(2)), int(m_dt_iso.group(3)),
                        int(m_dt_iso.group(4)), int(m_dt_iso.group(5)), int(m_dt_iso.group(6) or 0),
                    )
                    if parsed is not None:
                        return _format_ts_result(parsed, has_time=True, is_utc=False, tz_offset_hours=None, source="ocr")

                m_dt_dmy = re.search(
                    r"(?:^|[^0-9])(\d{2})[./\-](\d{2})[./\-](\d{4})[ T,]+([01]?\d|2[0-3]):([0-5]\d)(?::([0-5]\d))?(?:[^0-9:]|$)",
                    ln,
                )
                if m_dt_dmy:
                    parsed = _build_valid_dt(
                        int(m_dt_dmy.group(3)), int(m_dt_dmy.group(2)), int(m_dt_dmy.group(1)),
                        int(m_dt_dmy.group(4)), int(m_dt_dmy.group(5)), int(m_dt_dmy.group(6) or 0),
                    )
                    if parsed is not None:
                        return _format_ts_result(parsed, has_time=True, is_utc=False, tz_offset_hours=None, source="ocr")

            # Pair date on line idx with standalone clock on neighbor line idx+1 or idx-1.
            for nb in (idx + 1, idx - 1):
                if 0 <= nb < len(lines) and lines[nb]:
                    nb_ln = lines[nb]
                    if _TIME_RANGE_RE.search(nb_ln) or _OPENING_HOURS_KW_RE.search(nb_ln):
                        continue
                    if _parse_ocr_date(nb_ln) is not None:
                        continue
                    if re.fullmatch(r"([01]?\d|2[0-3]):([0-5]\d)(?::([0-5]\d))?", nb_ln):
                        clk = _parse_ocr_clock(nb_ln)
                        if clk is not None:
                            parsed = _build_valid_dt(d_hit.year, d_hit.month, d_hit.day, clk[0], clk[1], clk[2])
                            if parsed is not None:
                                return _format_ts_result(parsed, has_time=True, is_utc=False, tz_offset_hours=None, source="ocr")

            if date_only is None:
                date_only = d_hit

    if date_only is not None:
        return _format_ts_result(
            dt.datetime(date_only.year, date_only.month, date_only.day),
            has_time=False,
            is_utc=False,
            tz_offset_hours=None,
            source="ocr",
        )
    return None


def _parse_metadata_ts_entry(exif_meta: dict[str, Any], key: str, source: str) -> dict[str, Any] | None:
    raw = str(exif_meta.get(key) or "").strip()
    if not raw:
        return None
    if key == "IPTC:DateCreated":
        t_raw = str(exif_meta.get("IPTC:TimeCreated") or "").strip()
        if t_raw:
            raw = f"{raw} {t_raw}"
    parsed = _parse_exif_datetime(raw)
    if parsed is None or not _valid_year(parsed.year):
        return None
    has_time = _has_explicit_time(raw)
    tz_h, is_z = _extract_embedded_tz(raw)
    if tz_h is None and key in _META_PRIMARY_DT_KEYS:
        off_raw = exif_meta.get("EXIF:OffsetTimeOriginal") or exif_meta.get("EXIF:OffsetTime") or ""
        tz_h = _parse_tz_offset(str(off_raw))
    return _format_ts_result(parsed, has_time=has_time, is_utc=is_z, tz_offset_hours=tz_h, source=source)


def resolve_capture_timestamp(
    exif_meta: dict[str, Any] | None,
    filename: str = "",
    ocr_lines: list[str] | None = None,
) -> dict[str, Any]:
    """Select the highest-confidence capture timestamp across EXIF, XMP/QT/IPTC, filename, and OCR."""
    meta = exif_meta or {}
    date_candidates: list[dict[str, Any]] = []

    # 1. Primary EXIF timestamps
    for key in _META_PRIMARY_DT_KEYS:
        cand = _parse_metadata_ts_entry(meta, key, "exif")
        if cand is not None:
            if cand["has_time"]:
                return cand
            date_candidates.append(cand)

    # 2. Secondary container metadata (XMP, QuickTime, PNG, IPTC)
    for key in _META_SECONDARY_DT_KEYS + ("IPTC:DateCreated",):
        cand = _parse_metadata_ts_entry(meta, key, "metadata")
        if cand is not None:
            if cand["has_time"]:
                return cand
            date_candidates.append(cand)

    # 3. EXIF GPS UTC timestamp
    gdate = str(meta.get("EXIF:GPSDateStamp") or "").strip()
    gtime = str(meta.get("EXIF:GPSTimeStamp") or "").strip()
    if gdate and gtime:
        d = _parse_exif_datetime(f"{gdate} {gtime.split('.')[0]}")
        if d is not None and _valid_year(d.year):
            return _format_ts_result(d, has_time=True, is_utc=True, tz_offset_hours=0.0, source="exif")

    # 4. Filename timestamp
    fn_ts = extract_filename_timestamp(filename)
    if fn_ts is not None:
        if fn_ts["has_time"]:
            return fn_ts
        date_candidates.append(fn_ts)

    # 5. OCR timestamp
    ocr_ts = extract_ocr_timestamp(ocr_lines)
    if ocr_ts is not None:
        if ocr_ts["has_time"]:
            return ocr_ts
        date_candidates.append(ocr_ts)

    # 6. EXIF:ModifyDate (lower priority because editors/exports overwrite it)
    mod_cand = _parse_metadata_ts_entry(meta, "EXIF:ModifyDate", "metadata")
    if mod_cand is not None:
        if mod_cand["has_time"]:
            return mod_cand
        date_candidates.append(mod_cand)

    if date_candidates:
        return date_candidates[0]
    return {"datetime_str": "", "date": "", "has_time": False, "is_utc": False, "tz_offset_hours": None, "source": "none"}


def season_cue_to_months(season_cue: str, lat: float) -> list[int] | None:
    """Map coarse visual/VLM season cue to likely calendar months for non-tropical latitudes."""
    cue = str(season_cue or "").strip().lower()
    if not cue or cue == "unknown" or abs(lat) < 22.0:
        return None
    if lat >= 22.0:
        mapping = {
            "winter": [11, 12, 1, 2, 3],
            "spring": [3, 4, 5],
            "summer": [6, 7, 8],
            "autumn": [9, 10, 11],
            "warm_season": [4, 5, 6, 7, 8, 9, 10],
        }
    else:
        mapping = {
            "winter": [5, 6, 7, 8, 9],
            "spring": [9, 10, 11],
            "summer": [12, 1, 2],
            "autumn": [3, 4, 5],
            "warm_season": [10, 11, 12, 1, 2, 3, 4],
        }
    return mapping.get(cue)


def _solar_declination_and_eot(day_of_year: int) -> tuple[float, float]:
    """Return (declination_deg, equation_of_time_min) for day_of_year (1..366)."""
    gamma = 2.0 * math.pi / 365.0 * (day_of_year - 1)
    eot = 229.18 * (
        0.000075
        + 0.001868 * math.cos(gamma)
        - 0.032077 * math.sin(gamma)
        - 0.014615 * math.cos(2 * gamma)
        - 0.040849 * math.sin(2 * gamma)
    )
    decl_rad = (
        0.006918
        - 0.399912 * math.cos(gamma)
        + 0.070257 * math.sin(gamma)
        - 0.006758 * math.cos(2 * gamma)
        + 0.000907 * math.sin(2 * gamma)
        - 0.002697 * math.cos(3 * gamma)
        + 0.00148 * math.sin(3 * gamma)
    )
    return math.degrees(decl_rad), eot


def _solar_angles(lat: float, lon: float, when_utc: dt.datetime) -> tuple[float, float]:
    """Return (elevation_deg, azimuth_deg_clockwise_from_north) for UTC datetime."""
    doy = when_utc.timetuple().tm_yday
    decl_deg, eot = _solar_declination_and_eot(doy)
    utc_minutes = when_utc.hour * 60 + when_utc.minute + when_utc.second / 60.0
    true_solar_min = (utc_minutes + eot + 4.0 * lon) % 1440.0
    ha_deg = true_solar_min / 4.0 - 180.0
    lat_r = math.radians(lat)
    decl_r = math.radians(decl_deg)
    ha_r = math.radians(ha_deg)
    cos_z = max(-1.0, min(1.0, math.sin(lat_r) * math.sin(decl_r) + math.cos(lat_r) * math.cos(decl_r) * math.cos(ha_r)))
    zenith_r = math.acos(cos_z)
    elev_deg = 90.0 - math.degrees(zenith_r)
    sin_z = math.sin(zenith_r)
    if abs(sin_z) < 1e-6 or abs(math.cos(lat_r)) < 1e-6:
        az_deg = 180.0 if decl_deg < lat else 0.0
    else:
        cos_az = (math.sin(decl_r) - math.sin(lat_r) * cos_z) / (math.cos(lat_r) * sin_z)
        cos_az = max(-1.0, min(1.0, cos_az))
        az = math.degrees(math.acos(cos_az))
        az_deg = (360.0 - az) if ha_deg > 0 else az
    return round(elev_deg, 2), round(az_deg % 360.0, 2)


def _fmt_minutes_hhmm(mins: float) -> str:
    m = int(round(mins)) % 1440
    return f"{m // 60:02d}:{m % 60:02d}"


def _parse_exif_datetime(raw: str) -> dt.datetime | None:
    s = str(raw or "").strip()
    if not s:
        return None
    for fmt in ("%Y:%m:%d %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return dt.datetime.strptime(s[:19], fmt)
        except ValueError:
            continue
    m = re.match(r"(\d{4})[:\-](\d{2})[:\-](\d{2})[ T](\d{2}):(\d{2})(?::(\d{2}))?", s)
    if m:
        try:
            return dt.datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)), int(m.group(6) or 0))
        except ValueError:
            return None
    return None


def _safe_pos_float(val: Any) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        f = float(val)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(f) or f <= 0.0:
        return None
    return f


def _parse_tz_offset(raw: str) -> float | None:
    s = str(raw or "").strip()
    if s.upper() == "Z":
        return 0.0
    m = re.match(r"^([+\-])(\d{2}):?(\d{2})\Z", s)
    if not m:
        return None
    hh, mm = int(m.group(2)), int(m.group(3))
    if hh > 14 or mm > 59:
        return None
    sign = 1.0 if m.group(1) == "+" else -1.0
    return sign * (hh + mm / 60.0)


def extract_exif_utc(exif_meta: dict[str, Any]) -> dt.datetime | None:
    """Return exact UTC datetime from EXIF GPS timestamp or DateTimeOriginal/XMP/QuickTime + offset."""
    gdate = str(exif_meta.get("EXIF:GPSDateStamp") or "").strip()
    gtime = str(exif_meta.get("EXIF:GPSTimeStamp") or "").strip()
    if gdate and gtime:
        d = _parse_exif_datetime(f"{gdate} {gtime.split('.')[0]}")
        if d is not None:
            return d.replace(tzinfo=dt.timezone.utc)
    for key in _META_PRIMARY_DT_KEYS + _META_SECONDARY_DT_KEYS:
        raw = str(exif_meta.get(key) or "").strip()
        if not raw:
            continue
        parsed = _parse_exif_datetime(raw)
        if parsed is None:
            continue
        tz_h, is_z = _extract_embedded_tz(raw)
        if is_z:
            return parsed.replace(tzinfo=dt.timezone.utc)
        if tz_h is None and key in _META_PRIMARY_DT_KEYS:
            off_raw = exif_meta.get("EXIF:OffsetTimeOriginal") or exif_meta.get("EXIF:OffsetTime") or ""
            tz_h = _parse_tz_offset(str(off_raw))
        if tz_h is not None:
            return parsed.replace(tzinfo=dt.timezone.utc) - dt.timedelta(hours=tz_h)
    return None


def _elevation_to_phase(el: float) -> str:
    if el < -12:
        return "night"
    if el < -4:
        return "blue_hour"
    if el < 10:
        return "golden_hour"
    if el < 28:
        return "morning_or_late_afternoon"
    if el < 48:
        return "daylight"
    return "midday_high_sun"


def build_solar_precheck(exif_meta: dict[str, Any], lighting: dict[str, Any] | None) -> dict[str, Any]:
    """Compute astronomical zone-pruning constraints BEFORE invoking ML models."""
    exif_dt_raw = ""
    for key in _META_PRIMARY_DT_KEYS + _META_SECONDARY_DT_KEYS:
        v = str(exif_meta.get(key) or "").strip()
        if v:
            exif_dt_raw = v
            break
    exif_local = _parse_exif_datetime(exif_dt_raw)
    exif_utc = extract_exif_utc(exif_meta)
    base_date = exif_utc.date() if exif_utc else (exif_local.date() if exif_local else None)
    has_gps = "lat" in exif_meta and "lon" in exif_meta
    phase = (lighting or {}).get("detected_phase", "unknown")
    sr_f = _safe_pos_float((lighting or {}).get("suggested_shadow_ratio"))
    implied_el = round(math.degrees(math.atan(1.0 / sr_f)), 1) if sr_f is not None else None

    min_lat, max_lat = -90.0, 90.0
    lat_rule = "No date/lighting latitude pruning triggered."
    decl_deg = None

    if base_date is not None:
        decl_deg, _ = _solar_declination_and_eot(base_date.timetuple().tm_yday)
        decl_deg = round(decl_deg, 2)
        if phase == "midday_high_sun" and implied_el is not None:
            # Conservative 12 deg safety margin for image perspective / shadow approximation.
            req_el = max(0.0, implied_el - 12.0)
            span = max(0.0, 90.0 - req_el)
            min_lat = round(max(-90.0, decl_deg - span), 1)
            max_lat = round(min(90.0, decl_deg + span), 1)
            lat_rule = f"High-sun scene on {base_date.isoformat()} (decl {decl_deg}°): plausible lat [{min_lat}°, {max_lat}°]."
        elif phase in ("daylight", "overcast_or_diffuse"):
            # Sun must be able to rise above horizon (-4 deg margin).
            span = 90.0 + 4.0
            min_lat = round(max(-90.0, decl_deg - span), 1)
            max_lat = round(min(90.0, decl_deg + span), 1)
            if min_lat > -90.0 or max_lat < 90.0:
                lat_rule = f"Daylight on {base_date.isoformat()}: excludes polar night outside [{min_lat}°, {max_lat}°]."
            else:
                lat_rule = f"Daylight on {base_date.isoformat()}: polar check active."

    utc_rule = ""
    if exif_utc is not None and phase in ("night", "daylight", "midday_high_sun"):
        utc_rule = f"Exact EXIF UTC {exif_utc.strftime('%Y-%m-%d %H:%M UTC')} available for terminator check."

    return {
        "exif_gps_present": has_gps,
        "exif_date": base_date.isoformat() if base_date else "",
        "exif_utc_iso": exif_utc.strftime("%Y-%m-%dT%H:%M:%SZ") if exif_utc else "",
        "declination_deg": decl_deg,
        "lighting_phase": phase,
        "implied_elevation_deg": implied_el,
        "allowed_lat_range": [min_lat, max_lat],
        "latitude_rule": lat_rule,
        "utc_rule": utc_rule,
        "models_skipped_due_to_exif": False,
        "pruned_count": 0,
        "kept_count": 0,
    }


def _evaluate_candidate_sun(
    lat: float,
    lon: float,
    precheck: dict[str, Any],
) -> dict[str, Any]:
    """Check whether candidate coordinate violates pre-check solar/lighting physics."""
    phase = precheck.get("lighting_phase", "unknown")
    if phase in ("", "unknown"):
        return {"status": "unknown", "reason": "No visual lighting estimate."}

    utc_iso = precheck.get("exif_utc_iso", "")
    if utc_iso:
        try:
            when_utc = dt.datetime.strptime(utc_iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
        except ValueError:
            when_utc = None
        if when_utc is not None:
            el, az = _solar_angles(lat, lon, when_utc)
            if phase == "night" and el > 12.0:
                return {"status": "pruned", "elevation_deg": el, "azimuth_deg": az, "reason": f"Night photo impossible: sun at +{el}° ({utc_iso})."}
            if phase in ("daylight", "midday_high_sun") and el < -10.0:
                return {"status": "pruned", "elevation_deg": el, "azimuth_deg": az, "reason": f"Daylight photo impossible: sun at {el}° ({utc_iso})."}
            if phase == "midday_high_sun" and el < 2.0:
                return {"status": "pruned", "elevation_deg": el, "azimuth_deg": az, "reason": f"High-sun scene contradicts low sun {el}° ({utc_iso})."}
            return {"status": "kept", "elevation_deg": el, "azimuth_deg": az, "reason": f"Consistent with sun {el}° at {utc_iso}."}

    min_lat, max_lat = precheck.get("allowed_lat_range") or [-90.0, 90.0]
    if lat < min_lat or lat > max_lat:
        return {
            "status": "pruned",
            "elevation_deg": None,
            "reason": f"Latitude {lat:.1f}° outside seasonal band [{min_lat}°, {max_lat}°] for {precheck.get('exif_date', '')}.",
        }
    return {"status": "kept", "elevation_deg": None, "reason": "Inside seasonal solar band."}


def prune_candidates_with_sun(
    candidates: list[dict[str, Any]],
    precheck: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Partition model candidates into kept and astronomically impossible pruned candidates.

    Always preserves at least 1 best candidate if ALL candidates violate (flagged as 'warning')
    so wrong camera clocks never silently wipe all results.
    """
    kept: list[dict[str, Any]] = []
    pruned: list[dict[str, Any]] = []
    for c in candidates:
        raw_lat, raw_lon = c.get("lat"), c.get("lon")
        if isinstance(raw_lat, bool) or isinstance(raw_lon, bool) or raw_lat is None or raw_lon is None:
            ev = {"status": "pruned", "elevation_deg": None, "reason": "Invalid candidate coordinates."}
            c["solar_check"] = ev
            pruned.append(c)
            continue
        try:
            clat = float(raw_lat)
            clon = float(raw_lon)
        except (TypeError, ValueError):
            ev = {"status": "pruned", "elevation_deg": None, "reason": "Invalid candidate coordinates."}
            c["solar_check"] = ev
            pruned.append(c)
            continue
        if not (math.isfinite(clat) and math.isfinite(clon) and -90.0 <= clat <= 90.0 and -180.0 <= clon <= 180.0):
            ev = {"status": "pruned", "elevation_deg": None, "reason": "Out-of-range candidate coordinates."}
            c["solar_check"] = ev
            pruned.append(c)
            continue
        ev = _evaluate_candidate_sun(clat, clon, precheck)
        c["solar_check"] = ev
        if ev["status"] == "pruned":
            pruned.append(c)
        else:
            kept.append(c)
    if not kept and pruned:
        # Never return zero results solely from a potentially wrong camera clock.
        fallback = dict(pruned[0])
        fallback["solar_check"] = {
            **fallback.get("solar_check", {}),
            "status": "clock_warning",
            "reason": "All candidates contradicted solar check (camera clock/date may be wrong) — kept top match.",
        }
        kept.append(fallback)
    precheck["kept_count"] = len(kept)
    precheck["pruned_count"] = len(pruned)
    return kept, pruned


def _solve_el_times(
    lat_r: float,
    decl_r: float,
    noon_local_min: float,
    el_deg: float,
) -> tuple[float, float] | None:
    denom = math.cos(lat_r) * math.cos(decl_r)
    if abs(denom) <= 1e-6:
        return None
    cos_ha = (math.sin(math.radians(el_deg)) - math.sin(lat_r) * math.sin(decl_r)) / denom
    if not (-1.0 <= cos_ha <= 1.0):
        return None
    ha_min = math.degrees(math.acos(cos_ha)) * 4.0
    return (noon_local_min - ha_min, noon_local_min + ha_min)


def _compute_elevation_windows(
    lat: float,
    decl_deg: float,
    noon_local_min: float,
    el_range: tuple[float, float] | None,
) -> tuple[str, str]:
    if not el_range or len(el_range) != 2:
        return ("", "")
    try:
        lo_raw, hi_raw = float(el_range[0]), float(el_range[1])
    except (TypeError, ValueError):
        return ("", "")
    if not (math.isfinite(lo_raw) and math.isfinite(hi_raw)):
        return ("", "")
    el_lo, el_hi = sorted((max(-12.0, min(89.5, lo_raw)), max(-12.0, min(89.5, hi_raw))))
    max_el = 90.0 - abs(lat - decl_deg)
    el_lo_c = max(-12.0, min(max_el, el_lo))
    el_hi_c = max(-12.0, min(max_el, el_hi))
    if el_hi_c <= el_lo_c:
        return ("", "")
    lat_r, decl_r = math.radians(lat), math.radians(decl_deg)
    t_lo = _solve_el_times(lat_r, decl_r, noon_local_min, el_lo_c)
    t_hi = _solve_el_times(lat_r, decl_r, noon_local_min, el_hi_c)
    if t_lo is None or t_hi is None:
        return ("", "")
    am_a, am_b = sorted((t_lo[0], t_hi[0]))
    pm_a, pm_b = sorted((t_lo[1], t_hi[1]))
    am_win = f"{_fmt_minutes_hhmm(am_a)}–{_fmt_minutes_hhmm(am_b)}"
    pm_win = f"{_fmt_minutes_hhmm(pm_a)}–{_fmt_minutes_hhmm(pm_b)}"
    return (am_win, pm_win)


def _seasonal_shadow_fallback(
    lat: float,
    lon: float,
    year: int,
    target_el_deg: float,
    tz_h: float,
    *,
    tz_name: str = "",
    allowed_months: list[int] | None = None,
    elevation_range_deg: tuple[float, float] | None = None,
) -> dict[str, Any]:
    """Compute which months reach target_el_deg and a representative mid-season AM/PM pair."""
    lat_r = math.radians(lat)
    reachable_months: list[int] = []
    samples: list[tuple[int, str, str, float, float]] = []
    for month in range(1, 13):
        ref_date = dt.date(year, month, 15)
        doy = ref_date.timetuple().tm_yday
        decl_deg, eot = _solar_declination_and_eot(doy)
        decl_r = math.radians(decl_deg)
        m_tz_h = (iana_offset_hours(tz_name, ref_date) if tz_name else None)
        if m_tz_h is None:
            m_tz_h = tz_h
        denom = math.cos(lat_r) * math.cos(decl_r)
        if abs(denom) <= 1e-6:
            continue
        cos_ha = (math.sin(math.radians(target_el_deg)) - math.sin(lat_r) * math.sin(decl_r)) / denom
        if -1.0 <= cos_ha <= 1.0:
            noon_utc_min = (720.0 - 4.0 * lon - eot) % 1440.0
            noon_local_min = (noon_utc_min + m_tz_h * 60.0) % 1440.0
            ha_min = math.degrees(math.acos(cos_ha)) * 4.0
            am_s = _fmt_minutes_hhmm(noon_local_min - ha_min)
            pm_s = _fmt_minutes_hhmm(noon_local_min + ha_min)
            reachable_months.append(month)
            samples.append((month, am_s, pm_s, decl_deg, noon_local_min))
    if not reachable_months:
        return {
            "reachable_months": [],
            "month_span": "",
            "seasonal_hint": "",
            "sample_month": "",
            "sample_morning": "",
            "sample_afternoon": "",
            "sample_morning_window": "",
            "sample_afternoon_window": "",
        }

    if allowed_months:
        allowed_set = set(allowed_months)
        filtered = [s for s in samples if s[0] in allowed_set]
        if filtered:
            samples = filtered
            reachable_months = [s[0] for s in filtered]

    # Compress contiguous month list (including Dec->Jan wrap for southern hemisphere).
    if len(reachable_months) == 12:
        span_lbl = "year-round"
    else:
        runs: list[list[int]] = [[reachable_months[0]]]
        for m in reachable_months[1:]:
            if m == runs[-1][-1] + 1:
                runs[-1].append(m)
            else:
                runs.append([m])
        if len(runs) >= 2 and runs[0][0] == 1 and runs[-1][-1] == 12:
            merged = runs[-1] + runs[0]
            runs = [merged] + runs[1:-1]
        parts = [
            _MONTH_NAMES[r[0]] if len(r) == 1 else f"{_MONTH_NAMES[r[0]]}–{_MONTH_NAMES[r[-1]]}"
            for r in runs
        ]
        span_lbl = ", ".join(parts)
    mid = samples[len(samples) // 2]
    am_win, pm_win = _compute_elevation_windows(lat, mid[3], mid[4], elevation_range_deg)
    am_disp = am_win or mid[1]
    pm_disp = pm_win or mid[2]
    time_str = am_disp if am_disp == pm_disp else f"{am_disp} or {pm_disp}"
    seasonal_hint = (
        f"Possibly taken around {time_str} local"
        if span_lbl == "year-round"
        else f"Possibly taken around {time_str} local ({span_lbl})"
    )
    return {
        "reachable_months": reachable_months,
        "month_span": span_lbl,
        "sample_month": _MONTH_NAMES[mid[0]],
        "sample_morning": mid[1],
        "sample_afternoon": mid[2],
        "sample_morning_window": am_win,
        "sample_afternoon_window": pm_win,
        "seasonal_hint": seasonal_hint,
    }


def compute_solar_analysis(
    lat: float,
    lon: float,
    *,
    date_str: str = "",
    exif_dt_str: str = "",
    shadow_ratio: float | None = None,
    tz_offset_hours: float | None = None,
    tz_name: str = "",
    data_dir: Path | None = None,
    timestamp_source: str = "",
    timestamp_is_utc: bool = False,
    elevation_range_deg: tuple[float, float] | None = None,
    season_cue: str = "",
) -> dict[str, Any]:
    """Compute full solar arc, sunrise/noon/sunset, shadow ratio, and reverse time-of-day candidates."""
    if isinstance(lat, bool) or isinstance(lon, bool):
        raise ValueError("Latitude and longitude must be numbers.")
    lat = float(lat)
    lon = float(lon)
    if not (math.isfinite(lat) and math.isfinite(lon) and -90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
        raise ValueError("Latitude must be in [-90, 90] and longitude in [-180, 180].")
    parsed_exif = _parse_exif_datetime(exif_dt_str)
    date_assumed = False
    season_assumed = ""
    allowed_months = season_cue_to_months(season_cue, lat)
    if parsed_exif is not None:
        base_date = parsed_exif.date()
    elif date_str:
        try:
            base_date = dt.date.fromisoformat(date_str[:10])
        except ValueError:
            base_date = dt.datetime.now(dt.timezone.utc).date()
            date_assumed = True
    else:
        base_date = dt.datetime.now(dt.timezone.utc).date()
        date_assumed = True

    if date_assumed and allowed_months and base_date.month not in allowed_months:
        base_date = dt.date(base_date.year, allowed_months[len(allowed_months) // 2], 15)
        season_assumed = str(season_cue).strip().lower()

    resolved_tz_name = ""
    tz_source = "longitude"
    if tz_offset_hours is not None and not isinstance(tz_offset_hours, bool):
        tz_f = float(tz_offset_hours)
        if not math.isfinite(tz_f):
            raise ValueError("tz_offset_hours must be finite.")
        tz_h = max(-14.0, min(14.0, tz_f))
        tz_source = "explicit"
    elif tz_name:
        off = iana_offset_hours(tz_name, base_date)
        if off is not None:
            tz_h = max(-14.0, min(14.0, off))
            resolved_tz_name = str(tz_name).strip()
            tz_source = "iana"
        else:
            tz_h, resolved_tz_name, tz_source = resolve_tz_offset_hours(lat, lon, base_date, data_dir=data_dir)
    else:
        tz_h, resolved_tz_name, tz_source = resolve_tz_offset_hours(lat, lon, base_date, data_dir=data_dir)

    doy = base_date.timetuple().tm_yday
    decl_deg, eot = _solar_declination_and_eot(doy)
    lat_r, decl_r = math.radians(lat), math.radians(decl_deg)

    noon_utc_min = (720.0 - 4.0 * lon - eot) % 1440.0
    noon_local_min = (noon_utc_min + tz_h * 60.0) % 1440.0

    denom_sr = math.cos(lat_r) * math.cos(decl_r)
    polar_state = "normal"
    sunrise_local = None
    sunset_local = None
    day_length_h = 0.0
    if abs(denom_sr) <= 1e-6:
        if lat * decl_deg > 0:
            polar_state = "midnight_sun"
            day_length_h = 24.0
        elif lat * decl_deg < 0:
            polar_state = "polar_night"
        else:
            polar_state = "normal"
            day_length_h = 12.0
    else:
        cos_ha_sr = (math.cos(math.radians(90.833)) - math.sin(lat_r) * math.sin(decl_r)) / denom_sr
        if cos_ha_sr > 1.0:
            polar_state = "polar_night"
        elif cos_ha_sr < -1.0:
            polar_state = "midnight_sun"
            day_length_h = 24.0
        else:
            ha_sr_min = math.degrees(math.acos(cos_ha_sr)) * 4.0
            sunrise_local = noon_local_min - ha_sr_min
            sunset_local = noon_local_min + ha_sr_min
            day_length_h = round(ha_sr_min * 2.0 / 60.0, 2)

    curve: list[dict[str, Any]] = []
    for half_h in range(49):
        local_min = half_h * 30.0
        utc_min = local_min - tz_h * 60.0
        ref_utc = dt.datetime(base_date.year, base_date.month, base_date.day, tzinfo=dt.timezone.utc) + dt.timedelta(minutes=utc_min)
        el, az = _solar_angles(lat, lon, ref_utc)
        curve.append({"local_h": half_h / 2.0, "label": f"{int(half_h // 2):02d}:{int((half_h % 2) * 30):02d}", "elevation": el, "azimuth": az})

    result: dict[str, Any] = {
        "lat": round(lat, 5),
        "lon": round(lon, 5),
        "date": base_date.isoformat(),
        "date_assumed": date_assumed,
        "season_assumed": season_assumed,
        "tz_offset_hours": tz_h,
        "tz_name": resolved_tz_name,
        "tz_source": tz_source,
        "declination_deg": round(decl_deg, 2),
        "polar_state": polar_state,
        "day_length_hours": day_length_h,
        "solar_noon_local": _fmt_minutes_hhmm(noon_local_min),
        "sunrise_local": _fmt_minutes_hhmm(sunrise_local) if sunrise_local is not None else None,
        "sunset_local": _fmt_minutes_hhmm(sunset_local) if sunset_local is not None else None,
        "curve": curve,
        "exif_solar": None,
        "shadow_estimate": None,
    }

    if parsed_exif is not None:
        if timestamp_is_utc:
            exif_utc = parsed_exif.replace(tzinfo=dt.timezone.utc)
            parsed_local = parsed_exif + dt.timedelta(hours=tz_h)
        else:
            exif_utc = parsed_exif.replace(tzinfo=dt.timezone.utc) - dt.timedelta(hours=tz_h)
            parsed_local = parsed_exif
        el, az = _solar_angles(lat, lon, exif_utc)
        shadow_r = round(1.0 / math.tan(math.radians(el)), 2) if el > 2.0 else None
        shadow_bearing = round((az + 180.0) % 360.0, 1)
        result["exif_solar"] = {
            "exif_time_local": parsed_local.strftime("%Y-%m-%d %H:%M:%S"),
            "elevation_deg": el,
            "azimuth_deg": az,
            "shadow_bearing_deg": shadow_bearing,
            "shadow_length_ratio": shadow_r,
            "phase": _elevation_to_phase(el),
            "source": timestamp_source or "exif",
        }

    sr_f = _safe_pos_float(shadow_ratio)
    if sr_f is not None:
        sr = max(0.05, min(20.0, sr_f))
        target_el_deg = math.degrees(math.atan(1.0 / sr))
        denom = math.cos(lat_r) * math.cos(decl_r)
        if abs(denom) > 1e-6:
            cos_ha = (math.sin(math.radians(target_el_deg)) - math.sin(lat_r) * math.sin(decl_r)) / denom
            if -1.0 <= cos_ha <= 1.0:
                ha_min = math.degrees(math.acos(cos_ha)) * 4.0
                am_min = noon_local_min - ha_min
                pm_min = noon_local_min + ha_min
                am_utc = dt.datetime(base_date.year, base_date.month, base_date.day, tzinfo=dt.timezone.utc) + dt.timedelta(minutes=am_min - tz_h * 60.0)
                pm_utc = dt.datetime(base_date.year, base_date.month, base_date.day, tzinfo=dt.timezone.utc) + dt.timedelta(minutes=pm_min - tz_h * 60.0)
                _, am_az = _solar_angles(lat, lon, am_utc)
                _, pm_az = _solar_angles(lat, lon, pm_utc)
                am_win, pm_win = _compute_elevation_windows(lat, decl_deg, noon_local_min, elevation_range_deg)
                result["shadow_estimate"] = {
                    "shadow_ratio": round(sr, 2),
                    "implied_elevation_deg": round(target_el_deg, 1),
                    "phase": _elevation_to_phase(target_el_deg),
                    "reachable": True,
                    "morning": {
                        "local_time": _fmt_minutes_hhmm(am_min),
                        "window": am_win,
                        "azimuth_deg": am_az,
                        "shadow_bearing_deg": round((am_az + 180.0) % 360.0, 1),
                    },
                    "afternoon": {
                        "local_time": _fmt_minutes_hhmm(pm_min),
                        "window": pm_win,
                        "azimuth_deg": pm_az,
                        "shadow_bearing_deg": round((pm_az + 180.0) % 360.0, 1),
                    },
                }
            else:
                max_el = round(90.0 - abs(lat - decl_deg), 1)
                seasonal = _seasonal_shadow_fallback(
                    lat,
                    lon,
                    base_date.year,
                    target_el_deg,
                    tz_h,
                    tz_name=resolved_tz_name,
                    allowed_months=allowed_months,
                    elevation_range_deg=elevation_range_deg,
                )
                note = f"Sun never reaches {target_el_deg:.1f}° on {base_date.isoformat()} at lat {lat:.1f}° (max noon elevation: {max_el}°)."
                if seasonal["seasonal_hint"]:
                    note = f"{note} {seasonal['seasonal_hint']}."
                result["shadow_estimate"] = {
                    "shadow_ratio": round(sr, 2),
                    "implied_elevation_deg": round(target_el_deg, 1),
                    "phase": _elevation_to_phase(target_el_deg),
                    "reachable": False,
                    "note": note,
                    **seasonal,
                }
    return result


def check_sun_consistency(lighting: dict[str, Any] | None, solar: dict[str, Any] | None) -> dict[str, Any]:
    """Compare EXIF timestamp solar phase against visual pixel lighting phase."""
    if not lighting or not solar or not solar.get("exif_solar"):
        return {"status": "unknown", "message": "Need both image lighting metrics and EXIF timestamp to verify sun consistency."}
    vis = lighting.get("detected_phase", "")
    if lighting.get("scene_environment") == "indoor" or vis in ("indoor", "indoor_dim"):
        return {"status": "unknown", "message": "Indoor lighting cannot reliably verify outdoor sun position."}
    exif_phase = solar["exif_solar"].get("phase", "")
    el = solar["exif_solar"].get("elevation_deg", 0)
    if vis == "overcast_or_diffuse" and el > 5:
        return {"status": "matches", "message": f"EXIF sun {el}° above horizon; overcast sky diffuses shadows naturally."}
    night_like = {"night"}
    twilight_like = {"blue_hour", "golden_hour"}
    day_like = {"morning_or_late_afternoon", "daylight", "midday_high_sun"}
    if (vis in night_like and exif_phase in night_like) or (vis in twilight_like and exif_phase in (twilight_like | {"night"})) or (vis in day_like and exif_phase in (day_like | {"golden_hour"})):
        return {"status": "matches", "message": f"Consistent: EXIF local sun elevation {el}° ({exif_phase}) agrees with visual lighting ({vis})."}
    return {
        "status": "mismatch",
        "message": f"Possible mismatch: visual lighting looks like '{vis}', but EXIF time places sun at {el}° ('{exif_phase}'). Camera clock/timezone may be wrong or edited.",
    }
