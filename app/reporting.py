"""Unified Case Report Templates & Exports (PDF, HTML, Markdown, JSON, CSV).

Pure Python stdlib only. Supports clickable URI annotations in PDF 1.4,
self-contained printable HTML, GFM Markdown, structured JSON, and UTF-8 CSV.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import html
import io
import json
import math
import re
import threading
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Any

from .pdf_ttf import PDFTTFontSession, load_cyrillic_pdf_fonts
from .platform_utils import csv_safe_row, load_json_safe, write_private_json
from .probability import safe_http_url, sort_findings

# Fixed inline print-button handler hashed into the report CSP header (no 'unsafe-inline' scripts).
HTML_REPORT_PRINT_SCRIPT = (
    'var b=document.getElementById("print-btn");'
    'if(b){b.addEventListener("click",function(){window.print();});}'
)
HTML_REPORT_SCRIPT_SHA256 = base64.b64encode(
    hashlib.sha256(HTML_REPORT_PRINT_SCRIPT.encode("utf-8")).digest()
).decode("ascii")

# Cyrillic -> Latin transliteration for built-in PDF Helvetica (WinAnsiEncoding) fallback.
_CYR_MAP = {
    "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "yo", "ж": "zh",
    "з": "z", "и": "i", "й": "y", "к": "k", "л": "l", "м": "m", "н": "n", "о": "o",
    "п": "p", "р": "r", "с": "s", "т": "t", "у": "u", "ф": "f", "х": "kh", "ц": "ts",
    "ч": "ch", "ш": "sh", "щ": "shch", "ъ": "", "ы": "y", "ь": "", "э": "e", "ю": "yu",
    "я": "ya",
    "А": "A", "Б": "B", "В": "V", "Г": "G", "Д": "D", "Е": "E", "Ё": "Yo", "Ж": "Zh",
    "З": "Z", "И": "I", "Й": "Y", "К": "K", "Л": "L", "М": "M", "Н": "N", "О": "O",
    "П": "P", "Р": "R", "С": "S", "Т": "T", "У": "U", "Ф": "F", "Х": "Kh", "Ц": "Ts",
    "Ч": "Ch", "Ш": "Sh", "Щ": "Shch", "Ъ": "", "Ы": "Y", "Ь": "", "Э": "E", "Ю": "Yu",
    "Я": "Ya",
    # Extended Cyrillic (Uzbek, Ukrainian, Kazakh)
    "ў": "o'", "Ў": "O'", "қ": "q", "Қ": "Q", "ғ": "g'", "Ғ": "G'", "ҳ": "h", "Ҳ": "H",
    "і": "i", "І": "I", "ї": "yi", "Ї": "Yi", "є": "ye", "Є": "Ye", "ґ": "g", "Ґ": "G",
    "ә": "a", "Ә": "A", "ң": "ng", "Ң": "Ng", "ү": "u", "Ү": "U", "ұ": "u", "Ұ": "U",
    "ө": "o", "Ө": "O", "һ": "h", "Һ": "H",
    # Turkish, German, Polish diacritics
    "ğ": "g", "Ğ": "G", "ş": "s", "Ş": "S", "ı": "i", "İ": "I", "ç": "c", "Ç": "C",
    "ö": "o", "Ö": "O", "ü": "u", "Ü": "U", "ä": "a", "Ä": "A", "ß": "ss",
    "ł": "l", "Ł": "L", "ń": "n", "Ń": "N", "ś": "s", "Ś": "S", "ź": "z", "Ź": "Z",
    "ż": "z", "Ż": "Z", "ą": "a", "Ą": "A", "ę": "e", "Ę": "E",
    "—": "-", "–": "-", "…": "...", "«": '"', "»": '"', "„": '"', "“": '"',
    "”": '"', "’": "'", "‘": "'", "·": "*", "•": "-", "→": "->", "←": "<-", "≥": ">=", "≤": "<=",
}

DEFAULT_TEMPLATES: list[dict[str, Any]] = [
    {
        "id": "executive",
        "name": "Executive Summary",
        "description": "Key corroborated findings, target overview, key notes, and entity graph summary.",
        "is_builtin": True,
        "min_confidence": 0,
        "max_findings": 50,
        "allowed_kinds": [],
        "exclude_regex": "",
        "include_notes": True,
        "include_graph_summary": True,
        "include_runs": False,
        "include_source_links": True,
        "include_timeline": False,
    },
    {
        "id": "technical",
        "name": "Technical Dossier",
        "description": "Complete deduplicated findings, linked runs, graph entities/edges, and source repositories.",
        "is_builtin": True,
        "min_confidence": 0,
        "max_findings": 1000,
        "allowed_kinds": [],
        "exclude_regex": "",
        "include_notes": True,
        "include_graph_summary": True,
        "include_runs": True,
        "include_source_links": True,
        "include_timeline": True,
    },
    {
        "id": "filtered_basic",
        "name": "Basic Filtered",
        "description": "Noise-free human-readable findings matching Basic mode defaults with clickable links.",
        "is_builtin": True,
        "min_confidence": 0,
        "max_findings": 300,
        "allowed_kinds": [],
        "exclude_regex": r"(not found|available|no results|\[debug\]|\[info\])",
        "include_notes": True,
        "include_graph_summary": True,
        "include_runs": False,
        "include_source_links": True,
        "include_timeline": False,
    },
    {
        "id": "ioc",
        "name": "IOC / Indicators",
        "description": "Structured indicators (domains, IPs, emails, URLs, usernames, phones) grouped by type.",
        "is_builtin": True,
        "min_confidence": 0,
        "max_findings": 1000,
        "allowed_kinds": [],
        "exclude_regex": "",
        "include_notes": False,
        "include_graph_summary": True,
        "include_runs": False,
        "include_source_links": True,
        "include_timeline": False,
    },
    {
        "id": "timeline",
        "name": "Investigation Timeline",
        "description": "Chronological activity across tool runs, unified searches, workflows, and notes.",
        "is_builtin": True,
        "min_confidence": 0,
        "max_findings": 200,
        "allowed_kinds": [],
        "exclude_regex": "",
        "include_notes": True,
        "include_graph_summary": False,
        "include_runs": True,
        "include_source_links": True,
        "include_timeline": True,
    },
]


_BUILTIN_TEMPLATE_IDS = {t["id"] for t in DEFAULT_TEMPLATES}


def _safe_pct(val: Any) -> int:
    try:
        if isinstance(val, bool):
            return 0
        f = float(val or 0)
        if not math.isfinite(f):
            return 0
        return max(0, min(100, int(round(f))))
    except (TypeError, ValueError, OverflowError):
        return 0


def _bounded_int(val: Any, default: int, lo: int, hi: int) -> int:
    if val is None or val == "":
        return default
    if isinstance(val, bool):
        raise ValueError("Expected an integer value.")
    try:
        f = float(val)
        if not math.isfinite(f):
            raise ValueError("Expected a finite integer value.")
        n = int(val) if isinstance(val, (int, str)) else int(f)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError(f"Expected an integer value: {val!r}") from exc
    return max(lo, min(hi, n))


class ReportTemplateStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._custom: dict[str, dict[str, Any]] = {}
        raw = load_json_safe(path, [])
        if isinstance(raw, list):
            for item in raw:
                if not isinstance(item, dict):
                    continue
                raw_id = item.get("id")
                if not isinstance(raw_id, str):
                    continue
                tid = re.sub(r"[^a-z0-9_-]", "-", raw_id.strip().lower())[:40]
                if not tid or not tid.strip("-_") or tid in _BUILTIN_TEMPLATE_IDS:
                    continue
                item = dict(item)
                item["id"] = tid
                item["is_builtin"] = False
                self._custom[tid] = item

    def _save(self) -> None:
        write_private_json(self.path, list(self._custom.values()))

    def list_templates(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(t) for t in DEFAULT_TEMPLATES] + [dict(t) for t in self._custom.values()]

    def get_template(self, template_id: str | None) -> dict[str, Any]:
        tid = str(template_id or "executive").strip().lower()
        for t in DEFAULT_TEMPLATES:
            if t["id"] == tid:
                return dict(t)
        with self._lock:
            if tid in self._custom:
                return dict(self._custom[tid])
        return dict(DEFAULT_TEMPLATES[0])

    def save_template(self, payload: dict[str, Any]) -> dict[str, Any]:
        name = str(payload.get("name") or "").strip()[:80]
        if not name:
            raise ValueError("Template name is required.")
        exclude_re = str(payload.get("exclude_regex") or "").strip()[:300]
        if exclude_re:
            try:
                re.compile(exclude_re, re.I)
            except re.error as exc:
                raise ValueError(f"Invalid exclude regex: {exc}") from exc

        tid = str(payload.get("id") or "").strip().lower()
        if not tid or tid in _BUILTIN_TEMPLATE_IDS:
            tid = f"tpl-{uuid.uuid4().hex[:8]}"
        else:
            tid = re.sub(r"[^a-z0-9_-]", "-", tid)[:40]
            if not tid.strip("-_") or tid in _BUILTIN_TEMPLATE_IDS:
                tid = f"tpl-{uuid.uuid4().hex[:8]}"

        allowed_raw = payload.get("allowed_kinds")
        if isinstance(allowed_raw, str):
            allowed = [x.strip().lower()[:60] for x in allowed_raw.split(",") if x.strip()]
        elif isinstance(allowed_raw, (list, tuple)):
            allowed = [str(x).strip().lower()[:60] for x in allowed_raw if str(x).strip()]
        else:
            allowed = []

        tpl = {
            "id": tid,
            "name": name,
            "description": str(payload.get("description") or "").strip()[:240],
            "is_builtin": False,
            "min_confidence": _bounded_int(payload.get("min_confidence"), 0, 0, 100),
            "max_findings": _bounded_int(payload.get("max_findings"), 500, 1, 5000),
            "allowed_kinds": allowed[:30],
            "exclude_regex": exclude_re,
            "include_notes": bool(payload.get("include_notes", True)),
            "include_graph_summary": bool(payload.get("include_graph_summary", True)),
            "include_runs": bool(payload.get("include_runs", True)),
            "include_source_links": bool(payload.get("include_source_links", True)),
            "include_timeline": bool(payload.get("include_timeline", False)),
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        with self._lock:
            self._custom[tid] = tpl
            self._save()
        return dict(tpl)

    def delete_template(self, template_id: str) -> bool:
        tid = str(template_id or "").strip().lower()
        if tid in _BUILTIN_TEMPLATE_IDS:
            return False
        with self._lock:
            if tid not in self._custom:
                return False
            del self._custom[tid]
            self._save()
            return True

    def clear_custom(self) -> int:
        with self._lock:
            n = len(self._custom)
            self._custom.clear()
            self._save()
            return n


def _apply_template_filters(case_data: dict[str, Any], template: dict[str, Any]) -> list[dict[str, Any]]:
    raw_findings = [f for f in (case_data.get("findings") or []) if isinstance(f, dict)]
    findings = sort_findings(raw_findings)
    try:
        mc_raw = float(template.get("min_confidence") or 0)
        min_conf = max(0.0, min(1.0, mc_raw / 100.0)) if math.isfinite(mc_raw) else 0.0
    except (TypeError, ValueError):
        min_conf = 0.0
    allowed = {str(x).lower() for x in (template.get("allowed_kinds") or []) if str(x).strip()}
    exclude_raw = str(template.get("exclude_regex") or "").strip()[:300]
    exclude_pat = None
    if exclude_raw:
        try:
            exclude_pat = re.compile(exclude_raw, re.I)
        except re.error:
            exclude_pat = None

    filtered: list[dict[str, Any]] = []
    for f in findings:
        try:
            raw_conf = f.get("confidence")
            conf = float(raw_conf) if raw_conf not in (None, "") and not isinstance(raw_conf, bool) else 0.0
            if not math.isfinite(conf):
                conf = 0.0
        except (TypeError, ValueError, OverflowError):
            conf = 0.0
        # Apply minimum probability threshold only to AI-scored findings.
        if min_conf > 0 and f.get("is_ai_probability") and conf + 1e-9 < min_conf:
            continue
        if allowed and str(f.get("kind") or "").lower() not in allowed:
            continue
        blob = f"{f.get('value', '')} {f.get('kind', '')} {f.get('meta', '')}"[:2000]
        if exclude_pat and exclude_pat.search(blob):
            continue
        filtered.append(f)

    raw_max = template.get("max_findings")
    if raw_max is None or raw_max == "":
        max_n = 500
    else:
        try:
            max_n = max(0, int(raw_max))
        except (TypeError, ValueError, OverflowError):
            max_n = 500
    return filtered[:max_n]


def _build_timeline(case_data: dict[str, Any]) -> list[dict[str, str]]:
    events: list[dict[str, str]] = []
    for r in case_data.get("runs") or []:
        if not isinstance(r, dict):
            continue
        events.append({
            "at": str(r.get("started_at") or ""),
            "kind": "Run",
            "title": f"{r.get('tool_name', r.get('tool_id', 'tool'))} ({r.get('status', '')})",
            "detail": str(r.get("command") or "")[:160],
        })
    for s in case_data.get("searches") or []:
        if not isinstance(s, dict):
            continue
        events.append({
            "at": str(s.get("started_at") or ""),
            "kind": "Search",
            "title": f"{s.get('goal_label', s.get('goal', 'search'))}: {s.get('target', '')}",
            "detail": f"{s.get('unique_count', 0)} unique ({s.get('status', '')})",
        })
    for w in case_data.get("workflow_runs") or []:
        if not isinstance(w, dict):
            continue
        events.append({
            "at": str(w.get("started_at") or ""),
            "kind": "Workflow",
            "title": f"{w.get('workflow_name', 'workflow')}: {w.get('target', '')}",
            "detail": f"{len(w.get('findings') or [])} findings ({w.get('status', '')})",
        })
    for n in case_data.get("notes") or []:
        if not isinstance(n, dict):
            continue
        events.append({
            "at": str(n.get("created_at") or ""),
            "kind": "Note",
            "title": "Pinned note" if n.get("pinned") else "Note",
            "detail": str(n.get("text") or "")[:200],
        })
    events.sort(key=lambda e: e["at"], reverse=True)
    return events


def _safe_filename(case_data: dict[str, Any], template_id: str, ext: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", str(case_data.get("title") or case_data.get("id") or "case")).strip("-")[:40] or "case"
    tid = re.sub(r"[^a-zA-Z0-9_-]+", "-", str(template_id or "report")).strip("-")[:40] or "report"
    clean_ext = re.sub(r"[^a-zA-Z0-9]+", "", str(ext or "html").lower())[:10] or "html"
    return f"osint-case-{slug}-{tid}.{clean_ext}"


def _pdf_safe_text(text: str) -> str:
    out_chars = []
    for ch in str(text or ""):
        if ch in _CYR_MAP:
            out_chars.append(_CYR_MAP[ch])
        elif 32 <= ord(ch) <= 126:
            out_chars.append(ch)
        elif ch in ("\n", "\r", "\t"):
            out_chars.append(" ")
        else:
            code = ord(ch)
            out_chars.append(ch if 160 <= code <= 255 else "?")
    return "".join(out_chars)


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _pdf_uri_escape(url: str) -> str:
    """Percent-encode non-ASCII and whitespace characters, then escape PDF string delimiters."""
    out: list[str] = []
    for ch in url:
        code = ord(ch)
        if ch == " ":
            out.append("%20")
        elif code > 127:
            out.append(urllib.parse.quote(ch, safe=""))
        else:
            out.append(ch)
    return _pdf_escape("".join(out))


def _md_escape_cell(text: Any) -> str:
    return str(text or "").replace("\r", " ").replace("\n", " ").replace("|", "\\|")


def _md_escape_label(text: Any) -> str:
    return (
        str(text or "")
        .replace("\r", " ")
        .replace("\n", " ")
        .replace("\\", "\\\\")
        .replace("[", "\\[")
        .replace("]", "\\]")
        .replace("|", "\\|")
    )


def _md_escape_url(url: str) -> str:
    return url.replace(" ", "%20").replace("(", "%28").replace(")", "%29")


def _md_inline_code(text: Any) -> str:
    clean = str(text or "").replace("\r", " ").replace("\n", " ")
    runs = re.findall(r"`+", clean)
    fence = "`" * (max((len(r) for r in runs), default=0) + 1)
    if clean.startswith("`") or clean.endswith("`"):
        return f"{fence} {clean} {fence}"
    return f"{fence}{clean}{fence}"


def _wrap_chars(text: str, width: int) -> list[str]:
    clean = " ".join(str(text or "").split())
    if not clean:
        return [""]
    lines: list[str] = []
    while len(clean) > width:
        cut = clean.rfind(" ", 0, width)
        if cut < width // 3:
            cut = width
        lines.append(clean[:cut].rstrip())
        clean = clean[cut:].lstrip()
    if clean:
        lines.append(clean)
    return lines


def _render_pdf(
    case_data: dict[str, Any],
    template: dict[str, Any],
    findings: list[dict[str, Any]],
    graph: dict[str, Any],
    timeline: list[dict[str, str]],
) -> bytes:
    """PDF 1.4 generator embedding Cyrillic-capable TrueType fonts when available, with Helvetica fallback."""
    page_w, page_h = 595.0, 842.0  # A4
    margin_x = 40.0
    usable_w = page_w - 2 * margin_x

    ttf_pair = load_cyrillic_pdf_fonts()
    font_sessions: dict[str, PDFTTFontSession] | None = None
    if ttf_pair is not None:
        reg_sess = PDFTTFontSession(ttf_pair[0])
        bold_sess = reg_sess if ttf_pair[0] is ttf_pair[1] else PDFTTFontSession(ttf_pair[1])
        font_sessions = {"F1": reg_sess, "F2": bold_sess}

    pages_cmds: list[list[str]] = []
    pages_annots: list[list[dict[str, Any]]] = []
    cur_cmds: list[str] = []
    cur_annots: list[dict[str, Any]] = []
    y = page_h - 48.0

    def new_page() -> None:
        nonlocal cur_cmds, cur_annots, y
        if cur_cmds:
            pages_cmds.append(cur_cmds)
            pages_annots.append(cur_annots)
        cur_cmds = []
        cur_annots = []
        y = page_h - 48.0

    def ensure_space(needed: float) -> None:
        if y - needed < 52.0:
            new_page()

    def draw_rect(x: float, ry: float, w: float, h: float, r: float, g: float, b: float) -> None:
        cur_cmds.append(f"{r:.3f} {g:.3f} {b:.3f} rg {x:.1f} {ry:.1f} {w:.1f} {h:.1f} re f")

    def draw_text(x: float, ty: float, text: str, font: str = "F1", size: float = 9.0, color: tuple[float, float, float] = (0.12, 0.14, 0.20)) -> None:
        if font_sessions is not None:
            sess = font_sessions.get(font, font_sessions["F1"])
            hex_str = sess.encode_hex(text)
            cur_cmds.append(f"BT {color[0]:.3f} {color[1]:.3f} {color[2]:.3f} rg /{font} {size:.1f} Tf {x:.1f} {ty:.1f} Td {hex_str} Tj ET")
            return
        safe = _pdf_escape(_pdf_safe_text(text))
        cur_cmds.append(f"BT {color[0]:.3f} {color[1]:.3f} {color[2]:.3f} rg /{font} {size:.1f} Tf {x:.1f} {ty:.1f} Td ({safe}) Tj ET")

    def measure_text(text: str, font: str, size: float) -> float:
        if font_sessions is not None:
            sess = font_sessions.get(font, font_sessions["F1"])
            return sess.measure_text(text, size)
        return len(_pdf_safe_text(text)) * size * 0.50

    def draw_link(x: float, ty: float, text: str, url: str, size: float = 8.0, color: tuple[float, float, float] = (0.10, 0.36, 0.82)) -> None:
        safe_url = safe_http_url(url)
        draw_text(x, ty, text, "F1", size, color)
        if safe_url:
            max_w = max(18.0, page_w - margin_x - x)
            est_w = max(18.0, min(max_w, measure_text(text, "F1", size)))
            cur_annots.append({"rect": (x, ty - 2.0, x + est_w, ty + size + 1.0), "url": safe_url})
            cur_cmds.append(f"{color[0]:.3f} {color[1]:.3f} {color[2]:.3f} RG 0.4 w {x:.1f} {ty - 1.5:.1f} m {x + est_w:.1f} {ty - 1.5:.1f} l S")

    def section_heading(title: str) -> None:
        nonlocal y
        ensure_space(34.0)
        y -= 10.0
        draw_rect(margin_x, y - 4.0, usable_w, 18.0, 0.92, 0.94, 0.98)
        draw_rect(margin_x, y - 4.0, 3.5, 18.0, 0.21, 0.48, 0.94)
        draw_text(margin_x + 10.0, y + 1.5, title, "F2", 10.5, (0.08, 0.19, 0.38))
        y -= 18.0

    # Cover header banner
    title_lines = _wrap_chars(str(case_data.get("title") or "Untitled Case"), 68)[:2]
    draw_rect(0, page_h - 94.0, page_w, 94.0, 0.078, 0.192, 0.384)
    draw_text(margin_x, page_h - 32.0, "OSINT INVESTIGATION REPORT", "F2", 16.0, (1.0, 1.0, 1.0))
    if len(title_lines) == 1:
        draw_text(margin_x, page_h - 54.0, title_lines[0], "F2", 12.0, (0.85, 0.92, 1.0))
    else:
        draw_text(margin_x, page_h - 49.0, title_lines[0], "F2", 10.5, (0.85, 0.92, 1.0))
        draw_text(margin_x, page_h - 61.5, title_lines[1], "F2", 10.5, (0.85, 0.92, 1.0))
    draw_text(
        margin_x,
        page_h - 78.0,
        f"Template: {str(template['name'])[:48]}  |  Generated: {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}",
        "F1",
        8.5,
        (0.75, 0.85, 0.98),
    )
    y = page_h - 114.0

    # Metadata block
    has_ai_prob = any(bool(f.get("is_ai_probability") or f.get("probability_pct") is not None) for f in findings)
    tags_str = ", ".join(str(t) for t in (case_data.get("tags") or [])) or "none"
    min_ai_note = f", min AI {template.get('min_confidence', 0)}%" if int(template.get("min_confidence") or 0) > 0 else ""
    meta_lines = [
        f"Case ID: {case_data.get('id', '')}   |   Status: {case_data.get('status', 'active')}   |   Target Type: {case_data.get('target_type', 'other')}",
        f"Target: {case_data.get('target', '')}",
        f"Tags: {tags_str}",
        f"Findings shown: {len(findings)} / {len(case_data.get('findings') or [])}{min_ai_note}",
    ]
    for ml in meta_lines:
        for wrapped_ml in _wrap_chars(ml, 96):
            ensure_space(14.0)
            draw_text(margin_x, y, wrapped_ml, "F1", 9.0, (0.20, 0.22, 0.28))
            y -= 13.0
    if case_data.get("description"):
        for dl in _wrap_chars(case_data["description"], 96):
            ensure_space(13.0)
            draw_text(margin_x, y, dl, "F1", 8.5, (0.35, 0.38, 0.44))
            y -= 12.0

    # Graph summary
    if template.get("include_graph_summary"):
        nodes = graph.get("nodes") or []
        edges = graph.get("edges") or []
        insights = graph.get("insights") or {}
        counts: dict[str, int] = {}
        for n in nodes:
            counts[str(n.get("type", "other"))] = counts.get(str(n.get("type", "other")), 0) + 1
        section_heading("Entity Graph Summary")
        summary_str = ", ".join(f"{k}: {v}" for k, v in sorted(counts.items())) or "No entities extracted"
        extra_bits = []
        if insights.get("corroborated_nodes"):
            extra_bits.append(f"Corroborated: {len(insights['corroborated_nodes'])}")
        noise_total = int((insights.get("suppressed_noise") or {}).get("total") or 0)
        if noise_total:
            extra_bits.append(f"Noise filtered: {noise_total}")
        extra_str = ("   |   " + "   |   ".join(extra_bits)) if extra_bits else ""
        for gl in _wrap_chars(f"Nodes: {len(nodes)}   |   Edges: {len(edges)}{extra_str}   |   Breakdown: {summary_str}", 98):
            ensure_space(14.0)
            draw_text(margin_x, y, gl, "F1", 8.8)
            y -= 14.0
        top_bridges = [b.get("label", "") for b in (insights.get("bridges") or [])[:5] if isinstance(b, dict) and b.get("label")]
        if top_bridges:
            for bl in _wrap_chars(f"Key Bridges: {', '.join(top_bridges)}", 98):
                ensure_space(13.0)
                draw_text(margin_x, y, bl, "F1", 8.3, (0.25, 0.30, 0.38))
                y -= 12.5

    # Findings table
    section_heading(f"Findings (AI Ranked - {len(findings)})" if has_ai_prob else f"Findings ({len(findings)})")
    if not findings:
        draw_text(margin_x, y, "No findings matched the selected report template filters.", "F1", 9.0, (0.45, 0.48, 0.54))
        y -= 16.0
    else:
        max_block_h = page_h - 108.0
        for idx, f in enumerate(findings, start=1):
            row_has_ai = bool(f.get("is_ai_probability") or f.get("probability_pct") is not None)
            pct = _safe_pct(f.get("probability_pct")) if row_has_ai else 0
            val_lines = _wrap_chars(str(f.get("value") or ""), 78)
            valid_src_urls = [
                su for su in (f.get("source_urls") or [])
                if isinstance(su, dict) and safe_http_url(str(su.get("url") or ""))
            ][:4]
            needed = 16.0 + len(val_lines) * 11.0 + (12.0 if template.get("include_source_links") and valid_src_urls else 0.0)
            if needed <= max_block_h:
                ensure_space(needed)
                if idx % 2 == 0:
                    draw_rect(margin_x, y - needed + 10.0, usable_w, needed - 2.0, 0.965, 0.97, 0.985)
            else:
                ensure_space(28.0)
            x_kind = margin_x + 44.0 if has_ai_prob else margin_x + 4.0
            if has_ai_prob:
                if row_has_ai:
                    p_color = (0.10, 0.50, 0.31) if pct >= 80 else (0.12, 0.37, 0.80) if pct >= 50 else (0.62, 0.42, 0.02) if pct >= 25 else (0.45, 0.48, 0.54)
                    draw_text(margin_x + 4.0, y, f"[{pct:3d}%]", "F2", 8.5, p_color)
                else:
                    draw_text(margin_x + 4.0, y, "[ -- ]", "F1", 8.0, (0.45, 0.48, 0.54))
            draw_text(x_kind, y, f"[{f.get('kind') or 'hit'}]", "F1", 8.0, (0.38, 0.42, 0.48))
            src_names = ", ".join(str(s) for s in (f.get("sources") or []) if s)[:34]
            if src_names:
                draw_text(page_w - margin_x - 160.0, y, src_names, "F1", 7.8, (0.42, 0.45, 0.52))
            y -= 11.0
            t_url = safe_http_url(f.get("target_url") or "")
            for li, vl in enumerate(val_lines):
                if needed > max_block_h:
                    ensure_space(12.0)
                if li == 0 and t_url:
                    draw_link(x_kind, y, vl, t_url, 8.2)
                else:
                    draw_text(x_kind, y, vl, "F1", 8.2, (0.12, 0.14, 0.20))
                y -= 10.5
            if template.get("include_source_links") and valid_src_urls:
                if needed > max_block_h:
                    ensure_space(12.0)
                sx = x_kind
                draw_text(sx, y, "Source:", "F1", 7.3, (0.45, 0.48, 0.55))
                sx += 32.0
                for su in valid_src_urls:
                    lbl = f"[{su.get('name') or 'source'}]"
                    draw_link(sx, y, lbl, str(su["url"]), 7.3, (0.46, 0.25, 0.65))
                    sx += len(lbl) * 4.2 + 8.0
                    if sx > page_w - margin_x - 60.0:
                        break
                y -= 10.5
            y -= 3.5

    # Notes
    if template.get("include_notes") and case_data.get("notes"):
        section_heading(f"Investigation Notes ({len(case_data['notes'])})")
        for n in case_data["notes"]:
            pin_prefix = "[PINNED] " if n.get("pinned") else ""
            header = f"{pin_prefix}{n.get('created_at', '')}"
            ensure_space(26.0)
            draw_text(margin_x, y, header, "F2", 8.0, (0.35, 0.40, 0.48))
            y -= 11.0
            for nl in _wrap_chars(n.get("text", ""), 96):
                ensure_space(12.0)
                draw_text(margin_x + 8.0, y, nl, "F1", 8.5)
                y -= 11.0
            y -= 5.0

    # Runs / Timeline
    if template.get("include_runs") or template.get("include_timeline"):
        section_heading("Timeline & Linked Activity")
        if not timeline:
            draw_text(margin_x, y, "No linked activity yet.", "F1", 8.5, (0.45, 0.48, 0.54))
            y -= 12.0
        else:
            for ev in timeline[:80]:
                ensure_space(14.0)
                line = f"{ev['at'][:19]}  [{ev['kind']}]  {ev['title']} - {ev['detail']}"
                for tl in _wrap_chars(line, 102):
                    ensure_space(12.0)
                    draw_text(margin_x, y, tl, "F1", 8.0, (0.20, 0.24, 0.30))
                    y -= 10.5
            if len(timeline) > 80:
                ensure_space(14.0)
                draw_text(
                    margin_x,
                    y,
                    f"... and {len(timeline) - 80} more timeline events (export HTML/Markdown/JSON for full history).",
                    "F1",
                    7.8,
                    (0.45, 0.48, 0.54),
                )
                y -= 12.0

    if cur_cmds:
        pages_cmds.append(cur_cmds)
        pages_annots.append(cur_annots)
    if not pages_cmds:
        pages_cmds.append([])
        pages_annots.append([])

    # Append footers before serializing embedded TTF objects so footer glyphs are included in /W and /ToUnicode.
    total_pages = len(pages_cmds)
    for pi, cmds in enumerate(pages_cmds, start=1):
        footer_text = f"OSINT Workbench  |  Page {pi} of {total_pages}"
        if font_sessions is not None:
            hex_footer = font_sessions["F1"].encode_hex(footer_text)
            cmds.append(f"BT 0.45 0.48 0.55 rg /F1 7.8 Tf {margin_x:.1f} 24.0 Td {hex_footer} Tj ET")
        else:
            cmds.append(
                f"BT 0.45 0.48 0.55 rg /F1 7.8 Tf {margin_x:.1f} 24.0 Td "
                f"({footer_text}) Tj ET"
            )

    # Assemble PDF 1.4 objects
    objs: list[bytes] = []

    def add_obj(body: bytes) -> int:
        objs.append(body)
        return len(objs)

    def add_embedded_ttf_font(sess: PDFTTFontSession) -> int:
        font = sess.font
        font_file_id = add_obj(
            f"<< /Length {len(font.compressed)} /Length1 {font.raw_length} /Filter /FlateDecode >>\nstream\n".encode("ascii")
            + font.compressed
            + b"\nendstream"
        )
        x0, y0, x1, y1 = font.bbox
        desc_id = add_obj(
            (
                f"<< /Type /FontDescriptor /FontName /{font.ps_name} /Flags 32 "
                f"/FontBBox [{x0} {y0} {x1} {y1}] /ItalicAngle {font.italic_angle:.1f} "
                f"/Ascent {font.ascent} /Descent {font.descent} /CapHeight {font.cap_height} "
                f"/StemV 80 /FontFile2 {font_file_id} 0 R >>"
            ).encode("ascii")
        )
        widths_pdf = sess.build_widths_pdf()
        cid_font_id = add_obj(
            (
                f"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /{font.ps_name} "
                f"/CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> "
                f"/FontDescriptor {desc_id} 0 R /CIDToGIDMap /Identity /DW 500 /W {widths_pdf} >>"
            ).encode("ascii")
        )
        cmap_bytes = sess.build_tounicode_cmap()
        tounicode_id = add_obj(
            f"<< /Length {len(cmap_bytes)} >>\nstream\n".encode("ascii")
            + cmap_bytes
            + b"\nendstream"
        )
        return add_obj(
            (
                f"<< /Type /Font /Subtype /Type0 /BaseFont /{font.ps_name} "
                f"/Encoding /Identity-H /DescendantFonts [{cid_font_id} 0 R] "
                f"/ToUnicode {tounicode_id} 0 R >>"
            ).encode("ascii")
        )

    catalog_id = add_obj(b"")  # placeholder
    pages_id = add_obj(b"")    # placeholder
    if font_sessions is not None:
        font_reg_id = add_embedded_ttf_font(font_sessions["F1"])
        font_bold_id = font_reg_id if font_sessions["F2"] is font_sessions["F1"] else add_embedded_ttf_font(font_sessions["F2"])
    else:
        font_reg_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        font_bold_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")

    page_ids: list[int] = []
    for cmds, annots in zip(pages_cmds, pages_annots, strict=True):
        stream_bytes = "\n".join(cmds).encode("latin-1", errors="replace")
        content_id = add_obj(
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream"
        )
        annot_ids: list[int] = []
        for a in annots:
            x1, y1, x2, y2 = a["rect"]
            uri = _pdf_uri_escape(str(a["url"]))
            annot_ids.append(
                add_obj(
                    f"<< /Type /Annot /Subtype /Link /Rect [{x1:.1f} {y1:.1f} {x2:.1f} {y2:.1f}] "
                    f"/Border [0 0 0] /A << /Type /Action /S /URI /URI ({uri}) >> >>".encode("ascii")
                )
            )
        annots_entry = f" /Annots [{' '.join(f'{aid} 0 R' for aid in annot_ids)}]" if annot_ids else ""
        pid = add_obj(
            f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 {page_w:.0f} {page_h:.0f}] "
            f"/Resources << /Font << /F1 {font_reg_id} 0 R /F2 {font_bold_id} 0 R >> >> "
            f"/Contents {content_id} 0 R{annots_entry} >>".encode("ascii")
        )
        page_ids.append(pid)

    kids_str = " ".join(f"{pid} 0 R" for pid in page_ids)
    objs[pages_id - 1] = f"<< /Type /Pages /Kids [{kids_str}] /Count {len(page_ids)} >>".encode("ascii")
    objs[catalog_id - 1] = f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode("ascii")

    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for idx, body in enumerate(objs, start=1):
        offsets.append(buf.tell())
        buf.write(f"{idx} 0 obj\n".encode("ascii"))
        buf.write(body)
        buf.write(b"\nendobj\n")
    xref_pos = buf.tell()
    buf.write(f"xref\n0 {len(objs) + 1}\n".encode("ascii"))
    buf.write(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.write(
        f"trailer\n<< /Size {len(objs) + 1} /Root {catalog_id} 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return buf.getvalue()


def _render_html(
    case_data: dict[str, Any],
    template: dict[str, Any],
    findings: list[dict[str, Any]],
    graph: dict[str, Any],
    timeline: list[dict[str, str]],
) -> bytes:
    esc = html.escape
    tags_html = "".join(f'<span class="tag">#{esc(str(t))}</span>' for t in (case_data.get("tags") or []))
    nodes = graph.get("nodes") or []
    edges = graph.get("edges") or []
    counts: dict[str, int] = {}
    for n in nodes:
        key = str(n.get("type", "other"))
        counts[key] = counts.get(key, 0) + 1

    has_ai_prob = any(bool(f.get("is_ai_probability") or f.get("probability_pct") is not None) for f in findings)
    rows_html = []
    for f in findings:
        row_has_ai = bool(f.get("is_ai_probability") or f.get("probability_pct") is not None)
        pct = _safe_pct(f.get("probability_pct")) if row_has_ai else 0
        tone = "high" if pct >= 80 else "mid" if pct >= 50 else "low" if pct >= 25 else "dim"
        t_url = safe_http_url(f.get("target_url") or "")
        val_txt = esc(str(f.get("value") or ""))
        if t_url:
            val_html = f'<a class="ext-link" href="{esc(t_url)}" target="_blank" rel="noopener noreferrer">{val_txt} &#8599;</a>'
        else:
            val_html = f'<span class="mono">{val_txt}</span>'
        if f.get("meta"):
            val_html += f'<div class="meta">{esc(str(f["meta"]))}</div>'
        if isinstance(f.get("links"), dict):
            map_links = []
            for label, key in (("OpenStreetMap", "openstreetmap"), ("Google Maps", "google_maps"), ("Bing Maps", "bing_maps")):
                u = safe_http_url(f["links"].get(key, ""))
                if u:
                    map_links.append(f'<a class="ext-link sm" href="{esc(u)}" target="_blank" rel="noopener noreferrer">{label} &#8599;</a>')
            if map_links:
                val_html += f'<div class="links-row">{"".join(map_links)}</div>'

        src_html = esc(", ".join(str(s) for s in (f.get("sources") or []) if s) or "—")
        if template.get("include_source_links") and f.get("source_urls"):
            src_links = "".join(
                f'<a class="src-link" href="{esc(safe_http_url(str(su.get("url") or "")))}" target="_blank" rel="noopener noreferrer">&lt;/&gt; {esc(str(su.get("name") or "source"))}</a>'
                for su in f["source_urls"]
                if isinstance(su, dict) and safe_http_url(str(su.get("url") or ""))
            )
            src_html += f'<div class="links-row">{src_links}</div>'
        prob_td = ""
        if has_ai_prob:
            if row_has_ai:
                prob_td = f'<td class="prob-cell"><span class="prob {tone}">{pct}%</span><div class="bar"><span class="{tone}" style="width:{pct}%"></span></div></td>'
            else:
                prob_td = '<td class="prob-cell"><span class="meta">—</span></td>'
        rows_html.append(
            f'<tr>{prob_td}'
            f'<td>{val_html}</td><td><span class="badge">{esc(str(f.get("kind") or "—"))}</span></td><td>{src_html}</td></tr>'
        )

    notes_html = ""
    if template.get("include_notes") and case_data.get("notes"):
        valid_notes = [n for n in case_data["notes"] if isinstance(n, dict)]
        if valid_notes:
            items = "".join(
                f'<div class="note{" pinned" if n.get("pinned") else ""}"><div class="meta">{"PINNED · " if n.get("pinned") else ""}{esc(str(n.get("created_at") or ""))}</div><div>{esc(str(n.get("text") or ""))}</div></div>'
                for n in valid_notes
            )
            notes_html = f'<section><h2>Notes ({len(valid_notes)})</h2>{items}</section>'

    graph_html = ""
    if template.get("include_graph_summary"):
        insights = graph.get("insights") or {}
        pills = "".join(f'<span class="badge">{esc(str(k))}: {v}</span>' for k, v in sorted(counts.items()))
        corr_cnt = len(insights.get("corroborated_nodes") or [])
        noise_total = int((insights.get("suppressed_noise") or {}).get("total") or 0)
        extra_pills = ""
        if corr_cnt:
            extra_pills += f'<span class="badge">Corroborated: {corr_cnt}</span>'
        if noise_total:
            extra_pills += f'<span class="badge">Noise filtered: {noise_total}</span>'
        top_bridges = [b.get("label", "") for b in (insights.get("bridges") or [])[:5] if isinstance(b, dict) and b.get("label")]
        bridge_html = f'<div class="meta" style="margin-top:6px;">Key Bridges: {esc(", ".join(top_bridges))}</div>' if top_bridges else ""
        graph_html = f'<section><h2>Entity Graph Summary</h2><div class="links-row"><span class="badge">{len(nodes)} nodes</span><span class="badge">{len(edges)} edges</span>{extra_pills}{pills}</div>{bridge_html}</section>'

    timeline_html = ""
    if (template.get("include_runs") or template.get("include_timeline")) and timeline:
        items = "".join(
            f'<tr><td class="mono">{esc(str(ev["at"])[:19])}</td><td><span class="badge">{esc(str(ev["kind"]))}</span></td><td><strong>{esc(str(ev["title"]))}</strong><div class="meta">{esc(str(ev["detail"]))}</div></td></tr>'
            for ev in timeline
        )
        timeline_html = f'<section><h2>Timeline &amp; Activity ({len(timeline)})</h2><table><thead><tr><th>Time (UTC)</th><th>Type</th><th>Details</th></tr></thead><tbody>{items}</tbody></table></section>'

    doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{esc(str(case_data.get("title") or "Case Report"))} · OSINT</title>
<style>
  :root {{ color-scheme: light; font-family: "Segoe UI", system-ui, -apple-system, sans-serif; }}
  body {{ margin: 0; background: #f4f6fa; color: #1f2330; line-height: 1.5; }}
  header {{ background: linear-gradient(125deg, #102a56 0%, #1c4c9c 55%, #367bf0 100%); color: #fff; padding: 28px 36px; }}
  header h1 {{ margin: 0 0 6px; font-size: 24px; font-weight: 600; }}
  header p {{ margin: 0; opacity: 0.88; font-size: 13px; }}
  main {{ max-width: 1120px; margin: 22px auto 48px; padding: 0 22px; }}
  section {{ background: #fff; border: 1px solid #dbe2ee; border-radius: 8px; padding: 18px 20px; margin-bottom: 16px; }}
  h2 {{ margin: 0 0 12px; font-size: 15px; color: #143162; border-bottom: 1px solid #e6ebf4; padding-bottom: 8px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ padding: 9px 10px; border-bottom: 1px solid #edf1f7; text-align: left; vertical-align: top; }}
  th {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: #5b6475; background: #f7f9fc; }}
  .mono {{ font-family: ui-monospace, Consolas, monospace; font-size: 12px; word-break: break-all; }}
  .meta {{ font-size: 11.5px; color: #646e82; margin-top: 2px; }}
  .tag {{ display: inline-block; padding: 2px 8px; border-radius: 4px; background: rgba(255,255,255,0.18); margin: 8px 6px 0 0; font-size: 12px; }}
  .badge {{ display: inline-block; padding: 2px 7px; border-radius: 4px; background: #eef2f8; border: 1px solid #d5dce8; font-size: 11.5px; }}
  .links-row {{ display: flex; flex-wrap: wrap; gap: 6px; margin-top: 5px; }}
  .ext-link {{ color: #0b57d0; background: #e8f1ff; border: 1px solid #9ec0f8; border-radius: 4px; padding: 2px 6px; text-decoration: none; font-weight: 600; word-break: break-all; }}
  .ext-link.sm {{ font-size: 11px; padding: 1px 5px; }}
  .ext-link:hover {{ background: #d4e5ff; }}
  .src-link {{ color: #6b21a8; background: #f3e8ff; border: 1px solid #d8b4fe; border-radius: 4px; padding: 1px 6px; text-decoration: none; font-size: 11px; font-family: ui-monospace, monospace; }}
  .prob-cell {{ width: 92px; white-space: nowrap; }}
  .prob {{ font-family: ui-monospace, monospace; font-weight: 700; font-size: 12px; }}
  .prob.high {{ color: #15803d; }} .prob.mid {{ color: #1d4ed8; }} .prob.low {{ color: #b45309; }} .prob.dim {{ color: #64748b; }}
  .bar {{ height: 5px; background: #e5eaf2; border-radius: 3px; margin-top: 4px; overflow: hidden; }}
  .bar span {{ display: block; height: 100%; }}
  .bar .high {{ background: #16a34a; }} .bar .mid {{ background: #2563eb; }} .bar .low {{ background: #d97706; }} .bar .dim {{ background: #94a3b8; }}
  .note {{ padding: 10px 12px; background: #f8fafd; border-left: 3px solid #367bf0; border-radius: 4px; margin-bottom: 8px; white-space: pre-wrap; }}
  .note.pinned {{ border-left-color: #d97706; background: #fffbeb; }}
  .print-btn {{ float: right; padding: 6px 12px; border: 1px solid rgba(255,255,255,0.45); background: rgba(255,255,255,0.12); color: #fff; border-radius: 5px; cursor: pointer; }}
  @media print {{ body {{ background: #fff; }} section {{ break-inside: avoid; box-shadow: none; }} .print-btn {{ display: none; }} }}
</style>
</head>
<body>
<header>
  <button class="print-btn" id="print-btn" type="button">Print / Save PDF</button>
  <h1>{esc(str(case_data.get("title") or "Untitled Case"))}</h1>
  <p>Target: <strong>{esc(str(case_data.get("target") or "—"))}</strong> ({esc(str(case_data.get("target_type") or "other"))}) · Status: {esc(str(case_data.get("status") or "active"))} · Template: {esc(str(template["name"]))} · Generated: {time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())}</p>
  <div>{tags_html}</div>
</header>
<main>
  {f'<section><h2>Summary</h2><p>{esc(str(case_data["description"]))}</p></section>' if case_data.get("description") else ""}
  {graph_html}
  <section>
    <h2>{"Findings — AI Ranked" if has_ai_prob else "Findings"} ({len(findings)} / {len(case_data.get("findings") or [])})</h2>
    <table>
      <thead><tr>{"<th>AI Prob</th>" if has_ai_prob else ""}<th>Finding</th><th>Type</th><th>Found By &amp; Source Code</th></tr></thead>
      <tbody>{"".join(rows_html) if rows_html else f'<tr><td colspan="{4 if has_ai_prob else 3}" class="meta">No findings matched this template filter.</td></tr>'}</tbody>
    </table>
  </section>
  {notes_html}
  {timeline_html}
</main>
<script>{HTML_REPORT_PRINT_SCRIPT}</script>
</body>
</html>"""
    return doc.encode("utf-8")


def _render_markdown(
    case_data: dict[str, Any],
    template: dict[str, Any],
    findings: list[dict[str, Any]],
    graph: dict[str, Any],
    timeline: list[dict[str, str]],
) -> bytes:
    title = str(case_data.get("title") or "Untitled Case").replace("\r", " ").replace("\n", " ")
    tags_md = ", ".join(_md_inline_code(f"#{t}") for t in (case_data.get("tags") or [])) or "none"
    lines = [
        f"# {title}",
        "",
        f"- **Case ID:** {_md_inline_code(case_data.get('id', ''))}",
        f"- **Target:** {_md_inline_code(case_data.get('target', ''))} ({str(case_data.get('target_type', 'other')).replace(chr(10), ' ').replace(chr(13), ' ')})",
        f"- **Status:** {str(case_data.get('status', 'active')).replace(chr(10), ' ').replace(chr(13), ' ')}",
        f"- **Tags:** {tags_md}",
        f"- **Report Template:** {str(template['name']).replace(chr(10), ' ').replace(chr(13), ' ')}"
        + (f" (min AI probability {template.get('min_confidence', 0)}%)" if int(template.get("min_confidence") or 0) > 0 else ""),
        f"- **Generated:** {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}",
        "",
    ]
    if case_data.get("description"):
        lines.extend(["## Summary", "", str(case_data["description"]), ""])

    if template.get("include_graph_summary"):
        nodes = graph.get("nodes") or []
        edges = graph.get("edges") or []
        insights = graph.get("insights") or {}
        counts: dict[str, int] = {}
        for n in nodes:
            k = str(n.get("type", "other"))
            counts[k] = counts.get(k, 0) + 1
        g_lines = [
            "## Entity Graph Summary",
            "",
            f"- **Nodes:** {len(nodes)} | **Edges:** {len(edges)}",
            f"- **Types:** {', '.join(f'{k}: {v}' for k, v in sorted(counts.items())) or 'none'}",
        ]
        corr_cnt = len(insights.get("corroborated_nodes") or [])
        noise_total = int((insights.get("suppressed_noise") or {}).get("total") or 0)
        if corr_cnt or noise_total:
            g_lines.append(f"- **Correlation:** Corroborated: {corr_cnt} | Noise filtered: {noise_total}")
        top_bridges = [b.get("label", "") for b in (insights.get("bridges") or [])[:5] if isinstance(b, dict) and b.get("label")]
        if top_bridges:
            g_lines.append(f"- **Key Bridges:** {', '.join(_md_inline_code(b) for b in top_bridges)}")
        g_lines.append("")
        lines.extend(g_lines)

    has_ai_prob = any(bool(f.get("is_ai_probability") or f.get("probability_pct") is not None) for f in findings)
    if has_ai_prob:
        lines.extend([
            f"## Findings ({len(findings)} / {len(case_data.get('findings') or [])})",
            "",
            "| AI Prob | Value | Type | Found By | Source Code |",
            "| ---: | --- | --- | --- | --- |",
        ])
    else:
        lines.extend([
            f"## Findings ({len(findings)} / {len(case_data.get('findings') or [])})",
            "",
            "| Value | Type | Found By | Source Code |",
            "| --- | --- | --- | --- |",
        ])
    for f in findings:
        row_has_ai = bool(f.get("is_ai_probability") or f.get("probability_pct") is not None)
        pct_cell = f"**{_safe_pct(f.get('probability_pct'))}%**" if row_has_ai else "—"
        t_url = safe_http_url(f.get("target_url") or "")
        if t_url:
            val_md = f"[{_md_escape_label(f.get('value') or '')}]({_md_escape_url(t_url)})"
        else:
            val_md = _md_inline_code(_md_escape_cell(f.get("value") or ""))
        kind = _md_escape_cell(f.get("kind") or "—")
        found_by = _md_escape_cell(", ".join(str(s) for s in (f.get("sources") or []) if s) or "—")
        if template.get("include_source_links") and f.get("source_urls"):
            src_md = " · ".join(
                f"[{_md_escape_label(su.get('name') or 'source')}]({_md_escape_url(safe_http_url(str(su.get('url') or '')))})"
                for su in f["source_urls"]
                if isinstance(su, dict) and safe_http_url(str(su.get("url") or ""))
            )
        else:
            src_md = "—"
        if has_ai_prob:
            lines.append(f"| {pct_cell} | {val_md} | {kind} | {found_by} | {src_md} |")
        else:
            lines.append(f"| {val_md} | {kind} | {found_by} | {src_md} |")
    lines.append("")

    if template.get("include_notes") and case_data.get("notes"):
        valid_notes = [n for n in case_data["notes"] if isinstance(n, dict)]
        if valid_notes:
            lines.extend([f"## Notes ({len(valid_notes)})", ""])
            for n in valid_notes:
                pin = " [PINNED]" if n.get("pinned") else ""
                lines.extend([f"### {str(n.get('created_at') or '').replace(chr(10), ' ').replace(chr(13), ' ')}{pin}", "", str(n.get("text") or ""), ""])

    if (template.get("include_runs") or template.get("include_timeline")) and timeline:
        lines.extend([f"## Timeline ({len(timeline)})", ""])
        for ev in timeline:
            ev_at = _md_inline_code(str(ev["at"])[:19])
            ev_kind = str(ev["kind"]).replace("\r", " ").replace("\n", " ")
            ev_title = str(ev["title"]).replace("\r", " ").replace("\n", " ")
            ev_detail = str(ev["detail"]).replace("\r", " ").replace("\n", " ")
            lines.append(f"- {ev_at} **{ev_kind}** — {ev_title}: {ev_detail}")
        lines.append("")

    return "\n".join(lines).encode("utf-8")


def export_case_report(
    case_data: dict[str, Any],
    graph: dict[str, Any],
    fmt: str,
    template: dict[str, Any],
) -> tuple[bytes, str, str]:
    """Generate case report in pdf, html, md, json, or csv using the specified template."""
    norm_fmt = str(fmt or "html").strip().lower()
    if norm_fmt == "markdown":
        norm_fmt = "md"
    findings = _apply_template_filters(case_data, template)
    timeline = _build_timeline(case_data)
    tid = template.get("id", "report")

    if norm_fmt == "json":
        payload = {
            "case": {
                "id": case_data.get("id"),
                "title": case_data.get("title"),
                "target": case_data.get("target"),
                "target_type": case_data.get("target_type"),
                "status": case_data.get("status"),
                "tags": case_data.get("tags") or [],
                "description": case_data.get("description") or "",
                "created_at": case_data.get("created_at"),
                "updated_at": case_data.get("updated_at"),
            },
            "template": template,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "findings_total": len(case_data.get("findings") or []),
            "findings_included": len(findings),
            "findings": findings,
            "notes": case_data.get("notes") or [] if template.get("include_notes") else [],
            "graph": graph if template.get("include_graph_summary") else None,
            "timeline": timeline if (template.get("include_runs") or template.get("include_timeline")) else [],
        }
        return json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8", _safe_filename(case_data, tid, "json")

    if norm_fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["ai_probability_pct", "sources_count", "value", "type", "meta", "found_by", "target_url", "source_code_urls", "origin"])
        for f in findings:
            src_urls = "; ".join(
                str(su.get("url") or "")
                for su in (f.get("source_urls") or [])
                if isinstance(su, dict) and safe_http_url(str(su.get("url") or ""))
            )
            srcs = [str(s) for s in (f.get("sources") or []) if s]
            ai_pct = f.get("probability_pct", "") if (f.get("is_ai_probability") or f.get("probability_pct") is not None) else ""
            writer.writerow(csv_safe_row([
                ai_pct,
                len(srcs),
                f.get("value", ""),
                f.get("kind", ""),
                f.get("meta", ""),
                "; ".join(srcs),
                safe_http_url(f.get("target_url") or ""),
                src_urls,
                f"{f.get('origin_type', '')}:{f.get('origin_id', '')}",
            ]))
        return buf.getvalue().encode("utf-8-sig"), "text/csv; charset=utf-8", _safe_filename(case_data, tid, "csv")

    if norm_fmt == "md":
        return _render_markdown(case_data, template, findings, graph, timeline), "text/markdown; charset=utf-8", _safe_filename(case_data, tid, "md")

    if norm_fmt == "pdf":
        return _render_pdf(case_data, template, findings, graph, timeline), "application/pdf", _safe_filename(case_data, tid, "pdf")

    return _render_html(case_data, template, findings, graph, timeline), "text/html; charset=utf-8", _safe_filename(case_data, tid, "html")
