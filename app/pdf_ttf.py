"""Pure-stdlib TrueType (TTF) parser and PDF 1.4 CIDFontType2 embedding helpers.

Enables direct Unicode/Cyrillic text rendering inside generated PDF reports using
system-installed TrueType fonts with ``/Encoding /Identity-H``, ``/FontFile2``
(FlateDecode), and ``/ToUnicode`` CMaps.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import struct
import threading
import zlib

from .platform_utils import termux_prefix

# Standard Russian Cyrillic codepoints (А-Я, а-я, Ё, ё) plus ASCII 'A' sanity check.
_REQUIRED_CYRILLIC_CPS: tuple[int, ...] = (
    0x0041,  # A
    0x0401,  # Ё
    0x0451,  # ё
    *range(0x0410, 0x0450),  # А-Я, а-я
)

_WINDOWS_FONT_PAIRS: tuple[tuple[str, str], ...] = (
    ("arial.ttf", "arialbd.ttf"),
    ("segoeui.ttf", "segoeuib.ttf"),
    ("tahoma.ttf", "tahomabd.ttf"),
    ("calibri.ttf", "calibrib.ttf"),
    ("verdana.ttf", "verdanab.ttf"),
)

_POSIX_FONT_PAIRS: tuple[tuple[str, str], ...] = (
    ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
    ("/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf", "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf"),
    ("/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf", "/usr/share/fonts/truetype/liberation2/LiberationSans-Bold.ttf"),
    ("/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf", "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf"),
    ("/usr/share/fonts/truetype/freefont/FreeSans.ttf", "/usr/share/fonts/truetype/freefont/FreeSansBold.ttf"),
    ("/usr/share/fonts/TTF/DejaVuSans.ttf", "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf"),
    ("/System/Library/Fonts/Supplemental/Arial.ttf", "/System/Library/Fonts/Supplemental/Arial Bold.ttf"),
    ("/Library/Fonts/Arial.ttf", "/Library/Fonts/Arial Bold.ttf"),
    ("/Library/Fonts/DejaVuSans.ttf", "/Library/Fonts/DejaVuSans-Bold.ttf"),
)

_ANDROID_FONT_PAIRS: tuple[tuple[str, str], ...] = (
    ("/system/fonts/Roboto-Regular.ttf", "/system/fonts/Roboto-Bold.ttf"),
    ("/system/fonts/RobotoStatic-Regular.ttf", "/system/fonts/RobotoStatic-Bold.ttf"),
    ("/system/fonts/NotoSans-Regular.ttf", "/system/fonts/NotoSans-Bold.ttf"),
    ("/system/fonts/DroidSans.ttf", "/system/fonts/DroidSans-Bold.ttf"),
)


def _posix_font_candidates() -> list[tuple[str, str]]:
    """Return ordered POSIX, Termux, and Android TrueType font pair candidates."""
    pairs: list[tuple[str, str]] = []
    prefix = termux_prefix()
    if prefix is not None:
        base = prefix / "share" / "fonts"
        pairs.extend([
            (str(base / "TTF" / "DejaVuSans.ttf"), str(base / "TTF" / "DejaVuSans-Bold.ttf")),
            (str(base / "truetype" / "dejavu" / "DejaVuSans.ttf"), str(base / "truetype" / "dejavu" / "DejaVuSans-Bold.ttf")),
            (str(base / "TTF" / "LiberationSans-Regular.ttf"), str(base / "TTF" / "LiberationSans-Bold.ttf")),
            (str(base / "noto" / "NotoSans-Regular.ttf"), str(base / "noto" / "NotoSans-Bold.ttf")),
        ])
    pairs.extend(_POSIX_FONT_PAIRS)
    pairs.extend(_ANDROID_FONT_PAIRS)
    return pairs
_FONT_CACHE_LOCK = threading.Lock()
_FONT_PAIR_CACHE: tuple[tuple[TTFontData, TTFontData] | None, bool] = (None, False)
_FONT_DATA_CACHE: dict[Path, TTFontData] = {}


def _sanitize_ps_name(raw: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9_\-]", "", raw or "")
    return clean[:64] or "EmbeddedSans"


def _parse_ttf_tables(data: bytes) -> dict[bytes, tuple[int, int]]:
    if len(data) < 12:
        raise ValueError("Font file too small.")
    sfnt, num_tables = struct.unpack_from(">IH", data, 0)
    if sfnt not in (0x00010000, 0x74727565):
        raise ValueError(f"Unsupported sfnt font format: 0x{sfnt:08x}")
    if len(data) < 12 + num_tables * 16:
        raise ValueError("Truncated TTF table directory.")
    tables: dict[bytes, tuple[int, int]] = {}
    for i in range(num_tables):
        tag, _csum, off, length = struct.unpack_from(">4sIII", data, 12 + i * 16)
        if off + length > len(data):
            raise ValueError(f"Truncated TTF table {tag!r}.")
        tables[tag] = (off, length)
    return tables


def _parse_ps_name(data: bytes, tables: dict[bytes, tuple[int, int]]) -> str:
    entry = tables.get(b"name")
    if not entry:
        return "EmbeddedSans"
    off, length = entry
    if length < 6:
        return "EmbeddedSans"
    _fmt, count, str_off = struct.unpack_from(">HHH", data, off)
    storage = off + str_off
    best_win = ""
    best_mac = ""
    for i in range(count):
        rec_pos = off + 6 + i * 12
        if rec_pos + 12 > off + length:
            break
        pid, eid, _lid, nid, slen, soff = struct.unpack_from(">HHHHHH", data, rec_pos)
        if nid != 6:
            continue
        start = storage + soff
        end = start + slen
        if end > off + length:
            continue
        raw = data[start:end]
        if pid in (0, 3) and eid in (0, 1, 3, 4, 10):
            best_win = raw.decode("utf-16-be", errors="ignore").strip()
        elif pid == 1 and eid == 0:
            best_mac = raw.decode("latin-1", errors="ignore").strip()
    return _sanitize_ps_name(best_win or best_mac or "EmbeddedSans")


def _parse_cmap(data: bytes, tables: dict[bytes, tuple[int, int]], num_glyphs: int) -> dict[int, int]:
    off, length = tables[b"cmap"]
    if length < 4:
        raise ValueError("Truncated cmap table.")
    _ver, num_sub = struct.unpack_from(">HH", data, off)
    subtables: list[tuple[int, int, int]] = []
    for i in range(num_sub):
        pos = off + 4 + i * 8
        if pos + 8 > off + length:
            break
        pid, eid, rel = struct.unpack_from(">HHI", data, pos)
        if off + rel + 2 <= off + length:
            subtables.append((pid, eid, off + rel))

    cmap: dict[int, int] = {}
    # Prefer BMP Format 4 first, then supplement with Format 12 if present.
    fmt4_candidates = [s for s in subtables if (s[0], s[1]) in ((3, 1), (0, 3), (0, 0))]
    fmt12_candidates = [s for s in subtables if (s[0], s[1]) in ((3, 10), (0, 4))]

    for _pid, _eid, sub in fmt4_candidates:
        if sub + 14 > len(data):
            continue
        fmt, sub_len = struct.unpack_from(">HH", data, sub)
        if fmt != 4 or sub + sub_len > len(data):
            continue
        seg_x2 = struct.unpack_from(">H", data, sub + 6)[0]
        seg = seg_x2 // 2
        end_pos = sub + 14
        start_pos = end_pos + seg_x2 + 2
        delta_pos = start_pos + seg_x2
        range_pos = delta_pos + seg_x2
        if range_pos + seg_x2 > sub + sub_len:
            continue
        end_codes = struct.unpack_from(f">{seg}H", data, end_pos)
        start_codes = struct.unpack_from(f">{seg}H", data, start_pos)
        id_deltas = struct.unpack_from(f">{seg}h", data, delta_pos)
        id_offsets = struct.unpack_from(f">{seg}H", data, range_pos)
        for i in range(seg):
            start_c, end_c = start_codes[i], end_codes[i]
            if start_c == 0xFFFF or start_c > end_c:
                continue
            delta = id_deltas[i]
            rof = id_offsets[i]
            for cp in range(start_c, end_c + 1):
                if rof == 0:
                    gid = (cp + delta) & 0xFFFF
                else:
                    gpos = range_pos + 2 * i + rof + 2 * (cp - start_c)
                    if gpos + 2 > sub + sub_len:
                        continue
                    gid = struct.unpack_from(">H", data, gpos)[0]
                    if gid != 0:
                        gid = (gid + delta) & 0xFFFF
                if 0 < gid < num_glyphs:
                    cmap[cp] = gid
        if cmap:
            break

    for _pid, _eid, sub in fmt12_candidates:
        if sub + 16 > len(data):
            continue
        fmt = struct.unpack_from(">H", data, sub)[0]
        if fmt != 12:
            continue
        sub_len, _lang, num_groups = struct.unpack_from(">III", data, sub + 4)
        if sub + sub_len > len(data):
            continue
        for i in range(num_groups):
            gpos = sub + 16 + i * 12
            if gpos + 12 > sub + sub_len:
                break
            start_c, end_c, start_gid = struct.unpack_from(">III", data, gpos)
            if end_c < start_c or (end_c - start_c) > 131_072:
                continue
            for offset in range(end_c - start_c + 1):
                gid = start_gid + offset
                if 0 < gid < num_glyphs:
                    cmap.setdefault(start_c + offset, gid)
        break

    return cmap


class TTFontData:
    """Parsed metrics, glyph map, and Flate-compressed payload for one TrueType font."""

    def __init__(self, path: Path) -> None:
        raw = path.read_bytes()
        tables = _parse_ttf_tables(raw)
        for required in (b"head", b"hhea", b"maxp", b"hmtx", b"cmap", b"glyf", b"loca"):
            if required not in tables:
                raise ValueError(f"Font {path.name} missing required TrueType table {required!r}.")

        head_off, head_len = tables[b"head"]
        if head_len < 44:
            raise ValueError("Truncated head table.")
        units_per_em = struct.unpack_from(">H", raw, head_off + 18)[0]
        if units_per_em <= 0:
            raise ValueError("Invalid unitsPerEm.")
        bbox_raw = struct.unpack_from(">hhhh", raw, head_off + 36)

        hhea_off, hhea_len = tables[b"hhea"]
        if hhea_len < 36:
            raise ValueError("Truncated hhea table.")
        ascent_raw, descent_raw = struct.unpack_from(">hh", raw, hhea_off + 4)
        num_hmetrics = struct.unpack_from(">H", raw, hhea_off + 34)[0]

        maxp_off, maxp_len = tables[b"maxp"]
        if maxp_len < 6:
            raise ValueError("Truncated maxp table.")
        num_glyphs = struct.unpack_from(">H", raw, maxp_off + 4)[0]

        scale = 1000.0 / float(units_per_em)
        self.path = path
        self.raw_length = len(raw)
        self.compressed = zlib.compress(raw, level=6)
        self.ps_name = _parse_ps_name(raw, tables)
        self.units_per_em = units_per_em
        self.num_glyphs = num_glyphs
        self.bbox = tuple(int(round(v * scale)) for v in bbox_raw)
        self.ascent = int(round(ascent_raw * scale))
        self.descent = int(round(descent_raw * scale))
        self.cap_height = int(round(self.ascent * 0.72))
        self.italic_angle = 0.0

        os2 = tables.get(b"OS/2")
        if os2 and os2[1] >= 90:
            os2_ver = struct.unpack_from(">H", raw, os2[0])[0]
            if os2_ver >= 2:
                cap_raw = struct.unpack_from(">h", raw, os2[0] + 88)[0]
                if cap_raw > 0:
                    self.cap_height = int(round(cap_raw * scale))

        post = tables.get(b"post")
        if post and post[1] >= 8:
            it_raw = struct.unpack_from(">i", raw, post[0] + 4)[0]
            self.italic_angle = it_raw / 65536.0

        hmtx_off, hmtx_len = tables[b"hmtx"]
        widths: list[int] = []
        last_w = 500
        for i in range(num_hmetrics):
            pos = hmtx_off + i * 4
            if pos + 2 > hmtx_off + hmtx_len:
                break
            adv = struct.unpack_from(">H", raw, pos)[0]
            last_w = int(round(adv * scale))
            widths.append(last_w)
        if len(widths) < num_glyphs:
            widths.extend([last_w] * (num_glyphs - len(widths)))
        self._widths = widths
        self._cmap = _parse_cmap(raw, tables, num_glyphs)
        self._fallback_gid = self._cmap.get(ord("?"), 0)

    def supports_cyrillic(self) -> bool:
        return all(self._cmap.get(cp, 0) > 0 for cp in _REQUIRED_CYRILLIC_CPS)

    def glyph_id(self, codepoint: int) -> int:
        return self._cmap.get(codepoint, 0)

    def glyph_width(self, gid: int) -> int:
        if 0 <= gid < len(self._widths):
            return self._widths[gid]
        return self._widths[0] if self._widths else 500

    def measure_text(self, text: str, size: float) -> float:
        total = 0
        for ch in str(text or ""):
            norm = " " if ch in ("\n", "\r", "\t") else ch
            gid = self.glyph_id(ord(norm))
            if gid == 0:
                gid = self._fallback_gid
            total += self.glyph_width(gid)
        return (total / 1000.0) * size


class PDFTTFontSession:
    """Tracks glyphs used by one font inside a single PDF document."""

    def __init__(self, font: TTFontData) -> None:
        self.font = font
        self.used_gids: dict[int, int] = {}

    def encode_hex(self, text: str) -> str:
        parts: list[str] = []
        for ch in str(text or ""):
            norm = " " if ch in ("\n", "\r", "\t") else ch
            cp = ord(norm)
            gid = self.font.glyph_id(cp)
            if gid == 0 and self.font._fallback_gid > 0:
                gid = self.font._fallback_gid
                cp = ord("?")
            if gid > 0:
                self.used_gids.setdefault(gid, cp)
            parts.append(f"{gid:04X}")
        return "<" + "".join(parts) + ">"

    def measure_text(self, text: str, size: float) -> float:
        return self.font.measure_text(text, size)

    def build_widths_pdf(self) -> str:
        gids = sorted({0, *self.used_gids.keys()})
        groups: list[str] = []
        i = 0
        n = len(gids)
        while i < n:
            start = gids[i]
            ws = [str(self.font.glyph_width(start))]
            j = i + 1
            while j < n and gids[j] == gids[j - 1] + 1:
                ws.append(str(self.font.glyph_width(gids[j])))
                j += 1
            groups.append(f"{start} [{' '.join(ws)}]")
            i = j
        return "[ " + " ".join(groups) + " ]"

    def build_tounicode_cmap(self) -> bytes:
        entries = sorted((gid, cp) for gid, cp in self.used_gids.items() if gid > 0)
        lines = [
            "/CIDInit /ProcSet findresource begin",
            "12 dict begin",
            "begincmap",
            "/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def",
            "/CMapName /Adobe-Identity-UCS def",
            "/CMapType 2 def",
            "1 begincodespacerange",
            "<0000> <FFFF>",
            "endcodespacerange",
        ]
        for start in range(0, len(entries), 100):
            chunk = entries[start : start + 100]
            lines.append(f"{len(chunk)} beginbfchar")
            for gid, cp in chunk:
                uni_hex = chr(cp).encode("utf-16-be").hex().upper()
                lines.append(f"<{gid:04X}> <{uni_hex}>")
            lines.append("endbfchar")
        lines.extend([
            "endcmap",
            "CMapName currentdict /CMap defineresource pop",
            "end",
            "end",
        ])
        return "\n".join(lines).encode("ascii")


def _load_font_cached(path: Path) -> TTFontData | None:
    resolved = path.resolve()
    with _FONT_CACHE_LOCK:
        cached = _FONT_DATA_CACHE.get(resolved)
        if cached is not None:
            return cached
    try:
        parsed = TTFontData(resolved)
    except (OSError, ValueError, struct.error):
        return None
    if not parsed.supports_cyrillic():
        return None
    with _FONT_CACHE_LOCK:
        _FONT_DATA_CACHE[resolved] = parsed
    return parsed


def find_cyrillic_ttf_pair() -> tuple[Path, Path] | None:
    """Locate a regular/bold system TrueType font pair with Cyrillic glyph coverage."""
    env_reg = os.environ.get("OSINT_PDF_FONT", "").strip()
    env_bold = os.environ.get("OSINT_PDF_FONT_BOLD", "").strip()
    if env_reg:
        reg_p = Path(env_reg)
        if reg_p.is_file():
            bold_p = Path(env_bold) if env_bold and Path(env_bold).is_file() else reg_p
            return reg_p, bold_p

    if os.name == "nt":
        win_fonts = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
        for reg_name, bold_name in _WINDOWS_FONT_PAIRS:
            reg_p = win_fonts / reg_name
            if reg_p.is_file():
                bold_p = win_fonts / bold_name
                return reg_p, (bold_p if bold_p.is_file() else reg_p)

    for reg_str, bold_str in _posix_font_candidates():
        reg_p = Path(reg_str)
        if reg_p.is_file():
            bold_p = Path(bold_str)
            return reg_p, (bold_p if bold_p.is_file() else reg_p)
    return None


def load_cyrillic_pdf_fonts() -> tuple[TTFontData, TTFontData] | None:
    """Load and cache a Cyrillic-capable (regular, bold) TrueType font pair."""
    global _FONT_PAIR_CACHE
    env_override = os.environ.get("OSINT_PDF_FONT", "").strip()
    if not env_override:
        with _FONT_CACHE_LOCK:
            if _FONT_PAIR_CACHE[1]:
                return _FONT_PAIR_CACHE[0]

    candidates: list[tuple[Path, Path]] = []
    primary = find_cyrillic_ttf_pair()
    if primary:
        candidates.append(primary)
    if os.name == "nt":
        win_fonts = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
        for reg_name, bold_name in _WINDOWS_FONT_PAIRS:
            reg_p = win_fonts / reg_name
            bold_p = win_fonts / bold_name
            if reg_p.is_file():
                candidates.append((reg_p, bold_p if bold_p.is_file() else reg_p))
    for reg_str, bold_str in _posix_font_candidates():
        reg_p = Path(reg_str)
        if reg_p.is_file():
            bold_p = Path(bold_str)
            candidates.append((reg_p, bold_p if bold_p.is_file() else reg_p))

    pair: tuple[TTFontData, TTFontData] | None = None
    for reg_p, bold_p in candidates:
        reg_font = _load_font_cached(reg_p)
        if reg_font is None:
            continue
        bold_font = _load_font_cached(bold_p) if bold_p.resolve() != reg_p.resolve() else reg_font
        if bold_font is None:
            bold_font = reg_font
        pair = (reg_font, bold_font)
        break

    if not env_override:
        with _FONT_CACHE_LOCK:
            _FONT_PAIR_CACHE = (pair, True)
    return pair


def _parse_tounicode_stream(cmap_text: str) -> dict[int, str]:
    mapping: dict[int, str] = {}
    for block in re.findall(r"beginbfchar(.*?)endbfchar", cmap_text, re.S):
        for gid_hex, uni_hex in re.findall(r"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>", block):
            try:
                gid = int(gid_hex, 16)
                ch = bytes.fromhex(uni_hex).decode("utf-16-be")
                mapping[gid] = ch
            except ValueError:
                continue
    return mapping


def _unescape_pdf_literal(raw: bytes) -> str:
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        b = raw[i]
        if b == 0x5C and i + 1 < n:  # backslash
            nxt = raw[i + 1]
            if nxt in (0x28, 0x29, 0x5C):
                out.append(nxt)
                i += 2
                continue
        out.append(b)
        i += 1
    return out.decode("latin-1", errors="replace")


def extract_pdf_text(pdf_bytes: bytes) -> str:
    """Extract rendered text from PDF content streams using embedded ToUnicode CMaps."""
    objs: dict[int, bytes] = {}
    for m in re.finditer(rb"(\d+)\s+0\s+obj\s*(.*?)\s*endobj", pdf_bytes, re.S):
        objs[int(m.group(1))] = m.group(2)

    def read_stream(obj_body: bytes) -> bytes | None:
        sm = re.search(rb"stream\r?\n(.*?)\r?\nendstream", obj_body, re.S)
        if not sm:
            return None
        raw = sm.group(1)
        if b"/FlateDecode" in obj_body[: sm.start()]:
            try:
                return zlib.decompress(raw)
            except zlib.error:
                return None
        return raw

    # Map ToUnicode object IDs to decoded GID -> char tables.
    cmap_by_id: dict[int, dict[int, str]] = {}
    for oid, body in objs.items():
        if b"begincodespacerange" in body or (b"/FlateDecode" in body and b"ToUnicode" not in body):
            stream = read_stream(body)
            if stream and b"beginbfchar" in stream:
                cmap_by_id[oid] = _parse_tounicode_stream(stream.decode("ascii", errors="ignore"))

    # Map Type0 font object IDs to their ToUnicode table.
    font_cmap_by_id: dict[int, dict[int, str]] = {}
    for oid, body in objs.items():
        tm = re.search(rb"/ToUnicode\s+(\d+)\s+0\s+R", body)
        if tm:
            cid = int(tm.group(1))
            if cid in cmap_by_id:
                font_cmap_by_id[oid] = cmap_by_id[cid]

    # Walk Page objects and decode their content streams.
    pieces: list[str] = []
    for body in objs.values():
        if not re.search(rb"/Type\s*/Page\b", body):
            continue
        cm = re.search(rb"/Contents\s+(\d+)\s+0\s+R", body)
        if not cm:
            continue
        content_body = objs.get(int(cm.group(1)))
        if not content_body:
            continue
        stream = read_stream(content_body)
        if not stream:
            continue
        font_map_for_page: dict[str, dict[int, str]] = {}
        for ftag, fid_b in re.findall(rb"/(F\d+)\s+(\d+)\s+0\s+R", body):
            fid = int(fid_b)
            if fid in font_cmap_by_id:
                font_map_for_page[ftag.decode("ascii")] = font_cmap_by_id[fid]

        active_cmap: dict[int, str] | None = None
        for m in re.finditer(
            rb"/(F\d+)\s+[\d.]+\s+Tf|<([0-9A-Fa-f]+)>\s*Tj|\(((?:\\.|[^\\)])*)\)\s*Tj",
            stream,
        ):
            if m.group(1) is not None:
                active_cmap = font_map_for_page.get(m.group(1).decode("ascii"))
            elif m.group(2) is not None:
                hex_s = m.group(2).decode("ascii")
                if active_cmap:
                    chars = [
                        active_cmap.get(int(hex_s[i : i + 4], 16), "?")
                        for i in range(0, len(hex_s) - (len(hex_s) % 4), 4)
                    ]
                    pieces.append("".join(chars))
            elif m.group(3) is not None:
                pieces.append(_unescape_pdf_literal(m.group(3)))

    return "\n".join(pieces)
