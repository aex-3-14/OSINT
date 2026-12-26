"""Strictly offline RapidOCR sign-text extraction and local language/region hint heuristics.

Zero network requests, zero throttling, zero cache.
"""

from __future__ import annotations

import json
import logging
import re
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from .platform_utils import IS_WINDOWS, build_sanitized_env, popen_kwargs, run_hidden_kwargs, terminate_process_tree

logger = logging.getLogger(__name__)
RAPIDOCR_PACKAGE = "rapidocr-onnxruntime==1.2.3"
RAPIDOCR_SOURCE_URL = "https://github.com/RapidAI/RapidOCR"

STREET_CLUES: list[tuple[str, str, str, float]] = [
    (r"\b(?:straße|strasse|str\.)\b", "German", "Germany / Austria / Switzerland", 0.88),
    (r"\b(?:platz|gasse|allee|ausfahrt|einfahrt|bahnhof|apotheke|bäckerei|metzgerei)\b", "German", "Germany / Austria / Switzerland", 0.82),
    (r"\b(?:rue|avenue|boulevard|boul\.|mairie|boulangerie|pharmacie|sortie)\b", "French", "France / Belgium / Canada / Switzerland", 0.82),
    (r"\b(?:calle|carretera|farmacia|ayuntamiento|plaza mayor|salida|entrada)\b", "Spanish", "Spain / Latin America", 0.82),
    (r"\b(?:via|corso|piazza|farmacia|uscita|comune)\b", "Italian", "Italy", 0.80),
    (r"\b(?:straat|laan|plein|weg|gracht|apotheek|bakkerij)\b", "Dutch", "Netherlands / Belgium", 0.82),
    (r"\b(?:ul\.|ulica|aleja|sklep|apteka|dworzec|plac)\b", "Polish", "Poland", 0.80),
    (r"\b(?:cad\.|caddesi|sok\.|sokak|mah\.|eczane|fırın|belediye)\b", "Turkish", "Turkey", 0.85),
    (r"\b(?:ул\.|улица|просп\.|пр-т|переулок|аптека|магазин|вокзал|поликлиника|стоматология|дом)\b", "Russian", "Russia / Belarus / CIS", 0.86),
    (r"\b(?:вул\.|проспект|аптека|крамниця|міськрада)\b", "Ukrainian", "Ukraine", 0.86),
    (r"\b(?:ko['’]?chasi|tumani|shahri|viloyati|dorixona|savdo|bekat)\b", "Uzbek", "Uzbekistan", 0.90),
    (r"\b(?:көшесі|даңғылы|ауданы|қаласы|дәріхана)\b", "Kazakh", "Kazakhstan", 0.90),
    (r"\b(?:street|avenue|road|blvd|pharmacy|bakery|parking|exit|high st)\b", "English", "US / UK / Canada / Australia", 0.55),
    (r"(?:通り|丁目|東京都|大阪府|京都府|駅前|薬局|入口|出口)", "Japanese", "Japan", 0.94),
    (r"(?:대로|로|길|동|구|시|약국|출구|입구)", "Korean", "South Korea", 0.94),
]

COUNTRY_TLDS = {
    ".de": "Germany", ".at": "Austria", ".ch": "Switzerland", ".fr": "France",
    ".es": "Spain", ".it": "Italy", ".nl": "Netherlands", ".be": "Belgium",
    ".pl": "Poland", ".cz": "Czechia", ".ru": "Russia", ".ua": "Ukraine",
    ".kz": "Kazakhstan", ".uz": "Uzbekistan", ".by": "Belarus", ".tr": "Turkey",
    ".uk": "United Kingdom", ".co.uk": "United Kingdom", ".ca": "Canada",
    ".au": "Australia", ".jp": "Japan", ".kr": "South Korea", ".cn": "China",
    ".br": "Brazil", ".mx": "Mexico", ".in": "India", ".se": "Sweden",
    ".no": "Norway", ".fi": "Finland", ".dk": "Denmark", ".pt": "Portugal",
}

PHONE_PREFIX_MAP = {
    "49": "Germany", "43": "Austria", "41": "Switzerland", "33": "France",
    "34": "Spain", "39": "Italy", "31": "Netherlands", "32": "Belgium",
    "48": "Poland", "420": "Czechia", "7": "Russia / Kazakhstan", "380": "Ukraine",
    "998": "Uzbekistan", "996": "Kyrgyzstan", "992": "Tajikistan", "994": "Azerbaijan",
    "995": "Georgia", "374": "Armenia", "375": "Belarus", "90": "Turkey",
    "44": "United Kingdom", "81": "Japan", "82": "South Korea", "86": "China",
    "91": "India", "55": "Brazil", "52": "Mexico", "61": "Australia",
}

CURRENCY_HINTS = {
    "€": "Eurozone (EU)", "£": "United Kingdom", "¥": "Japan / China", "₩": "South Korea",
    "₽": "Russia", "₴": "Ukraine", "₸": "Kazakhstan", "₺": "Turkey", "₹": "India",
    "CHF": "Switzerland", "PLN": "Poland", "CZK": "Czechia", "UZS": "Uzbekistan",
    "EUR": "Eurozone (EU)", "GBP": "United Kingdom",
}

KNOWN_CITIES = [
    ("cochem", "Germany"), ("beilstein", "Germany"), ("berlin", "Germany"), ("munich", "Germany"), ("münchen", "Germany"),
    ("hamburg", "Germany"), ("frankfurt", "Germany"), ("köln", "Germany"), ("cologne", "Germany"), ("düsseldorf", "Germany"),
    ("vienna", "Austria"), ("wien", "Austria"), ("zurich", "Switzerland"), ("zürich", "Switzerland"), ("geneva", "Switzerland"),
    ("paris", "France"), ("lyon", "France"), ("marseille", "France"), ("nice", "France"), ("brussels", "Belgium"),
    ("amsterdam", "Netherlands"), ("rotterdam", "Netherlands"), ("london", "United Kingdom"), ("manchester", "United Kingdom"),
    ("edinburgh", "United Kingdom"), ("dublin", "Ireland"), ("madrid", "Spain"), ("barcelona", "Spain"), ("seville", "Spain"),
    ("rome", "Italy"), ("roma", "Italy"), ("milan", "Italy"), ("milano", "Italy"), ("venice", "Italy"), ("florence", "Italy"),
    ("lisbon", "Portugal"), ("prague", "Czechia"), ("praha", "Czechia"), ("warsaw", "Poland"), ("krakow", "Poland"),
    ("budapest", "Hungary"), ("istanbul", "Turkey"), ("ankara", "Turkey"), ("antalya", "Turkey"), ("athens", "Greece"),
    ("moscow", "Russia"), ("москва", "Russia"), ("saint petersburg", "Russia"), ("санкт-петербург", "Russia"),
    ("казань", "Russia"), ("новосибирск", "Russia"), ("екатеринбург", "Russia"), ("сочи", "Russia"),
    ("kyiv", "Ukraine"), ("київ", "Ukraine"), ("lviv", "Ukraine"), ("minsk", "Belarus"), ("мінск", "Belarus"),
    ("tashkent", "Uzbekistan"), ("тошкент", "Uzbekistan"), ("ташкент", "Uzbekistan"), ("samarkand", "Uzbekistan"),
    ("самарканд", "Uzbekistan"), ("bukhara", "Uzbekistan"), ("almaty", "Kazakhstan"), ("алматы", "Kazakhstan"),
    ("astana", "Kazakhstan"), ("астана", "Kazakhstan"), ("bishkek", "Kyrgyzstan"), ("tbilisi", "Georgia"), ("baku", "Azerbaijan"),
    ("dubai", "UAE"), ("tokyo", "Japan"), ("osaka", "Japan"), ("kyoto", "Japan"), ("seoul", "South Korea"),
    ("busan", "South Korea"), ("beijing", "China"), ("shanghai", "China"), ("hong kong", "Hong Kong"),
    ("singapore", "Singapore"), ("bangkok", "Thailand"), ("new york", "United States"), ("los angeles", "United States"),
    ("chicago", "United States"), ("san francisco", "United States"), ("miami", "United States"), ("toronto", "Canada"),
    ("vancouver", "Canada"), ("mexico city", "Mexico"), ("são paulo", "Brazil"), ("rio de janeiro", "Brazil"),
    ("buenos aires", "Argentina"), ("sydney", "Australia"), ("melbourne", "Australia"), ("cairo", "Egypt"),
    ("deutschland", "Germany"), ("österreich", "Austria"), ("schweiz", "Switzerland"), ("france", "France"),
    ("españa", "Spain"), ("italia", "Italy"), ("nederland", "Netherlands"), ("polska", "Poland"),
    ("россия", "Russia"), ("україна", "Ukraine"), ("ўзбекистон", "Uzbekistan"), ("ozbekiston", "Uzbekistan"),
    ("қазақстан", "Kazakhstan"), ("türkiye", "Turkey"),
]


class _OCRStoppedError(Exception):
    """Raised when stop_ev cancels an offline RapidOCR subprocess."""


def _offline_env() -> dict[str, str]:
    return build_sanitized_env(allow_network=False, allow_gpu=True)


def _run_ocr_subprocess(
    cmd: list[str],
    *,
    timeout: float,
    stop_ev: threading.Event | None = None,
) -> tuple[int, str, str]:
    if stop_ev is not None and stop_ev.is_set():
        raise _OCRStoppedError()
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=_offline_env(),
        **popen_kwargs(),
    )
    out_chunks: list[str] = []
    err_chunks: list[str] = []
    out_limit = 2 * 1024 * 1024
    err_limit = 64 * 1024

    def _drain(stream: Any, bucket: list[str], limit: int) -> None:
        if stream is None:
            return
        total = 0
        try:
            for chunk in iter(stream.readline, ""):
                if total < limit:
                    keep = chunk[: limit - total]
                    bucket.append(keep)
                    total += len(keep)
        except (OSError, ValueError) as exc:
            logger.debug("OCR subprocess output drain stopped: %s", exc)
        finally:
            try:
                stream.close()
            except Exception:
                pass

    t_out = threading.Thread(target=_drain, args=(proc.stdout, out_chunks, out_limit), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, err_chunks, err_limit), daemon=True)
    t_out.start()
    t_err.start()
    start = time.monotonic()
    while proc.poll() is None:
        if stop_ev is not None and stop_ev.is_set():
            terminate_process_tree(proc)
            t_out.join(timeout=2.0)
            t_err.join(timeout=2.0)
            raise _OCRStoppedError()
        if time.monotonic() - start > timeout:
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


def _venv_has_module(py_exe: str, module_name: str) -> bool:
    """Check module presence via site-packages filesystem inspection (no subprocess, no cache)."""
    if not py_exe:
        return False
    py_path = Path(py_exe)
    if not py_path.exists():
        return False
    venv_root = py_path.parent.parent
    sp_dirs: list[Path] = []
    if IS_WINDOWS:
        cand = venv_root / "Lib" / "site-packages"
        if cand.is_dir():
            sp_dirs.append(cand)
    else:
        lib_dir = venv_root / "lib"
        if lib_dir.is_dir():
            sp_dirs.extend(p for p in lib_dir.glob("python*/site-packages") if p.is_dir())
    for sp in sp_dirs:
        mod_dir = sp / module_name
        if mod_dir.is_dir() and ((mod_dir / "__init__.py").exists() or any(mod_dir.iterdir())):
            return True
        if (sp / f"{module_name}.py").is_file():
            return True
    return False


def _python_has_module(py_exe: str, module_name: str) -> bool:
    if not py_exe or not Path(py_exe).exists():
        return False
    mod = str(module_name or "").strip()
    if not re.match(r"^[A-Za-z_][A-Za-z0-9_.]*\Z", mod):
        return False
    try:
        proc = subprocess.run(
            [py_exe, "-c", "import importlib.util, sys; sys.exit(0 if importlib.util.find_spec(sys.argv[1]) else 1)", mod],
            capture_output=True,
            timeout=5,
            env=build_sanitized_env(allow_network=False),
            **run_hidden_kwargs(),
        )
        return proc.returncode == 0
    except Exception:
        return False


def detect_rapidocr_status(data_dir: Path) -> dict[str, Any]:
    """Check locally installed offline RapidOCR without caching, subprocesses, downloads, or network requests."""
    sub = "Scripts/python.exe" if IS_WINDOWS else "bin/python"
    candidates = [
        data_dir / "tools" / "rapidocr" / "venv" / sub,
        data_dir / "tools" / "geoclip" / "venv" / sub,
    ]
    for cand in candidates:
        if not cand.exists():
            continue
        if _venv_has_module(str(cand), "rapidocr_onnxruntime"):
            return {
                "installed": True,
                "engine": "rapidocr",
                "module": "rapidocr_onnxruntime",
                "python": str(cand),
                "license": "Apache-2.0",
                "offline_only": True,
                "source_url": RAPIDOCR_SOURCE_URL,
            }
        if _venv_has_module(str(cand), "rapidocr"):
            return {
                "installed": True,
                "engine": "rapidocr",
                "module": "rapidocr",
                "python": str(cand),
                "license": "Apache-2.0",
                "offline_only": True,
                "source_url": RAPIDOCR_SOURCE_URL,
            }
    return {
        "installed": False,
        "engine": "none",
        "module": "",
        "python": "",
        "license": "Apache-2.0",
        "offline_only": True,
        "install_hint": f"pip install {RAPIDOCR_PACKAGE} (isolated offline venv; Apache-2.0)",
        "source_url": RAPIDOCR_SOURCE_URL,
    }


def _run_rapidocr_offline(
    image_path: Path,
    py_exe: str,
    module_name: str,
    *,
    stop_ev: threading.Event | None = None,
    model_runtime: Any = None,
) -> tuple[list[str], str, str]:
    """Run RapidOCR strictly offline with zero network calls, zero throttling, and zero cache."""
    if model_runtime is not None:
        res = model_runtime.run_rapidocr(image_path, py_exe, module_name, stop_ev=stop_ev)
        return (
            list(res.get("lines") or []),
            str(res.get("device") or "cpu"),
            str(res.get("warning") or ""),
        )
    if module_name == "rapidocr":
        snippet = (
            "import json, sys\n"
            "from rapidocr import RapidOCR\n"
            "engine = RapidOCR()\n"
            "res = engine(sys.argv[1])\n"
            "txts = getattr(res, 'txts', None) or []\n"
            "lines = [str(t).strip() for t in txts if str(t).strip() and len(str(t).strip()) >= 2]\n"
            "print('__OCR_JSON__' + json.dumps(lines, ensure_ascii=False))\n"
        )
    else:
        snippet = (
            "import json, sys\n"
            "from rapidocr_onnxruntime import RapidOCR\n"
            "engine = RapidOCR()\n"
            "res, _ = engine(sys.argv[1])\n"
            "lines = []\n"
            "for item in (res or []):\n"
            "    txt = item[1] if len(item) > 1 else ''\n"
            "    if txt and len(str(txt).strip()) >= 2:\n"
            "        lines.append(str(txt).strip())\n"
            "print('__OCR_JSON__' + json.dumps(lines, ensure_ascii=False))\n"
        )
    rc, stdout, stderr = _run_ocr_subprocess([py_exe, "-c", snippet, str(image_path)], timeout=45.0, stop_ev=stop_ev)
    if rc != 0:
        detail = (stderr or stdout).strip()[-300:]
        raise RuntimeError(f"RapidOCR failed (exit {rc}): {detail}")
    for ln in stdout.splitlines():
        if ln.startswith("__OCR_JSON__"):
            parsed = json.loads(ln[len("__OCR_JSON__") :])
            if not isinstance(parsed, list):
                raise RuntimeError("RapidOCR returned non-list JSON output.")
            return ([str(x).strip() for x in parsed if str(x).strip()], "cpu", "")
    detail = (stderr or stdout).strip()[-300:]
    raise RuntimeError(f"RapidOCR returned no output marker: {detail}")


def analyze_ocr_hints(lines: list[str]) -> dict[str, Any]:
    """Derive local Unicode script distribution, language guesses, and region hints from RapidOCR lines."""
    text = "\n".join(lines)
    if not text.strip():
        return {"scripts": [], "hints": [], "languages": [], "regions": []}

    script_counts: dict[str, int] = {}
    for ch in text:
        if not ch.isalpha():
            continue
        cp = ord(ch)
        if 0x0400 <= cp <= 0x04FF:
            s = "Cyrillic"
        elif 0x0600 <= cp <= 0x06FF:
            s = "Arabic"
        elif 0x4E00 <= cp <= 0x9FFF:
            s = "CJK (Chinese/Japanese)"
        elif 0x3040 <= cp <= 0x30FF:
            s = "Japanese Kana"
        elif 0xAC00 <= cp <= 0xD7AF:
            s = "Hangul (Korean)"
        elif 0x0370 <= cp <= 0x03FF:
            s = "Greek"
        elif 0x0590 <= cp <= 0x05FF:
            s = "Hebrew"
        elif 0x0900 <= cp <= 0x097F:
            s = "Devanagari"
        elif 0x0E00 <= cp <= 0x0E7F:
            s = "Thai"
        elif 0x10A0 <= cp <= 0x10FF:
            s = "Georgian"
        elif 0x0530 <= cp <= 0x058F:
            s = "Armenian"
        elif cp < 0x0250:
            s = "Latin"
        else:
            s = "Other"
        script_counts[s] = script_counts.get(s, 0) + 1

    total_alpha = max(1, sum(script_counts.values()))
    scripts: list[dict[str, Any]] = [
        {"script": k, "count": v, "pct": int(round(v * 100 / total_alpha))}
        for k, v in sorted(script_counts.items(), key=lambda kv: -kv[1])
    ]

    hints: list[dict[str, Any]] = []
    seen_hints: set[str] = set()
    languages: set[str] = set()
    regions: set[str] = set()
    low = text.lower()

    def add_hint(kind: str, value: str, region: str, prob: float, evidence: str) -> None:
        key = f"{kind}:{region.lower()}:{value.lower()}"
        if key in seen_hints:
            return
        seen_hints.add(key)
        hints.append({
            "kind": kind,
            "value": value,
            "region": region,
            "confidence": round(prob, 2),
            "probability_pct": int(round(prob * 100)),
            "evidence": evidence[:80],
        })
        if region:
            regions.add(region)

    for sc in scripts[:2]:
        if sc["pct"] < 15:
            continue
        sn = sc["script"]
        if sn == "Cyrillic":
            add_hint("Script", "Cyrillic text", "Russia / Ukraine / Belarus / Central Asia / Balkans", 0.72, f"{sc['pct']}% letters")
            if any(c in low for c in "әңүұөһ") or ("і" in low and any(c in low for c in "қғ") and not any(c in low for c in "їєґўҳ")):
                add_hint("Language", "Kazakh", "Kazakhstan", 0.92, "Kazakh Cyrillic letters")
                languages.add("Kazakh")
            elif any(c in low for c in "ўҳ"):
                add_hint("Language", "Uzbek (Cyrillic)", "Uzbekistan", 0.92, "Unique chars ў/қ/ғ/ҳ")
                languages.add("Uzbek")
            elif any(c in low for c in "їєґі"):
                add_hint("Language", "Ukrainian", "Ukraine", 0.92, "Unique chars і/ї/є/ґ")
                languages.add("Ukrainian")
            elif any(c in low for c in "қғ"):
                add_hint("Language", "Uzbek (Cyrillic)", "Uzbekistan", 0.85, "Shared chars қ/ғ")
                languages.add("Uzbek")
        elif sn == "Japanese Kana":
            add_hint("Script", "Hiragana/Katakana", "Japan", 0.96, f"{sc['pct']}% chars")
            languages.add("Japanese")
        elif sn == "Hangul (Korean)":
            add_hint("Script", "Hangul", "South Korea", 0.96, f"{sc['pct']}% chars")
            languages.add("Korean")
        elif sn == "Greek":
            add_hint("Script", "Greek", "Greece / Cyprus", 0.94, f"{sc['pct']}% chars")
            languages.add("Greek")
        elif sn == "Hebrew":
            add_hint("Script", "Hebrew", "Israel", 0.94, f"{sc['pct']}% chars")
            languages.add("Hebrew")
        elif sn == "Thai":
            add_hint("Script", "Thai", "Thailand", 0.95, f"{sc['pct']}% chars")
            languages.add("Thai")
        elif sn == "Georgian":
            add_hint("Script", "Georgian", "Georgia", 0.96, f"{sc['pct']}% chars")
            languages.add("Georgian")
        elif sn == "Armenian":
            add_hint("Script", "Armenian", "Armenia", 0.96, f"{sc['pct']}% chars")
            languages.add("Armenian")
        elif sn == "Arabic":
            add_hint("Script", "Arabic script", "Middle East / North Africa", 0.78, f"{sc['pct']}% chars")
            languages.add("Arabic")

    if "ß" in low:
        add_hint("Diacritic", "German ß", "Germany / Austria", 0.93, "Contains 'ß'")
        languages.add("German")
    if "ğ" in low or "ı" in low:
        add_hint("Diacritic", "Turkish ğ/ı/ş", "Turkey", 0.90, "Turkish-specific diacritics")
        languages.add("Turkish")
    if any(c in low for c in "łńśźżęą"):
        add_hint("Diacritic", "Polish diacritics", "Poland", 0.90, "Polish letters ł/ń/ś/ź/ż/ą/ę")
        languages.add("Polish")
    if any(c in low for c in "ñ¿¡"):
        add_hint("Diacritic", "Spanish ñ/¿/¡", "Spain / Latin America", 0.88, "Spanish punctuation/diacritics")
        languages.add("Spanish")

    for pat, lang, region, prob in STREET_CLUES:
        m = re.search(pat, text, re.I)
        if m:
            add_hint("Sign Keyword", f"{lang} signage", region, prob, m.group(0))
            languages.add(lang)

    for kw, country in KNOWN_CITIES:
        if len(kw) >= 4 and re.search(rf"(?<!\w){re.escape(kw)}(?!\w)", low):
            add_hint("City / Place", kw.title(), country, 0.92, f"Matched '{kw}'")

    for m in re.finditer(r"\+(998|996|992|994|995|420|380|374|375|49|43|41|33|34|39|31|32|48|90|44|81|82|86|91|55|52|61|7)[\s\-()0-9]{5,}", text):
        code = m.group(1)
        country = PHONE_PREFIX_MAP.get(code, "")
        if country:
            add_hint("Phone Code", f"+{code}", country, 0.88, m.group(0)[:24])

    for m in re.finditer(r"\b[a-z0-9\-]+\.(co\.uk|de|at|ch|fr|es|it|nl|be|pl|cz|ru|ua|kz|uz|by|tr|uk|ca|au|jp|kr|cn|br|mx|in|se|no|fi|dk|pt)\b", low):
        tld = "." + m.group(1)
        country = COUNTRY_TLDS.get(tld, "")
        if country:
            add_hint("Web TLD", tld, country, 0.84, m.group(0))

    for sym, reg in CURRENCY_HINTS.items():
        if sym in text:
            add_hint("Currency", sym, reg, 0.72, f"Currency symbol {sym}")

    hints.sort(key=lambda h: (-h["confidence"], h["kind"], h["region"]))
    return {
        "scripts": scripts,
        "hints": hints[:20],
        "languages": sorted(languages),
        "regions": sorted(regions),
    }


def run_ocr(
    image_path: Path,
    ocr_status: dict[str, Any],
    *,
    stop_ev: threading.Event | None = None,
    model_runtime: Any = None,
) -> dict[str, Any]:
    """Run strictly offline RapidOCR — zero network requests, zero throttling, zero cache."""
    lines: list[str] = []
    used = "none"
    error = ""
    device_used = "cpu"
    runtime_warning = ""
    if ocr_status.get("installed") and ocr_status.get("python"):
        used = "rapidocr"
        try:
            lines, device_used, runtime_warning = _run_rapidocr_offline(
                image_path,
                ocr_status["python"],
                ocr_status.get("module") or "rapidocr_onnxruntime",
                stop_ev=stop_ev,
                model_runtime=model_runtime,
            )
        except _OCRStoppedError:
            raise
        except Exception as exc:
            error = str(exc)
    else:
        error = "RapidOCR is not installed yet (offline Apache-2.0 package)."
    analysis = analyze_ocr_hints(lines)
    return {
        "engine": used,
        "offline_only": True,
        "device": device_used,
        "runtime_warning": runtime_warning,
        "engine_source_url": RAPIDOCR_SOURCE_URL if used == "rapidocr" else "",
        "lines": lines[:80],
        "text": "\n".join(lines[:80]),
        "line_count": len(lines),
        "error": error,
        **analysis,
    }
