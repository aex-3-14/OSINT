"""Validators and per-tool subprocess command builders for OSINT CLI tools.

All command builders return ``(argv_list, optional_cwd)`` and never invoke a shell.
This module has zero runtime imports from ``app.registry`` to keep imports acyclic.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
import re
from typing import TYPE_CHECKING, Any
import urllib.parse

from .platform_utils import wrap_script_command

if TYPE_CHECKING:
    from .registry import ToolSpec

DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$")
EMAIL_RE = re.compile(
    r"^[^-.@\s\x00-\x1f\x7f][^@\s\x00-\x1f\x7f]*@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
PHONE_RE = re.compile(r"^\+?[0-9(][0-9()\-\s.]{4,24}$")
HOST_OR_URL_RE = re.compile(r"^[A-Za-z0-9\[][A-Za-z0-9._:\[\]\-/?=&%]*$")
SOURCE_LIST_RE = re.compile(r"^[A-Za-z0-9_,]+$")
INSTAGRAM_USER_RE = re.compile(r"^[A-Za-z0-9._]{1,30}$")
_INSTAGRAM_RESERVED_PATHS = frozenset({
    "p", "reel", "reels", "stories", "explore", "accounts",
    "direct", "tv", "tags", "about", "legal", "developer", "login",
})

_CALLING_CODES_3 = frozenset({
    "351", "352", "353", "354", "355", "356", "357", "358", "359",
    "370", "371", "372", "373", "374", "375", "376", "377", "378",
    "380", "381", "382", "383", "385", "386", "387", "389",
    "420", "421", "423",
    "852", "853", "855", "856", "880", "886",
    "960", "961", "962", "963", "964", "965", "966", "967", "968",
    "970", "971", "972", "973", "974", "975", "976", "977",
    "992", "993", "994", "995", "996", "998",
})
_CALLING_CODES_2 = frozenset({
    "20", "27", "30", "31", "32", "33", "34", "36", "39",
    "40", "41", "43", "44", "45", "46", "47", "48", "49",
    "51", "52", "53", "54", "55", "56", "57", "58",
    "60", "61", "62", "63", "64", "65", "66",
    "81", "82", "84", "86", "90", "91", "92", "93", "94", "95", "98",
})
_CALLING_CODES_1 = frozenset({"1", "7"})


def normalize_instagram_username(raw: str) -> str:
    """Normalize an Instagram username, @handle, or public profile URL."""
    s = str(raw or "").strip()
    if not s:
        raise ValueError("Enter an Instagram username or public profile URL.")
    low = s.lower()
    if low.startswith(("http://", "https://")) or "instagram.com/" in low:
        probe = s if low.startswith(("http://", "https://")) else f"https://{s}"
        parsed = urllib.parse.urlparse(probe)
        host = (parsed.hostname or "").lower().removeprefix("www.")
        if host != "instagram.com":
            raise ValueError("Enter a valid instagram.com profile URL or username.")
        parts = [p for p in parsed.path.split("/") if p]
        if not parts:
            raise ValueError("Instagram profile URL is missing a username.")
        s = parts[0]
    s = s.lstrip("@").strip().rstrip("/")
    if not s or s.lower() in _INSTAGRAM_RESERVED_PATHS or not INSTAGRAM_USER_RE.match(s):
        raise ValueError(f"Invalid Instagram username: {raw}")
    if s.startswith(".") or s.endswith(".") or ".." in s:
        raise ValueError(f"Invalid Instagram username: {raw}")
    return s


def _clean_text(value: Any, max_len: int = 512) -> str:
    return str(value or "").strip()[:max_len]


def _clamp_int(value: Any, default: int, lo: int, hi: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, parsed))


def _bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    return str(value).lower() in ("1", "true", "yes", "on")


def _normalize_url(raw: Any) -> str:
    val = _clean_text(raw, 512)
    if not val or val.startswith("-"):
        raise ValueError("Enter a valid URL or domain.")
    if "://" in val and not val.lower().startswith(("http://", "https://")):
        raise ValueError("Only http:// and https:// URLs are supported.")
    if not val.lower().startswith(("http://", "https://")):
        val = "https://" + val
    if not HOST_OR_URL_RE.match(val):
        raise ValueError("Invalid URL or domain.")
    return val


def _write_temp_lines(temp_dir: Path, run_id: str, lines: list[str]) -> Path:
    temp_dir.mkdir(parents=True, exist_ok=True)
    path = temp_dir / f"targets_{run_id}.txt"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def split_phone_e164(raw_number: str, country_code_override: str = "") -> tuple[str, str]:
    """Split a phone number into (country_code_digits, subscriber_digits) for ignorant."""
    cc_ov = re.sub(r"\D", "", str(country_code_override or ""))
    clean = str(raw_number or "").strip()
    digits = re.sub(r"\D", "", clean)
    if not digits:
        raise ValueError("Enter a valid phone number.")
    if cc_ov:
        sub = digits[len(cc_ov):] if clean.startswith("+") and digits.startswith(cc_ov) else digits
        sub = sub.lstrip("0")
        if len(sub) < 5:
            raise ValueError("Phone subscriber number looks too short.")
        return cc_ov, sub
    if not clean.startswith("+"):
        raise ValueError("Use +E.164 format (e.g. +33644637111) or enter Country Code separately.")
    for size, table in ((3, _CALLING_CODES_3), (2, _CALLING_CODES_2), (1, _CALLING_CODES_1)):
        if len(digits) > size + 4 and digits[:size] in table:
            return digits[:size], digits[size:].lstrip("0")
    raise ValueError("Could not detect country code. Enter Country Code separately (digits only, e.g. 33 or 998).")


def _require_str(value: str | None, error_msg: str) -> str:
    if not value:
        raise ValueError(error_msg)
    return value


def _exe_or_module(ctx: _CmdContext, module: str) -> list[str]:
    if ctx.exe:
        return [ctx.exe]
    py = _require_str(ctx.python_exe, f"{ctx.tool.name} Python venv is missing. Reinstall it from Downloads.")
    return [py, "-m", module]


_INSTALOADER_SCRIPT = (
    "import json, re, sys\n"
    "from pathlib import Path\n"
    "import instaloader\n"
    "from instaloader.exceptions import ConnectionException, LoginRequiredException, ProfileNotExistsException\n"
    "username, mode, max_posts, inc_bio, out_dir = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4] == '1', Path(sys.argv[5])\n"
    "URL_RE = re.compile(r'https?://[^\\s\\x27\"<>\\)\\]\\},;]+', re.I)\n"
    "EMAIL_RE = re.compile(r'(?<![A-Za-z0-9._%+\\-@])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)*\\.[A-Za-z]{2,24}\\b')\n"
    "MENTION_RE = re.compile(r'(?<![A-Za-z0-9._@])@([A-Za-z0-9._]{2,30})')\n"
    "RESERVED = {'p','reel','reels','stories','explore','accounts','direct','tv','tags','about','legal','developer','login'}\n"
    "dl_media = (mode == 'download_media')\n"
    "L = instaloader.Instaloader(\n"
    "    dirname_pattern=str(out_dir / '{target}'),\n"
    "    download_pictures=dl_media,\n"
    "    download_videos=dl_media,\n"
    "    download_video_thumbnails=False,\n"
    "    download_geotags=False,\n"
    "    download_comments=False,\n"
    "    save_metadata=False,\n"
    "    compress_json=False,\n"
    "    quiet=True,\n"
    "    max_connection_attempts=2,\n"
    ")\n"
    "try:\n"
    "    profile = instaloader.Profile.from_username(L.context, username)\n"
    "except ProfileNotExistsException:\n"
    "    print(f'[-] Profile \\'@{username}\\' not found.')\n"
    "    sys.exit(0)\n"
    "except (LoginRequiredException, ConnectionException) as exc:\n"
    "    print(f'[warn] Instagram rate-limited or requires login: {exc}')\n"
    "    sys.exit(1)\n"
    "except Exception as exc:\n"
    "    print(f'[error] Instaloader failed: {exc}')\n"
    "    sys.exit(1)\n"
    "u = profile.username\n"
    "bio_raw = str(profile.biography or '')\n"
    "bio_line = ' '.join(bio_raw.split())\n"
    "ext_url = str(profile.external_url or '').strip()\n"
    "print(f'[+] Profile: https://www.instagram.com/{u}/')\n"
    "print(f'Username: {u}')\n"
    "print(f'User ID: {profile.userid}')\n"
    "if profile.full_name:\n"
    "    print(f'Full Name: {profile.full_name}')\n"
    "if bio_line:\n"
    "    print(f'Biography: {bio_line}')\n"
    "if ext_url:\n"
    "    print(f'External URL: {ext_url}')\n"
    "if profile.business_category_name:\n"
    "    print(f'Category: {profile.business_category_name}')\n"
    "acct_parts = [\n"
    "    'private' if profile.is_private else 'public',\n"
    "    'verified' if profile.is_verified else 'unverified',\n"
    "    'business' if profile.is_business_account else 'personal',\n"
    "]\n"
    "print('Account: ' + ' | '.join(acct_parts))\n"
    "print(f'Stats: {profile.followers} followers | {profile.followees} following | {profile.mediacount} posts')\n"
    "bio_urls, bio_emails, bio_mentions = [], [], []\n"
    "seen_u, seen_e, seen_m = set(), set(), {u.lower()}\n"
    "if inc_bio:\n"
    "    for raw_url in ([ext_url] if ext_url else []) + URL_RE.findall(bio_raw):\n"
    "        cu = raw_url.rstrip('.,;:!?)\\x27\"')\n"
    "        if cu.lower().startswith(('http://', 'https://')) and cu.lower() not in seen_u:\n"
    "            seen_u.add(cu.lower())\n"
    "            bio_urls.append(cu)\n"
    "            print(f'[+] Bio Link (instagram:@{u}): {cu}')\n"
    "    for em in EMAIL_RE.findall(bio_raw):\n"
    "        el = em.lower()\n"
    "        if el not in seen_e:\n"
    "            seen_e.add(el)\n"
    "            bio_emails.append(el)\n"
    "            print(f'[+] Bio Email (instagram:@{u}): {el}')\n"
    "    for mh in MENTION_RE.findall(bio_raw):\n"
    "        ml = mh.strip('.').lower()\n"
    "        if ml and len(ml) >= 2 and ml not in seen_m and ml not in RESERVED:\n"
    "            seen_m.add(ml)\n"
    "            bio_mentions.append(mh.strip('.'))\n"
    "            print(f'[+] Bio Mention (instagram:@{u}): https://www.instagram.com/{mh.strip(\".\")}/')\n"
    "posts_out = []\n"
    "if mode in ('posts_meta', 'download_media') and max_posts > 0:\n"
    "    if profile.is_private:\n"
    "        print('[info] Account is private; skipping posts.')\n"
    "    else:\n"
    "        cap_mentions = 0\n"
    "        cap_links = 0\n"
    "        try:\n"
    "            for idx, post in enumerate(profile.get_posts()):\n"
    "                if idx >= max_posts:\n"
    "                    break\n"
    "                sc = post.shortcode\n"
    "                purl = f'https://www.instagram.com/p/{sc}/'\n"
    "                dt_s = post.date_utc.strftime('%Y-%m-%d %H:%M UTC') if post.date_utc else ''\n"
    "                cap = ' '.join(str(post.caption or '').split())\n"
    "                preview = (cap[:120] + '...') if len(cap) > 120 else cap\n"
    "                print(f'[+] Post {sc}: {purl} | {dt_s} | {post.likes} likes | {preview}')\n"
    "                loc_obj = None\n"
    "                try:\n"
    "                    loc = post.location\n"
    "                    if loc is not None:\n"
    "                        lname = str(getattr(loc, 'name', '') or '').strip()\n"
    "                        lat = getattr(loc, 'lat', None)\n"
    "                        lng = getattr(loc, 'lng', None)\n"
    "                        if lname and isinstance(lat, (int, float)) and isinstance(lng, (int, float)):\n"
    "                            loc_obj = {'name': lname, 'lat': float(lat), 'lng': float(lng)}\n"
    "                            print(f'[+] Post Location (instagram:@{u}): {lname} ({float(lat):.5f}, {float(lng):.5f}) | {purl}')\n"
    "                except Exception:\n"
    "                    pass\n"
    "                if inc_bio and cap:\n"
    "                    for raw_url in URL_RE.findall(cap):\n"
    "                        if cap_links >= 15:\n"
    "                            break\n"
    "                        cu = raw_url.rstrip('.,;:!?)\\x27\"')\n"
    "                        if cu.lower().startswith(('http://', 'https://')) and cu.lower() not in seen_u:\n"
    "                            seen_u.add(cu.lower())\n"
    "                            cap_links += 1\n"
    "                            print(f'[+] Bio Link (instagram:@{u}): {cu}')\n"
    "                    for mh in MENTION_RE.findall(cap):\n"
    "                        if cap_mentions >= 15:\n"
    "                            break\n"
    "                        ml = mh.strip('.').lower()\n"
    "                        if ml and len(ml) >= 2 and ml not in seen_m and ml not in RESERVED:\n"
    "                            seen_m.add(ml)\n"
    "                            cap_mentions += 1\n"
    "                            print(f'[+] Bio Mention (instagram:@{u}): https://www.instagram.com/{mh.strip(\".\")}/')\n"
    "                posts_out.append({'shortcode': sc, 'url': purl, 'date_utc': dt_s, 'likes': int(post.likes or 0), 'location': loc_obj, 'caption_preview': preview})\n"
    "                if dl_media:\n"
    "                    L.download_post(post, target=u)\n"
    "        except (LoginRequiredException, ConnectionException) as exc:\n"
    "            print(f'[warn] Instagram rate-limited or requires login: {exc}')\n"
    "summary = {\n"
    "    'username': u,\n"
    "    'userid': profile.userid,\n"
    "    'full_name': profile.full_name,\n"
    "    'biography': bio_raw,\n"
    "    'external_url': ext_url,\n"
    "    'category': profile.business_category_name,\n"
    "    'is_private': bool(profile.is_private),\n"
    "    'is_verified': bool(profile.is_verified),\n"
    "    'is_business_account': bool(profile.is_business_account),\n"
    "    'followers': int(profile.followers or 0),\n"
    "    'followees': int(profile.followees or 0),\n"
    "    'mediacount': int(profile.mediacount or 0),\n"
    "    'bio_urls': bio_urls,\n"
    "    'bio_emails': bio_emails,\n"
    "    'bio_mentions': bio_mentions,\n"
    "    'posts': posts_out,\n"
    "}\n"
    "(out_dir / 'profile_summary.json').write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding='utf-8')\n"
    "print(f'Done. Profile @{u} processed ({len(posts_out)} posts).')\n"
)

_FASTER_WHISPER_SCRIPT = (
    "import json, sys\n"
    "from pathlib import Path\n"
    "from faster_whisper import WhisperModel\n"
    "src, out_dir, msize, lang, dev = sys.argv[1], Path(sys.argv[2]), sys.argv[3], (sys.argv[4] or None), sys.argv[5]\n"
    "ctype = 'float16' if dev == 'cuda' else 'int8'\n"
    "print(f'[info] Loading Whisper {msize} ({dev}/{ctype})...', flush=True)\n"
    "model = WhisperModel(msize, device=dev, compute_type=ctype)\n"
    "segs, info = model.transcribe(src, language=lang, vad_filter=True)\n"
    "print(f'[info] language={info.language} prob={info.language_probability:.2f} duration={info.duration:.1f}s', flush=True)\n"
    "rows = []\n"
    "txt_lines = []\n"
    "for s in segs:\n"
    "    t = s.text.strip()\n"
    "    if not t: continue\n"
    "    line = f'[{s.start:06.1f}s -> {s.end:06.1f}s] {t}'\n"
    "    print(line, flush=True)\n"
    "    txt_lines.append(line)\n"
    "    rows.append({'start': round(s.start, 2), 'end': round(s.end, 2), 'text': t})\n"
    "(out_dir / 'transcript.txt').write_text('\\n'.join(txt_lines), encoding='utf-8')\n"
    "(out_dir / 'transcript.json').write_text(json.dumps({'language': info.language, 'duration': round(info.duration, 2), 'segments': rows}, indent=2, ensure_ascii=False), encoding='utf-8')\n"
    "print(f'Done. {len(rows)} segments saved.')\n"
)

_IMAGEHASH_SCRIPT = (
    "import json, sys\n"
    "from PIL import Image\n"
    "import imagehash\n"
    "p = sys.argv[1]\n"
    "with Image.open(p) as img:\n"
    "    out = {\n"
    "        'file': p,\n"
    "        'size': f'{img.width}x{img.height}',\n"
    "        'format': str(img.format or ''),\n"
    "        'phash': str(imagehash.phash(img)),\n"
    "        'dhash': str(imagehash.dhash(img)),\n"
    "        'ahash': str(imagehash.average_hash(img)),\n"
    "        'whash': str(imagehash.whash(img)),\n"
    "    }\n"
    "print(json.dumps(out, indent=2))\n"
)

_SHODAN_SCRIPT = (
    "import json, os, sys, shodan\n"
    "key = os.environ.get('SHODAN_API_KEY', '').strip()\n"
    "if not key:\n"
    "    print('[error] SHODAN_API_KEY not configured in Settings -> API Keys.')\n"
    "    sys.exit(2)\n"
    "api = shodan.Shodan(key)\n"
    "action, target, limit = sys.argv[1], sys.argv[2], int(sys.argv[3])\n"
    "try:\n"
    "    if action == 'host':\n"
    "        print(json.dumps(api.host(target), indent=2, default=str))\n"
    "    elif action == 'domain':\n"
    "        print(json.dumps(api.dns.domain_info(target), indent=2, default=str))\n"
    "    elif action == 'count':\n"
    "        print(json.dumps(api.count(target), indent=2, default=str))\n"
    "    else:\n"
    "        res = api.search(target)\n"
    "        print('total:', res.get('total', 0))\n"
    "        for m in res.get('matches', [])[:limit]:\n"
    "            print(f\"{m.get('ip_str','')}:{m.get('port','')} | {m.get('org','')} | {','.join(m.get('hostnames', [])[:3])}\")\n"
    "except Exception as exc:\n"
    "    print(f'[error] Shodan API error: {exc}')\n"
    "    sys.exit(1)\n"
)

_GREYNOISE_SCRIPT = (
    "import json, os, sys\n"
    "from greynoise import GreyNoise\n"
    "key = os.environ.get('GREYNOISE_API_KEY', '').strip()\n"
    "if not key:\n"
    "    print('[error] GREYNOISE_API_KEY not configured in Settings -> API Keys.')\n"
    "    sys.exit(2)\n"
    "action, ip = sys.argv[1], sys.argv[2]\n"
    "api = GreyNoise(api_key=key, offering='community')\n"
    "try:\n"
    "    if action == 'quick':\n"
    "        out = api.quick(ip)\n"
    "    elif action == 'riot':\n"
    "        out = api.riot(ip)\n"
    "    else:\n"
    "        out = api.ip(ip)\n"
    "    print(json.dumps(out, indent=2, default=str))\n"
    "except Exception as exc:\n"
    "    print(f'[error] GreyNoise API error: {exc}')\n"
    "    sys.exit(1)\n"
)


@dataclass(frozen=True)
class _CmdContext:
    tool: ToolSpec
    params: dict[str, Any]
    exe: str | None
    python_exe: str | None
    src_dir: str | None
    run_id: str
    temp_dir: Path
    out_dir: Path
    upload_resolver: Any


def _build_sherlock(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    raw_users = _clean_text(ctx.params.get("username"), 256).split()
    if not raw_users:
        raise ValueError("Enter at least one username.")
    for user in raw_users:
        if not USERNAME_RE.match(user):
            raise ValueError(f"Invalid username: {user}")
    cmd = _exe_or_module(ctx, "sherlock_project")
    cmd.extend(["--timeout", str(_clamp_int(ctx.params.get("timeout"), 15, 3, 120)), "--no-color"])
    if _bool(ctx.params.get("print_found"), True):
        cmd.append("--print-found")
    if _bool(ctx.params.get("nsfw"), False):
        cmd.append("--nsfw")
    ctx.out_dir.mkdir(parents=True, exist_ok=True)
    cmd.extend(["--folderoutput", str(ctx.out_dir), "--"])
    cmd.extend(raw_users)
    return cmd, ctx.out_dir


def _build_maigret(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    user = _clean_text(ctx.params.get("username"), 64)
    if not USERNAME_RE.match(user):
        raise ValueError("Enter a valid username.")
    ctx.out_dir.mkdir(parents=True, exist_ok=True)
    cmd = _exe_or_module(ctx, "maigret")
    cmd.extend([
        "--top-sites", str(_clamp_int(ctx.params.get("top_sites"), 150, 10, 5000)),
        "--timeout", str(_clamp_int(ctx.params.get("timeout"), 15, 3, 120)),
        "--no-color",
        "--no-progressbar",
        "--folderoutput", str(ctx.out_dir),
    ])
    if _bool(ctx.params.get("html_report"), True):
        cmd.append("--html")
    cmd.extend(["--", user])
    return cmd, ctx.out_dir


def _build_enola(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    exe = _require_str(ctx.exe, "Enola binary is missing. Reinstall it from Downloads.")
    user = _clean_text(ctx.params.get("username"), 64)
    if not USERNAME_RE.match(user):
        raise ValueError("Enter a valid username.")
    return [exe, user], None


def _build_socialscan(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    query = _clean_text(ctx.params.get("query"), 254)
    if not query or (not USERNAME_RE.match(query) and not EMAIL_RE.match(query)):
        raise ValueError("Enter a valid username or email address.")
    cmd = _exe_or_module(ctx, "socialscan")
    if _bool(ctx.params.get("show_urls"), True):
        cmd.append("--show-urls")
    cmd.extend(["--", query])
    return cmd, None


def _build_instaloader(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    python_exe = _require_str(ctx.python_exe, "Instaloader Python venv is missing. Reinstall it from Downloads.")
    username = normalize_instagram_username(_clean_text(ctx.params.get("username"), 256))
    mode = _clean_text(ctx.params.get("mode") or "profile", 24).lower()
    if mode not in ("profile", "posts_meta", "download_media"):
        mode = "profile"
    max_posts = _clamp_int(ctx.params.get("max_posts"), 10, 0, 30)
    include_bio = _bool(ctx.params.get("include_bio_links"), True)
    ctx.out_dir.mkdir(parents=True, exist_ok=True)
    return [python_exe, "-c", _INSTALOADER_SCRIPT, username, mode, str(max_posts), "1" if include_bio else "0", str(ctx.out_dir)], ctx.out_dir


def _build_holehe(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    email = _clean_text(ctx.params.get("email"), 254)
    if not EMAIL_RE.match(email):
        raise ValueError("Enter a valid email address.")
    cmd = _exe_or_module(ctx, "holehe")
    cmd.extend(["--no-color", "--timeout", str(_clamp_int(ctx.params.get("timeout"), 10, 3, 60))])
    if _bool(ctx.params.get("only_used"), True):
        cmd.append("--only-used")
    cmd.extend(["--", email])
    return cmd, None


def _build_h8mail(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    email = _clean_text(ctx.params.get("email"), 254)
    if not EMAIL_RE.match(email):
        raise ValueError("Enter a valid email address.")
    cmd = _exe_or_module(ctx, "h8mail")
    cmd.extend(["-t", email])
    if _bool(ctx.params.get("loose"), False):
        cmd.append("-l")
    return cmd, None


def _build_phoneinfoga(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    exe = _require_str(ctx.exe, "PhoneInfoga binary is missing. Reinstall it from Downloads.")
    number = _clean_text(ctx.params.get("number"), 32)
    if not PHONE_RE.match(number):
        raise ValueError("Enter a valid phone number (e.g. +14155552671).")
    return [exe, "scan", "-n", number], None


def _build_ignorant(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    cc, sub = split_phone_e164(_clean_text(ctx.params.get("number"), 32), _clean_text(ctx.params.get("country_code"), 8))
    cmd = _exe_or_module(ctx, "ignorant")
    cmd.extend([cc, sub])
    return cmd, None


def _build_asnmap(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    exe = _require_str(ctx.exe, "ASNmap binary is missing. Reinstall it from Downloads.")
    tkind = _clean_text(ctx.params.get("target_kind") or "domain", 16).lower()
    target = _clean_text(ctx.params.get("target"), 256)
    if not target:
        raise ValueError("Enter a domain, IP, organization, or ASN.")
    flag_map = {"domain": "-d", "ip": "-i", "org": "-org", "asn": "-a"}
    if tkind not in flag_map:
        raise ValueError("Unsupported ASNmap input type.")
    if tkind == "domain" and not DOMAIN_RE.match(target.lower()):
        raise ValueError("Enter a valid domain name.")
    if tkind == "ip" and not re.match(r"^[0-9a-fA-F:\.]+$", target):
        raise ValueError("Enter a valid IP address.")
    if tkind == "asn" and not re.match(r"^(?:AS)?\d{1,10}$", target, re.I):
        raise ValueError("Enter a valid ASN (e.g. AS13335 or 13335).")
    if tkind == "org" and (target.startswith("-") or any(ord(c) < 32 or ord(c) == 127 for c in target)):
        raise ValueError("Enter a valid organization name.")
    cmd = [exe, flag_map[tkind], target]
    if _bool(ctx.params.get("json_out"), False):
        cmd.append("-j")
    if _bool(ctx.params.get("v6"), False):
        cmd.append("-v6")
    if _bool(ctx.params.get("silent"), True):
        cmd.append("-silent")
    return cmd, None


def _build_yt_dlp(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    url = _normalize_url(ctx.params.get("url"))
    mode = _clean_text(ctx.params.get("mode") or "metadata", 24).lower()
    if mode not in ("metadata", "subs", "audio", "video"):
        mode = "metadata"
    ctx.out_dir.mkdir(parents=True, exist_ok=True)
    cmd = _exe_or_module(ctx, "yt_dlp")
    cmd.extend(["--ignore-config", "--no-warnings", "--max-filesize", "250M", "--write-info-json", "-P", str(ctx.out_dir), "-o", "%(id)s.%(ext)s"])
    if _bool(ctx.params.get("no_playlist"), True):
        cmd.extend(["--no-playlist", "--max-downloads", "1"])
    if _bool(ctx.params.get("write_comments"), False):
        cmd.append("--write-comments")
    if mode == "metadata":
        cmd.append("--skip-download")
    elif mode == "subs":
        cmd.extend(["--skip-download", "--write-subs", "--write-auto-subs", "--sub-langs", "all,-live_chat"])
    elif mode == "audio":
        cmd.extend(["-f", "bestaudio/best"])
    elif mode == "video":
        cmd.extend(["-f", "best[height<=720][ext=mp4]/best[height<=720]/best"])
    cmd.extend(["--", url])
    return cmd, ctx.out_dir


def _build_ffmpeg(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    exe = _require_str(ctx.exe, "FFmpeg binary is missing. Reinstall it from Downloads.")
    target_path = ctx.upload_resolver(_clean_text(ctx.params.get("file_id"), 128))
    if not target_path or not target_path.exists():
        raise ValueError("Upload a video or audio file first.")
    action = _clean_text(ctx.params.get("action") or "keyframes", 24).lower()
    ctx.out_dir.mkdir(parents=True, exist_ok=True)
    if action == "probe":
        probe_exe = Path(exe).with_name("ffprobe.exe" if exe.lower().endswith(".exe") else "ffprobe")
        if probe_exe.exists():
            return [str(probe_exe), "-v", "quiet", "-protocol_whitelist", "file", "-print_format", "json", "-show_format", "-show_streams", str(target_path)], ctx.out_dir
        return [exe, "-nostdin", "-hide_banner", "-protocol_whitelist", "file", "-i", str(target_path), "-f", "null", "-"], ctx.out_dir
    if action == "audio_wav":
        out_wav = ctx.out_dir / "audio_16k.wav"
        return [exe, "-nostdin", "-y", "-hide_banner", "-protocol_whitelist", "file", "-i", str(target_path), "-vn", "-ac", "1", "-ar", "16000", str(out_wav)], ctx.out_dir
    interval = _clamp_int(ctx.params.get("interval_s"), 5, 1, 120)
    max_f = _clamp_int(ctx.params.get("max_frames"), 12, 1, 40)
    frame_pat = str(ctx.out_dir / "frame_%03d.jpg")
    return [exe, "-nostdin", "-y", "-hide_banner", "-protocol_whitelist", "file", "-i", str(target_path), "-vf", f"fps=1/{interval}", "-frames:v", str(max_f), "-q:v", "2", frame_pat], ctx.out_dir


def _build_faster_whisper(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    python_exe = _require_str(ctx.python_exe, "faster-whisper Python venv is missing. Reinstall it from Downloads.")
    target_path = ctx.upload_resolver(_clean_text(ctx.params.get("file_id"), 128))
    if not target_path or not target_path.exists():
        raise ValueError("Upload an audio or video file first.")
    model_size = _clean_text(ctx.params.get("model_size") or "base", 24).lower()
    if model_size not in ("tiny", "base", "small", "medium"):
        model_size = "base"
    lang = _clean_text(ctx.params.get("language") or "", 12).lower()
    if lang and not re.match(r"^[a-z]{2,3}$", lang):
        raise ValueError("Language code must be 2-3 lowercase letters (e.g. en, ru, uz) or blank.")
    device = _clean_text(ctx.params.get("device") or "cpu", 12).lower()
    if device not in ("cpu", "cuda"):
        device = "cpu"
    ctx.out_dir.mkdir(parents=True, exist_ok=True)
    return [python_exe, "-c", _FASTER_WHISPER_SCRIPT, str(target_path), str(ctx.out_dir), model_size, lang, device], ctx.out_dir


def _build_imagehash(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    python_exe = _require_str(ctx.python_exe, "ImageHash Python venv is missing. Reinstall it from Downloads.")
    target_path = ctx.upload_resolver(_clean_text(ctx.params.get("file_id"), 128))
    if not target_path or not target_path.exists():
        raise ValueError("Upload an image file first.")
    return [python_exe, "-c", _IMAGEHASH_SCRIPT, str(target_path)], None


def _build_subfinder(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    exe = _require_str(ctx.exe, "Subfinder binary is missing. Reinstall it from Downloads.")
    domain = _clean_text(ctx.params.get("domain"), 253).lower()
    if not DOMAIN_RE.match(domain):
        raise ValueError("Enter a valid domain name.")
    cmd = [exe, "-d", domain, "-nc"]
    if _bool(ctx.params.get("all_sources"), False):
        cmd.append("-all")
    if _bool(ctx.params.get("recursive"), False):
        cmd.append("-recursive")
    if _bool(ctx.params.get("silent"), False):
        cmd.append("-silent")
    return cmd, None


def _build_assetfinder(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    exe = _require_str(ctx.exe, "Assetfinder binary is missing. Reinstall it from Downloads.")
    domain = _clean_text(ctx.params.get("domain"), 253).lower()
    if not DOMAIN_RE.match(domain):
        raise ValueError("Enter a valid domain name.")
    cmd = [exe]
    if _bool(ctx.params.get("subs_only"), True):
        cmd.append("--subs-only")
    cmd.append(domain)
    return cmd, None


def _build_dnsx(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    exe = _require_str(ctx.exe, "dnsx binary is missing. Reinstall it from Downloads.")
    raw_lines = [line.strip() for line in _clean_text(ctx.params.get("targets"), 8000).splitlines() if line.strip()]
    if not raw_lines:
        raise ValueError("Enter at least one hostname or domain.")
    for host in raw_lines:
        if not DOMAIN_RE.match(host):
            raise ValueError(f"Invalid hostname: {host}")
    tfile = _write_temp_lines(ctx.temp_dir, ctx.run_id, raw_lines)
    cmd = [exe, "-l", str(tfile), "-resp", "-nc"]
    selected_any = False
    for key, flag in (("rec_a", "-a"), ("rec_aaaa", "-aaaa"), ("rec_cname", "-cname"), ("rec_mx", "-mx"), ("rec_txt", "-txt"), ("rec_ns", "-ns")):
        if _bool(ctx.params.get(key), key == "rec_a"):
            cmd.append(flag)
            selected_any = True
    if not selected_any:
        cmd.append("-a")
    return cmd, None


def _build_httpx(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    exe = _require_str(ctx.exe, "httpx binary is missing. Reinstall it from Downloads.")
    raw_lines = [line.strip() for line in _clean_text(ctx.params.get("targets"), 8000).splitlines() if line.strip()]
    if not raw_lines:
        raise ValueError("Enter at least one host or URL.")
    for item in raw_lines:
        if not HOST_OR_URL_RE.match(item):
            raise ValueError(f"Invalid host or URL: {item}")
    tfile = _write_temp_lines(ctx.temp_dir, ctx.run_id, raw_lines)
    cmd = [exe, "-l", str(tfile), "-nc"]
    if _bool(ctx.params.get("status_code"), True):
        cmd.append("-sc")
    if _bool(ctx.params.get("title"), True):
        cmd.append("-title")
    if _bool(ctx.params.get("tech_detect"), True):
        cmd.append("-tech-detect")
    if _bool(ctx.params.get("content_length"), False):
        cmd.append("-cl")
    if _bool(ctx.params.get("follow_redirects"), True):
        cmd.append("-follow-redirects")
    return cmd, None


def _build_katana(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    exe = _require_str(ctx.exe, "Katana binary is missing. Reinstall it from Downloads.")
    url = _normalize_url(ctx.params.get("url"))
    cmd = [exe, "-u", url, "-d", str(_clamp_int(ctx.params.get("depth"), 2, 1, 5)), "-nc", "-silent"]
    if _bool(ctx.params.get("js_crawl"), True):
        cmd.append("-jc")
    return cmd, None


def _build_gau(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    exe = _require_str(ctx.exe, "gau binary is missing. Reinstall it from Downloads.")
    domain = _clean_text(ctx.params.get("domain"), 253).lower()
    if not DOMAIN_RE.match(domain):
        raise ValueError("Enter a valid domain name.")
    cmd = [exe, "--threads", str(_clamp_int(ctx.params.get("threads"), 3, 1, 10))]
    if _bool(ctx.params.get("subs"), True):
        cmd.append("--subs")
    cmd.append(domain)
    return cmd, None


def _build_photon(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    python_exe = _require_str(ctx.python_exe, "Photon Python venv is missing. Reinstall it from Downloads.")
    src_dir = _require_str(ctx.src_dir, "Photon photon.py missing.")
    url = _normalize_url(ctx.params.get("url"))
    ctx.out_dir.mkdir(parents=True, exist_ok=True)
    entry = Path(src_dir) / "photon.py"
    if not entry.exists():
        raise ValueError("Photon photon.py missing.")
    cmd = [python_exe, str(entry), "-u", url, "-l", str(_clamp_int(ctx.params.get("level"), 2, 1, 4)), "-o", str(ctx.out_dir)]
    if _bool(ctx.params.get("only_urls"), True):
        cmd.append("--only-urls")
    return cmd, Path(src_dir)


def _build_theharvester(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    domain = _clean_text(ctx.params.get("domain"), 253).lower()
    if not DOMAIN_RE.match(domain):
        raise ValueError("Enter a valid domain name.")
    sources = _clean_text(ctx.params.get("sources") or "crtsh,duckduckgo,hackertarget,rapiddns", 256)
    if not SOURCE_LIST_RE.match(sources):
        raise ValueError("Sources must be comma-separated alphanumeric names.")
    limit = _clamp_int(ctx.params.get("limit"), 100, 10, 2000)
    cmd = _exe_or_module(ctx, "theHarvester")
    cmd.extend(["-d", domain, "-b", sources, "-l", str(limit)])
    return cmd, Path(ctx.src_dir) if ctx.src_dir else None


def _build_tlsx(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    exe = _require_str(ctx.exe, "tlsx binary is missing. Reinstall it from Downloads.")
    host = _clean_text(ctx.params.get("host"), 253)
    if not HOST_OR_URL_RE.match(host):
        raise ValueError("Enter a valid host or IP.")
    port = _clamp_int(ctx.params.get("port"), 443, 1, 65535)
    cmd = [exe, "-u", host, "-p", str(port), "-nc"]
    if _bool(ctx.params.get("san"), True):
        cmd.append("-san")
    if _bool(ctx.params.get("cn"), True):
        cmd.append("-cn")
    if _bool(ctx.params.get("json_out"), False):
        cmd.append("-j")
    return cmd, None


def _build_cdncheck(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    exe = _require_str(ctx.exe, "cdncheck binary is missing. Reinstall it from Downloads.")
    raw_lines = [line.strip() for line in _clean_text(ctx.params.get("targets"), 8000).splitlines() if line.strip()]
    if not raw_lines:
        raise ValueError("Enter at least one domain or IP.")
    for item in raw_lines:
        if not DOMAIN_RE.match(item) and not re.match(r"^[0-9a-fA-F:\.]+$", item):
            raise ValueError(f"Invalid target: {item}")
    tfile = _write_temp_lines(ctx.temp_dir, ctx.run_id, raw_lines)
    cmd = [exe, "-l", str(tfile), "-nc"]
    if _bool(ctx.params.get("resp"), True):
        cmd.append("-resp")
    return cmd, None


def _build_amass(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    exe = _require_str(ctx.exe, "Amass binary is missing. Reinstall it from Downloads.")
    domain = _clean_text(ctx.params.get("domain"), 253).lower()
    if not DOMAIN_RE.match(domain):
        raise ValueError("Enter a valid domain name.")
    timeout = _clamp_int(ctx.params.get("timeout"), 3, 1, 60)
    cmd = [exe, "enum", "-d", domain, "-timeout", str(timeout)]
    if _bool(ctx.params.get("passive"), True):
        cmd.append("-passive")
    return cmd, None


def _build_exiftool(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    exe = _require_str(ctx.exe, "ExifTool binary is missing. Reinstall it from Downloads.")
    target_path = ctx.upload_resolver(_clean_text(ctx.params.get("file_id"), 128))
    if not target_path or not target_path.exists():
        raise ValueError("Upload a file first before running ExifTool.")
    cmd = [exe]
    if _bool(ctx.params.get("group_names"), True):
        cmd.append("-G")
    if _bool(ctx.params.get("duplicates"), True):
        cmd.append("-a")
    if _bool(ctx.params.get("numeric"), False):
        cmd.append("-n")
    if _bool(ctx.params.get("json_out"), False):
        cmd.append("-j")
    cmd.extend(["--", str(target_path)])
    return cmd, None


def _build_gitleaks(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    exe = _require_str(ctx.exe, "Gitleaks binary is missing. Reinstall it from Downloads.")
    target_path = ctx.upload_resolver(_clean_text(ctx.params.get("file_id"), 128))
    if not target_path or not target_path.exists():
        raise ValueError("Upload a file first before running Gitleaks.")
    cmd = [exe, "dir", "--no-banner", "-v"]
    if _bool(ctx.params.get("redact"), True):
        cmd.append("--redact")
    cmd.extend(["--", str(target_path)])
    return cmd, None


def _build_spiderfoot(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    python_exe = _require_str(ctx.python_exe, "SpiderFoot Python venv is missing. Reinstall it from Downloads.")
    src_dir = _require_str(ctx.src_dir, "SpiderFoot sf.py was not found.")
    target = _clean_text(ctx.params.get("target"), 254)
    if not target or target.startswith("-") or not re.match(r"^[A-Za-z0-9_\[][A-Za-z0-9._@:\-\[\]]*$", target):
        raise ValueError("Enter a valid target (domain, IP, email, or username).")
    use_case = _clean_text(ctx.params.get("use_case") or "passive", 32)
    if use_case not in ("passive", "footprint", "investigate", "all"):
        use_case = "passive"
    sf_py = Path(src_dir) / "sf.py"
    if not sf_py.exists():
        raise ValueError("SpiderFoot sf.py was not found.")
    return [python_exe, str(sf_py), "-s", target, "-u", use_case, "-q"], Path(src_dir)


def _build_uncover(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    exe = _require_str(ctx.exe, "Uncover binary is missing. Reinstall it from Downloads.")
    query = _clean_text(ctx.params.get("query"), 512)
    if not query or query.startswith("-") or any(ord(c) < 32 or ord(c) == 127 for c in query):
        raise ValueError("Enter a valid search query (e.g. hostname:example.com).")
    engines = _clean_text(ctx.params.get("engines") or "shodan", 128).lower()
    if not SOURCE_LIST_RE.match(engines):
        raise ValueError("Engines must be comma-separated names (e.g. shodan,censys).")
    cmd = [exe, "-q", query, "-e", engines, "-l", str(_clamp_int(ctx.params.get("limit"), 50, 1, 1000)), "-nc"]
    if _bool(ctx.params.get("silent"), True):
        cmd.append("-silent")
    return cmd, None


def _build_chaos(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    exe = _require_str(ctx.exe, "Chaos Client binary is missing. Reinstall it from Downloads.")
    domain = _clean_text(ctx.params.get("domain"), 253).lower()
    if not DOMAIN_RE.match(domain):
        raise ValueError("Enter a valid domain name.")
    cmd = [exe, "-d", domain]
    if _bool(ctx.params.get("silent"), True):
        cmd.append("-silent")
    if _bool(ctx.params.get("count"), False):
        cmd.append("-count")
    return cmd, None


def _build_mosint(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    exe = _require_str(ctx.exe, "Mosint binary is missing. Reinstall it from Downloads.")
    email = _clean_text(ctx.params.get("email"), 254)
    if not EMAIL_RE.match(email):
        raise ValueError("Enter a valid email address.")
    return [exe, "scan", email], None


def _build_shodan(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    python_exe = _require_str(ctx.python_exe, "Shodan Python venv is missing. Reinstall it from Downloads.")
    action = _clean_text(ctx.params.get("action") or "host", 24).lower()
    if action not in ("host", "domain", "search", "count"):
        raise ValueError("Unsupported Shodan action.")
    target = _clean_text(ctx.params.get("target"), 256)
    if not target or any(ord(c) < 32 or ord(c) == 127 for c in target):
        raise ValueError("Enter an IP address, domain, or query.")
    limit = _clamp_int(ctx.params.get("limit"), 15, 1, 100)
    return [python_exe, "-c", _SHODAN_SCRIPT, action, target, str(limit)], None


def _build_greynoise(ctx: _CmdContext) -> tuple[list[str], Path | None]:
    python_exe = _require_str(ctx.python_exe, "GreyNoise Python venv is missing. Reinstall it from Downloads.")
    action = _clean_text(ctx.params.get("action") or "quick", 24).lower()
    if action not in ("quick", "ip", "riot"):
        raise ValueError("Unsupported GreyNoise mode.")
    ip = _clean_text(ctx.params.get("ip"), 64)
    if not re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", ip):
        raise ValueError("Enter a valid IPv4 address.")
    return [python_exe, "-c", _GREYNOISE_SCRIPT, action, ip], None


_COMMAND_BUILDERS: dict[str, Callable[[_CmdContext], tuple[list[str], Path | None]]] = {
    "sherlock": _build_sherlock,
    "maigret": _build_maigret,
    "enola": _build_enola,
    "socialscan": _build_socialscan,
    "instaloader": _build_instaloader,
    "holehe": _build_holehe,
    "h8mail": _build_h8mail,
    "phoneinfoga": _build_phoneinfoga,
    "ignorant": _build_ignorant,
    "asnmap": _build_asnmap,
    "yt-dlp": _build_yt_dlp,
    "ffmpeg": _build_ffmpeg,
    "faster-whisper": _build_faster_whisper,
    "imagehash": _build_imagehash,
    "subfinder": _build_subfinder,
    "assetfinder": _build_assetfinder,
    "dnsx": _build_dnsx,
    "httpx": _build_httpx,
    "katana": _build_katana,
    "gau": _build_gau,
    "photon": _build_photon,
    "theharvester": _build_theharvester,
    "tlsx": _build_tlsx,
    "cdncheck": _build_cdncheck,
    "amass": _build_amass,
    "exiftool": _build_exiftool,
    "gitleaks": _build_gitleaks,
    "spiderfoot": _build_spiderfoot,
    "uncover": _build_uncover,
    "chaos": _build_chaos,
    "mosint": _build_mosint,
    "shodan": _build_shodan,
    "greynoise": _build_greynoise,
}


def build_command(
    tool: ToolSpec,
    params: dict[str, Any],
    install_info: dict[str, Any],
    *,
    run_id: str,
    temp_dir: Path,
    outputs_dir: Path,
    upload_resolver: Any,
) -> tuple[list[str], Path | None]:
    """Validate parameters and return (argv_list, optional_cwd). Never uses shell=True."""
    builder = _COMMAND_BUILDERS.get(tool.id)
    if builder is None:
        raise ValueError(f"Tool '{tool.id}' does not use subprocess build_command.")
    ctx = _CmdContext(
        tool=tool,
        params=params,
        exe=install_info.get("executable") or None,
        python_exe=install_info.get("python") or None,
        src_dir=install_info.get("src_dir") or None,
        run_id=run_id,
        temp_dir=temp_dir,
        out_dir=outputs_dir / run_id,
        upload_resolver=upload_resolver,
    )
    cmd, cwd = builder(ctx)
    return wrap_script_command(cmd), cwd
