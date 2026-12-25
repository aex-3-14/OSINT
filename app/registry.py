"""Tool catalog and command builders for open-source, keyless-friendly OSINT tools.

No external tool source code is bundled here. Every non-builtin tool is downloaded
automatically at runtime from its official upstream release, repository, Go module, or PyPI.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import sys
from typing import Any

from .command_builders import (
    DOMAIN_RE,
    EMAIL_RE,
    HOST_OR_URL_RE,
    INSTAGRAM_USER_RE,
    PHONE_RE,
    SOURCE_LIST_RE,
    USERNAME_RE,
    _bool,
    _clamp_int,
    _clean_text,
    _normalize_url,
    _write_temp_lines,
    build_command,
    normalize_instagram_username,
    split_phone_e164,
)

__all__ = [
    "CATEGORIES",
    "DOMAIN_RE",
    "EMAIL_RE",
    "HOST_OR_URL_RE",
    "INSTAGRAM_USER_RE",
    "PHONE_RE",
    "SOURCE_LIST_RE",
    "TOOLS",
    "TOOL_MAP",
    "USERNAME_RE",
    "FieldSpec",
    "ToolSpec",
    "_bool",
    "_clamp_int",
    "_clean_text",
    "_normalize_url",
    "_write_temp_lines",
    "build_command",
    "get_tool",
    "normalize_instagram_username",
    "pinned_version_label",
    "resolve_tool_pin",
    "split_phone_e164",
]


def resolve_tool_pin(install_spec: dict[str, Any], py_version: tuple[int, int] | None = None) -> dict[str, str]:
    """Resolve the pinned version/tag/ref/commit for a tool, honoring optional Python-version pins."""
    py_ver = py_version if py_version is not None else (sys.version_info.major, sys.version_info.minor)
    resolved = {
        "version": str(install_spec.get("pinned_version") or "").strip(),
        "tag": str(install_spec.get("pinned_tag") or "").strip(),
        "ref": str(install_spec.get("pinned_ref") or "").strip(),
        "commit": str(install_spec.get("pinned_commit") or "").strip().lower(),
        "branch": str(install_spec.get("pinned_branch") or "").strip(),
    }
    py_pins = install_spec.get("python_pins")
    if isinstance(py_pins, list) and py_pins:
        ordered = sorted(
            (p for p in py_pins if isinstance(p, dict) and isinstance(p.get("min_python"), (list, tuple)) and len(p["min_python"]) >= 2),
            key=lambda p: (int(p["min_python"][0]), int(p["min_python"][1])),
            reverse=True,
        )
        chosen: dict[str, Any] | None = None
        for entry in ordered:
            mp = (int(entry["min_python"][0]), int(entry["min_python"][1]))
            if py_ver >= mp:
                chosen = entry
                break
        if chosen is None and ordered:
            chosen = ordered[-1]
        if chosen is not None:
            for key in ("version", "tag", "ref", "commit", "branch"):
                if key in chosen:
                    val = str(chosen.get(key) or "").strip()
                    resolved[key] = val.lower() if key == "commit" else val
    return resolved


def pinned_version_label(install_spec: dict[str, Any], py_version: tuple[int, int] | None = None) -> str:
    """Return a concise human-readable pin label for API/UI display."""
    pin = resolve_tool_pin(install_spec, py_version=py_version)
    if pin["tag"]:
        return pin["tag"]
    if pin["ref"]:
        return pin["ref"]
    if pin["version"]:
        return pin["version"]
    if pin["commit"]:
        return pin["commit"][:7]
    if pin["branch"]:
        return pin["branch"]
    return ""


CATEGORIES: list[dict[str, str]] = [
    {"id": "username", "name": "Username & Social", "icon": "user"},
    {"id": "email_phone", "name": "Email & Phone", "icon": "mail"},
    {"id": "domain_web", "name": "Domain, DNS & Web", "icon": "globe"},
    {"id": "network_ssl", "name": "IP, Network & SSL", "icon": "shield"},
    {"id": "metadata", "name": "Files & Image Geo", "icon": "file"},
    {"id": "automation", "name": "Automation Suite", "icon": "layers"},
    {"id": "byok", "name": "BYOK API Tools", "icon": "key"},
]


@dataclass(frozen=True)
class FieldSpec:
    name: str
    label: str
    kind: str  # text, textarea, number, select, checkbox, file
    default: Any = ""
    placeholder: str = ""
    required: bool = False
    help: str = ""
    options: list[dict[str, str]] = field(default_factory=list)
    min_value: int | None = None
    max_value: int | None = None


@dataclass(frozen=True)
class ToolSpec:
    id: str
    name: str
    category: str
    tagline: str
    description: str
    license: str
    repo_url: str
    homepage_url: str
    install_type: str  # builtin, pypi_venv, git_venv, github_release_zip, go_install, exiftool_zip
    install_spec: dict[str, Any]
    keyless_status: str  # full, optional_keys, byok
    keyless_note: str
    fields: list[FieldSpec]
    core: bool = True
    ask_before_download: bool = False
    byok_keys: list[str] = field(default_factory=list)
    byok_required: bool = False
    service_mode: bool = False
    goals: list[str] = field(default_factory=list)  # unified search goals this tool supports
    examples: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category,
            "tagline": self.tagline,
            "description": self.description,
            "license": self.license,
            "repo_url": self.repo_url,
            "homepage_url": self.homepage_url,
            "install_type": self.install_type,
            "install_source": self.install_spec.get("source_label", self.repo_url),
            "pinned_version": pinned_version_label(self.install_spec),
            "keyless_status": self.keyless_status,
            "keyless_note": self.keyless_note,
            "core": self.core,
            "ask_before_download": self.ask_before_download,
            "byok_keys": self.byok_keys,
            "byok_required": self.byok_required,
            "service_mode": self.service_mode,
            "goals": self.goals,
            "fields": [
                {
                    "name": f.name,
                    "label": f.label,
                    "kind": f.kind,
                    "default": f.default,
                    "placeholder": f.placeholder,
                    "required": f.required,
                    "help": f.help,
                    "options": f.options,
                    "min_value": f.min_value,
                    "max_value": f.max_value,
                }
                for f in self.fields
            ],
            "examples": self.examples,
        }


TOOLS: list[ToolSpec] = [
    # --- Username & Social ---
    ToolSpec(
        id="sherlock",
        name="Sherlock",
        category="username",
        tagline="Find social media accounts by username across 400+ public sites.",
        description="Checks public profile URLs across hundreds of social networks and developer platforms. Installed in an isolated Python venv from PyPI.",
        license="MIT",
        repo_url="https://github.com/sherlock-project/sherlock",
        homepage_url="https://github.com/sherlock-project/sherlock",
        install_type="pypi_venv",
        install_spec={
            "package": "sherlock-project",
            "pinned_version": "0.16.2",
            "exe_name": "sherlock",
            "module": "sherlock_project",
            "source_label": "PyPI: sherlock-project",
        },
        keyless_status="full",
        keyless_note="No API keys required.",
        goals=["usernames"],
        fields=[
            FieldSpec(name="username", label="Username(s)", kind="text", placeholder="octocat", required=True, help="Single username or space-separated list."),
            FieldSpec(name="timeout", label="Timeout per site (s)", kind="number", default=15, min_value=3, max_value=120),
            FieldSpec(name="print_found", label="Show only found profiles", kind="checkbox", default=True),
            FieldSpec(name="nsfw", label="Include NSFW sites", kind="checkbox", default=False),
        ],
        examples=[{"label": "octocat", "params": {"username": "octocat", "timeout": 15, "print_found": True}}],
    ),
    ToolSpec(
        id="maigret",
        name="Maigret",
        category="username",
        tagline="Collect a username dossier across thousands of sites with HTML reports.",
        description="Extended username OSINT tool forked from Sherlock with recursive parsing and standalone HTML reports.",
        license="MIT",
        repo_url="https://github.com/soxoj/maigret",
        homepage_url="https://github.com/soxoj/maigret",
        install_type="pypi_venv",
        install_spec={
            "package": "maigret",
            "pinned_version": "0.6.7",
            "exe_name": "maigret",
            "module": "maigret",
            "source_label": "PyPI: maigret",
        },
        keyless_status="full",
        keyless_note="No API keys required.",
        goals=["usernames"],
        fields=[
            FieldSpec(name="username", label="Username", kind="text", placeholder="octocat", required=True),
            FieldSpec(name="top_sites", label="Top sites to check", kind="number", default=150, min_value=10, max_value=5000),
            FieldSpec(name="timeout", label="Timeout (s)", kind="number", default=15, min_value=3, max_value=120),
            FieldSpec(name="html_report", label="Generate HTML report", kind="checkbox", default=True),
        ],
        examples=[{"label": "octocat (top 100)", "params": {"username": "octocat", "top_sites": 100, "timeout": 15, "html_report": True}}],
    ),
    ToolSpec(
        id="enola",
        name="Enola",
        category="username",
        tagline="Fast Go-based username lookup across public social platforms.",
        description="High-speed compiled Go alternative to Sherlock for rapid username triage across social networks.",
        license="MIT",
        repo_url="https://github.com/TheYahya/enola",
        homepage_url="https://github.com/TheYahya/enola",
        install_type="github_release_zip",
        install_spec={
            "repo": "TheYahya/enola",
            "pinned_tag": "v1.0.0",
            "exe_name": "enola.exe",
            "asset_patterns": [r"windows[_-]amd64\.(zip|tar\.gz)$", r"windows.*amd64\.(zip|tar\.gz)$"],
            "go_package": "github.com/theyahya/enola/cmd/enola@v1.0.0",
            "source_label": "GitHub / Go: theyahya/enola",
        },
        keyless_status="full",
        keyless_note="No API keys required.",
        goals=["usernames"],
        fields=[
            FieldSpec(name="username", label="Username", kind="text", placeholder="octocat", required=True),
        ],
        examples=[{"label": "octocat", "params": {"username": "octocat"}}],
    ),
    ToolSpec(
        id="socialscan",
        name="Socialscan",
        category="username",
        tagline="High-precision username and email checks via public signup APIs.",
        description="Queries signup/registration endpoints directly for very low false-positive rates on major platforms.",
        license="MPL-2.0",
        repo_url="https://github.com/iojw/socialscan",
        homepage_url="https://github.com/iojw/socialscan",
        install_type="pypi_venv",
        install_spec={
            "package": "socialscan",
            "pinned_version": "2.0.1",
            "exe_name": "socialscan",
            "module": "socialscan",
            "source_label": "PyPI: socialscan",
        },
        keyless_status="full",
        keyless_note="No API keys required.",
        goals=["usernames", "emails"],
        fields=[
            FieldSpec(name="query", label="Username or Email", kind="text", placeholder="octocat or name@example.com", required=True),
            FieldSpec(name="show_urls", label="Show profile URLs", kind="checkbox", default=True),
        ],
        examples=[{"label": "octocat", "params": {"query": "octocat", "show_urls": True}}],
    ),
    ToolSpec(
        id="instaloader",
        name="Instaloader",
        category="username",
        tagline="Collect public Instagram profile metadata, bio links, mentions, and post geotags.",
        description="Queries public Instagram profiles via instaloader/instaloader (MIT) in an isolated Python venv. Extracts profile metadata, self-declared bio URLs/emails/@mentions, and optional post metadata or media.",
        license="MIT",
        repo_url="https://github.com/instaloader/instaloader",
        homepage_url="https://instaloader.github.io/",
        install_type="pypi_venv",
        install_spec={
            "package": "instaloader",
            "pinned_version": "4.16.1",
            "exe_name": "instaloader",
            "module": "instaloader",
            "source_label": "PyPI: instaloader",
        },
        keyless_status="full",
        keyless_note="Public profiles work keyless; Instagram may rate-limit anonymous requests.",
        goals=["usernames"],
        fields=[
            FieldSpec(name="username", label="Instagram Username or Profile URL", kind="text", placeholder="instagram", required=True, help="Instagram handle (without @) or public profile URL."),
            FieldSpec(
                name="mode",
                label="Collection Mode",
                kind="select",
                default="profile",
                options=[
                    {"value": "profile", "label": "Profile metadata only (fast)"},
                    {"value": "posts_meta", "label": "Profile + recent posts metadata"},
                    {"value": "download_media", "label": "Profile + download recent media"},
                ],
            ),
            FieldSpec(name="max_posts", label="Max recent posts", kind="number", default=10, min_value=0, max_value=30, help="Max recent posts to inspect/download when mode includes posts."),
            FieldSpec(name="include_bio_links", label="Extract bio emails, URLs & @mentions", kind="checkbox", default=True),
        ],
        examples=[{"label": "Public profile", "params": {"username": "instagram", "mode": "profile", "max_posts": 0, "include_bio_links": True}}],
    ),

    # --- Email & Phone ---
    ToolSpec(
        id="holehe",
        name="Holehe",
        category="email_phone",
        tagline="Check which public services have an email address registered.",
        description="Queries public registration/recovery endpoints across 120+ sites without sending alert emails.",
        license="GPL-3.0",
        repo_url="https://github.com/megadose/holehe",
        homepage_url="https://github.com/megadose/holehe",
        install_type="pypi_venv",
        install_spec={
            "package": "holehe",
            "pinned_version": "1.60.3",
            "exe_name": "holehe",
            "module": "holehe",
            "source_label": "PyPI: holehe",
        },
        keyless_status="full",
        keyless_note="No API keys required.",
        goals=["emails"],
        fields=[
            FieldSpec(name="email", label="Email Address", kind="text", placeholder="name@example.com", required=True),
            FieldSpec(name="only_used", label="Show only registered sites", kind="checkbox", default=True),
            FieldSpec(name="timeout", label="Timeout (s)", kind="number", default=10, min_value=3, max_value=60),
        ],
    ),
    ToolSpec(
        id="h8mail",
        name="h8mail",
        category="email_phone",
        tagline="Email OSINT and public breach reference helper.",
        description="BSD-licensed email OSINT tool supporting keyless public checks plus optional breach-API or local dataset lookups.",
        license="BSD-3-Clause",
        repo_url="https://github.com/khast3x/h8mail",
        homepage_url="https://github.com/khast3x/h8mail",
        install_type="pypi_venv",
        install_spec={
            "package": "h8mail",
            "pinned_version": "2.5.6",
            "exe_name": "h8mail",
            "module": "h8mail",
            "source_label": "PyPI: h8mail",
        },
        keyless_status="optional_keys",
        keyless_note="Basic keyless lookup works out of the box; optional HIBP key expands coverage.",
        byok_keys=["HIBP_API_KEY"],
        goals=["emails"],
        fields=[
            FieldSpec(name="email", label="Email Address", kind="text", placeholder="name@example.com", required=True),
            FieldSpec(name="loose", label="Loose matching (-l)", kind="checkbox", default=False),
        ],
    ),
    ToolSpec(
        id="phoneinfoga",
        name="PhoneInfoga",
        category="email_phone",
        tagline="Country, carrier, line type, and footprint clues for phone numbers.",
        description="Compiled Go binary for offline libphonenumber parsing and search-footprint generation.",
        license="GPL-3.0",
        repo_url="https://github.com/sundowndev/phoneinfoga",
        homepage_url="https://sundowndev.github.io/phoneinfoga/",
        install_type="github_release_zip",
        install_spec={
            "repo": "sundowndev/phoneinfoga",
            "pinned_tag": "v2.11.0",
            "exe_name": "phoneinfoga.exe",
            "asset_patterns": [r"windows.*x86_64\.(zip|tar\.gz)$", r"windows.*amd64\.(zip|tar\.gz)$", r"windows.*\.(zip|tar\.gz)$"],
            "go_package": "github.com/sundowndev/phoneinfoga/v2/cmd/phoneinfoga@v2.11.0",
            "source_label": "GitHub Releases: sundowndev/phoneinfoga",
        },
        keyless_status="optional_keys",
        keyless_note="Local parsing works keyless; optional Numverify key enriches carrier data.",
        byok_keys=["NUMVERIFY_API_KEY"],
        fields=[
            FieldSpec(name="number", label="Phone Number", kind="text", placeholder="+14155552671", required=True, help="International E.164 format starting with +."),
        ],
        examples=[{"label": "Sample US number", "params": {"number": "+14155552671"}}],
    ),
    ToolSpec(
        id="ignorant",
        name="Ignorant",
        category="email_phone",
        tagline="Check which public services have a phone number registered.",
        description="Phone-number counterpart to Holehe (megadose/ignorant). Checks public account existence without notifying the target. Installed in an isolated Python venv.",
        license="GPL-3.0",
        repo_url="https://github.com/megadose/ignorant",
        homepage_url="https://github.com/megadose/ignorant",
        install_type="pypi_venv",
        install_spec={
            "package": "ignorant",
            "pinned_version": "1.2",
            "exe_name": "ignorant",
            "module": "ignorant",
            "source_label": "PyPI: ignorant",
        },
        keyless_status="full",
        keyless_note="No API keys required (subject to upstream rate limits).",
        goals=["phones"],
        fields=[
            FieldSpec(name="number", label="Phone Number", kind="text", placeholder="+33644637111", required=True, help="Full E.164 number (+CC...) or local subscriber digits with Country Code below."),
            FieldSpec(name="country_code", label="Country Code (optional override)", kind="text", placeholder="Auto from +E.164 (e.g. 33, 1, 998)", help="Digits only without +. Leave blank when Phone Number starts with +."),
        ],
        examples=[{"label": "Sample FR format", "params": {"number": "+33644637111", "country_code": ""}}],
    ),

    # --- Domain, DNS & Web ---
    ToolSpec(
        id="subfinder",
        name="Subfinder",
        category="domain_web",
        tagline="Fast passive subdomain discovery from public CT and DNS sources.",
        description="ProjectDiscovery's passive subdomain enumeration tool using public sources by default.",
        license="MIT",
        repo_url="https://github.com/projectdiscovery/subfinder",
        homepage_url="https://docs.projectdiscovery.io/tools/subfinder",
        install_type="github_release_zip",
        install_spec={
            "repo": "projectdiscovery/subfinder",
            "pinned_tag": "v2.17.0",
            "exe_name": "subfinder.exe",
            "asset_patterns": [r"windows_amd64\.zip$", r"windows.*amd64\.zip$"],
            "go_package": "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0",
            "source_label": "GitHub Releases: projectdiscovery/subfinder",
        },
        keyless_status="optional_keys",
        keyless_note="Default passive sources work keyless; extra provider keys optional.",
        byok_keys=["SHODAN_API_KEY", "GITHUB_TOKEN", "PDCP_API_KEY"],
        goals=["subdomains"],
        fields=[
            FieldSpec(name="domain", label="Target Domain", kind="text", placeholder="example.com", required=True),
            FieldSpec(name="all_sources", label="Query all passive sources", kind="checkbox", default=False),
            FieldSpec(name="recursive", label="Recursive enumeration", kind="checkbox", default=False),
            FieldSpec(name="silent", label="Silent output", kind="checkbox", default=False),
        ],
        examples=[{"label": "example.com", "params": {"domain": "example.com", "silent": True}}],
    ),
    ToolSpec(
        id="assetfinder",
        name="Assetfinder",
        category="domain_web",
        tagline="Find related domains and subdomains passively from public sources.",
        description="Lightweight Go tool by tomnomnom for quick passive subdomain discovery. Built directly from official Go module.",
        license="MIT",
        repo_url="https://github.com/tomnomnom/assetfinder",
        homepage_url="https://github.com/tomnomnom/assetfinder",
        install_type="go_install",
        install_spec={
            "exe_name": "assetfinder.exe",
            "go_package": "github.com/tomnomnom/assetfinder@v0.1.1",
            "pinned_version": "v0.1.1",
            "source_label": "Go module: tomnomnom/assetfinder",
        },
        keyless_status="full",
        keyless_note="No API keys required.",
        goals=["subdomains"],
        fields=[
            FieldSpec(name="domain", label="Target Domain", kind="text", placeholder="example.com", required=True),
            FieldSpec(name="subs_only", label="Subdomains of target only", kind="checkbox", default=True),
        ],
        examples=[{"label": "example.com", "params": {"domain": "example.com", "subs_only": True}}],
    ),
    ToolSpec(
        id="dnsx",
        name="dnsx",
        category="domain_web",
        tagline="Fast bulk DNS resolution and record enumeration.",
        description="Resolves hostnames and retrieves A, AAAA, CNAME, MX, TXT, and NS records quickly.",
        license="MIT",
        repo_url="https://github.com/projectdiscovery/dnsx",
        homepage_url="https://docs.projectdiscovery.io/tools/dnsx",
        install_type="github_release_zip",
        install_spec={
            "repo": "projectdiscovery/dnsx",
            "pinned_tag": "v1.3.1",
            "exe_name": "dnsx.exe",
            "asset_patterns": [r"windows_amd64\.zip$", r"windows.*amd64\.zip$"],
            "go_package": "github.com/projectdiscovery/dnsx/cmd/dnsx@v1.3.1",
            "source_label": "GitHub Releases: projectdiscovery/dnsx",
        },
        keyless_status="full",
        keyless_note="No API keys required.",
        goals=["domain_intel"],
        fields=[
            FieldSpec(name="targets", label="Hosts / Domains (one per line)", kind="textarea", placeholder="example.com\nwww.example.com", required=True),
            FieldSpec(name="rec_a", label="A records", kind="checkbox", default=True),
            FieldSpec(name="rec_aaaa", label="AAAA records", kind="checkbox", default=True),
            FieldSpec(name="rec_cname", label="CNAME records", kind="checkbox", default=True),
            FieldSpec(name="rec_mx", label="MX records", kind="checkbox", default=True),
            FieldSpec(name="rec_txt", label="TXT records", kind="checkbox", default=True),
            FieldSpec(name="rec_ns", label="NS records", kind="checkbox", default=True),
        ],
        examples=[{"label": "example.com", "params": {"targets": "example.com", "rec_a": True, "rec_mx": True, "rec_ns": True}}],
    ),
    ToolSpec(
        id="httpx",
        name="httpx",
        category="domain_web",
        tagline="Probe HTTP/HTTPS hosts for status codes, titles, and tech stacks.",
        description="Fast HTTP toolkit by ProjectDiscovery for checking live web services and redirects.",
        license="MIT",
        repo_url="https://github.com/projectdiscovery/httpx",
        homepage_url="https://docs.projectdiscovery.io/tools/httpx",
        install_type="github_release_zip",
        install_spec={
            "repo": "projectdiscovery/httpx",
            "pinned_tag": "v1.13.1",
            "exe_name": "httpx.exe",
            "asset_patterns": [r"windows_amd64\.zip$", r"windows.*amd64\.zip$"],
            "go_package": "github.com/projectdiscovery/httpx/cmd/httpx@v1.13.1",
            "source_label": "GitHub Releases: projectdiscovery/httpx",
        },
        keyless_status="full",
        keyless_note="No API keys required.",
        goals=["domain_intel"],
        fields=[
            FieldSpec(name="targets", label="Hosts / URLs (one per line)", kind="textarea", placeholder="https://example.com", required=True),
            FieldSpec(name="status_code", label="Status code (-sc)", kind="checkbox", default=True),
            FieldSpec(name="title", label="Page title (-title)", kind="checkbox", default=True),
            FieldSpec(name="tech_detect", label="Detect tech (-tech-detect)", kind="checkbox", default=True),
            FieldSpec(name="content_length", label="Content length (-cl)", kind="checkbox", default=False),
            FieldSpec(name="follow_redirects", label="Follow redirects", kind="checkbox", default=True),
        ],
        examples=[{"label": "example.com", "params": {"targets": "https://example.com", "status_code": True, "title": True, "tech_detect": True}}],
    ),
    ToolSpec(
        id="katana",
        name="Katana",
        category="domain_web",
        tagline="Fast web crawler and JavaScript endpoint extractor.",
        description="ProjectDiscovery's next-generation crawler for discovering live links and endpoints.",
        license="MIT",
        repo_url="https://github.com/projectdiscovery/katana",
        homepage_url="https://docs.projectdiscovery.io/tools/katana",
        install_type="github_release_zip",
        install_spec={
            "repo": "projectdiscovery/katana",
            "pinned_tag": "v1.9.0",
            "exe_name": "katana.exe",
            "asset_patterns": [r"windows_amd64\.zip$", r"windows.*amd64\.zip$"],
            "go_package": "github.com/projectdiscovery/katana/cmd/katana@v1.9.0",
            "source_label": "GitHub Releases: projectdiscovery/katana",
        },
        keyless_status="full",
        keyless_note="No API keys required.",
        goals=["urls"],
        fields=[
            FieldSpec(name="url", label="Target URL or Domain", kind="text", placeholder="https://example.com", required=True),
            FieldSpec(name="depth", label="Crawl depth (-d)", kind="number", default=2, min_value=1, max_value=5),
            FieldSpec(name="js_crawl", label="Parse JS endpoints (-jc)", kind="checkbox", default=True),
        ],
        examples=[{"label": "example.com", "params": {"url": "https://example.com", "depth": 2, "js_crawl": True}}],
    ),
    ToolSpec(
        id="gau",
        name="GAU (GetAllUrls)",
        category="domain_web",
        tagline="Fetch historical URLs from Wayback, Common Crawl, OTX, and URLScan.",
        description="Retrieves known archived URLs and subdomains for a domain from public web archives.",
        license="MIT",
        repo_url="https://github.com/lc/gau",
        homepage_url="https://github.com/lc/gau",
        install_type="github_release_zip",
        install_spec={
            "repo": "lc/gau",
            "pinned_tag": "v2.2.4",
            "exe_name": "gau.exe",
            "asset_patterns": [r"windows_amd64\.zip$", r"windows.*amd64\.zip$"],
            "go_package": "github.com/lc/gau/v2/cmd/gau@v2.2.4",
            "source_label": "GitHub Releases: lc/gau",
        },
        keyless_status="full",
        keyless_note="No API keys required.",
        goals=["urls", "subdomains"],
        fields=[
            FieldSpec(name="domain", label="Target Domain", kind="text", placeholder="example.com", required=True),
            FieldSpec(name="subs", label="Include subdomains (--subs)", kind="checkbox", default=True),
            FieldSpec(name="threads", label="Threads", kind="number", default=3, min_value=1, max_value=10),
        ],
        examples=[{"label": "example.com", "params": {"domain": "example.com", "subs": True, "threads": 3}}],
    ),
    ToolSpec(
        id="photon",
        name="Photon",
        category="domain_web",
        tagline="OSINT web crawler extracting URLs, emails, files, and endpoints.",
        description="Fast Python crawler designed for OSINT gathering of links, assets, and public endpoints.",
        license="GPL-3.0",
        repo_url="https://github.com/s0md3v/Photon",
        homepage_url="https://github.com/s0md3v/Photon",
        install_type="git_venv",
        install_spec={
            "repo_url": "https://github.com/s0md3v/Photon.git",
            "pinned_commit": "eab9933d2fe320088da53a16b5153eba381e2f4d",
            "entry_script": "photon.py",
            "requirements_file": "requirements.txt",
            "pip_install_mode": "requirements",
            "source_label": "GitHub: s0md3v/Photon",
        },
        keyless_status="full",
        keyless_note="No API keys required.",
        goals=["urls"],
        fields=[
            FieldSpec(name="url", label="Target URL", kind="text", placeholder="https://example.com", required=True),
            FieldSpec(name="level", label="Crawl depth (-l)", kind="number", default=2, min_value=1, max_value=4),
            FieldSpec(name="only_urls", label="URLs only (--only-urls)", kind="checkbox", default=True),
        ],
        examples=[{"label": "example.com", "params": {"url": "https://example.com", "level": 2, "only_urls": True}}],
    ),
    ToolSpec(
        id="theharvester",
        name="theHarvester",
        category="domain_web",
        tagline="Collect public emails, hosts, and subdomains from search and CT logs.",
        description="Classic OSINT domain reconnaissance tool installed into an isolated Python venv from GitHub.",
        license="GPL-2.0",
        repo_url="https://github.com/laramies/theHarvester",
        homepage_url="https://github.com/laramies/theHarvester",
        install_type="git_venv",
        install_spec={
            "repo_url": "https://github.com/laramies/theHarvester.git",
            "pinned_ref": "4.11.1",
            "pinned_commit": "fd832dee7936458a4f6e2029bf37ba6797228676",
            "python_pins": [
                {"min_python": (3, 12), "ref": "4.11.1", "commit": "fd832dee7936458a4f6e2029bf37ba6797228676"},
                {"min_python": (3, 11), "ref": "4.8.0", "commit": "703a94754ec04b99a8ee4787ea2a492974e1cb9c"},
                {"min_python": (3, 10), "ref": "4.6.0", "commit": "d36e326f7738c821900332af3f058c60e69149a3"},
            ],
            "exe_name": "theHarvester",
            "module": "theHarvester",
            "pip_install_mode": "editable_or_dot",
            "source_label": "GitHub: laramies/theHarvester",
        },
        keyless_status="optional_keys",
        keyless_note="Default sources (crtsh, duckduckgo, hackertarget, rapiddns) are keyless.",
        byok_keys=["SHODAN_API_KEY", "CENSYS_API_ID", "CENSYS_API_SECRET", "HUNTER_API_KEY", "OTX_API_KEY"],
        goals=["subdomains", "emails"],
        fields=[
            FieldSpec(name="domain", label="Target Domain", kind="text", placeholder="example.com", required=True),
            FieldSpec(name="sources", label="Sources (-b, comma-separated)", kind="text", default="crtsh,duckduckgo,hackertarget,rapiddns", required=True),
            FieldSpec(name="limit", label="Result limit (-l)", kind="number", default=100, min_value=10, max_value=2000),
        ],
    ),

    # --- IP, Network & SSL ---
    ToolSpec(
        id="rdap-inspector",
        name="RDAP / DNS / TLS Inspector",
        category="network_ssl",
        tagline="Built-in pure-stdlib domain, IP, DoH DNS, WHOIS, and TLS lookup.",
        description="Runs immediately with zero downloads using Python's standard library and public keyless endpoints (rdap.org, DoH, WHOIS, TLS).",
        license="Built-in (MIT)",
        repo_url="https://about.rdap.org/",
        homepage_url="https://rdap.org/",
        install_type="builtin",
        install_spec={"source_label": "Python standard library"},
        keyless_status="full",
        keyless_note="100% keyless public standards.",
        goals=["domain_intel"],
        fields=[
            FieldSpec(name="target", label="Domain, IP, or Host", kind="text", placeholder="example.com or 1.1.1.1", required=True),
            FieldSpec(
                name="mode",
                label="Lookup Mode",
                kind="select",
                default="all",
                options=[
                    {"value": "all", "label": "All (RDAP + DNS + TLS + WHOIS)"},
                    {"value": "rdap", "label": "RDAP Registration Data"},
                    {"value": "dns", "label": "DNS Records (DoH)"},
                    {"value": "tls", "label": "TLS Certificate"},
                    {"value": "whois", "label": "Raw WHOIS (port 43)"},
                ],
            ),
            FieldSpec(name="port", label="TLS Port", kind="number", default=443, min_value=1, max_value=65535),
        ],
        examples=[
            {"label": "example.com", "params": {"target": "example.com", "mode": "all", "port": 443}},
            {"label": "1.1.1.1", "params": {"target": "1.1.1.1", "mode": "rdap", "port": 443}},
        ],
    ),
    ToolSpec(
        id="tlsx",
        name="tlsx",
        category="network_ssl",
        tagline="Extract TLS certificates, SANs, CNs, versions, and expiry flags.",
        description="Fast TLS data collection toolkit by ProjectDiscovery for inspecting certificates and alternate names.",
        license="MIT",
        repo_url="https://github.com/projectdiscovery/tlsx",
        homepage_url="https://docs.projectdiscovery.io/tools/tlsx",
        install_type="github_release_zip",
        install_spec={
            "repo": "projectdiscovery/tlsx",
            "pinned_tag": "v1.5.0",
            "exe_name": "tlsx.exe",
            "asset_patterns": [r"windows_amd64\.zip$", r"windows.*amd64\.zip$"],
            "go_package": "github.com/projectdiscovery/tlsx/cmd/tlsx@v1.5.0",
            "source_label": "GitHub Releases: projectdiscovery/tlsx",
        },
        keyless_status="full",
        keyless_note="No API keys required.",
        goals=["domain_intel"],
        fields=[
            FieldSpec(name="host", label="Host or IP", kind="text", placeholder="example.com", required=True),
            FieldSpec(name="port", label="Port", kind="number", default=443, min_value=1, max_value=65535),
            FieldSpec(name="san", label="Show SANs (-san)", kind="checkbox", default=True),
            FieldSpec(name="cn", label="Show Common Name (-cn)", kind="checkbox", default=True),
            FieldSpec(name="json_out", label="JSON output (-j)", kind="checkbox", default=False),
        ],
        examples=[{"label": "example.com:443", "params": {"host": "example.com", "port": 443, "san": True, "cn": True}}],
    ),
    ToolSpec(
        id="cdncheck",
        name="cdncheck",
        category="network_ssl",
        tagline="Identify CDN, WAF, and cloud providers for domains and IPs.",
        description="ProjectDiscovery utility classifying hosts/IPs against public CDN, cloud, and WAF ranges.",
        license="MIT",
        repo_url="https://github.com/projectdiscovery/cdncheck",
        homepage_url="https://github.com/projectdiscovery/cdncheck",
        install_type="github_release_zip",
        install_spec={
            "repo": "projectdiscovery/cdncheck",
            "pinned_tag": "v1.4.0",
            "exe_name": "cdncheck.exe",
            "asset_patterns": [r"windows_amd64\.zip$", r"windows.*amd64\.zip$"],
            "go_package": "github.com/projectdiscovery/cdncheck/cmd/cdncheck@v1.4.0",
            "source_label": "GitHub Releases: projectdiscovery/cdncheck",
        },
        keyless_status="full",
        keyless_note="No API keys required.",
        goals=["domain_intel"],
        fields=[
            FieldSpec(name="targets", label="Domains or IPs (one per line)", kind="textarea", placeholder="example.com\n1.1.1.1", required=True),
            FieldSpec(name="resp", label="Show provider details (-resp)", kind="checkbox", default=True),
        ],
        examples=[{"label": "example.com", "params": {"targets": "example.com", "resp": True}}],
    ),
    ToolSpec(
        id="asnmap",
        name="ASNmap",
        category="network_ssl",
        tagline="Passive org/domain/IP to ASN and CIDR netblock attribution.",
        description="ProjectDiscovery's passive ASN mapper linking organizations, domains, ASNs, and IP addresses to CIDR ranges without active scanning.",
        license="MIT",
        repo_url="https://github.com/projectdiscovery/asnmap",
        homepage_url="https://docs.projectdiscovery.io/tools/asnmap",
        install_type="github_release_zip",
        install_spec={
            "repo": "projectdiscovery/asnmap",
            "pinned_tag": "v1.2.0",
            "exe_name": "asnmap.exe",
            "asset_patterns": [r"windows_amd64\.zip$", r"windows.*amd64\.zip$"],
            "go_package": "github.com/projectdiscovery/asnmap/cmd/asnmap@v1.2.0",
            "source_label": "GitHub Releases: projectdiscovery/asnmap",
        },
        keyless_status="optional_keys",
        keyless_note="Supports passive ASN/CIDR mapping; optional PDCP_API_KEY improves quota/access.",
        byok_keys=["PDCP_API_KEY"],
        goals=["domain_intel"],
        fields=[
            FieldSpec(
                name="target_kind",
                label="Input Type",
                kind="select",
                default="domain",
                options=[
                    {"value": "domain", "label": "Domain (-d)"},
                    {"value": "ip", "label": "IP Address (-i)"},
                    {"value": "org", "label": "Organization (-org)"},
                    {"value": "asn", "label": "ASN (-a)"},
                ],
            ),
            FieldSpec(name="target", label="Target", kind="text", placeholder="example.com, 1.1.1.1, CLOUDFLARE, or AS13335", required=True),
            FieldSpec(name="json_out", label="JSON output (-j)", kind="checkbox", default=False),
            FieldSpec(name="v6", label="Include IPv6 CIDRs (-v6)", kind="checkbox", default=False),
            FieldSpec(name="silent", label="Silent output (-silent)", kind="checkbox", default=True),
        ],
        examples=[
            {"label": "cloudflare.com", "params": {"target_kind": "domain", "target": "cloudflare.com", "silent": True}},
            {"label": "AS13335", "params": {"target_kind": "asn", "target": "AS13335", "silent": True}},
        ],
    ),
    ToolSpec(
        id="amass",
        name="OWASP Amass",
        category="network_ssl",
        tagline="Passive attack surface mapping and domain asset discovery.",
        description="OWASP's Go-based domain and network mapping engine. Runs in passive mode by default.",
        license="Apache-2.0",
        repo_url="https://github.com/owasp-amass/amass",
        homepage_url="https://github.com/owasp-amass/amass",
        install_type="github_release_zip",
        install_spec={
            "repo": "owasp-amass/amass",
            "pinned_tag": "v5.1.3",
            "exe_name": "amass.exe",
            "asset_patterns": [r"windows_amd64\.(zip|tar\.gz)$", r"windows.*amd64\.(zip|tar\.gz)$", r"windows.*\.(zip|tar\.gz)$"],
            "go_package": "github.com/owasp-amass/amass/v5/cmd/amass@v5.1.3",
            "source_label": "GitHub Releases: owasp-amass/amass",
        },
        keyless_status="optional_keys",
        keyless_note="Works out of the box with free public sources; optional keys expand coverage.",
        goals=["subdomains"],
        fields=[
            FieldSpec(name="domain", label="Target Domain", kind="text", placeholder="example.com", required=True),
            FieldSpec(name="passive", label="Passive mode only (-passive)", kind="checkbox", default=True),
            FieldSpec(name="timeout", label="Timeout (minutes)", kind="number", default=3, min_value=1, max_value=60),
        ],
    ),

    # --- Files & Image Geo ---
    ToolSpec(
        id="image-locator",
        name="Image Locator",
        category="metadata",
        tagline="Extract GPS EXIF metadata and offline map links — zero backend OSM requests.",
        description=(
            "Built-in 100% local photo metadata locator. Extracts GPS coordinates using ExifTool (or pure-stdlib JPEG fallback), "
            "builds offline map links you open manually in your browser, and never calls OpenStreetMap/Nominatim from the backend."
        ),
        license="Built-in (MIT)",
        repo_url="https://github.com/exiftool/exiftool",
        homepage_url="https://exiftool.org/",
        install_type="builtin",
        install_spec={"source_label": "Built-in local EXIF + offline map links"},
        keyless_status="full",
        keyless_note="100% local and keyless. Image and coordinates never leave your machine.",
        goals=["image_location"],
        fields=[
            FieldSpec(name="file_id", label="Image File", kind="file", required=True, help="JPEG/PNG/HEIC/TIFF/RAW — stored locally only."),
        ],
    ),
    ToolSpec(
        id="geoclip",
        name="GeoCLIP (AI Geo)",
        category="metadata",
        tagline="Predict where any photo was taken worldwide — even with zero EXIF.",
        description=(
            "Open-source NeurIPS 2023 PyTorch model (VicenteVivan/geo-clip, MIT) that predicts top-K GPS coordinates locally from visual clues. "
            "Pairs with OSV-5M (MIT weights only) in Geo-Photo Studio. Zero OSM/Nominatim backend requests."
        ),
        license="MIT",
        repo_url="https://github.com/VicenteVivan/geo-clip",
        homepage_url="https://github.com/VicenteVivan/geo-clip",
        install_type="pypi_venv",
        install_spec={
            "package": "geoclip",
            "pinned_version": "1.3.0",
            "python_pins": [
                {"min_python": (3, 11), "version": "1.3.0"},
                {"min_python": (3, 10), "version": "1.2.3"},
            ],
            "exe_name": "python",
            "module": "geoclip",
            "install_timeout": 900,
            "source_label": "PyPI: geoclip (PyTorch)",
        },
        keyless_status="full",
        keyless_note="Runs 100% locally on CPU after downloading MIT weights. No API keys and no OSM backend requests.",
        core=False,
        goals=["image_location"],
        fields=[
            FieldSpec(name="file_id", label="Image File", kind="file", required=True, help="Works even on screenshots or EXIF-stripped photos."),
            FieldSpec(name="top_k", label="Top predictions", kind="number", default=5, min_value=1, max_value=10),
        ],
    ),
    ToolSpec(
        id="exiftool",
        name="ExifTool",
        category="metadata",
        tagline="Inspect EXIF, GPS, XMP, PDF, Office, and media metadata offline.",
        description="Official standalone Windows build from exiftool.org / SourceForge. Runs 100% offline.",
        license="Artistic / GPL",
        repo_url="https://github.com/exiftool/exiftool",
        homepage_url="https://exiftool.org/",
        install_type="exiftool_zip",
        install_spec={
            "exe_name": "exiftool.exe",
            "pinned_version": "13.71",
            "source_label": "exiftool.org / SourceForge ZIP",
        },
        keyless_status="full",
        keyless_note="100% offline local analysis.",
        fields=[
            FieldSpec(name="file_id", label="File to inspect", kind="file", required=True, help="Stored locally in data/uploads/ only."),
            FieldSpec(name="group_names", label="Show group names (-G)", kind="checkbox", default=True),
            FieldSpec(name="duplicates", label="Allow duplicate tags (-a)", kind="checkbox", default=True),
            FieldSpec(name="numeric", label="Numeric GPS/values (-n)", kind="checkbox", default=False),
            FieldSpec(name="json_out", label="JSON output (-j)", kind="checkbox", default=False),
        ],
    ),
    ToolSpec(
        id="gitleaks",
        name="Gitleaks",
        category="metadata",
        tagline="Scan uploaded files for hardcoded secrets, tokens, and API keys.",
        description="Fast Go scanner for detecting accidental secrets in local files offline.",
        license="MIT",
        repo_url="https://github.com/gitleaks/gitleaks",
        homepage_url="https://gitleaks.io/",
        install_type="github_release_zip",
        install_spec={
            "repo": "gitleaks/gitleaks",
            "pinned_tag": "v8.30.1",
            "exe_name": "gitleaks.exe",
            "asset_patterns": [r"windows_x64\.zip$", r"windows.*x64\.(zip|tar\.gz)$", r"windows.*amd64\.(zip|tar\.gz)$"],
            "go_package": "github.com/gitleaks/gitleaks/v8@v8.30.1",
            "source_label": "GitHub Releases: gitleaks/gitleaks",
        },
        keyless_status="full",
        keyless_note="100% offline local file analysis.",
        fields=[
            FieldSpec(name="file_id", label="File to scan", kind="file", required=True, help="Analyzed locally; never uploaded."),
            FieldSpec(name="redact", label="Redact secret values (--redact)", kind="checkbox", default=True),
        ],
    ),
    ToolSpec(
        id="yt-dlp",
        name="yt-dlp",
        category="metadata",
        tagline="Download video, audio, subtitles, comments, and metadata from public sites.",
        description="Unlicense media & metadata downloader supporting YouTube, TikTok, VK, X, and hundreds of public platforms. Saves outputs as downloadable run artifacts.",
        license="Unlicense",
        repo_url="https://github.com/yt-dlp/yt-dlp",
        homepage_url="https://github.com/yt-dlp/yt-dlp",
        install_type="pypi_venv",
        install_spec={
            "package": "yt-dlp",
            "pinned_version": "2026.12.12",
            "python_pins": [
                {"min_python": (3, 11), "version": "2026.12.12"},
                {"min_python": (3, 10), "version": "2026.10.21"},
            ],
            "exe_name": "yt-dlp",
            "module": "yt_dlp",
            "source_label": "PyPI: yt-dlp",
        },
        keyless_status="full",
        keyless_note="No API keys required for public links.",
        fields=[
            FieldSpec(name="url", label="Public Video / Audio URL", kind="text", placeholder="https://www.youtube.com/watch?v=...", required=True),
            FieldSpec(
                name="mode",
                label="Download Mode",
                kind="select",
                default="metadata",
                options=[
                    {"value": "metadata", "label": "Metadata JSON only (fast)"},
                    {"value": "subs", "label": "Subtitles + Metadata"},
                    {"value": "audio", "label": "Best Audio + Metadata"},
                    {"value": "video", "label": "Video (MP4 <=720p) + Metadata"},
                ],
            ),
            FieldSpec(name="write_comments", label="Include comments in JSON (--write-comments)", kind="checkbox", default=False),
            FieldSpec(name="no_playlist", label="Single item only (--no-playlist)", kind="checkbox", default=True),
        ],
    ),
    ToolSpec(
        id="ffmpeg",
        name="FFmpeg",
        category="metadata",
        tagline="Extract video keyframes, audio tracks, and container metadata offline.",
        description="Official static FFmpeg + FFprobe build (FFmpeg-Builds/FFmpeg-Builds, formerly BtbN/FFmpeg-Builds, on Windows/Linux; system fallback on macOS). Powers the Video to Geo-Photo keyframe pipeline.",
        license="GPL-3.0 / LGPL-2.1",
        repo_url="https://github.com/FFmpeg-Builds/FFmpeg-Builds",
        homepage_url="https://ffmpeg.org/",
        install_type="github_release_zip",
        install_spec={
            "repo": "FFmpeg-Builds/FFmpeg-Builds",
            "pinned_branch": "n8.1",
            "exe_name": "ffmpeg.exe",
            "also_copy_exes": ["ffprobe.exe"],
            "asset_patterns_windows": [r"n8\.1-latest-win64-gpl-8\.1\.zip$", r"win64-gpl-[0-9.]+\.zip$", r"win64-gpl\.zip$"],
            "asset_patterns_linux": [r"n8\.1-latest-linux64-gpl-8\.1\.tar\.xz$", r"linux64-gpl-[0-9.]+\.tar\.xz$", r"linux64-gpl\.tar\.xz$"],
            "fallback_recent_releases": True,
            "extract_only_exes": True,
            "max_extracted_bytes": 1024 * 1024 * 1024,
            "direct_fallback_urls": {
                "windows_amd64": "https://github.com/FFmpeg-Builds/FFmpeg-Builds/releases/download/latest/ffmpeg-n8.1-latest-win64-gpl-8.1.zip",
                "windows_arm64": "https://github.com/FFmpeg-Builds/FFmpeg-Builds/releases/download/latest/ffmpeg-n8.1-latest-winarm64-gpl-8.1.zip",
                "linux_amd64": "https://github.com/FFmpeg-Builds/FFmpeg-Builds/releases/download/latest/ffmpeg-n8.1-latest-linux64-gpl-8.1.tar.xz",
                "linux_arm64": "https://github.com/FFmpeg-Builds/FFmpeg-Builds/releases/download/latest/ffmpeg-n8.1-latest-linuxarm64-gpl-8.1.tar.xz",
            },
            "prefer_system_fallback": True,
            "source_label": "GitHub Releases: FFmpeg-Builds/FFmpeg-Builds",
        },
        keyless_status="full",
        keyless_note="100% offline local media processing.",
        core=False,
        fields=[
            FieldSpec(name="file_id", label="Video or Audio File", kind="file", required=True, help="Stored locally in data/uploads/ only (max 200 MB)."),
            FieldSpec(
                name="action",
                label="Action",
                kind="select",
                default="keyframes",
                options=[
                    {"value": "keyframes", "label": "Extract Keyframes (JPG)"},
                    {"value": "probe", "label": "Inspect Media Streams (FFprobe JSON)"},
                    {"value": "audio_wav", "label": "Extract 16kHz Mono Audio (WAV)"},
                ],
            ),
            FieldSpec(name="interval_s", label="Seconds between frames", kind="number", default=5, min_value=1, max_value=120),
            FieldSpec(name="max_frames", label="Max frames", kind="number", default=12, min_value=1, max_value=40),
        ],
    ),
    ToolSpec(
        id="faster-whisper",
        name="faster-whisper",
        category="metadata",
        tagline="Offline local speech-to-text transcription for videos and voice notes.",
        description="MIT-licensed CTranslate2 Whisper engine running 100% locally in an isolated Python venv. Exports timestamped TXT and JSON transcripts.",
        license="MIT",
        repo_url="https://github.com/SYSTRAN/faster-whisper",
        homepage_url="https://github.com/SYSTRAN/faster-whisper",
        install_type="pypi_venv",
        install_spec={
            "package": "faster-whisper",
            "pinned_version": "1.2.1",
            "exe_name": "python",
            "module": "faster_whisper",
            "install_timeout": 900,
            "source_label": "PyPI: faster-whisper",
        },
        keyless_status="full",
        keyless_note="100% local transcription after downloading Whisper model weights on first run.",
        core=False,
        fields=[
            FieldSpec(name="file_id", label="Audio or Video File", kind="file", required=True, help="MP3/WAV/M4A/OGG/MP4/WEBM (max 200 MB)."),
            FieldSpec(
                name="model_size",
                label="Whisper Model",
                kind="select",
                default="base",
                options=[
                    {"value": "tiny", "label": "tiny (fastest, ~75 MB)"},
                    {"value": "base", "label": "base (balanced, ~145 MB)"},
                    {"value": "small", "label": "small (accurate, ~480 MB)"},
                    {"value": "medium", "label": "medium (heavy, ~1.5 GB)"},
                ],
            ),
            FieldSpec(name="language", label="Language code (optional)", kind="text", placeholder="auto (e.g. en, ru, uz, de)"),
            FieldSpec(
                name="device",
                label="Compute Device",
                kind="select",
                default="cpu",
                options=[
                    {"value": "cpu", "label": "CPU (int8)"},
                    {"value": "cuda", "label": "CUDA GPU (float16)"},
                ],
            ),
        ],
    ),
    ToolSpec(
        id="imagehash",
        name="ImageHash",
        category="metadata",
        tagline="Perceptual hashes (pHash/dHash) to spot duplicate, reposted, or cropped images.",
        description="BSD-2-Clause perceptual image hashing library (JohannesBuchner/imagehash) in an isolated Python venv. Also powers duplicate clustering inside Cases.",
        license="BSD-2-Clause",
        repo_url="https://github.com/JohannesBuchner/imagehash",
        homepage_url="https://github.com/JohannesBuchner/imagehash",
        install_type="pypi_venv",
        install_spec={
            "package": "ImageHash",
            "pinned_version": "5.0.3",
            "exe_name": "python",
            "module": "imagehash",
            "source_label": "PyPI: ImageHash",
        },
        keyless_status="full",
        keyless_note="100% offline local image comparison.",
        fields=[
            FieldSpec(name="file_id", label="Primary Image", kind="file", required=True, help="Computes pHash, dHash, aHash, and wHash locally."),
            FieldSpec(name="threshold", label="Match Threshold (Hamming bits)", kind="number", default=10, min_value=0, max_value=32, help="0 = exact perceptual match, <=10 = near duplicate / resize / light crop."),
        ],
    ),

    # --- Automation Suite ---
    ToolSpec(
        id="spiderfoot",
        name="SpiderFoot",
        category="automation",
        tagline="All-in-one OSINT automation suite with its own web interface.",
        description="Modular OSINT automation engine cloned from GitHub into an isolated Python venv.",
        license="MIT",
        repo_url="https://github.com/smicallef/spiderfoot",
        homepage_url="https://github.com/smicallef/spiderfoot",
        install_type="git_venv",
        install_spec={
            "repo_url": "https://github.com/smicallef/spiderfoot.git",
            "pinned_commit": "0f815a203afebf05c98b605dba5cf0475a0ee5fd",
            "entry_script": "sf.py",
            "requirements_file": "requirements.txt",
            "pip_install_mode": "requirements",
            "prefer_older_python": True,
            "source_label": "GitHub: smicallef/spiderfoot",
        },
        keyless_status="optional_keys",
        keyless_note="Many modules work keyless; optional BYOK API keys expand coverage.",
        byok_keys=["SHODAN_API_KEY", "CENSYS_API_ID", "CENSYS_API_SECRET", "HUNTER_API_KEY", "HIBP_API_KEY", "GREYNOISE_API_KEY", "OTX_API_KEY"],
        fields=[
            FieldSpec(name="target", label="Target (domain, IP, email, or username)", kind="text", placeholder="example.com", required=True),
            FieldSpec(
                name="use_case",
                label="Scan profile (-u)",
                kind="select",
                default="passive",
                options=[
                    {"value": "passive", "label": "Passive (keyless)"},
                    {"value": "footprint", "label": "Footprint"},
                    {"value": "investigate", "label": "Investigate"},
                    {"value": "all", "label": "All modules"},
                ],
            ),
        ],
        service_mode=True,
    ),

    # --- BYOK API Tools (explicit user confirmation required before downloading) ---
    ToolSpec(
        id="uncover",
        name="Uncover",
        category="byok",
        tagline="Discover exposed hosts via Shodan, Censys, FOFA, ZoomEye, and more (BYOK).",
        description=(
            "ProjectDiscovery's multi-engine host discovery CLI. Configure your own API key(s) in Settings → API Keys "
            "before running. Nothing is auto-downloaded without your explicit confirmation."
        ),
        license="MIT",
        repo_url="https://github.com/projectdiscovery/uncover",
        homepage_url="https://docs.projectdiscovery.io/tools/uncover",
        install_type="github_release_zip",
        install_spec={
            "repo": "projectdiscovery/uncover",
            "pinned_tag": "v1.2.1",
            "exe_name": "uncover.exe",
            "asset_patterns": [r"windows[_-]amd64\.zip$", r"windows.*amd64\.zip$"],
            "go_package": "github.com/projectdiscovery/uncover/cmd/uncover@v1.2.1",
            "source_label": "GitHub Releases: projectdiscovery/uncover",
        },
        keyless_status="byok",
        keyless_note="BYOK: requires at least one search-engine API key (Shodan, Censys, FOFA, ZoomEye, Netlas, or CriminalIP).",
        core=False,
        ask_before_download=True,
        byok_required=True,
        byok_keys=[
            "SHODAN_API_KEY",
            "CENSYS_API_ID",
            "CENSYS_API_SECRET",
            "FOFA_EMAIL",
            "FOFA_KEY",
            "ZOOMEYE_API_KEY",
            "NETLAS_API_KEY",
            "CRIMINALIP_API_KEY",
        ],
        goals=["domain_intel"],
        fields=[
            FieldSpec(name="query", label="Search Query", kind="text", placeholder="hostname:example.com", required=True),
            FieldSpec(name="engines", label="Engine(s)", kind="text", default="shodan", placeholder="shodan,censys,fofa", help="Comma-separated engines matching your saved API keys."),
            FieldSpec(name="limit", label="Max results (-l)", kind="number", default=50, min_value=1, max_value=1000),
            FieldSpec(name="silent", label="Silent output (-silent)", kind="checkbox", default=True),
        ],
        examples=[{"label": "Shodan host query", "params": {"query": "hostname:example.com", "engines": "shodan", "limit": 25, "silent": True}}],
    ),
    ToolSpec(
        id="chaos",
        name="Chaos Client",
        category="byok",
        tagline="Query ProjectDiscovery's passive Chaos subdomain dataset (BYOK).",
        description=(
            "Official client for ProjectDiscovery's Chaos API. Add your free PDCP_API_KEY in Settings → API Keys. "
            "Requires confirmation before downloading."
        ),
        license="MIT",
        repo_url="https://github.com/projectdiscovery/chaos-client",
        homepage_url="https://chaos.projectdiscovery.io/",
        install_type="github_release_zip",
        install_spec={
            "repo": "projectdiscovery/chaos-client",
            "pinned_tag": "v0.5.2",
            "exe_name": "chaos.exe",
            "asset_patterns": [r"windows[_-]amd64\.zip$", r"windows.*amd64\.zip$"],
            "go_package": "github.com/projectdiscovery/chaos-client/cmd/chaos@v0.5.2",
            "source_label": "GitHub Releases: projectdiscovery/chaos-client",
        },
        keyless_status="byok",
        keyless_note="BYOK: requires free PDCP_API_KEY from cloud.projectdiscovery.io.",
        core=False,
        ask_before_download=True,
        byok_required=True,
        byok_keys=["PDCP_API_KEY"],
        goals=["subdomains"],
        fields=[
            FieldSpec(name="domain", label="Target Domain", kind="text", placeholder="example.com", required=True),
            FieldSpec(name="silent", label="Silent output (-silent)", kind="checkbox", default=True),
            FieldSpec(name="count", label="Count only (-count)", kind="checkbox", default=False),
        ],
        examples=[{"label": "example.com", "params": {"domain": "example.com", "silent": True, "count": False}}],
    ),
    ToolSpec(
        id="mosint",
        name="Mosint v4",
        category="byok",
        tagline="Email OSINT evidence engine with env-var BYOK provider keys.",
        description=(
            "Open-source Go email intelligence engine (alpkeskin/mosint v4). Basic checks run keyless; add HIBP, Hunter, "
            "EmailRep, LeakCheck, or GitHub keys in Settings → API Keys to enrich results. Requires confirmation before download."
        ),
        license="MIT",
        repo_url="https://github.com/alpkeskin/mosint",
        homepage_url="https://github.com/alpkeskin/mosint",
        install_type="github_release_zip",
        install_spec={
            "repo": "alpkeskin/mosint",
            "pinned_tag": "v4.0.3",
            "exe_name": "mosint.exe",
            "asset_patterns": [r"windows[_-]amd64\.(zip|tar\.gz)$", r"windows.*amd64\.(zip|tar\.gz)$"],
            "go_package": "github.com/alpkeskin/mosint/v4/cmd/mosint@v4.0.3",
            "source_label": "GitHub Releases: alpkeskin/mosint",
        },
        keyless_status="byok",
        keyless_note="BYOK-ready: basic lookups work keyless; HIBP/Hunter/EmailRep/LeakCheck/GitHub keys enrich output.",
        core=False,
        ask_before_download=True,
        byok_required=False,
        byok_keys=["HIBP_API_KEY", "HUNTER_API_KEY", "EMAILREP_API_KEY", "LEAKCHECK_API_KEY", "GITHUB_TOKEN"],
        goals=["emails"],
        fields=[
            FieldSpec(name="email", label="Email Address", kind="text", placeholder="name@example.com", required=True),
        ],
    ),
    ToolSpec(
        id="shodan",
        name="Shodan CLI",
        category="byok",
        tagline="Official Shodan host, DNS/domain, and banner search (BYOK).",
        description=(
            "Official achillean/shodan-python package installed in an isolated venv. Uses SHODAN_API_KEY from Settings → API Keys "
            "in memory only (never written to ~/.shodan or command arguments). Requires confirmation before downloading."
        ),
        license="MIT",
        repo_url="https://github.com/achillean/shodan-python",
        homepage_url="https://developer.shodan.io/",
        install_type="pypi_venv",
        install_spec={
            "package": "shodan",
            "pinned_version": "1.31.0",
            "exe_name": "shodan",
            "module": "shodan",
            "source_label": "PyPI: shodan",
        },
        keyless_status="byok",
        keyless_note="BYOK: requires SHODAN_API_KEY (free account works for IP lookups).",
        core=False,
        ask_before_download=True,
        byok_required=True,
        byok_keys=["SHODAN_API_KEY"],
        fields=[
            FieldSpec(
                name="action",
                label="Lookup Action",
                kind="select",
                default="host",
                options=[
                    {"value": "host", "label": "Host IP Lookup (no query credits)"},
                    {"value": "domain", "label": "Domain DNS Info"},
                    {"value": "search", "label": "Banner Search"},
                    {"value": "count", "label": "Search Result Count"},
                ],
            ),
            FieldSpec(name="target", label="IP, Domain, or Query", kind="text", placeholder="8.8.8.8", required=True),
            FieldSpec(name="limit", label="Search limit", kind="number", default=15, min_value=1, max_value=100),
        ],
        examples=[{"label": "8.8.8.8 host", "params": {"action": "host", "target": "8.8.8.8", "limit": 15}}],
    ),
    ToolSpec(
        id="greynoise",
        name="GreyNoise CLI",
        category="byok",
        tagline="Classify IPs as benign internet noise, RIOT, or scanners (BYOK).",
        description=(
            "Official GreyNoise-Intelligence/pygreynoise library in an isolated venv. Reads GREYNOISE_API_KEY strictly via "
            "environment variable when running. Requires confirmation before downloading."
        ),
        license="MIT",
        repo_url="https://github.com/GreyNoise-Intelligence/pygreynoise",
        homepage_url="https://www.greynoise.io/",
        install_type="pypi_venv",
        install_spec={
            "package": "greynoise",
            "pinned_version": "3.2.2",
            "exe_name": "greynoise",
            "module": "greynoise",
            "source_label": "PyPI: greynoise",
        },
        keyless_status="byok",
        keyless_note="BYOK: requires free GREYNOISE_API_KEY from viz.greynoise.io.",
        core=False,
        ask_before_download=True,
        byok_required=True,
        byok_keys=["GREYNOISE_API_KEY"],
        fields=[
            FieldSpec(
                name="action",
                label="Lookup Mode",
                kind="select",
                default="quick",
                options=[
                    {"value": "quick", "label": "Quick Noise & RIOT Check"},
                    {"value": "ip", "label": "Full IP Context"},
                    {"value": "riot", "label": "RIOT Benign Service Check"},
                ],
            ),
            FieldSpec(name="ip", label="IPv4 Address", kind="text", placeholder="8.8.8.8", required=True),
        ],
        examples=[{"label": "8.8.8.8 quick", "params": {"action": "quick", "ip": "8.8.8.8"}}],
    ),
]

TOOL_MAP: dict[str, ToolSpec] = {tool.id: tool for tool in TOOLS}


def get_tool(tool_id: str) -> ToolSpec | None:
    return TOOL_MAP.get(tool_id)
