<p align="center">
  <img src="assets/banner.svg" alt="OSINT Workbench banner" width="100%" />
</p>

<h1 align="center">OSINT Workbench</h1>

<p align="center">
  Cross-platform web GUI (Windows, Linux, macOS, Termux/Android) that unifies <strong>36 open-source OSINT tools</strong> across 7 categories under one interface without copying or bundling upstream tool source code.
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: GPL-3.0" src="https://img.shields.io/badge/License-GPL--3.0-26a269?style=flat-square" /></a>
  <img alt="Python 3.10+" src="https://img.shields.io/badge/Python-3.10%2B-367bf0?style=flat-square" />
  <img alt="Tools: 36" src="https://img.shields.io/badge/Tools-36-1c4c9c?style=flat-square" />
  <img alt="Zero External Runtime Dependencies" src="https://img.shields.io/badge/Backend-Pure%20Stdlib-fea44c?style=flat-square" />
</p>

## Supported OS

| OS | Architecture | Status | How to Run |
| --- | --- | --- | --- |
| **Windows 10/11** | `x86_64`, `arm64` | Full support | `start.bat` or `python run.py` |
| **Linux** | `x86_64`, `arm64` | Full support | `./start.sh` |
| **macOS** | Apple Silicon (`arm64`), Intel (`x86_64`) | Full support | `./start.sh` (system `FFmpeg` fallback) |
| **Docker** | `linux/amd64`, `linux/arm64` | Full support (isolated) | `docker compose up --build` |
| **Android (Termux)** | `arm64` (`aarch64`) | Supported via setup script (untested on device) | `sh termux-setup.sh` (Ubuntu 24.04 `proot-distro`, CPU ML included; 6+ GB free disk) |
| **Android (Termux, `--native`)** | `arm64`, `arm` | Partial (CLI/web tools only) | `sh termux-setup.sh --native` (`GeoCLIP`, `OSV-5M`, `RapidOCR`, `faster-whisper` lack stock Android PyPI wheels; `arm` has limited binaries) |
| **iOS / iPadOS** | — | Not supported | No local Python/CLI subprocess runtime |

> **Requirements:** Python 3.10+, Git, and internet access for runtime tool downloads (plus Perl/ExifTool outside Windows). Optional heavy media/AI engines (`GeoCLIP`, `OSV-5M`, `FFmpeg`, `faster-whisper`) need 4–6+ GB free disk space; CUDA GPU acceleration is optional on desktop NVIDIA systems and unavailable on Android.

---

## Key Capabilities

- **Zero bundled third-party code:** 28 core items (26 upstream tools auto-installed only after accepting the Lawful Use prompt + 2 built-in stdlib tools), 3 optional heavy media/AI engines, and 5 BYOK ask-before-download tools install into isolated directories under `data/tools/` using pinned upstream releases/commits.
- **Unified Search (`Find`):** Parallel multi-tool fan-out across 7 goals (`Usernames & Profiles`, `Email Footprint`, `Phone Numbers`, `Subdomains`, `URLs & Endpoints`, `Domain / IP Intel`, `Locate Image`) with normalization, deduplication, cross-tool consensus scoring, and CSV/TXT/JSON export.
- **Geo-Photo & Video Studio (`Geo`):** EXIF/GPS analysis, offline reverse geocoding (`offline_geo.py`), NOAA solar/shadow estimation (`geophoto_solar.py`), offline RapidOCR (`geophoto_ocr.py`), perceptual image deduplication (`image_dedup.py`), optional GeoCLIP with MIT weights, optional manual Smart VLM layer (disabled by default; excludes CC BY-NC / CC BY-SA models), and `yt-dlp` → `FFmpeg` → `faster-whisper` video pipeline.
- **Telegram OSINT (`Telegram`):** 6-category architecture (`tgscan`, `Telegago`, `TGStat`, `Telemetry`, `tgden` MCP, and `ChatCrawler`) with optional AI synthesis.
- **Cases & Correlation Graph (`Cases`):** Persistent investigations backed by SQLite WAL + FTS5, typed entity relationship graphs (`correlation.py`), and PDF (embedded Cyrillic TTF), HTML, Markdown, JSON, and CSV report exports.
- **Automation & Monitoring (`Chains`, `Monitor`):** 5 built-in workflow presets plus custom visual chains (`workflows.py`), pure-stdlib cron scheduler with diff monitoring and notifications (`scheduler.py`).
- **Security Defaults:** Strict `127.0.0.1` loopback binding, Host/Origin validation, per-session CSRF token, mandatory first-launch Lawful Use acceptance, private/loopback/link-local/reserved IP blocking by default, optional target allowlist, DNS-pinned outbound HTTP checks, and redacted BYOK key vault (`data/api_keys.json`, Windows DPAPI / POSIX `0600`, plus optional `scrypt` + HMAC-SHA256 password lock with auto-lock and rate limiting).
- **Zero-Build UI:** 10 SPA views (`Find`, `Geo`, `Telegram`, `Cases`, `Chains`, `Monitor`, `Tools`, `Downloads`, `History`, `Settings`), Basic/Advanced output modes, Dark/Light themes, EN/RU runtime localization, `Ctrl+K` quick switcher, and zero external CDN dependencies.

## Architecture

```mermaid
flowchart LR
    UI["Web SPA (web/, 20 files)<br/>Native ES Modules · EN/RU · Zero CDNs"]
    SRV["HTTP + SSE Server<br/>app/server.py (127.0.0.1, CSRF)"]
    ROUTES["Route Dispatchers<br/>core · cases · media"]
    SEC["Security & Vault<br/>security.py · secrets_store.py"]
    ENG["Core Engines<br/>aggregator · runner · installer<br/>workflows · scheduler · cases · reporting"]
    MEDIA["Geo, Video & ML<br/>geophoto* · offline_geo · model_runtime<br/>video_osint · image_dedup · telegram_osint"]
    DB["State & Tool Cache (data/)<br/>SQLite WAL + FTS5 · JSON · isolated tools/"]

    UI <-->|"REST + SSE"| SRV
    SRV --> SEC
    SRV --> ROUTES
    ROUTES --> ENG
    ROUTES --> MEDIA
    ENG --> DB
    MEDIA --> DB
```

| Layer | Location | Details |
| --- | --- | --- |
| Entrypoint & Launchers | `run.py`, `start.bat`, `start.sh` | Python 3.10+ launcher supporting `--port`, `--no-browser`, and `--no-auto-install`. |
| Backend | `app/` (31 modules + `__init__.py`) | Pure Python standard library HTTP/SSE server, modular route dispatchers (`server_routes_core.py`, `server_routes_cases.py`, `server_routes_media.py`), tool catalog (`registry.py`, `command_builders.py`), installer & isolated venv manager (`installer.py`), runner (`runner.py`), security/SSRF policy (`security.py`), secrets vault (`secrets_store.py`), SQLite WAL + FTS5 store (`storage.py`), correlation/reporting (`correlation.py`, `cases.py`, `reporting.py`, `pdf_ttf.py`), automation (`aggregator.py`, `workflows.py`, `scheduler.py`, `probability.py`), Telegram module (`telegram_osint.py`), and Geo/Video/ML pipeline (`geolocate.py`, `geophoto.py`, `geophoto_ocr.py`, `geophoto_solar.py`, `geophoto_vlm.py`, `offline_geo.py`, `model_runtime.py`, `video_osint.py`, `image_dedup.py`, `builtin_recon.py`). |
| Frontend | `web/` (20 files) | Zero-build ES module SPA with kali.org-inspired flat CSS (`styles.css`), icons (`icons.js`), safe DOM/URL helpers (`ui_helpers.js`, `app_helpers.js`), CLI output parser (`basic_parser.js`), map renderer (`geo_map.js`), EN/RU runtime localization (`i18n.js`), and per-view modules. |
| Runtime Data | `data/` (gitignored) | SQLite DB (`osint.db`), configs, uploads, outputs, caches, and isolated upstream tool installations (`data/tools/`). |

## Tool Catalog (36 Open-Source Tools)

All external tools keep their own upstream licenses and are downloaded at runtime from official sources using pinned releases, package versions, or commits (with Python 3.10+ compatible pins for `theHarvester`, `yt-dlp`, and `GeoCLIP`). **No tools are downloaded on first launch until you accept the Lawful Use screen**, and **BYOK API tools are never downloaded automatically** without explicit confirmation.

- **Core (auto-install or built-in):** 28 (includes 2 built-in Python stdlib tools)
- **Optional (non-BYOK, heavy media/AI):** 3 (`GeoCLIP`, `FFmpeg`, `faster-whisper`)
- **BYOK (ask-before-download):** 5 (`Uncover`, `Chaos Client`, `Mosint v4`, `Shodan CLI`, `GreyNoise CLI`)

| Category | Tool | License | Source | Install Tier & Notes |
| --- | --- | --- | --- | --- |
| Username & Social (5) | Sherlock | MIT | PyPI (`sherlock-project`) | Core · Keyless |
| Username & Social | Maigret | MIT | PyPI (`maigret`) | Core · Keyless |
| Username & Social | Enola | MIT | GitHub / Go (`theyahya/enola`) | Core · Keyless |
| Username & Social | Socialscan | MPL-2.0 | PyPI (`socialscan`) | Core · Keyless, username + email |
| Username & Social | Instaloader | MIT | PyPI (`instaloader`) | Core · Keyless public profiles |
| Email & Phone (4) | Holehe | GPL-3.0 | PyPI (`holehe`) | Core · Keyless |
| Email & Phone | h8mail | BSD-3-Clause | PyPI (`h8mail`) | Core · Keyless basic + optional HIBP key |
| Email & Phone | PhoneInfoga | GPL-3.0 | GitHub Releases (`sundowndev/phoneinfoga`) | Core · Keyless parsing + optional Numverify |
| Email & Phone | Ignorant | GPL-3.0 | PyPI (`ignorant`) | Core · Keyless |
| Domain, DNS & Web (8) | Subfinder | MIT | GitHub Releases (`projectdiscovery/subfinder`) | Core · Passive keyless + optional keys |
| Domain, DNS & Web | Assetfinder | MIT | Go (`tomnomnom/assetfinder`) | Core · Keyless |
| Domain, DNS & Web | dnsx | MIT | GitHub Releases (`projectdiscovery/dnsx`) | Core · Keyless |
| Domain, DNS & Web | httpx | MIT | GitHub Releases (`projectdiscovery/httpx`) | Core · Keyless |
| Domain, DNS & Web | Katana | MIT | GitHub Releases (`projectdiscovery/katana`) | Core · Keyless |
| Domain, DNS & Web | GAU (GetAllUrls) | MIT | GitHub Releases (`lc/gau`) | Core · Keyless archives |
| Domain, DNS & Web | Photon | GPL-3.0 | GitHub (`s0md3v/Photon`) | Core · Keyless |
| Domain, DNS & Web | theHarvester | GPL-2.0 | GitHub (`laramies/theHarvester`) | Core · Keyless defaults + optional keys |
| IP, Network & SSL (5) | RDAP / DNS / TLS Inspector | MIT (built-in) | Python standard library | Core · Built-in, keyless |
| IP, Network & SSL | tlsx | MIT | GitHub Releases (`projectdiscovery/tlsx`) | Core · Keyless |
| IP, Network & SSL | cdncheck | MIT | GitHub Releases (`projectdiscovery/cdncheck`) | Core · Keyless |
| IP, Network & SSL | ASNmap | MIT | GitHub Releases (`projectdiscovery/asnmap`) | Core · Keyless + optional key |
| IP, Network & SSL | OWASP Amass | Apache-2.0 | GitHub Releases (`owasp-amass/amass`) | Core · Passive keyless + optional keys |
| Files & Image Geo (8) | Image Locator | MIT (built-in) | Built-in EXIF + offline map links | Core · Built-in, on-device EXIF parsing |
| Files & Image Geo | GeoCLIP (AI Geo) | MIT | PyPI (`geoclip`) | Optional · CPU/GPU AI geo (downloads MIT weights) |
| Files & Image Geo | ExifTool | Artistic / GPL | exiftool.org / SourceForge | Core · 100% offline |
| Files & Image Geo | Gitleaks | MIT | GitHub Releases (`gitleaks/gitleaks`) | Core · 100% offline |
| Files & Image Geo | yt-dlp | Unlicense | PyPI (`yt-dlp`) | Core · Public media metadata/download |
| Files & Image Geo | FFmpeg | GPL-3.0 / LGPL-2.1 | GitHub Releases (`FFmpeg-Builds/FFmpeg-Builds`) | Optional · Offline keyframes/audio |
| Files & Image Geo | faster-whisper | MIT | PyPI (`faster-whisper`) | Optional · On-device STT after weight download |
| Files & Image Geo | ImageHash | BSD-2-Clause | PyPI (`ImageHash`) | Core · Perceptual image dedup |
| Automation Suite (1) | SpiderFoot | MIT | GitHub (`smicallef/spiderfoot`) | Core · Keyless defaults + optional keys |
| BYOK API Tools (5) | Uncover | MIT | GitHub Releases (`projectdiscovery/uncover`) | Ask-before-download · Shodan/Censys/FOFA/ZoomEye/Netlas/CriminalIP |
| BYOK API Tools | Chaos Client | MIT | GitHub Releases (`projectdiscovery/chaos-client`) | Ask-before-download · `PDCP_API_KEY` |
| BYOK API Tools | Mosint v4 | MIT | GitHub Releases (`alpkeskin/mosint`) | Ask-before-download · Basic keyless + optional enrichment keys |
| BYOK API Tools | Shodan CLI | MIT | PyPI (`shodan`) | Ask-before-download · `SHODAN_API_KEY` |
| BYOK API Tools | GreyNoise CLI | MIT | PyPI (`greynoise`) | Ask-before-download · `GREYNOISE_API_KEY` |

### Telegram Connectors (6 Categories)

| Category | Provider | License | Key / Endpoint |
| --- | --- | --- | --- |
| Search Engine | tgscan | GPL-3.0 (self-hosted) | Optional `TGSCAN_API_KEY` + self-hosted endpoint |
| Channel Discovery | Telegago | Google CSE / dork launcher | Browser-only (zero scraping; no API key) |
| Channel Analytics | TGStat | Proprietary (BYOK · Official API) | `TGSTAT_API_KEY` (`https://api.tgstat.ru`) |
| Message Intelligence | Telemetry | Proprietary (BYOK) | `TELEMETRY_API_KEY` + configured official endpoint |
| Group Discovery | tgden | MIT client (`JustJuice55/tgden-api`) · Hosted MCP | Optional `TGDEN_API_KEY` (`https://tgden.com/api/mcp`) |
| Author Intelligence | ChatCrawler | Proprietary (BYOK) | `CHATCRAWLER_API_KEY` + configured official endpoint |

### Model License Exclusions

Geo-Photo Studio enforces explicit exclusions in `app/geophoto_vlm.py` and blocks non-commercial or share-alike dataset pulls such as **StreetCLIP** (CC BY-NC 4.0) and the **osv5m dataset** (CC BY-SA 4.0). Only MIT-licensed baseline weights are permitted for GeoCLIP pairing.

## Run

### Prerequisites

- **Python 3.10+** (required; includes `pip` and `venv` on Windows/macOS).
- **Git** (required to clone Git-based tools such as `Photon`, `theHarvester`, and `SpiderFoot`).
- **Linux (`python3-venv`)** (Debian/Ubuntu: required for isolated per-tool virtual environments).
- **Linux / macOS (`perl` or `libimage-exiftool-perl`)** (required to run ExifTool outside Windows).
- **Internet access** (required to download upstream tools after accepting Lawful Use; optional `GITHUB_TOKEN` avoids GitHub API rate limits).
- **Optional:** **Go** (required for `Assetfinder` and used as a fallback if a release archive is unavailable), **4+ GB free disk space** (for optional `OSV-5M` weights / heavy media tools), **`fonts-dejavu-core`** on Linux (for Cyrillic PDF exports), **Docker** (for container mode), and **BYOK API keys** (only for the 5 BYOK tools and paid Telegram/VLM APIs).

**Windows:** double-click `start.bat`, or run:

```powershell
python run.py
```

**Linux / macOS:**

```sh
chmod +x start.sh
./start.sh
```

**Termux (Android):**

Keep the repository inside Termux home (`~/osint-workbench`), not on `/sdcard` or `/storage/emulated/0` (Android mounts shared storage `noexec`).

```sh
sh termux-setup.sh
```

By default, `termux-setup.sh` auto-provisions an isolated **Ubuntu 24.04 ARM64** (`proot-distro`, glibc, Python 3.12) runtime, installs all system and native ML dependencies, pre-installs and verifies **GeoCLIP** (with CPU PyTorch + OSV-5M Python deps), **RapidOCR**, and **faster-whisper** into isolated `data/proot-ubuntu/tools/` venvs, and launches the app with Android browser auto-open. On later runs, simply execute `sh start.sh` (it auto-enters the Ubuntu environment).

Optional `termux-setup.sh` flags:
- `--skip-ml` — Provision Ubuntu and system dependencies only (skip pre-installing the ML venvs).
- `--with-osv5m` — Also download `osv5m/baseline` MIT weights (~1.5 GB; requires >= 4 GB free disk).
- `--storage` — Run `termux-setup-storage` and expose `DCIM`, `Pictures`, `Download`, and `Movies` under `/root/` for Geo-Photo batch scans.
- `--no-start` — Finish setup without launching the server.
- `--port=PORT` — Forward a custom port to `start.sh` (default: `8787`).
- `--native` — Lightweight native Termux mode without `proot-distro` (supports `--with-python-libs` and `--with-build-deps`; `GeoCLIP`, `OSV-5M`, `RapidOCR`, and `faster-whisper` usually lack Android ARM64 PyPI wheels in native mode).

**Termux Notes:**
- Ubuntu runtime data is stored in `data/proot-ubuntu/` so native Termux `data/` binaries/venvs are never mixed with glibc builds.
- In `--native` mode, `start.sh` and `run.py` set `TMPDIR` (`$PREFIX/tmp`), `SSL_CERT_FILE` (`$PREFIX/etc/tls/cert.pem`), prefer native `FFmpeg`/`ExifTool`, wrap POSIX shebang scripts via `PATH` without relaxing `LD_PRELOAD` sanitization, and reject incompatible glibc/musl ELFs (falling back to system binaries or `go install`).
- Cyrillic PDF exports use `fonts-dejavu-core` (Ubuntu mode) or Termux `ttf-dejavu` / Android `/system/fonts/Roboto-Regular.ttf` (native mode).
- On phones, heavy ML inference runs on CPU (`int8`, `tiny`/`base` Whisper recommended to avoid Android OOM kills).

**CLI Flags:**
- `--host 127.0.0.1` — Bind address (default: `127.0.0.1`; `0.0.0.0` is intended only inside Docker when published strictly to host `127.0.0.1`).
- `--port 8787` — Preferred loopback bind port (always `127.0.0.1` on the host).
- `--no-browser` — Do not auto-open a browser tab.
- `--no-auto-install` — Skip background installation of missing core tools on startup.

### Run with Docker (Isolated Project Folder)

The same `docker-compose.yml` and `Dockerfile` run on **Windows, Linux, and macOS** (multi-arch `linux/amd64` and `linux/arm64`). Only the project's `./data` directory is bind-mounted into the container (`read_only: true` root filesystem, non-root user, `cap_drop: [ALL]`, `no-new-privileges`, `pids_limit: 1024`, port published strictly to host `127.0.0.1`). All tool homes, caches, and temp files stay under `./data/` (`HOME`, `TMPDIR`, `XDG_*`, `PIP_CACHE_DIR`, `GOPATH`, `GOMODCACHE`, `GOCACHE`), so third-party tools cannot access the host computer outside the project folder.

```sh
docker compose up --build
```

Then open `http://127.0.0.1:8787/` in your browser. Stop with `Ctrl+C` or `docker compose down`.

**Notes:**
- **Linux host UID/GID:** Create `data/` first (`mkdir -p data`) so Docker does not create it owned by `root`. If your Linux user ID is not `1000`, pass `OSINT_UID=$(id -u) OSINT_GID=$(id -g) docker compose up --build`.
- **Custom port:** Set `OSINT_PORT=8888` before running `docker compose up --build` (still published only on `127.0.0.1`).
- **Native vs. Docker `data/`:** Do not reuse a `data/tools/` directory populated natively on Windows/macOS inside the Linux container (binaries and DPAPI keys are OS-specific). Use a clean `data/` directory when switching modes.
- **SpiderFoot standalone Web UI:** Runs on container loopback `127.0.0.1:5001` and is not published to the host by default; SpiderFoot CLI remains available inside the container.

## Disclaimer & Limitation of Liability

This software is provided **"AS IS"**, without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose, and non-infringement. In no event shall the authors, maintainers, or contributors be held liable for any claim, damages, or other liability arising from the use of, inability to use, or reliance on this software or any third-party tool it downloads.

**Authorized and legal use only:**
- Use this project exclusively for lawful, authorized OSINT research, defensive security assessments, journalism, verification, or education on targets and data you own or have explicit permission to assess.
- Do not use this project for stalking, doxxing, harassment, unauthorized access, credential abuse, service disruption, or violating applicable laws, privacy regulations, or third-party Terms of Service.
- This app connects to external services (GitHub, PyPI, Go module proxy, SourceForge, target hosts, and optional BYOK APIs) to install tools and run queries using your network and API keys. **You bear full and sole legal responsibility for your actions, the targets you query, and any reports or data you collect.**

## License

This project is licensed under the **GNU General Public License v3.0 (GPL-3.0)** — see the official [LICENSE](LICENSE) file for full terms.

Third-party OSINT tools, binaries, libraries, and model weights downloaded at runtime are **not** bundled in this repository and remain subject to their respective upstream licenses and terms.
