"""Video-to-OSINT pipeline: yt-dlp (optional URL) -> FFmpeg keyframes -> Geo-Photo/OCR + faster-whisper transcript.

All external tools are optional and invoked strictly via argv lists (never shell=True).
URL downloads pass SecurityPolicyStore Lawful Use + SSRF/allowlist validation first.
"""

from __future__ import annotations

import json
import logging
import queue
import re
import sqlite3
import subprocess
import threading
import time
import urllib.parse
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .platform_utils import (
    build_sanitized_env,
    is_within,
    load_json_safe,
    popen_kwargs,
    remove_tree_robust,
    terminate_process_tree,
    write_private_json,
)
from .probability import extract_entities_from_text

logger = logging.getLogger(__name__)

VIDEO_EXTENSIONS = {".mp4", ".mov", ".webm", ".mkv", ".avi", ".m4v", ".mpeg", ".mpg", ".flv", ".3gp", ".mp3", ".wav", ".ogg", ".m4a", ".flac"}
AUDIO_ONLY_EXTENSIONS = {".mp3", ".wav", ".ogg", ".m4a", ".flac", ".opus", ".aac"}
_SAFE_FRAME_RE = re.compile(r"^[A-Za-z0-9._\-]+\.(?:jpg|jpeg|png|webp)\Z", re.I)
_MAX_YTDLP_FILESIZE = "250M"


def _normalize_video_url(raw_url: str) -> str:
    clean = str(raw_url or "").strip()
    if not clean:
        return ""
    if clean.startswith("-") or any(ch in clean for ch in ("\x00", "\r", "\n", "\t", " ")):
        raise ValueError("Invalid video URL.")
    parsed_pre = urllib.parse.urlparse(clean)
    if parsed_pre.scheme and not re.match(r"^[A-Za-z0-9.-]+:\d+(?:[/?#]|\Z)", clean):
        scheme = parsed_pre.scheme.lower()
        if scheme not in ("http", "https") or not parsed_pre.hostname:
            raise ValueError("Only http:// and https:// video URLs are allowed.")
        return parsed_pre._replace(scheme=scheme).geturl()
    candidate = "https://" + clean
    parsed = urllib.parse.urlparse(candidate)
    if not parsed.hostname:
        raise ValueError("Invalid video URL.")
    return candidate


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _run_interruptible(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    timeout: float = 300.0,
    stop_ev: threading.Event | None = None,
    allow_network: bool = True,
) -> tuple[int, str, str]:
    if stop_ev is not None and stop_ev.is_set():
        raise InterruptedError("Stopped by user.")
    env = build_sanitized_env(
        extra={"PYTHONUNBUFFERED": "1", "NO_COLOR": "1"},
        allow_network=allow_network,
        allow_gpu=True,
    )
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd) if cwd else None,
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
    out_limit = 4 * 1024 * 1024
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
            logger.debug("Video subprocess output drain stopped: %s", exc)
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
            raise InterruptedError("Stopped by user.")
        if time.monotonic() - start > timeout:
            terminate_process_tree(proc)
            t_out.join(timeout=2.0)
            t_err.join(timeout=2.0)
            raise TimeoutError(f"Command timed out after {int(timeout)}s.")
        if stop_ev is not None:
            stop_ev.wait(0.2)
        else:
            time.sleep(0.2)
    t_out.join(timeout=3.0)
    t_err.join(timeout=3.0)
    return proc.returncode or 0, "".join(out_chunks), "".join(err_chunks)


class VideoOsintManager:
    """Orchestrates local Video -> Keyframes -> Geo-Photo/OCR + Whisper transcription jobs."""

    def __init__(
        self,
        data_dir: Path,
        installer: Any,
        upload_resolver: Any,
        *,
        geophoto: Any = None,
        security: Any = None,
        on_complete: Callable[[dict[str, Any]], None] | None = None,
        storage: Any = None,
    ) -> None:
        self.data_dir = data_dir
        self.jobs_dir = data_dir / "video_jobs"
        self.jobs_file = data_dir / "video_jobs.json"
        self.jobs_dir.mkdir(parents=True, exist_ok=True)
        self.installer = installer
        self.upload_resolver = upload_resolver
        self.geophoto = geophoto
        self.security = security
        self.on_complete = on_complete
        self.storage = storage
        self._lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}
        self._stop_flags: dict[str, threading.Event] = {}
        self._subscribers: list[queue.Queue[dict[str, Any]]] = []
        self._load()

    @staticmethod
    def _fts_text(j: dict[str, Any]) -> tuple[str, str]:
        title = str(j.get("label") or j.get("url") or j.get("id") or "")
        segs = " ".join(str(s.get("text") or "") for s in ((j.get("transcript") or {}).get("segments") or [])[:200])
        meta = j.get("metadata") or {}
        body = f"{j.get('url', '')} {meta.get('title', '')} {meta.get('uploader', '')} {segs}"
        return title, body

    def _persist_job(self, j: dict[str, Any]) -> None:
        if self.storage is not None:
            title, body = self._fts_text(j)
            self.storage.put("video_jobs", j["id"], j, sort_key=str(j.get("started_at") or ""), title=title, body=body)
        else:
            self._save()

    def _load(self) -> None:
        if self.storage is not None:
            self.storage.migrate_json_if_needed(
                "video_jobs",
                self.jobs_file,
                id_fn=lambda x: str(x.get("id") or ""),
                sort_fn=lambda x: str(x.get("started_at") or ""),
                text_fn=self._fts_text,
            )
            raw = self.storage.list("video_jobs", limit=200)
        else:
            raw = load_json_safe(self.jobs_file, [])
        if isinstance(raw, list):
            for j in raw[-200:]:
                if isinstance(j, dict) and j.get("id"):
                    if j.get("status") == "running":
                        j["status"] = "interrupted"
                    self._jobs[j["id"]] = j

    def _save(self) -> None:
        items = sorted(self._jobs.values(), key=lambda x: x.get("started_at", ""), reverse=True)[:40]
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

    def get_capabilities(self) -> dict[str, Any]:
        return {
            "yt_dlp": self.installer.get_status("yt-dlp").get("status") == "installed",
            "ffmpeg": self.installer.get_status("ffmpeg").get("status") == "installed",
            "faster_whisper": self.installer.get_status("faster-whisper").get("status") == "installed",
            "imagehash": self.installer.get_status("imagehash").get("status") == "installed",
        }

    def has_active_jobs(self) -> bool:
        with self._lock:
            return any(j.get("status") == "running" for j in self._jobs.values())

    def list_jobs(self) -> list[dict[str, Any]]:
        with self._lock:
            ordered = sorted(self._jobs.values(), key=lambda x: x.get("started_at", ""), reverse=True)[:100]
            return [
                {
                    "id": j["id"],
                    "label": j.get("label", ""),
                    "status": j.get("status", "completed"),
                    "source_kind": j.get("source_kind", "upload"),
                    "frame_count": len(j.get("frames") or []),
                    "segment_count": len((j.get("transcript") or {}).get("segments") or []),
                    "geophoto_job_id": j.get("geophoto_job_id", ""),
                    "case_id": j.get("case_id", ""),
                    "started_at": j.get("started_at"),
                    "duration_s": j.get("duration_s"),
                }
                for j in ordered
            ]

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            j = self._jobs.get(job_id)
            return json.loads(json.dumps(j)) if j else None

    def resolve_frame_path(self, job_id: str, frame_name: str) -> Path | None:
        if not re.match(r"^[a-f0-9]+\Z", str(job_id or "")):
            return None
        if not _SAFE_FRAME_RE.match(str(frame_name or "")):
            return None
        jobs_root = self.jobs_dir.resolve()
        job_raw = self.jobs_dir / job_id
        frames_raw = job_raw / "frames"
        if job_raw.is_symlink() or frames_raw.is_symlink():
            return None
        base = frames_raw.resolve()
        if not is_within(base, jobs_root):
            return None
        raw_target = base / frame_name
        if raw_target.is_symlink():
            return None
        target = raw_target.resolve()
        if not is_within(target, base) or not target.is_file():
            return None
        return target

    def delete_job(self, job_id: str) -> bool:
        if not re.match(r"^[a-f0-9]+\Z", str(job_id or "")):
            return False
        with self._lock:
            if job_id not in self._jobs:
                return False
            if self._jobs[job_id].get("status") == "running":
                raise RuntimeError("Stop running video job first.")
            del self._jobs[job_id]
            if self.storage is not None:
                self.storage.delete("video_jobs", job_id)
            else:
                self._save()
        folder = self.jobs_dir / job_id
        if folder.exists() and not folder.is_symlink() and is_within(folder.resolve(), self.jobs_dir.resolve()):
            remove_tree_robust(folder)
        return True

    def clear_all(self) -> int:
        with self._lock:
            if any(j.get("status") == "running" for j in self._jobs.values()):
                raise RuntimeError("Stop running video jobs before clearing data.")
            n = len(self._jobs)
            self._jobs.clear()
            self._stop_flags.clear()
            if self.storage is not None:
                self.storage.clear("video_jobs")
                self.jobs_file.unlink(missing_ok=True)
            else:
                self._save()
        for child in list(self.jobs_dir.iterdir()):
            if is_within(child, self.jobs_dir):
                remove_tree_robust(child) if child.is_dir() else child.unlink(missing_ok=True)
        return n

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
        file_id: str = "",
        url: str = "",
        options: dict[str, Any] | None = None,
        case_id: str = "",
    ) -> dict[str, Any]:
        if self.security is not None:
            self.security.ensure_lawful_use()
        clean_url = _normalize_video_url(url)
        src_path: Path | None = None
        if clean_url:
            if self.security is not None:
                self.security.check_target(clean_url, "url", check_lawful_use=False)
            if self.installer.get_status("yt-dlp").get("status") != "installed":
                raise RuntimeError("Install yt-dlp first to analyze video URLs.")
            source_kind = "url"
            label = clean_url[:90]
        else:
            src_path = self.upload_resolver(str(file_id or ""))
            if not src_path or not src_path.exists():
                raise ValueError("Upload a video/audio file or enter a public URL.")
            source_kind = "upload"
            label = src_path.name

        opts = options or {}
        raw_interval = opts.get("interval_s")
        raw_max_frames = opts.get("max_frames")
        if isinstance(raw_interval, bool) or isinstance(raw_max_frames, bool):
            raise ValueError("interval_s and max_frames must be integers.")
        whisper_lang = str(opts.get("whisper_lang") or "").strip().lower()
        job_opts: dict[str, Any] = {
            "extract_frames": bool(opts.get("extract_frames", True)),
            "interval_s": max(1, min(60, int(raw_interval or 5))),
            "max_frames": max(1, min(20, int(raw_max_frames or 8))),
            "run_geophoto": bool(opts.get("run_geophoto", True)),
            "run_whisper": bool(opts.get("run_whisper", True)),
            "whisper_model": str(opts.get("whisper_model") or "base").lower(),
            "whisper_lang": whisper_lang,
        }
        if job_opts["whisper_model"] not in ("tiny", "base", "small", "medium"):
            job_opts["whisper_model"] = "base"
        if whisper_lang and not re.match(r"^[a-z]{2,3}\Z", whisper_lang):
            raise ValueError("Whisper language code must be 2-3 lowercase letters (e.g. en, ru, uz) or blank.")

        job_id = uuid.uuid4().hex[:12]
        stop_ev = threading.Event()
        job: dict[str, Any] = {
            "id": job_id,
            "label": label,
            "source_kind": source_kind,
            "url": clean_url,
            "case_id": str(case_id or ""),
            "options": job_opts,
            "status": "running",
            "stages": {
                "download": "queued" if source_kind == "url" else "skipped",
                "keyframes": "queued" if job_opts["extract_frames"] else "skipped",
                "geophoto": "queued" if (job_opts["extract_frames"] and job_opts["run_geophoto"]) else "skipped",
                "whisper": "queued" if job_opts["run_whisper"] else "skipped",
            },
            "stage_errors": {},
            "metadata": {},
            "frames": [],
            "geophoto_job_id": "",
            "transcript": None,
            "entities": [],
            "started_at": _now_iso(),
            "finished_at": None,
            "duration_s": None,
        }
        with self._lock:
            self._jobs[job_id] = job
            self._stop_flags[job_id] = stop_ev
            self._persist_job(job)
        self._broadcast({"type": "video_job_state", "job": self.get_job(job_id)})

        threading.Thread(
            target=self._worker,
            args=(job_id, src_path, clean_url, job_opts, stop_ev),
            name=f"video-{job_id}",
            daemon=True,
        ).start()
        return self.get_job(job_id) or job

    def _update_job(self, job_id: str, mutator: Callable[[dict[str, Any]], Any]) -> None:
        with self._lock:
            j = self._jobs.get(job_id)
            if not j:
                return
            mutator(j)
            self._persist_job(j)
            snap = json.loads(json.dumps(j))
        self._broadcast({"type": "video_job_state", "job": snap})

    def _worker(
        self,
        job_id: str,
        src_path: Path | None,
        url: str,
        opts: dict[str, Any],
        stop_ev: threading.Event,
    ) -> None:
        t0 = time.time()
        job_dir = self.jobs_dir / job_id
        media_dir = job_dir / "media"
        frames_dir = job_dir / "frames"
        media_dir.mkdir(parents=True, exist_ok=True)
        frames_dir.mkdir(parents=True, exist_ok=True)
        final_status = "completed"
        media_file = src_path
        whisper_failed = False

        try:
            # 1) Optional URL download via yt-dlp
            if url:
                self._update_job(job_id, lambda j: j["stages"].update({"download": "running"}))
                yt_st = self.installer.verify_before_run("yt-dlp") if hasattr(self.installer, "verify_before_run") else self.installer.get_status("yt-dlp")
                if yt_st.get("status") != "installed" or (not yt_st.get("executable") and not yt_st.get("python")):
                    msg = "yt-dlp is not installed."
                    self._update_job(job_id, lambda j: (j["stages"].update({"download": "failed"}), j["stage_errors"].update({"download": msg})))
                    raise RuntimeError(msg)
                yt_cmd = [yt_st["executable"]] if yt_st.get("executable") else [yt_st["python"], "-m", "yt_dlp"]
                yt_cmd.extend([
                    "--ignore-config",
                    "--no-warnings",
                    "--no-playlist",
                    "--max-downloads", "1",
                    "--max-filesize", _MAX_YTDLP_FILESIZE,
                    "--write-info-json",
                    "-f", "best[height<=720][ext=mp4]/best[height<=720]/bestaudio/best",
                    "-P", str(media_dir),
                    "-o", "source.%(ext)s",
                    "--",
                    url,
                ])
                rc, stdout, stderr = _run_interruptible(yt_cmd, cwd=media_dir, timeout=300.0, stop_ev=stop_ev, allow_network=True)
                if rc != 0:
                    msg = (stderr or stdout).strip()[-300:] or f"yt-dlp exited with {rc}"
                    self._update_job(job_id, lambda j: (j["stages"].update({"download": "failed"}), j["stage_errors"].update({"download": msg})))
                    raise RuntimeError(msg)
                media_root = media_dir.resolve()
                info_json = next(
                    (p for p in media_dir.glob("*.info.json") if not p.is_symlink() and is_within(p.resolve(), media_root)),
                    None,
                )
                meta: dict[str, Any] = {}
                if info_json:
                    try:
                        raw = json.loads(info_json.read_text(encoding="utf-8", errors="replace"))
                        if isinstance(raw, dict):
                            meta = {
                                "title": str(raw.get("title") or "")[:200],
                                "uploader": str(raw.get("uploader") or raw.get("channel") or "")[:120],
                                "upload_date": str(raw.get("upload_date") or ""),
                                "duration": raw.get("duration"),
                                "view_count": raw.get("view_count"),
                                "location": str(raw.get("location") or "")[:160],
                                "extractor": str(raw.get("extractor_key") or ""),
                            }
                    except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
                        logger.warning("Failed to parse yt-dlp metadata JSON %s: %s", info_json.name, exc)
                cand = next(
                    (
                        p for p in media_dir.iterdir()
                        if not p.is_symlink()
                        and is_within(p.resolve(), media_root)
                        and p.is_file()
                        and p.suffix.lower() in VIDEO_EXTENSIONS
                    ),
                    None,
                )
                if not cand:
                    raise RuntimeError("yt-dlp completed but no media file was saved.")
                media_file = cand
                self._update_job(job_id, lambda j: (
                    j["stages"].update({"download": "completed"}),
                    j.update({"metadata": meta, "label": meta.get("title") or cand.name}),
                ))

            if media_file is None or not media_file.exists():
                raise RuntimeError("No media file available.")

            is_audio_only = media_file.suffix.lower() in AUDIO_ONLY_EXTENSIONS
            extracted_paths: list[tuple[str, Path]] = []

            # 2) Keyframe extraction via FFmpeg
            if opts["extract_frames"] and not is_audio_only:
                ff_st = self.installer.verify_before_run("ffmpeg") if hasattr(self.installer, "verify_before_run") else self.installer.get_status("ffmpeg")
                if ff_st.get("status") != "installed" or not ff_st.get("executable"):
                    self._update_job(job_id, lambda j: (
                        j["stages"].update({"keyframes": "skipped", "geophoto": "skipped"}),
                        j["stage_errors"].update({"keyframes": "FFmpeg is not installed yet (install from Tools → FFmpeg)."}),
                    ))
                else:
                    self._update_job(job_id, lambda j: j["stages"].update({"keyframes": "running"}))
                    try:
                        frame_pat = str(frames_dir / "frame_%03d.jpg")
                        ff_cmd = [
                            ff_st["executable"], "-nostdin", "-y", "-hide_banner",
                            "-protocol_whitelist", "file",
                            "-i", str(media_file),
                            "-vf", f"fps=1/{opts['interval_s']},scale='min(1920,iw)':'min(1920,ih)':force_original_aspect_ratio=decrease",
                            "-frames:v", str(opts["max_frames"]),
                            "-q:v", "2", frame_pat,
                        ]
                        rc, stdout, stderr = _run_interruptible(ff_cmd, cwd=frames_dir, timeout=180.0, stop_ev=stop_ev, allow_network=False)
                        frame_files = sorted(p for p in frames_dir.glob("frame_*.jpg") if p.is_file())
                        if rc != 0 and not frame_files:
                            raise RuntimeError((stderr or stdout).strip()[-280:] or f"FFmpeg exited {rc}")
                        frame_meta = []
                        for idx, fp in enumerate(frame_files):
                            t_sec = idx * int(opts["interval_s"])
                            extracted_paths.append((fp.name, fp))
                            frame_meta.append({
                                "name": fp.name,
                                "url": f"/api/video/frame/{job_id}/{fp.name}",
                                "timestamp_s": t_sec,
                            })
                        self._update_job(job_id, lambda j: (
                            j["stages"].update({"keyframes": "completed"}),
                            j.update({"frames": frame_meta}),
                        ))
                    except InterruptedError:
                        raise
                    except Exception as exc:
                        err_kf = str(exc)[:280]

                        def _mark_kf_failed(j: dict[str, Any]) -> None:
                            j["stages"].update({"keyframes": "failed", "geophoto": "skipped"})
                            j["stage_errors"].update({"keyframes": err_kf})

                        self._update_job(job_id, _mark_kf_failed)
            elif is_audio_only and opts["extract_frames"]:
                self._update_job(job_id, lambda j: j["stages"].update({"keyframes": "skipped", "geophoto": "skipped"}))

            # 3) Feed keyframes directly into Geo-Photo Studio (EXIF/Sun/GeoCLIP/OSV-5M/OCR)
            if extracted_paths and opts["run_geophoto"] and self.geophoto is not None:
                self._update_job(job_id, lambda j: j["stages"].update({"geophoto": "running"}))
                try:
                    cur = self.get_job(job_id) or {}
                    geo_job = self.geophoto.start_job(
                        mode="video_keyframes",
                        local_paths=extracted_paths,
                        options={"run_exif": True, "run_sun": True, "run_geoclip": True, "run_osv5m": True, "run_ocr": True, "skip_ml_on_exif": False, "top_k": 5},
                        case_id=cur.get("case_id", ""),
                    )
                    self._update_job(job_id, lambda j: (
                        j["stages"].update({"geophoto": "completed"}),
                        j.update({"geophoto_job_id": geo_job["id"]}),
                    ))
                except Exception as exc:
                    err_geo = str(exc)[:280]

                    def _mark_geo_failed(j: dict[str, Any]) -> None:
                        j["stages"].update({"geophoto": "failed"})
                        j["stage_errors"].update({"geophoto": err_geo})

                    self._update_job(job_id, _mark_geo_failed)
            elif opts["run_geophoto"] and not extracted_paths:
                self._update_job(job_id, lambda j: j["stages"].update({"geophoto": "skipped"}))

            # 4) Local transcription via faster-whisper
            if opts["run_whisper"]:
                fw_st = self.installer.verify_before_run("faster-whisper") if hasattr(self.installer, "verify_before_run") else self.installer.get_status("faster-whisper")
                if fw_st.get("status") != "installed" or not fw_st.get("python"):
                    self._update_job(job_id, lambda j: (
                        j["stages"].update({"whisper": "skipped"}),
                        j["stage_errors"].update({"whisper": "faster-whisper is not installed yet (install from Tools → faster-whisper)."}),
                    ))
                else:
                    self._update_job(job_id, lambda j: j["stages"].update({"whisper": "running"}))
                    try:
                        snippet = (
                            "import json, sys\n"
                            "from faster_whisper import WhisperModel\n"
                            "src, msize, lang = sys.argv[1], sys.argv[2], (sys.argv[3] or None)\n"
                            "model = WhisperModel(msize, device='cpu', compute_type='int8')\n"
                            "segs, info = model.transcribe(src, language=lang, vad_filter=True)\n"
                            "rows = [{'start': round(s.start, 2), 'end': round(s.end, 2), 'text': s.text.strip()} for s in segs if s.text.strip()]\n"
                            "print('__WHISPER_JSON__' + json.dumps({'language': str(info.language or ''), 'language_probability': round(float(info.language_probability or 0.0), 3), 'duration': round(float(info.duration or 0.0), 2), 'segments': rows}, ensure_ascii=False))\n"
                        )
                        rc, stdout, stderr = _run_interruptible(
                            [fw_st["python"], "-c", snippet, str(media_file), opts["whisper_model"], opts["whisper_lang"]],
                            timeout=600.0,
                            stop_ev=stop_ev,
                        )
                        marker = next((ln for ln in stdout.splitlines() if ln.startswith("__WHISPER_JSON__")), "")
                        if rc != 0 or not marker:
                            raise RuntimeError((stderr or stdout).strip()[-280:] or f"faster-whisper exited {rc}")
                        tr = json.loads(marker[len("__WHISPER_JSON__"):])
                        if not isinstance(tr, dict):
                            raise RuntimeError("faster-whisper returned non-object JSON output.")
                        full_text = " ".join(str(s.get("text", "")) for s in (tr.get("segments") or []) if isinstance(s, dict))
                        entities = extract_entities_from_text(full_text)[:60]
                        self._update_job(job_id, lambda j: (
                            j["stages"].update({"whisper": "completed"}),
                            j.update({"transcript": tr, "entities": entities}),
                        ))
                    except InterruptedError:
                        whisper_failed = True
                        raise
                    except Exception as exc:
                        whisper_failed = True
                        err_wh = str(exc)[:280]

                        def _mark_wh_failed(j: dict[str, Any]) -> None:
                            j["stages"].update({"whisper": "failed"})
                            j["stage_errors"].update({"whisper": err_wh})

                        self._update_job(job_id, _mark_wh_failed)
        except InterruptedError:
            final_status = "stopped"
        except Exception as exc:
            final_status = "failed"
            err_pipe = str(exc)[:300]

            def _mark_pipe_err(j: dict[str, Any]) -> None:
                j["stage_errors"].setdefault("pipeline", err_pipe)

            self._update_job(job_id, _mark_pipe_err)
        finally:
            effective_status = "stopped" if stop_ev.is_set() else final_status
            # Clean up partial download artifacts; remove downloaded media_dir on failure/stop/whisper failure.
            try:
                if media_dir.exists() and is_within(media_dir.resolve(), self.jobs_dir.resolve()):
                    if effective_status in ("failed", "stopped") or (url and whisper_failed):
                        remove_tree_robust(media_dir)
                    else:
                        for part in list(media_dir.iterdir()):
                            if part.is_file() and part.suffix.lower() in (".part", ".ytdl", ".temp"):
                                part.unlink(missing_ok=True)
                if frames_dir.exists() and is_within(frames_dir.resolve(), self.jobs_dir.resolve()):
                    if not any(frames_dir.iterdir()):
                        frames_dir.rmdir()
            except OSError:
                pass
            dur = round(time.time() - t0, 2)
            self._update_job(job_id, lambda j: j.update({
                "status": effective_status,
                "finished_at": _now_iso(),
                "duration_s": dur,
            }))
            with self._lock:
                self._stop_flags.pop(job_id, None)
            snap = self.get_job(job_id)
            if snap and self.on_complete is not None:
                try:
                    self.on_complete(snap)
                except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, RuntimeError) as exc:
                    logger.warning("Video job %s on_complete callback failed: %s", job_id, exc)

    def shutdown(self) -> None:
        with self._lock:
            evs = list(self._stop_flags.values())
        for ev in evs:
            ev.set()
