"""HTTP route handlers for Geo-Photo, Video OSINT, model runtime, and Telegram OSINT."""

from __future__ import annotations

from http import HTTPStatus
import math
import mimetypes
import re
from typing import TYPE_CHECKING
import urllib.parse

from .geophoto import compute_solar_analysis
from .platform_utils import guess_image_mime

if TYPE_CHECKING:
    from .server import AppContext, OSINTRequestHandler


def dispatch_media_get(
    handler: OSINTRequestHandler,
    ctx: AppContext,
    path: str,
    parsed: urllib.parse.ParseResult,
) -> bool:
    if path == "/api/geophoto/status":
        qs = urllib.parse.parse_qs(parsed.query)
        refresh = (qs.get("refresh") or [""])[0] in ("1", "true")
        handler._send_json(ctx.geophoto.get_capabilities(refresh=refresh))
        return True
    if path == "/api/geophoto/vlm":
        handler._send_json(ctx.geophoto.vlm.get_status())
        return True
    if path == "/api/geophoto/runtime":
        qs = urllib.parse.parse_qs(parsed.query)
        force = (qs.get("refresh") or [""])[0] in ("1", "true")
        handler._send_json(ctx.geophoto.get_runtime_status(force=force, async_probe=not force) or {})
        return True
    if path == "/api/geophoto/jobs":
        handler._send_json({"jobs": ctx.geophoto.list_jobs()})
        return True
    if path == "/api/video/status":
        handler._send_json(ctx.video.get_capabilities())
        return True
    if path == "/api/video/jobs":
        handler._send_json({"jobs": ctx.video.list_jobs()})
        return True

    m = re.match(r"^/api/video/jobs/([a-f0-9]+)$", path)
    if m:
        vj = ctx.video.get_job(m.group(1))
        if not vj:
            handler._send_error_json("Video job not found.", 404)
            return True
        handler._send_json({"job": vj})
        return True

    m = re.match(r"^/api/video/frame/([a-f0-9]+)/([A-Za-z0-9._\-]+)$", path)
    if m:
        target = ctx.video.resolve_frame_path(m.group(1), m.group(2))
        if not target:
            handler._send_error_json("Frame not found.", 404)
            return True
        ctype = guess_image_mime(target) or mimetypes.guess_type(str(target))[0]
        frame_hdrs = {
            "Cache-Control": "private, max-age=300",
            "Content-Security-Policy": "default-src 'none'; sandbox",
        }
        if ctype == "image/svg+xml":
            frame_hdrs["Content-Disposition"] = 'attachment; filename="frame.svg"'
        handler._send_file(target, ctype or "image/jpeg", extra_headers=frame_hdrs)
        return True

    if path == "/api/telegram/status":
        handler._send_json(ctx.telegram.get_status())
        return True
    if path == "/api/telegram/runs":
        handler._send_json({"runs": ctx.telegram.list_runs()})
        return True

    m = re.match(r"^/api/telegram/runs/([a-f0-9]+)/export$", path)
    if m:
        qs = urllib.parse.parse_qs(parsed.query)
        fmt = (qs.get("format") or ["csv"])[0]
        exported = ctx.telegram.export_run(m.group(1), fmt)
        if not exported:
            handler._send_error_json("Telegram run not found.", 404)
            return True
        body, ctype, fname = exported
        handler._send_bytes(
            body,
            ctype,
            extra_headers={"Content-Disposition": f'attachment; filename="{fname}"', "Cache-Control": "no-store"},
        )
        return True

    m = re.match(r"^/api/telegram/runs/([a-f0-9]+)$", path)
    if m:
        rec = ctx.telegram.get_run(m.group(1))
        if not rec:
            handler._send_error_json("Telegram run not found.", 404)
            return True
        handler._send_json({"run": rec})
        return True

    m = re.match(r"^/api/geophoto/jobs/([a-f0-9]+)/export$", path)
    if m:
        qs = urllib.parse.parse_qs(parsed.query)
        fmt = (qs.get("format") or ["csv"])[0]
        exported = ctx.geophoto.export_job(m.group(1), fmt)
        if not exported:
            handler._send_error_json("Geo-Photo job not found.", 404)
            return True
        body, ctype, fname = exported
        handler._send_bytes(
            body,
            ctype,
            extra_headers={"Content-Disposition": f'attachment; filename="{fname}"', "Cache-Control": "no-store"},
        )
        return True

    m = re.match(r"^/api/geophoto/jobs/([a-f0-9]+)$", path)
    if m:
        job = ctx.geophoto.get_job(m.group(1))
        if not job:
            handler._send_error_json("Geo-Photo job not found.", 404)
            return True
        handler._send_json({"job": job})
        return True

    m = re.match(r"^/api/geophoto/image/([a-f0-9]+)/([a-f0-9]+)$", path)
    if m:
        target = ctx.geophoto.resolve_item_path(m.group(1), m.group(2))
        if not target or not target.is_file():
            handler._send_error_json("Image not found.", 404)
            return True
        ctype = guess_image_mime(target) or "application/octet-stream"
        img_hdrs = {
            "Cache-Control": "private, max-age=300",
            "Content-Security-Policy": "default-src 'none'; sandbox",
        }
        if ctype == "image/svg+xml":
            img_hdrs["Content-Disposition"] = 'attachment; filename="image.svg"'
        handler._send_file(target, ctype, extra_headers=img_hdrs)
        return True

    return False


def dispatch_media_post(
    handler: OSINTRequestHandler,
    ctx: AppContext,
    path: str,
    _parsed: urllib.parse.ParseResult,
) -> bool:
    if path in ("/api/geophoto/analyze", "/api/geophoto/batch"):
        ctx.security.ensure_lawful_use()
        body = handler._read_json()
        raw_fids = body.get("file_ids")
        file_ids: list[str] = [str(x) for x in raw_fids] if isinstance(raw_fids, list) else []
        if body.get("file_id"):
            first_fid = str(body["file_id"])
            file_ids = [first_fid] + [x for x in file_ids if x != first_fid]
        folder_path = str(body.get("folder_path") or "")
        raw_opts = body.get("options")
        options = raw_opts if isinstance(raw_opts, dict) else {}
        case_id = str(body.get("case_id") or "")
        mode = "batch_folder" if folder_path else ("batch_upload" if len(file_ids) > 1 else "single")
        with ctx.guard_start():
            job = ctx.geophoto.start_job(mode=mode, file_ids=file_ids, folder_path=folder_path, options=options, case_id=case_id)
        handler._send_json({"job": job}, status=HTTPStatus.ACCEPTED)
        return True

    if path == "/api/video/analyze":
        ctx.security.ensure_lawful_use()
        body = handler._read_json()
        with ctx.guard_start():
            job = ctx.video.start_job(
                file_id=str(body.get("file_id") or ""),
                url=str(body.get("url") or ""),
                options=body.get("options") if isinstance(body.get("options"), dict) else {},
                case_id=str(body.get("case_id") or ""),
            )
        handler._send_json({"job": job}, status=HTTPStatus.ACCEPTED)
        return True

    m = re.match(r"^/api/video/jobs/([a-f0-9]+)/stop$", path)
    if m:
        handler._send_json({"stopped": ctx.video.stop_job(m.group(1))})
        return True

    if path == "/api/geophoto/sun-estimate":
        body = handler._read_json()
        try:
            raw_lat = body.get("lat")
            raw_lon = body.get("lon")
            if raw_lat is None or raw_lon is None:
                raise ValueError("Invalid numeric parameters.")
            lat = float(raw_lat)
            lon = float(raw_lon)
            sr_raw = body.get("shadow_ratio")
            sr = float(sr_raw) if sr_raw not in (None, "") else None
            tz_raw = body.get("tz_offset_hours")
            tz_h = float(tz_raw) if tz_raw not in (None, "") else None
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid numeric parameters.") from exc
        if not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
            raise ValueError("Invalid latitude/longitude.")
        if sr is not None and not math.isfinite(sr):
            raise ValueError("Invalid shadow_ratio parameter.")
        if tz_h is not None and not math.isfinite(tz_h):
            raise ValueError("Invalid tz_offset_hours parameter.")
        res = compute_solar_analysis(
            lat,
            lon,
            date_str=str(body.get("date") or ""),
            exif_dt_str=str(body.get("exif_dt") or ""),
            shadow_ratio=sr,
            tz_offset_hours=tz_h,
            data_dir=ctx.data_dir,
        )
        handler._send_json({"solar": res})
        return True

    if path == "/api/geophoto/vlm/config":
        body = handler._read_json()
        cfg = ctx.geophoto.vlm.update(body)
        ctx.geophoto._broadcast({"type": "geophoto_caps_updated"})
        handler._send_json({"config": cfg, "vlm": ctx.geophoto.vlm.get_status()})
        return True

    if path == "/api/geophoto/runtime/config":
        body = handler._read_json()
        cfg = ctx.model_runtime.update_config(body)
        rt = ctx.geophoto.get_runtime_status(force=False)
        ctx.geophoto._broadcast({"type": "geophoto_caps_updated"})
        handler._send_json({"config": cfg, "runtime": rt})
        return True

    if path == "/api/geophoto/runtime/offload":
        handler._read_json()
        ollama_url = ctx.geophoto.vlm.get_config().get("ollama_url") or "http://127.0.0.1:11434"
        res = ctx.model_runtime.offload_now(reason="manual", include_ollama=True, ollama_url=ollama_url)
        rt = ctx.geophoto.get_runtime_status(force=False)
        ctx.geophoto._broadcast({"type": "geophoto_caps_updated"})
        handler._send_json({"offload": res, "runtime": rt})
        return True

    if path == "/api/geophoto/vlm-verify":
        ctx.security.ensure_lawful_use()
        body = handler._read_json()
        res, status = ctx.geophoto.verify_item_with_vlm(
            str(body.get("job_id") or ""),
            str(body.get("item_id") or ""),
            provider=str(body.get("provider") or ""),
            model_override=str(body.get("model") or ""),
            confirm_heavy_vlm=bool(body.get("confirm_heavy_vlm", False)),
        )
        handler._send_json(res, status=status)
        return True

    if path == "/api/geophoto/rapidocr/install":
        handler._read_json()
        ctx.security.ensure_lawful_use()
        with ctx.guard_start():
            st = ctx.geophoto.start_rapidocr_install()
        handler._send_json({"install": st}, status=HTTPStatus.ACCEPTED)
        return True

    if path == "/api/geophoto/osv5m/install":
        handler._read_json()
        ctx.security.ensure_lawful_use()
        with ctx.guard_start():
            st = ctx.geophoto.start_osv5m_install()
        handler._send_json({"install": st}, status=HTTPStatus.ACCEPTED)
        return True

    if path == "/api/geophoto/geonames/install":
        handler._read_json()
        ctx.security.ensure_lawful_use()
        with ctx.guard_start():
            st = ctx.geophoto.start_geonames_install()
        handler._send_json({"install": st}, status=HTTPStatus.ACCEPTED)
        return True

    if path == "/api/geophoto/runtime/install-cuda":
        handler._read_json()
        ctx.security.ensure_lawful_use()
        with ctx.guard_start():
            st = ctx.geophoto.start_cuda_torch_install()
        handler._send_json({"install": st}, status=HTTPStatus.ACCEPTED)
        return True

    if path == "/api/telegram/config":
        body = handler._read_json()
        cfg = ctx.telegram.config.update(body)
        handler._send_json({"config": cfg, "status": ctx.telegram.get_status()})
        return True

    if path == "/api/telegram/tgden/probe":
        handler._read_json()
        res, status = ctx.telegram.probe_tgden_mcp()
        handler._send_json(res, status=status)
        return True

    if path == "/api/telegram/tgstat/probe":
        handler._read_json()
        res, status = ctx.telegram.probe_tgstat_usage()
        handler._send_json(res, status=status)
        return True

    if path == "/api/telegram/search":
        body = handler._read_json()
        raw_provs = body.get("providers")
        provs: list[str] = [str(x) for x in raw_provs] if isinstance(raw_provs, list) else []
        raw_mm = body.get("mode_map")
        mode_map: dict[str, str] = {str(k): str(v) for k, v in raw_mm.items()} if isinstance(raw_mm, dict) else {}
        try:
            lim = int(body.get("limit") or 20)
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid limit parameter.") from exc
        raw_dork = body.get("dork_opts")
        dork_opts = raw_dork if isinstance(raw_dork, dict) else None
        with ctx.guard_start():
            rec = ctx.telegram.execute_search(
                providers=provs,
                query=str(body.get("query") or ""),
                mode_map=mode_map,
                limit=lim,
                author=str(body.get("author") or ""),
                channel=str(body.get("channel") or ""),
                case_id=str(body.get("case_id") or ""),
                dork_opts=dork_opts,
            )
        handler._send_json({"run": rec})
        return True

    m = re.match(r"^/api/telegram/runs/([a-f0-9]+)/synthesize$", path)
    if m:
        res, status = ctx.telegram.synthesize_run(m.group(1))
        handler._send_json(res, status=status)
        return True

    m = re.match(r"^/api/geophoto/jobs/([a-f0-9]+)/stop$", path)
    if m:
        handler._send_json({"stopped": ctx.geophoto.stop_job(m.group(1))})
        return True

    return False


def dispatch_media_delete(handler: OSINTRequestHandler, ctx: AppContext, path: str) -> bool:
    m = re.match(r"^/api/video/jobs/([a-f0-9]+)$", path)
    if m:
        try:
            ok = ctx.video.delete_job(m.group(1))
            handler._send_json({"deleted": ok}, status=200 if ok else 404)
        except RuntimeError as exc:
            handler._send_error_json(str(exc), status=409)
        return True
    m = re.match(r"^/api/geophoto/jobs/([a-f0-9]+)$", path)
    if m:
        try:
            ok = ctx.geophoto.delete_job(m.group(1))
            handler._send_json({"deleted": ok}, status=200 if ok else 404)
        except RuntimeError as exc:
            handler._send_error_json(str(exc), status=409)
        return True
    m = re.match(r"^/api/telegram/runs/([a-f0-9]+)$", path)
    if m:
        ok = ctx.telegram.delete_run(m.group(1))
        handler._send_json({"deleted": ok}, status=200 if ok else 404)
        return True
    return False
