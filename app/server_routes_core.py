"""HTTP route handlers for core catalog, tools, runs, search, security, settings, and uploads."""

from __future__ import annotations

from http import HTTPStatus
import mimetypes
from pathlib import Path
import re
from typing import TYPE_CHECKING, Any
import urllib.parse
import uuid

from .platform_utils import guess_image_mime, is_within, system_summary
from .probability import get_pivot_catalog
from .registry import CATEGORIES, TOOLS, get_tool

if TYPE_CHECKING:
    from .server import AppContext, OSINTRequestHandler

MAX_UPLOAD_BYTES = 200 * 1024 * 1024  # 200 MB for ExifTool / image / video inspection


def dispatch_core_get(
    handler: OSINTRequestHandler,
    ctx: AppContext,
    path: str,
    parsed: urllib.parse.ParseResult,
) -> bool:
    if path == "/api/health":
        handler._send_json({"ok": True, "name": "OSINT", "port": ctx.port})
        return True
    if path == "/api/events":
        handler._handle_sse()
        return True
    if path == "/api/catalog":
        statuses = ctx.installer.get_all_statuses()
        sys_info = system_summary()
        sys_info["data_dir"] = str(ctx.data_dir)
        handler._send_json(
            {
                "categories": CATEGORIES,
                "tools": [
                    {**t.to_dict(), "state": statuses.get(t.id, {"status": "not_installed"})}
                    for t in TOOLS
                ],
                "settings": ctx.settings.get(),
                "security": ctx.security.get(),
                "service": ctx.runner.get_service_status(),
                "system": sys_info,
                "keys": ctx.keys.list_public(),
                "vault": ctx.keys.vault_status(),
            }
        )
        return True
    if path == "/api/keys":
        handler._send_json({"keys": ctx.keys.list_public(), "vault": ctx.keys.vault_status()})
        return True
    if path == "/api/keys/vault":
        handler._send_json({"vault": ctx.keys.vault_status()})
        return True
    if path == "/api/settings":
        handler._send_json(ctx.settings.get())
        return True
    if path == "/api/security":
        handler._send_json(ctx.security.get())
        return True
    if path == "/api/runs":
        handler._send_json({"runs": ctx.runner.list_runs()})
        return True
    if path == "/api/search/goals":
        handler._send_json({"goals": ctx.aggregator.list_goals()})
        return True
    if path == "/api/search":
        handler._send_json({"searches": ctx.aggregator.list_searches()})
        return True
    if path == "/api/services/spiderfoot":
        handler._send_json(ctx.runner.get_service_status())
        return True
    if path == "/api/pivot-tools":
        handler._send_json({
            "pivot": get_pivot_catalog(ctx.installer.get_all_statuses(), ctx.keys.configured_set()),
        })
        return True
    if path == "/api/history/search":
        qs = urllib.parse.parse_qs(parsed.query)
        q = (qs.get("q") or [""])[0]
        handler._send_json(
            ctx.cases.search_all_history(
                q,
                runner=ctx.runner,
                aggregator=ctx.aggregator,
                workflows=ctx.workflows,
                geophoto=ctx.geophoto,
                telegram=ctx.telegram,
                storage=ctx.storage,
            )
        )
        return True

    m = re.match(r"^/api/uploads/([a-f0-9]{32})$", path)
    if m:
        target = ctx.runner.resolve_upload(m.group(1))
        if not target or not target.is_file():
            handler._send_error_json("Upload not found.", 404)
            return True
        ctype = guess_image_mime(target)
        if not ctype or ctype == "image/svg+xml":
            handler._send_error_json("Not an image preview.", 403)
            return True
        handler._send_file(
            target,
            ctype,
            extra_headers={
                "Cache-Control": "private, max-age=300",
                "Content-Security-Policy": "default-src 'none'; sandbox",
            },
        )
        return True

    m = re.match(r"^/api/search/([a-f0-9]+)/export$", path)
    if m:
        qs = urllib.parse.parse_qs(parsed.query)
        fmt = (qs.get("format") or ["csv"])[0]
        exported = ctx.aggregator.export_search(m.group(1), fmt)
        if not exported:
            handler._send_error_json("Search not found.", 404)
            return True
        body, ctype, fname = exported
        handler._send_bytes(
            body,
            ctype,
            extra_headers={"Content-Disposition": f'attachment; filename="{fname}"', "Cache-Control": "no-store"},
        )
        return True

    m = re.match(r"^/api/search/([a-f0-9]+)$", path)
    if m:
        data = ctx.aggregator.get_search(m.group(1))
        if not data:
            handler._send_error_json("Search not found.", 404)
            return True
        handler._send_json(data)
        return True

    m = re.match(r"^/api/tools/([a-z0-9\-]+)/logs$", path)
    if m:
        tool_id = m.group(1)
        if not get_tool(tool_id):
            handler._send_error_json("Tool not found.", 404)
            return True
        handler._send_json({"tool_id": tool_id, "logs": ctx.installer.get_logs(tool_id)})
        return True

    m = re.match(r"^/api/runs/([a-f0-9]+)$", path)
    if m:
        data = ctx.runner.get_run(m.group(1))
        if not data:
            handler._send_error_json("Run not found.", 404)
            return True
        handler._send_json(data)
        return True

    m = re.match(r"^/api/runs/([a-f0-9]+)/artifacts/(.+)$", path)
    if m:
        run_id, rel = m.group(1), urllib.parse.unquote(m.group(2))
        if "\x00" in rel:
            handler._send_error_json("Artifact not found.", 404)
            return True
        base = (ctx.runner.outputs_dir / run_id).resolve()
        target = (base / rel).resolve()
        if not is_within(target, base) or not target.is_file():
            handler._send_error_json("Artifact not found.", 404)
            return True
        ctype, _ = mimetypes.guess_type(str(target))
        safe_art_name = re.sub(r"[^A-Za-z0-9._\-]", "_", target.name)[:128] or "artifact.bin"
        handler._send_file(
            target,
            ctype or "application/octet-stream",
            extra_headers={
                "Content-Disposition": f'attachment; filename="{safe_art_name}"',
                "Content-Security-Policy": "default-src 'none'; sandbox",
                "Cache-Control": "no-store",
            },
        )
        return True

    return False


def _handle_upload(handler: OSINTRequestHandler, ctx: AppContext) -> None:
    try:
        length = int(handler.headers.get("Content-Length") or 0)
    except ValueError as exc:
        raise ValueError("Invalid Content-Length header.") from exc
    if length <= 0:
        raise ValueError("Empty upload.")
    if length > MAX_UPLOAD_BYTES:
        handler._send_error_json("File exceeds 200 MB limit.", status=413)
        return
    raw_name = urllib.parse.unquote(handler.headers.get("X-Filename") or "file.bin").replace("\\", "/")
    cleaned_name = re.sub(r"[^A-Za-z0-9._ \-]", "_", Path(raw_name).name) or "file.bin"
    raw_suffix = Path(cleaned_name).suffix
    suffix = raw_suffix if re.match(r"^\.[A-Za-z0-9]{1,15}$", raw_suffix) else ""
    if len(cleaned_name) > 128:
        if suffix:
            stem = Path(cleaned_name).stem[: max(1, 128 - len(suffix))]
            safe_name = f"{stem}{suffix}"
        else:
            safe_name = cleaned_name[:128]
    else:
        safe_name = cleaned_name
    file_id = uuid.uuid4().hex
    dest = (ctx.uploads_dir / f"{file_id}{suffix}").resolve()
    if not is_within(dest, ctx.uploads_dir):
        raise ValueError("Invalid upload filename.")
    remaining = length
    try:
        with open(dest, "wb") as out:
            while remaining > 0:
                chunk = handler.rfile.read(min(131_072, remaining))
                if not chunk:
                    break
                out.write(chunk)
                remaining -= len(chunk)
    except OSError as exc:
        dest.unlink(missing_ok=True)
        raise RuntimeError(f"Failed to store upload: {exc}") from exc
    finally:
        handler._body_consumed = True
    if remaining != 0:
        dest.unlink(missing_ok=True)
        raise ValueError("Upload incomplete (connection interrupted).")
    if dest.stat().st_size == 0:
        dest.unlink(missing_ok=True)
        raise ValueError("Upload stream ended empty.")
    ctx.runner.register_upload(file_id, safe_name, dest)
    handler._send_json({"file_id": file_id, "name": safe_name, "size": dest.stat().st_size})


def _handle_tool_action(handler: OSINTRequestHandler, ctx: AppContext, tool_id: str, action: str) -> None:
    tool = get_tool(tool_id)
    if not tool:
        handler._send_error_json("Tool not found.", 404)
        return
    if action in ("install", "update"):
        body = handler._read_json()
        ctx.security.ensure_lawful_use()
        # Enforce explicit user consent before downloading any BYOK tool.
        if tool.ask_before_download and not body.get("confirm_byok"):
            handler._send_error_json(
                f"Confirmation required before downloading {tool.name} (BYOK API tool).",
                status=428,
                extra={
                    "consent_required": True,
                    "tool_id": tool.id,
                    "tool_name": tool.name,
                    "byok_keys": tool.byok_keys,
                    "byok_required": tool.byok_required,
                    "install_source": tool.install_spec.get("source_label", tool.repo_url),
                },
            )
            return
        with ctx.guard_start():
            started = ctx.installer.queue_install(tool_id, force=(action == "update"))
        handler._send_json({"queued": started, "state": ctx.installer.get_status(tool_id)})
        return
    if action == "uninstall":
        ctx.installer.uninstall(tool_id)
        handler._send_json({"ok": True, "state": ctx.installer.get_status(tool_id)})
        return
    if action == "run":
        body = handler._read_json()
        raw_params = body.get("params")
        params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}
        case_id = str(body.get("case_id") or "")
        with ctx.guard_start():
            run = ctx.runner.start_run(tool_id, params, case_id=case_id)
        handler._send_json({"run": run}, status=HTTPStatus.ACCEPTED)


def dispatch_core_post(
    handler: OSINTRequestHandler,
    ctx: AppContext,
    path: str,
    _parsed: urllib.parse.ParseResult,
) -> bool:
    if path == "/api/install/missing":
        handler._read_json()
        ctx.security.ensure_lawful_use()
        with ctx.guard_start():
            queued = ctx.installer.queue_missing_core()
        handler._send_json({"queued": queued})
        return True

    if path == "/api/install/optional":
        handler._read_json()
        ctx.security.ensure_lawful_use()
        with ctx.guard_start():
            queued = ctx.installer.queue_missing_optional()
        handler._send_json({"queued": queued})
        return True

    if path == "/api/updates/check":
        ctx.security.ensure_lawful_use()
        updates = ctx.installer.check_updates()
        handler._send_json({"updates": updates})
        return True

    if path == "/api/tools/verify":
        body = handler._read_json()
        tool_id = str(body.get("tool_id") or "").strip() or None
        if tool_id and not get_tool(tool_id):
            handler._send_error_json("Tool not found.", 404)
            return True
        res = ctx.installer.verify_installed(tool_id=tool_id)
        handler._send_json(res)
        return True

    if path == "/api/settings":
        body = handler._read_json()
        updated = ctx.settings.update(body)
        ctx.installer.set_concurrency(updated.get("install_concurrency", 2))
        handler._send_json(updated)
        return True

    if path == "/api/security":
        body = handler._read_json()
        updated = ctx.security.update(body)
        ctx.scheduler._broadcast({"type": "security_updated", "security": updated})
        handler._send_json(updated)
        return True

    if path == "/api/security/accept":
        body = handler._read_json()
        accepted = bool(body.get("accepted", True))
        updated = ctx.security.accept_lawful_use(accepted=accepted)
        ctx.scheduler._broadcast({"type": "security_updated", "security": updated})
        if accepted:
            ctx.maybe_auto_install_core()
        handler._send_json(updated)
        return True

    if path == "/api/security/rules":
        body = handler._read_json()
        list_name = str(body.get("list") or "allowlist")
        raw_entries = body.get("entries")
        if isinstance(raw_entries, str):
            entries = [ln.strip() for ln in re.split(r"[\r\n,;]+", raw_entries) if ln.strip()]
        elif isinstance(raw_entries, list):
            entries = [str(x).strip() for x in raw_entries if str(x).strip()]
        else:
            raise ValueError("Provide entries as a list or text.")
        updated, added, errors = ctx.security.add_rule(
            list_name,
            entries,
            also_allowlist=bool(body.get("also_allowlist", False)),
        )
        ctx.scheduler._broadcast({"type": "security_updated", "security": updated})
        handler._send_json({"security": updated, "added": added, "errors": errors})
        return True

    if path == "/api/security/rules/remove":
        body = handler._read_json()
        updated = ctx.security.remove_rule(str(body.get("list") or "allowlist"), str(body.get("value") or ""))
        ctx.scheduler._broadcast({"type": "security_updated", "security": updated})
        handler._send_json({"security": updated})
        return True

    if path == "/api/security/check":
        body = handler._read_json()
        verdict = ctx.security.evaluate_target(
            str(body.get("target") or ""),
            str(body.get("kind") or "auto"),
            check_lawful_use=True,
        )
        handler._send_json({"result": verdict})
        return True

    if path == "/api/data/clear":
        body = handler._read_json()
        scope = str(body.get("scope") or "all").lower()
        if scope not in ("all", "runs", "searches", "workflows", "cases", "schedules", "geophoto", "telegram"):
            raise ValueError("Invalid clear scope.")
        handler._send_json({"ok": True, **ctx.clear_data(scope)})
        return True

    if path == "/api/data/reset":
        body = handler._read_json()
        if not body.get("confirm_reset"):
            handler._send_error_json(
                "Explicit confirmation required before resetting OSINT.",
                status=428,
                extra={"confirm_required": True},
            )
            return True
        remove_tools = bool(body.get("remove_tools", False))
        handler._send_json({"ok": True, **ctx.factory_reset(remove_tools=remove_tools)})
        return True

    if path == "/api/keys":
        body = handler._read_json()
        raw_keys = body.get("keys")
        patch: dict[str, Any] = raw_keys if isinstance(raw_keys, dict) else body
        keys = ctx.keys.update(patch)
        handler._send_json({"keys": keys, "vault": ctx.keys.vault_status()})
        return True

    if path == "/api/keys/vault/setup":
        body = handler._read_json()
        raw_pw = body.get("password")
        raw_confirm = body.get("confirm_password")
        status = ctx.keys.setup_password(
            raw_pw if isinstance(raw_pw, str) else "",
            confirm_password=raw_confirm if isinstance(raw_confirm, str) else ("" if raw_confirm is not None else None),
            auto_lock_minutes=body.get("auto_lock_minutes"),
        )
        handler._send_json({"vault": status, "keys": ctx.keys.list_public()})
        return True

    if path == "/api/keys/vault/unlock":
        body = handler._read_json()
        raw_pw = body.get("password")
        status = ctx.keys.unlock(raw_pw if isinstance(raw_pw, str) else "")
        handler._send_json({"vault": status, "keys": ctx.keys.list_public()})
        return True

    if path == "/api/keys/vault/lock":
        handler._read_json()
        status = ctx.keys.lock()
        handler._send_json({"vault": status, "keys": ctx.keys.list_public()})
        return True

    if path == "/api/keys/vault/change-password":
        body = handler._read_json()
        raw_cur = body.get("current_password")
        raw_new = body.get("new_password")
        raw_confirm = body.get("confirm_password")
        status = ctx.keys.change_password(
            raw_cur if isinstance(raw_cur, str) else "",
            raw_new if isinstance(raw_new, str) else "",
            confirm_password=raw_confirm if isinstance(raw_confirm, str) else ("" if raw_confirm is not None else None),
        )
        handler._send_json({"vault": status, "keys": ctx.keys.list_public()})
        return True

    if path == "/api/keys/vault/disable":
        body = handler._read_json()
        if not body.get("confirm_disable"):
            handler._send_error_json(
                "Explicit confirmation required before removing vault password protection.",
                status=428,
                extra={"confirm_required": True},
            )
            return True
        raw_cur = body.get("current_password")
        status = ctx.keys.disable_password(raw_cur if isinstance(raw_cur, str) else "")
        handler._send_json({"vault": status, "keys": ctx.keys.list_public()})
        return True

    if path == "/api/keys/vault/config":
        body = handler._read_json()
        status = ctx.keys.set_auto_lock(body.get("auto_lock_minutes"))
        handler._send_json({"vault": status})
        return True

    if path == "/api/keys/vault/reset":
        body = handler._read_json()
        if not body.get("confirm_wipe"):
            handler._send_error_json(
                "Explicit confirmation required before wiping the encrypted key vault.",
                status=428,
                extra={"confirm_required": True},
            )
            return True
        status = ctx.keys.reset_vault()
        handler._send_json({"vault": status, "keys": ctx.keys.list_public()})
        return True

    if path == "/api/upload":
        _handle_upload(handler, ctx)
        return True

    if path == "/api/services/spiderfoot/start":
        with ctx.guard_start():
            handler._send_json(ctx.runner.start_spiderfoot_ui())
        return True

    if path == "/api/services/spiderfoot/stop":
        handler._send_json(ctx.runner.stop_spiderfoot_ui())
        return True

    if path == "/api/search":
        body = handler._read_json()
        goal = str(body.get("goal") or "")
        target = str(body.get("target") or "")
        file_id = str(body.get("file_id") or "")
        case_id = str(body.get("case_id") or "")
        tools = body.get("tools") if isinstance(body.get("tools"), list) else None
        with ctx.guard_start():
            res = ctx.aggregator.start_search(goal, target, file_id=file_id, selected_tools=tools, case_id=case_id)
        handler._send_json({"search": res}, status=HTTPStatus.ACCEPTED)
        return True

    m = re.match(r"^/api/search/([a-f0-9]+)/stop$", path)
    if m:
        handler._send_json({"stopped": ctx.aggregator.stop_search(m.group(1))})
        return True

    m = re.match(r"^/api/tools/([a-z0-9\-]+)/(install|update|uninstall|run)$", path)
    if m:
        _handle_tool_action(handler, ctx, m.group(1), m.group(2))
        return True

    m = re.match(r"^/api/runs/([a-f0-9]+)/stop$", path)
    if m:
        stopped = ctx.runner.stop_run(m.group(1))
        handler._send_json({"stopped": stopped})
        return True

    return False


def dispatch_core_delete(handler: OSINTRequestHandler, ctx: AppContext, path: str) -> bool:
    m = re.match(r"^/api/keys/([A-Z0-9_]+)$", path)
    if m:
        try:
            deleted = ctx.keys.delete(m.group(1))
            handler._send_json({"deleted": deleted, "keys": ctx.keys.list_public(), "vault": ctx.keys.vault_status()})
        except ValueError as exc:
            handler._send_error_json(str(exc), status=400)
        return True

    m = re.match(r"^/api/runs/([a-f0-9]+)$", path)
    if m:
        try:
            ok = ctx.runner.delete_run(m.group(1))
            handler._send_json({"deleted": ok}, status=200 if ok else 404)
        except RuntimeError as exc:
            handler._send_error_json(str(exc), status=409)
        return True

    return False
