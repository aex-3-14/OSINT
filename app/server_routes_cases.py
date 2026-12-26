"""HTTP route handlers for cases, reports, workflows, schedules, and notifications."""

from __future__ import annotations

from http import HTTPStatus
import re
from typing import TYPE_CHECKING, Any
import urllib.parse

from .image_dedup import find_case_duplicates
from .reporting import HTML_REPORT_SCRIPT_SHA256, export_case_report
from .workflows import AVAILABLE_STEP_TOOLS

if TYPE_CHECKING:
    from .server import AppContext, OSINTRequestHandler


def dispatch_cases_get(
    handler: OSINTRequestHandler,
    ctx: AppContext,
    path: str,
    parsed: urllib.parse.ParseResult,
) -> bool:
    if path == "/api/cases":
        qs = urllib.parse.parse_qs(parsed.query)
        handler._send_json({
            "cases": ctx.cases.list_cases(
                query=(qs.get("q") or [""])[0],
                tag=(qs.get("tag") or [""])[0],
                status=(qs.get("status") or [""])[0],
            ),
            "tags": ctx.cases.all_tags(),
        })
        return True
    if path == "/api/reports/templates":
        handler._send_json({"templates": ctx.report_templates.list_templates()})
        return True
    if path == "/api/workflows":
        handler._send_json({
            "workflows": ctx.workflows.list_workflows(),
            "available_tools": AVAILABLE_STEP_TOOLS,
        })
        return True
    if path == "/api/workflow-runs":
        handler._send_json({"runs": ctx.workflows.list_runs()})
        return True
    if path == "/api/schedules":
        handler._send_json({"schedules": ctx.scheduler.list_schedules()})
        return True
    if path == "/api/notifications":
        notes = ctx.scheduler.list_notifications()
        handler._send_json({
            "notifications": notes,
            "unread": sum(1 for n in notes if not n.get("read")),
        })
        return True

    m = re.match(r"^/api/cases/([a-f0-9]+)/export$", path)
    if m:
        case_data = ctx.cases.get_case_hydrated(
            m.group(1),
            runner=ctx.runner,
            aggregator=ctx.aggregator,
            workflows=ctx.workflows,
        )
        if not case_data:
            handler._send_error_json("Case not found.", 404)
            return True
        qs = urllib.parse.parse_qs(parsed.query)
        fmt = (qs.get("format") or ["html"])[0]
        tpl_id = (qs.get("template") or ["executive"])[0]
        tpl = ctx.report_templates.get_template(tpl_id)
        body, ctype, fname = export_case_report(case_data, case_data.get("graph") or {}, fmt, tpl)
        is_html = ctype.startswith("text/html")
        inline = (qs.get("inline") or ["0"])[0] == "1" and is_html
        disp = "inline" if inline else "attachment"
        hdrs = {"Content-Disposition": f'{disp}; filename="{fname}"', "Cache-Control": "no-store"}
        if is_html:
            hdrs["Content-Security-Policy"] = (
                "default-src 'none'; style-src 'unsafe-inline'; "
                f"script-src 'sha256-{HTML_REPORT_SCRIPT_SHA256}'; "
                "img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'self'"
            )
        handler._send_bytes(body, ctype, extra_headers=hdrs)
        return True

    m = re.match(r"^/api/cases/([a-f0-9]+)/duplicates$", path)
    if m:
        qs = urllib.parse.parse_qs(parsed.query)
        try:
            thr = int((qs.get("threshold") or ["10"])[0])
        except ValueError:
            thr = 10
        scope = (qs.get("scope") or ["case"])[0]
        if scope not in ("case", "all_geo"):
            scope = "case"
        res = find_case_duplicates(
            m.group(1),
            geophoto=ctx.geophoto,
            installer=ctx.installer,
            threshold=thr,
            scope=scope,
        )
        handler._send_json(res)
        return True

    m = re.match(r"^/api/cases/([a-f0-9]+)/graph$", path)
    if m:
        case_data = ctx.cases.get_case_hydrated(
            m.group(1),
            runner=ctx.runner,
            aggregator=ctx.aggregator,
            workflows=ctx.workflows,
        )
        if not case_data:
            handler._send_error_json("Case not found.", 404)
            return True
        handler._send_json({"graph": case_data.get("graph") or {"nodes": [], "edges": []}})
        return True

    m = re.match(r"^/api/cases/([a-f0-9]+)$", path)
    if m:
        case_data = ctx.cases.get_case_hydrated(
            m.group(1),
            runner=ctx.runner,
            aggregator=ctx.aggregator,
            workflows=ctx.workflows,
        )
        if not case_data:
            handler._send_error_json("Case not found.", 404)
            return True
        handler._send_json({"case": case_data})
        return True

    m = re.match(r"^/api/workflow-runs/([a-f0-9]+)$", path)
    if m:
        wr = ctx.workflows.get_run(m.group(1))
        if not wr:
            handler._send_error_json("Workflow run not found.", 404)
            return True
        handler._send_json({"run": wr})
        return True

    return False


def dispatch_cases_post(
    handler: OSINTRequestHandler,
    ctx: AppContext,
    path: str,
    _parsed: urllib.parse.ParseResult,
) -> bool:
    if path == "/api/cases":
        body = handler._read_json()
        created = ctx.cases.create_case(body)
        ctx.scheduler._broadcast({"type": "case_updated", "case_id": created["id"]})
        handler._send_json({"case": created}, status=HTTPStatus.CREATED)
        return True

    m = re.match(r"^/api/cases/([a-f0-9]+)/notes$", path)
    if m:
        body = handler._read_json()
        note = ctx.cases.add_note(m.group(1), str(body.get("text") or ""), bool(body.get("pinned", False)))
        if not note:
            handler._send_error_json("Case not found.", 404)
            return True
        ctx.scheduler._broadcast({"type": "case_updated", "case_id": m.group(1)})
        handler._send_json({"note": note}, status=HTTPStatus.CREATED)
        return True

    m = re.match(r"^/api/cases/([a-f0-9]+)/attach$", path)
    if m:
        body = handler._read_json()
        cid = m.group(1)
        summary = ctx.cases.attach(
            cid,
            run_id=str(body.get("run_id") or ""),
            search_id=str(body.get("search_id") or ""),
            workflow_run_id=str(body.get("workflow_run_id") or ""),
            finding=body.get("finding") if isinstance(body.get("finding"), dict) else None,
        )
        if not summary:
            handler._send_error_json("Case not found.", 404)
            return True
        # Immediately ingest findings from attached search/workflow/run
        if body.get("run_id"):
            rdata = ctx.runner.get_run(str(body["run_id"]))
            if rdata:
                ctx._ingest_run_findings(cid, rdata)
        if body.get("search_id"):
            sdata = ctx.aggregator.get_search(str(body["search_id"]))
            if sdata and sdata.get("results"):
                ctx.cases.ingest_findings(cid, sdata["results"][:500], "search", sdata["id"])
        if body.get("workflow_run_id"):
            wdata = ctx.workflows.get_run(str(body["workflow_run_id"]))
            if wdata and wdata.get("findings"):
                ctx.cases.ingest_findings(cid, wdata["findings"][:500], "workflow", wdata["id"])
        ctx.scheduler._broadcast({"type": "case_updated", "case_id": cid})
        handler._send_json({"case": summary})
        return True

    m = re.match(r"^/api/cases/([a-f0-9]+)/detach$", path)
    if m:
        body = handler._read_json()
        summary = ctx.cases.detach(
            m.group(1),
            run_id=str(body.get("run_id") or ""),
            search_id=str(body.get("search_id") or ""),
            workflow_run_id=str(body.get("workflow_run_id") or ""),
            finding_id=str(body.get("finding_id") or ""),
        )
        if not summary:
            handler._send_error_json("Case not found.", 404)
            return True
        ctx.scheduler._broadcast({"type": "case_updated", "case_id": m.group(1)})
        handler._send_json({"case": summary})
        return True

    m = re.match(r"^/api/cases/([a-f0-9]+)$", path)
    if m:
        body = handler._read_json()
        summary = ctx.cases.update_case(m.group(1), body)
        if not summary:
            handler._send_error_json("Case not found.", 404)
            return True
        ctx.scheduler._broadcast({"type": "case_updated", "case_id": m.group(1)})
        handler._send_json({"case": summary})
        return True

    if path == "/api/reports/templates":
        body = handler._read_json()
        tpl = ctx.report_templates.save_template(body)
        handler._send_json({"template": tpl}, status=HTTPStatus.CREATED)
        return True

    if path == "/api/workflows":
        body = handler._read_json()
        wf = ctx.workflows.save_workflow(body)
        handler._send_json({"workflow": wf}, status=HTTPStatus.CREATED)
        return True

    m = re.match(r"^/api/workflows/([a-zA-Z0-9_\-]+)/run$", path)
    if m:
        body = handler._read_json()
        with ctx.guard_start():
            wr = ctx.workflows.start_run(m.group(1), str(body.get("target") or ""), case_id=str(body.get("case_id") or ""))
        handler._send_json({"run": wr}, status=HTTPStatus.ACCEPTED)
        return True

    m = re.match(r"^/api/workflow-runs/([a-f0-9]+)/stop$", path)
    if m:
        handler._send_json({"stopped": ctx.workflows.stop_run(m.group(1))})
        return True

    if path == "/api/schedules":
        body = handler._read_json()
        sched = ctx.scheduler.save_schedule(body)
        handler._send_json({"schedule": sched}, status=HTTPStatus.CREATED)
        return True

    m = re.match(r"^/api/schedules/([a-f0-9]+)/run$", path)
    if m:
        ctx.security.ensure_lawful_use()
        with ctx.guard_start():
            sched = ctx.scheduler.trigger_now(m.group(1))
        handler._send_json({"schedule": sched}, status=HTTPStatus.ACCEPTED)
        return True

    if path == "/api/notifications/read":
        body = handler._read_json()
        changed = ctx.scheduler.mark_notifications_read(str(body.get("id") or ""), bool(body.get("all", False)))
        handler._send_json({"updated": changed})
        return True

    return False


def dispatch_cases_patch(
    handler: OSINTRequestHandler,
    ctx: AppContext,
    path: str,
    body: dict[str, Any],
) -> bool:
    m = re.match(r"^/api/cases/([a-f0-9]+)/notes/([a-f0-9]+)$", path)
    if m:
        note = ctx.cases.update_note(m.group(1), m.group(2), body)
        if not note:
            handler._send_error_json("Case or note not found.", 404)
            return True
        ctx.scheduler._broadcast({"type": "case_updated", "case_id": m.group(1)})
        handler._send_json({"note": note})
        return True
    m = re.match(r"^/api/cases/([a-f0-9]+)$", path)
    if m:
        summary = ctx.cases.update_case(m.group(1), body)
        if not summary:
            handler._send_error_json("Case not found.", 404)
            return True
        ctx.scheduler._broadcast({"type": "case_updated", "case_id": m.group(1)})
        handler._send_json({"case": summary})
        return True
    m = re.match(r"^/api/schedules/([a-f0-9]+)$", path)
    if m:
        sched = ctx.scheduler.patch_schedule(m.group(1), body)
        if not sched:
            handler._send_error_json("Schedule not found.", 404)
            return True
        handler._send_json({"schedule": sched})
        return True
    return False


def dispatch_cases_delete(handler: OSINTRequestHandler, ctx: AppContext, path: str) -> bool:
    if path == "/api/notifications":
        handler._send_json({"cleared": ctx.scheduler.clear_notifications()})
        return True
    m = re.match(r"^/api/cases/([a-f0-9]+)/notes/([a-f0-9]+)$", path)
    if m:
        ok = ctx.cases.delete_note(m.group(1), m.group(2))
        if ok:
            ctx.scheduler._broadcast({"type": "case_updated", "case_id": m.group(1)})
        handler._send_json({"deleted": ok}, status=200 if ok else 404)
        return True
    m = re.match(r"^/api/cases/([a-f0-9]+)$", path)
    if m:
        ok = ctx.cases.delete_case(m.group(1))
        if ok:
            ctx.scheduler._broadcast({"type": "case_updated", "case_id": m.group(1)})
        handler._send_json({"deleted": ok}, status=200 if ok else 404)
        return True
    m = re.match(r"^/api/reports/templates/([a-z0-9_\-]+)$", path)
    if m:
        ok = ctx.report_templates.delete_template(m.group(1))
        handler._send_json({"deleted": ok}, status=200 if ok else 404)
        return True
    m = re.match(r"^/api/workflows/([a-zA-Z0-9_\-]+)$", path)
    if m:
        ok = ctx.workflows.delete_workflow(m.group(1))
        handler._send_json({"deleted": ok}, status=200 if ok else 404)
        return True
    m = re.match(r"^/api/schedules/([a-f0-9]+)$", path)
    if m:
        ok = ctx.scheduler.delete_schedule(m.group(1))
        handler._send_json({"deleted": ok}, status=200 if ok else 404)
        return True
    return False
