"""Pure-stdlib Cron Scheduler, 'What's New' Diff Monitor, and Notification Center."""

from __future__ import annotations

import datetime as dt
import http.client
import json
import logging
import queue
import re
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from .platform_utils import load_json_safe, write_private_json
from .probability import canonical_finding_key, safe_http_url, sort_findings
from .security import safe_post_json

logger = logging.getLogger(__name__)
CRON_ALIASES = {
    "@hourly": "0 * * * *",
    "@daily": "0 9 * * *",
    "@midnight": "0 0 * * *",
    "@weekly": "0 9 * * 1",
    "@monthly": "0 9 1 * *",
}


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _parse_cron_field(expr: str, lo: int, hi: int, *, is_dow: bool = False) -> set[int]:
    values: set[int] = set()
    for part in expr.split(","):
        part = part.strip()
        if not part:
            raise ValueError(f"Empty cron segment in '{expr}'.")
        step = 1
        if "/" in part:
            base, step_s = part.split("/", 1)
            step = int(step_s)
            if step <= 0:
                raise ValueError(f"Cron step must be > 0 in '{part}'.")
        else:
            base = part
        if base == "*":
            start, end = lo, hi
        elif "-" in base:
            s_a, s_b = base.split("-", 1)
            start, end = int(s_a), int(s_b)
        else:
            v = int(base)
            if is_dow and v == 7:
                v = 0
            start = end = v
        if start < lo or end > (7 if is_dow else hi) or start > end:
            raise ValueError(f"Cron value out of range ({lo}-{hi}) in '{part}'.")
        for n in range(start, end + 1, step):
            values.add(0 if (is_dow and n == 7) else n)
    if not values:
        raise ValueError(f"No valid values in cron field '{expr}'.")
    return values


def parse_cron(expr: str) -> dict[str, set[int]]:
    raw = str(expr or "").strip().lower()
    raw = CRON_ALIASES.get(raw, raw)
    parts = raw.split()
    if len(parts) != 5:
        raise ValueError("Cron expression must have 5 fields (min hour day month weekday) or an alias (@hourly, @daily, @weekly).")
    return {
        "min": _parse_cron_field(parts[0], 0, 59),
        "hour": _parse_cron_field(parts[1], 0, 23),
        "day": _parse_cron_field(parts[2], 1, 31),
        "month": _parse_cron_field(parts[3], 1, 12),
        "dow": _parse_cron_field(parts[4], 0, 6, is_dow=True),  # 0=Sunday .. 6=Saturday
    }


def _cron_matches(parsed: dict[str, set[int]], when: dt.datetime) -> bool:
    # Python weekday(): Monday=0 .. Sunday=6 -> convert to cron 0=Sunday .. 6=Saturday
    cron_dow = (when.weekday() + 1) % 7
    return (
        when.minute in parsed["min"]
        and when.hour in parsed["hour"]
        and when.day in parsed["day"]
        and when.month in parsed["month"]
        and cron_dow in parsed["dow"]
    )


def next_cron_run(expr: str, after: dt.datetime | None = None) -> str:
    parsed = parse_cron(expr)
    if after is None:
        anchor = dt.datetime.now(dt.timezone.utc)
    elif after.tzinfo is None:
        anchor = after.replace(tzinfo=dt.timezone.utc)
    else:
        anchor = after.astimezone(dt.timezone.utc)
    base = anchor.replace(second=0, microsecond=0) + dt.timedelta(minutes=1)
    # Search up to ~8 years ahead to cover leap days (including across non-leap century years like 2096 -> 2104).
    cand = base
    limit = base + dt.timedelta(days=366 * 8 + 2)
    while cand <= limit:
        if cand.month not in parsed["month"]:
            # Jump to 1st of next month
            if cand.month == 12:
                cand = cand.replace(year=cand.year + 1, month=1, day=1, hour=0, minute=0)
            else:
                cand = cand.replace(month=cand.month + 1, day=1, hour=0, minute=0)
            continue
        cron_dow = (cand.weekday() + 1) % 7
        if cand.day not in parsed["day"] or cron_dow not in parsed["dow"]:
            cand = (cand + dt.timedelta(days=1)).replace(hour=0, minute=0)
            continue
        if cand.hour not in parsed["hour"]:
            cand = (cand + dt.timedelta(hours=1)).replace(minute=0)
            continue
        if cand.minute not in parsed["min"]:
            cand += dt.timedelta(minutes=1)
            continue
        return cand.strftime("%Y-%m-%dT%H:%M:%SZ")
    return ""


class SchedulerManager:
    """Runs recurring OSINT jobs on cron schedules, diffs findings, and emits notifications."""

    def __init__(
        self,
        data_dir: Path,
        *,
        aggregator: Any,
        workflows: Any,
        runner: Any,
        cases: Any = None,
        security: Any = None,
    ) -> None:
        self.schedules_file = data_dir / "schedules.json"
        self.notifications_file = data_dir / "notifications.json"
        self.aggregator = aggregator
        self.workflows = workflows
        self.runner = runner
        self.cases = cases
        self.security = security

        self._lock = threading.Lock()
        self._schedules: dict[str, dict[str, Any]] = {}
        self._notifications: list[dict[str, Any]] = []
        self._subscribers: list[queue.Queue[dict[str, Any]]] = []
        self._stop_ev = threading.Event()
        self._running_jobs: set[str] = set()
        self._job_threads: list[threading.Thread] = []
        self._load()
        self._thread = threading.Thread(target=self._loop, name="osint-scheduler", daemon=True)
        self._thread.start()

    def _load(self) -> None:
        raw_s = load_json_safe(self.schedules_file, [])
        if isinstance(raw_s, list):
            for s in raw_s:
                if isinstance(s, dict) and s.get("id"):
                    s.setdefault("diff_history", [])
                    s.setdefault("last_snapshot", [])
                    wh = str(s.get("webhook_url") or "").strip()
                    s["webhook_url"] = wh if (wh and safe_http_url(wh)) else ""
                    try:
                        if s.get("enabled"):
                            s["next_run_at"] = next_cron_run(s.get("cron", "@daily"))
                    except Exception:
                        s["enabled"] = False
                        s["next_run_at"] = ""
                    self._schedules[s["id"]] = s
        raw_n = load_json_safe(self.notifications_file, [])
        if isinstance(raw_n, list):
            self._notifications = [n for n in raw_n if isinstance(n, dict)][-150:]

    def _save_schedules(self) -> None:
        write_private_json(self.schedules_file, list(self._schedules.values()))

    def _save_notifications(self) -> None:
        write_private_json(self.notifications_file, self._notifications[-150:])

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

    def _public_schedule(self, s: dict[str, Any]) -> dict[str, Any]:
        out = {k: v for k, v in s.items() if k != "last_snapshot"}
        out["baseline_count"] = len(s.get("last_snapshot") or [])
        out["is_running"] = s["id"] in self._running_jobs
        return out

    def list_schedules(self) -> list[dict[str, Any]]:
        with self._lock:
            return [self._public_schedule(s) for s in sorted(self._schedules.values(), key=lambda x: x.get("created_at", ""), reverse=True)]

    def get_schedule(self, schedule_id: str) -> dict[str, Any] | None:
        with self._lock:
            s = self._schedules.get(schedule_id)
            return self._public_schedule(s) if s else None

    def save_schedule(self, payload: dict[str, Any]) -> dict[str, Any]:
        name = str(payload.get("name") or "").strip()[:100]
        cron_expr = str(payload.get("cron") or "@daily").strip()
        # Validate cron expression strictly and ensure it has an upcoming run time (reject e.g. Feb 31).
        nxt = next_cron_run(cron_expr)
        if not nxt:
            raise ValueError("Cron expression has no valid upcoming run time.")
        job_type = str(payload.get("job_type") or "search").lower()
        if job_type not in ("search", "workflow", "tool"):
            raise ValueError("job_type must be 'search', 'workflow', or 'tool'.")
        raw_cfg = payload.get("job_config")
        cfg: dict[str, Any] = raw_cfg if isinstance(raw_cfg, dict) else {}
        if job_type == "search" and (not cfg.get("goal") or not cfg.get("target")):
            raise ValueError("Search monitor requires goal and target.")
        if job_type == "workflow" and (not cfg.get("workflow_id") or not cfg.get("target")):
            raise ValueError("Workflow monitor requires workflow_id and target.")
        if job_type == "tool" and not cfg.get("tool_id"):
            raise ValueError("Tool monitor requires tool_id.")

        webhook = str(payload.get("webhook_url") or "").strip()[:400]
        if webhook and not safe_http_url(webhook):
            raise ValueError("Webhook URL must start with http:// or https://.")
        if self.security is not None:
            if job_type == "search":
                self.security.check_search(str(cfg.get("goal") or ""), str(cfg.get("target") or ""))
            elif job_type == "workflow":
                wf = self.workflows.get_workflow(str(cfg.get("workflow_id") or ""))
                tt = wf.get("target_type", "domain") if wf else "auto"
                self.security.check_workflow_target(tt, str(cfg.get("target") or ""))
            elif job_type == "tool":
                self.security.check_tool_params(str(cfg.get("tool_id") or ""), cfg.get("params") if isinstance(cfg.get("params"), dict) else {})
            if webhook:
                self.security.check_target(webhook, "url", check_lawful_use=False)

        if not name:
            raw_params = cfg.get("params")
            params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}
            target = cfg.get("target") or params.get("domain") or cfg.get("tool_id") or "job"
            name = f"Monitor: {target}"

        sid = str(payload.get("id") or "").strip()
        now = _now_iso()
        with self._lock:
            existing = self._schedules.get(sid) if sid else None
            if existing:
                existing["name"] = name
                existing["cron"] = cron_expr
                existing["enabled"] = bool(payload.get("enabled", existing.get("enabled", True)))
                existing["job_type"] = job_type
                existing["job_config"] = cfg
                existing["case_id"] = str(payload.get("case_id") or "")
                existing["notify_on_diff"] = bool(payload.get("notify_on_diff", True))
                existing["notify_on_error"] = bool(payload.get("notify_on_error", True))
                existing["webhook_url"] = webhook
                existing["next_run_at"] = nxt if existing["enabled"] else ""
                sched = existing
            else:
                sid = uuid.uuid4().hex[:10]
                enabled = bool(payload.get("enabled", True))
                sched = {
                    "id": sid,
                    "name": name,
                    "enabled": enabled,
                    "cron": cron_expr,
                    "job_type": job_type,
                    "job_config": cfg,
                    "case_id": str(payload.get("case_id") or ""),
                    "notify_on_diff": bool(payload.get("notify_on_diff", True)),
                    "notify_on_error": bool(payload.get("notify_on_error", True)),
                    "webhook_url": webhook,
                    "created_at": now,
                    "last_run_at": None,
                    "next_run_at": nxt if enabled else "",
                    "last_status": "idle",
                    "run_count": 0,
                    "last_snapshot": [],
                    "last_diff": None,
                    "diff_history": [],
                }
                self._schedules[sid] = sched
            self._save_schedules()
            pub = self._public_schedule(sched)
        self._broadcast({"type": "schedule_state", "schedule": pub})
        return pub

    def patch_schedule(self, schedule_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        with self._lock:
            s = self._schedules.get(schedule_id)
            if not s:
                return None
            if "cron" in patch:
                if not next_cron_run(str(patch["cron"])):
                    raise ValueError("Cron expression has no valid upcoming run time.")
                s["cron"] = str(patch["cron"]).strip()
            if "enabled" in patch:
                s["enabled"] = bool(patch["enabled"])
            if "name" in patch and str(patch["name"]).strip():
                s["name"] = str(patch["name"]).strip()[:100]
            if "case_id" in patch:
                s["case_id"] = str(patch["case_id"] or "")
            if "notify_on_diff" in patch:
                s["notify_on_diff"] = bool(patch["notify_on_diff"])
            if "notify_on_error" in patch:
                s["notify_on_error"] = bool(patch["notify_on_error"])
            if "webhook_url" in patch:
                wh = str(patch["webhook_url"] or "").strip()[:400]
                if wh and not safe_http_url(wh):
                    raise ValueError("Webhook URL must start with http:// or https://.")
                if wh and self.security is not None:
                    self.security.check_target(wh, "url", check_lawful_use=False)
                s["webhook_url"] = wh
            s["next_run_at"] = next_cron_run(s["cron"]) if s["enabled"] else ""
            self._save_schedules()
            pub = self._public_schedule(s)
        self._broadcast({"type": "schedule_state", "schedule": pub})
        return pub

    def delete_schedule(self, schedule_id: str) -> bool:
        with self._lock:
            if schedule_id not in self._schedules:
                return False
            del self._schedules[schedule_id]
            self._save_schedules()
            return True

    def list_notifications(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(reversed(self._notifications))

    def mark_notifications_read(self, notification_id: str = "", mark_all: bool = False) -> int:
        changed = 0
        with self._lock:
            for n in self._notifications:
                if mark_all or (notification_id and n.get("id") == notification_id):
                    if not n.get("read"):
                        n["read"] = True
                        changed += 1
            if changed:
                self._save_notifications()
        self._broadcast({"type": "notifications_updated"})
        return changed

    def clear_notifications(self) -> int:
        with self._lock:
            c = len(self._notifications)
            self._notifications.clear()
            self._save_notifications()
        self._broadcast({"type": "notifications_updated"})
        return c

    def _emit_notification(self, title: str, message: str, *, kind: str = "info", schedule_id: str = "", case_id: str = "", diff_summary: dict[str, Any] | None = None, webhook_url: str = "") -> None:
        note = {
            "id": uuid.uuid4().hex[:10],
            "title": title,
            "message": message,
            "kind": kind,  # info, diff, error
            "schedule_id": schedule_id,
            "case_id": case_id,
            "diff_summary": diff_summary,
            "read": False,
            "created_at": _now_iso(),
        }
        with self._lock:
            self._notifications.append(note)
            if len(self._notifications) > 150:
                del self._notifications[: len(self._notifications) - 150]
            self._save_notifications()
        self._broadcast({"type": "notification", "notification": note})
        if webhook_url and safe_http_url(webhook_url):
            if self.security is not None:
                v = self.security.evaluate_target(webhook_url, "url", check_lawful_use=False)
                if not v.get("allowed"):
                    return
            threading.Thread(target=self._send_webhook, args=(webhook_url, note), daemon=True).start()

    def _send_webhook(self, url: str, note: dict[str, Any]) -> None:
        try:
            payload = {
                "text": f"[OSINT] {note['title']}: {note['message']}",
                "content": f"**[OSINT] {note['title']}**\n{note['message']}",
                "event": note,
            }
            safe_post_json(
                url,
                payload,
                headers={"Content-Type": "application/json", "User-Agent": "OSINT-Monitor/1.0"},
                timeout=8.0,
                security=self.security,
                allow_allowlist_bypass=False,
            )
        except (OSError, http.client.HTTPException, ValueError, RuntimeError) as exc:
            logger.warning("Monitor webhook delivery failed for notification %s: %s", note.get("id", ""), exc)

    def _spawn_schedule_thread(self, sched_copy: dict[str, Any]) -> None:
        th = threading.Thread(
            target=self._execute_schedule,
            args=(sched_copy,),
            name=f"sched-{sched_copy['id']}",
            daemon=True,
        )
        with self._lock:
            self._job_threads = [t for t in self._job_threads if t.is_alive()]
            self._job_threads.append(th)
        th.start()

    def trigger_now(self, schedule_id: str) -> dict[str, Any]:
        with self._lock:
            s = self._schedules.get(schedule_id)
            if not s:
                raise ValueError("Schedule not found.")
            if schedule_id in self._running_jobs:
                raise RuntimeError("This monitor job is already running.")
            self._running_jobs.add(schedule_id)
            sched_copy = json.loads(json.dumps(s))
        self._spawn_schedule_thread(sched_copy)
        return self.get_schedule(schedule_id) or {}

    def _loop(self) -> None:
        while not self._stop_ev.wait(15.0):
            now = dt.datetime.now(dt.timezone.utc)
            now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
            to_fire: list[dict[str, Any]] = []
            with self._lock:
                for s in self._schedules.values():
                    if not s.get("enabled") or s["id"] in self._running_jobs:
                        continue
                    nxt = s.get("next_run_at") or ""
                    if nxt and nxt <= now_iso:
                        try:
                            s["next_run_at"] = next_cron_run(s["cron"], after=now)
                        except Exception:
                            s["enabled"] = False
                            s["next_run_at"] = ""
                        self._running_jobs.add(s["id"])
                        to_fire.append(json.loads(json.dumps(s)))
                if to_fire:
                    self._save_schedules()
            for sched in to_fire:
                self._spawn_schedule_thread(sched)

    def _wait_and_collect_search(self, search_id: str, timeout_s: int = 360) -> tuple[str, list[dict[str, Any]], str]:
        t0 = time.time()
        while not self._stop_ev.is_set() and time.time() - t0 < timeout_s:
            data = self.aggregator.get_search(search_id)
            if not data:
                return "failed", [], "Search record no longer exists."
            st = str(data.get("status") or "")
            if st != "running":
                if st == "completed":
                    return "completed", sort_findings(data.get("results") or []), ""
                return ("stopped" if st == "stopped" else "failed"), [], f"Search ended with status '{st}'."
            time_left = timeout_s - (time.time() - t0)
            self._stop_ev.wait(min(2.0, max(0.05, time_left)))
        if self._stop_ev.is_set():
            return "stopped", [], "Scheduler shutting down."
        return "failed", [], f"Timed out waiting for search after {timeout_s}s."

    def _wait_and_collect_workflow(self, run_id: str, timeout_s: int = 600) -> tuple[str, list[dict[str, Any]], str]:
        t0 = time.time()
        while not self._stop_ev.is_set() and time.time() - t0 < timeout_s:
            data = self.workflows.get_run(run_id)
            if not data:
                return "failed", [], "Workflow run record no longer exists."
            st = str(data.get("status") or "")
            if st != "running":
                if st == "completed":
                    return "completed", sort_findings(data.get("findings") or []), ""
                return ("stopped" if st == "stopped" else "failed"), [], f"Workflow ended with status '{st}'."
            time_left = timeout_s - (time.time() - t0)
            self._stop_ev.wait(min(2.0, max(0.05, time_left)))
        if self._stop_ev.is_set():
            return "stopped", [], "Scheduler shutting down."
        return "failed", [], f"Timed out waiting for workflow after {timeout_s}s."

    def _wait_and_collect_tool(self, run_id: str, timeout_s: int = 300) -> tuple[str, list[dict[str, Any]], str]:
        t0 = time.time()
        while not self._stop_ev.is_set() and time.time() - t0 < timeout_s:
            data = self.runner.get_run(run_id)
            if not data:
                return "failed", [], "Tool run record no longer exists."
            st = str(data.get("status") or "")
            if st != "running":
                if st != "completed":
                    return ("stopped" if st == "stopped" else "failed"), [], f"Tool run ended with status '{st}'."
                lines = data.get("logs") or []
                tool_name = data.get("tool_name") or data.get("tool_id") or "tool"
                out: list[dict[str, Any]] = []
                for ln in lines:
                    s = str(ln or "").strip()
                    if not s or s.startswith(("$ ", "[info]", "[debug]", "[-]")):
                        continue
                    if s.lower().startswith(("http://", "https://")) or s.startswith("[+]") or re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", s, re.I):
                        out.append({"value": s.replace("[+] ", "")[:200], "kind": "Hit", "meta": "", "sources": [tool_name]})
                return "completed", sort_findings(out), ""
            time_left = timeout_s - (time.time() - t0)
            self._stop_ev.wait(min(2.0, max(0.05, time_left)))
        if self._stop_ev.is_set():
            return "stopped", [], "Scheduler shutting down."
        return "failed", [], f"Timed out waiting for tool run after {timeout_s}s."

    def _execute_schedule(self, sched: dict[str, Any]) -> None:
        sid = sched["id"]
        job_type = sched["job_type"]
        cfg = sched.get("job_config") or {}
        case_id = sched.get("case_id") or ""
        status = "completed"
        run_ref = ""
        current_items: list[dict[str, Any]] = []
        error_msg = ""

        try:
            if job_type == "search":
                res = self.aggregator.start_search(
                    str(cfg.get("goal") or ""),
                    str(cfg.get("target") or ""),
                    selected_tools=cfg.get("tools") if isinstance(cfg.get("tools"), list) else None,
                    case_id=case_id,
                )
                run_ref = f"search:{res['id']}"
                status, current_items, error_msg = self._wait_and_collect_search(res["id"])
            elif job_type == "workflow":
                res = self.workflows.start_run(str(cfg.get("workflow_id") or ""), str(cfg.get("target") or ""), case_id=case_id)
                run_ref = f"workflow:{res['id']}"
                status, current_items, error_msg = self._wait_and_collect_workflow(res["id"])
            elif job_type == "tool":
                res = self.runner.start_run(str(cfg.get("tool_id") or ""), cfg.get("params") if isinstance(cfg.get("params"), dict) else {}, case_id=case_id)
                run_ref = f"run:{res['id']}"
                status, current_items, error_msg = self._wait_and_collect_tool(res["id"])
        except Exception as exc:
            status = "failed"
            error_msg = str(exc)

        if self._stop_ev.is_set():
            with self._lock:
                self._running_jobs.discard(sid)
            return

        now = _now_iso()
        diff_obj: dict[str, Any] | None = None
        should_notify_diff = False

        with self._lock:
            live = self._schedules.get(sid)
            self._running_jobs.discard(sid)
            if live:
                live["last_run_at"] = now
                live["run_count"] = int(live.get("run_count") or 0) + 1
                live["last_status"] = status
                if live.get("enabled"):
                    try:
                        live["next_run_at"] = next_cron_run(live["cron"])
                    except Exception:
                        live["next_run_at"] = ""

                if status == "completed":
                    prev_list = live.get("last_snapshot") or []
                    prev_map = {canonical_finding_key(x): x for x in prev_list if canonical_finding_key(x)}
                    cur_map = {canonical_finding_key(x): x for x in current_items if canonical_finding_key(x)}
                    added = sort_findings([cur_map[k] for k in cur_map if k not in prev_map])[:200]
                    removed = sort_findings([prev_map[k] for k in prev_map if k not in cur_map])[:100]
                    unchanged = len(set(cur_map) & set(prev_map))
                    is_first_baseline = len(prev_map) == 0
                    diff_obj = {
                        "computed_at": now,
                        "run_ref": run_ref,
                        "is_baseline": is_first_baseline,
                        "added": added,
                        "removed": removed,
                        "added_count": len(added),
                        "removed_count": len(removed),
                        "unchanged_count": unchanged,
                        "total_count": len(cur_map),
                    }
                    live["last_snapshot"] = sort_findings(list(cur_map.values()))[:1000]
                    live["last_diff"] = diff_obj
                    live.setdefault("diff_history", []).insert(0, diff_obj)
                    live["diff_history"] = live["diff_history"][:20]
                    if (added or removed) and not is_first_baseline and live.get("notify_on_diff", True):
                        should_notify_diff = True
                self._save_schedules()
                pub = self._public_schedule(live)
                webhook = live.get("webhook_url") or ""
                notify_err = live.get("notify_on_error", True)
                name = live["name"]
            else:
                return

        self._broadcast({"type": "schedule_state", "schedule": pub})
        if status == "failed" and notify_err:
            self._emit_notification(
                f"Monitor failed: {name}",
                error_msg or "Scheduled job failed.",
                kind="error",
                schedule_id=sid,
                case_id=case_id,
                webhook_url=webhook,
            )
        elif should_notify_diff and diff_obj:
            sample = ", ".join(str(x.get("value", ""))[:40] for x in diff_obj["added"][:3])
            msg = f"+{diff_obj['added_count']} new, -{diff_obj['removed_count']} removed."
            if sample:
                msg += f" Top: {sample}"
            self._emit_notification(
                f"What's new in {name}",
                msg,
                kind="diff",
                schedule_id=sid,
                case_id=case_id,
                diff_summary={
                    "added_count": diff_obj["added_count"],
                    "removed_count": diff_obj["removed_count"],
                },
                webhook_url=webhook,
            )
        elif diff_obj and diff_obj.get("is_baseline"):
            self._emit_notification(
                f"Baseline saved: {name}",
                f"Captured {diff_obj['total_count']} initial findings. Next run will highlight changes.",
                kind="info",
                schedule_id=sid,
                case_id=case_id,
            )

    def clear_all(self) -> int:
        with self._lock:
            n = len(self._schedules)
            self._schedules.clear()
            self._notifications.clear()
            self._save_schedules()
            self._save_notifications()
            return n

    def shutdown(self) -> None:
        self._stop_ev.set()
        if self._thread.is_alive() and threading.current_thread() is not self._thread:
            self._thread.join(timeout=5.0)
        with self._lock:
            threads = list(self._job_threads)
            self._job_threads.clear()
        deadline = time.monotonic() + 5.0
        for th in threads:
            if th.is_alive() and threading.current_thread() is not th:
                rem = max(0.0, deadline - time.monotonic())
                th.join(timeout=rem)
