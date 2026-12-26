// Cron Scheduler, "What's New" Diff Monitor, and Notification Center view.
import { icon } from "/icons.js";
import { extLink, formatTimeAgo, h, renderSourceLinksRow, safeUrl } from "/ui_helpers.js";

const CRON_PRESETS = [
  ["*/15 * * * *", "Every 15 min"],
  ["@hourly", "Hourly"],
  ["0 */6 * * *", "Every 6 hours"],
  ["@daily", "Daily (09:00 UTC)"],
  ["@weekly", "Weekly (Mon 09:00)"],
];

export function renderMonitorView(container, ctx, animate = false) {
  const { state, api, toast, renderSubHero } = ctx;
  const schedules = state.schedules || [];
  const notifications = state.notifications || [];
  state.monSelectedSchedId = state.monSelectedSchedId || schedules[0]?.id || "";

  const openScheduleModal = (existing = null) => {
    const nameIn = h("input", { class: "input", type: "text", value: existing?.name || "", placeholder: "e.g. Example.com Subdomain Watch" });
    const typeSel = h("select", { class: "select" }, [
      ["search", "Unified Search (Find)"],
      ["workflow", "Auto-Chain Workflow"],
      ["tool", "Single Tool"],
    ].map(([v, l]) => h("option", { value: v, text: l, selected: (existing?.job_type || "search") === v })));
    const goalSel = h("select", { class: "select" }, (state.goals || []).filter((g) => g.input_kind !== "file").map((g) =>
      h("option", { value: g.id, text: g.label, selected: (existing?.job_config?.goal || "subdomains") === g.id }),
    ));
    const wfSel = h("select", { class: "select" }, (state.workflows || []).map((w) =>
      h("option", { value: w.id, text: w.name, selected: existing?.job_config?.workflow_id === w.id }),
    ));
    const toolSel = h("select", { class: "select" }, (state.tools || []).filter((t) => !t.fields?.some((f) => f.kind === "file")).map((t) =>
      h("option", { value: t.id, text: t.name, selected: existing?.job_config?.tool_id === t.id }),
    ));
    const existingToolTarget = (() => {
      if (existing?.job_type !== "tool" || !existing?.job_config?.params) return "";
      const tObj = (state.tools || []).find((x) => x.id === existing.job_config.tool_id);
      const primary = tObj?.fields?.find((f) => f.required)?.name;
      if (primary && existing.job_config.params[primary] != null) return String(existing.job_config.params[primary]);
      const firstVal = Object.values(existing.job_config.params)[0];
      return firstVal != null ? String(firstVal) : "";
    })();
    const targetIn = h("input", { class: "input mono", type: "text", value: existing?.job_config?.target || existingToolTarget, placeholder: "example.com / octocat / user@domain.com" });
    const cronIn = h("input", { class: "input mono", type: "text", value: existing?.cron || "0 */6 * * *" });
    const caseSel = h("select", { class: "select" }, [
      h("option", { value: "", text: "No linked case" }),
      ...(state.cases || []).map((c) => h("option", { value: c.id, text: c.title, selected: existing?.case_id === c.id })),
    ]);
    const webhookIn = h("input", { class: "input mono", type: "text", value: existing?.webhook_url || "", placeholder: "Optional Discord / Slack / ntfy webhook URL" });
    const cbDiff = h("input", { type: "checkbox", checked: existing?.notify_on_diff ?? true });
    const cbErr = h("input", { type: "checkbox", checked: existing?.notify_on_error ?? true });

    const jobConfigHost = h("div", {});
    const syncFields = () => {
      jobConfigHost.innerHTML = "";
      if (typeSel.value === "search") {
        jobConfigHost.append(
          h("div", { class: "field" }, [h("label", { text: "Search Goal" }), goalSel]),
          h("div", { class: "field" }, [h("label", { text: "Target" }), targetIn]),
        );
      } else if (typeSel.value === "workflow") {
        jobConfigHost.append(
          h("div", { class: "field" }, [h("label", { text: "Workflow Chain" }), wfSel]),
          h("div", { class: "field" }, [h("label", { text: "Target" }), targetIn]),
        );
      } else {
        jobConfigHost.append(
          h("div", { class: "field" }, [h("label", { text: "Tool" }), toolSel]),
          h("div", { class: "field" }, [h("label", { text: "Primary Target" }), targetIn]),
        );
      }
    };
    typeSel.addEventListener("change", syncFields);
    syncFields();

    ctx.openCustomModal([
      h("div", { class: "modal-head" }, [
        h("span", { class: "tool-icon-tile lg cat-email_phone" }, [icon("monitor", 20)]),
        h("div", {}, [
          h("h3", { text: existing ? "Edit Monitor Schedule" : "New Monitor Schedule" }),
          h("p", { text: "Re-run searches or chains on a cron schedule and notify when new findings appear." }),
        ]),
        h("button", { class: "modal-close", type: "button", onClick: ctx.closeModal }, [icon("x", 16)]),
      ]),
      h("div", { class: "field" }, [h("label", { text: "Monitor Name" }), nameIn]),
      h("div", { class: "field" }, [h("label", { text: "Job Type" }), typeSel]),
      jobConfigHost,
      h("div", { class: "field" }, [
        h("label", { text: "Cron Schedule (UTC)" }),
        cronIn,
        h("div", { style: "display:flex; gap:5px; flex-wrap:wrap; margin-top:4px;" },
          CRON_PRESETS.map(([expr, lbl]) => h("button", { class: "chip", type: "button", text: lbl, onClick: () => (cronIn.value = expr) })),
        ),
      ]),
      h("div", { class: "field" }, [h("label", { text: "Attach Runs & Findings to Case" }), caseSel]),
      h("div", { class: "field" }, [h("label", { text: "Webhook Notification URL (optional)" }), webhookIn]),
      h("div", { style: "display:flex; gap:14px; flex-wrap:wrap; margin-top:6px;" }, [
        h("label", { style: "display:flex; gap:6px; align-items:center;" }, [cbDiff, "Notify on diff"]),
        h("label", { style: "display:flex; gap:6px; align-items:center;" }, [cbErr, "Notify on error"]),
      ]),
      h("div", { class: "modal-actions" }, [
        h("button", { class: "btn btn-ghost btn-sm", type: "button", text: "Cancel", onClick: ctx.closeModal }),
        h("button", {
          class: "btn btn-primary btn-sm",
          type: "button",
          text: existing ? "Save Changes" : "Create Monitor",
          onClick: async () => {
            const jobConfig = typeSel.value === "search"
              ? { goal: goalSel.value, target: targetIn.value.trim() }
              : typeSel.value === "workflow"
                ? { workflow_id: wfSel.value, target: targetIn.value.trim() }
                : (() => {
                    const tObj = (state.tools || []).find((x) => x.id === toolSel.value);
                    const firstField = tObj?.fields?.find((f) => f.required)?.name || "target";
                    return { tool_id: toolSel.value, params: { [firstField]: targetIn.value.trim() } };
                  })();
            try {
              const res = await api("/api/schedules", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                  id: existing?.id || "",
                  name: nameIn.value.trim(),
                  cron: cronIn.value.trim(),
                  enabled: existing?.enabled ?? true,
                  job_type: typeSel.value,
                  job_config: jobConfig,
                  case_id: caseSel.value,
                  webhook_url: webhookIn.value.trim(),
                  notify_on_diff: cbDiff.checked,
                  notify_on_error: cbErr.checked,
                }),
              });
              ctx.closeModal();
              await ctx.refreshMonitor();
              state.monSelectedSchedId = res.schedule.id;
              toast("Monitor saved.", "ok");
              ctx.renderMain();
            } catch (e) {
              toast(e.message, "err");
            }
          },
        }),
      ]),
    ], existing ? "Edit Monitor Schedule" : "New Monitor Schedule");
  };

  container.appendChild(renderSubHero(
    "Scheduler & Change Monitor",
    "Cron-scheduled re-runs with automatic 'What's New' diff detection (new subdomains, new accounts, removed entries) and alerts.",
    h("button", { class: "btn btn-cta-orange btn-sm", type: "button", onClick: () => openScheduleModal() }, [icon("plus", 13), h("span", { text: "New Monitor" })]),
  ));

  const wrap = h("div", { class: `page-wrap${animate ? " view-enter" : ""}` });

  // Schedules table
  if (!schedules.length) {
    wrap.appendChild(h("div", { class: "panel empty-state", style: "margin-bottom:16px;" }, [
      icon("monitor", 30),
      h("div", { style: "font-weight:700; color:var(--text-dark);", text: "No scheduled monitors yet" }),
      h("div", { class: "field-help", text: "Monitor a domain for new subdomains or a username for new accounts on a cron schedule." }),
      h("button", { class: "btn btn-primary btn-sm", type: "button", text: "+ Create First Monitor", onClick: () => openScheduleModal() }),
    ]));
  } else {
    wrap.appendChild(h("div", { class: "table-wrap", style: "margin-bottom:16px;" }, [
      h("table", {}, [
        h("thead", {}, [h("tr", {}, ["On", "Monitor", "Schedule", "Next Run", "Last Diff", "Status", "Actions"].map((l) => h("th", { text: l })))]),
        h("tbody", {}, schedules.map((s) => {
          const ld = s.last_diff;
          return h("tr", { style: s.id === state.monSelectedSchedId ? "background: var(--primary-soft);" : "" }, [
            h("td", {}, [
              h("input", {
                type: "checkbox",
                checked: Boolean(s.enabled),
                onChange: async (e) => {
                  try {
                    await api(`/api/schedules/${s.id}`, {
                      method: "PATCH",
                      headers: { "Content-Type": "application/json" },
                      body: JSON.stringify({ enabled: e.target.checked }),
                    });
                    await ctx.refreshMonitor();
                    ctx.renderMain();
                  } catch (err) {
                    e.target.checked = !e.target.checked;
                    toast(err.message, "err");
                  }
                },
              }),
            ]),
            h("td", { style: "cursor:pointer;", onClick: () => { state.monSelectedSchedId = s.id; ctx.renderMain(); } }, [
              h("div", { style: "font-weight:700; color:var(--text-dark);", "data-i18n-skip": "1", text: s.name }),
              h("div", { class: "field-help mono", text: `${s.job_type}: ${s.job_config?.target || s.job_config?.tool_id || ""}` }),
            ]),
            h("td", { class: "mono", text: s.cron }),
            h("td", { class: "field-help mono", text: s.enabled ? formatTimeAgo(s.next_run_at) : "paused" }),
            h("td", {}, [
              ld
                ? (ld.is_baseline
                    ? h("span", { class: "badge badge-neutral", text: `baseline (${ld.total_count})` })
                    : h("span", { class: ld.added_count > 0 ? "badge badge-ok" : "badge badge-neutral", text: `+${ld.added_count} / -${ld.removed_count}` }))
                : h("span", { class: "field-help", text: "—" }),
            ]),
            h("td", {}, [
              h("span", { class: `badge ${s.is_running ? "badge-info" : s.last_status === "completed" ? "badge-ok" : s.last_status === "failed" ? "badge-err" : "badge-neutral"}`, text: s.is_running ? "running" : (s.last_status || "idle") }),
            ]),
            h("td", { style: "white-space:nowrap;" }, [
              h("div", { class: "table-actions" }, [
                h("button", {
                  class: "btn btn-primary btn-sm",
                  type: "button",
                  disabled: s.is_running,
                  text: s.is_running ? "Running…" : "Run Now",
                  onClick: async () => {
                    try {
                      await api(`/api/schedules/${s.id}/run`, { method: "POST" });
                      toast(`Triggered "${s.name}". Diff computes when finished.`, "ok");
                      await ctx.refreshMonitor();
                      ctx.renderMain();
                    } catch (e) {
                      toast(e.message, "err");
                    }
                  },
                }),
                h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Diff", onClick: () => { state.monSelectedSchedId = s.id; ctx.renderMain(); } }),
                h("button", { class: "btn btn-ghost btn-sm", type: "button", text: "Edit", onClick: () => openScheduleModal(s) }),
                h("button", {
                  class: "btn btn-danger btn-sm",
                  type: "button",
                  onClick: async () => {
                    if (!confirm(`Delete monitor "${s.name}"?`)) return;
                    try {
                      await api(`/api/schedules/${s.id}`, { method: "DELETE" });
                      await ctx.refreshMonitor();
                      ctx.renderMain();
                    } catch (e) {
                      toast(e.message, "err");
                    }
                  },
                }, [icon("trash", 11)]),
              ]),
            ]),
          ]);
        })),
      ]),
    ]));
  }

  // Diff viewer for selected monitor
  const selected = schedules.find((x) => x.id === state.monSelectedSchedId);
  if (selected) {
    const ld = selected.last_diff;
    const diffPanel = h("div", { class: "panel", style: "margin-bottom:16px;" }, [
      h("div", { class: "panel-header" }, [
        h("div", { style: "display:flex; align-items:center; gap:8px;" }, [
          icon("diff", 15),
          h("h3", { class: "panel-title", text: `What's New · ${selected.name}` }),
        ]),
        ld ? h("span", { class: "field-help mono", text: `Checked ${formatTimeAgo(ld.computed_at)} · baseline ${selected.baseline_count || 0}` }) : null,
      ]),
    ]);
    if (!ld) {
      diffPanel.appendChild(h("div", { class: "field-help", text: "Click 'Run Now' to capture the initial baseline. Future runs will highlight every new or removed finding." }));
    } else {
      diffPanel.appendChild(h("div", { class: "diff-summary-grid" }, [
        h("div", { class: "diff-stat added" }, [
          h("div", { class: "field-help", text: "New (+)" }),
          h("div", { style: "font-size:calc(20px * var(--font-scale)); font-weight:700; color:var(--ok-text);", text: `+${ld.added_count}` }),
        ]),
        h("div", { class: "diff-stat removed" }, [
          h("div", { class: "field-help", text: "Removed (−)" }),
          h("div", { style: "font-size:calc(20px * var(--font-scale)); font-weight:700; color:var(--err-text);", text: `−${ld.removed_count}` }),
        ]),
        h("div", { class: "diff-stat unchanged" }, [
          h("div", { class: "field-help", text: "Unchanged" }),
          h("div", { style: "font-size:calc(20px * var(--font-scale)); font-weight:700; color:var(--text-dark);", text: String(ld.unchanged_count) }),
        ]),
      ]));

      const diffRows = [
        ...(ld.added || []).map((x) => ({ tag: "NEW", cls: "diff-row-added", badgeCls: "badge-ok", item: x })),
        ...(ld.removed || []).map((x) => ({ tag: "REMOVED", cls: "diff-row-removed", badgeCls: "badge-err", item: x })),
      ];
      if (!diffRows.length) {
        diffPanel.appendChild(h("div", { class: "field-help", text: "No changes detected compared to the previous baseline." }));
      } else {
        diffPanel.appendChild(h("div", { class: "table-wrap" }, [
          h("table", {}, [
            h("thead", {}, [h("tr", {}, ["Change", "Finding", "Type", "Found By & Source Code"].map((l) => h("th", { text: l })))]),
            h("tbody", {}, diffRows.map((dr) => {
              const f = dr.item;
              const tUrl = safeUrl(f.target_url || (typeof f.value === "string" && /^https?:\/\//i.test(f.value) ? f.value : ""));
              return h("tr", { class: dr.cls }, [
                h("td", {}, [h("span", { class: `badge ${dr.badgeCls}`, text: dr.tag })]),
                h("td", { style: "word-break:break-word;" }, [tUrl ? extLink(tUrl, f.value) : h("span", { class: "mono", text: f.value })]),
                h("td", {}, [h("span", { class: "badge badge-neutral", text: f.kind || "—" })]),
                h("td", {}, [
                  h("span", { class: "badge badge-neutral", text: (f.sources || []).join(", ") || "—" }),
                  f.source_urls?.length ? renderSourceLinksRow(f.source_urls, true) : null,
                ]),
              ]);
            })),
          ]),
        ]));
      }
    }
    wrap.appendChild(diffPanel);
  }

  // Notifications history
  wrap.appendChild(h("div", { class: "panel" }, [
    h("div", { class: "panel-header" }, [
      h("h3", { class: "panel-title", text: `Notifications (${notifications.length})` }),
      h("div", { style: "display:flex; gap:6px; flex-wrap:wrap;" }, [
        h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Mark All Read", onClick: async () => {
          try {
            await api("/api/notifications/read", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ all: true }) });
            await ctx.refreshMonitor();
            ctx.renderMain();
          } catch (e) {
            toast(e.message, "err");
          }
        } }),
        h("button", { class: "btn btn-danger btn-sm", type: "button", text: "Clear", onClick: async () => {
          try {
            await api("/api/notifications", { method: "DELETE" });
            await ctx.refreshMonitor();
            ctx.renderMain();
          } catch (e) {
            toast(e.message, "err");
          }
        } }),
      ]),
    ]),
    !notifications.length
      ? h("div", { class: "field-help", text: "No alerts yet." })
      : h("div", { style: "display:flex; flex-direction:column; gap:7px;" }, notifications.slice(0, 30).map((n) =>
          h("div", { class: `notif-item${n.read ? "" : " unread"} kind-${n.kind || "info"}` }, [
            h("div", { style: "display:flex; justify-content:space-between; gap:8px;" }, [
              h("strong", { style: "color:var(--text-dark); font-size:calc(13px * var(--font-scale));", text: n.title }),
              h("span", { class: "field-help mono", text: formatTimeAgo(n.created_at) }),
            ]),
            h("div", { class: "field-help", "data-i18n-skip": "1", style: "margin-top:2px;", text: n.message }),
          ]),
        )),
  ]));

  container.appendChild(wrap);
}
