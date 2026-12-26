// History & Global Search view.
import { h, sourceCodeLink } from "/ui_helpers.js";
import { makeToolIconTile, renderSubHero } from "/app_helpers.js";

export function renderHistoryView(host, ctx, animate = false) {
  const { state, api, toast, navigate, openTool, toolById } = ctx;
  host.innerHTML = "";
  document.title = "History · OSINT";
  host.appendChild(
    renderSubHero(
      "History & Global Search",
      "Search across all tool runs, unified searches, chains, cases, tags, notes, and findings.",
      state.runs.length
        ? h("button", {
            class: "btn btn-danger btn-sm",
            type: "button",
            text: "Clear Runs",
            onClick: async () => {
              if (!confirm("Clear all saved run history, outputs, uploads, and temp files?")) return;
              try {
                await api("/api/data/clear", {
                  method: "POST",
                  headers: { "Content-Type": "application/json" },
                  body: JSON.stringify({ scope: "runs" }),
                });
                state.runs = [];
                state.activeRun = null;
                state.activeRunId = null;
                state.activeRunLogs = [];
                state.uploadedFiles = {};
                state.historyResults = null;
                toast("Run history cleared.", "ok");
                renderHistoryView(host, ctx);
              } catch (e) {
                toast(e.message, "err");
              }
            },
          })
        : null,
    ),
  );
  const container = h("div", { class: `page-wrap${animate ? " view-enter" : ""}` });

  const qInput = h("input", {
    class: "input mono",
    style: "flex:1; min-width:240px;",
    type: "text",
    placeholder: "Search history (domain, email, username, tag, note, tool)…",
    value: state.historyQuery,
    onInput: (e) => (state.historyQuery = e.target.value),
  });
  container.appendChild(h("form", {
    class: "panel",
    style: "margin-bottom:14px; display:flex; gap:8px; flex-wrap:wrap; align-items:center;",
    onSubmit: async (e) => {
      e.preventDefault();
      try {
        state.historyResults = await api(`/api/history/search?q=${encodeURIComponent(state.historyQuery.trim())}`);
        renderHistoryView(host, ctx);
      } catch (err) {
        toast(err.message, "err");
      }
    },
  }, [
    qInput,
    h("button", { class: "btn btn-primary btn-sm", type: "submit", text: "Search All" }),
    state.historyResults
      ? h("button", {
          class: "btn btn-ghost btn-sm",
          type: "button",
          text: "Reset",
          onClick: () => {
            state.historyQuery = "";
            state.historyResults = null;
            renderHistoryView(host, ctx);
          },
        })
      : null,
  ]));

  const hr = state.historyResults;
  if (hr && state.historyQuery.trim()) {
    container.appendChild(h("div", { class: "panel", style: "margin-bottom:14px;" }, [
      h("div", { class: "panel-header" }, [
        h("h3", { class: "panel-title", text: `Results for "${hr.query}"` }),
        h("span", { class: "field-help mono", text: `${hr.cases.length} cases · ${hr.searches.length} searches · ${hr.workflow_runs.length} chains · ${hr.runs.length} runs` }),
      ]),
      hr.cases.length
        ? h("div", { style: "margin-bottom:10px;" }, [
            h("div", { class: "key-group-title", text: "Matching Cases" }),
            ...hr.cases.map((c) => h("div", { style: "display:flex; justify-content:space-between; align-items:center; padding:6px 0; border-bottom:1px solid var(--border);" }, [
              h("span", {}, [h("strong", { text: c.title }), " ", h("span", { class: "mono field-help", text: c.target })]),
              h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Open Case", onClick: async () => {
                try {
                  const full = await api(`/api/cases/${c.id}`);
                  state.activeCase = full.case;
                  state.activeCaseId = c.id;
                  state.reportTemplates = (await api("/api/reports/templates")).templates || [];
                  navigate("cases");
                } catch (err) {
                  toast(err.message, "err");
                }
              } }),
            ])),
          ])
        : null,
      hr.searches.length
        ? h("div", { style: "margin-bottom:10px;" }, [
            h("div", { class: "key-group-title", text: "Matching Searches" }),
            ...hr.searches.map((s) => h("div", { style: "display:flex; justify-content:space-between; align-items:center; padding:6px 0; border-bottom:1px solid var(--border);" }, [
              h("span", {}, [h("span", { class: "badge badge-neutral", text: s.goal_label }), " ", h("span", { class: "mono", text: s.target })]),
              h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Open", onClick: async () => {
                try {
                  state.activeSearch = await api(`/api/search/${s.id}`);
                  state.activeSearchId = s.id;
                  navigate("find");
                } catch (err) {
                  toast(err.message, "err");
                }
              } }),
            ])),
          ])
        : null,
      hr.workflow_runs?.length
        ? h("div", { style: "margin-bottom:10px;" }, [
            h("div", { class: "key-group-title", text: "Matching Chains" }),
            ...hr.workflow_runs.map((wr) => h("div", { style: "display:flex; justify-content:space-between; align-items:center; padding:6px 0; border-bottom:1px solid var(--border);" }, [
              h("span", {}, [h("span", { class: "badge badge-info", text: wr.workflow_name }), " ", h("span", { class: "mono", text: wr.target })]),
              h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Open", onClick: async () => {
                try {
                  const full = await api(`/api/workflow-runs/${wr.id}`);
                  state.activeWorkflowRun = full.run;
                  state.activeWorkflowRunId = wr.id;
                  state.wfTab = "runs";
                  navigate("workflows");
                } catch (err) {
                  toast(err.message, "err");
                }
              } }),
            ])),
          ])
        : null,
    ]));
  }

  const shownRuns = hr ? hr.runs : state.runs;
  if (!shownRuns.length) {
    container.appendChild(
      h("div", { class: "panel empty-state" }, [
        h("div", { style: "font-weight:600; color: var(--text-dark);", text: hr ? "No matching tool runs" : "No runs yet" }),
        h("div", { class: "field-help", text: "Run any tool and results will be saved here." }),
        h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Browse Tools", onClick: () => navigate("overview") }),
      ]),
    );
    host.appendChild(container);
    return;
  }

  const rows = shownRuns.map((run) => {
    const tObj = toolById(run.tool_id);
    const paramSummary = Object.entries(run.params || {})
      .filter(([k, v]) => v !== "" && v !== false && k !== "file_id")
      .slice(0, 3)
      .map(([k, v]) => `${k}=${String(v).slice(0, 26)}`)
      .join(", ");
    const stCls = run.status === "completed" ? "badge-ok" : run.status === "running" ? "badge-info" : run.status === "stopped" ? "badge-warn" : "badge-err";
    return h("tr", {}, [
      h("td", {}, [
        h("div", { style: "display:flex; align-items:center; gap:8px;" }, [
          makeToolIconTile(run.tool_id, tObj?.category, "sm"),
          h("span", { style: "font-weight:600; color: var(--text-dark);", text: run.tool_name }),
          tObj?.repo_url ? sourceCodeLink(tObj.repo_url, "src") : null,
        ]),
      ]),
      h("td", { class: "mono", style: "color: var(--text-muted);", text: paramSummary || "—" }),
      h("td", {}, [h("span", { class: `badge ${stCls}`, text: run.status })]),
      h("td", { class: "mono", text: run.duration_s != null ? `${run.duration_s}s` : "—" }),
      h("td", { style: "white-space:nowrap;" }, [
        h("div", { class: "table-actions" }, [
          h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Open", onClick: () => openTool(run.tool_id, run.id) }),
          state.cases.length
            ? h("select", {
                class: "select",
                style: "padding:3px 6px; width:auto; font-size:calc(11px * var(--font-scale));",
                onChange: async (e) => {
                  const cid = e.target.value;
                  if (!cid) return;
                  try {
                    await api(`/api/cases/${cid}/attach`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ run_id: run.id }) });
                    toast("Attached run to case.", "ok");
                  } catch (err) {
                    toast(err.message, "err");
                  } finally {
                    e.target.value = "";
                  }
                },
              }, [h("option", { value: "", text: "+ Case" }), ...state.cases.map((c) => h("option", { value: c.id, text: c.title }))])
            : null,
          run.status !== "running"
            ? h("button", {
                class: "btn btn-danger btn-sm",
                type: "button",
                text: "Delete",
                onClick: async () => {
                  try {
                    await api(`/api/runs/${run.id}`, { method: "DELETE" });
                    state.runs = state.runs.filter((r) => r.id !== run.id);
                    renderHistoryView(host, ctx);
                  } catch (e) {
                    toast(e.message, "err");
                  }
                },
              })
            : null,
        ]),
      ]),
    ]);
  });

  container.appendChild(
    h("div", { class: "table-wrap" }, [
      h("table", {}, [
        h("thead", {}, [h("tr", {}, ["Tool", "Parameters", "Status", "Time", "Actions"].map((label) => h("th", { text: label })))]),
        h("tbody", {}, rows),
      ]),
    ]),
  );
  host.appendChild(container);
}
