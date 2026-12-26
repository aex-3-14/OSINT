// Find across all tools (unified deduplicated search) view and actions.
import { icon, toolIcon } from "/icons.js";
import { searchSessionToGeoItem } from "/geophoto_view.js";
import { extLink, h, probBadge, renderSourceLinksRow, safeUrl } from "/ui_helpers.js";
import { renderSubHero, renderTerminalLines } from "/app_helpers.js";

export async function uploadFileForFind(host, ctx, file) {
  const { state, api, toast } = ctx;
  try {
    const res = await api("/api/upload", {
      method: "POST",
      timeoutMs: 120000,
      headers: { "X-Filename": encodeURIComponent(file.name), "Content-Type": "application/octet-stream" },
      body: file,
    });
    state.findFile = res;
    toast(`Selected ${res.name}.`, "ok");
    renderFindView(host, ctx);
  } catch (e) {
    toast(e.message, "err");
  }
}

export async function startUnifiedSearch(host, ctx, goal) {
  const { state, api, toast } = ctx;
  try {
    const disabledSet = state.findDisabledTools[goal.id] || {};
    const selected = goal.tool_infos.filter((ti) => ti.status === "installed" && !ti.needs_key && !disabledSet[ti.id]).map((ti) => ti.id);
    const payload = {
      goal: goal.id,
      target: goal.input_kind === "file" ? "" : state.findTarget.trim(),
      file_id: goal.input_kind === "file" ? state.findFile?.file_id || "" : "",
      tools: selected,
      case_id: state.findCaseId || "",
    };
    const data = await api("/api/search", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    state.activeSearchId = data.search.id;
    state.activeSearch = data.search;
    state.findResultFilter = "";
    state.findLogToolId = "";
    state.findSourceFilter = "";
    state.searches = [data.search, ...state.searches.filter((x) => x.id !== data.search.id)];
    renderFindView(host, ctx);
  } catch (e) {
    toast(e.message, "err");
  }
}

export async function stopUnifiedSearch(ctx, searchId) {
  const { api, toast } = ctx;
  try {
    await api(`/api/search/${searchId}/stop`, { method: "POST" });
    toast("Stopping search…", "info");
  } catch (e) {
    toast(e.message, "err");
  }
}

export function clearFindView(host, ctx) {
  const { state, toast } = ctx;
  state.findTarget = "";
  state.findFile = null;
  state.findResultFilter = "";
  state.findLogToolId = "";
  state.findSourceFilter = "";
  state.activeSearch = null;
  state.activeSearchId = null;
  renderFindView(host, ctx);
  toast("Search view cleared.", "info");
}

export function resetFindView(host, ctx) {
  const { state, toast } = ctx;
  state.activeGoalId = state.goals[0]?.id || "usernames";
  state.findTarget = "";
  state.findFile = null;
  state.findDisabledTools = {};
  state.findResultFilter = "";
  state.findLogToolId = "";
  state.findSourceFilter = "";
  state.activeSearch = null;
  state.activeSearchId = null;
  renderFindView(host, ctx, true);
  toast("Search filters reset to defaults.", "info");
}

export function renderFindView(host, ctx, animate = false) {
  const { state, api, toast, navigate, openTool, toolById, loadSearchMeta, refreshCases } = ctx;
  host.innerHTML = "";
  document.title = "Find · OSINT";
  host.appendChild(
    renderSubHero(
      "Find across all tools",
      "Run matching installed tools together and automatically remove duplicate results.",
      h("button", { class: "btn btn-cta-orange btn-sm", type: "button", text: "Browse Tools", onClick: () => navigate("overview") }),
    ),
  );
  const container = h("div", { class: `page-wrap${animate ? " view-enter" : ""}` });

  const goal = state.goals.find((g) => g.id === state.activeGoalId) || state.goals[0];
  if (!goal) {
    if (state.goalsError) {
      const outdated = state.goalsStatus === 404;
      container.appendChild(
        h("div", { class: "panel empty-state" }, [
          h("div", { style: "font-weight:600; color: var(--text-dark);", text: outdated ? "Server restart required" : "Failed to load search goals" }),
          h("div", {
            class: "field-help",
            text: outdated
              ? "Running backend on this port is older. Close the old OSINT window and start again."
              : state.goalsError,
          }),
          h("button", {
            class: "btn btn-secondary btn-sm",
            type: "button",
            text: "Retry",
            onClick: async () => {
              await loadSearchMeta();
              renderFindView(host, ctx);
            },
          }),
        ]),
      );
    } else {
      container.appendChild(
        h("div", { class: "panel empty-state" }, [
          h("div", { text: state.goalsLoaded ? "No search goals available." : "Loading search goals…" }),
          state.goalsLoaded
            ? h("button", {
                class: "btn btn-secondary btn-sm",
                type: "button",
                text: "Retry",
                onClick: async () => {
                  await loadSearchMeta();
                  renderFindView(host, ctx);
                },
              })
            : null,
        ]),
      );
      if (!state.goalsLoaded && !state.goalsLoading) {
        loadSearchMeta().then(() => {
          if (state.activeView === "find") renderFindView(host, ctx);
        });
      }
    }
    host.appendChild(container);
    return;
  }

  const formPanel = h("form", {
    class: "panel",
    style: "margin-bottom: 16px;",
    onSubmit: async (e) => {
      e.preventDefault();
      await startUnifiedSearch(host, ctx, goal);
    },
  });

  formPanel.appendChild(
    h(
      "div",
      { class: "filter-bar" },
      state.goals.map((g) =>
        h("button", {
          class: `chip${g.id === goal.id ? " active" : ""}`,
          type: "button",
          text: g.label,
          onClick: () => {
            state.activeGoalId = g.id;
            renderFindView(host, ctx);
          },
        }),
      ),
    ),
  );

  formPanel.appendChild(h("div", { class: "field-help", style: "margin-top:8px;", text: goal.description }));
  const isRunning = state.activeSearch?.status === "running";

  if (goal.input_kind === "file") {
    const fileInput = h("input", {
      type: "file",
      class: "hidden",
      onChange: async (e) => {
        const f = e.target.files?.[0];
        if (f) await uploadFileForFind(host, ctx, f);
      },
    });
    const dz = h(
      "div",
      {
        class: "dropzone",
        style: "margin-top: 12px;",
        onClick: () => fileInput.click(),
        onDragover: (e) => {
          e.preventDefault();
          dz.classList.add("dragover");
        },
        onDragleave: () => dz.classList.remove("dragover"),
        onDrop: async (e) => {
          e.preventDefault();
          dz.classList.remove("dragover");
          const f = e.dataTransfer?.files?.[0];
          if (f) await uploadFileForFind(host, ctx, f);
        },
      },
      [
        state.findFile
          ? h("div", {}, [
              h("div", { style: "color: var(--ok-text); font-weight: 600;", text: state.findFile.name }),
              h("div", { class: "field-help", text: `${(state.findFile.size / 1024).toFixed(1)} KB · Click to replace` }),
            ])
          : h("div", {}, [
              h("div", { text: "Drop an image or click to choose" }),
              h("div", { class: "field-help", text: "Analyzes EXIF GPS locally (+ GeoCLIP AI if installed, zero OSM backend calls)" }),
            ]),
        fileInput,
      ],
    );
    formPanel.appendChild(dz);
    formPanel.appendChild(
      h("div", { style: "display:flex; gap:8px; margin-top:12px; flex-wrap:wrap;" }, [
        h("button", { class: "btn btn-primary", type: "submit", disabled: isRunning, text: isRunning ? "Locating…" : "Locate Image" }),
        isRunning ? h("button", { class: "btn btn-danger", type: "button", text: "Stop", onClick: () => stopUnifiedSearch(ctx, state.activeSearch.id) }) : null,
        h("button", { class: "btn btn-secondary", type: "button", text: "Clear", onClick: () => clearFindView(host, ctx) }),
        h("button", { class: "btn btn-ghost", type: "button", text: "Reset", onClick: () => resetFindView(host, ctx) }),
      ]),
    );
  } else {
    const input = h("input", {
      class: "input",
      type: "text",
      placeholder: goal.placeholder,
      value: state.findTarget,
      required: true,
      onInput: (e) => (state.findTarget = e.target.value),
    });
    const caseAttachSelect = h("select", {
      class: "select",
      style: "max-width:210px;",
      title: "Auto-attach this search and findings to an investigation case",
      onChange: (e) => (state.findCaseId = e.target.value),
    }, [
      h("option", { value: "", text: "No case (standalone)" }),
      ...state.cases.map((c) => h("option", { value: c.id, text: `Case: ${c.title}`, selected: state.findCaseId === c.id })),
    ]);

    formPanel.appendChild(
      h("div", { class: "find-form-row" }, [
        input,
        caseAttachSelect,
        h("button", { class: "btn btn-primary", type: "submit", disabled: isRunning, text: isRunning ? "Searching…" : "Run Search" }),
        isRunning ? h("button", { class: "btn btn-danger", type: "button", text: "Stop", onClick: () => stopUnifiedSearch(ctx, state.activeSearch.id) }) : null,
        h("button", { class: "btn btn-secondary", type: "button", text: "Clear", onClick: () => clearFindView(host, ctx) }),
        h("button", { class: "btn btn-ghost", type: "button", text: "Reset", onClick: () => resetFindView(host, ctx) }),
      ]),
    );
  }

  // Tool toggles with icons, source code links, & BYOK state
  const disabledSet = (state.findDisabledTools[goal.id] ||= {});
  const toggles = goal.tool_infos.map((ti) => {
    const tObj = toolById(ti.id);
    const repoUrl = ti.repo_url || tObj?.repo_url || "";
    const ready = ti.status === "installed" && !ti.needs_key;
    if (!ready) {
      const hintText = ti.virtual
        ? (ti.id === "osv5m" ? `${ti.name} (install)` : `${ti.name} (set key)`)
        : (ti.status !== "installed" ? `${ti.name} (install)` : `${ti.name} (set key)`);
      const onSetupClick = () => {
        if (ti.id === "osv5m") {
          state.geoTab = "vlm";
          navigate("geophoto");
          return;
        }
        if (ti.id === "telegram") {
          state.tgTab = "config";
          navigate("telegram");
          return;
        }
        if (ti.status !== "installed") openTool(ti.id);
        else navigate("settings");
      };
      return h("span", { class: "tool-toggle unavailable", title: ti.hint || hintText }, [
        ti.id === "telegram" ? icon("telegram", 12) : ti.id === "osv5m" ? icon("map", 12) : toolIcon(ti.id, tObj?.category, 12),
        h("span", { text: hintText }),
        safeUrl(repoUrl)
          ? h("a", { class: "tool-src-mini", href: safeUrl(repoUrl), target: "_blank", rel: "noopener noreferrer", title: `${ti.name} source code` }, [icon("code", 10)])
          : null,
        h("button", {
          class: "btn btn-ghost btn-sm",
          type: "button",
          style: "padding:0 4px; font-size:calc(11px * var(--font-scale));",
          text: ti.status !== "installed" ? "+" : "Key",
          onClick: onSetupClick,
        }),
      ]);
    }
    const cb = h("input", {
      type: "checkbox",
      checked: !disabledSet[ti.id],
      onChange: (e) => (disabledSet[ti.id] = !e.target.checked),
    });
    return h("label", { class: "tool-toggle", title: ti.hint || ti.name }, [
      cb,
      ti.id === "telegram" ? icon("telegram", 12) : ti.id === "osv5m" ? icon("map", 12) : toolIcon(ti.id, tObj?.category, 12),
      h("span", { text: ti.name }),
      safeUrl(repoUrl)
        ? h("a", { class: "tool-src-mini", href: safeUrl(repoUrl), target: "_blank", rel: "noopener noreferrer", title: `${ti.name} source code`, onClick: (e) => e.stopPropagation() }, [icon("code", 10)])
        : null,
    ]);
  });
  if (goal.builtin_source) {
    toggles.unshift(h("span", { class: "tool-toggle" }, [h("span", { class: "dot dot-ok" }), h("span", { text: goal.builtin_source })]));
  }
  formPanel.appendChild(h("div", { class: "tool-toggle-list" }, toggles));
  container.appendChild(formPanel);

  // Active search results
  const resultsHost = h("div", {});
  const renderSearchBody = () => {
    resultsHost.innerHTML = "";
    if (!state.activeSearch) return;
    const s = state.activeSearch;

    const tableHost = h("div", {});
    const drawRows = () => {
      const fq = state.findResultFilter.trim().toLowerCase();
      const sf = state.uiMode === "basic" ? state.findSourceFilter.trim().toLowerCase() : "";
      const rowsData = (state.activeSearch?.results || []).filter((r) => {
        if (sf && !(r.sources || []).some((src) => src.toLowerCase() === sf)) return false;
        if (!fq) return true;
        return `${r.value} ${r.kind} ${r.meta} ${(r.sources || []).join(" ")}`.toLowerCase().includes(fq);
      });
      tableHost.innerHTML = "";
      if (!rowsData.length) {
        tableHost.appendChild(
          h("div", { class: "empty-state", style: "padding:24px;", text: s.status === "running" ? "Waiting for tool results…" : "No deduplicated findings matched." }),
        );
        return;
      }
      const showAiProb = s.goal === "image_location" || rowsData.some((r) => r.is_ai_probability && typeof r.probability_pct === "number");
      const rows = rowsData.map((r, idx) => {
        const targetHref = safeUrl(r.target_url || (typeof r.value === "string" && /^https?:\/\//i.test(r.value) ? r.value : ""));
        const valueCell = h("td", { style: "word-break:break-word;" }, [
          targetHref
            ? extLink(targetHref, r.value, { small: false })
            : h("span", { class: "mono", text: r.value }),
          r.meta ? h("div", { class: "field-help mono", text: r.meta }) : null,
          r.links
            ? h("div", { class: "links-inline-row" }, [
                r.links.openstreetmap ? extLink(r.links.openstreetmap, "OpenStreetMap", { small: true, map: true }) : null,
                r.links.google_maps ? extLink(r.links.google_maps, "Google Maps", { small: true, map: true }) : null,
                r.links.bing_maps ? extLink(r.links.bing_maps, "Bing Maps", { small: true, map: true }) : null,
              ])
            : null,
        ]);
        const aiProbCell = showAiProb
          ? h("td", {}, [
              r.is_ai_probability && typeof r.probability_pct === "number"
                ? probBadge(r.probability_pct)
                : (String(r.kind || "").toLowerCase().includes("exif")
                    ? h("span", { class: "badge badge-ok", text: "Exact EXIF" })
                    : h("span", { class: "field-help", text: "—" })),
            ])
          : null;
        return h("tr", idx < 18 ? { class: "row-stagger", style: `--r:${idx}` } : {}, [
          aiProbCell,
          valueCell,
          h("td", { style: "white-space:nowrap;" }, [h("span", { class: "badge badge-neutral", text: r.kind || "—" })]),
          h("td", {}, [
            h("span", { class: (r.sources || []).length > 1 ? "badge badge-ok" : "badge badge-neutral", text: (r.sources || []).join(", ") }),
            r.source_urls?.length ? renderSourceLinksRow(r.source_urls, true) : null,
          ]),
        ]);
      });
      const headers = showAiProb
        ? ["AI Probability", "Result", "Type", "Found by & Source Code"]
        : ["Result", "Type", "Found by & Source Code"];
      tableHost.appendChild(
        h("div", { class: "table-wrap" }, [
          h("table", {}, [
            h("thead", {}, [h("tr", {}, headers.map((lbl) => h("th", { text: lbl })))]),
            h("tbody", {}, rows),
          ]),
        ]),
      );
    };

    const filterEl = h("input", {
      class: "terminal-filter",
      type: "text",
      placeholder: "Filter results…",
      value: state.findResultFilter,
      onInput: (e) => {
        state.findResultFilter = e.target.value;
        drawRows();
      },
    });

    const searchStatusBadge = (() => {
      if (s.status === "completed") return h("span", { class: "badge badge-ok" }, [h("span", { class: "dot dot-ok" }), "Done"]);
      if (s.status === "running") return h("span", { class: "badge badge-info" }, [h("span", { class: "dot dot-info" }), "Searching…"]);
      if (s.status === "stopped") return h("span", { class: "badge badge-warn" }, [h("span", { class: "dot dot-warn" }), "Stopped"]);
      return h("span", { class: "badge badge-err" }, [h("span", { class: "dot dot-err" }), "Failed"]);
    })();

    const statsPanel = h("div", { class: "panel", style: "margin-bottom: 14px;" }, [
      h("div", { class: "search-stats-row" }, [
        h("div", { style: "display:flex; align-items:center; gap:10px; flex-wrap:wrap;" }, [
          searchStatusBadge,
          h("span", { style: "font-weight:700; color: var(--text-dark);", text: state.uiMode === "basic" ? `${s.unique_count || 0} results` : `${s.unique_count || 0} unique` }),
          h("span", {
            class: "field-help",
            text: state.uiMode === "basic"
              ? `${s.duplicates_removed || 0} duplicates removed`
              : `${s.duplicates_removed || 0} duplicates removed · ${s.raw_count || 0} raw hits`,
          }),
          (s.unique_count || 0) > (s.results || []).length ? h("span", { class: "field-help", text: `(preview ${(s.results || []).length} · export gets all)` }) : null,
          s.duration_s != null ? h("span", { class: "field-help mono", text: `${s.duration_s}s` }) : null,
        ]),
        h("div", { style: "display:flex; gap:6px; flex-wrap:wrap; align-items:center;" }, [
          filterEl,
          s.goal === "image_location"
            ? h("button", {
                class: "btn btn-primary btn-sm",
                type: "button",
                onClick: () => {
                  state.activeGeoItem = searchSessionToGeoItem(s);
                  state.geoSelectedPinId = "";
                  state.geoTab = "single";
                  navigate("geophoto");
                },
              }, [icon("map", 12), h("span", { text: "Open on Map" })])
            : null,
          state.cases.length
            ? h("select", {
                class: "select",
                style: "padding:4px 8px; width:auto; font-size:calc(12px * var(--font-scale));",
                onChange: async (e) => {
                  const cid = e.target.value;
                  if (!cid) return;
                  try {
                    await api(`/api/cases/${cid}/attach`, {
                      method: "POST",
                      headers: { "Content-Type": "application/json" },
                      body: JSON.stringify({ search_id: s.id }),
                    });
                    toast("Search & findings attached to case.", "ok");
                    await refreshCases();
                  } catch (err) {
                    toast(err.message, "err");
                  }
                  e.target.value = "";
                },
              }, [
                h("option", { value: "", text: "+ Add to Case…" }),
                ...state.cases.map((c) => h("option", { value: c.id, text: c.title })),
              ])
            : null,
          h("a", { class: "btn btn-secondary btn-sm", href: `/api/search/${s.id}/export?format=csv`, download: "", text: "CSV" }),
          h("a", { class: "btn btn-secondary btn-sm", href: `/api/search/${s.id}/export?format=txt`, download: "", text: "TXT" }),
          h("a", { class: "btn btn-secondary btn-sm", href: `/api/search/${s.id}/export?format=json`, download: "", text: "JSON" }),
        ]),
      ]),
      h(
        "div",
        { class: "source-chip-row" },
        Object.entries(s.tool_states || {}).map(([tid, ts]) => {
          const isBasic = state.uiMode === "basic";
          const isActive = isBasic ? state.findSourceFilter === ts.name : state.findLogToolId === tid;
          return h("button", {
            class: `chip${isActive ? " active" : ""}`,
            type: "button",
            title: isBasic ? `Filter results from ${ts.name}` : (ts.reason || `View raw log for ${ts.name}`),
            onClick: async () => {
              if (isBasic) {
                state.findSourceFilter = state.findSourceFilter === ts.name ? "" : ts.name;
                renderSearchBody();
                return;
              }
              state.findLogToolId = state.findLogToolId === tid ? "" : tid;
              if (state.findLogToolId && !s.logs) {
                try {
                  state.activeSearch = await api(`/api/search/${s.id}`);
                } catch (err) {
                  toast(err.message, "err");
                }
              }
              renderSearchBody();
            },
          }, [
            h("span", { class: `dot ${ts.status === "completed" ? "dot-ok" : ts.status === "running" ? "dot-info" : ts.status === "failed" ? "dot-err" : "dot-muted"}`, style: "margin-right:5px;" }),
            `${ts.name}: ${ts.status}${ts.hits ? ` (${ts.hits})` : ""}`,
          ]);
        }),
      ),
    ]);

    drawRows();
    statsPanel.appendChild(tableHost);

    if (state.uiMode === "advanced" && state.findLogToolId && s.logs?.[state.findLogToolId]) {
      const pre = h("pre", { class: "terminal-body", id: "findLogPre" });
      renderTerminalLines(pre, s.logs[state.findLogToolId]);
      statsPanel.appendChild(
        h("div", { class: "terminal-wrap", style: "margin-top:12px; min-height:180px; max-height:280px;" }, [
          h("div", { class: "terminal-toolbar" }, [
            h("div", { class: "terminal-title", text: `Raw log · ${s.tool_states?.[state.findLogToolId]?.name || state.findLogToolId}` }),
          ]),
          pre,
        ]),
      );
    }
    resultsHost.appendChild(statsPanel);
  };
  renderSearchBody();
  container.appendChild(resultsHost);

  if (state.searches.length) {
    container.appendChild(
      h("div", { class: "panel" }, [
        h("div", { class: "panel-header" }, [
          h("h3", { class: "panel-title", text: "Recent Searches" }),
          h("button", {
            class: "btn btn-danger btn-sm",
            type: "button",
            text: "Clear Searches",
            onClick: async () => {
              if (!confirm("Clear all saved search history?")) return;
              try {
                await api("/api/data/clear", {
                  method: "POST",
                  headers: { "Content-Type": "application/json" },
                  body: JSON.stringify({ scope: "searches" }),
                });
                state.searches = [];
                state.activeSearch = null;
                state.activeSearchId = null;
                toast("Search history cleared.", "ok");
                renderFindView(host, ctx);
              } catch (e) {
                toast(e.message, "err");
              }
            },
          }),
        ]),
        h("div", { class: "table-wrap" }, [
          h("table", {}, [
            h("thead", {}, [h("tr", {}, ["Filter", "Target", "Unique", "Dupes", "Status", ""].map((l) => h("th", { text: l })))]),
            h(
              "tbody",
              {},
              state.searches.slice(0, 10).map((item) =>
                h("tr", {}, [
                  h("td", { text: item.goal_label }),
                  h("td", { class: "mono", text: item.target }),
                  h("td", { class: "mono", text: String(item.unique_count || 0) }),
                  h("td", { class: "mono", style: "color: var(--text-dim);", text: String(item.duplicates_removed || 0) }),
                  h("td", {}, [h("span", { class: "badge badge-neutral", text: item.status })]),
                  h("td", {}, [
                    h("button", {
                      class: "btn btn-secondary btn-sm",
                      type: "button",
                      text: "Open",
                      onClick: async () => {
                        try {
                          state.activeSearch = await api(`/api/search/${item.id}`);
                          state.activeSearchId = item.id;
                          state.findLogToolId = "";
                          state.findSourceFilter = "";
                          renderFindView(host, ctx);
                        } catch (e) {
                          toast(e.message, "err");
                        }
                      },
                    }),
                  ]),
                ]),
              ),
            ),
          ]),
        ]),
      ]),
    );
  }

  host.appendChild(container);
}
