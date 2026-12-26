// Tools Overview catalog grid, individual Tool Workbench view, and SpiderFoot embed card.
import { icon } from "/icons.js";
import { extLink, h, safeLoopbackUrl, safeMediaUrl, safeUrl, sourceCodeLink } from "/ui_helpers.js";
import {
  errorHintFor,
  formatBasicExportText,
  keylessBadge,
  makeToolIconTile,
  renderBasicResultsContent,
  renderTerminalLines,
  statusBadge,
  statusDotClass,
  statusLabel,
} from "/app_helpers.js";

export function buildToolGrid(host, ctx) {
  const { state, openTool } = ctx;
  const q = state.overviewSearch.trim().toLowerCase();
  const visibleCats = state.categories
    .filter((cat) => state.activeCategoryFilter === "all" || state.activeCategoryFilter === cat.id)
    .map((cat) => {
      const tools = state.tools.filter((t) => {
        if (t.category !== cat.id) return false;
        if (!q) return true;
        return `${t.name} ${t.tagline} ${cat.name} ${t.keyless_status}`.toLowerCase().includes(q);
      });
      return { cat, tools };
    })
    .filter((g) => g.tools.length > 0);

  host.innerHTML = "";
  if (!visibleCats.length) {
    host.appendChild(
      h("div", { class: "panel empty-state" }, [
        h("div", { text: "No tools match your search." }),
        h("button", {
          class: "btn btn-secondary btn-sm",
          type: "button",
          text: "Clear filter",
          onClick: () => {
            state.activeCategoryFilter = "all";
            state.overviewSearch = "";
            ctx.renderMain();
          },
        }),
      ]),
    );
    return;
  }

  host.appendChild(
    h(
      "div",
      { class: "hub-masonry" },
      visibleCats.map(({ cat, tools }, catIdx) => {
        const readyCount = tools.filter((t) => t.state?.status === "installed").length;
        return h("section", { class: "hub-cat-card", style: `--i:${catIdx}` }, [
          h("div", { class: "hub-cat-head" }, [
            h("span", { class: "hub-cat-icon" }, [icon(cat.id, 16)]),
            h("h3", { class: "hub-cat-title", text: cat.name }),
            h("span", { class: "hub-cat-count", text: `${readyCount}/${tools.length}` }),
          ]),
          h(
            "div",
            { class: "hub-tool-list" },
            tools.map((tool) => {
              const st = tool.state?.status || "not_installed";
              const busy = st === "installing" || st === "queued";
              let metaText = "";
              let metaCls = "hub-tool-meta";
              if (st === "failed") {
                metaText = "failed";
                metaCls = "hub-tool-meta err";
              } else if (busy) {
                metaText = "installing";
              } else if (tool.ask_before_download && st !== "installed") {
                metaText = "BYOK";
                metaCls = "hub-tool-meta byok";
              } else if (!tool.core && st !== "installed") {
                metaText = "optional";
                metaCls = "hub-tool-meta opt";
              } else if (st !== "installed") {
                metaText = "install";
              }
              return h(
                "div",
                { class: "hub-tool-row", style: "cursor:pointer;", title: tool.tagline, onClick: () => openTool(tool.id) },
                [
                  makeToolIconTile(tool.id, tool.category, "md"),
                  h("span", { class: "hub-tool-name", text: tool.name }),
                  safeUrl(tool.repo_url)
                    ? h("a", {
                        class: "tool-src-mini",
                        href: safeUrl(tool.repo_url),
                        target: "_blank",
                        rel: "noopener noreferrer",
                        title: `Source code: ${tool.repo_url}`,
                        onClick: (e) => e.stopPropagation(),
                      }, [icon("code", 11)])
                    : null,
                  metaText ? h("span", { class: metaCls, text: metaText }) : null,
                  h("span", { class: `dot ${statusDotClass(st)}`, title: statusLabel(st) }),
                ],
              );
            }),
          ),
        ]);
      }),
    ),
  );
}

export function renderOverviewView(host, ctx, animate = false) {
  const { state, api, toast, navigate } = ctx;
  host.innerHTML = "";
  document.title = "OSINT · Tools";

  const ready = state.tools.filter((t) => t.state?.status === "installed").length;
  const total = state.tools.length;
  const coreMissing = state.tools.filter((t) => t.core && t.state?.status !== "installed").length;
  const optionalMissing = state.tools.filter((t) => !t.core && !t.ask_before_download && t.install_type !== "builtin" && t.state?.status !== "installed").length;
  const busy = state.tools.filter((t) => ["installing", "queued"].includes(t.state?.status)).length;
  const failed = state.tools.filter((t) => t.state?.status === "failed").length;

  const gridHost = h("div", {});
  const searchInput = h("input", {
    type: "text",
    placeholder: "Search OSINT tools…",
    value: state.overviewSearch,
    onInput: (e) => {
      state.overviewSearch = e.target.value;
      buildToolGrid(gridHost, ctx);
    },
  });

  const hero = h("section", { class: "hub-hero" }, [
    h("div", { class: "hub-hero-inner" }, [
      h("h1", { text: "OSINT Tools" }),
      h("p", {
        class: "hub-hero-sub",
        text: `${ready} of ${total} open-source tools ready locally. Select a tool below or search across all tools.`,
      }),
      h("div", { class: "hub-search" }, [icon("search", 16), searchInput]),
      h("div", { class: "hub-hero-actions" }, [
        h("button", { class: "btn btn-primary", type: "button", text: "Find All Tools", onClick: () => navigate("find") }),
        coreMissing > 0 && busy === 0
          ? h("button", { class: "btn btn-cta-orange", type: "button", text: `Install Core (${coreMissing})`, onClick: () => navigate("downloads") })
          : optionalMissing > 0 && busy === 0
            ? h("button", {
                class: "btn btn-cta-orange",
                type: "button",
                text: `Install Optional (${optionalMissing})`,
                onClick: async () => {
                  try {
                    const res = await api("/api/install/optional", { method: "POST" });
                    toast(res.queued.length ? `Queued ${res.queued.length} optional tools (BYOK tools still ask first).` : "All optional tools ready.", "ok");
                    navigate("downloads");
                  } catch (e) {
                    toast(e.message, "err");
                  }
                },
              })
            : h("button", { class: "btn btn-cta-orange", type: "button", text: "API Keys (BYOK)", onClick: () => navigate("settings") }),
      ]),
    ]),
  ]);

  const container = h("div", { class: `page-wrap${animate ? " animate-in" : ""}` });

  if (busy > 0 || failed > 0) {
    const msg = busy > 0
      ? `Downloading ${busy} tool${busy > 1 ? "s" : ""} in the background…`
      : `${failed} install${failed > 1 ? "s" : ""} failed. Inspect logs in Downloads.`;
    container.appendChild(
      h("div", { class: "inline-banner" }, [
        h("div", { style: "display:flex; align-items:center; gap:8px;" }, [
          h("span", { class: `dot ${busy > 0 ? "dot-info" : "dot-err"}` }),
          h("span", { text: msg }),
        ]),
        h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "View Logs", onClick: () => navigate("downloads") }),
      ]),
    );
  }

  const hasFilter = state.activeCategoryFilter !== "all" || state.overviewSearch.trim() !== "";
  const filterBar = h("div", { class: "hub-filter-bar", role: "group", "aria-label": "All Categories" }, [
    h(
      "button",
      {
        class: `hub-pill${state.activeCategoryFilter === "all" ? " active" : ""}`,
        type: "button",
        "aria-pressed": state.activeCategoryFilter === "all" ? "true" : "false",
        onClick: () => {
          state.activeCategoryFilter = "all";
          renderOverviewView(host, ctx, true);
        },
      },
      [icon("overview", 13), h("span", { text: "All Categories" })],
    ),
    ...state.categories.map((cat) => {
      const active = state.activeCategoryFilter === cat.id;
      return h(
        "button",
        {
          class: `hub-pill${active ? " active" : ""}`,
          type: "button",
          "aria-pressed": active ? "true" : "false",
          onClick: () => {
            state.activeCategoryFilter = active ? "all" : cat.id;
            renderOverviewView(host, ctx, true);
          },
        },
        [icon(cat.id, 13), h("span", { text: cat.name })],
      );
    }),
    hasFilter
      ? h("button", {
          class: "hub-pill hub-pill-reset",
          type: "button",
          text: "Reset Filters",
          onClick: () => {
            state.activeCategoryFilter = "all";
            state.overviewSearch = "";
            renderOverviewView(host, ctx, true);
          },
        })
      : null,
  ]);

  container.appendChild(filterBar);
  buildToolGrid(gridHost, ctx);
  container.appendChild(gridHost);
  host.append(hero, container);
}

export function getDraft(state, tool) {
  if (!state.formDrafts[tool.id]) {
    const draft = {};
    for (const f of tool.fields) {
      draft[f.name] = f.default ?? (f.kind === "checkbox" ? false : "");
    }
    state.formDrafts[tool.id] = draft;
  }
  return state.formDrafts[tool.id];
}

export function renderSpiderFootCard(host, ctx) {
  const { state, api, toast } = ctx;
  const svc = state.service;
  const svcUrl = safeLoopbackUrl(svc.url);
  return h("div", { class: "panel service-card" }, [
    h("div", { class: "panel-header", style: "margin-bottom: 6px;" }, [
      h("div", { style: "display:flex; align-items:center; gap:10px; flex-wrap:wrap;" }, [
        h("h3", { class: "panel-title", text: "SpiderFoot Web UI" }),
        svc.running
          ? h("span", { class: "badge badge-ok" }, [h("span", { class: "dot dot-ok" }), `:${svc.port}`])
          : h("span", { class: "badge badge-neutral", text: "Stopped" }),
      ]),
      h("div", { style: "display:flex; gap:8px; flex-wrap:wrap;" }, [
        !svc.running
          ? h("button", {
              class: "btn btn-primary btn-sm",
              type: "button",
              text: "Start Web UI",
              onClick: async () => {
                try {
                  state.service = await api("/api/services/spiderfoot/start", { method: "POST" });
                  toast("Starting SpiderFoot…", "ok");
                  renderToolView(host, ctx);
                } catch (e) {
                  toast(e.message, "err");
                }
              },
            })
          : h("button", {
              class: "btn btn-danger btn-sm",
              type: "button",
              text: "Stop",
              onClick: async () => {
                try {
                  state.service = await api("/api/services/spiderfoot/stop", { method: "POST" });
                  state.showSpiderFootIframe = false;
                  renderToolView(host, ctx);
                } catch (e) {
                  toast(e.message, "err");
                }
              },
            }),
        svc.running && svcUrl ? h("a", { class: "btn btn-secondary btn-sm", href: svcUrl, target: "_blank", rel: "noopener noreferrer", text: "Open Tab" }) : null,
        svc.running && svcUrl
          ? h("button", {
              class: "btn btn-secondary btn-sm",
              type: "button",
              text: state.showSpiderFootIframe ? "Hide Embed" : "Embed",
              onClick: () => {
                state.showSpiderFootIframe = !state.showSpiderFootIframe;
                renderToolView(host, ctx);
              },
            })
          : null,
      ]),
    ]),
    h("div", { class: "field-help", text: "Runs SpiderFoot's own web server locally on 127.0.0.1." }),
    svc.running && svcUrl && state.showSpiderFootIframe ? h("iframe", { class: "iframe-box", src: svcUrl, title: "SpiderFoot UI" }) : null,
  ]);
}

export function renderToolView(host, ctx, animate = false) {
  const {
    state,
    toast,
    navigate,
    copyText,
    toolById,
    keyMeta,
    installTool,
    updateTool,
    uninstallTool,
    uploadFileForTool,
    runTool,
    stopRun,
  } = ctx;
  const tool = toolById(state.activeToolId);
  if (!tool) return navigate("overview");
  host.innerHTML = "";
  document.title = `${tool.name} · OSINT`;
  const st = tool.state?.status || "not_installed";

  const container = h("div", { class: `page-wrap${animate ? " view-enter" : ""}` });
  container.appendChild(
    h("button", { class: "back-link", type: "button", text: "← All Tools", onClick: () => navigate("overview") }),
  );

  container.appendChild(
    h("div", { class: "tool-hero" }, [
      h("div", { style: "display:flex; gap:14px; align-items:flex-start; min-width:0; flex:1;" }, [
        makeToolIconTile(tool.id, tool.category, "lg"),
        h("div", { style: "min-width:0; flex:1;" }, [
          h("h2", { text: tool.name }),
          h("p", { text: tool.description }),
          h("div", { class: "meta-row" }, [
            statusBadge(st),
            h("span", { class: "badge badge-neutral", text: tool.license }),
            keylessBadge(tool),
            tool.state?.version ? h("span", { class: "badge badge-neutral mono", text: tool.state.version }) : null,
            sourceCodeLink(tool.repo_url, "Source Code"),
            tool.homepage_url && tool.homepage_url !== tool.repo_url ? extLink(tool.homepage_url, "Website", { small: true }) : null,
          ]),
        ]),
      ]),
      h("div", { class: "hero-actions" }, [
        tool.byok_keys?.length
          ? h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "API Keys", onClick: () => navigate("settings") })
          : null,
        tool.install_type !== "builtin"
          ? h("button", {
              class: st === "installed" ? "btn btn-secondary btn-sm" : "btn btn-primary btn-sm",
              type: "button",
              disabled: st === "installing" || st === "queued",
              text: st === "installed" ? "Reinstall" : st === "failed" ? "Retry Install" : st === "installing" ? "Installing…" : st === "queued" ? "Queued…" : tool.ask_before_download ? "Review & Install" : "Install",
              onClick: () => (st === "installed" ? updateTool(tool.id) : installTool(tool.id)),
            })
          : null,
        tool.install_type !== "builtin" && st === "installed"
          ? h("button", { class: "btn btn-danger btn-sm", type: "button", text: "Remove", onClick: () => uninstallTool(tool.id) })
          : null,
      ]),
    ]),
  );

  if (st !== "installed" && tool.install_type !== "builtin") {
    const hint = errorHintFor(tool.state?.error, () => navigate("settings"));
    if (state.uiMode === "basic") {
      const msg =
        st === "installing"
          ? `Downloading and setting up ${tool.name} from ${tool.install_source}…`
          : st === "queued"
            ? `${tool.name} is queued for installation.`
            : st === "failed"
              ? (tool.state?.error || `Installation failed. Try again or switch to Advanced mode for full logs.`)
              : `${tool.name} is not installed yet. Click the button below to download it from its official source.`;
      container.appendChild(
        h("div", { class: "basic-install-card" }, [
          makeToolIconTile(tool.id, tool.category, "lg"),
          statusBadge(st),
          h("div", { style: "font-size:calc(15px * var(--font-scale)); font-weight:700; color: var(--text-dark);", text: st === "failed" ? "Install needs attention" : st === "installing" ? `Installing ${tool.name}…` : st === "queued" ? "Waiting in queue" : `${tool.name} isn't installed yet` }),
          h("div", { class: "field-help", style: "max-width:520px; line-height:1.55;", text: msg }),
          hint
            ? h("div", { class: "basic-notice", style: "max-width:560px; text-align:left;" }, [
                icon("alert", 14),
                h("span", { text: hint.text }),
                hint.actionLabel ? h("button", { class: "btn btn-secondary btn-sm", type: "button", text: hint.actionLabel, onClick: hint.action }) : null,
              ])
            : null,
          h("div", { style: "display:flex; gap:8px; flex-wrap:wrap; justify-content:center; margin-top:4px;" }, [
            h("button", {
              class: "btn btn-primary btn-sm",
              type: "button",
              disabled: st === "installing" || st === "queued",
              text: st === "failed" ? "Retry Install" : st === "installing" ? "Installing…" : st === "queued" ? "Queued…" : tool.ask_before_download ? "Review & Install" : "Install",
              onClick: () => installTool(tool.id),
            }),
            safeUrl(tool.repo_url)
              ? h("a", { class: "btn btn-secondary btn-sm", href: safeUrl(tool.repo_url), target: "_blank", rel: "noopener noreferrer", text: "Official Source" })
              : null,
          ]),
        ]),
      );
      host.appendChild(container);
      return;
    }

    const pre = h("pre", { class: "terminal-body", id: "toolInstallLogPre" });
    renderTerminalLines(pre, state.installLogsByTool[tool.id] || []);
    container.appendChild(
      h("div", { class: "terminal-wrap", style: "min-height: 280px;" }, [
        h("div", { class: "terminal-toolbar" }, [
          h("div", { class: "terminal-title", text: `Install log · ${tool.install_source}` }),
          tool.state?.error ? h("span", { class: "badge badge-err", text: tool.state.error.slice(0, 76) }) : null,
        ]),
        hint
          ? h("div", { class: "error-hint-bar" }, [
              h("span", { text: hint.text }),
              hint.actionLabel ? h("button", { class: "btn btn-secondary btn-sm", type: "button", text: hint.actionLabel, onClick: hint.action }) : null,
            ])
          : null,
        pre,
      ]),
    );
    host.appendChild(container);
    return;
  }

  if (tool.service_mode) {
    container.appendChild(renderSpiderFootCard(host, ctx));
  }

  const draft = getDraft(state, tool);
  const formEl = h("form", {
    class: "panel",
    onSubmit: async (e) => {
      e.preventDefault();
      await runTool(tool.id, draft);
    },
  });

  formEl.appendChild(
    h("div", { class: "panel-header" }, [
      h("h3", { class: "panel-title", text: tool.service_mode ? "Quick CLI Scan" : "Parameters" }),
    ]),
  );

  if (tool.byok_required && tool.byok_keys?.length) {
    const hasAnyKey = tool.byok_keys.some((k) => keyMeta(k)?.configured);
    if (!hasAnyKey) {
      const vaultLocked = Boolean(state.keyVault?.locked);
      formEl.appendChild(
        h("div", { class: "inline-banner", style: "margin-bottom:12px; box-shadow: inset 3px 0 0 var(--cta-orange);" }, [
          h("span", { text: vaultLocked ? "Unlock API key vault in Settings before running." : `Add ${tool.byok_keys[0]} in Settings before running.` }),
          h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Open Keys", onClick: () => navigate("settings") }),
        ]),
      );
    }
  }

  if (tool.examples?.length) {
    formEl.appendChild(
      h("div", { class: "example-row" }, [
        h("span", { class: "field-help", style: "align-self:center;", text: "Examples:" }),
        ...tool.examples.map((ex) =>
          h("button", {
            class: "chip",
            type: "button",
            text: ex.label,
            onClick: () => {
              Object.assign(draft, ex.params);
              renderToolView(host, ctx);
            },
          }),
        ),
      ]),
    );
  }

  for (const field of tool.fields) {
    if (field.kind === "checkbox") {
      const cb = h("input", {
        type: "checkbox",
        checked: Boolean(draft[field.name]),
        onChange: (e) => (draft[field.name] = e.target.checked),
      });
      formEl.appendChild(h("label", { class: "switch-row" }, [h("span", { text: field.label }), cb]));
      continue;
    }

    if (field.kind === "file") {
      const uploaded = state.uploadedFiles[tool.id];
      const fileInput = h("input", {
        type: "file",
        class: "hidden",
        onChange: async (e) => {
          const f = e.target.files?.[0];
          if (f) await uploadFileForTool(tool.id, field.name, f);
        },
      });
      const dz = h(
        "div",
        {
          class: "dropzone",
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
            if (f) await uploadFileForTool(tool.id, field.name, f);
          },
        },
        [
          uploaded
            ? h("div", {}, [
                h("div", { style: "color: var(--ok-text); font-weight: 600;", text: uploaded.name }),
                h("div", { class: "field-help", text: `${(uploaded.size / 1024).toFixed(1)} KB · Click to replace` }),
              ])
            : h("div", {}, [
                h("div", { text: "Drop a file or click to choose" }),
                h("div", { class: "field-help", text: "Analyzed locally, max 200 MB" }),
              ]),
          fileInput,
        ],
      );
      formEl.appendChild(h("div", { class: "field" }, [h("label", { text: field.label }), dz]));
      continue;
    }

    let control;
    if (field.kind === "textarea") {
      control = h("textarea", {
        class: "textarea",
        placeholder: field.placeholder,
        value: draft[field.name] ?? "",
        required: field.required,
        onInput: (e) => (draft[field.name] = e.target.value),
      });
    } else if (field.kind === "select") {
      control = h(
        "select",
        { class: "select", onChange: (e) => (draft[field.name] = e.target.value) },
        field.options.map((opt) =>
          h("option", { value: opt.value, text: opt.label, selected: String(draft[field.name]) === String(opt.value) }),
        ),
      );
    } else {
      control = h("input", {
        class: "input",
        type: field.kind === "number" ? "number" : "text",
        placeholder: field.placeholder,
        value: draft[field.name] ?? "",
        min: field.min_value,
        max: field.max_value,
        required: field.required,
        onInput: (e) => (draft[field.name] = field.kind === "number" ? Number(e.target.value) : e.target.value),
      });
    }
    formEl.appendChild(
      h("div", { class: "field" }, [
        h("label", { text: field.label }),
        control,
        field.help ? h("div", { class: "field-help", text: field.help }) : null,
      ]),
    );
  }

  const isRunning = state.activeRun?.tool_id === tool.id && state.activeRun?.status === "running";
  if (state.cases.length) {
    formEl.appendChild(h("div", { class: "field" }, [
      h("label", { text: "Attach Run to Case (optional)" }),
      h("select", {
        class: "select",
        onChange: (e) => (state.toolCaseId = e.target.value),
      }, [
        h("option", { value: "", text: "No case (standalone)" }),
        ...state.cases.map((c) => h("option", { value: c.id, text: c.title, selected: state.toolCaseId === c.id })),
      ]),
    ]));
  }
  formEl.appendChild(
    h("div", { style: "display:flex; gap:8px; margin-top: 14px; flex-wrap:wrap;" }, [
      h("button", { class: "btn btn-primary", style: "flex:1;", type: "submit", disabled: isRunning, text: isRunning ? "Running…" : `Run ${tool.name}` }),
      isRunning ? h("button", { class: "btn btn-danger", type: "button", text: "Stop", onClick: () => stopRun(state.activeRun.id) }) : null,
      h("button", {
        class: "btn btn-secondary",
        type: "button",
        text: "Reset",
        onClick: () => {
          delete state.formDrafts[tool.id];
          delete state.uploadedFiles[tool.id];
          renderToolView(host, ctx);
          toast(`${tool.name} parameters reset.`, "info");
        },
      }),
    ]),
  );

  const runBadge = state.activeRun
    ? statusBadge(
        state.activeRun.status === "completed"
          ? "installed"
          : state.activeRun.status === "running"
            ? "installing"
            : state.activeRun.status === "stopped"
              ? "queued"
              : "failed",
      )
    : null;
  if (runBadge && state.activeRun) runBadge.lastChild.textContent = state.activeRun.status;

  let outputPanel;
  if (state.uiMode === "basic") {
    const bodyHost = h("div", { class: "basic-results-body", id: "basicResultsBody" });
    let lastParsed = renderBasicResultsContent(bodyHost, tool, state.activeRunLogs, state.activeRun, state.runFilter);
    const headlineEl = h("span", { id: "basicSummaryHeadline", text: lastParsed.summary });
    const subEl = h("span", {
      class: "basic-summary-sub",
      id: "basicSummarySub",
      text: lastParsed.rawCount
        ? `${lastParsed.hiddenCount} noise/duplicate line${lastParsed.hiddenCount === 1 ? "" : "s"} filtered out`
        : "Noise and raw logs are automatically filtered out",
    });

    const filterInput = h("input", {
      class: "basic-filter-input",
      type: "text",
      placeholder: "Filter results…",
      value: state.runFilter,
      onInput: (e) => {
        state.runFilter = e.target.value;
        lastParsed = renderBasicResultsContent(bodyHost, tool, state.activeRunLogs, state.activeRun, state.runFilter);
      },
    });

    outputPanel = h("div", { class: "basic-results-panel" }, [
      h("div", { class: "basic-summary-bar" }, [
        h("div", { class: "basic-summary-left" }, [
          h("div", { class: "basic-summary-title" }, [
            headlineEl,
            runBadge,
            state.activeRun?.duration_s != null ? h("span", { class: "field-help mono", text: `${state.activeRun.duration_s}s` }) : null,
            sourceCodeLink(tool.repo_url, "Source Code"),
          ]),
          subEl,
        ]),
        h("div", { class: "basic-summary-actions" }, [
          filterInput,
          h("button", {
            class: "btn btn-ghost btn-sm",
            type: "button",
            text: "Clear",
            onClick: () => {
              state.activeRunLogs = [];
              state.runFilter = "";
              filterInput.value = "";
              lastParsed = renderBasicResultsContent(bodyHost, tool, [], state.activeRun, "");
              headlineEl.textContent = lastParsed.summary;
              subEl.textContent = "Noise and raw logs are automatically filtered out";
            },
          }),
          h("button", {
            class: "btn btn-secondary btn-sm",
            type: "button",
            text: "Copy Clean",
            onClick: async () => {
              const ok = await copyText(formatBasicExportText(lastParsed));
              toast(ok ? "Copied filtered results." : "Copy failed.", ok ? "ok" : "err");
            },
          }),
          h("button", {
            class: "btn btn-secondary btn-sm",
            type: "button",
            text: "Save Clean",
            onClick: () => {
              const blob = new Blob([formatBasicExportText(lastParsed)], { type: "text/plain" });
              const objUrl = URL.createObjectURL(blob);
              const a = document.createElement("a");
              a.href = objUrl;
              a.download = `${tool.id}-${state.activeRun?.id || "results"}-filtered.txt`;
              a.click();
              setTimeout(() => URL.revokeObjectURL(objUrl), 1000);
            },
          }),
        ]),
      ]),
      bodyHost,
      state.activeRun?.artifacts?.length
        ? h("div", { class: "basic-artifacts-bar" }, [
            h("span", { class: "field-help", text: "Files:" }),
            ...state.activeRun.artifacts.map((art) => {
              const artHref = safeMediaUrl(art.url);
              return artHref
                ? h("a", {
                    class: "badge badge-info",
                    href: artHref,
                    target: "_blank",
                    rel: "noopener noreferrer",
                    text: `${art.name} (${(art.size / 1024).toFixed(1)} KB)`,
                  })
                : h("span", { class: "badge badge-neutral", text: `${art.name} (${(art.size / 1024).toFixed(1)} KB)` });
            }),
          ])
        : null,
    ]);
  } else {
    const pre = h("pre", { class: "terminal-body", id: "activeTerminal" });
    renderTerminalLines(pre, state.activeRunLogs, state.runFilter);

    const filterInput = h("input", {
      class: "terminal-filter",
      type: "text",
      placeholder: "Filter output…",
      value: state.runFilter,
      onInput: (e) => {
        state.runFilter = e.target.value;
        renderTerminalLines(pre, state.activeRunLogs, state.runFilter);
      },
    });

    outputPanel = h("div", { class: "terminal-wrap" }, [
      h("div", { class: "terminal-toolbar" }, [
        h("div", { class: "terminal-title" }, [
          h("span", { text: state.activeRun ? `Run #${state.activeRun.id}` : "Output" }),
          runBadge,
          state.activeRun?.duration_s != null ? h("span", { class: "field-help", text: `${state.activeRun.duration_s}s` }) : null,
        ]),
        h("div", { class: "terminal-actions" }, [
          filterInput,
          h("button", {
            class: "btn btn-ghost btn-sm",
            type: "button",
            text: "Clear",
            onClick: () => {
              state.activeRunLogs = [];
              state.runFilter = "";
              filterInput.value = "";
              renderTerminalLines(pre, [], "");
            },
          }),
          h("button", {
            class: "btn btn-secondary btn-sm",
            type: "button",
            text: "Copy",
            onClick: async () => {
              const ok = await copyText(state.activeRunLogs.join("\n"));
              toast(ok ? "Copied." : "Copy failed.", ok ? "ok" : "err");
            },
          }),
          h("button", {
            class: "btn btn-secondary btn-sm",
            type: "button",
            text: "Save",
            onClick: () => {
              const blob = new Blob([state.activeRunLogs.join("\n")], { type: "text/plain" });
              const objUrl = URL.createObjectURL(blob);
              const a = document.createElement("a");
              a.href = objUrl;
              a.download = `${tool.id}-${state.activeRun?.id || "output"}.txt`;
              a.click();
              setTimeout(() => URL.revokeObjectURL(objUrl), 1000);
            },
          }),
        ]),
      ]),
      pre,
      state.activeRun?.artifacts?.length
        ? h("div", { class: "artifacts-bar" }, [
            h("span", { class: "field-help", text: "Files:" }),
            ...state.activeRun.artifacts.map((art) => {
              const artHref = safeMediaUrl(art.url);
              return artHref
                ? h("a", {
                    class: "badge badge-info",
                    href: artHref,
                    target: "_blank",
                    rel: "noopener noreferrer",
                    text: `${art.name} (${(art.size / 1024).toFixed(1)} KB)`,
                  })
                : h("span", { class: "badge badge-neutral", text: `${art.name} (${(art.size / 1024).toFixed(1)} KB)` });
            }),
          ])
        : null,
    ]);
  }

  container.appendChild(h("div", { class: "workbench-grid" }, [formEl, outputPanel]));
  host.appendChild(container);
}
