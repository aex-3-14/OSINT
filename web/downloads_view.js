// Downloads & Updates view.
import { h, sourceCodeLink } from "/ui_helpers.js";
import { errorHintFor, makeToolIconTile, renderSubHero, renderTerminalLines, statusBadge } from "/app_helpers.js";

export function renderDownloadsView(host, ctx, animate = false) {
  const { state, api, toast, navigate, toolById, installTool, updateTool, uninstallTool, checkUpdates, verifyInstalledTools } = ctx;
  host.innerHTML = "";
  document.title = "Downloads · OSINT";
  const total = state.tools.length;
  const ready = state.tools.filter((t) => t.state?.status === "installed").length;
  const busy = state.tools.filter((t) => ["installing", "queued"].includes(t.state?.status)).length;
  const pct = total ? Math.round((ready / total) * 100) : 0;

  const container = h("div", { class: `page-wrap${animate ? " view-enter" : ""}` });

  container.appendChild(
    h("div", { class: "panel downloads-summary" }, [
      h("div", { style: "min-width: 200px; flex: 1;" }, [
        h("div", { style: "display:flex; justify-content:space-between; font-size:calc(12.5px * var(--font-scale)); margin-bottom:6px;" }, [
          h("span", { style: "font-weight:600; color: var(--text-dark);", text: "Installed Tools" }),
          h("span", { class: "mono", style: "color: var(--text-muted);", text: `${ready}/${total} (${pct}%)` }),
        ]),
        h("div", { class: "progress-track" }, [
          h("div", { class: `progress-fill${busy > 0 ? " is-busy" : ""}`, style: `width: ${pct}%;` }),
        ]),
      ]),
      h("div", { style: "display:flex; gap:8px; flex-wrap:wrap;" }, [
        h("button", {
          class: "btn btn-primary btn-sm",
          type: "button",
          text: "Install Missing Core",
          onClick: async () => {
            try {
              const res = await api("/api/install/missing", { method: "POST" });
              toast(res.queued.length ? `Queued ${res.queued.length} core tools.` : "All core tools ready.", "ok");
            } catch (e) {
              toast(e.message, "err");
            }
          },
        }),
        h("button", {
          class: "btn btn-cta-orange btn-sm",
          type: "button",
          title: "Queues heavy non-BYOK optional tools (GeoCLIP, FFmpeg, faster-whisper). BYOK tools still require confirmation.",
          text: "Install Missing Optional",
          onClick: async () => {
            try {
              const res = await api("/api/install/optional", { method: "POST" });
              toast(res.queued.length ? `Queued ${res.queued.length} optional tools (BYOK tools still ask first).` : "All optional tools ready.", "ok");
            } catch (e) {
              toast(e.message, "err");
            }
          },
        }),
        h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Check Updates", onClick: (e) => checkUpdates(e.currentTarget) }),
        h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Verify Files", onClick: (e) => verifyInstalledTools(e.currentTarget) }),
      ]),
    ]),
  );

  const rows = state.tools.map((tool) => {
    const st = tool.state?.status || "not_installed";
    const curVer = tool.state?.version || "";
    const latestVer = tool.state?.latest_version || "";
    const hasUpdate = Boolean(st === "installed" && latestVer && curVer && latestVer !== curVer);
    return h("tr", {}, [
      h("td", {}, [
        h("div", { style: "display:flex; align-items:flex-start; gap:10px; flex-wrap:nowrap;" }, [
          makeToolIconTile(tool.id, tool.category, "md"),
          h("div", { class: "dl-tool-stack" }, [
            h("div", { class: "dl-meta-row" }, [
              h("span", { style: "font-weight:600; color: var(--text-dark);", text: tool.name }),
              h("span", { class: "badge badge-neutral", text: tool.license }),
              tool.ask_before_download ? h("span", { class: "badge badge-byok", text: "BYOK · Ask first" }) : (!tool.core ? h("span", { class: "badge badge-warn", text: "Optional" }) : null),
            ]),
            h("div", { class: "field-help dl-meta-row" }, [
              h("span", { text: tool.install_source }),
              sourceCodeLink(tool.repo_url, "Code"),
            ]),
          ]),
        ]),
      ]),
      h("td", { class: "mono", style: "white-space:nowrap;" }, [
        h("div", { text: curVer || "—" }),
        hasUpdate ? h("div", { class: "field-help", style: "color: var(--warn-text);", text: `new: ${latestVer}` }) : null,
      ]),
      h("td", { style: "white-space:nowrap;" }, [
        h("div", { style: "display:flex; align-items:center; gap:6px; flex-wrap:wrap;" }, [
          statusBadge(st),
          st === "installed" && tool.state?.verified
            ? (() => {
                const src = tool.state?.checksum_source || "";
                const labelMap = {
                  pinned_sha256: "Pinned SHA-256",
                  github_digest: "SHA-256",
                  checksums_asset: "SHA-256",
                  git_commit_sha: "Commit SHA",
                  venv_module: "Verified",
                  archive_crc: "CRC only",
                };
                const lbl = labelMap[src] || "Verified";
                const cls = src === "archive_crc" ? "badge badge-warn" : "badge badge-ok";
                const title = src === "archive_crc"
                  ? "Archive structure and CRC verified; no upstream SHA-256 checksum available"
                  : src
                    ? `Integrity verified (${src})`
                    : "Integrity verified";
                return h("span", { class: cls, title, text: lbl });
              })()
            : null,
        ]),
      ]),
      h("td", { style: "white-space:nowrap;" }, [
        h("div", { class: "table-actions" }, [
          tool.install_type !== "builtin"
            ? h("button", {
                class: st === "installed" ? "btn btn-secondary btn-sm" : "btn btn-primary btn-sm",
                type: "button",
                disabled: st === "installing" || st === "queued",
                text: st === "installed" ? "Reinstall" : st === "failed" ? "Retry" : tool.ask_before_download ? "Review…" : "Install",
                onClick: () => (st === "installed" ? updateTool(tool.id) : installTool(tool.id)),
              })
            : null,
          tool.install_type !== "builtin" && state.uiMode === "advanced"
            ? h("button", {
                class: "btn btn-ghost btn-sm",
                type: "button",
                text: "Logs",
                onClick: async () => {
                  state.selectedDownloadToolId = tool.id;
                  try {
                    const data = await api(`/api/tools/${tool.id}/logs`);
                    state.installLogsByTool[tool.id] = data.logs || [];
                  } catch (e) {
                    toast(e.message, "err");
                  }
                  renderDownloadsView(host, ctx);
                },
              })
            : null,
          tool.install_type !== "builtin" && st === "installed"
            ? h("button", { class: "btn btn-danger btn-sm", type: "button", text: "Remove", onClick: () => uninstallTool(tool.id) })
            : null,
        ]),
      ]),
    ]);
  });

  container.appendChild(
    h("div", { class: "table-wrap", style: "margin-bottom:14px;" }, [
      h("table", {}, [
        h("thead", {}, [h("tr", {}, ["Tool", "Version", "Status", "Actions"].map((label) => h("th", { text: label })))]),
        h("tbody", {}, rows),
      ]),
    ]),
  );

  if (state.uiMode === "advanced") {
    const selTool = toolById(state.selectedDownloadToolId);
    const logPre = h("pre", { class: "terminal-body", id: "downloadLogPre" });
    renderTerminalLines(logPre, state.installLogsByTool[state.selectedDownloadToolId] || []);
    const hint = errorHintFor(selTool?.state?.error, () => navigate("settings"));

    container.appendChild(
      h("div", { class: "terminal-wrap", style: "min-height: 200px; max-height: 300px;" }, [
        h("div", { class: "terminal-toolbar" }, [
          h("div", { class: "terminal-title", text: `Install log · ${selTool ? selTool.name : state.selectedDownloadToolId}` }),
          selTool?.state?.error ? h("span", { class: "badge badge-err", text: selTool.state.error.slice(0, 72) }) : null,
        ]),
        hint
          ? h("div", { class: "error-hint-bar" }, [
              h("span", { text: hint.text }),
              hint.actionLabel ? h("button", { class: "btn btn-secondary btn-sm", type: "button", text: hint.actionLabel, onClick: hint.action }) : null,
            ])
          : null,
        logPre,
      ]),
    );
  } else {
    const failedTools = state.tools.filter((t) => t.state?.status === "failed");
    if (failedTools.length) {
      container.appendChild(
        h("div", { class: "panel basic-issues-panel" }, [
          h("div", { class: "panel-header" }, [
            h("h3", { class: "panel-title", text: `Install Issues (${failedTools.length})` }),
            h("span", { class: "field-help", text: "Switch to Advanced mode for full install logs." }),
          ]),
          h(
            "div",
            { class: "basic-notice-list" },
            failedTools.map((ft) => {
              const hnt = errorHintFor(ft.state?.error, () => navigate("settings"));
              return h("div", { class: "basic-issue-row" }, [
                h("div", { style: "min-width:0; flex:1;" }, [
                  h("div", { style: "font-weight:700; color: var(--text-dark);", text: ft.name }),
                  h("div", { class: "field-help", text: hnt ? hnt.text : (ft.state?.error || "Installation failed.") }),
                ]),
                h("div", { style: "display:flex; gap:6px; flex-wrap:wrap;" }, [
                  hnt?.actionLabel ? h("button", { class: "btn btn-secondary btn-sm", type: "button", text: hnt.actionLabel, onClick: hnt.action }) : null,
                  h("button", { class: "btn btn-primary btn-sm", type: "button", text: "Retry", onClick: () => installTool(ft.id) }),
                ]),
              ]);
            }),
          ),
        ]),
      );
    }
  }

  host.append(renderSubHero("Downloads & Updates", `${ready} of ${total} tools installed · BYOK tools require explicit confirmation first.`), container);
}
