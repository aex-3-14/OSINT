// Settings, Environment diagnostics, BYOK API Keys Vault, and Maintenance view.
import { icon } from "/icons.js";
import { openLawfulUseModal, renderSecurityPanel } from "/security_view.js";
import { h, safeUrl } from "/ui_helpers.js";
import { getLang, setLang } from "/i18n.js";
import { renderSubHero } from "/app_helpers.js";

export function renderSettingsView(host, ctx, animate = false) {
  const { state, api, toast, navigate, renderMain, setUiMode, loadSearchMeta, openClearModal, openResetModal, securityCtx } = ctx;
  host.innerHTML = "";
  document.title = "Settings · OSINT";
  host.appendChild(renderSubHero("Settings & API Keys", "Startup behavior, local BYOK API key vault, and Windows/Linux diagnostics."));

  const autoCb = h("input", {
    type: "checkbox",
    checked: Boolean(state.settings.auto_install_on_startup),
    onChange: async (e) => {
      try {
        state.settings = await api("/api/settings", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ auto_install_on_startup: e.target.checked }),
        });
        toast("Saved.", "ok");
      } catch (err) {
        toast(err.message, "err");
      }
    },
  });

  const concSelect = h(
    "select",
    {
      class: "select",
      style: "max-width: 160px;",
      onChange: async (e) => {
        try {
          state.settings = await api("/api/settings", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ install_concurrency: Number(e.target.value) }),
          });
          toast("Saved.", "ok");
        } catch (err) {
          toast(err.message, "err");
        }
      },
    },
    [1, 2, 3, 4, 6, 8].map((n) => h("option", { value: String(n), text: `${n} parallel`, selected: Number(state.settings.install_concurrency) === n })),
  );

  const startupPanel = h("div", { class: "panel" }, [
    h("div", { class: "panel-header" }, [h("h3", { class: "panel-title", text: "Interface & Startup" })]),
    h("div", { class: "field" }, [
      h("label", { text: "Display Mode" }),
      h("div", { class: "mode-switch mode-switch-surface", role: "group", "aria-label": "Display mode" }, [
        h("button", {
          class: `mode-btn${state.uiMode === "basic" ? " active" : ""}`,
          type: "button",
          text: "Basic",
          onClick: () => setUiMode("basic"),
        }),
        h("button", {
          class: `mode-btn${state.uiMode === "advanced" ? " active" : ""}`,
          type: "button",
          text: "Advanced",
          onClick: () => setUiMode("advanced"),
        }),
      ]),
      h("div", {
        class: "field-help",
        text: state.uiMode === "basic"
          ? "Basic: no terminal — outputs are automatically filtered into plain, readable results."
          : "Advanced: full terminal — outputs are displayed raw as tools print them.",
      }),
    ]),
    h("div", { class: "field" }, [
      h("label", { text: "Language" }),
      h("div", { class: "mode-switch mode-switch-surface lang-switch", role: "group", "aria-label": "Language", "data-i18n-skip": "1" }, [
        h("button", {
          class: `mode-btn${getLang() === "en" ? " active" : ""}`,
          type: "button",
          "data-lang": "en",
          text: "EN · English",
          onClick: () => { setLang("en"); renderMain(); },
        }),
        h("button", {
          class: `mode-btn${getLang() === "ru" ? " active" : ""}`,
          type: "button",
          "data-lang": "ru",
          text: "RU · Русский",
          onClick: () => { setLang("ru"); renderMain(); },
        }),
      ]),
    ]),
    h("label", { class: "switch-row", style: "margin-bottom: 12px;" }, [h("span", { text: "Auto-install missing core tools on launch" }), autoCb]),
    h("div", { class: "field" }, [h("label", { text: "Parallel downloads" }), concSelect]),
    h("div", { class: "field-help", text: "BYOK tools never auto-download — they always ask first." }),
  ]);

  const diagPanel = h("div", { class: "panel" }, [
    h("div", { class: "panel-header" }, [h("h3", { class: "panel-title", text: "Environment" })]),
    h("div", { class: "field" }, [
      h("label", { text: "Tools Directory" }),
      h("div", { class: "input mono", style: "color: var(--text-muted); font-size:11.5px; word-break:break-all;", text: state.system.data_dir }),
    ]),
    h("div", { class: "meta-row" }, [
      h("span", { class: "badge badge-neutral", text: `${state.system.os || "OS"} ${state.system.arch || ""}`.trim() }),
      h("span", { class: "badge badge-neutral mono", text: `Py ${state.system.python_version || "?"}` }),
      h("span", { class: `badge ${state.system.git_available ? "badge-ok" : "badge-err"}`, text: `Git: ${state.system.git_available ? "ok" : "missing"}` }),
      h("span", { class: `badge ${state.system.go_available ? "badge-ok" : "badge-neutral"}`, text: `Go: ${state.system.go_available ? "ok" : "none"}` }),
      state.system.os !== "Windows"
        ? h("span", { class: `badge ${state.system.perl_available || state.system.exiftool_system ? "badge-ok" : "badge-warn"}`, text: `ExifTool/Perl: ${state.system.exiftool_system ? "system" : state.system.perl_available ? "perl ok" : "missing"}` })
        : null,
    ]),
    state.geoCaps?.runtime
      ? h("div", { style: "margin-top:12px; display:flex; gap:8px; align-items:center; flex-wrap:wrap;" }, [
          h("span", { class: `badge ${state.geoCaps.runtime.resolved?.supported === false ? "badge-warn" : "badge-info"}`, text: `Device: ${String(state.geoCaps.runtime.resolved?.effective_torch_device || "cpu").toUpperCase()}` }),
          h("span", { class: "badge badge-neutral", text: `Offload: ${state.geoCaps.runtime.config?.offload_enabled ? `${state.geoCaps.runtime.config.offload_idle_minutes}m` : "OFF"}` }),
          h("button", {
            class: "btn btn-secondary btn-sm",
            type: "button",
            text: "Configure GPU / Offload",
            onClick: () => { state.geoTab = "vlm"; navigate("geophoto"); },
          }),
        ])
      : null,
  ]);

  // Grouped BYOK API Keys panel
  const groups = new Map();
  for (const k of state.keys) {
    const g = k.group || "Other";
    if (!groups.has(g)) groups.set(g, []);
    groups.get(g).push(k);
  }

  const keysBody = h("div", { class: "keys-grid" });
  for (const [groupName, items] of groups.entries()) {
    keysBody.appendChild(h("div", { class: "key-group-title", text: groupName }));
    for (const k of items) {
      let revealed = false;
      const inputEl = h("input", {
        class: "input",
        type: "password",
        placeholder: k.configured ? `Saved (${k.hint}) — enter to replace` : `Paste ${k.env}…`,
        autocomplete: "off",
      });
      const eyeBtn = h("button", {
        class: "key-eye-btn",
        type: "button",
        title: "Show / Hide",
        onClick: () => {
          revealed = !revealed;
          inputEl.type = revealed ? "text" : "password";
          eyeBtn.innerHTML = "";
          eyeBtn.appendChild(icon(revealed ? "eye-off" : "eye", 14));
        },
      }, [icon("eye", 14)]);

      const saveBtn = h("button", {
        class: "btn btn-primary btn-sm",
        type: "button",
        text: "Save",
        onClick: async () => {
          const val = inputEl.value.trim();
          if (!val) {
            toast("Enter a key value first, or click Clear.", "err");
            return;
          }
          saveBtn.disabled = true;
          try {
            const res = await api("/api/keys", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ keys: { [k.env]: val } }),
            });
            state.keys = res.keys || [];
            await loadSearchMeta();
            toast(`Saved ${k.env} locally.`, "ok");
            renderSettingsView(host, ctx);
          } catch (err) {
            toast(err.message, "err");
          } finally {
            saveBtn.disabled = false;
          }
        },
      });

      const clearBtn = k.configured
        ? h("button", {
            class: "btn btn-danger btn-sm",
            type: "button",
            text: "Clear",
            onClick: async () => {
              try {
                const res = await api(`/api/keys/${encodeURIComponent(k.env)}`, { method: "DELETE" });
                state.keys = res.keys || [];
                await loadSearchMeta();
                toast(`Removed ${k.env}.`, "ok");
                renderSettingsView(host, ctx);
              } catch (err) {
                toast(err.message, "err");
              }
            },
          })
        : null;

      keysBody.appendChild(
        h("div", { class: "key-row" }, [
          h("div", {}, [
            h("div", { style: "display:flex; align-items:center; gap:6px; flex-wrap:wrap;" }, [
              h("span", { style: "font-weight:600; color: var(--text-dark);", text: k.label }),
              h("span", { class: k.configured ? "badge badge-ok" : "badge badge-neutral", text: k.configured ? k.hint : "Not set" }),
            ]),
            h("div", { class: "field-help" }, [
              h("span", { class: "mono", text: k.env }),
              " · ",
              safeUrl(k.url) ? h("a", { href: safeUrl(k.url), target: "_blank", rel: "noopener noreferrer", text: "Get key" }) : null,
            ]),
            h("div", { class: "field-help", text: k.note }),
          ]),
          h("div", { class: "key-input-wrap" }, [inputEl, eyeBtn]),
          h("div", { style: "display:flex; gap:6px; flex-wrap:nowrap;" }, [saveBtn, clearBtn]),
        ]),
      );
    }
  }

  const keysPanel = h("div", { class: "panel", style: "grid-column: 1 / -1;" }, [
    h("div", { class: "panel-header" }, [
      h("div", { style: "display:flex; align-items:center; gap:8px;" }, [
        icon("key", 16),
        h("h3", { class: "panel-title", text: "BYOK API Keys Vault" }),
      ]),
      h("span", { class: "badge badge-ok", text: `${state.keys.filter((k) => k.configured).length} configured` }),
    ]),
    h("p", {
      class: "field-help",
      style: "margin:0 0 12px; line-height:1.5;",
      text: "Stored only on this computer in data/api_keys.json (gitignored, 0600 on Linux). Plaintext values are never returned to the browser and are redacted from logs.",
    }),
    keysBody,
  ]);

  const maintenancePanel = h("div", { class: "panel", style: "grid-column: 1 / -1;" }, [
    h("div", { class: "panel-header" }, [h("h3", { class: "panel-title", text: "Clear & Reset" })]),
    h("div", { style: "display:grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap:14px;" }, [
      h("div", { class: "modal-keys-box", style: "margin:0; display:flex; flex-direction:column; gap:8px; justify-content:space-between;" }, [
        h("div", {}, [
          h("div", { style: "font-weight:700; color: var(--text-dark); margin-bottom:4px;", text: "Clear Data" }),
          h("div", { class: "field-help", text: "Removes run history, search history, install logs, uploaded files, and temp files. Keeps downloaded tools, settings, and API keys." }),
        ]),
        h("div", {}, [
          h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Clear Data", onClick: openClearModal }),
        ]),
      ]),
      h("div", { class: "modal-keys-box", style: "margin:0; border-color: rgba(220,53,69,0.35); display:flex; flex-direction:column; gap:8px; justify-content:space-between;" }, [
        h("div", {}, [
          h("div", { style: "font-weight:700; color: var(--err-text); margin-bottom:4px;", text: "Factory Reset" }),
          h("div", { class: "field-help", text: "Clears all data, wipes saved API keys, and restores default settings. Optionally uninstalls all downloaded tools." }),
        ]),
        h("div", {}, [
          h("button", { class: "btn btn-danger btn-sm", type: "button", text: "Reset OSINT", onClick: openResetModal }),
        ]),
      ]),
    ]),
  ]);

  const policyPanel = h("div", { class: "panel", style: "grid-column: 1 / -1;" }, [
    h("div", { class: "panel-header" }, [
      h("h3", { class: "panel-title", text: "Open-Source Policy" }),
      h("button", {
        class: "btn btn-secondary btn-sm",
        type: "button",
        text: "Lawful Use Statement",
        onClick: () => openLawfulUseModal(securityCtx, { required: !state.security?.lawful_use?.accepted_current }),
      }),
    ]),
    h("p", {
      class: "field-help",
      style: "margin:0; line-height:1.6;",
      text: "No third-party source code is copied or bundled. Each tool is downloaded from its official upstream release or repository into isolated folders. Use only for authorized research and publicly accessible data.",
    }),
  ]);

  const securityPanel = renderSecurityPanel(securityCtx);
  const wrap = h("div", { class: `page-wrap${animate ? " view-enter" : ""}` }, [
    h("div", { class: "settings-grid", style: "max-width: 1080px;" }, [startupPanel, diagPanel, securityPanel, keysPanel, maintenancePanel, policyPanel]),
  ]);
  host.appendChild(wrap);
}
