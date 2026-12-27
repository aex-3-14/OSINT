// Settings, Environment diagnostics, BYOK API Keys Vault, and Maintenance view.
import { icon } from "/icons.js";
import { openLawfulUseModal, renderSecurityPanel } from "/security_view.js";
import { h, safeUrl } from "/ui_helpers.js";
import { getLang, setLang } from "/i18n.js";
import {
  FONT_SCALE_DEFAULT,
  FONT_SCALE_MAX,
  FONT_SCALE_MIN,
  FONT_SCALE_PRESETS,
  FONT_SCALE_STEP,
  renderSubHero,
} from "/app_helpers.js";

export function renderSettingsView(host, ctx, animate = false) {
  const { state, api, toast, navigate, renderMain, setUiMode, setFontScale, loadSearchMeta, openClearModal, openResetModal, securityCtx } = ctx;
  host.innerHTML = "";
  document.title = "Settings · OSINT";
  host.appendChild(renderSubHero("Settings & API Keys", "Startup behavior, local BYOK API key vault, and Windows/Linux/Termux diagnostics."));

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
    h("div", { class: "field" }, [
      h("label", { text: "Font Size" }),
      h("div", { class: "font-size-controls" }, [
        h("div", { class: "mode-switch mode-switch-surface", role: "group", "aria-label": "Font Size" }, FONT_SCALE_PRESETS.map((p) =>
          h("button", {
            class: `mode-btn${Number(state.fontScale) === p.value ? " active" : ""}`,
            type: "button",
            "data-font-preset": String(p.value),
            "aria-pressed": Number(state.fontScale) === p.value ? "true" : "false",
            title: `${p.title} (${p.value}%)`,
            text: p.label,
            onClick: () => setFontScale(p.value),
          }),
        )),
        h("div", { class: "font-slider-row" }, [
          h("button", {
            class: "btn btn-secondary btn-sm",
            type: "button",
            title: "Decrease font size",
            "aria-label": "Decrease font size",
            text: "A-",
            disabled: Number(state.fontScale) <= FONT_SCALE_MIN,
            onClick: () => {
              setFontScale(state.fontScale - FONT_SCALE_STEP);
              renderSettingsView(host, ctx);
            },
          }),
          h("input", {
            class: "font-range",
            type: "range",
            min: String(FONT_SCALE_MIN),
            max: String(FONT_SCALE_MAX),
            step: String(FONT_SCALE_STEP),
            value: String(state.fontScale),
            "data-font-slider": "1",
            "aria-label": "Font Size",
            onInput: (e) => setFontScale(e.target.value),
          }),
          h("button", {
            class: "btn btn-secondary btn-sm",
            type: "button",
            title: "Increase font size",
            "aria-label": "Increase font size",
            text: "A+",
            disabled: Number(state.fontScale) >= FONT_SCALE_MAX,
            onClick: () => {
              setFontScale(state.fontScale + FONT_SCALE_STEP);
              renderSettingsView(host, ctx);
            },
          }),
          h("span", { class: "badge badge-neutral mono", "data-font-readout": "1", "data-i18n-skip": "1", text: `${state.fontScale}%` }),
          h("button", {
            class: "btn btn-ghost btn-sm",
            type: "button",
            title: "Reset font size to 100%",
            text: "Reset",
            onClick: () => {
              setFontScale(FONT_SCALE_DEFAULT);
              renderSettingsView(host, ctx);
            },
          }),
        ]),
      ]),
      h("div", { class: "field-help", text: "Scales all interface text across every page. Saved locally in this browser." }),
    ]),
    h("label", { class: "switch-row", style: "margin-bottom: 12px;" }, [h("span", { text: "Auto-install missing core tools on launch" }), autoCb]),
    h("div", { class: "field" }, [h("label", { text: "Parallel downloads" }), concSelect]),
    h("div", { class: "field-help", text: "BYOK tools never auto-download — they always ask first." }),
  ]);

  const diagPanel = h("div", { class: "panel" }, [
    h("div", { class: "panel-header" }, [h("h3", { class: "panel-title", text: "Environment" })]),
    h("div", { class: "field" }, [
      h("label", { text: "Tools Directory" }),
      h("div", { class: "input mono", style: "color: var(--text-muted); font-size:calc(11.5px * var(--font-scale)); word-break:break-all;", text: state.system.data_dir }),
    ]),
    h("div", { class: "meta-row" }, [
      h("span", { class: "badge badge-neutral", text: `${state.system.os || "OS"} ${state.system.arch || ""}`.trim() }),
      state.system.termux ? h("span", { class: "badge badge-info", text: "Termux" }) : null,
      h("span", { class: "badge badge-neutral mono", text: `Py ${state.system.python_version || "?"}` }),
      h("span", { class: `badge ${state.system.git_available ? "badge-ok" : "badge-err"}`, text: `Git: ${state.system.git_available ? "ok" : "missing"}` }),
      h("span", { class: `badge ${state.system.go_available ? "badge-ok" : "badge-neutral"}`, text: `Go: ${state.system.go_available ? "ok" : "none"}` }),
      state.system.os !== "Windows"
        ? h("span", { class: `badge ${state.system.perl_available || state.system.exiftool_system ? "badge-ok" : "badge-warn"}`, text: `ExifTool/Perl: ${state.system.exiftool_system ? "system" : state.system.perl_available ? "perl ok" : "missing"}` })
        : null,
      state.system.termux
        ? h("span", { class: `badge ${state.system.ffmpeg_system ? "badge-ok" : "badge-warn"}`, text: `FFmpeg: ${state.system.ffmpeg_system ? "system" : "missing"}` })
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

  // Folded, searchable BYOK API Keys Vault with optional password encryption
  const vault = state.keyVault || { enabled: false, locked: false, corrupted: false, auto_lock_minutes: 15 };
  const vaultEnabled = Boolean(vault.enabled);
  const vaultLocked = Boolean(vaultEnabled && vault.locked);
  const vaultCorrupted = Boolean(vault.corrupted);
  const totalKeys = state.keys.length;
  const configuredCount = state.keys.filter((k) => k.configured).length;
  const vaultOpen = Boolean(state.keysVaultOpen) && !vaultLocked;
  const keysBody = h("div", { class: "keys-grid" });
  const vaultContent = h("div", { class: `keys-vault-body${vaultOpen ? "" : " hidden"}` });
  const toggleBtn = h("button", {
    class: "btn btn-secondary btn-sm",
    type: "button",
    disabled: vaultLocked,
    "aria-expanded": vaultOpen ? "true" : "false",
    text: vaultOpen ? "Hide" : "Show",
  });
  const toggleIconWrap = h("span", { class: `vault-chevron${vaultOpen ? " open" : ""}` }, [icon("chevron", 15)]);
  const titleToggle = h("button", {
    class: "keys-vault-toggle",
    type: "button",
    disabled: vaultLocked,
    "aria-expanded": vaultOpen ? "true" : "false",
    "aria-label": "Toggle BYOK API Keys Vault",
  }, [
    toggleIconWrap,
    icon(vaultLocked ? "lock" : "key", 16),
    h("h3", { class: "panel-title", text: "BYOK API Keys Vault" }),
  ]);
  const vaultStateBadge = vaultCorrupted
    ? h("span", { class: "badge badge-err", text: "Vault Corrupted" })
    : vaultLocked
      ? h("span", { class: "badge badge-warn", text: "Vault Locked" })
      : vaultEnabled
        ? h("span", { class: "badge badge-ok", text: "Password Encrypted" })
        : h("span", { class: "badge badge-neutral", text: "No Vault Password" });
  const countBadge = h("span", { class: vaultLocked ? "badge badge-neutral" : "badge badge-ok", text: vaultLocked ? "Hidden" : `${configuredCount} configured` });
  const clearSearchBtn = h("button", {
    class: `key-search-clear${state.keysVaultQuery ? "" : " hidden"}`,
    type: "button",
    title: "Clear search",
    "aria-label": "Clear search",
  }, [icon("x", 13)]);
  const searchInput = h("input", {
    class: "input key-search-input",
    type: "text",
    value: state.keysVaultQuery || "",
    placeholder: "Find key…",
    autocomplete: "off",
    disabled: vaultLocked,
    "aria-label": "Find key…",
  });

  const applyVaultResponse = async (res, { openKeys = null } = {}) => {
    if (res?.keys) state.keys = res.keys;
    if (res?.vault) state.keyVault = res.vault;
    if (openKeys !== null) state.keysVaultOpen = openKeys;
    await loadSearchMeta().catch(() => {});
    renderSettingsView(host, ctx);
  };

  const makeAutoLockOptions = (selectedVal) => [
    [5, "5 min"],
    [15, "15 min"],
    [30, "30 min"],
    [60, "60 min"],
    [0, "Never"],
  ].map(([val, label]) => h("option", { value: String(val), text: label, selected: Number(selectedVal) === val }));

  const vaultSecurityBox = h("div", { class: `vault-security-box${vaultLocked ? " is-locked" : ""}${vaultCorrupted ? " is-corrupted" : ""}` });
  const formMode = state.vaultFormOpen || "";

  if (!vaultEnabled) {
    vaultSecurityBox.appendChild(
      h("div", { class: "vault-action-row" }, [
        h("div", { style: "flex:1; min-width:220px;" }, [
          h("div", { style: "font-weight:600; color: var(--text-dark); margin-bottom:2px;", text: "Vault Password Protection" }),
          h("div", {
            class: "field-help",
            text: "Encrypt data/api_keys.json with your password (scrypt + HMAC-SHA256). Without a password, other tools running as your OS user can read saved keys.",
          }),
        ]),
        h("button", {
          class: "btn btn-primary btn-sm",
          type: "button",
          text: formMode === "setup" ? "Cancel" : "Set Vault Password",
          onClick: () => {
            state.vaultFormOpen = formMode === "setup" ? "" : "setup";
            renderSettingsView(host, ctx);
          },
        }),
      ]),
    );
    if (formMode === "setup") {
      const pwIn = h("input", { class: "input", type: "password", placeholder: "New password (min 8 chars)", autocomplete: "new-password" });
      const pw2In = h("input", { class: "input", type: "password", placeholder: "Confirm password", autocomplete: "new-password" });
      const lockSel = h("select", { class: "select", "aria-label": "Auto-lock timeout" }, makeAutoLockOptions(15));
      const submitBtn = h("button", {
        class: "btn btn-primary btn-sm",
        type: "submit",
        text: "Enable Encryption",
      });
      const setupForm = h("form", {
        class: "vault-form-grid",
        onSubmit: async (e) => {
          e.preventDefault();
          submitBtn.disabled = true;
          try {
            const res = await api("/api/keys/vault/setup", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                password: pwIn.value,
                confirm_password: pw2In.value,
                auto_lock_minutes: Number(lockSel.value),
              }),
            });
            state.vaultFormOpen = "";
            toast("Vault password enabled.", "ok");
            await applyVaultResponse(res);
          } catch (err) {
            toast(err.message, "err");
          } finally {
            pwIn.value = "";
            pw2In.value = "";
            submitBtn.disabled = false;
          }
        },
      }, [
        h("div", { class: "field", style: "margin:0;" }, [h("label", { text: "New Password" }), pwIn]),
        h("div", { class: "field", style: "margin:0;" }, [h("label", { text: "Confirm Password" }), pw2In]),
        h("div", { class: "field", style: "margin:0;" }, [h("label", { text: "Auto-Lock" }), lockSel]),
        h("div", { style: "display:flex; align-items:flex-end; gap:8px;" }, [submitBtn]),
      ]);
      vaultSecurityBox.appendChild(setupForm);
    }
  } else if (vaultLocked) {
    const unlockPwIn = h("input", {
      class: "input",
      type: "password",
      placeholder: "Enter vault password…",
      autocomplete: "current-password",
      disabled: vaultCorrupted,
      style: "max-width:280px;",
    });
    const unlockBtn = h("button", {
      class: "btn btn-primary btn-sm",
      type: "submit",
      disabled: vaultCorrupted,
      text: "Unlock Vault",
    });
    const unlockForm = h("form", {
      class: "vault-action-row",
      onSubmit: async (e) => {
        e.preventDefault();
        if (!unlockPwIn.value) {
          toast("Enter your vault password.", "err");
          return;
        }
        unlockBtn.disabled = true;
        try {
          const res = await api("/api/keys/vault/unlock", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ password: unlockPwIn.value }),
          });
          state.vaultFormOpen = "";
          toast("API key vault unlocked.", "ok");
          await applyVaultResponse(res, { openKeys: true });
        } catch (err) {
          toast(err.message, "err");
        } finally {
          unlockPwIn.value = "";
          unlockBtn.disabled = vaultCorrupted;
        }
      },
    }, [
      h("div", { style: "flex:1; min-width:220px;" }, [
        h("div", { style: "font-weight:600; color: var(--text-dark); margin-bottom:2px;", text: vaultCorrupted ? "Encrypted vault file is corrupted" : "Keys are encrypted and locked" }),
        h("div", {
          class: "field-help",
          text: vaultCorrupted
            ? "Restore data/api_keys.json from backup or wipe the vault below to start fresh."
            : "Enter your password to decrypt API keys into memory for this session.",
        }),
      ]),
      h("div", { style: "display:flex; align-items:center; gap:8px; flex-wrap:wrap;" }, [
        unlockPwIn,
        unlockBtn,
        h("button", {
          class: "btn btn-ghost btn-sm",
          type: "button",
          text: formMode === "reset" ? "Cancel" : "Forgot Password?",
          onClick: () => {
            state.vaultFormOpen = formMode === "reset" ? "" : "reset";
            renderSettingsView(host, ctx);
          },
        }),
      ]),
    ]);
    vaultSecurityBox.appendChild(unlockForm);

    if (formMode === "reset") {
      const wipeCb = h("input", { type: "checkbox" });
      const wipeBtn = h("button", {
        class: "btn btn-danger btn-sm",
        type: "button",
        text: "Wipe Encrypted Vault",
        onClick: async () => {
          if (!wipeCb.checked) {
            toast("Confirm vault wipe first.", "err");
            return;
          }
          wipeBtn.disabled = true;
          try {
            const res = await api("/api/keys/vault/reset", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ confirm_wipe: true }),
            });
            state.vaultFormOpen = "";
            toast("Encrypted vault wiped.", "ok");
            await applyVaultResponse(res, { openKeys: false });
          } catch (err) {
            toast(err.message, "err");
          } finally {
            wipeBtn.disabled = false;
          }
        },
      });
      vaultSecurityBox.appendChild(
        h("div", { class: "vault-danger-box" }, [
          h("label", { class: "switch-row", style: "gap:10px; justify-content:flex-start;" }, [
            wipeCb,
            h("span", { class: "field-help", style: "color: var(--err-text);", text: "Permanently delete all saved API keys inside the locked vault (keeps downloaded tools, cases, and history)." }),
          ]),
          h("div", {}, [wipeBtn]),
        ]),
      );
    }
  } else {
    const autoLockSel = h("select", {
      class: "select",
      style: "width:auto; min-width:110px;",
      "aria-label": "Auto-lock timeout",
      onChange: async (e) => {
        try {
          const res = await api("/api/keys/vault/config", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ auto_lock_minutes: Number(e.target.value) }),
          });
          state.keyVault = res.vault || state.keyVault;
          toast("Auto-lock updated.", "ok");
        } catch (err) {
          toast(err.message, "err");
          renderSettingsView(host, ctx);
        }
      },
    }, makeAutoLockOptions(vault.auto_lock_minutes));

    const lockNowBtn = h("button", {
      class: "btn btn-secondary btn-sm",
      type: "button",
      text: "Lock Now",
      onClick: async () => {
        lockNowBtn.disabled = true;
        try {
          const res = await api("/api/keys/vault/lock", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: "{}",
          });
          state.vaultFormOpen = "";
          toast("API key vault locked.", "ok");
          await applyVaultResponse(res, { openKeys: false });
        } catch (err) {
          toast(err.message, "err");
        } finally {
          lockNowBtn.disabled = false;
        }
      },
    });

    vaultSecurityBox.appendChild(
      h("div", { class: "vault-action-row" }, [
        h("div", { style: "flex:1; min-width:220px;" }, [
          h("div", { style: "font-weight:600; color: var(--text-dark); margin-bottom:2px;", text: "Vault unlocked for this session" }),
          h("div", { class: "field-help", text: "Disk file data/api_keys.json stays encrypted. Lock the vault when finished to wipe keys from memory." }),
        ]),
        h("div", { style: "display:flex; align-items:center; gap:8px; flex-wrap:wrap;" }, [
          h("span", { class: "field-help", text: "Auto-Lock" }),
          autoLockSel,
          lockNowBtn,
          h("button", {
            class: "btn btn-secondary btn-sm",
            type: "button",
            text: formMode === "change" ? "Cancel" : "Change Password",
            onClick: () => {
              state.vaultFormOpen = formMode === "change" ? "" : "change";
              renderSettingsView(host, ctx);
            },
          }),
          h("button", {
            class: "btn btn-ghost btn-sm",
            type: "button",
            text: formMode === "disable" ? "Cancel" : "Remove Password",
            onClick: () => {
              state.vaultFormOpen = formMode === "disable" ? "" : "disable";
              renderSettingsView(host, ctx);
            },
          }),
        ]),
      ]),
    );

    if (formMode === "change") {
      const curIn = h("input", { class: "input", type: "password", placeholder: "Current password", autocomplete: "current-password" });
      const newIn = h("input", { class: "input", type: "password", placeholder: "New password (min 8 chars)", autocomplete: "new-password" });
      const confIn = h("input", { class: "input", type: "password", placeholder: "Confirm new password", autocomplete: "new-password" });
      const savePwBtn = h("button", { class: "btn btn-primary btn-sm", type: "submit", text: "Update Password" });
      vaultSecurityBox.appendChild(
        h("form", {
          class: "vault-form-grid",
          onSubmit: async (e) => {
            e.preventDefault();
            savePwBtn.disabled = true;
            try {
              const res = await api("/api/keys/vault/change-password", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                  current_password: curIn.value,
                  new_password: newIn.value,
                  confirm_password: confIn.value,
                }),
              });
              state.vaultFormOpen = "";
              toast("Vault password updated.", "ok");
              await applyVaultResponse(res);
            } catch (err) {
              toast(err.message, "err");
            } finally {
              curIn.value = "";
              newIn.value = "";
              confIn.value = "";
              savePwBtn.disabled = false;
            }
          },
        }, [
          h("div", { class: "field", style: "margin:0;" }, [h("label", { text: "Current Password" }), curIn]),
          h("div", { class: "field", style: "margin:0;" }, [h("label", { text: "New Password" }), newIn]),
          h("div", { class: "field", style: "margin:0;" }, [h("label", { text: "Confirm Password" }), confIn]),
          h("div", { style: "display:flex; align-items:flex-end;" }, [savePwBtn]),
        ]),
      );
    } else if (formMode === "disable") {
      const curIn = h("input", { class: "input", type: "password", placeholder: "Current password", autocomplete: "current-password", style: "max-width:260px;" });
      const confirmCb = h("input", { type: "checkbox" });
      const rmBtn = h("button", { class: "btn btn-danger btn-sm", type: "submit", text: "Disable Encryption" });
      vaultSecurityBox.appendChild(
        h("form", {
          class: "vault-danger-box",
          onSubmit: async (e) => {
            e.preventDefault();
            if (!confirmCb.checked) {
              toast("Confirm removing password protection first.", "err");
              return;
            }
            rmBtn.disabled = true;
            try {
              const res = await api("/api/keys/vault/disable", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ current_password: curIn.value, confirm_disable: true }),
              });
              state.vaultFormOpen = "";
              toast("Vault password removed.", "ok");
              await applyVaultResponse(res);
            } catch (err) {
              toast(err.message, "err");
            } finally {
              curIn.value = "";
              rmBtn.disabled = false;
            }
          },
        }, [
          h("label", { class: "switch-row", style: "gap:10px; justify-content:flex-start;" }, [
            confirmCb,
            h("span", { class: "field-help", style: "color: var(--err-text);", text: "Revert data/api_keys.json to OS-level DPAPI / 0600 storage without a master password." }),
          ]),
          h("div", { style: "display:flex; gap:8px; align-items:center; flex-wrap:wrap;" }, [curIn, rmBtn]),
        ]),
      );
    }
  }

  function syncVaultVisibility() {
    const open = Boolean(state.keysVaultOpen) && !vaultLocked;
    vaultHead.classList.toggle("is-collapsed", !open && !vaultEnabled);
    vaultContent.classList.toggle("hidden", !open);
    toggleIconWrap.classList.toggle("open", open);
    toggleBtn.textContent = open ? "Hide" : "Show";
    toggleBtn.setAttribute("aria-expanded", open ? "true" : "false");
    titleToggle.setAttribute("aria-expanded", open ? "true" : "false");
  }

  function renderKeyRows() {
    keysBody.innerHTML = "";
    if (vaultLocked) return;
    const q = String(state.keysVaultQuery || "").trim().toLowerCase();
    clearSearchBtn.classList.toggle("hidden", !q);

    const groups = new Map();
    let matchedCount = 0;
    for (const k of state.keys) {
      if (q) {
        const hay = `${k.label || ""} ${k.env || ""} ${k.group || ""} ${k.note || ""}`.toLowerCase();
        if (!hay.includes(q)) continue;
      }
      matchedCount += 1;
      const g = k.group || "Other";
      if (!groups.has(g)) groups.set(g, []);
      groups.get(g).push(k);
    }

    countBadge.textContent = q ? `${matchedCount}/${totalKeys}` : `${configuredCount} configured`;

    if (!matchedCount) {
      keysBody.appendChild(
        h("div", { class: "keys-empty" }, [
          h("span", { class: "field-help", text: "No API keys match your search." }),
          h("button", {
            class: "btn btn-secondary btn-sm",
            type: "button",
            text: "Clear filter",
            onClick: () => {
              state.keysVaultQuery = "";
              searchInput.value = "";
              renderKeyRows();
              searchInput.focus();
            },
          }),
        ]),
      );
      return;
    }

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
              if (res.vault) state.keyVault = res.vault;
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
                  if (res.vault) state.keyVault = res.vault;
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
  }

  const onToggleVault = () => {
    if (vaultLocked) return;
    state.keysVaultOpen = !state.keysVaultOpen;
    syncVaultVisibility();
  };
  titleToggle.addEventListener("click", onToggleVault);
  toggleBtn.addEventListener("click", onToggleVault);
  searchInput.addEventListener("input", (e) => {
    if (vaultLocked) return;
    state.keysVaultQuery = e.target.value;
    if (state.keysVaultQuery.trim() && !state.keysVaultOpen) {
      state.keysVaultOpen = true;
      syncVaultVisibility();
    }
    renderKeyRows();
  });
  clearSearchBtn.addEventListener("click", () => {
    state.keysVaultQuery = "";
    searchInput.value = "";
    renderKeyRows();
    searchInput.focus();
  });

  renderKeyRows();
  vaultContent.appendChild(
    h("p", {
      class: "field-help",
      style: "margin:0 0 12px; line-height:1.5;",
      text: "Stored only on this computer in data/api_keys.json (gitignored, 0600 on Linux). Plaintext values are never returned to the browser and are redacted from logs.",
    }),
  );
  vaultContent.appendChild(keysBody);

  const vaultHead = h("div", { class: `panel-header keys-vault-head${!vaultOpen && !vaultEnabled ? " is-collapsed" : ""}` }, [
    titleToggle,
    h("div", { class: "keys-vault-actions" }, [
      vaultStateBadge,
      countBadge,
      h("div", { class: "key-search-wrap" }, [icon("search", 13), searchInput, clearSearchBtn]),
      toggleBtn,
    ]),
  ]);

  const keysPanel = h("div", { class: "panel keys-vault-panel", style: "grid-column: 1 / -1;" }, [
    vaultHead,
    vaultSecurityBox,
    vaultContent,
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
