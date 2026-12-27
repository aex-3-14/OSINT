import { icon } from "/icons.js";
import { renderCasesView } from "/cases_view.js";
import { renderWorkflowsView } from "/workflows_view.js";
import { renderMonitorView } from "/monitor_view.js";
import { renderGeoPhotoView } from "/geophoto_view.js";
import { renderTelegramView } from "/telegram_view.js";
import { openLawfulUseModal, updateFooterSecurity } from "/security_view.js";
import { formatTimeAgo, h, safeUrl } from "/ui_helpers.js";
import { applyLanguage, setLang, startAutoTranslator, syncLangButtons } from "/i18n.js";
import {
  FONT_SCALE_DEFAULT,
  FONT_SCALE_KEY,
  FONT_SCALE_MAX,
  FONT_SCALE_MIN,
  FONT_SCALE_STEP,
  clampFontScale,
  keylessBadge,
  makeToolIconTile,
  queueTerminalAppend,
  renderBasicResultsContent,
  renderSubHero,
  statusLabel,
  storageGet,
  storageSet,
} from "/app_helpers.js";
import { renderFindView } from "/find_view.js";
import { renderOverviewView, renderToolView } from "/tools_view.js";
import { renderDownloadsView } from "/downloads_view.js";
import { renderHistoryView } from "/history_view.js";
import { renderSettingsView } from "/settings_view.js";

const CSRF_TOKEN = document.querySelector('meta[name="csrf-token"]')?.content || "";

const state = {
  categories: [],
  tools: [],
  keys: [],
  keyVault: {
    enabled: false,
    locked: false,
    corrupted: false,
    auto_lock_minutes: 15,
    locked_at: "",
    last_unlocked_at: "",
    failed_attempts: 0,
    retry_after_s: 0,
    key_count: 0,
    protection: "file_0600",
  },
  vaultFormOpen: "",
  settings: { auto_install_on_startup: true, install_concurrency: 2 },
  security: {
    lawful_use: { accepted: false, accepted_at: "", version: "", accepted_current: false, current_version: "1.0" },
    allow_private_ranges: false,
    allowed_private_cidrs: [],
    allowed_private_entries: [],
    private_lab_note: "",
    private_lab_enabled_at: "",
    allowlist_enabled: false,
    allowlist: [],
    allowlist_entries: [],
    resolve_dns: true,
  },
  scopeTestQuery: "",
  scopeTestResult: null,
  keysVaultOpen: false,
  keysVaultQuery: "",
  service: { running: false, url: "", port: 0, logs: [] },
  system: { os: "", arch: "", python_version: "", git_available: false, go_available: false, perl_available: false, exiftool_system: false, data_dir: "" },
  runs: [],
  goals: [],
  goalsLoaded: false,
  goalsLoading: false,
  goalsError: "",
  goalsStatus: 0,
  searches: [],
  activeGoalId: "usernames",
  findTarget: "",
  findFile: null,
  findDisabledTools: {},
  activeSearchId: null,
  activeSearch: null,
  findResultFilter: "",
  findLogToolId: "",
  findSourceFilter: "",
  uiMode: storageGet("osint-ui-mode", "basic") === "advanced" ? "advanced" : "basic",
  fontScale: clampFontScale(storageGet(FONT_SCALE_KEY, String(FONT_SCALE_DEFAULT))),
  activeView: "overview",
  activeToolId: null,
  activeCategoryFilter: "all",
  overviewSearch: "",
  lastViewKey: "",
  activeRunId: null,
  activeRun: null,
  activeRunLogs: [],
  runFilter: "",
  installLogsByTool: {},
  selectedDownloadToolId: "sherlock",
  formDrafts: {},
  uploadedFiles: {},
  showSpiderFootIframe: false,
  paletteItems: [],
  paletteIndex: 0,
  bootError: "",
  cases: [],
  caseTags: [],
  activeCaseId: null,
  activeCase: null,
  reportTemplates: [],
  workflows: [],
  availableStepTools: [],
  workflowRuns: [],
  activeWorkflowRunId: null,
  activeWorkflowRun: null,
  schedules: [],
  notifications: [],
  unreadCount: 0,
  historyQuery: "",
  historyResults: null,
  findCaseId: "",
  toolCaseId: "",
  telegramStatus: { categories: [], providers: [], config: {}, ai_key_configured: false },
  telegramRuns: [],
  activeTelegramRunId: null,
  activeTelegramRun: null,
  geoCaps: null,
  geoJobs: [],
  activeGeoJob: null,
  activeGeoJobId: null,
  activeGeoItem: null,
  videoCaps: null,
  videoJobs: [],
  activeVideoJob: null,
  activeVideoJobId: null,
};

const els = {
  siteHeader: document.getElementById("siteHeader"),
  mobileMenuBtn: document.getElementById("mobileMenuBtn"),
  themeToggle: document.getElementById("themeToggle"),
  navDownloadBadge: document.getElementById("navDownloadBadge"),
  sseStatus: document.getElementById("sseStatus"),
  globalInstallPill: document.getElementById("globalInstallPill"),
  content: document.getElementById("content"),
  openPalette: document.getElementById("openPalette"),
  modeSwitch: document.getElementById("modeSwitch"),
  langSwitch: document.getElementById("langSwitch"),
  paletteBackdrop: document.getElementById("paletteBackdrop"),
  paletteInput: document.getElementById("paletteInput"),
  paletteList: document.getElementById("paletteList"),
  consentBackdrop: document.getElementById("consentBackdrop"),
  consentModal: document.getElementById("consentModal"),
  notifBtn: document.getElementById("notifBtn"),
  notifBadge: document.getElementById("notifBadge"),
  notifPopover: document.getElementById("notifPopover"),
  footerLawfulBtn: document.getElementById("footerLawfulBtn"),
  footerScopePill: document.getElementById("footerScopePill"),
  stripLawfulBtn: document.getElementById("stripLawfulBtn"),
  fontDecBtn: document.getElementById("fontDecBtn"),
  fontResetBtn: document.getElementById("fontResetBtn"),
  fontIncBtn: document.getElementById("fontIncBtn"),
  toastStack: document.getElementById("toastStack"),
};

function toast(message, kind = "info") {
  if (!els.toastStack) return;
  const cls = kind === "ok" ? "toast toast-ok" : kind === "err" ? "toast toast-err" : "toast";
  const node = h("div", { class: cls, text: String(message || "Done.") });
  els.toastStack.appendChild(node);
  setTimeout(() => {
    node.classList.add("is-leaving");
    setTimeout(() => node.remove(), 190);
  }, 3400);
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      ta.remove();
      return ok;
    } catch {
      return false;
    }
  }
}

async function api(path, options = {}) {
  const timeoutMs = options.timeoutMs || 30000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const headers = { ...(options.headers || {}) };
  const method = String(options.method || "GET").toUpperCase();
  if (method !== "GET" && method !== "HEAD" && method !== "OPTIONS") {
    headers["X-CSRF-Token"] = CSRF_TOKEN;
  }
  try {
    const { timeoutMs: _unused, ...fetchOpts } = options;
    const res = await fetch(path, { ...fetchOpts, method, headers, signal: controller.signal });
    const text = await res.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { error: text || `HTTP ${res.status}` };
    }
    if (!res.ok) {
      const err = new Error(data.error || `Request failed (HTTP ${res.status})`);
      err.status = res.status;
      err.data = data;
      if (res.status === 428 && data?.lawful_use_required) {
        openLawfulUseModal(securityCtx, { required: true });
      }
      throw err;
    }
    return data;
  } catch (err) {
    if (err.name === "AbortError") {
      const e = new Error("Request timed out. Verify local OSINT server is running.");
      e.status = 408;
      throw e;
    }
    if (!err.status && err instanceof TypeError) {
      const e = new Error("Cannot reach local OSINT server. Check if it is still running.");
      e.status = 0;
      throw e;
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

window.addEventListener("error", (ev) => {
  if (ev.message) toast(`UI error: ${ev.message}`, "err");
});
window.addEventListener("unhandledrejection", (ev) => {
  const msg = ev.reason?.message || String(ev.reason || "");
  if (msg && !msg.includes("AbortError")) toast(msg, "err");
});

function toolById(id) {
  return state.tools.find((t) => t.id === id) || null;
}

function catName(id) {
  return state.categories.find((c) => c.id === id)?.name || "";
}

function keyMeta(envName) {
  return state.keys.find((k) => k.env === envName) || null;
}

function updateGlobalIndicators() {
  const total = state.tools.length;
  const installed = state.tools.filter((t) => t.state?.status === "installed").length;
  const busy = state.tools.filter((t) => ["installing", "queued"].includes(t.state?.status)).length;
  const failed = state.tools.filter((t) => t.state?.status === "failed").length;
  const corePending = state.tools.filter((t) => t.core && t.state?.status !== "installed").length;
  const pending = busy || failed || corePending;

  if (els.navDownloadBadge) {
    els.navDownloadBadge.textContent = String(pending);
    els.navDownloadBadge.style.display = pending > 0 ? "inline-block" : "none";
  }

  if (els.globalInstallPill) {
    els.globalInstallPill.innerHTML = "";
    if (busy > 0) {
      els.globalInstallPill.append(h("span", { class: "dot dot-info" }), h("span", { text: `Installing ${busy} · ${installed}/${total}` }));
    } else if (failed > 0) {
      els.globalInstallPill.append(h("span", { class: "dot dot-err" }), h("span", { text: `${installed}/${total} ready · ${failed} failed` }));
    } else {
      els.globalInstallPill.append(h("span", { class: "dot dot-ok" }), h("span", { text: `${installed}/${total} ready` }));
    }
  }
}

function renderSidebar() {
  document.querySelectorAll(".nav-item[data-view]").forEach((btn) => {
    const isActive = state.activeView === btn.dataset.view || (state.activeView === "tool" && btn.dataset.view === "overview");
    btn.classList.toggle("active", isActive);
  });
  updateGlobalIndicators();
}

function navigate(view) {
  state.activeView = view;
  if (view !== "tool") state.activeToolId = null;
  els.siteHeader?.classList.remove("nav-open");
  window.scrollTo(0, 0);
  ensureLazyViewData(view);
  renderSidebar();
  renderMain();
}

let openToolSeq = 0;
async function openTool(toolId, runToLoad = null) {
  const tool = toolById(toolId);
  if (!tool) return;
  const seq = ++openToolSeq;
  state.activeView = "tool";
  state.activeToolId = toolId;
  els.siteHeader?.classList.remove("nav-open");
  window.scrollTo(0, 0);
  if (!state.installLogsByTool[toolId]) {
    try {
      const data = await api(`/api/tools/${toolId}/logs`);
      if (seq !== openToolSeq) return;
      state.installLogsByTool[toolId] = data.logs || [];
    } catch {
      if (seq !== openToolSeq) return;
      state.installLogsByTool[toolId] = [];
    }
  }
  if (runToLoad) {
    try {
      const data = await api(`/api/runs/${runToLoad}`);
      if (seq !== openToolSeq) return;
      state.activeRunId = runToLoad;
      state.activeRun = data;
      state.activeRunLogs = (data.logs || []).slice(-MAX_RUN_LOG_LINES);
    } catch (e) {
      if (seq !== openToolSeq) return;
      toast(e.message, "err");
    }
  } else if (state.activeRun?.tool_id !== toolId) {
    const latest = state.runs.find((r) => r.tool_id === toolId);
    if (latest) {
      state.activeRunId = latest.id;
      try {
        const data = await api(`/api/runs/${latest.id}`);
        if (seq !== openToolSeq) return;
        state.activeRun = data;
        state.activeRunLogs = (data.logs || []).slice(-MAX_RUN_LOG_LINES);
      } catch {
        if (seq !== openToolSeq) return;
        state.activeRun = latest;
        state.activeRunLogs = [];
      }
    } else {
      state.activeRunId = null;
      state.activeRun = null;
      state.activeRunLogs = [];
    }
  }
  if (seq !== openToolSeq) return;
  renderSidebar();
  renderMain();
}

const activeViewCleanups = [];
function registerCleanup(fn) {
  if (typeof fn === "function") activeViewCleanups.push(fn);
}
function runViewCleanups() {
  while (activeViewCleanups.length) {
    const fn = activeViewCleanups.pop();
    try { fn(); } catch {}
  }
}

function renderMain() {
  const viewKey = state.activeView === "tool" ? `tool:${state.activeToolId}` : `${state.activeView}:${state.activeCategoryFilter}`;
  const isNewView = viewKey !== state.lastViewKey;
  state.lastViewKey = viewKey;
  runViewCleanups();

  try {
    els.content.innerHTML = "";
    if (state.bootError && !state.tools.length) {
      els.content.appendChild(
        h("div", { class: "page-wrap" }, [
          h("div", { class: "panel empty-state view-enter" }, [
            h("span", { style: "color: var(--err-text);" }, [icon("alert", 28)]),
            h("div", { style: "font-weight:700; color: var(--text-dark);", text: "Could not load OSINT" }),
            h("div", { class: "field-help", text: state.bootError }),
            h("button", {
              class: "btn btn-primary btn-sm",
              type: "button",
              text: "Retry Connection",
              onClick: () => bootstrap(),
            }),
          ]),
        ]),
      );
      return;
    }

    const viewTitles = {
      find: "Find · OSINT",
      geophoto: "Geo-Photo · OSINT",
      telegram: "Telegram · OSINT",
      cases: "Cases · OSINT",
      workflows: "Chains · OSINT",
      monitor: "Monitor · OSINT",
      overview: "OSINT · Tools",
      downloads: "Downloads · OSINT",
      history: "History · OSINT",
      settings: "Settings · OSINT",
    };
    if (viewTitles[state.activeView]) document.title = viewTitles[state.activeView];

    if (state.activeView === "find") renderFindView(els.content, appCtx, isNewView);
    else if (state.activeView === "geophoto") renderGeoPhotoView(els.content, viewCtx, isNewView);
    else if (state.activeView === "telegram") renderTelegramView(els.content, viewCtx, isNewView);
    else if (state.activeView === "cases") renderCasesView(els.content, viewCtx, isNewView);
    else if (state.activeView === "workflows") renderWorkflowsView(els.content, viewCtx, isNewView);
    else if (state.activeView === "monitor") renderMonitorView(els.content, viewCtx, isNewView);
    else if (state.activeView === "overview") renderOverviewView(els.content, appCtx, isNewView);
    else if (state.activeView === "downloads") renderDownloadsView(els.content, appCtx, isNewView);
    else if (state.activeView === "history") renderHistoryView(els.content, appCtx, isNewView);
    else if (state.activeView === "settings") renderSettingsView(els.content, appCtx, isNewView);
    else if (state.activeView === "tool") renderToolView(els.content, appCtx, isNewView);
  } catch (err) {
    els.content.innerHTML = "";
    els.content.appendChild(
      h("div", { class: "page-wrap" }, [
        h("div", { class: "panel empty-state" }, [
          h("div", { style: "font-weight:700; color: var(--err-text);", text: "View rendering error" }),
          h("div", { class: "field-help", text: err?.message || String(err) }),
          h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Return to Tools", onClick: () => navigate("overview") }),
        ]),
      ]),
    );
  }
}

let modalLocked = false;
let basicRefreshTimer = null;

function syncModeButtons() {
  document.documentElement.setAttribute("data-mode", state.uiMode);
  document.querySelectorAll("[data-mode]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.mode === state.uiMode);
    btn.setAttribute("aria-pressed", btn.dataset.mode === state.uiMode ? "true" : "false");
  });
}

function applyFontScale(pct) {
  const next = clampFontScale(pct);
  document.documentElement.style.setProperty("--font-scale", String(next / 100));
  document.documentElement.setAttribute("data-font-scale", String(next));
  if (els.fontResetBtn) {
    els.fontResetBtn.textContent = `${next}%`;
    els.fontResetBtn.disabled = next === FONT_SCALE_DEFAULT;
  }
  if (els.fontDecBtn) els.fontDecBtn.disabled = next <= FONT_SCALE_MIN;
  if (els.fontIncBtn) els.fontIncBtn.disabled = next >= FONT_SCALE_MAX;
  document.querySelectorAll("[data-font-preset]").forEach((btn) => {
    const active = Number(btn.dataset.fontPreset) === next;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-pressed", active ? "true" : "false");
  });
  document.querySelectorAll("[data-font-slider]").forEach((input) => {
    if (String(input.value) !== String(next)) input.value = String(next);
  });
  document.querySelectorAll("[data-font-readout]").forEach((el) => {
    el.textContent = `${next}%`;
  });
}

function setFontScale(pct) {
  const next = clampFontScale(pct);
  state.fontScale = next;
  storageSet(FONT_SCALE_KEY, String(next));
  applyFontScale(next);
}

function setUiMode(mode) {
  const next = mode === "advanced" ? "advanced" : "basic";
  if (state.uiMode === next) return;
  state.uiMode = next;
  storageSet("osint-ui-mode", next);
  if (next === "basic") state.findLogToolId = "";
  else state.findSourceFilter = "";
  if (basicRefreshTimer) {
    clearTimeout(basicRefreshTimer);
    basicRefreshTimer = null;
  }
  syncModeButtons();
  toast(next === "basic" ? "Basic mode: filtered results, no terminal." : "Advanced mode: raw terminal output.", "info");
  renderMain();
}

function scheduleBasicRefresh(runId) {
  if (basicRefreshTimer) return;
  basicRefreshTimer = setTimeout(() => {
    basicRefreshTimer = null;
    if (state.uiMode !== "basic" || state.activeView !== "tool" || state.activeRunId !== runId) return;
    const tool = toolById(state.activeToolId);
    const bodyHost = document.getElementById("basicResultsBody");
    const titleEl = document.getElementById("basicSummaryHeadline");
    const subEl = document.getElementById("basicSummarySub");
    if (!tool || !bodyHost) return;
    const parsed = renderBasicResultsContent(bodyHost, tool, state.activeRunLogs, state.activeRun, state.runFilter);
    if (titleEl) titleEl.textContent = parsed.summary;
    if (subEl) subEl.textContent = parsed.rawCount ? `${parsed.hiddenCount} noise/duplicate line${parsed.hiddenCount === 1 ? "" : "s"} filtered out` : "Noise and raw logs are automatically filtered out";
  }, 120);
}

/* ===== BYOK Consent & Maintenance Modals ===== */
function closeConsentModal() {
  if (modalLocked) return;
  els.consentBackdrop?.classList.add("hidden");
  if (els.consentModal) {
    els.consentModal.innerHTML = "";
    els.consentModal.className = "modal";
  }
}

function openConsentModal(tool, isUpdate = false) {
  if (modalLocked || !els.consentBackdrop || !els.consentModal) return;
  const repoHref = safeUrl(tool.repo_url);
  const keyRows = (tool.byok_keys || []).map((envName) => {
    const meta = keyMeta(envName);
    const ok = Boolean(meta?.configured);
    return h("div", { class: "modal-key-line" }, [
      h("span", { text: envName }),
      h("span", { class: ok ? "badge badge-ok" : "badge badge-warn", text: ok ? `Ready ${meta.hint}` : "Not configured" }),
    ]);
  });

  els.consentModal.innerHTML = "";
  els.consentModal.setAttribute("aria-label", `Download ${tool.name}`);
  const consentNodes = [
    h("div", { class: "modal-head" }, [
      makeToolIconTile(tool.id, tool.category, "lg"),
      h("div", {}, [
        h("h3", { text: `Download ${tool.name}?` }),
        h("p", { text: "This tool supports Bring-Your-Own-Key (BYOK) API keys and requires your confirmation before downloading." }),
      ]),
      h("button", { class: "modal-close", type: "button", title: "Close", onClick: closeConsentModal }, [icon("x", 16)]),
    ]),
    h("div", { class: "meta-row", style: "margin-bottom:10px;" }, [
      h("span", { class: "badge badge-neutral", text: tool.license }),
      keylessBadge(tool),
      repoHref
        ? h("a", { class: "badge badge-neutral", href: repoHref, target: "_blank", rel: "noopener noreferrer" }, [
            tool.install_source,
            icon("external", 10),
          ])
        : h("span", { class: "badge badge-neutral", text: tool.install_source }),
    ]),
    h("p", { class: "field-help", style: "margin:0; line-height:1.55;", text: tool.keyless_note }),
    keyRows.length
      ? h("div", { class: "modal-keys-box" }, [
          h("div", { class: "key-group-title", style: "margin-top:0;", text: "Supported API Keys (Stored locally only)" }),
          ...keyRows,
        ])
      : null,
    h("p", {
      class: "field-help",
      style: "margin:0; line-height:1.5;",
      text: "Keys are saved in data/api_keys.json (0600 on Linux) and passed only as environment variables when running this tool.",
    }),
    h("div", { class: "modal-actions" }, [
      h("button", { class: "btn btn-ghost btn-sm", type: "button", text: "Cancel", onClick: closeConsentModal }),
      h("button", {
        class: "btn btn-secondary btn-sm",
        type: "button",
        text: "Configure Keys",
        onClick: () => {
          closeConsentModal();
          navigate("settings");
        },
      }),
      h("button", {
        class: "btn btn-primary btn-sm",
        type: "button",
        text: isUpdate ? "Confirm & Reinstall" : "Confirm & Download",
        onClick: async () => {
          closeConsentModal();
          await performInstall(tool.id, isUpdate, true);
        },
      }),
    ]),
  ];
  for (const ch of consentNodes) {
    if (ch) els.consentModal.appendChild(ch);
  }
  els.consentBackdrop.classList.remove("hidden");
}

function openClearModal() {
  if (modalLocked || !els.consentBackdrop || !els.consentModal) return;
  els.consentModal.setAttribute("aria-label", "Clear transient data?");
  els.consentModal.innerHTML = "";
  els.consentModal.append(
    h("div", { class: "modal-head" }, [
      h("span", { class: "tool-icon-tile lg cat-domain_web" }, [icon("alert", 20)]),
      h("div", {}, [
        h("h3", { text: "Clear transient data?" }),
        h("p", { text: "Clears history, unified searches, install logs, uploads, and temp files." }),
      ]),
      h("button", { class: "modal-close", type: "button", title: "Close", onClick: closeConsentModal }, [icon("x", 16)]),
    ]),
    h("div", { class: "modal-keys-box" }, [
      h("div", { class: "modal-key-line" }, [h("span", { text: "Run history & outputs" }), h("span", { class: "badge badge-warn", text: "Will clear" })]),
      h("div", { class: "modal-key-line" }, [h("span", { text: "Search & workflow run history" }), h("span", { class: "badge badge-warn", text: "Will clear" })]),
      h("div", { class: "modal-key-line" }, [h("span", { text: "Geo-Photo jobs" }), h("span", { class: "badge badge-warn", text: "Will clear" })]),
      h("div", { class: "modal-key-line" }, [h("span", { text: "Video jobs" }), h("span", { class: "badge badge-warn", text: "Will clear" })]),
      h("div", { class: "modal-key-line" }, [h("span", { text: "Telegram search runs" }), h("span", { class: "badge badge-warn", text: "Will clear" })]),
      h("div", { class: "modal-key-line" }, [h("span", { text: "Uploaded & temp files" }), h("span", { class: "badge badge-warn", text: "Will clear" })]),
      h("div", { class: "modal-key-line" }, [h("span", { text: "Installed tools & API keys" }), h("span", { class: "badge badge-ok", text: "Kept safe" })]),
    ]),
    h("div", { class: "modal-actions" }, [
      h("button", { class: "btn btn-ghost btn-sm", type: "button", text: "Cancel", onClick: closeConsentModal }),
      h("button", {
        class: "btn btn-primary btn-sm",
        type: "button",
        text: "Confirm Clear",
        onClick: async () => {
          closeConsentModal();
          try {
            const res = await api("/api/data/clear", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ scope: "all" }),
            });
            state.runs = [];
            state.searches = [];
            state.workflowRuns = [];
            state.activeWorkflowRun = null;
            state.activeWorkflowRunId = null;
            state.geoJobs = [];
            state.activeGeoJob = null;
            state.activeGeoJobId = null;
            state.activeGeoItem = null;
            state.geoSingleFile = null;
            state.geoBatchUploads = [];
            state.videoJobs = [];
            state.activeVideoJob = null;
            state.activeVideoJobId = null;
            state.telegramRuns = [];
            state.activeTelegramRun = null;
            state.activeTelegramRunId = null;
            state.activeRun = null;
            state.activeRunId = null;
            state.activeRunLogs = [];
            state.activeSearch = null;
            state.activeSearchId = null;
            state.installLogsByTool = {};
            state.uploadedFiles = {};
            state.findFile = null;
            toast(`Cleared (${res.runs_cleared || 0} runs, ${res.searches_cleared || 0} searches, ${res.geophoto_jobs_cleared || 0} geo, ${res.video_jobs_cleared || 0} video).`, "ok");
            renderMain();
          } catch (e) {
            toast(e.message, "err");
          }
        },
      }),
    ]),
  );
  els.consentBackdrop.classList.remove("hidden");
}

function openResetModal() {
  if (modalLocked || !els.consentBackdrop || !els.consentModal) return;
  const removeToolsCb = h("input", { type: "checkbox", checked: false });
  const cancelBtn = h("button", { class: "btn btn-ghost btn-sm", type: "button", text: "Cancel", onClick: closeConsentModal });
  const closeBtn = h("button", { class: "modal-close", type: "button", title: "Close", onClick: closeConsentModal }, [icon("x", 16)]);
  const confirmBtn = h("button", {
    class: "btn btn-danger btn-sm",
    type: "button",
    text: "Confirm Reset",
    onClick: async () => {
      const removeTools = Boolean(removeToolsCb.checked);
      modalLocked = true;
      cancelBtn.disabled = true;
      closeBtn.disabled = true;
      removeToolsCb.disabled = true;
      confirmBtn.disabled = true;
      confirmBtn.textContent = "Resetting…";
      try {
        const res = await api("/api/data/reset", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ confirm_reset: true, remove_tools: removeTools }),
        });
        try {
          localStorage.removeItem("osint-theme");
          localStorage.removeItem("osint-ui-mode");
          localStorage.removeItem("osint-lang");
          localStorage.removeItem(FONT_SCALE_KEY);
        } catch {}
        modalLocked = false;
        closeConsentModal();
        toast(
          removeTools
            ? `Factory reset complete (${res.tools_removed || 0} tools removed). Reloading…`
            : "Factory reset complete. Reloading…",
          "ok",
        );
        setTimeout(() => window.location.reload(), 600);
      } catch (e) {
        modalLocked = false;
        cancelBtn.disabled = false;
        closeBtn.disabled = false;
        removeToolsCb.disabled = false;
        confirmBtn.disabled = false;
        confirmBtn.textContent = "Confirm Reset";
        toast(e.message, "err");
      }
    },
  });

  els.consentModal.setAttribute("aria-label", "Reset OSINT to defaults?");
  els.consentModal.innerHTML = "";
  els.consentModal.append(
    h("div", { class: "modal-head" }, [
      h("span", { class: "tool-icon-tile lg cat-metadata" }, [icon("alert", 20)]),
      h("div", {}, [
        h("h3", { text: "Reset OSINT to defaults?" }),
        h("p", { text: "Clears all history, uploads, logs, saved BYOK API keys, and resets settings to defaults. Page reloads automatically." }),
      ]),
      closeBtn,
    ]),
    h("div", { class: "modal-keys-box" }, [
      h("div", { class: "modal-key-line" }, [h("span", { text: "All history, searches, uploads & logs" }), h("span", { class: "badge badge-err", text: "Deleted" })]),
      h("div", { class: "modal-key-line" }, [h("span", { text: "Cases, notes, monitors & notifications" }), h("span", { class: "badge badge-err", text: "Deleted" })]),
      h("div", { class: "modal-key-line" }, [h("span", { text: "Custom workflows & report templates" }), h("span", { class: "badge badge-err", text: "Deleted" })]),
      h("div", { class: "modal-key-line" }, [h("span", { text: "Saved BYOK API keys" }), h("span", { class: "badge badge-err", text: "Wiped" })]),
      h("div", { class: "modal-key-line" }, [h("span", { text: "Security policy & Lawful Use" }), h("span", { class: "badge badge-warn", text: "Defaults" })]),
      h("div", { class: "modal-key-line" }, [h("span", { text: "Settings, language, theme & mode" }), h("span", { class: "badge badge-warn", text: "Defaults" })]),
    ]),
    h("label", { class: "switch-row", style: "margin-top:10px;" }, [
      h("span", { text: "Also remove all downloaded tools (data/tools/)" }),
      removeToolsCb,
    ]),
    h("div", { class: "modal-actions" }, [cancelBtn, confirmBtn]),
  );
  els.consentBackdrop.classList.remove("hidden");
}

/* ===== Install / Run Actions ===== */
async function performInstall(toolId, isUpdate = false, confirmByok = false) {
  try {
    state.selectedDownloadToolId = toolId;
    const endpoint = isUpdate ? `/api/tools/${toolId}/update` : `/api/tools/${toolId}/install`;
    await api(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ confirm_byok: Boolean(confirmByok) }),
    });
    toast(`Queued ${isUpdate ? "reinstall for " : ""}${toolById(toolId)?.name || toolId}.`, "ok");
  } catch (e) {
    if (e.status === 428 && e.data?.consent_required) {
      const tool = toolById(toolId);
      if (tool) return openConsentModal(tool, isUpdate);
    }
    toast(e.message, "err");
  }
}

async function installTool(toolId) {
  const tool = toolById(toolId);
  if (!tool) return;
  if (tool.ask_before_download) return openConsentModal(tool, false);
  await performInstall(toolId, false, false);
}

async function updateTool(toolId) {
  const tool = toolById(toolId);
  if (!tool) return;
  if (tool.ask_before_download) return openConsentModal(tool, true);
  await performInstall(toolId, true, false);
}

async function uninstallTool(toolId) {
  const tool = toolById(toolId);
  if (!confirm(`Remove ${tool?.name || toolId}? Files in data/tools/${toolId} will be deleted.`)) return;
  try {
    await api(`/api/tools/${toolId}/uninstall`, { method: "POST" });
    toast(`Removed ${tool?.name || toolId}.`, "ok");
  } catch (e) {
    toast(e.message, "err");
  }
}

async function checkUpdates(btnEl) {
  try {
    if (btnEl) {
      btnEl.disabled = true;
      btnEl.textContent = "Checking…";
    }
    await api("/api/updates/check", { method: "POST", timeoutMs: 60000 });
    await loadCatalog();
    renderMain();
    toast("Versions updated.", "ok");
  } catch (e) {
    toast(e.message, "err");
  } finally {
    if (btnEl) {
      btnEl.disabled = false;
      btnEl.textContent = "Check Updates";
    }
  }
}

async function verifyInstalledTools(btnEl) {
  try {
    if (btnEl) {
      btnEl.disabled = true;
      btnEl.textContent = "Verifying…";
    }
    const res = await api("/api/tools/verify", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}", timeoutMs: 60000 });
    await loadCatalog();
    renderMain();
    const failCount = Object.keys(res.failed || {}).length;
    if (failCount === 0) {
      toast(`Verified ${res.checked || 0} tools — all OK.`, "ok");
    } else {
      toast(`Verified ${res.checked || 0} tools — ${failCount} issue(s) found.`, "err");
    }
  } catch (e) {
    toast(e.message, "err");
  } finally {
    if (btnEl) {
      btnEl.disabled = false;
      btnEl.textContent = "Verify Files";
    }
  }
}

async function uploadFileForTool(toolId, fieldName, file) {
  try {
    const res = await api("/api/upload", {
      method: "POST",
      timeoutMs: 120000,
      headers: { "X-Filename": encodeURIComponent(file.name), "Content-Type": "application/octet-stream" },
      body: file,
    });
    state.uploadedFiles[toolId] = res;
    const tool = toolById(toolId);
    if (tool) {
      if (!state.formDrafts[tool.id]) {
        const draft = {};
        for (const f of tool.fields) draft[f.name] = f.default ?? (f.kind === "checkbox" ? false : "");
        state.formDrafts[tool.id] = draft;
      }
      state.formDrafts[tool.id][fieldName] = res.file_id;
    }
    toast(`Selected ${res.name}.`, "ok");
    renderToolView(els.content, appCtx);
  } catch (e) {
    toast(e.message, "err");
  }
}

async function runTool(toolId, params) {
  try {
    const data = await api(`/api/tools/${toolId}/run`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ params, case_id: state.toolCaseId || "" }),
    });
    state.activeRunId = data.run.id;
    state.activeRun = data.run;
    state.activeRunLogs = [];
    state.runs = [data.run, ...state.runs.filter((r) => r.id !== data.run.id)];
    renderToolView(els.content, appCtx);
  } catch (e) {
    toast(e.message, "err");
  }
}

async function stopRun(runId) {
  try {
    await api(`/api/runs/${runId}/stop`, { method: "POST" });
    toast("Stopping…", "info");
  } catch (e) {
    toast(e.message, "err");
  }
}

/* ===== Command Palette ===== */
function openPalette() {
  if (modalLocked || (els.consentBackdrop && !els.consentBackdrop.classList.contains("hidden"))) return;
  els.notifPopover?.classList.add("hidden");
  els.paletteBackdrop.classList.remove("hidden");
  els.paletteInput.value = "";
  state.paletteIndex = 0;
  renderPalette();
  els.paletteInput.focus();
}

function closePalette() {
  els.paletteBackdrop.classList.add("hidden");
}

function renderPalette() {
  const q = els.paletteInput.value.trim().toLowerCase();
  const base = [
    { label: "Find (All Tools)", iconNode: icon("search", 14), meta: "Deduplicated search", action: () => navigate("find") },
    { label: "Geo-Photo Studio", iconNode: icon("map", 14), meta: "Map, Sun, OCR, Batch", action: () => navigate("geophoto") },
    { label: "Telegram OSINT", iconNode: icon("telegram", 14), meta: "tgscan, Telegago, TGStat, Telemetry, tgden, ChatCrawler", action: () => navigate("telegram") },
    { label: "Cases & Graph", iconNode: icon("cases", 14), meta: "Investigations", action: () => navigate("cases") },
    { label: "Chains & Workflows", iconNode: icon("workflow", 14), meta: "Auto-pipelines", action: () => navigate("workflows") },
    { label: "Monitor & Cron", iconNode: icon("monitor", 14), meta: "Diff & alerts", action: () => navigate("monitor") },
    { label: "Tools", iconNode: icon("overview", 14), meta: "Page", action: () => navigate("overview") },
    { label: "Downloads", iconNode: icon("downloads", 14), meta: "Page", action: () => navigate("downloads") },
    { label: "History", iconNode: icon("history", 14), meta: "Page", action: () => navigate("history") },
    { label: "Settings & API Keys", iconNode: icon("settings", 14), meta: "Page", action: () => navigate("settings") },
    { label: "Lawful Use & Ethics", iconNode: icon("shield", 14), meta: "Policy", action: () => openLawfulUseModal(securityCtx, { required: !state.security?.lawful_use?.accepted_current }) },
    { label: "Target Scope & Private IPs", iconNode: icon("lock", 14), meta: "Allowlist / Lab", action: () => { navigate("settings"); setTimeout(() => document.getElementById("securityPanel")?.scrollIntoView({ behavior: "smooth" }), 60); } },
    ...state.tools.map((t) => ({
      label: t.name,
      iconNode: makeToolIconTile(t.id, t.category, "sm"),
      meta: t.ask_before_download && t.state?.status !== "installed" ? "BYOK · Ask first" : statusLabel(t.state?.status),
      search: `${t.name} ${t.tagline} ${catName(t.category)}`.toLowerCase(),
      action: () => openTool(t.id),
    })),
  ];
  state.paletteItems = q ? base.filter((it) => (it.search || it.label.toLowerCase()).includes(q)) : base;
  state.paletteIndex = Math.min(state.paletteIndex, Math.max(0, state.paletteItems.length - 1));
  els.paletteList.innerHTML = "";
  state.paletteItems.forEach((it, idx) => {
    const left = h("div", { class: "palette-item-left" }, [
      h("span", { style: "display:grid; place-items:center;" }, [it.iconNode]),
      h("span", { text: it.label }),
    ]);
    els.paletteList.appendChild(
      h(
        "button",
        {
          class: `palette-item${idx === state.paletteIndex ? " active" : ""}`,
          type: "button",
          onClick: () => {
            closePalette();
            it.action();
          },
        },
        [left, h("span", { class: "field-help", text: it.meta })],
      ),
    );
  });
}

/* ===== Data Loading & SSE ===== */
async function loadCatalog() {
  const data = await api("/api/catalog");
  state.categories = data.categories || [];
  state.tools = data.tools || [];
  state.settings = data.settings || state.settings;
  if (data.security) {
    state.security = data.security;
    updateFooterSecurity(state.security);
  }
  state.service = data.service || state.service;
  state.system = data.system || state.system;
  state.keys = data.keys || [];
  if (data.vault) state.keyVault = data.vault;
  renderSidebar();
}

async function loadSearchMeta() {
  state.goalsLoading = true;
  try {
    const [g, s] = await Promise.all([api("/api/search/goals"), api("/api/search")]);
    state.goals = g.goals || [];
    state.searches = s.searches || [];
    state.goalsError = "";
    state.goalsStatus = 0;
  } catch (err) {
    state.goals = [];
    state.goalsError = err.message || "Failed to load search goals.";
    state.goalsStatus = err.status || 0;
  } finally {
    state.goalsLoaded = true;
    state.goalsLoading = false;
  }
}

async function loadRuns() {
  const data = await api("/api/runs");
  state.runs = data.runs || [];
}

async function refreshCases() {
  const qs = new URLSearchParams();
  if (state.caseSearch) qs.set("q", state.caseSearch);
  if (state.caseTagFilter) qs.set("tag", state.caseTagFilter);
  if (state.caseStatusFilter && state.caseStatusFilter !== "all") qs.set("status", state.caseStatusFilter);
  const data = await api(`/api/cases?${qs.toString()}`).catch(() => ({ cases: [], tags: [] }));
  state.cases = data.cases || [];
  state.caseTags = data.tags || [];
}

async function refreshWorkflows() {
  const [wf, wr] = await Promise.all([
    api("/api/workflows").catch(() => ({ workflows: [], available_tools: [] })),
    api("/api/workflow-runs").catch(() => ({ runs: [] })),
  ]);
  state.workflows = wf.workflows || [];
  state.availableStepTools = wf.available_tools || [];
  state.workflowRuns = wr.runs || [];
}

async function refreshMonitor() {
  const [sc, nt] = await Promise.all([
    api("/api/schedules").catch(() => ({ schedules: [] })),
    api("/api/notifications").catch(() => ({ notifications: [], unread: 0 })),
  ]);
  state.schedules = sc.schedules || [];
  state.notifications = nt.notifications || [];
  state.unreadCount = nt.unread || 0;
  updateNotifBadge();
}

function updateNotifBadge() {
  if (!els.notifBadge) return;
  if (state.unreadCount > 0) {
    els.notifBadge.textContent = String(state.unreadCount > 99 ? "99+" : state.unreadCount);
    els.notifBadge.classList.remove("hidden");
  } else {
    els.notifBadge.classList.add("hidden");
  }
}

function toggleNotifPopover() {
  if (!els.notifPopover) return;
  const willOpen = els.notifPopover.classList.contains("hidden");
  if (!willOpen) {
    els.notifPopover.classList.add("hidden");
    return;
  }
  els.notifPopover.innerHTML = "";
  els.notifPopover.append(
    h("div", { class: "notif-pop-head" }, [
      h("strong", { style: "color:var(--text-dark);", text: `Notifications (${state.notifications.length})` }),
      h("div", { style: "display:flex; gap:5px;" }, [
        h("button", { class: "btn btn-ghost btn-sm", type: "button", text: "Mark Read", onClick: async () => {
          try {
            await api("/api/notifications/read", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ all: true }) });
            await refreshMonitor();
            els.notifPopover.classList.add("hidden");
            if (state.activeView === "monitor") renderMain();
          } catch (err) {
            toast(err.message, "err");
          }
        } }),
        h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Monitor", onClick: () => {
          els.notifPopover.classList.add("hidden");
          navigate("monitor");
        } }),
      ]),
    ]),
    h("div", { class: "notif-pop-body" }, state.notifications.length
      ? state.notifications.slice(0, 15).map((n) => h("div", { class: `notif-item${n.read ? "" : " unread"} kind-${n.kind || "info"}` }, [
          h("div", { style: "display:flex; justify-content:space-between; gap:6px;" }, [
            h("strong", { style: "font-size:calc(12.5px * var(--font-scale)); color:var(--text-dark);", text: n.title }),
            h("span", { class: "field-help mono", text: formatTimeAgo(n.created_at) }),
          ]),
          h("div", { class: "field-help", text: n.message }),
        ]))
      : [h("div", { class: "field-help", style: "padding:14px; text-align:center;", text: "No alerts yet." })],
    ),
  );
  els.notifPopover.classList.remove("hidden");
}

function openCustomModal(children, ariaLabel = "Dialog", options = {}) {
  if (!els.consentBackdrop || !els.consentModal) return;
  if (modalLocked && !options.locked && !options.force) return null;
  els.notifPopover?.classList.add("hidden");
  els.paletteBackdrop?.classList.add("hidden");
  els.consentModal.innerHTML = "";
  els.consentModal.className = options.className || "modal";
  els.consentModal.setAttribute("aria-label", ariaLabel);
  modalLocked = Boolean(options.locked);
  for (const ch of children) {
    if (ch) els.consentModal.appendChild(ch);
  }
  els.consentBackdrop.classList.remove("hidden");
  return els.consentModal;
}

const securityCtx = {
  api,
  toast,
  navigate,
  renderMain,
  openCustomModal,
  closeModal: closeConsentModal,
  setModalLocked: (val) => { modalLocked = Boolean(val); },
  getActiveView: () => state.activeView,
  getSecurity: () => state.security,
  setSecurity: (sec) => {
    state.security = sec;
    updateFooterSecurity(sec);
  },
  getScopeTestQuery: () => state.scopeTestQuery,
  setScopeTestQuery: (q) => { state.scopeTestQuery = q; },
  getScopeTestResult: () => state.scopeTestResult,
  setScopeTestResult: (r) => { state.scopeTestResult = r; },
};

async function refreshGeoPhoto() {
  const [cap, jb] = await Promise.all([
    api("/api/geophoto/status").catch(() => null),
    api("/api/geophoto/jobs").catch(() => ({ jobs: [] })),
  ]);
  if (cap) state.geoCaps = cap;
  state.geoJobs = jb.jobs || [];
}

async function refreshVideo() {
  const [vc, vj] = await Promise.all([
    api("/api/video/status").catch(() => null),
    api("/api/video/jobs").catch(() => ({ jobs: [] })),
  ]);
  if (vc) state.videoCaps = vc;
  state.videoJobs = vj.jobs || [];
}

async function refreshTelegram() {
  const [st, rn] = await Promise.all([
    api("/api/telegram/status").catch(() => null),
    api("/api/telegram/runs").catch(() => ({ runs: [] })),
  ]);
  if (st) state.telegramStatus = st;
  state.telegramRuns = rn.runs || [];
}

const viewCtx = {
  state,
  api,
  toast,
  navigate,
  openTool,
  renderSubHero,
  renderMain,
  refreshCases,
  refreshWorkflows,
  refreshMonitor,
  refreshGeoPhoto,
  refreshVideo,
  refreshTelegram,
  registerCleanup,
  openCustomModal,
  closeModal: closeConsentModal,
  pivotToFind: ({ goal, target, caseId = "" }) => {
    state.activeGoalId = goal || "usernames";
    state.findTarget = String(target || "").trim();
    state.findCaseId = String(caseId || "");
    state.activeSearch = null;
    state.activeSearchId = null;
    navigate("find");
  },
};

const appCtx = {
  ...viewCtx,
  els,
  copyText,
  toolById,
  catName,
  keyMeta,
  installTool,
  updateTool,
  uninstallTool,
  checkUpdates,
  verifyInstalledTools,
  uploadFileForTool,
  runTool,
  stopRun,
  loadCatalog,
  loadSearchMeta,
  loadRuns,
  openClearModal,
  openResetModal,
  securityCtx,
  setUiMode,
  setFontScale,
  scheduleBasicRefresh,
};

const lazyLoaded = { workflows: false, geophoto: false, video: false, telegram: false };
let lazyTimer = null;

function ensureLazyViewData(view) {
  if (view === "workflows" && !lazyLoaded.workflows) {
    lazyLoaded.workflows = true;
    refreshWorkflows().then(() => rerenderIfActive(["workflows"])).catch(() => {});
  } else if (view === "geophoto" || view === "settings" || view === "downloads") {
    if (!lazyLoaded.geophoto) {
      lazyLoaded.geophoto = true;
      refreshGeoPhoto().then(() => rerenderIfActive(["geophoto", "settings", "downloads"])).catch(() => {});
    }
    if (view === "geophoto" && !lazyLoaded.video) {
      lazyLoaded.video = true;
      refreshVideo().then(() => rerenderIfActive(["geophoto"])).catch(() => {});
    }
  } else if (view === "telegram" && !lazyLoaded.telegram) {
    lazyLoaded.telegram = true;
    refreshTelegram().then(() => rerenderIfActive(["telegram"])).catch(() => {});
  }
}

let renderMainTimer = null;
let searchMetaTimer = null;

function scheduleRenderMain(delayMs = 50) {
  if (renderMainTimer) return;
  renderMainTimer = setTimeout(() => {
    renderMainTimer = null;
    if (!isFormFieldFocused()) renderMain();
  }, delayMs);
}

function scheduleSearchMetaRefresh() {
  if (searchMetaTimer) return;
  searchMetaTimer = setTimeout(() => {
    searchMetaTimer = null;
    loadSearchMeta().catch(() => {});
  }, 250);
}

const MAX_RUN_LOG_LINES = 5000;
const MAX_WF_STEP_LOG_LINES = 2000;
const MAX_NOTIFICATIONS = 200;
let sseInstance = null;
let sseReconnectTimer = null;
let sseRetryDelayMs = 2000;

function closeSSE() {
  if (sseReconnectTimer) {
    clearTimeout(sseReconnectTimer);
    sseReconnectTimer = null;
  }
  if (sseInstance) {
    try { sseInstance.close(); } catch {}
    sseInstance = null;
  }
}

function connectSSE() {
  closeSSE();
  const es = new EventSource("/api/events");
  sseInstance = es;
  es.onopen = () => {
    sseRetryDelayMs = 2000;
    if (els.sseStatus) {
      els.sseStatus.innerHTML = "";
      els.sseStatus.append(h("span", { class: "dot dot-ok" }), h("span", { text: "Connected" }));
    }
  };
  es.onerror = () => {
    if (sseInstance !== es) return;
    if (els.sseStatus) {
      els.sseStatus.innerHTML = "";
      els.sseStatus.append(h("span", { class: "dot dot-warn" }), h("span", { text: "Reconnecting…" }));
    }
    if (es.readyState === EventSource.CLOSED && !sseReconnectTimer) {
      const delay = sseRetryDelayMs;
      sseRetryDelayMs = Math.min(15000, sseRetryDelayMs * 2);
      sseReconnectTimer = setTimeout(() => {
        sseReconnectTimer = null;
        if (sseInstance === es) connectSSE();
      }, delay);
    }
  };
  es.onmessage = (ev) => {
    let msg;
    try {
      msg = JSON.parse(ev.data);
    } catch {
      return;
    }
    if (msg.type === "hello" && msg.statuses) {
      for (const tool of state.tools) {
        if (msg.statuses[tool.id]) tool.state = msg.statuses[tool.id];
      }
      renderSidebar();
      if (state.activeView === "overview" || state.activeView === "downloads") renderMain();
    } else if (msg.type === "install_state") {
      const tool = toolById(msg.tool_id);
      if (tool) tool.state = msg.state;
      const stName = msg.state?.status || "";
      if (stName === "installed" || stName === "failed" || stName === "not_installed") {
        scheduleSearchMetaRefresh();
      }
      renderSidebar();
      if (
        state.activeView === "overview" ||
        state.activeView === "downloads" ||
        state.activeView === "find" ||
        (state.activeView === "tool" && state.activeToolId === msg.tool_id)
      ) {
        scheduleRenderMain(60);
      }
    } else if (msg.type === "search_state") {
      const s = msg.search;
      const idx = state.searches.findIndex((x) => x.id === s.id);
      if (idx >= 0) state.searches[idx] = s;
      else state.searches.unshift(s);
      if (state.activeSearchId === s.id) {
        state.activeSearch = s;
        if (state.activeView === "find") scheduleRenderMain(80);
      }
    } else if (msg.type === "install_log") {
      const buf = (state.installLogsByTool[msg.tool_id] ||= []);
      buf.push(msg.line);
      if (buf.length > 500) buf.splice(0, buf.length - 500);
      if (state.uiMode === "advanced") {
        if (state.activeView === "downloads" && state.selectedDownloadToolId === msg.tool_id) {
          queueTerminalAppend("downloadLogPre", msg.line, "", 500);
        } else if (state.activeView === "tool" && state.activeToolId === msg.tool_id && toolById(msg.tool_id)?.state?.status !== "installed") {
          queueTerminalAppend("toolInstallLogPre", msg.line, "", 500);
        }
      }
    } else if (msg.type === "run_state") {
      const run = msg.run;
      const idx = state.runs.findIndex((r) => r.id === run.id);
      if (idx >= 0) state.runs[idx] = run;
      else state.runs.unshift(run);
      if (state.activeRunId === run.id) {
        state.activeRun = run;
        if (run.status !== "running") {
          api(`/api/runs/${run.id}`).then((full) => {
            if (state.activeRunId === run.id) {
              state.activeRun = full;
              if (full.logs?.length) state.activeRunLogs = full.logs;
              if (state.activeView === "tool" && state.activeToolId === run.tool_id) renderToolView(els.content, appCtx);
            }
          }).catch(() => {});
        } else if (state.activeView === "tool" && state.activeToolId === run.tool_id) {
          renderToolView(els.content, appCtx);
        }
      }
      if (state.activeView === "history") renderMain();
    } else if (msg.type === "run_log") {
      if (state.activeRunId === msg.run_id) {
        state.activeRunLogs.push(msg.line);
        if (state.activeRunLogs.length > MAX_RUN_LOG_LINES) {
          state.activeRunLogs.splice(0, state.activeRunLogs.length - MAX_RUN_LOG_LINES);
        }
        if (state.uiMode === "advanced") {
          queueTerminalAppend("activeTerminal", msg.line, state.runFilter, MAX_RUN_LOG_LINES);
        } else {
          scheduleBasicRefresh(msg.run_id);
        }
      }
    } else if (msg.type === "workflow_run_state" && msg.run) {
      const wr = msg.run;
      const idx = state.workflowRuns.findIndex((x) => x.id === wr.id);
      if (idx >= 0) state.workflowRuns[idx] = wr;
      else state.workflowRuns.unshift(wr);
      if (state.activeWorkflowRunId === wr.id) state.activeWorkflowRun = wr;
      if (state.activeView === "workflows") renderMain();
    } else if (msg.type === "workflow_step_log") {
      if (state.activeWorkflowRunId === msg.run_id && state.activeWorkflowRun?.step_states?.[msg.step_id]) {
        const logs = state.activeWorkflowRun.step_states[msg.step_id].logs;
        logs.push(msg.line);
        if (logs.length > MAX_WF_STEP_LOG_LINES) {
          logs.splice(0, logs.length - MAX_WF_STEP_LOG_LINES);
        }
        if (state.activeView === "workflows" && state.wfActiveLogStepId === msg.step_id) {
          const pre = document.getElementById("wfActiveStepLog");
          if (pre && pre.dataset.stepId === msg.step_id) {
            const nearBottom = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 48;
            pre.textContent = logs.join("\n") || "No output yet.";
            if (nearBottom) pre.scrollTop = pre.scrollHeight;
          }
        }
      }
    } else if (msg.type === "case_updated") {
      refreshCases().catch(() => {});
      if (state.activeView === "cases" && state.activeCaseId === msg.case_id) {
        api(`/api/cases/${msg.case_id}`).then((res) => {
          if (state.activeCaseId === msg.case_id) {
            state.activeCase = res.case;
            if (state.activeView === "cases" && !isFormFieldFocused()) renderMain();
          }
        }).catch(() => {});
      }
    } else if (msg.type === "schedule_state" && msg.schedule) {
      const sc = msg.schedule;
      const idx = state.schedules.findIndex((x) => x.id === sc.id);
      if (idx >= 0) state.schedules[idx] = sc;
      else state.schedules.unshift(sc);
      if (state.activeView === "monitor") renderMain();
    } else if (msg.type === "notification" && msg.notification) {
      state.notifications.unshift(msg.notification);
      if (state.notifications.length > MAX_NOTIFICATIONS) {
        state.notifications.length = MAX_NOTIFICATIONS;
      }
      state.unreadCount += 1;
      updateNotifBadge();
      toast(`${msg.notification.title}: ${msg.notification.message}`, msg.notification.kind === "error" ? "err" : "ok");
      if (state.activeView === "monitor") renderMain();
    } else if (msg.type === "notifications_updated") {
      refreshMonitor().then(() => { if (state.activeView === "monitor") renderMain(); }).catch(() => {});
    } else if (msg.type === "security_updated" && msg.security) {
      state.security = msg.security;
      updateFooterSecurity(state.security);
      if (state.activeView === "settings") renderMain();
    } else if (msg.type === "vault_updated" && msg.vault) {
      const wasLocked = Boolean(state.keyVault?.locked);
      state.keyVault = msg.vault;
      if (msg.vault.locked) state.vaultFormOpen = "";
      api("/api/keys").then((data) => {
        state.keys = data.keys || [];
        if (data.vault) state.keyVault = data.vault;
        if (msg.vault.locked && !wasLocked) {
          toast("API key vault locked.", "info");
          if (state.activeView === "settings" || state.activeView === "tool") renderMain();
        } else if (state.activeView === "settings" && !isFormFieldFocused()) {
          renderMain();
        }
      }).catch(() => {});
    } else if (msg.type === "geophoto_caps_updated" || msg.type === "model_runtime_updated") {
      refreshGeoPhoto().then(() => {
        if (state.activeView !== "geophoto" && state.activeView !== "settings" && state.activeView !== "downloads") return;
        const tag = (document.activeElement?.tagName || "").toUpperCase();
        if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
        renderMain();
      }).catch(() => {});
    } else if (msg.type === "geophoto_job_state" && msg.job) {
      const gj = msg.job;
      const idx = state.geoJobs.findIndex((x) => x.id === gj.id);
      if (idx >= 0) state.geoJobs[idx] = { ...state.geoJobs[idx], ...gj };
      else state.geoJobs.unshift(gj);
      if (state.activeGeoJobId === gj.id) state.activeGeoJob = gj;
      if (state.activeView === "geophoto" && state.geoTab !== "video" && !isFormFieldFocused() && (state.geoTab === "jobs" || (state.activeGeoJobId === gj.id && state.geoTab !== "vlm"))) {
        renderMain();
      }
    } else if (msg.type === "video_job_state" && msg.job) {
      const vj = msg.job;
      const idx = state.videoJobs.findIndex((x) => x.id === vj.id);
      const summary = {
        id: vj.id,
        label: vj.label,
        status: vj.status,
        source_kind: vj.source_kind,
        frame_count: (vj.frames || []).length,
        segment_count: (vj.transcript?.segments || []).length,
        geophoto_job_id: vj.geophoto_job_id || "",
        case_id: vj.case_id || "",
        started_at: vj.started_at,
        duration_s: vj.duration_s,
      };
      if (idx >= 0) state.videoJobs[idx] = summary;
      else state.videoJobs.unshift(summary);
      if (state.activeVideoJobId === vj.id) state.activeVideoJob = vj;
      if (state.activeView === "geophoto" && state.geoTab === "video" && !isFormFieldFocused()) {
        renderMain();
      }
    } else if (msg.type === "telegram_run_state" && msg.run) {
      const tr = msg.run;
      const summary = {
        id: tr.id,
        query: tr.query,
        mode_map: tr.mode_map,
        providers: tr.providers,
        status: tr.status,
        result_count: (tr.results || []).length,
        case_id: tr.case_id,
        started_at: tr.started_at,
        duration_s: tr.duration_s,
        provider_statuses: tr.provider_statuses,
      };
      const idx = state.telegramRuns.findIndex((x) => x.id === tr.id);
      if (idx >= 0) state.telegramRuns[idx] = summary;
      else state.telegramRuns.unshift(summary);
      if (state.activeTelegramRunId === tr.id) state.activeTelegramRun = tr;
      if (state.activeView === "telegram" && state.tgTab === "history") renderMain();
    }
  };
}

/* ===== Event Wiring ===== */
syncModeButtons();
syncLangButtons();
applyFontScale(state.fontScale);
els.fontDecBtn?.addEventListener("click", () => setFontScale(state.fontScale - FONT_SCALE_STEP));
els.fontIncBtn?.addEventListener("click", () => setFontScale(state.fontScale + FONT_SCALE_STEP));
els.fontResetBtn?.addEventListener("click", () => setFontScale(FONT_SCALE_DEFAULT));
els.modeSwitch?.querySelectorAll("[data-mode]").forEach((btn) => {
  btn.addEventListener("click", () => setUiMode(btn.dataset.mode));
});
els.langSwitch?.querySelectorAll("[data-lang]").forEach((btn) => {
  btn.addEventListener("click", () => {
    setLang(btn.dataset.lang);
    renderMain();
  });
});
document.querySelectorAll(".nav-item[data-view], [data-view-trigger]").forEach((btn) => {
  btn.addEventListener("click", () => navigate(btn.dataset.view || btn.dataset.viewTrigger));
});
els.globalInstallPill?.addEventListener("click", () => navigate("downloads"));
const openLawfulFromFooter = () => openLawfulUseModal(securityCtx, { required: !state.security?.lawful_use?.accepted_current });
els.footerLawfulBtn?.addEventListener("click", openLawfulFromFooter);
els.stripLawfulBtn?.addEventListener("click", openLawfulFromFooter);
els.footerScopePill?.addEventListener("click", () => {
  navigate("settings");
  setTimeout(() => document.getElementById("securityPanel")?.scrollIntoView({ behavior: "smooth" }), 80);
});
els.notifBtn?.addEventListener("click", (e) => {
  e.stopPropagation();
  toggleNotifPopover();
});
document.addEventListener("click", (e) => {
  if (els.notifPopover && !els.notifPopover.classList.contains("hidden") && !els.notifPopover.contains(e.target) && e.target !== els.notifBtn) {
    els.notifPopover.classList.add("hidden");
  }
  if (els.siteHeader?.classList.contains("nav-open") && !els.siteHeader.contains(e.target)) {
    els.siteHeader.classList.remove("nav-open");
  }
});
els.mobileMenuBtn?.addEventListener("click", () => els.siteHeader?.classList.toggle("nav-open"));
const syncThemeColor = (theme) => {
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute("content", theme === "light" ? "#0f2544" : "#060a10");
};
if (els.themeToggle) {
  const savedTheme = storageGet("osint-theme", "dark");
  document.documentElement.setAttribute("data-theme", savedTheme);
  syncThemeColor(savedTheme);
  els.themeToggle.checked = savedTheme === "dark";
  els.themeToggle.addEventListener("change", () => {
    const next = els.themeToggle.checked ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", next);
    syncThemeColor(next);
    storageSet("osint-theme", next);
  });
}
els.openPalette?.addEventListener("click", openPalette);
els.paletteBackdrop?.addEventListener("click", (e) => {
  if (e.target === els.paletteBackdrop) closePalette();
});
els.consentBackdrop?.addEventListener("click", (e) => {
  if (e.target === els.consentBackdrop) closeConsentModal();
});
els.paletteInput?.addEventListener("input", () => {
  state.paletteIndex = 0;
  renderPalette();
});
els.paletteInput?.addEventListener("keydown", (e) => {
  if (e.key === "ArrowDown") {
    e.preventDefault();
    state.paletteIndex = Math.min(state.paletteIndex + 1, state.paletteItems.length - 1);
    renderPalette();
  } else if (e.key === "ArrowUp") {
    e.preventDefault();
    state.paletteIndex = Math.max(state.paletteIndex - 1, 0);
    renderPalette();
  } else if (e.key === "Enter" && state.paletteItems[state.paletteIndex]) {
    e.preventDefault();
    const item = state.paletteItems[state.paletteIndex];
    closePalette();
    item.action();
  } else if (e.key === "Escape") {
    closePalette();
  }
});
window.addEventListener("beforeunload", closeSSE);
window.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    openPalette();
  } else if (e.key === "Escape") {
    if (!els.paletteBackdrop?.classList.contains("hidden")) {
      closePalette();
    } else if (!els.notifPopover?.classList.contains("hidden")) {
      els.notifPopover.classList.add("hidden");
    } else if (!els.consentBackdrop?.classList.contains("hidden")) {
      closeConsentModal();
    } else if (els.siteHeader?.classList.contains("nav-open")) {
      els.siteHeader.classList.remove("nav-open");
    }
  }
});

function isFormFieldFocused() {
  const tag = (document.activeElement?.tagName || "").toUpperCase();
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
}

function rerenderIfActive(views) {
  if (!views.includes(state.activeView) || isFormFieldFocused()) return;
  renderMain();
}

async function bootstrap() {
  state.bootError = "";
  try {
    await loadCatalog();
    state.lastViewKey = "";
    updateFooterSecurity(state.security);
    startAutoTranslator();
    renderMain();
    applyLanguage(document.body);
    connectSSE();
    if (!state.security?.lawful_use?.accepted_current) {
      openLawfulUseModal(securityCtx, { required: true });
    }
    // Hydrate primary secondary tabs in parallel; defer heavier tabs until idle or opened.
    void Promise.allSettled([
      loadRuns().then(() => rerenderIfActive(["history", "tool"])),
      refreshCases().then(() => rerenderIfActive(["cases", "find", "tool"])),
      refreshMonitor().then(() => rerenderIfActive(["monitor"])),
      loadSearchMeta().then(() => {
        if (state.goalsError) {
          toast(
            state.goalsStatus === 404
              ? "Old backend running on this port — close it and restart."
              : `Failed to load search goals: ${state.goalsError}`,
            "err",
          );
        }
        rerenderIfActive(["find"]);
      }),
    ]);
    if (lazyTimer) clearTimeout(lazyTimer);
    lazyTimer = setTimeout(() => {
      lazyTimer = null;
      if (!lazyLoaded.workflows) {
        lazyLoaded.workflows = true;
        refreshWorkflows().then(() => rerenderIfActive(["workflows"])).catch(() => {});
      }
      if (!lazyLoaded.geophoto) {
        lazyLoaded.geophoto = true;
        refreshGeoPhoto().then(() => rerenderIfActive(["geophoto", "settings", "downloads"])).catch(() => {});
      }
      if (!lazyLoaded.video) {
        lazyLoaded.video = true;
        refreshVideo().then(() => rerenderIfActive(["geophoto"])).catch(() => {});
      }
      if (!lazyLoaded.telegram) {
        lazyLoaded.telegram = true;
        refreshTelegram().then(() => rerenderIfActive(["telegram"])).catch(() => {});
      }
    }, 1200);
  } catch (err) {
    state.bootError = err.message || "Unable to connect to local OSINT backend.";
    renderMain();
    toast(`Failed to load: ${state.bootError}`, "err");
  }
}

bootstrap();
