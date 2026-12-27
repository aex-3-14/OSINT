// Shared UI, terminal, and basic-mode rendering helpers for the main OSINT shell.
import { icon, toolIcon } from "/icons.js";
import { parseBasicOutput } from "/basic_parser.js";
import { extLink, h, probBadge, sourceCodeLink } from "/ui_helpers.js";

const SVG_NS = "http://www.w3.org/2000/svg";
const TERM_URL_RE = /https?:\/\/[^\s'"<>)\]\}]+/gi;

export function storageGet(key, fallback = null) {
  try {
    return localStorage.getItem(key) ?? fallback;
  } catch {
    return fallback;
  }
}

export function storageSet(key, value) {
  try {
    localStorage.setItem(key, value);
  } catch {
    // Ignore storage quota/private mode errors.
  }
}

export const FONT_SCALE_KEY = "osint-font-scale";
export const FONT_SCALE_MIN = 85;
export const FONT_SCALE_MAX = 130;
export const FONT_SCALE_STEP = 5;
export const FONT_SCALE_DEFAULT = 100;
export const FONT_SCALE_PRESETS = [
  { value: 90, label: "S", title: "Compact" },
  { value: 100, label: "M", title: "Standard" },
  { value: 115, label: "L", title: "Large" },
  { value: 125, label: "XL", title: "Extra Large" },
];

export function clampFontScale(raw) {
  const num = Number(raw);
  if (!Number.isFinite(num)) return FONT_SCALE_DEFAULT;
  const snapped = Math.round(num / FONT_SCALE_STEP) * FONT_SCALE_STEP;
  return Math.max(FONT_SCALE_MIN, Math.min(FONT_SCALE_MAX, snapped));
}

export function makeToolIconTile(toolId, category, size = "md") {
  const px = size === "lg" ? 21 : size === "sm" ? 12 : 14;
  const cls = `tool-icon-tile cat-${category || "domain_web"}${size === "md" ? "" : ` ${size}`}`;
  return h("span", { class: cls }, [toolIcon(toolId, category, px)]);
}

export function statusLabel(status) {
  if (status === "installed") return "Installed";
  if (status === "installing") return "Installing…";
  if (status === "queued") return "Queued";
  if (status === "failed") return "Failed";
  return "Not installed";
}

export function statusDotClass(status) {
  if (status === "installed") return "dot-ok";
  if (status === "installing" || status === "queued") return "dot-info";
  if (status === "failed") return "dot-err";
  return "dot-muted";
}

export function statusBadge(status) {
  if (status === "installed") return h("span", { class: "badge badge-ok" }, [h("span", { class: "dot dot-ok" }), "Installed"]);
  if (status === "installing") return h("span", { class: "badge badge-info" }, [h("span", { class: "dot dot-info" }), "Installing…"]);
  if (status === "queued") return h("span", { class: "badge badge-warn" }, [h("span", { class: "dot dot-warn" }), "Queued"]);
  if (status === "failed") return h("span", { class: "badge badge-err" }, [h("span", { class: "dot dot-err" }), "Failed"]);
  return h("span", { class: "badge badge-neutral", text: "Not installed" });
}

export function keylessBadge(tool) {
  if (tool.keyless_status === "byok") {
    return h("span", { class: "badge badge-byok", title: tool.keyless_note }, [icon("key", 10), "BYOK API"]);
  }
  return tool.keyless_status === "full"
    ? h("span", { class: "badge badge-ok", text: "Keyless", title: tool.keyless_note })
    : h("span", { class: "badge badge-warn", text: "Optional keys", title: tool.keyless_note });
}

export function errorHintFor(errMsg, onOpenSettings = null) {
  const low = String(errMsg || "").toLowerCase();
  if (low.includes("rate limit") || low.includes("403")) {
    return {
      text: "GitHub API rate limit hit. Add a free GITHUB_TOKEN in Settings → API Keys.",
      actionLabel: onOpenSettings ? "Add Token" : null,
      action: onOpenSettings || undefined,
    };
  }
  if (low.includes("timed out")) {
    return { text: "Install timed out (large package or slow network). Click Retry — cached wheels resume quickly.", actionLabel: null };
  }
  if (low.includes("git clone") || low.includes("exit code 128") || low.includes("exit 128")) {
    return { text: "Git clone failed. Check internet/proxy/Git TLS settings and retry.", actionLabel: null };
  }
  if (low.includes("python3-venv") || low.includes("virtual environment")) {
    return { text: "Python venv creation failed. On Linux install python3-venv; on Termux run pkg install python; on Windows repair Python.", actionLabel: null };
  }
  return null;
}

export function checkGlyph() {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("width", "11");
  svg.setAttribute("height", "11");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "2.6");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  const p = document.createElementNS(SVG_NS, "polyline");
  p.setAttribute("points", "3 8.5 6.5 12 13 4.5");
  svg.appendChild(p);
  return svg;
}

export function renderSubHero(title, subtitle, rightNode = null) {
  return h("section", { class: "hub-subhero" }, [
    h("div", { class: "hub-subhero-inner" }, [
      h("div", {}, [
        h("h2", { text: title }),
        subtitle ? h("p", { text: subtitle }) : null,
      ]),
      rightNode,
    ]),
  ]);
}

export function classifyLine(line) {
  const low = line.toLowerCase();
  if (line.startsWith("$ ")) return "term-line-cmd";
  if (line.startsWith("===") && line.endsWith("===")) return "term-line-head";
  if (low.includes("[error]") || low.startsWith("error:")) return "term-line-err";
  if (low.includes("[warn]")) return "term-line-warn";
  if (low.startsWith("[+]") || low.startsWith("ready ") || low === "done.") return "term-line-ok";
  return "";
}

export function appendLineWithLinks(targetNode, text) {
  let lastIdx = 0;
  TERM_URL_RE.lastIndex = 0;
  let m;
  while ((m = TERM_URL_RE.exec(text)) !== null) {
    if (m.index > lastIdx) {
      targetNode.appendChild(document.createTextNode(text.slice(lastIdx, m.index)));
    }
    const clean = m[0].replace(/[.,;:!?)'"]+$/, "");
    const a = document.createElement("a");
    a.className = "term-inline-link";
    a.href = clean;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    a.textContent = clean;
    targetNode.appendChild(a);
    const trailing = m[0].slice(clean.length);
    if (trailing) targetNode.appendChild(document.createTextNode(trailing));
    lastIdx = m.index + m[0].length;
  }
  if (lastIdx < text.length) targetNode.appendChild(document.createTextNode(text.slice(lastIdx)));
}

export function createTerminalLineNode(line) {
  const cls = classifyLine(line);
  if (cls) {
    const s = document.createElement("span");
    s.className = cls;
    appendLineWithLinks(s, line);
    s.appendChild(document.createTextNode("\n"));
    return s;
  }
  const frag = document.createDocumentFragment();
  appendLineWithLinks(frag, line);
  frag.appendChild(document.createTextNode("\n"));
  const wrap = document.createElement("span");
  wrap.appendChild(frag);
  return wrap;
}

const pendingTermAppends = new Map();
let termAppendRaf = 0;

export function queueTerminalAppend(preId, line, filterText = "", maxLines = 5000) {
  let bucket = pendingTermAppends.get(preId);
  if (!bucket) {
    bucket = { lines: [], filterText, maxLines };
    pendingTermAppends.set(preId, bucket);
  }
  bucket.lines.push(line);
  bucket.filterText = filterText;
  bucket.maxLines = maxLines;
  if (termAppendRaf) return;
  termAppendRaf = requestAnimationFrame(() => {
    termAppendRaf = 0;
    for (const [id, data] of pendingTermAppends.entries()) {
      const preEl = document.getElementById(id);
      if (!preEl) continue;
      const q = (data.filterText || "").trim().toLowerCase();
      const nearBottom = preEl.scrollHeight - preEl.scrollTop - preEl.clientHeight < 64;
      const placeholder = preEl.firstElementChild;
      if (placeholder && placeholder.classList.contains("term-line-muted")) {
        preEl.innerHTML = "";
      }
      const frag = document.createDocumentFragment();
      let appended = 0;
      for (const ln of data.lines) {
        if (q && !ln.toLowerCase().includes(q)) continue;
        frag.appendChild(createTerminalLineNode(ln));
        appended += 1;
      }
      if (appended > 0) {
        preEl.appendChild(frag);
        const overflow = preEl.childElementCount - data.maxLines;
        for (let i = 0; i < overflow; i += 1) {
          preEl.firstElementChild?.remove();
        }
        if (nearBottom) preEl.scrollTop = preEl.scrollHeight;
      }
    }
    pendingTermAppends.clear();
  });
}

export function renderTerminalLines(preEl, lines, filterText = "") {
  const q = filterText.trim().toLowerCase();
  const visible = q ? lines.filter((l) => l.toLowerCase().includes(q)) : lines;
  const frag = document.createDocumentFragment();
  if (!visible.length) {
    frag.appendChild(h("span", { class: "term-line-muted", text: lines.length ? "No matching lines." : "No output yet." }));
  } else {
    for (const line of visible) {
      frag.appendChild(createTerminalLineNode(line));
    }
  }
  preEl.innerHTML = "";
  preEl.appendChild(frag);
  preEl.scrollTop = preEl.scrollHeight;
}

export function formatBasicExportText(parsed) {
  const lines = parsed.items.map((it) => `${it.label}: ${it.value}${it.meta ? ` (${it.meta})` : ""}`);
  if (parsed.notices.length) {
    lines.push("", "--- Notices ---", ...parsed.notices.map((n) => `! ${n}`));
  }
  return lines.join("\n");
}

export function renderBasicResultsContent(bodyHost, tool, lines, run, filterText) {
  const parsed = parseBasicOutput(tool, lines, run);
  const q = filterText.trim().toLowerCase();
  const visibleItems = q
    ? parsed.items.filter((it) => `${it.label} ${it.value} ${it.meta || ""} ${it.group || ""} ${it.badge || ""}`.toLowerCase().includes(q))
    : parsed.items;

  bodyHost.innerHTML = "";

  if (parsed.notices.length) {
    bodyHost.appendChild(
      h(
        "div",
        { class: "basic-notice-list" },
        parsed.notices.map((msg) => h("div", { class: "basic-notice" }, [icon("alert", 14), h("span", { text: msg })])),
      ),
    );
  }

  if (!visibleItems.length) {
    const emptyText =
      run?.status === "running"
        ? "Scanning… key findings will appear here automatically."
        : lines.length
          ? q
            ? "No results match your filter."
            : parsed.summary || "No key findings extracted from this run."
          : `Click "Run ${tool.name}" to start. Noise and raw logs are filtered out automatically.`;
    bodyHost.appendChild(
      h("div", { class: "empty-state", style: "padding: 28px 14px;" }, [
        h("div", { style: "font-weight:600; color: var(--text-dark);", text: emptyText }),
        lines.length && !q
          ? h("div", {
              class: "field-help",
              text: `${parsed.hiddenCount} raw/noise line${parsed.hiddenCount === 1 ? "" : "s"} hidden. Switch to Advanced mode in the header to inspect full output.`,
            })
          : null,
      ]),
    );
    return parsed;
  }

  const groups = new Map();
  for (const item of visibleItems) {
    const g = item.group || "Findings";
    if (!groups.has(g)) groups.set(g, []);
    groups.get(g).push(item);
  }

  const MAX_PER_GROUP = 200;
  for (const [groupName, items] of groups.entries()) {
    const shown = items.slice(0, MAX_PER_GROUP);
    const allKv = shown.every((it) => it.kind === "kv");

    const section = h("div", { class: "basic-group" }, [
      h("div", { class: "basic-group-title" }, [
        h("span", { text: groupName }),
        h("span", { class: "mono", style: "color: var(--text-dim);", text: String(items.length) }),
      ]),
    ]);

    if (allKv) {
      section.appendChild(
        h(
          "div",
          { class: "basic-kv-list" },
          shown.map((it) =>
            h("div", { class: "basic-kv-row" }, [
              h("div", { class: "basic-kv-key", text: it.label }),
              h("div", { class: "basic-kv-val" }, [
                h("span", { "data-i18n-skip": "1", text: it.value }),
                it.badge
                  ? h("span", {
                      class: `badge badge-${it.badgeTone || "neutral"}`,
                      style: "margin-left:8px;",
                      text: it.badge,
                    })
                  : null,
                it.meta ? h("div", { class: "basic-card-meta", "data-i18n-skip": "1", text: it.meta }) : null,
              ]),
            ]),
          ),
        ),
      );
    } else {
      section.appendChild(
        h(
          "div",
          { class: "basic-cards" },
          shown.map((it) =>
            h("div", { class: "basic-card" }, [
              h("div", { class: "basic-card-head" }, [
                h("span", { class: "basic-card-label", text: it.label || "Finding" }),
                h("div", { style: "display:flex; align-items:center; gap:5px;" }, [
                  it.is_ai_probability && typeof it.probability_pct === "number" ? probBadge(it.probability_pct, { withBar: false }) : null,
                  it.badge ? h("span", { class: `badge badge-${it.badgeTone || "neutral"}`, text: it.badge }) : null,
                ]),
              ]),
              it.url
                ? extLink(it.url, it.value, { small: false })
                : h("div", { class: "basic-card-value", "data-i18n-skip": "1", text: it.value }),
              it.meta ? h("div", { class: "basic-card-meta", "data-i18n-skip": "1", text: it.meta }) : null,
              it.links
                ? h("div", { class: "links-inline-row" }, [
                    it.links.openstreetmap ? extLink(it.links.openstreetmap, "OpenStreetMap", { small: true, map: true }) : null,
                    it.links.google_maps ? extLink(it.links.google_maps, "Google Maps", { small: true, map: true }) : null,
                    it.links.bing_maps ? extLink(it.links.bing_maps, "Bing Maps", { small: true, map: true }) : null,
                  ])
                : null,
              it.sourceUrl
                ? h("div", { class: "links-inline-row" }, [sourceCodeLink(it.sourceUrl, `${tool.name} code`)])
                : null,
            ]),
          ),
        ),
      );
    }

    if (items.length > MAX_PER_GROUP) {
      section.appendChild(
        h("div", {
          class: "field-help",
          text: `Showing ${MAX_PER_GROUP} of ${items.length}. Use Filter or Save Clean to see all items.`,
        }),
      );
    }

    bodyHost.appendChild(section);
  }

  return parsed;
}
