// Shared DOM, distinct link, source-code link, and probability UI helpers.
import { icon } from "/icons.js";

export function h(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === "checked" || k === "disabled" || k === "selected") node[k] = Boolean(v);
    else if (k === "value") node.value = v;
    else node.setAttribute(k, String(v));
  }
  const arr = Array.isArray(children) ? children : [children];
  for (const c of arr) {
    if (c === null || c === undefined || c === false) continue;
    node.appendChild(typeof c === "string" || typeof c === "number" ? document.createTextNode(String(c)) : c);
  }
  return node;
}

const CTRL_CHARS_RE = /[\x00-\x1f\x7f]/;

export function safeUrl(raw) {
  const s = String(raw || "").trim();
  if (!s || CTRL_CHARS_RE.test(s) || !/^https?:\/\//i.test(s)) return "";
  try {
    const parsed = new URL(s);
    if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || !parsed.hostname) return "";
    return s;
  } catch {
    return "";
  }
}

export function safeMediaUrl(raw) {
  const s = String(raw || "").trim();
  if (!s || CTRL_CHARS_RE.test(s)) return "";
  if (s.startsWith("/")) {
    if (s.startsWith("//") || s.includes("\\")) return "";
    return s;
  }
  return safeUrl(s);
}

export function safeLoopbackUrl(raw) {
  const s = safeUrl(raw);
  if (!s) return "";
  try {
    const parsed = new URL(s);
    if (parsed.protocol !== "http:" || parsed.hostname !== "127.0.0.1" || parsed.username || parsed.password) return "";
    return s;
  } catch {
    return "";
  }
}

export function extLink(url, label, { small = false, map = false, title = "" } = {}) {
  const href = safeUrl(url);
  if (!href) return h("span", { class: "mono", text: label || "" });
  const cls = `ext-link${small ? " sm" : ""}${map ? " map-link" : ""}`;
  return h("a", {
    class: cls,
    href,
    target: "_blank",
    rel: "noopener noreferrer",
    title: title || `Open external site: ${href}`,
  }, [
    h("span", { text: label || href }),
    icon("external", small ? 10 : 12),
  ]);
}

export function sourceCodeLink(url, label = "Source") {
  const href = safeUrl(url);
  if (!href) return null;
  return h("a", {
    class: "source-code-link",
    href,
    target: "_blank",
    rel: "noopener noreferrer",
    title: `Open upstream source code: ${href}`,
    onClick: (e) => e.stopPropagation(),
  }, [
    icon("code", 11),
    h("span", { text: label }),
  ]);
}

export function probTone(pct) {
  const n = Number(pct) || 0;
  if (n >= 80) return "high";
  if (n >= 50) return "mid";
  if (n >= 25) return "low";
  return "dim";
}

export function probBadge(pct, { withBar = true } = {}) {
  const n = Math.max(0, Math.min(100, Math.round(Number(pct) || 0)));
  const tone = probTone(n);
  return h("div", { class: "prob-cell" }, [
    h("span", { class: `prob-chip prob-${tone}`, title: `Estimated probability / confidence: ${n}%`, text: `${n}%` }),
    withBar
      ? h("div", { class: "prob-bar" }, [h("span", { class: `prob-bar-fill ${tone}`, style: `width:${n}%` })])
      : null,
  ]);
}

const TIER_META = {
  verified: { cls: "tier-verified", label: "Verified" },
  corroborated: { cls: "tier-corroborated", label: "Corroborated" },
  observed: { cls: "tier-observed", label: "Observed" },
  weak: { cls: "tier-weak", label: "Weak" },
};

export function tierBadge(tier) {
  const key = String(tier || "observed").toLowerCase();
  const meta = TIER_META[key] || TIER_META.observed;
  return h("span", { class: `tier-badge ${meta.cls}`, text: meta.label });
}

export function renderSourceLinksRow(sourceUrls = [], compact = false) {
  const valid = (sourceUrls || []).filter((su) => su && safeUrl(su.url));
  if (!valid.length) return null;
  return h(
    "div",
    { class: "links-inline-row" },
    valid.map((su) => sourceCodeLink(su.url, compact ? su.name : `${su.name} code`)),
  );
}

export function formatTimeAgo(iso) {
  if (!iso) return "—";
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return iso.slice(0, 16);
  const diff = Math.round((Date.now() - ts) / 1000);
  if (diff < 0) {
    const fwd = -diff;
    if (fwd < 60) return `in ${fwd}s`;
    if (fwd < 3600) return `in ${Math.round(fwd / 60)}m`;
    if (fwd < 86400) return `in ${Math.round(fwd / 3600)}h`;
    return `in ${Math.round(fwd / 86400)}d`;
  }
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.round(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.round(diff / 3600)}h ago`;
  return `${Math.round(diff / 86400)}d ago`;
}

export const NODE_COLORS = {
  domain: "#367bf0",
  ip: "#8b5cf6",
  email: "#26a269",
  username: "#fea44c",
  account: "#d946ef",
  phone: "#e05a8f",
  location: "#06b6d4",
};
