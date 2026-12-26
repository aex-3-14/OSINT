// Dedicated Telegram OSINT module organized into 6 clear investigation categories:
// 1. Search Engine (tgscan)          4. Message Intelligence (Telemetry)
// 2. Channel Discovery (Telegago)    5. Group Discovery (tgden)
// 3. Channel Analytics (TGStat API)  6. Author Intelligence (ChatCrawler)
import { icon } from "/icons.js";
import { extLink, formatTimeAgo, h, renderSourceLinksRow, safeUrl, sourceCodeLink } from "/ui_helpers.js";

const TELEGAGO_CSE_ID = "006368593537057042503:efxu7xprihg";

const TG_NODE_COLORS = {
  query: "#fea44c",
  channel: "#367bf0",
  username: "#a855f7",
  domain: "#26a269",
  email: "#e5a50a",
  phone: "#ec4899",
  ip: "#06b6d4",
};

const DEFAULT_CATEGORIES = [
  { id: "search_engine", name: "Search Engine", purpose: "Full-text message search across indexed Telegram chats.", provider_id: "tgscan", color: "#06b6d4", is_api: true },
  { id: "channel_discovery", name: "Channel Discovery", purpose: "Find public channels, invites & posts via Google dorks.", provider_id: "telegago", color: "#26a269", is_api: false },
  { id: "channel_analytics", name: "Channel Analytics", purpose: "Mentions, average reach, ERR & forwards (TGStat API).", provider_id: "tgstat", color: "#367bf0", is_api: true },
  { id: "message_intelligence", name: "Message Intelligence", purpose: "Boolean search, extracted links & message context.", provider_id: "telemetry", color: "#fea44c", is_api: true },
  { id: "group_discovery", name: "Group Discovery", purpose: "Public groups, channels, bots & classifieds (MCP).", provider_id: "tgden", color: "#a855f7", is_api: true },
  { id: "author_intelligence", name: "Author Intelligence", purpose: "Author posts, username history & public group activity.", provider_id: "chatcrawler", color: "#ec4899", is_api: true },
];

const CAT_ICONS = {
  search_engine: "search",
  channel_discovery: "domain_web",
  channel_analytics: "overview",
  message_intelligence: "code",
  group_discovery: "username",
  author_intelligence: "history",
};

const TELEGAGO_SCOPE_OPS = {
  all: "(site:t.me OR site:telegram.me OR site:telegra.ph)",
  channels: "site:t.me/s/",
  groups: "(site:t.me/+ OR site:t.me/joinchat OR inurl:joinchat)",
  posts: "site:t.me/s/",
  telegraph: "site:telegra.ph",
};

const TGSTAT_CHANNEL_MODES = new Set([
  "channel_stat",
  "channel_get",
  "channel_posts",
  "channel_mentions",
  "channel_forwards",
]);

function getCategories(status) {
  return Array.isArray(status?.categories) && status.categories.length
    ? status.categories
    : DEFAULT_CATEGORIES;
}

function getCategoryById(status, catId) {
  return getCategories(status).find((c) => c.id === catId) || null;
}

function getCategoryForProvider(status, pid) {
  return getCategories(status).find((c) => c.provider_id === pid) || null;
}

function providerStatusBadge(prov) {
  if (!prov) return h("span", { class: "badge badge-neutral", text: "Setup" });
  if (prov.browser_only) return h("span", { class: "badge badge-info", text: "Browser" });
  if (prov.ready) {
    if (prov.tier === "self_hosted") return h("span", { class: "badge badge-ok", text: "Self-Hosted" });
    return h("span", { class: "badge badge-ok", text: prov.key_required ? "BYOK Ready" : "Ready (MCP)" });
  }
  if (!prov.endpoint_configured) return h("span", { class: "badge badge-neutral", text: "Endpoint Needed" });
  if (prov.key_required && !prov.key_configured) return h("span", { class: "badge badge-warn", text: `Need ${prov.key_env}` });
  return h("span", { class: "badge badge-neutral", text: "Setup" });
}

function buildDorkPreview({ query, scope, exact, exclude, lang }) {
  const scopeKey = TELEGAGO_SCOPE_OPS[scope] ? scope : "all";
  const parts = [TELEGAGO_SCOPE_OPS[scopeKey]];
  const cleanQ = String(query || "").trim();
  const cleanExact = String(exact || "").trim().replace(/^"+|"+$/g, "");
  const cleanEx = String(exclude || "").trim();
  const cleanLang = String(lang || "").trim().replace(/[^a-zA-Z-]/g, "").toLowerCase().slice(0, 8);

  if (cleanQ) parts.push(cleanQ);
  if (cleanExact) parts.push(`"${cleanExact}"`);
  for (const tok of cleanEx.split(/[\s,]+/)) {
    const w = tok.replace(/^-+/, "").trim();
    if (w) parts.push(`-${w}`);
  }
  const dorkQuery = parts.join(" ").trim();

  const cseParts = [];
  if (cleanQ) cseParts.push(cleanQ);
  if (cleanExact) cseParts.push(`"${cleanExact}"`);
  for (const tok of cleanEx.split(/[\s,]+/)) {
    const w = tok.replace(/^-+/, "").trim();
    if (w) cseParts.push(`-${w}`);
  }
  if (scopeKey === "channels") cseParts.push("inurl:/s/");
  else if (scopeKey === "groups") cseParts.push("joinchat OR +");
  else if (scopeKey === "telegraph") cseParts.push("site:telegra.ph");
  const cseQuery = cseParts.join(" ").trim() || cleanQ || "telegram";

  const gParams = new URLSearchParams({ q: dorkQuery });
  if (cleanLang) gParams.set("lr", `lang_${cleanLang.slice(0, 2)}`);

  return {
    scope: scopeKey,
    dorkQuery,
    cseQuery,
    urls: {
      telegago: `https://cse.google.com/cse?cx=${encodeURIComponent(TELEGAGO_CSE_ID)}&q=${encodeURIComponent(cseQuery)}`,
      google: `https://www.google.com/search?${gParams.toString()}`,
      ddg: `https://duckduckgo.com/?${new URLSearchParams({ q: dorkQuery }).toString()}`,
      yandex: `https://yandex.com/search/?${new URLSearchParams({ text: dorkQuery }).toString()}`,
      bing: `https://www.bing.com/search?${new URLSearchParams({ q: dorkQuery }).toString()}`,
    },
  };
}

function formatCompactNum(val) {
  const n = Number(val);
  if (!Number.isFinite(n)) return "";
  if (Math.abs(n) >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (Math.abs(n) >= 1_000) return `${(n / 1_000).toFixed(1)}k`;
  return String(Math.round(n));
}

function renderStatsChips(it) {
  const st = it?.stats || {};
  const chips = [];
  if (typeof it?.members === "number") chips.push(`subs: ${formatCompactNum(it.members)}`);
  if (typeof st.avg_post_reach === "number") chips.push(`reach: ${formatCompactNum(st.avg_post_reach)}`);
  if (typeof st.err_percent === "number") chips.push(`ERR: ${st.err_percent}%`);
  if (typeof st.views === "number") chips.push(`views: ${formatCompactNum(st.views)}`);
  if (typeof st.forwards === "number") chips.push(`fwds: ${formatCompactNum(st.forwards)}`);
  if (typeof st.ci_index === "number") chips.push(`CI: ${st.ci_index}`);
  if (!chips.length) return null;
  return h("div", { class: "tg-stats-row" },
    chips.map((txt) => h("span", { class: "badge badge-neutral mono tg-stat-chip", text: txt })),
  );
}

function layoutTgGraph(nodes, width = 760, height = 460) {
  const cx = width / 2;
  const cy = height / 2;
  const pos = new Map();
  if (!nodes.length) return pos;
  const root = nodes.find((n) => n.is_root) || nodes[0];
  pos.set(root.id, { x: cx, y: cy });
  const others = nodes.filter((n) => n.id !== root.id);
  const ring1 = others.slice(0, 14);
  const ring2 = others.slice(14, 42);
  const ring3 = others.slice(42);
  ring1.forEach((n, i) => {
    const a = -Math.PI / 2 + (i / Math.max(1, ring1.length)) * Math.PI * 2;
    pos.set(n.id, { x: cx + Math.cos(a) * 145, y: cy + Math.sin(a) * 125 });
  });
  ring2.forEach((n, i) => {
    const a = -Math.PI / 2 + (i / Math.max(1, ring2.length)) * Math.PI * 2 + 0.16;
    pos.set(n.id, { x: cx + Math.cos(a) * 245, y: cy + Math.sin(a) * 195 });
  });
  ring3.forEach((n, i) => {
    const a = -Math.PI / 2 + (i / Math.max(1, ring3.length)) * Math.PI * 2;
    pos.set(n.id, { x: cx + Math.cos(a) * 335, y: cy + Math.sin(a) * 225 });
  });
  return pos;
}

function buildRelationsWidget(run, ctx) {
  const graph = run?.graph || { nodes: [], edges: [], counts: {} };
  const allNodes = graph.nodes || [];
  const allEdges = graph.edges || [];
  const wrap = h("div", {});

  const counts = graph.counts || {};
  if (Object.keys(counts).length) {
    wrap.appendChild(h("div", { class: "links-inline-row", style: "margin-bottom:12px;" },
      Object.entries(counts).map(([k, v]) =>
        h("span", { class: "badge badge-neutral mono", style: `border-color:${TG_NODE_COLORS[k] || "var(--border)"};`, text: `${k}: ${v}` }),
      ),
    ));
  }

  if (allNodes.length <= 1) {
    wrap.appendChild(h("div", { class: "panel empty-state", text: "No cross-channel relationships extracted yet. Run a Telegram search first." }));
    return wrap;
  }

  const gState = (ctx.state.tgGraphUi ||= { selectedId: "root", positions: {}, pan: { x: 0, y: 0 }, zoom: 1, lastRunId: "" });
  if (gState.lastRunId !== run.id) {
    gState.lastRunId = run.id;
    gState.positions = {};
    gState.selectedId = "root";
    gState.pan = { x: 0, y: 0 };
    gState.zoom = 1;
  }
  const defaults = layoutTgGraph(allNodes, 760, 460);
  for (const n of allNodes) {
    if (!gState.positions[n.id]) gState.positions[n.id] = defaults.get(n.id) || { x: 380, y: 230 };
  }

  const SVG_NS = "http://www.w3.org/2000/svg";
  const svgEl = document.createElementNS(SVG_NS, "svg");
  svgEl.setAttribute("class", "graph-svg");
  svgEl.setAttribute("viewBox", "0 0 760 460");
  const viewport = document.createElementNS(SVG_NS, "g");
  svgEl.appendChild(viewport);
  const sideHost = h("div", { class: "pivot-panel" });

  let dragNodeId = null;
  let panDrag = null;
  const clientToSvg = (cx, cy) => {
    const pt = svgEl.createSVGPoint();
    pt.x = cx;
    pt.y = cy;
    const ctm = svgEl.getScreenCTM();
    if (!ctm) return { x: 0, y: 0 };
    const p = pt.matrixTransform(ctm.inverse());
    return { x: (p.x - gState.pan.x) / gState.zoom, y: (p.y - gState.pan.y) / gState.zoom };
  };
  const onMove = (ev) => {
    if (dragNodeId) {
      gState.positions[dragNodeId] = clientToSvg(ev.clientX, ev.clientY);
      renderSvg();
    } else if (panDrag) {
      gState.pan.x = panDrag.ox + (ev.clientX - panDrag.sx);
      gState.pan.y = panDrag.oy + (ev.clientY - panDrag.sy);
      viewport.setAttribute("transform", `translate(${gState.pan.x} ${gState.pan.y}) scale(${gState.zoom})`);
    }
  };
  const onUp = () => {
    dragNodeId = null;
    panDrag = null;
    window.removeEventListener("pointermove", onMove);
    window.removeEventListener("pointerup", onUp);
  };
  const startGlobalDrag = () => {
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
  };
  ctx.registerCleanup?.(onUp);

  const renderSide = () => {
    sideHost.innerHTML = "";
    const node = allNodes.find((n) => n.id === gState.selectedId) || allNodes[0];
    if (!node) return;
    const color = TG_NODE_COLORS[node.type] || "#367bf0";
    sideHost.append(
      h("div", { style: "display:flex; align-items:center; justify-content:space-between; gap:6px; margin-bottom:6px;" }, [
        h("span", { class: "badge badge-neutral", style: `border-color:${color}; color:${color}; text-transform:uppercase;`, text: node.type }),
        h("span", { class: "badge badge-neutral mono", text: `×${node.weight || 1}` }),
      ]),
      h("div", { class: "mono", style: "font-weight:700; color:var(--text-dark); word-break:break-all; margin-bottom:6px;", text: node.value }),
      h("div", { class: "field-help", style: "margin-bottom:8px;", text: `Occurrences / weight: ${node.weight}` }),
      node.url ? h("div", { style: "margin-bottom:8px;" }, [extLink(node.url, `Open ${node.label}`, { small: true })]) : null,
      !node.is_root
        ? h("div", { style: "display:flex; gap:6px; flex-wrap:wrap;" }, [
            h("button", {
              class: "btn btn-secondary btn-sm",
              type: "button",
              text: "Use as Search Query",
              onClick: () => {
                ctx.state.tgQuery = node.value;
                if (node.type === "channel" || node.type === "username") ctx.state.tgChannel = node.value.replace(/^@/, "");
                ctx.state.tgTab = "search";
                ctx.renderMain();
              },
            }),
            ctx.pivotToFind && ["channel", "username", "domain", "ip", "email"].includes(node.type)
              ? h("button", {
                  class: "btn btn-secondary btn-sm",
                  type: "button",
                  text: "Pivot in Find",
                  onClick: () => {
                    const goal = (node.type === "domain" || node.type === "ip") ? "domain_intel" : node.type === "email" ? "emails" : "usernames";
                    const tgt = node.value.replace(/^@/, "");
                    ctx.pivotToFind({ goal, target: tgt, caseId: run.case_id || "" });
                  },
                })
              : null,
          ])
        : null,
    );
  };

  const renderSvg = () => {
    viewport.setAttribute("transform", `translate(${gState.pan.x} ${gState.pan.y}) scale(${gState.zoom})`);
    viewport.innerHTML = "";
    const isLight = document.documentElement.getAttribute("data-theme") === "light";
    for (const e of allEdges) {
      const p1 = gState.positions[e.from];
      const p2 = gState.positions[e.to];
      if (!p1 || !p2) continue;
      const line = document.createElementNS(SVG_NS, "line");
      line.setAttribute("x1", String(p1.x));
      line.setAttribute("y1", String(p1.y));
      line.setAttribute("x2", String(p2.x));
      line.setAttribute("y2", String(p2.y));
      const hi = gState.selectedId && (e.from === gState.selectedId || e.to === gState.selectedId);
      line.setAttribute("stroke", hi ? "#6ea8ff" : (isLight ? "rgba(36,39,56,0.2)" : "rgba(160,180,220,0.24)"));
      line.setAttribute("stroke-width", hi ? "2.3" : "1.2");
      viewport.appendChild(line);
    }
    for (const n of allNodes) {
      const p = gState.positions[n.id];
      const r = n.is_root ? 22 : (n.type === "channel" ? 15 : 12);
      const g = document.createElementNS(SVG_NS, "g");
      g.setAttribute("class", `graph-node${n.id === gState.selectedId ? " selected" : ""}`);
      g.setAttribute("transform", `translate(${p.x} ${p.y})`);
      const c = document.createElementNS(SVG_NS, "circle");
      c.setAttribute("class", "graph-node-circle");
      c.setAttribute("r", String(r));
      c.setAttribute("fill", TG_NODE_COLORS[n.type] || "#367bf0");
      c.setAttribute("fill-opacity", n.is_root ? "0.95" : "0.86");
      c.setAttribute("stroke", n.id === gState.selectedId ? "#ffffff" : "rgba(255,255,255,0.45)");
      g.appendChild(c);

      const code = { query: "Q", channel: "CH", username: "@", domain: "D", email: "E", phone: "#", ip: "IP" }[n.type] || "?";
      const badge = document.createElementNS(SVG_NS, "text");
      badge.setAttribute("text-anchor", "middle");
      badge.setAttribute("dominant-baseline", "central");
      badge.setAttribute("fill", "#ffffff");
      badge.setAttribute("font-size", n.is_root ? "11" : "8.5");
      badge.setAttribute("font-weight", "700");
      badge.setAttribute("font-family", "monospace");
      badge.textContent = code;
      g.appendChild(badge);

      const lbl = document.createElementNS(SVG_NS, "text");
      lbl.setAttribute("y", String(r + 13));
      lbl.setAttribute("text-anchor", "middle");
      lbl.setAttribute("fill", isLight ? "#1f2330" : "#e6edf7");
      lbl.setAttribute("stroke", isLight ? "#f1f5fb" : "#070a10");
      lbl.setAttribute("stroke-width", "3.5");
      lbl.setAttribute("paint-order", "stroke");
      lbl.setAttribute("font-size", n.is_root ? "11" : "9.5");
      lbl.textContent = n.label;
      g.appendChild(lbl);

      g.addEventListener("pointerdown", (ev) => {
        ev.stopPropagation();
        dragNodeId = n.id;
        gState.selectedId = n.id;
        renderSvg();
        renderSide();
        startGlobalDrag();
      });
      viewport.appendChild(g);
    }
  };

  svgEl.addEventListener("pointerdown", (ev) => {
    if (dragNodeId) return;
    panDrag = { sx: ev.clientX, sy: ev.clientY, ox: gState.pan.x, oy: gState.pan.y };
    startGlobalDrag();
  });
  svgEl.addEventListener("wheel", (ev) => {
    ev.preventDefault();
    gState.zoom = Math.max(0.4, Math.min(3.0, gState.zoom * (ev.deltaY < 0 ? 1.12 : 0.89)));
    viewport.setAttribute("transform", `translate(${gState.pan.x} ${gState.pan.y}) scale(${gState.zoom})`);
  }, { passive: false });

  renderSvg();
  renderSide();
  wrap.appendChild(h("div", { class: "graph-layout" }, [
    h("div", { class: "graph-canvas-wrap" }, [svgEl]),
    sideHost,
  ]));
  return wrap;
}

function detectTgHandleInput(raw) {
  const s = String(raw || "").trim();
  const m = s.match(/^(?:https?:\/\/)?t\.me\/(?:s\/)?([A-Za-z][A-Za-z0-9_]{3,31})\/?$/i);
  if (m) return m[1];
  if (/^@[A-Za-z][A-Za-z0-9_]{3,31}$/.test(s)) return s.slice(1);
  return "";
}

function buildConnectorCard(prov, status, ctx, saveConfigAndKey) {
  const { api, toast, state } = ctx;
  const cat = getCategoryForProvider(status, prov.id);
  const isFocused = state.tgFocusProvider === prov.id;
  const cardCls = `panel tg-provider-card${isFocused ? " tg-card-focused" : ""}`;

  if (prov.browser_only) {
    return h("div", { class: cardCls, id: `tg-cfg-${prov.id}` }, [
      h("div", { class: "panel-header" }, [
        h("div", { style: "display:flex; align-items:center; gap:8px; flex-wrap:wrap;" }, [
          cat ? h("span", { class: "tg-cat-dot", style: `background:${cat.color};` }) : null,
          h("h3", { class: "panel-title", text: prov.name }),
          cat ? h("span", { class: "badge badge-neutral", text: cat.name }) : null,
          providerStatusBadge(prov),
        ]),
        extLink(prov.website_url, "Open CSE", { small: true }),
      ]),
      h("div", { class: "field-help", style: "margin-bottom:8px;", text: prov.tagline }),
      h("div", { class: "tg-auto-ready" }, [
        h("span", { text: "Ready automatically — opens official Google CSE / dork queries in your browser. Zero API key, zero scraping." }),
      ]),
      h("div", { class: "field-help", style: "margin-top:6px;", text: "Note: Google Custom Search JSON API is deprecated and closes Jan 1, 2027, so no API key is used here." }),
    ]);
  }

  const pcfg = prov.config || {};
  const isKeylessAuto = !prov.key_required && prov.endpoint_configured;
  const needsManualEndpoint = !prov.endpoint_configured;
  const isSelfHostedOptionalKey = prov.tier === "self_hosted";

  const keyIn = h("input", {
    class: "input mono",
    type: "password",
    autocomplete: "off",
    placeholder: prov.key_configured
      ? "Saved (enter new key to replace)"
      : (prov.key_required ? `Paste ${prov.name} API key` : `Optional ${prov.name} API key`),
  });
  const epIn = h("input", {
    class: "input mono",
    type: "text",
    value: pcfg.endpoint || "",
    placeholder: prov.id === "tgden"
      ? "https://tgden.com/api/mcp"
      : prov.id === "tgstat"
        ? "https://api.tgstat.ru"
        : `Official ${prov.name} API URL`,
  });
  const methodSel = h("select", { class: "select" }, ["POST", "GET"].map((m) =>
    h("option", { value: m, text: m, selected: (pcfg.method || (prov.id === "tgstat" ? "GET" : "POST")) === m }),
  ));
  const authSel = h("select", { class: "select" }, [
    ["bearer", "Authorization: Bearer <KEY>"],
    ["x-api-key", "x-api-key: <KEY>"],
    ["query_token", "?token=<KEY> (TGStat)"],
    ["none", "None (keyless)"],
  ].map(([v, l]) =>
    h("option", {
      value: v,
      text: l,
      selected: (pcfg.auth_header || (prov.id === "tgden" ? "none" : prov.id === "tgstat" ? "query_token" : "bearer")) === v,
    }),
  ));
  const qpIn = h("input", { class: "input mono", type: "text", value: pcfg.query_param || (prov.id === "tgstat" ? "q" : "query") });
  const lpIn = h("input", { class: "input mono", type: "text", value: pcfg.limit_param || "limit" });
  const trSel = prov.id === "tgden"
    ? h("select", { class: "select" }, [
        ["mcp", "MCP (JSON-RPC tools/call)"],
        ["rest", "Custom REST JSON"],
      ].map(([v, l]) => h("option", { value: v, text: l, selected: (pcfg.transport || "mcp") === v })))
    : null;
  const probeHost = h("div", { class: "field-help mono", style: "margin-top:6px;" });

  const advFields = [
    h("div", { class: "field" }, [h("label", { text: "Endpoint URL" }), epIn]),
    isKeylessAuto
      ? h("div", { class: "field" }, [h("label", { text: `API Key (optional · ${prov.key_env})` }), keyIn])
      : null,
    h("div", { style: "display:grid; grid-template-columns:repeat(auto-fit, minmax(140px,1fr)); gap:8px;" }, [
      trSel
        ? h("div", { class: "field" }, [h("label", { text: "Transport" }), trSel])
        : h("div", { class: "field" }, [h("label", { text: "HTTP Method" }), methodSel]),
      h("div", { class: "field" }, [h("label", { text: "Auth Header" }), authSel]),
      h("div", { class: "field" }, [h("label", { text: "Query Field" }), qpIn]),
      h("div", { class: "field" }, [h("label", { text: "Limit Field" }), lpIn]),
    ]),
    h("div", { style: "display:flex; gap:8px; flex-wrap:wrap; margin-top:4px;" }, [
      h("button", {
        class: "btn btn-secondary btn-sm",
        type: "button",
        text: "Save Overrides",
        onClick: () => {
          const sec = {
            endpoint: epIn.value.trim(),
            method: methodSel.value,
            auth_header: authSel.value,
            query_param: qpIn.value.trim() || (prov.id === "tgstat" ? "q" : "query"),
            limit_param: lpIn.value.trim() || "limit",
          };
          if (trSel) sec.transport = trSel.value;
          saveConfigAndKey(prov, { keyValue: isKeylessAuto ? keyIn.value : "", extraSec: sec });
        },
      }),
      prov.key_configured
        ? h("button", {
            class: "btn btn-danger btn-sm",
            type: "button",
            text: "Remove Key",
            onClick: async () => {
              try {
                await api(`/api/keys/${prov.key_env}`, { method: "DELETE" });
                await ctx.refreshTelegram?.();
                toast(`Removed ${prov.key_env}.`, "ok");
                ctx.renderMain();
              } catch (e) {
                toast(e.message, "err");
              }
            },
          })
        : null,
      prov.id === "tgden"
        ? h("button", {
            class: "btn btn-secondary btn-sm",
            type: "button",
            text: "Test Connection",
            onClick: async () => {
              probeHost.textContent = "Probing MCP endpoint…";
              try {
                const res = await api("/api/telegram/tgden/probe", { method: "POST" });
                probeHost.style.color = "var(--ok-text)";
                probeHost.textContent = `OK (${res.tool_count} tools): ${(res.tools || []).map((t) => t.name).join(", ")}`;
              } catch (e) {
                probeHost.style.color = "var(--err-text)";
                probeHost.textContent = e.message;
              }
            },
          })
        : null,
      prov.id === "tgstat"
        ? h("button", {
            class: "btn btn-secondary btn-sm",
            type: "button",
            text: "Test Connection",
            onClick: async () => {
              probeHost.textContent = "Checking TGStat quota…";
              try {
                const res = await api("/api/telegram/tgstat/probe", { method: "POST" });
                probeHost.style.color = "var(--ok-text)";
                const u = res.usage;
                probeHost.textContent = Array.isArray(u)
                  ? `OK: ${u.map((x) => `${x.serviceKey || x.service}: ${x.spentRequests ?? "?"}/${x.requestsLimit ?? "?"}`).join(" · ")}`
                  : `OK: ${JSON.stringify(u).slice(0, 180)}`;
              } catch (e) {
                probeHost.style.color = "var(--err-text)";
                probeHost.textContent = e.message;
              }
            },
          })
        : null,
    ]),
  ];

  return h("div", { class: cardCls, id: `tg-cfg-${prov.id}` }, [
    h("div", { class: "panel-header" }, [
      h("div", { style: "display:flex; align-items:center; gap:8px; flex-wrap:wrap;" }, [
        cat ? h("span", { class: "tg-cat-dot", style: `background:${cat.color};` }) : null,
        h("h3", { class: "panel-title", text: prov.name }),
        cat ? h("span", { class: "badge badge-neutral", text: cat.name }) : null,
        providerStatusBadge(prov),
      ]),
      h("div", { style: "display:flex; gap:6px; flex-wrap:wrap;" }, [
        prov.source_url ? sourceCodeLink(prov.source_url, "Code") : null,
        prov.docs_url && prov.docs_url !== prov.website_url ? extLink(prov.docs_url, "Docs", { small: true }) : null,
        extLink(prov.website_url, "Platform", { small: true }),
      ]),
    ]),
    h("div", { class: "field-help", style: "margin-bottom:10px;", text: prov.tagline }),

    isKeylessAuto
      ? h("div", { class: "tg-auto-ready" }, [
          h("span", { text: "Ready automatically — endpoint, transport, and fields are pre-configured (no key required)." }),
        ])
      : h("form", {
          class: "tg-simple-form",
          onSubmit: (e) => {
            e.preventDefault();
            saveConfigAndKey(prov, {
              endpoint: needsManualEndpoint ? epIn.value.trim() : undefined,
              keyValue: keyIn.value,
            });
          },
        }, [
          needsManualEndpoint
            ? h("div", { class: "field" }, [
                h("label", { text: "Official Endpoint URL" }),
                epIn,
              ])
            : null,
          h("div", { class: "field" }, [
            h("label", { text: isSelfHostedOptionalKey ? `API Key (optional · ${prov.key_env})` : `API Key (${prov.key_env})` }),
            keyIn,
          ]),
          h("div", { style: "display:flex; gap:8px; flex-wrap:wrap; align-items:center;" }, [
            h("button", { class: "btn btn-primary btn-sm", type: "submit", text: `Save ${prov.name}` }),
            prov.endpoint_configured && prov.key_configured
              ? h("span", { class: "field-help", text: "Endpoint & fields configured automatically." })
              : (prov.endpoint_configured
                  ? h("span", { class: "field-help", text: "Endpoint, auth & fields configured automatically." })
                  : h("span", { class: "field-help", text: "Auth header & fields configured automatically." })),
          ]),
        ]),

    h("details", { class: "tg-adv-details" }, [
      h("summary", { text: "Advanced (auto-configured)" }),
      h("div", { class: "tg-adv-body" }, advFields),
    ]),
    probeHost,
  ]);
}

function renderConfigTab(wrap, ctx) {
  const { state, api, toast } = ctx;
  const status = state.telegramStatus || { providers: [], config: {} };
  const providers = status.providers || [];
  const cfg = status.config || {};
  const aiCfg = cfg.ai || {};

  const saveConfigAndKey = async (prov, { endpoint, keyValue, extraSec } = {}) => {
    try {
      const trimmedKey = String(keyValue || "").trim();
      if (trimmedKey && prov.key_env) {
        await api("/api/keys", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ keys: { [prov.key_env]: trimmedKey } }),
        });
      }
      const sec = { ...(extraSec || {}) };
      if (endpoint !== undefined) sec.endpoint = endpoint;
      if (!("auth_header" in sec)) {
        if (prov.id === "tgstat") sec.auth_header = "query_token";
        else if (prov.id === "tgden") sec.auth_header = trimmedKey ? "bearer" : (prov.config?.auth_header || "none");
        else if (prov.id === "tgscan") sec.auth_header = trimmedKey ? "bearer" : (prov.config?.auth_header || "none");
        else sec.auth_header = prov.config?.auth_header || "bearer";
      }
      if (Object.keys(sec).length) {
        const res = await api("/api/telegram/config", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ [prov.id]: sec }),
        });
        state.telegramStatus = res.status;
      } else {
        await ctx.refreshTelegram?.();
      }
      if (trimmedKey) await ctx.refreshTelegram?.();
      state.tgFocusProvider = "";
      toast(`Saved ${prov.name}.`, "ok");
      ctx.renderMain();
    } catch (e) {
      toast(e.message, "err");
    }
  };

  const saveConfig = async (patch, msg = "Saved Telegram settings.") => {
    try {
      const res = await api("/api/telegram/config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(patch),
      });
      state.telegramStatus = res.status;
      toast(msg, "ok");
      ctx.renderMain();
    } catch (e) {
      toast(e.message, "err");
    }
  };

  const byTier = (tierSet) => providers.filter((p) => tierSet.has(p.tier || (p.browser_only ? "browser" : p.key_required ? "byok" : "keyless")));
  const groups = [
    { title: "Ready Without API Key", note: "Work immediately with zero scraping.", items: byTier(new Set(["browser", "keyless"])) },
    { title: "Official Cloud APIs (BYOK)", note: "Bring your own API key and official endpoint.", items: byTier(new Set(["byok"])) },
    { title: "Self-Hosted Search Engine", note: "Connect your own tgscan deployment or compatible API.", items: byTier(new Set(["self_hosted"])) },
  ];

  for (const grp of groups) {
    if (!grp.items.length) continue;
    wrap.appendChild(h("div", { class: "tg-section-head" }, [
      h("h3", { class: "tg-section-title", text: grp.title }),
      h("span", { class: "field-help", text: grp.note }),
    ]));
    wrap.appendChild(h("div", { class: "tg-config-grid" },
      grp.items.map((prov) => buildConnectorCard(prov, status, ctx, saveConfigAndKey)),
    ));
  }

  // Optional AI Synthesis panel (OFF by default)
  const aiToggle = h("input", {
    type: "checkbox",
    checked: Boolean(aiCfg.enabled),
    onChange: (e) => saveConfig({ ai: { enabled: e.target.checked } }, e.target.checked ? "Telegram AI synthesis enabled (manual button only)." : "Telegram AI synthesis disabled."),
  });
  const aiProvSel = h("select", { class: "select" }, [
    ["ollama", "Local Ollama (loopback only)"],
    ["byok", "BYOK OpenAI-compatible (reuses VLM_API_KEY)"],
  ].map(([v, l]) => h("option", { value: v, text: l, selected: (aiCfg.provider || "ollama") === v })));
  const olUrlIn = h("input", { class: "input mono", value: aiCfg.ollama_url || "http://127.0.0.1:11434" });
  const olModIn = h("input", { class: "input mono", value: aiCfg.ollama_model || "qwen3-vl:2b" });
  const bkUrlIn = h("input", { class: "input mono", value: aiCfg.byok_endpoint || "https://api.openai.com/v1/chat/completions" });
  const bkModIn = h("input", { class: "input mono", value: aiCfg.byok_model || "gpt-4o-mini" });

  wrap.appendChild(h("div", { class: "tg-section-head" }, [
    h("h3", { class: "tg-section-title", text: "Optional AI Summary" }),
    h("span", { class: "field-help", text: "Off by default; runs only when you click AI Summary." }),
  ]));
  wrap.appendChild(h("div", { class: "panel", style: "margin-bottom:14px;" }, [
    h("div", { class: "panel-header" }, [
      h("h3", { class: "panel-title", text: "Optional BYOK / Local AI Synthesis (OFF by Default)" }),
      h("span", { class: `badge ${aiCfg.enabled ? "badge-ok" : "badge-neutral"}`, text: aiCfg.enabled ? "ON (manual)" : "OFF" }),
    ]),
    h("label", { class: "switch-row" }, [
      h("span", { text: "Enable manual AI summary button on Telegram search results (never runs automatically)" }),
      aiToggle,
    ]),
    h("div", { style: "display:grid; grid-template-columns:repeat(auto-fit, minmax(220px,1fr)); gap:10px; margin-top:10px;" }, [
      h("div", { class: "field" }, [h("label", { text: "Provider" }), aiProvSel]),
      h("div", { class: "field" }, [h("label", { text: "Ollama URL (loopback)" }), olUrlIn]),
      h("div", { class: "field" }, [h("label", { text: "Ollama Model Tag" }), olModIn]),
      h("div", { class: "field" }, [h("label", { text: "BYOK Endpoint (HTTPS)" }), bkUrlIn]),
      h("div", { class: "field" }, [h("label", { text: "BYOK Model" }), bkModIn]),
    ]),
    h("div", { style: "display:flex; gap:10px; align-items:center; flex-wrap:wrap;" }, [
      h("button", {
        class: "btn btn-primary btn-sm",
        type: "button",
        text: "Save AI Settings",
        onClick: () => saveConfig({
          ai: {
            provider: aiProvSel.value,
            ollama_url: olUrlIn.value.trim(),
            ollama_model: olModIn.value.trim(),
            byok_endpoint: bkUrlIn.value.trim(),
            byok_model: bkModIn.value.trim(),
          },
        }, "Saved AI synthesis settings."),
      }),
      h("span", { class: "field-help", text: `VLM_API_KEY configured: ${status.ai_key_configured ? "yes" : "no"}` }),
    ]),
  ]));

  wrap.appendChild(h("div", { class: "sec-warn-banner" }, [
    h("strong", { text: "Compliance & Licensing: " }),
    "No scraping, no CAPTCHA bypass, no spoofed headers, and no guessed private endpoints. tgscan is GPL-3.0 self-hosted. Telegago uses public Google CSE links in your browser (Google Custom Search JSON API is deprecated and shuts down Jan 1, 2027). TGStat uses official https://api.tgstat.ru with ?token= and free /usage/stat check. Telemetry and ChatCrawler are proprietary BYOK services. tgden client (JustJuice55/tgden-api) is MIT licensed.",
  ]));
}

function renderTelegagoPanel(ctx, status, prov, executeSearch) {
  const { state, copyText, toast } = ctx;
  const scope = state.tgDorkScope || "all";
  const qIn = h("input", {
    class: "input mono",
    style: "flex:1; min-width:220px;",
    type: "text",
    placeholder: "Topic, channel name, or keyword…",
    value: state.tgQuery,
  });
  const exactIn = h("input", {
    class: "input mono",
    type: "text",
    placeholder: "Exact phrase (optional)",
    value: state.tgDorkExact || "",
  });
  const excludeIn = h("input", {
    class: "input mono",
    type: "text",
    placeholder: "Exclude words (e.g. spam casino)",
    value: state.tgDorkExclude || "",
  });
  const langSel = h("select", { class: "select", style: "max-width:130px;" }, [
    ["", "Any lang"],
    ["ru", "RU"],
    ["en", "EN"],
    ["uz", "UZ"],
    ["uk", "UK"],
    ["de", "DE"],
    ["fr", "FR"],
    ["ar", "AR"],
  ].map(([v, l]) => h("option", { value: v, text: l, selected: (state.tgDorkLang || "") === v })));

  const previewCode = h("code", { class: "mono tg-dork-code", "data-i18n-skip": "1" });
  const launchRow = h("div", { class: "tg-dork-actions" });

  const syncPreview = () => {
    const built = buildDorkPreview({
      query: state.tgQuery,
      scope: state.tgDorkScope,
      exact: state.tgDorkExact,
      exclude: state.tgDorkExclude,
      lang: state.tgDorkLang,
    });
    previewCode.textContent = built.dorkQuery;
    launchRow.innerHTML = "";
    launchRow.append(
      extLink(built.urls.telegago, "Open Telegago CSE", { small: false }),
      extLink(built.urls.google, "Google", { small: true }),
      extLink(built.urls.ddg, "DuckDuckGo", { small: true }),
      extLink(built.urls.yandex, "Yandex", { small: true }),
      extLink(built.urls.bing, "Bing", { small: true }),
      h("button", {
        class: "btn btn-secondary btn-sm",
        type: "button",
        text: "Copy Dork",
        onClick: async () => {
          const ok = await copyText(built.dorkQuery);
          toast(ok ? "Copied dork query." : "Copy failed.", ok ? "ok" : "err");
        },
      }),
      h("button", {
        class: "btn btn-primary btn-sm",
        type: "button",
        disabled: state.tgBusy,
        text: state.tgBusy ? "Saving…" : "Save Links to History",
        onClick: () => executeSearch(["telegago"], {
          telegago: built.scope,
        }, {
          exact: state.tgDorkExact,
          exclude: state.tgDorkExclude,
          lang: state.tgDorkLang,
        }),
      }),
    );
  };

  qIn.addEventListener("input", (e) => { state.tgQuery = e.target.value; syncPreview(); });
  exactIn.addEventListener("input", (e) => { state.tgDorkExact = e.target.value; syncPreview(); });
  excludeIn.addEventListener("input", (e) => { state.tgDorkExclude = e.target.value; syncPreview(); });
  langSel.addEventListener("change", (e) => { state.tgDorkLang = e.target.value; syncPreview(); });

  syncPreview();

  const cat = getCategoryById(status, "channel_discovery");
  return h("div", { class: "panel tg-workspace-panel" }, [
    h("div", { class: "panel-header" }, [
      h("div", { style: "display:flex; align-items:center; gap:8px; flex-wrap:wrap;" }, [
        h("span", { class: "tg-cat-dot", style: `background:${cat?.color || "#26a269"};` }),
        h("h3", { class: "panel-title", text: "Channel Discovery" }),
        h("span", { class: "badge badge-neutral", text: "Telegago" }),
        providerStatusBadge(prov),
      ]),
      extLink(prov?.website_url || `https://cse.google.com/cse?cx=${TELEGAGO_CSE_ID}`, "Telegago CSE", { small: true }),
    ]),
    h("div", { class: "tg-mode-pills" }, (prov?.modes || []).map((m) =>
      h("button", {
        class: `chip${scope === m.id ? " active" : ""}`,
        type: "button",
        text: m.label,
        onClick: () => {
          state.tgDorkScope = m.id;
          state.tgModes.telegago = m.id;
          ctx.renderMain();
        },
      }),
    )),
    h("form", {
      style: "display:flex; flex-direction:column; gap:10px; margin-top:10px;",
      onSubmit: (e) => {
        e.preventDefault();
        executeSearch(["telegago"], { telegago: state.tgDorkScope || "all" }, {
          exact: state.tgDorkExact,
          exclude: state.tgDorkExclude,
          lang: state.tgDorkLang,
        });
      },
    }, [
      h("div", { style: "display:flex; gap:8px; flex-wrap:wrap; align-items:center;" }, [qIn, langSel]),
      h("div", { style: "display:grid; grid-template-columns:repeat(auto-fit, minmax(210px,1fr)); gap:8px;" }, [exactIn, excludeIn]),
    ]),
    h("div", { class: "tg-dork-box" }, [
      h("div", { class: "field-help", text: "Generated Google dork query" }),
      previewCode,
    ]),
    launchRow,
    h("div", { class: "field-help", style: "margin-top:8px;" }, [
      "Zero scraping and no CAPTCHA risk: links open directly in your browser. Google Custom Search JSON API closes Jan 1, 2027.",
    ]),
  ]);
}

function renderSingleApiPanel(ctx, status, cat, prov, executeSearch) {
  const { state } = ctx;
  const isBasic = state.uiMode === "basic";
  const mode = state.tgModes[prov.id] || prov.modes?.[0]?.id || "";
  const needsChannelFirst = prov.id === "tgstat" && TGSTAT_CHANNEL_MODES.has(mode);
  const needsUsernameFirst = (prov.id === "tgden" && (mode === "channel-posts" || mode === "lookup"));
  const isAuthorFirst = prov.id === "chatcrawler";

  const queryIn = h("input", {
    class: "input mono",
    style: "flex:1; min-width:220px;",
    type: "text",
    placeholder: prov.id === "telemetry"
      ? 'Keyword, boolean query (e.g. "cybersecurity" AND leak), or topic…'
      : (prov.id === "tgscan"
          ? "Search phrase across Telegram messages…"
          : (isAuthorFirst
              ? "Author @handle or user ID…"
              : (needsChannelFirst || needsUsernameFirst
                  ? "@channel_username or t.me/channel…"
                  : "Topic, keyword, or @username…"))),
    value: isAuthorFirst ? (state.tgAuthor || state.tgQuery) : (needsChannelFirst ? (state.tgChannel || state.tgQuery) : state.tgQuery),
    onInput: (e) => {
      const val = e.target.value;
      if (isAuthorFirst) state.tgAuthor = val;
      else if (needsChannelFirst) state.tgChannel = val;
      else state.tgQuery = val;
    },
  });

  const extraIn = (isAuthorFirst || needsChannelFirst)
    ? h("input", {
        class: "input mono",
        style: "max-width:260px;",
        type: "text",
        placeholder: isAuthorFirst ? "Optional keyword filter…" : "Optional keyword…",
        value: state.tgQuery,
        onInput: (e) => { state.tgQuery = e.target.value; },
      })
    : null;

  const limIn = h("input", {
    class: "input mono",
    style: "width:78px;",
    type: "number",
    min: 1,
    max: 100,
    value: state.tgLimit,
    onInput: (e) => { state.tgLimit = Math.max(1, Math.min(100, Number(e.target.value) || 20)); },
  });
  const caseSel = h("select", { class: "select", style: "max-width:210px;", onChange: (e) => { state.tgCaseId = e.target.value; } }, [
    h("option", { value: "", text: "No case (standalone)" }),
    ...(state.cases || []).map((c) => h("option", { value: c.id, text: `Case: ${c.title}`, selected: state.tgCaseId === c.id })),
  ]);

  const submitSingle = () => {
    const rawPrimary = queryIn.value.trim();
    const detected = detectTgHandleInput(rawPrimary);
    if (isAuthorFirst) {
      state.tgAuthor = detected ? `@${detected}` : rawPrimary;
    } else if (needsChannelFirst) {
      state.tgChannel = detected ? `@${detected}` : rawPrimary;
    } else {
      state.tgQuery = rawPrimary;
      if (detected) state.tgChannel = `@${detected}`;
    }
    executeSearch([prov.id], { [prov.id]: mode });
  };

  return h("div", { class: "panel tg-workspace-panel" }, [
    h("div", { class: "panel-header" }, [
      h("div", { style: "display:flex; align-items:center; gap:8px; flex-wrap:wrap;" }, [
        h("span", { class: "tg-cat-dot", style: `background:${cat.color};` }),
        h("h3", { class: "panel-title", text: cat.name }),
        h("span", { class: "badge badge-neutral", text: prov.name }),
        providerStatusBadge(prov),
      ]),
      h("div", { style: "display:flex; gap:6px; flex-wrap:wrap; align-items:center;" }, [
        prov.source_url ? sourceCodeLink(prov.source_url, "Code") : null,
        extLink(prov.website_url, "Platform", { small: true }),
        !prov.ready
          ? h("button", {
              class: "btn btn-secondary btn-sm",
              type: "button",
              text: "Configure",
              onClick: () => {
                state.tgFocusProvider = prov.id;
                state.tgTab = "config";
                ctx.renderMain();
              },
            })
          : null,
      ]),
    ]),

    !prov.ready
      ? h("div", { class: "tg-setup-callout" }, [
          h("span", {
            text: !prov.endpoint_configured
              ? `Add your official ${prov.name} API endpoint before querying.`
              : `Add ${prov.key_env} before querying ${prov.name}.`,
          }),
          h("button", {
            class: "btn btn-primary btn-sm",
            type: "button",
            text: `Configure ${prov.name}`,
            onClick: () => {
              state.tgFocusProvider = prov.id;
              state.tgTab = "config";
              ctx.renderMain();
            },
          }),
        ])
      : null,

    h("div", { class: "tg-mode-pills" }, (prov.modes || []).map((m) =>
      h("button", {
        class: `chip${mode === m.id ? " active" : ""}`,
        type: "button",
        text: m.label,
        onClick: () => {
          state.tgModes[prov.id] = m.id;
          ctx.renderMain();
        },
      }),
    )),

    h("form", {
      style: "display:flex; flex-direction:column; gap:10px; margin-top:10px;",
      onSubmit: (e) => { e.preventDefault(); submitSingle(); },
    }, [
      h("div", { style: "display:flex; gap:8px; flex-wrap:wrap; align-items:center;" }, [
        queryIn,
        extraIn && !isBasic ? extraIn : null,
        !isBasic ? limIn : null,
        !isBasic ? caseSel : null,
        h("button", { class: "btn btn-primary", type: "submit", disabled: state.tgBusy, text: state.tgBusy ? "Searching…" : "Run Search" }),
      ]),
      prov.id === "telemetry"
        ? h("div", { style: "display:flex; gap:6px; flex-wrap:wrap; align-items:center;" }, [
            h("span", { class: "field-help", text: "Boolean helpers:" }),
            ...["AND", "OR", "NOT", '""', "channel:"].map((op) =>
              h("button", {
                class: "chip mono",
                type: "button",
                text: op,
                onClick: () => {
                  const cur = queryIn.value;
                  queryIn.value = cur ? `${cur} ${op === '""' ? '"exact phrase"' : op}` : (op === '""' ? '"exact phrase"' : op);
                  state.tgQuery = queryIn.value;
                  queryIn.focus();
                },
              }),
            ),
          ])
        : null,
    ]),
  ]);
}

function renderMultiSearchPanel(ctx, status, providers, executeSearch) {
  const { state, toast } = ctx;
  const isBasic = state.uiMode === "basic";
  const readyApiIds = providers.filter((p) => p.is_api && p.ready).map((p) => p.id);

  const queryIn = h("input", {
    class: "input mono",
    style: "flex:1; min-width:240px;",
    type: "text",
    placeholder: isBasic
      ? "Enter @username, t.me/channel, or keyword…"
      : 'Keyword, boolean query (e.g. "cybersecurity" AND leak), or topic…',
    value: state.tgQuery,
    onInput: (e) => { state.tgQuery = e.target.value; },
  });
  const authorIn = h("input", {
    class: "input mono",
    type: "text",
    placeholder: "Author @handle (ChatCrawler)",
    value: state.tgAuthor,
    onInput: (e) => { state.tgAuthor = e.target.value; },
  });
  const channelIn = h("input", {
    class: "input mono",
    type: "text",
    placeholder: "Channel @username (tgden / TGStat)",
    value: state.tgChannel,
    onInput: (e) => { state.tgChannel = e.target.value; },
  });
  const limIn = h("input", {
    class: "input mono",
    style: "width:78px;",
    type: "number",
    min: 1,
    max: 100,
    value: state.tgLimit,
    onInput: (e) => { state.tgLimit = Math.max(1, Math.min(100, Number(e.target.value) || 20)); },
  });
  const caseSel = h("select", { class: "select", style: "max-width:210px;", onChange: (e) => { state.tgCaseId = e.target.value; } }, [
    h("option", { value: "", text: "No case (standalone)" }),
    ...(state.cases || []).map((c) => h("option", { value: c.id, text: `Case: ${c.title}`, selected: state.tgCaseId === c.id })),
  ]);

  const runMulti = () => {
    const rawQ = queryIn.value.trim();
    const detected = detectTgHandleInput(rawQ);
    let selected;
    let modeMap = { ...state.tgModes };
    if (isBasic) {
      selected = readyApiIds.length ? [...readyApiIds] : ["tgden"];
      if (!selected.includes("telegago")) selected.push("telegago");
      if (detected) {
        state.tgAuthor = `@${detected}`;
        state.tgChannel = `@${detected}`;
        modeMap = {
          tgscan: "messages",
          telegago: "channels",
          tgstat: "channel_stat",
          telemetry: "fulltext",
          tgden: "lookup",
          chatcrawler: "author_posts",
        };
      } else {
        modeMap = {
          tgscan: "messages",
          telegago: "all",
          tgstat: "posts_search",
          telemetry: "fulltext",
          tgden: "groups",
          chatcrawler: "author_posts",
        };
      }
    } else {
      selected = Object.entries(state.tgSelected).filter(([, on]) => on).map(([id]) => id);
      if (detected && !state.tgAuthor.trim() && !state.tgChannel.trim()) {
        state.tgAuthor = `@${detected}`;
        state.tgChannel = `@${detected}`;
      }
    }
    if (!selected.length) {
      toast("Select at least one provider.", "err");
      return;
    }
    executeSearch(selected, modeMap, {
      exact: state.tgDorkExact,
      exclude: state.tgDorkExclude,
      lang: state.tgDorkLang,
    });
  };

  return h("div", { class: "panel tg-workspace-panel" }, [
    h("div", { class: "panel-header" }, [
      h("div", { style: "display:flex; align-items:center; gap:8px; flex-wrap:wrap;" }, [
        h("h3", { class: "panel-title", text: "Multi-Source Sweep" }),
        h("span", { class: "badge badge-neutral", text: `${readyApiIds.length} API ready + Telegago` }),
      ]),
      h("button", {
        class: "btn btn-ghost btn-sm",
        type: "button",
        text: "Configure Connectors",
        onClick: () => { state.tgTab = "config"; ctx.renderMain(); },
      }),
    ]),

    !isBasic
      ? h("div", { class: "tg-sweep-pills" }, providers.map((p) => {
          const cat = getCategoryForProvider(status, p.id);
          const on = Boolean(state.tgSelected[p.id]);
          return h("label", { class: `tg-sweep-pill${on ? " active" : ""}` }, [
            h("input", {
              type: "checkbox",
              checked: on,
              onChange: (e) => { state.tgSelected[p.id] = e.target.checked; ctx.renderMain(); },
            }),
            cat ? h("span", { class: "tg-cat-dot", style: `background:${cat.color};` }) : null,
            h("span", { style: "font-weight:600; color:var(--text-dark);", text: p.name }),
            h("span", { class: "field-help", text: cat?.name || "" }),
            h("span", { class: `tg-mini-dot ${p.ready ? (p.browser_only ? "dot-info" : "dot-ok") : "dot-muted"}` }),
          ]);
        }))
      : null,

    h("form", {
      style: `display:flex; flex-direction:column; gap:10px;${isBasic ? "" : " margin-top:10px;"}`,
      onSubmit: (e) => { e.preventDefault(); runMulti(); },
    }, [
      h("div", { style: "display:flex; gap:8px; flex-wrap:wrap; align-items:center;" }, [
        queryIn,
        !isBasic ? limIn : null,
        !isBasic ? caseSel : null,
        h("button", { class: "btn btn-primary", type: "submit", disabled: state.tgBusy, text: state.tgBusy ? "Searching…" : "Run Search" }),
      ]),
      !isBasic
        ? h("div", { style: "display:grid; grid-template-columns:repeat(auto-fit, minmax(220px,1fr)); gap:8px;" }, [authorIn, channelIn])
        : null,
      isBasic
        ? h("div", { class: "field-help", text: `Searches ${readyApiIds.length} ready connector(s) automatically. Handles (@name / t.me/name) and keywords are detected automatically.` })
        : h("div", { style: "display:flex; gap:6px; flex-wrap:wrap; align-items:center;" }, [
            h("span", { class: "field-help", text: "Boolean helpers:" }),
            ...["AND", "OR", "NOT", '""', "channel:"].map((op) =>
              h("button", {
                class: "chip mono",
                type: "button",
                text: op,
                onClick: () => {
                  const cur = queryIn.value;
                  queryIn.value = cur ? `${cur} ${op === '""' ? '"exact phrase"' : op}` : (op === '""' ? '"exact phrase"' : op);
                  state.tgQuery = queryIn.value;
                  queryIn.focus();
                },
              }),
            ),
          ]),
    ]),
  ]);
}

function renderResultsPanel(ctx, status, activeRun) {
  const { state, api, toast } = ctx;
  const pStatuses = activeRun.provider_statuses || {};
  const allItems = activeRun.results || [];
  const activeFilter = state.tgResultFilter || "all";

  const provCounts = new Map();
  for (const it of allItems) {
    provCounts.set(it.provider, (provCounts.get(it.provider) || 0) + 1);
  }
  const filteredItems = activeFilter === "all"
    ? allItems
    : allItems.filter((it) => it.provider === activeFilter);

  const failedEntries = Object.entries(pStatuses).filter(([, st]) => st.status !== "ok");

  return h("div", { class: "panel", style: "margin-bottom:14px;" }, [
    h("div", { class: "panel-header" }, [
      h("div", { style: "display:flex; align-items:center; gap:8px; flex-wrap:wrap;" }, [
        h("h3", { class: "panel-title", text: `Results · ${activeRun.query || activeRun.author || activeRun.channel}` }),
        h("span", { class: `badge ${activeRun.status === "completed" ? "badge-ok" : activeRun.status === "failed" ? "badge-err" : "badge-warn"}`, text: `${activeRun.status} · ${allItems.length} hits · ${activeRun.duration_s}s` }),
      ]),
      h("div", { style: "display:flex; gap:6px; flex-wrap:wrap;" }, [
        h("a", { class: "btn btn-secondary btn-sm", href: `/api/telegram/runs/${activeRun.id}/export?format=csv`, download: "", text: "Export CSV" }),
        h("a", { class: "btn btn-secondary btn-sm", href: `/api/telegram/runs/${activeRun.id}/export?format=json`, download: "", text: "Export JSON" }),
        h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "View Relations", onClick: () => { state.tgTab = "relations"; ctx.renderMain(); } }),
        h("button", {
          class: "btn btn-secondary btn-sm",
          type: "button",
          disabled: !status.config?.ai?.enabled || !allItems.length,
          title: status.config?.ai?.enabled ? "Manually synthesize results with BYOK/Ollama AI" : "Enable AI Synthesis in Connectors & AI first",
          text: "AI Summary",
          onClick: async (e) => {
            const btn = e.currentTarget;
            btn.disabled = true;
            try {
              toast("Running manual AI synthesis…", "info");
              const res = await api(`/api/telegram/runs/${activeRun.id}/synthesize`, { method: "POST", timeoutMs: 100000 });
              state.activeTelegramRun = res.run;
              toast("AI synthesis complete.", "ok");
              ctx.renderMain();
            } catch (err) {
              toast(err.message, "err");
              btn.disabled = false;
            }
          },
        }),
      ]),
    ]),

    h("div", { class: "tg-status-strip" },
      Object.entries(pStatuses).map(([pid, st]) =>
        h("span", {
          class: `badge ${st.status === "ok" ? "badge-ok" : st.status === "error" ? "badge-err" : "badge-warn"}`,
          title: st.error || "",
          text: st.status === "ok" ? `${pid}: ${st.result_count}` : `${pid}: ${st.status}`,
        }),
      ),
    ),

    failedEntries.length
      ? h("div", { class: "tg-err-list" }, failedEntries.map(([pid, st]) =>
          h("div", { class: "field-help" }, [
            h("strong", { text: `${pid}: ` }),
            st.error || "Not configured.",
          ]),
        ))
      : null,

    activeRun.ai_synthesis
      ? h("div", { class: "geo-vlm-result", "data-i18n-skip": "1", style: "margin-bottom:12px;" }, [
          h("div", { class: "field-help mono", style: "margin-bottom:4px;", text: `AI Summary · ${activeRun.ai_synthesis.provider} (${activeRun.ai_synthesis.model}) · ${activeRun.ai_synthesis.duration_s}s` }),
          h("div", { style: "white-space:pre-wrap; font-size:calc(13px * var(--font-scale)); line-height:1.45;", text: activeRun.ai_synthesis.summary }),
        ])
      : null,

    provCounts.size > 1
      ? h("div", { class: "filter-bar", style: "margin-bottom:10px;" }, [
          h("button", {
            class: `chip${activeFilter === "all" ? " active" : ""}`,
            type: "button",
            text: `All (${allItems.length})`,
            onClick: () => { state.tgResultFilter = "all"; ctx.renderMain(); },
          }),
          ...[...provCounts.entries()].map(([pid, cnt]) => {
            const cat = getCategoryForProvider(status, pid);
            return h("button", {
              class: `chip${activeFilter === pid ? " active" : ""}`,
              type: "button",
              onClick: () => { state.tgResultFilter = pid; ctx.renderMain(); },
            }, [
              cat ? h("span", { class: "tg-cat-dot", style: `background:${cat.color};` }) : null,
              h("span", { text: `${cat?.name || pid} (${cnt})` }),
            ]);
          }),
        ])
      : null,

    !filteredItems.length
      ? h("div", { class: "field-help", text: "No normalized items returned. Configure endpoints or API keys in Connectors & AI, or use Channel Discovery (Telegago)." })
      : h("div", { class: "table-wrap" }, [
          h("table", {}, [
            h("thead", {}, [h("tr", {}, ["Category", "Result & Metrics", "Links & Mentions", "Source"].map((l) => h("th", { text: l })))]),
            h("tbody", {}, filteredItems.map((it) => {
              const url = safeUrl(it.target_url);
              const cat = getCategoryForProvider(status, it.provider);
              return h("tr", {}, [
                h("td", {}, [
                  h("div", { class: "tg-table-cat" }, [
                    cat ? h("span", { class: "tg-cat-dot", style: `background:${cat.color};` }) : null,
                    h("span", { class: "badge badge-neutral", text: it.category_name || cat?.name || it.kind || "hit" }),
                  ]),
                ]),
                h("td", { style: "word-break:break-word;", "data-i18n-skip": "1" }, [
                  url ? extLink(url, it.title, { small: false }) : h("strong", { style: "color:var(--text-dark);", text: it.title }),
                  renderStatsChips(it),
                  it.meta ? h("div", { class: "field-help mono", text: it.meta }) : null,
                  it.snippet ? h("div", { class: "field-help", style: "margin-top:3px; line-height:1.4;", text: it.snippet.slice(0, 260) }) : null,
                ]),
                h("td", {}, [
                  h("div", { class: "links-inline-row" }, [
                    ...(it.mentions || []).slice(0, 4).map((m) => {
                      const handle = String(m || "").replace(/^@/, "").trim();
                      return handle ? extLink(`https://t.me/${encodeURIComponent(handle)}`, `@${handle}`, { small: true }) : null;
                    }),
                    ...(it.entities || []).filter((e) => e.type === "domain").slice(0, 2).map((e) => h("span", { class: "badge badge-neutral mono", text: e.value })),
                    (() => {
                      if (!ctx.pivotToFind) return null;
                      const firstDom = (it.entities || []).find((e) => e.type === "domain");
                      const firstMail = (it.entities || []).find((e) => e.type === "email");
                      if (it.handle) {
                        return h("button", { class: "btn btn-ghost btn-sm", type: "button", text: "Pivot in Find", onClick: () => ctx.pivotToFind({ goal: "usernames", target: it.handle, caseId: activeRun.case_id || "" }) });
                      }
                      if (firstMail) {
                        return h("button", { class: "btn btn-ghost btn-sm", type: "button", text: "Pivot in Find", onClick: () => ctx.pivotToFind({ goal: "emails", target: firstMail.value, caseId: activeRun.case_id || "" }) });
                      }
                      if (firstDom) {
                        return h("button", { class: "btn btn-ghost btn-sm", type: "button", text: "Pivot in Find", onClick: () => ctx.pivotToFind({ goal: "domain_intel", target: firstDom.value, caseId: activeRun.case_id || "" }) });
                      }
                      return null;
                    })(),
                  ]),
                ]),
                h("td", {}, [
                  h("span", { class: "badge badge-neutral", text: `${it.provider_name} · ${it.kind}` }),
                  it.source_urls?.length ? renderSourceLinksRow(it.source_urls, true) : null,
                ]),
              ]);
            })),
          ]),
        ]),
  ]);
}

export function renderTelegramView(container, ctx, animate = false) {
  const { state, api, toast, renderSubHero } = ctx;
  state.tgTab = state.tgTab || "search";
  state.tgCategory = state.tgCategory || "all";
  state.tgSelected = state.tgSelected || {
    tgscan: true,
    telegago: true,
    tgstat: true,
    telemetry: true,
    tgden: true,
    chatcrawler: true,
  };
  for (const id of ["tgscan", "telegago", "tgstat", "telemetry", "tgden", "chatcrawler"]) {
    if (!(id in state.tgSelected)) state.tgSelected[id] = true;
  }
  state.tgModes = state.tgModes || {
    tgscan: "messages",
    telegago: "all",
    tgstat: "channel_stat",
    telemetry: "fulltext",
    tgden: "groups",
    chatcrawler: "author_posts",
  };
  if (!state.tgModes.tgscan) state.tgModes.tgscan = "messages";
  if (!state.tgModes.telegago) state.tgModes.telegago = "all";
  if (!state.tgModes.tgstat) state.tgModes.tgstat = "channel_stat";
  state.tgQuery = state.tgQuery ?? "";
  state.tgAuthor = state.tgAuthor ?? "";
  state.tgChannel = state.tgChannel ?? "";
  state.tgDorkScope = state.tgDorkScope || "all";
  state.tgDorkExact = state.tgDorkExact ?? "";
  state.tgDorkExclude = state.tgDorkExclude ?? "";
  state.tgDorkLang = state.tgDorkLang ?? "";
  state.tgResultFilter = state.tgResultFilter || "all";
  state.tgLimit = state.tgLimit || 20;
  state.tgCaseId = state.tgCaseId ?? "";
  state.tgBusy = Boolean(state.tgBusy);

  const status = state.telegramStatus || { categories: DEFAULT_CATEGORIES, providers: [], config: {} };
  const categories = getCategories(status);
  const providers = status.providers || [];
  const provMap = Object.fromEntries(providers.map((p) => [p.id, p]));
  const activeRun = state.activeTelegramRun;
  const apiProvs = providers.filter((p) => p.is_api !== false);
  const readyApiCount = apiProvs.filter((p) => p.ready).length;

  container.appendChild(renderSubHero(
    "Telegram Intelligence",
    "Organized into 6 clear tasks: Search Engine (tgscan), Channel Discovery (Telegago), Channel Analytics (TGStat), Message Intelligence (Telemetry), Group Discovery (tgden), and Author Intelligence (ChatCrawler).",
    h("div", { style: "display:flex; gap:6px; flex-wrap:wrap;" }, [
      h("span", { class: `badge ${readyApiCount ? "badge-ok" : "badge-neutral"}`, text: `${readyApiCount}/${apiProvs.length || 5} API ready` }),
      h("span", { class: "badge badge-info", text: "Telegago Ready" }),
      h("span", { class: "badge badge-neutral", text: "Zero scraping · BYOK" }),
      sourceCodeLink("https://github.com/JustJuice55/tgden-api", "tgden-api (MIT)"),
    ]),
  ));

  const wrap = h("div", { class: `page-wrap${animate ? " view-enter" : ""}` });
  const tabs = [
    ["search", "Workspace", "search"],
    ["relations", `Relations (${(activeRun?.graph?.nodes || []).length > 1 ? activeRun.graph.nodes.length - 1 : 0})`, "graph"],
    ["config", "Connectors & AI", "key"],
    ["history", `History (${(state.telegramRuns || []).length})`, "history"],
  ];
  wrap.appendChild(h("div", { class: "tab-bar" }, tabs.map(([id, label, ic]) =>
    h("button", {
      class: `tab-btn${state.tgTab === id ? " active" : ""}`,
      type: "button",
      onClick: () => {
        state.tgTab = id;
        if (id !== "config") state.tgFocusProvider = "";
        ctx.renderMain();
      },
    }, [icon(ic, 13), h("span", { text: label })]),
  )));

  if (state.tgTab === "config") {
    renderConfigTab(wrap, ctx);
    container.appendChild(wrap);
    return;
  }

  if (state.tgTab === "relations") {
    wrap.appendChild(buildRelationsWidget(activeRun, ctx));
    container.appendChild(wrap);
    return;
  }

  if (state.tgTab === "history") {
    const runs = state.telegramRuns || [];
    if (!runs.length) {
      wrap.appendChild(h("div", { class: "panel empty-state", text: "No saved Telegram runs yet." }));
    } else {
      wrap.appendChild(h("div", { class: "table-wrap" }, [
        h("table", {}, [
          h("thead", {}, [h("tr", {}, ["Query", "Classifications", "Hits", "Status", "Started", ""].map((l) => h("th", { text: l })))]),
          h("tbody", {}, runs.map((r) => h("tr", {}, [
            h("td", { class: "mono", style: "font-weight:600; color:var(--text-dark);", text: r.query || "—" }),
            h("td", {}, [
              h("div", { class: "links-inline-row" }, (r.providers || []).map((pid) => {
                const cat = getCategoryForProvider(status, pid);
                return h("span", { class: "badge badge-neutral" }, [
                  cat ? h("span", { class: "tg-cat-dot", style: `background:${cat.color}; margin-right:4px;` }) : null,
                  h("span", { text: `${cat?.name || pid} · ${pid}` }),
                ]);
              })),
            ]),
            h("td", { class: "mono", text: String(r.result_count || 0) }),
            h("td", {}, [h("span", { class: `badge ${r.status === "completed" ? "badge-ok" : r.status === "failed" ? "badge-err" : "badge-warn"}`, text: r.status })]),
            h("td", { class: "field-help mono", text: formatTimeAgo(r.started_at) }),
            h("td", { style: "white-space:nowrap;" }, [
              h("div", { class: "table-actions" }, [
                h("button", {
                  class: "btn btn-secondary btn-sm",
                  type: "button",
                  text: "Open",
                  onClick: async () => {
                    try {
                      const full = await api(`/api/telegram/runs/${r.id}`);
                      state.activeTelegramRun = full.run;
                      state.activeTelegramRunId = r.id;
                      state.tgResultFilter = "all";
                      state.tgTab = "search";
                      ctx.renderMain();
                    } catch (e) {
                      toast(e.message, "err");
                    }
                  },
                }),
                h("a", { class: "btn btn-ghost btn-sm", href: `/api/telegram/runs/${r.id}/export?format=csv`, download: "", text: "CSV" }),
                h("button", {
                  class: "btn btn-danger btn-sm",
                  type: "button",
                  onClick: async () => {
                    try {
                      await api(`/api/telegram/runs/${r.id}`, { method: "DELETE" });
                      if (state.activeTelegramRunId === r.id) {
                        state.activeTelegramRun = null;
                        state.activeTelegramRunId = null;
                      }
                      await ctx.refreshTelegram();
                      ctx.renderMain();
                    } catch (e) {
                      toast(e.message, "err");
                    }
                  },
                }, [icon("trash", 11)]),
              ]),
            ]),
          ]))),
        ]),
      ]));
    }
    container.appendChild(wrap);
    return;
  }

  // === Workspace Tab ===
  const executeSearch = async (selected, modeMap, dorkOpts = null) => {
    state.tgBusy = true;
    ctx.renderMain();
    try {
      const payload = {
        providers: selected,
        mode_map: modeMap,
        query: state.tgQuery.trim(),
        author: state.tgAuthor.trim(),
        channel: state.tgChannel.trim(),
        limit: state.uiMode === "basic" ? 20 : state.tgLimit,
        case_id: state.uiMode === "basic" ? "" : (state.tgCaseId || ""),
      };
      if (dorkOpts) payload.dork_opts = dorkOpts;
      const res = await api("/api/telegram/search", {
        method: "POST",
        timeoutMs: 60000,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      state.activeTelegramRun = res.run;
      state.activeTelegramRunId = res.run.id;
      state.tgResultFilter = "all";
      await ctx.refreshTelegram();
      const count = (res.run.results || []).length;
      toast(count ? `Found ${count} Telegram result(s).` : "Search finished (check provider statuses below).", count ? "ok" : "warn");
    } catch (e) {
      toast(e.message, "err");
    } finally {
      state.tgBusy = false;
      ctx.renderMain();
    }
  };

  // 1. Classification Matrix
  wrap.appendChild(h("div", { class: "tg-section-head" }, [
    h("h3", { class: "tg-section-title", text: "Select Category" }),
    h("button", {
      class: `chip${state.tgCategory === "all" ? " active" : ""}`,
      type: "button",
      text: "Multi-Source Sweep",
      onClick: () => { state.tgCategory = "all"; ctx.renderMain(); },
    }),
  ]));

  wrap.appendChild(h("div", { class: "tg-cat-grid" }, categories.map((cat) => {
    const prov = provMap[cat.provider_id];
    const active = state.tgCategory === cat.id;
    return h("button", {
      class: `tg-cat-card${active ? " active" : ""}`,
      type: "button",
      style: `--cat-accent:${cat.color};`,
      onClick: () => {
        state.tgCategory = active ? "all" : cat.id;
        ctx.renderMain();
      },
    }, [
      h("div", { class: "tg-cat-top" }, [
        h("div", { class: "tg-cat-icon", style: `color:${cat.color};` }, [icon(CAT_ICONS[cat.id] || "telegram", 16)]),
        providerStatusBadge(prov),
      ]),
      h("div", { class: "tg-cat-name", text: cat.name }),
      h("div", { class: "tg-cat-tool mono", text: prov?.name || cat.provider_id }),
      h("div", { class: "tg-cat-purpose", text: cat.purpose }),
    ]);
  })));

  // 2. Active Category Workspace
  if (state.tgCategory === "channel_discovery") {
    wrap.appendChild(renderTelegagoPanel(ctx, status, provMap.telegago, executeSearch));
  } else if (state.tgCategory !== "all") {
    const cat = getCategoryById(status, state.tgCategory);
    const prov = cat ? provMap[cat.provider_id] : null;
    if (cat && prov) wrap.appendChild(renderSingleApiPanel(ctx, status, cat, prov, executeSearch));
    else wrap.appendChild(renderMultiSearchPanel(ctx, status, providers, executeSearch));
  } else {
    wrap.appendChild(renderMultiSearchPanel(ctx, status, providers, executeSearch));
  }

  // 3. Results Panel
  if (activeRun) {
    wrap.appendChild(renderResultsPanel(ctx, status, activeRun));
  }

  container.appendChild(wrap);
}
