// Dedicated Telegram OSINT module: ChatCrawler (BYOK), Telemetry (BYOK), and tgden (MIT client / hosted MCP).
import { icon } from "/icons.js";
import { extLink, formatTimeAgo, h, renderSourceLinksRow, safeUrl, sourceCodeLink } from "/ui_helpers.js";

const TG_NODE_COLORS = {
  query: "#fea44c",
  channel: "#367bf0",
  username: "#a855f7",
  domain: "#26a269",
  email: "#e5a50a",
  phone: "#ec4899",
  ip: "#06b6d4",
};

function providerStatusBadge(prov) {
  if (prov.ready) return h("span", { class: "badge badge-ok", text: prov.key_required ? "BYOK Ready" : "Ready (MCP)" });
  if (!prov.endpoint_configured) return h("span", { class: "badge badge-neutral", text: "Endpoint Needed" });
  if (prov.key_required && !prov.key_configured) return h("span", { class: "badge badge-warn", text: `Need ${prov.key_env}` });
  return h("span", { class: "badge badge-neutral", text: "Setup" });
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

function renderConfigTab(wrap, ctx) {
  const { state, api, toast } = ctx;
  const status = state.telegramStatus || { providers: [], config: {} };
  const providers = status.providers || [];
  const cfg = status.config || {};
  const aiCfg = cfg.ai || {};

  const saveConfigAndKey = async (prov, { endpoint, keyValue, extraSec } = {}) => {
    try {
      const trimmedKey = String(keyValue || "").trim();
      if (trimmedKey) {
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

  const grid = h("div", { class: "tg-config-grid" });
  for (const prov of providers) {
    const pcfg = prov.config || {};
    const isKeylessAuto = !prov.key_required && prov.endpoint_configured;
    const needsManualEndpoint = prov.key_required && !prov.endpoint_configured;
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
    const methodSel = h("select", { class: "select" }, ["POST", "GET"].map((m) => h("option", { value: m, text: m, selected: (pcfg.method || (prov.id === "tgstat" ? "GET" : "POST")) === m })));
    const authSel = h("select", { class: "select" }, [
      ["bearer", "Authorization: Bearer <KEY>"],
      ["x-api-key", "x-api-key: <KEY>"],
      ["query_token", "?token=<KEY> (TGStat)"],
      ["none", "None (keyless)"],
    ].map(([v, l]) => h("option", { value: v, text: l, selected: (pcfg.auth_header || (prov.id === "tgden" ? "none" : prov.id === "tgstat" ? "query_token" : "bearer")) === v })));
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
      !isKeylessAuto && !needsManualEndpoint ? h("div", { class: "field" }, [h("label", { text: "Endpoint URL" }), epIn]) : null,
      isKeylessAuto ? h("div", { class: "field" }, [h("label", { text: "Endpoint URL" }), epIn]) : null,
      isKeylessAuto ? h("div", { class: "field" }, [h("label", { text: `API Key (optional · ${prov.key_env})` }), keyIn]) : null,
      h("div", { style: "display:grid; grid-template-columns:repeat(auto-fit, minmax(140px,1fr)); gap:8px;" }, [
        trSel ? h("div", { class: "field" }, [h("label", { text: "Transport" }), trSel]) : h("div", { class: "field" }, [h("label", { text: "HTTP Method" }), methodSel]),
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

    grid.appendChild(h("div", { class: "panel tg-provider-card" }, [
      h("div", { class: "panel-header" }, [
        h("div", { style: "display:flex; align-items:center; gap:8px; flex-wrap:wrap;" }, [
          icon("telegram", 14),
          h("h3", { class: "panel-title", text: prov.name }),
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
            h("div", { class: "field" }, [
              h("label", { text: `API Key (${prov.key_env})` }),
              keyIn,
            ]),
            needsManualEndpoint
              ? h("div", { class: "field" }, [
                  h("label", { text: "Official Endpoint URL" }),
                  epIn,
                ])
              : null,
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
    ]));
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

  grid.appendChild(h("div", { class: "panel", style: "grid-column: 1 / -1;" }, [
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

  grid.appendChild(h("div", { class: "sec-warn-banner", style: "grid-column: 1 / -1;" }, [
    h("strong", { text: "Compliance & Licensing: " }),
    "No scraping, no CAPTCHA bypass, no spoofed headers, and no guessed private endpoints. ChatCrawler, Telemetry, and TGStat are proprietary BYOK services (TGStat uses documented official https://api.tgstat.ru with ?token= and free /usage/stat check; free API Stat covers 2 owned channels). tgden client (JustJuice55/tgden-api) is MIT licensed; hosted MCP is queried via stateless JSON-RPC with IP pinning and redirects disabled.",
  ]));

  wrap.appendChild(grid);
}

export function renderTelegramView(container, ctx, animate = false) {
  const { state, api, toast, renderSubHero } = ctx;
  state.tgTab = state.tgTab || "search";
  state.tgSelected = state.tgSelected || { chatcrawler: true, telemetry: true, tgden: true, tgstat: true };
  if (!("tgstat" in state.tgSelected)) state.tgSelected.tgstat = true;
  state.tgModes = state.tgModes || { chatcrawler: "author_posts", telemetry: "fulltext", tgden: "groups", tgstat: "posts_search" };
  if (!state.tgModes.tgstat) state.tgModes.tgstat = "posts_search";
  state.tgQuery = state.tgQuery ?? "";
  state.tgAuthor = state.tgAuthor ?? "";
  state.tgChannel = state.tgChannel ?? "";
  state.tgLimit = state.tgLimit || 20;
  state.tgCaseId = state.tgCaseId ?? "";
  state.tgBusy = Boolean(state.tgBusy);

  const status = state.telegramStatus || { providers: [], config: {} };
  const providers = status.providers || [];
  const activeRun = state.activeTelegramRun;
  const readyCount = providers.filter((p) => p.ready).length;

  container.appendChild(renderSubHero(
    "Telegram Intelligence",
    "ChatCrawler (author posts), Telemetry (boolean full-text & links), tgden (public groups & MCP), and TGStat (official API, mentions/forwards) with BYOK credentials.",
    h("div", { style: "display:flex; gap:6px; flex-wrap:wrap;" }, [
      h("span", { class: `badge ${readyCount ? "badge-ok" : "badge-neutral"}`, text: `${readyCount}/${providers.length || 4} connectors ready` }),
      h("span", { class: "badge badge-neutral", text: "Zero scraping · BYOK" }),
      sourceCodeLink("https://github.com/JustJuice55/tgden-api", "tgden-api (MIT)"),
    ]),
  ));

  const wrap = h("div", { class: `page-wrap${animate ? " view-enter" : ""}` });
  const tabs = [
    ["search", "Search", "search"],
    ["relations", `Relations (${(activeRun?.graph?.nodes || []).length > 1 ? activeRun.graph.nodes.length - 1 : 0})`, "graph"],
    ["config", "BYOK & Models", "key"],
    ["history", `Saved Runs (${(state.telegramRuns || []).length})`, "history"],
  ];
  wrap.appendChild(h("div", { class: "tab-bar" }, tabs.map(([id, label, ic]) =>
    h("button", {
      class: `tab-btn${state.tgTab === id ? " active" : ""}`,
      type: "button",
      onClick: () => { state.tgTab = id; ctx.renderMain(); },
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
          h("thead", {}, [h("tr", {}, ["Query", "Providers", "Hits", "Status", "Started", ""].map((l) => h("th", { text: l })))]),
          h("tbody", {}, runs.map((r) => h("tr", {}, [
            h("td", { class: "mono", style: "font-weight:600; color:var(--text-dark);", text: r.query || "—" }),
            h("td", {}, [h("span", { class: "badge badge-neutral", text: (r.providers || []).join(", ") })]),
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

  // === Search Tab ===
  const isBasic = state.uiMode === "basic";
  const queryIn = h("input", {
    class: "input mono",
    style: "flex:1; min-width:240px;",
    type: "text",
    placeholder: isBasic
      ? "Enter @username, t.me/channel, or keyword…"
      : 'Keyword, boolean query (e.g. "cybersecurity" AND leak), or topic…',
    value: state.tgQuery,
    onInput: (e) => (state.tgQuery = e.target.value),
  });
  const authorIn = h("input", {
    class: "input mono",
    type: "text",
    placeholder: "Author @handle (ChatCrawler)",
    value: state.tgAuthor,
    onInput: (e) => (state.tgAuthor = e.target.value),
  });
  const channelIn = h("input", {
    class: "input mono",
    type: "text",
    placeholder: "Channel @username (tgden / TGStat)",
    value: state.tgChannel,
    onInput: (e) => (state.tgChannel = e.target.value),
  });
  const limIn = h("input", {
    class: "input mono",
    style: "width:78px;",
    type: "number",
    min: 1,
    max: 100,
    value: state.tgLimit,
    onInput: (e) => (state.tgLimit = Math.max(1, Math.min(100, Number(e.target.value) || 20))),
  });
  const caseSel = h("select", { class: "select", style: "max-width:210px;", onChange: (e) => (state.tgCaseId = e.target.value) }, [
    h("option", { value: "", text: "No case (standalone)" }),
    ...(state.cases || []).map((c) => h("option", { value: c.id, text: `Case: ${c.title}`, selected: state.tgCaseId === c.id })),
  ]);

  const runSearch = async () => {
    const rawQ = queryIn.value.trim();
    const detectedHandle = detectTgHandleInput(rawQ);
    let selected;
    let modeMap = { ...state.tgModes };
    let authorVal = isBasic ? "" : authorIn.value.trim();
    let channelVal = isBasic ? "" : channelIn.value.trim();

    if (isBasic) {
      const readyIds = providers.filter((p) => p.ready).map((p) => p.id);
      selected = readyIds.length ? readyIds : ["tgden"];
      if (detectedHandle) {
        authorVal = `@${detectedHandle}`;
        channelVal = `@${detectedHandle}`;
        modeMap = {
          chatcrawler: "author_posts",
          telemetry: "fulltext",
          tgden: "lookup",
          tgstat: "channel_posts",
        };
      } else {
        modeMap = {
          chatcrawler: "author_posts",
          telemetry: "fulltext",
          tgden: "groups",
          tgstat: "posts_search",
        };
      }
    } else {
      selected = Object.entries(state.tgSelected).filter(([, on]) => on).map(([id]) => id);
      if (detectedHandle && !authorVal && !channelVal) {
        authorVal = `@${detectedHandle}`;
        channelVal = `@${detectedHandle}`;
      }
    }
    if (!selected.length) {
      toast("Select at least one provider.", "err");
      return;
    }
    state.tgBusy = true;
    ctx.renderMain();
    try {
      const res = await api("/api/telegram/search", {
        method: "POST",
        timeoutMs: 60000,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          providers: selected,
          mode_map: modeMap,
          query: rawQ,
          author: authorVal,
          channel: channelVal,
          limit: isBasic ? 20 : state.tgLimit,
          case_id: isBasic ? "" : (state.tgCaseId || ""),
        }),
      });
      state.activeTelegramRun = res.run;
      state.activeTelegramRunId = res.run.id;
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

  wrap.appendChild(h("div", { class: "panel", style: "margin-bottom:14px;" }, [
    !isBasic
      ? h("div", { class: "tg-provider-toggles" }, providers.map((p) => {
          const checked = Boolean(state.tgSelected[p.id]);
          const modeSel = h("select", {
            class: "select",
            style: "padding:4px 8px; font-size:12px;",
            onChange: (e) => { state.tgModes[p.id] = e.target.value; },
          }, (p.modes || []).map((m) => h("option", { value: m.id, text: m.label, selected: state.tgModes[p.id] === m.id })));
          return h("div", { class: `tg-toggle-card${checked ? " active" : ""}` }, [
            h("div", { style: "display:flex; justify-content:space-between; align-items:center; gap:6px;" }, [
              h("label", { style: "display:flex; align-items:center; gap:6px; cursor:pointer; font-weight:700; color:var(--text-dark);" }, [
                h("input", { type: "checkbox", checked, onChange: (e) => { state.tgSelected[p.id] = e.target.checked; ctx.renderMain(); } }),
                h("span", { text: p.name }),
              ]),
              providerStatusBadge(p),
            ]),
            h("div", { class: "field-help", style: "font-size:11.5px; line-height:1.35;", text: p.tagline }),
            modeSel,
          ]);
        }))
      : null,

    h("form", {
      style: `display:flex; flex-direction:column; gap:10px;${isBasic ? "" : " margin-top:12px;"}`,
      onSubmit: (e) => { e.preventDefault(); runSearch(); },
    }, [
      h("div", { style: "display:flex; gap:8px; flex-wrap:wrap; align-items:center;" }, [
        queryIn,
        !isBasic ? limIn : null,
        !isBasic ? caseSel : null,
        h("button", { class: "btn btn-primary", type: "submit", disabled: state.tgBusy, text: state.tgBusy ? "Searching…" : "Run Search" }),
      ]),
      !isBasic ? h("div", { style: "display:grid; grid-template-columns:repeat(auto-fit, minmax(220px,1fr)); gap:8px;" }, [authorIn, channelIn]) : null,
      isBasic
        ? h("div", { class: "field-help", text: `Searches ${readyCount ? `${readyCount} ready connector${readyCount === 1 ? "" : "s"}` : "tgden"} automatically. Handles (@name / t.me/name) and keywords are detected automatically.` })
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

    h("div", { class: "links-inline-row", style: "margin-top:12px; padding-top:10px; border-top:1px solid var(--border); align-items:center;" }, [
      h("span", { class: "field-help", text: "Quick Open in Browser:" }),
      extLink("https://chatcrawler.app", "ChatCrawler", { small: true }),
      extLink("https://www.telemetryapp.io", "Telemetry", { small: true }),
      extLink("https://tgden.com", "tgden", { small: true }),
      extLink("https://tgstat.ru", "TGStat", { small: true }),
      state.tgChannel.trim() || state.tgAuthor.trim() || detectTgHandleInput(state.tgQuery)
        ? extLink(`https://t.me/${encodeURIComponent((detectTgHandleInput(state.tgQuery) || state.tgChannel || state.tgAuthor).replace(/^@/, "").trim())}`, "Open t.me/↗", { small: true })
        : null,
      h("button", { class: "btn btn-ghost btn-sm", type: "button", text: "Configure Connectors", onClick: () => { state.tgTab = "config"; ctx.renderMain(); } }),
    ]),
  ]));

  if (activeRun) {
    const pStatuses = activeRun.provider_statuses || {};
    wrap.appendChild(h("div", { class: "panel", style: "margin-bottom:14px;" }, [
      h("div", { class: "panel-header" }, [
        h("div", { style: "display:flex; align-items:center; gap:8px; flex-wrap:wrap;" }, [
          h("h3", { class: "panel-title", text: `Results · ${activeRun.query || activeRun.author || activeRun.channel}` }),
          h("span", { class: `badge ${activeRun.status === "completed" ? "badge-ok" : activeRun.status === "failed" ? "badge-err" : "badge-warn"}`, text: `${activeRun.status} · ${(activeRun.results || []).length} hits · ${activeRun.duration_s}s` }),
        ]),
        h("div", { style: "display:flex; gap:6px; flex-wrap:wrap;" }, [
          h("a", { class: "btn btn-secondary btn-sm", href: `/api/telegram/runs/${activeRun.id}/export?format=csv`, download: "", text: "Export CSV" }),
          h("a", { class: "btn btn-secondary btn-sm", href: `/api/telegram/runs/${activeRun.id}/export?format=json`, download: "", text: "Export JSON" }),
          h("button", {
            class: "btn btn-secondary btn-sm",
            type: "button",
            text: "View Relations",
            onClick: () => { state.tgTab = "relations"; ctx.renderMain(); },
          }),
          h("button", {
            class: "btn btn-secondary btn-sm",
            type: "button",
            disabled: !status.config?.ai?.enabled || !(activeRun.results || []).length,
            title: status.config?.ai?.enabled ? "Manually synthesize results with BYOK/Ollama AI" : "Enable AI Synthesis in BYOK & Models first",
            text: "AI Summary",
            onClick: async () => {
              try {
                toast("Running manual AI synthesis…", "info");
                const res = await api(`/api/telegram/runs/${activeRun.id}/synthesize`, { method: "POST", timeoutMs: 100000 });
                state.activeTelegramRun = res.run;
                toast("AI synthesis complete.", "ok");
                ctx.renderMain();
              } catch (e) {
                toast(e.message, "err");
              }
            },
          }),
        ]),
      ]),

      h("div", { style: "display:flex; flex-direction:column; gap:5px; margin-bottom:12px;" },
        Object.entries(pStatuses).map(([pid, st]) =>
          h("div", { style: "display:flex; gap:8px; align-items:center; flex-wrap:wrap;" }, [
            h("span", { class: `badge ${st.status === "ok" ? "badge-ok" : st.status === "error" ? "badge-err" : "badge-warn"}`, text: `${pid}: ${st.status}` }),
            st.status === "ok"
              ? h("span", { class: "field-help mono", text: `${st.result_count} hits · ${st.duration_s}s` })
              : h("span", { class: "field-help", text: st.error || "Not configured." }),
          ]),
        ),
      ),

      activeRun.ai_synthesis
        ? h("div", { class: "geo-vlm-result", "data-i18n-skip": "1", style: "margin-bottom:12px;" }, [
            h("div", { class: "field-help mono", style: "margin-bottom:4px;", text: `AI Summary · ${activeRun.ai_synthesis.provider} (${activeRun.ai_synthesis.model}) · ${activeRun.ai_synthesis.duration_s}s` }),
            h("div", { style: "white-space:pre-wrap; font-size:13px; line-height:1.45;", text: activeRun.ai_synthesis.summary }),
          ])
        : null,

      !(activeRun.results || []).length
        ? h("div", { class: "field-help", text: "No normalized items returned. Configure official API endpoints/keys in BYOK & Models or use Quick Open in Browser links above." })
        : h("div", { class: "table-wrap" }, [
            h("table", {}, [
              h("thead", {}, [h("tr", {}, ["Type", "Result & Snippet", "Links / Mentions", "Source"].map((l) => h("th", { text: l })))]),
              h("tbody", {}, activeRun.results.map((it) => {
                const url = safeUrl(it.target_url);
                return h("tr", {}, [
                  h("td", {}, [h("span", { class: "badge badge-neutral", text: it.kind || it.mode || "hit" })]),
                  h("td", { style: "word-break:break-word;", "data-i18n-skip": "1" }, [
                    url ? extLink(url, it.title, { small: false }) : h("strong", { style: "color:var(--text-dark);", text: it.title }),
                    it.meta ? h("div", { class: "field-help mono", text: it.meta }) : null,
                    it.snippet ? h("div", { class: "field-help", style: "margin-top:3px; line-height:1.4;", text: it.snippet.slice(0, 240) }) : null,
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
    ]));
  }

  container.appendChild(wrap);
}
