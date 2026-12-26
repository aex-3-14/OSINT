// Cases / Investigations, Interactive Relationship Graph with Pivot, Notes/Tags, and Report Templates/Exports.
import { icon, toolIcon } from "/icons.js";
import {
  NODE_COLORS,
  extLink,
  formatTimeAgo,
  h,
  probBadge,
  renderSourceLinksRow,
  safeMediaUrl,
  safeUrl,
  sourceCodeLink,
  tierBadge,
} from "/ui_helpers.js";

const TIER_ORDER = { weak: 0, observed: 1, corroborated: 2, verified: 3 };
const ALL_NODE_TYPES = ["domain", "ip", "email", "username", "account", "phone", "location"];
const NODE_CODES = { domain: "D", ip: "IP", email: "@", username: "U", account: "A", phone: "#", location: "G" };

let caseSearchSeq = 0;
let caseOpenSeq = 0;

function nodeRadius(n) {
  if (n.is_root) return 24;
  if (n.type === "domain" || n.type === "account") return 16;
  return 14;
}

const GRAPH_VIEW_W = 760;
const GRAPH_VIEW_H = 500;
const MIN_GRAPH_ZOOM = 0.18;
const MAX_GRAPH_ZOOM = 4.0;
const LABEL_MODES = ["auto", "all", "off"];

function truncateGraphLabel(str, maxLen = 22) {
  const s = String(str || "");
  return s.length > maxLen ? `${s.slice(0, maxLen - 1)}…` : s;
}

function estimateLabelWidth(text, fontSize = 9.5) {
  return Math.max(28, String(text || "").length * fontSize * 0.6 + 8);
}

function layoutGraphNodes(nodes, edges = [], width = GRAPH_VIEW_W, height = GRAPH_VIEW_H) {
  const cx = width / 2;
  const cy = height / 2;
  const pos = new Map();
  if (!nodes.length) return pos;

  const root = nodes.find((n) => n.is_root) || nodes[0];
  const nodeById = new Map(nodes.map((n) => [n.id, n]));
  const adj = new Map(nodes.map((n) => [n.id, new Set()]));
  const activeEdges = (edges || []).filter((e) => nodeById.has(e.from) && nodeById.has(e.to) && e.from !== e.to);
  for (const e of activeEdges) {
    adj.get(e.from).add(e.to);
    adj.get(e.to).add(e.from);
  }

  // Group isolated nodes (deg 0) and high-fanout same-type leaf nodes (deg 1)
  // into structured grid blocks so dense graphs never collapse into a hairball.
  const satelliteGroups = new Map();
  const isLargeGraph = nodes.length > 18;
  if (isLargeGraph) {
    const isolatedByType = new Map();
    const leafByType = new Map();
    for (const n of nodes) {
      if (n.id === root.id) continue;
      const deg = adj.get(n.id).size;
      if (deg === 0) {
        const key = n.type || "other";
        if (!isolatedByType.has(key)) isolatedByType.set(key, []);
        isolatedByType.get(key).push(n);
      } else if (deg === 1 && n.tier !== "verified") {
        const key = n.type || "other";
        if (!leafByType.has(key)) leafByType.set(key, []);
        leafByType.get(key).push(n);
      }
    }
    for (const [typeKey, list] of isolatedByType.entries()) {
      if (list.length >= 1) satelliteGroups.set(typeKey, list);
    }
    for (const [typeKey, list] of leafByType.entries()) {
      if (list.length >= 6) {
        const existing = satelliteGroups.get(typeKey) || [];
        satelliteGroups.set(typeKey, [...existing, ...list]);
      }
    }
  }

  const satIds = new Set();
  for (const list of satelliteGroups.values()) {
    for (const n of list) satIds.add(n.id);
  }
  const coreNodes = nodes.filter((n) => !satIds.has(n.id));
  const coreSet = new Set(coreNodes.map((n) => n.id));
  const coreEdges = activeEdges.filter((e) => coreSet.has(e.from) && coreSet.has(e.to));

  // Initial radial placement for core nodes
  pos.set(root.id, { x: cx, y: cy });
  const coreOthers = coreNodes.filter((n) => n.id !== root.id);
  const byType = new Map();
  for (const n of coreOthers) {
    if (!byType.has(n.type)) byType.set(n.type, []);
    byType.get(n.type).push(n);
  }
  const activeTypes = ALL_NODE_TYPES.filter((t) => byType.has(t));
  if (activeTypes.length) {
    const sectorSpan = (Math.PI * 2) / activeTypes.length;
    const baseRadius = Math.max(125, Math.sqrt(coreNodes.length) * 58);
    activeTypes.forEach((t, si) => {
      const list = byType.get(t);
      const start = -Math.PI / 2 + si * sectorSpan;
      list.forEach((n, idx) => {
        const ring = Math.floor(idx / 8);
        const slotCount = Math.min(8, Math.max(1, list.length - ring * 8));
        const angle = start + ((idx % 8) + 0.5) / slotCount * (sectorSpan * 0.86);
        const r = baseRadius + ring * 92 + (idx % 2) * 18;
        pos.set(n.id, { x: cx + Math.cos(angle) * r, y: cy + Math.sin(angle) * r });
      });
    });
  }

  // Unbounded force-directed layout + strict circle/label collision relaxation for core
  if (coreNodes.length > 1 && coreNodes.length <= 160) {
    const idList = coreNodes.map((n) => n.id);
    const disp = new Map(idList.map((id) => [id, { x: 0, y: 0 }]));
    const iterations = coreNodes.length <= 40 ? 60 : 38;
    for (let it = 0; it < iterations; it += 1) {
      const step = 18 * (1 - it / (iterations + 6));
      for (const id of idList) {
        const d = disp.get(id);
        d.x = 0;
        d.y = 0;
      }
      for (let i = 0; i < idList.length; i += 1) {
        const aId = idList[i];
        const pa = pos.get(aId);
        const da = disp.get(aId);
        for (let j = i + 1; j < idList.length; j += 1) {
          const bId = idList[j];
          const pb = pos.get(bId);
          const db = disp.get(bId);
          let dx = pa.x - pb.x;
          let dy = pa.y - pb.y;
          let dist2 = dx * dx + dy * dy;
          if (dist2 < 1) {
            dx = ((i * 7 + j) % 5) - 2 || 1;
            dy = ((i + j * 3) % 5) - 2 || -1;
            dist2 = dx * dx + dy * dy;
          }
          const dist = Math.sqrt(dist2);
          const minSep = 115;
          if (dist < 280) {
            const rep = (dist < minSep ? 5200 : 2800) / dist2;
            const fx = (dx / dist) * rep;
            const fy = (dy / dist) * rep;
            da.x += fx;
            da.y += fy;
            db.x -= fx;
            db.y -= fy;
          }
        }
      }
      for (const e of coreEdges) {
        const pa = pos.get(e.from);
        const pb = pos.get(e.to);
        const dx = pb.x - pa.x;
        const dy = pb.y - pa.y;
        const dist = Math.sqrt(dx * dx + dy * dy) || 1;
        const desired = e.relation === "subdomain" || e.relation === "private_email_domain" ? 118 : 152;
        const strength = (TIER_ORDER[e.tier] ?? 1) >= 2 ? 0.08 : 0.05;
        const pull = (dist - desired) * strength;
        const fx = (dx / dist) * pull;
        const fy = (dy / dist) * pull;
        disp.get(e.from).x += fx;
        disp.get(e.from).y += fy;
        disp.get(e.to).x -= fx;
        disp.get(e.to).y -= fy;
      }
      for (const id of idList) {
        if (id === root.id) {
          pos.set(id, { x: cx, y: cy });
          continue;
        }
        const p = pos.get(id);
        const d = disp.get(id);
        d.x += (cx - p.x) * 0.012;
        d.y += (cy - p.y) * 0.012;
        const mag = Math.sqrt(d.x * d.x + d.y * d.y) || 1;
        const clamped = Math.min(step, mag);
        p.x += (d.x / mag) * clamped;
        p.y += (d.y / mag) * clamped;
      }
    }

    // Final hard collision pass so core node circles never touch or overlap
    for (let pass = 0; pass < 16; pass += 1) {
      let moved = false;
      for (let i = 0; i < idList.length; i += 1) {
        const na = nodeById.get(idList[i]);
        const pa = pos.get(na.id);
        for (let j = i + 1; j < idList.length; j += 1) {
          const nb = nodeById.get(idList[j]);
          const pb = pos.get(nb.id);
          let dx = pb.x - pa.x;
          let dy = pb.y - pa.y;
          const dist = Math.sqrt(dx * dx + dy * dy) || 0.01;
          const need = nodeRadius(na) + nodeRadius(nb) + 54;
          if (dist < need) {
            const push = (need - dist) * 0.5;
            dx /= dist;
            dy /= dist;
            if (na.id !== root.id) {
              pa.x -= dx * push;
              pa.y -= dy * push;
            }
            if (nb.id !== root.id) {
              pb.x += dx * push;
              pb.y += dy * push;
            }
            moved = true;
          }
        }
      }
      if (!moved) break;
    }
  }

  // Place satellite grid blocks in a compact ~1.5:1 arrangement matching the viewport:
  // core + smaller groups share the top row, largest group fills rows below.
  if (satelliteGroups.size) {
    let minX = cx - 80;
    let maxX = cx + 80;
    let minY = cy - 70;
    let maxY = cy + 70;
    for (const n of coreNodes) {
      const p = pos.get(n.id);
      if (!p) continue;
      minX = Math.min(minX, p.x - 52);
      maxX = Math.max(maxX, p.x + 52);
      minY = Math.min(minY, p.y - 40);
      maxY = Math.max(maxY, p.y + 40);
    }

    const sortedGroups = [...satelliteGroups.entries()].sort((a, b) => a[1].length - b[1].length);
    const groupGap = 54;
    const makeBlock = (typeKey, list, preferredCols) => {
      list.sort((a, b) => String(a.label || a.value || "").localeCompare(String(b.label || b.value || "")));
      const colW = typeKey === "location" ? 116 : 98;
      const rowH = 54;
      const cols = Math.max(1, Math.min(list.length, preferredCols));
      const rows = Math.ceil(list.length / cols);
      return { typeKey, list, colW, rowH, cols, rows, w: (cols - 1) * colW, h: (rows - 1) * rowH };
    };

    const placeBlock = (blk, ox, oy) => {
      blk.list.forEach((n, idx) => {
        const col = idx % blk.cols;
        const row = Math.floor(idx / blk.cols);
        pos.set(n.id, { x: ox + col * blk.colW, y: oy + row * blk.rowH });
      });
    };

    const largest = sortedGroups.pop();
    const row1Groups = sortedGroups;

    let row1MinX = minX;
    let row1MaxX = maxX;
    let row1MaxY = maxY;
    const coreMidY = (minY + maxY) / 2;

    if (row1Groups.length) {
      // Place the smallest satellite group beside core to keep the top row compact
      const [tk, firstList] = row1Groups[0];
      const b0 = makeBlock(tk, firstList, Math.max(2, Math.min(4, Math.ceil(Math.sqrt(firstList.length * 1.4)))));
      const ox = minX - groupGap - b0.w;
      const oy = coreMidY - b0.h / 2;
      placeBlock(b0, ox, oy);
      row1MinX = Math.min(row1MinX, ox - 36);
      row1MaxY = Math.max(row1MaxY, oy + b0.h + 36);

      if (row1Groups.length > 1) {
        let curY = row1MaxY + groupGap;
        for (let i = 1; i < row1Groups.length; i += 1) {
          const [tk2, list2] = row1Groups[i];
          const bi = makeBlock(tk2, list2, Math.max(4, Math.min(10, Math.ceil(Math.sqrt(list2.length * 2.2)))));
          const bx = (row1MinX + row1MaxX) / 2 - bi.w / 2;
          placeBlock(bi, bx, curY);
          row1MinX = Math.min(row1MinX, bx - 36);
          row1MaxX = Math.max(row1MaxX, bx + bi.w + 36);
          curY += bi.h + groupGap + 34;
        }
        row1MaxY = curY - groupGap;
      }
    }

    if (largest) {
      const [lk, lList] = largest;
      const targetCols = Math.max(4, Math.min(11, Math.ceil(Math.sqrt(lList.length * 1.75))));
      const lb = makeBlock(lk, lList, targetCols);
      const lx = (row1MinX + row1MaxX) / 2 - lb.w / 2;
      const ly = row1MaxY + groupGap;
      placeBlock(lb, lx, ly);
    }
  }

  return pos;
}

function buildGraphWidget(caseData, ctx, onPivotDone) {
  const graph = caseData.graph || { nodes: [], edges: [], insights: {} };
  const allNodes = graph.nodes || [];
  const allEdges = graph.edges || [];
  const insights = graph.insights || {};

  const gState = (ctx.state.graphUi ||= {
    hiddenTypes: {},
    minTier: "observed",
    selectedNodeId: graph.root_id || allNodes[0]?.id || "",
    selectedEdgeId: "",
    positions: {},
    pan: { x: 0, y: 0 },
    zoom: 1,
    labelMode: "auto",
    fitted: false,
    hasUserSelection: false,
    lastCaseId: "",
  });
  if (!LABEL_MODES.includes(gState.labelMode)) gState.labelMode = "auto";
  if (gState.lastCaseId !== caseData.id) {
    gState.lastCaseId = caseData.id;
    gState.positions = {};
    gState.selectedNodeId = graph.root_id || allNodes[0]?.id || "";
    gState.selectedEdgeId = "";
    gState.pan = { x: 0, y: 0 };
    gState.zoom = 1;
    gState.fitted = false;
    gState.hasUserSelection = false;
  }

  const defaultPos = layoutGraphNodes(allNodes, allEdges, GRAPH_VIEW_W, GRAPH_VIEW_H);
  for (const n of allNodes) {
    if (!gState.positions[n.id]) {
      gState.positions[n.id] = defaultPos.get(n.id) || { x: GRAPH_VIEW_W / 2, y: GRAPH_VIEW_H / 2 };
    }
  }

  const wrap = h("div", {});
  const SVG_NS = "http://www.w3.org/2000/svg";
  const svgEl = document.createElementNS(SVG_NS, "svg");
  svgEl.setAttribute("class", "graph-svg");
  svgEl.setAttribute("viewBox", `0 0 ${GRAPH_VIEW_W} ${GRAPH_VIEW_H}`);

  const viewport = document.createElementNS(SVG_NS, "g");
  svgEl.appendChild(viewport);
  const pivotHost = h("div", { class: "pivot-panel" });

  let dragNodeId = null;
  let hoveredNodeId = "";
  let panDrag = null;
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

  const clientToSvg = (clientX, clientY) => {
    const pt = svgEl.createSVGPoint();
    pt.x = clientX;
    pt.y = clientY;
    const ctm = svgEl.getScreenCTM();
    if (!ctm) return { x: 0, y: 0 };
    const p = pt.matrixTransform(ctm.inverse());
    return {
      x: (p.x - gState.pan.x) / gState.zoom,
      y: (p.y - gState.pan.y) / gState.zoom,
    };
  };

  const getFiltered = () => {
    const minRank = TIER_ORDER[gState.minTier] ?? 1;
    const visNodes = allNodes.filter((n) => !gState.hiddenTypes[n.type] && (n.is_root || (TIER_ORDER[n.tier] ?? 1) >= minRank));
    const visSet = new Set(visNodes.map((n) => n.id));
    const visEdges = allEdges.filter((e) => visSet.has(e.from) && visSet.has(e.to) && (TIER_ORDER[e.tier] ?? 1) >= minRank);
    return { visNodes, visSet, visEdges };
  };

  const fitGraph = () => {
    const { visNodes } = getFiltered();
    if (!visNodes.length) {
      gState.pan = { x: 0, y: 0 };
      gState.zoom = 1;
      return;
    }
    let minX = Infinity;
    let maxX = -Infinity;
    let minY = Infinity;
    let maxY = -Infinity;
    for (const n of visNodes) {
      const p = gState.positions[n.id];
      if (!p) continue;
      const r = nodeRadius(n);
      minX = Math.min(minX, p.x - r - 28);
      maxX = Math.max(maxX, p.x + r + 28);
      minY = Math.min(minY, p.y - r - 20);
      maxY = Math.max(maxY, p.y + r + 30);
    }
    if (!Number.isFinite(minX)) return;
    const bw = Math.max(120, maxX - minX);
    const bh = Math.max(120, maxY - minY);
    const pad = 16;
    const z = Math.min(1.35, Math.max(MIN_GRAPH_ZOOM, Math.min((GRAPH_VIEW_W - pad * 2) / bw, (GRAPH_VIEW_H - pad * 2) / bh)));
    gState.zoom = z;
    gState.pan = {
      x: GRAPH_VIEW_W / 2 - ((minX + maxX) / 2) * z,
      y: GRAPH_VIEW_H / 2 - ((minY + maxY) / 2) * z,
    };
    gState.fitted = true;
  };

  if (!gState.fitted && allNodes.length) fitGraph();

  const selectNode = (nid) => {
    gState.selectedNodeId = nid;
    gState.hasUserSelection = true;
    gState.selectedEdgeId = "";
    renderSvg();
    renderPivot();
  };

  const renderPivot = () => {
    pivotHost.innerHTML = "";

    // Edge inspector when an edge is selected
    if (gState.selectedEdgeId) {
      const edge = allEdges.find((e) => e.id === gState.selectedEdgeId);
      if (edge) {
        const nFrom = allNodes.find((n) => n.id === edge.from);
        const nTo = allNodes.find((n) => n.id === edge.to);
        pivotHost.appendChild(h("div", {}, [
          h("div", { style: "display:flex; align-items:center; justify-content:space-between; gap:6px; margin-bottom:8px;" }, [
            h("span", { class: "badge badge-neutral", text: edge.label || edge.relation || "link" }),
            tierBadge(edge.tier),
          ]),
          h("div", { style: "display:flex; flex-direction:column; gap:6px; margin-bottom:10px;" }, [
            nFrom ? h("button", { class: "pivot-tool-btn", type: "button", onClick: () => selectNode(nFrom.id) }, [
              h("span", { class: "mono", style: "font-size:calc(11px * var(--font-scale)); word-break:break-all;", text: nFrom.value }),
              h("span", { class: "badge badge-neutral", text: nFrom.type }),
            ]) : null,
            h("div", { class: "field-help", style: "text-align:center;", text: edge.relation || "linked to" }),
            nTo ? h("button", { class: "pivot-tool-btn", type: "button", onClick: () => selectNode(nTo.id) }, [
              h("span", { class: "mono", style: "font-size:calc(11px * var(--font-scale)); word-break:break-all;", text: nTo.value }),
              h("span", { class: "badge badge-neutral", text: nTo.type }),
            ]) : null,
          ]),
          (edge.reasons || []).length
            ? h("div", { style: "margin-bottom:8px;" }, [
                h("div", { class: "key-group-title", text: "Why linked" }),
                h("ul", { class: "edge-reason-list" }, edge.reasons.map((r) => h("li", { "data-i18n-skip": "1", text: r }))),
              ])
            : null,
          h("div", { class: "field-help", text: `Evidence: ${(edge.sources || []).join(", ") || "—"}` }),
        ]));
        return;
      }
    }

    const node = allNodes.find((n) => n.id === gState.selectedNodeId);
    if (!node) {
      pivotHost.appendChild(h("div", { class: "empty-state", style: "padding:20px;" }, [
        icon("graph", 26),
        h("div", { style: "font-weight:600; color:var(--text-dark);", text: "Click any node to pivot" }),
        h("div", { class: "field-help", text: "Launch matching OSINT tools, unified searches, or chains directly on the selected entity." }),
      ]));
      return;
    }

    const color = NODE_COLORS[node.type] || "#367bf0";
    const pivotTarget = node.pivot_value || node.value;
    pivotHost.appendChild(h("div", {}, [
      h("div", { style: "display:flex; align-items:center; justify-content:space-between; gap:6px; margin-bottom:6px; flex-wrap:wrap;" }, [
        h("span", { class: "badge badge-neutral", style: `border-color:${color}; color:${color}; text-transform:uppercase;`, text: node.type }),
        h("div", { style: "display:flex; align-items:center; gap:4px;" }, [
          tierBadge(node.tier),
          node.is_ai_probability && typeof node.probability_pct === "number"
            ? probBadge(node.probability_pct, { withBar: false })
            : null,
        ]),
      ]),
      h("div", { class: "mono", style: "font-weight:700; color:var(--text-dark); word-break:break-all; font-size:calc(13px * var(--font-scale));", text: node.value }),
      node.target_url
        ? h("div", { style: "margin-top:6px;" }, [extLink(node.target_url, `Open ${node.value}`, { small: true })])
        : null,
      node.source_urls?.length ? renderSourceLinksRow(node.source_urls, true) : null,
      (node.reasons || []).length
        ? h("ul", { class: "edge-reason-list", style: "margin-top:6px;" }, node.reasons.slice(0, 5).map((r) => h("li", { "data-i18n-skip": "1", text: r })))
        : null,
      h("div", { class: "field-help", style: "margin-top:6px;", text: `Evidence: ${(node.sources || []).join(", ") || "—"}` }),
    ]));

    // Connected edges for quick graph navigation
    const incident = allEdges.filter((e) => e.from === node.id || e.to === node.id).slice(0, 12);
    if (incident.length) {
      pivotHost.appendChild(h("div", { class: "key-group-title", text: "Connected Edges" }));
      for (const e of incident) {
        const nbId = e.from === node.id ? e.to : e.from;
        const nb = allNodes.find((x) => x.id === nbId);
        if (!nb) continue;
        pivotHost.appendChild(h("button", {
          class: "pivot-tool-btn",
          type: "button",
          onClick: () => {
            gState.selectedEdgeId = e.id;
            renderSvg();
            renderPivot();
          },
        }, [
          h("span", { style: "overflow:hidden; text-overflow:ellipsis; white-space:nowrap; font-size:calc(11px * var(--font-scale));", "data-i18n-skip": "1", text: `${e.label || e.relation} · ${nb.label}` }),
          tierBadge(e.tier),
        ]));
      }
    }

    // Unified Search Goals pivot
    const goals = node.pivot?.goals || [];
    if (goals.length) {
      pivotHost.appendChild(h("div", { class: "key-group-title", text: "Unified Search Pivot" }));
      for (const gid of goals) {
        const gObj = ctx.state.goals.find((g) => g.id === gid);
        pivotHost.appendChild(h("button", {
          class: "pivot-tool-btn",
          type: "button",
          onClick: async () => {
            try {
              await ctx.api("/api/search", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ goal: gid, target: pivotTarget, case_id: caseData.id }),
              });
              ctx.toast(`Started ${gObj?.label || gid} on ${pivotTarget} (linked to case).`, "ok");
              if (onPivotDone) onPivotDone();
            } catch (e) {
              ctx.toast(e.message, "err");
            }
          },
        }, [
          h("span", { style: "display:flex; align-items:center; gap:6px;" }, [icon("search", 12), h("span", { text: gObj?.label || gid })]),
          h("span", { class: "badge badge-info", text: "Run All" }),
        ]));
      }
    }

    // Workflow chains pivot
    const wfIds = node.pivot?.workflows || [];
    if (wfIds.length) {
      pivotHost.appendChild(h("div", { class: "key-group-title", text: "Auto-Chain Pivot" }));
      for (const wid of wfIds) {
        const wfObj = (ctx.state.workflows || []).find((w) => w.id === wid);
        pivotHost.appendChild(h("button", {
          class: "pivot-tool-btn",
          type: "button",
          onClick: async () => {
            try {
              const res = await ctx.api(`/api/workflows/${wid}/run`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ target: pivotTarget, case_id: caseData.id }),
              });
              ctx.state.activeWorkflowRunId = res.run.id;
              ctx.state.activeWorkflowRun = res.run;
              ctx.toast(`Chain "${wfObj?.name || wid}" launched on ${pivotTarget}.`, "ok");
              ctx.navigate("workflows");
            } catch (e) {
              ctx.toast(e.message, "err");
            }
          },
        }, [
          h("span", { style: "display:flex; align-items:center; gap:6px;" }, [icon("workflow", 12), h("span", { text: wfObj?.name || wid })]),
          h("span", { class: "badge badge-ok", text: "Chain" }),
        ]));
      }
    }

    // Individual matching tools pivot
    const pTools = node.pivot?.tools || [];
    if (pTools.length) {
      pivotHost.appendChild(h("div", { class: "key-group-title", text: "Run Tool on Node" }));
      for (const pt of pTools) {
        const ready = pt.status === "installed" && !pt.needs_key;
        const row = h("div", { style: "display:flex; align-items:center; gap:4px;" }, [
          h("button", {
            class: "pivot-tool-btn",
            style: "flex:1;",
            type: "button",
            disabled: !ready,
            title: ready ? `Run ${pt.name} on ${pivotTarget} and attach to case` : (pt.needs_key ? "API key required" : "Install tool first"),
            onClick: async () => {
              const val = (pt.prefix || "") + pivotTarget;
              const params = { ...(pt.extra || {}), [pt.param]: val };
              try {
                const res = await ctx.api(`/api/tools/${pt.id}/run`, {
                  method: "POST",
                  headers: { "Content-Type": "application/json" },
                  body: JSON.stringify({ params, case_id: caseData.id }),
                });
                ctx.toast(`Running ${pt.name} on ${pivotTarget} (linked to case).`, "ok");
                ctx.openTool(pt.id, res.run.id);
              } catch (e) {
                ctx.toast(e.message, "err");
              }
            },
          }, [
            h("span", { style: "display:flex; align-items:center; gap:6px;" }, [toolIcon(pt.id, pt.category, 12), h("span", { text: pt.name })]),
            h("span", { class: ready ? "badge badge-ok" : "badge badge-neutral", text: ready ? "Run" : (pt.needs_key ? "Key" : "N/A") }),
          ]),
          safeUrl(pt.repo_url)
            ? h("a", {
                class: "tool-src-mini",
                href: safeUrl(pt.repo_url),
                target: "_blank",
                rel: "noopener noreferrer",
                title: `${pt.name} source code`,
              }, [icon("code", 11)])
            : null,
        ]);
        pivotHost.appendChild(row);
      }
    }
  };

  const renderSvg = () => {
    viewport.setAttribute("transform", `translate(${gState.pan.x} ${gState.pan.y}) scale(${gState.zoom})`);
    viewport.innerHTML = "";
    const { visNodes, visEdges } = getFiltered();
    const isLight = document.documentElement.getAttribute("data-theme") === "light";
    const denseEdges = visEdges.length > 36;
    const focusId = hoveredNodeId || (!gState.selectedEdgeId ? gState.selectedNodeId : "");
    const focusNeighbors = new Set();
    if (focusId) {
      focusNeighbors.add(focusId);
      for (const e of visEdges) {
        if (e.from === focusId) focusNeighbors.add(e.to);
        else if (e.to === focusId) focusNeighbors.add(e.from);
      }
    }
    const bridgeSet = new Set((insights.bridges || []).map((b) => b.id));
    const degreeMap = new Map(visNodes.map((n) => [n.id, 0]));
    for (const e of visEdges) {
      degreeMap.set(e.from, (degreeMap.get(e.from) || 0) + 1);
      degreeMap.set(e.to, (degreeMap.get(e.to) || 0) + 1);
    }

    // Only dim unrelated elements when hovering or after explicit user selection
    const shouldDim = Boolean(hoveredNodeId || (gState.hasUserSelection && gState.selectedNodeId && !visNodes.find((n) => n.id === gState.selectedNodeId)?.is_root));

    for (const e of visEdges) {
      const p1 = gState.positions[e.from];
      const p2 = gState.positions[e.to];
      if (!p1 || !p2) continue;
      const isSelEdge = gState.selectedEdgeId === e.id;
      const highlight = isSelEdge || (focusId && (e.from === focusId || e.to === focusId));
      const baseWidth = e.tier === "verified" ? 2.2 : e.tier === "corroborated" ? 1.7 : e.tier === "weak" ? 1.0 : 1.15;
      const line = document.createElementNS(SVG_NS, "line");
      line.setAttribute("x1", String(p1.x));
      line.setAttribute("y1", String(p1.y));
      line.setAttribute("x2", String(p2.x));
      line.setAttribute("y2", String(p2.y));
      const normalAlpha = denseEdges ? 0.12 : 0.24;
      const defaultStroke = e.tier === "verified"
        ? (isLight ? "rgba(22,128,61,0.52)" : "rgba(74,222,128,0.44)")
        : e.tier === "corroborated"
          ? (isLight ? "rgba(29,78,216,0.45)" : "rgba(96,165,250,0.40)")
          : (isLight ? `rgba(36,39,56,${normalAlpha})` : `rgba(160,180,220,${normalAlpha})`);
      line.setAttribute("stroke", highlight ? "#6ea8ff" : defaultStroke);
      line.setAttribute("stroke-width", String(highlight ? Math.max(2.4, baseWidth + 0.5) : baseWidth));
      if (shouldDim && !highlight) line.setAttribute("stroke-opacity", "0.28");
      if (e.tier === "weak") line.setAttribute("stroke-dasharray", "4 3");
      viewport.appendChild(line);

      // Wider transparent hit line so edges are easy to click
      const hit = document.createElementNS(SVG_NS, "line");
      hit.setAttribute("x1", String(p1.x));
      hit.setAttribute("y1", String(p1.y));
      hit.setAttribute("x2", String(p2.x));
      hit.setAttribute("y2", String(p2.y));
      hit.setAttribute("stroke", "transparent");
      hit.setAttribute("stroke-width", "10");
      hit.style.cursor = "pointer";
      hit.addEventListener("pointerdown", (ev) => {
        ev.stopPropagation();
        gState.selectedEdgeId = e.id;
        renderSvg();
        renderPivot();
      });
      viewport.appendChild(hit);

      if (highlight && e.label && (!denseEdges || isSelEdge || hoveredNodeId)) {
        const lbl = document.createElementNS(SVG_NS, "text");
        lbl.setAttribute("x", String((p1.x + p2.x) / 2));
        lbl.setAttribute("y", String((p1.y + p2.y) / 2 - 5));
        lbl.setAttribute("text-anchor", "middle");
        lbl.setAttribute("fill", isLight ? "#1f3d7a" : "#9dc2ff");
        lbl.setAttribute("stroke", isLight ? "#f1f5fb" : "#070a10");
        lbl.setAttribute("stroke-width", "4");
        lbl.setAttribute("paint-order", "stroke");
        lbl.setAttribute("font-size", String(Math.max(8.5, 9.5 / Math.sqrt(Math.max(0.4, gState.zoom)))));
        lbl.setAttribute("font-family", "monospace");
        lbl.textContent = e.label;
        viewport.appendChild(lbl);
      }
    }

    // Determine non-overlapping labels using greedy priority screen-space culling
    const labelMode = gState.labelMode || "auto";
    const visibleLabelIds = new Set();
    const placedBoxes = [];
    const labelFontFor = (n) => {
      if (n.is_root || n.id === hoveredNodeId || n.id === gState.selectedNodeId) return 11.5;
      return 9.5;
    };
    const labelPriority = (n) => {
      if (n.id === hoveredNodeId) return 1000;
      if (n.id === gState.selectedNodeId) return 900;
      if (n.is_root) return 800;
      if (bridgeSet.has(n.id)) return 700;
      if (n.tier === "verified") return 600;
      if (focusNeighbors.has(n.id) && focusId) return 500;
      if (n.tier === "corroborated") return 400;
      return Math.min(300, (degreeMap.get(n.id) || 0) * 10);
    };
    if (labelMode === "all") {
      for (const n of visNodes) visibleLabelIds.add(n.id);
    } else if (labelMode === "off") {
      if (hoveredNodeId) visibleLabelIds.add(hoveredNodeId);
      if (gState.selectedNodeId && !gState.selectedEdgeId) visibleLabelIds.add(gState.selectedNodeId);
    } else {
      const ordered = [...visNodes].sort((a, b) => labelPriority(b) - labelPriority(a));
      for (const n of ordered) {
        const always = n.id === hoveredNodeId || n.id === gState.selectedNodeId || n.is_root || bridgeSet.has(n.id);
        if (!always && gState.zoom < 0.52 && !focusNeighbors.has(n.id)) continue;
        const p = gState.positions[n.id];
        if (!p) continue;
        const txt = truncateGraphLabel(n.label, n.is_root ? 24 : 15);
        const fSize = labelFontFor(n);
        const sx = p.x * gState.zoom + gState.pan.x;
        const sy = (p.y + nodeRadius(n) + 14) * gState.zoom + gState.pan.y;
        const halfW = (estimateLabelWidth(txt, fSize) * gState.zoom) / 2;
        const hBox = (fSize + 5) * gState.zoom;
        const box = { l: sx - halfW, r: sx + halfW, t: sy - hBox * 0.8, b: sy + hBox * 0.25 };
        const collides = !always && placedBoxes.some((b) => !(box.r < b.l || box.l > b.r || box.b < b.t || box.t > b.b));
        if (!collides) {
          visibleLabelIds.add(n.id);
          placedBoxes.push(box);
        }
      }
    }

    // Draw nodes sorted so focused/selected/hovered render on top
    const drawOrder = [...visNodes].sort((a, b) => {
      const pa = a.id === hoveredNodeId ? 3 : a.id === gState.selectedNodeId ? 2 : a.is_root ? 1 : 0;
      const pb = b.id === hoveredNodeId ? 3 : b.id === gState.selectedNodeId ? 2 : b.is_root ? 1 : 0;
      return pa - pb;
    });

    for (const n of drawOrder) {
      const p = gState.positions[n.id];
      const r = nodeRadius(n);
      const color = NODE_COLORS[n.type] || "#2f81e8";
      const isSelected = !gState.selectedEdgeId && n.id === gState.selectedNodeId;
      const isHovered = n.id === hoveredNodeId;
      const dimmed = shouldDim && !focusNeighbors.has(n.id);
      const g = document.createElementNS(SVG_NS, "g");
      g.setAttribute("class", `graph-node${isSelected ? " selected" : ""}`);
      g.setAttribute("transform", `translate(${p.x} ${p.y})`);
      if (dimmed) g.setAttribute("opacity", "0.28");

      const tip = document.createElementNS(SVG_NS, "title");
      tip.textContent = `${n.type.toUpperCase()}: ${n.value || n.label}`;
      g.appendChild(tip);

      const circle = document.createElementNS(SVG_NS, "circle");
      circle.setAttribute("class", "graph-node-circle");
      circle.setAttribute("r", String(isHovered ? r + 2 : r));
      circle.setAttribute("fill", color);
      circle.setAttribute("fill-opacity", n.is_root ? "0.96" : (n.tier === "weak" ? "0.55" : "0.88"));
      circle.setAttribute("stroke", isSelected || isHovered ? "#ffffff" : (n.tier === "verified" ? "#4ade80" : "rgba(255,255,255,0.45)"));
      if (n.tier === "weak") circle.setAttribute("stroke-dasharray", "3 2");
      g.appendChild(circle);

      const badge = document.createElementNS(SVG_NS, "text");
      badge.setAttribute("text-anchor", "middle");
      badge.setAttribute("dominant-baseline", "central");
      badge.setAttribute("fill", "#ffffff");
      badge.setAttribute("font-size", n.is_root ? "11" : "9");
      badge.setAttribute("font-weight", "700");
      badge.setAttribute("font-family", "monospace");
      badge.textContent = NODE_CODES[n.type] || "?";
      g.appendChild(badge);

      if (visibleLabelIds.has(n.id)) {
        const text = document.createElementNS(SVG_NS, "text");
        const fSize = labelFontFor(n);
        text.setAttribute("y", String(r + Math.max(13, fSize * 1.15)));
        text.setAttribute("text-anchor", "middle");
        text.setAttribute("fill", isLight ? "#152238" : "#e6edf7");
        text.setAttribute("stroke", isLight ? "#f1f5fb" : "#070a10");
        text.setAttribute("stroke-width", "4");
        text.setAttribute("paint-order", "stroke");
        text.setAttribute("font-size", String(fSize));
        text.setAttribute("font-weight", n.is_root || isSelected || isHovered ? "700" : "500");
        text.textContent = truncateGraphLabel(n.label, n.is_root || isSelected || isHovered ? 26 : 15);
        g.appendChild(text);
      }

      g.addEventListener("pointerenter", () => {
        if (dragNodeId || panDrag || hoveredNodeId === n.id) return;
        hoveredNodeId = n.id;
        renderSvg();
      });
      g.addEventListener("pointerleave", () => {
        if (dragNodeId || panDrag || hoveredNodeId !== n.id) return;
        hoveredNodeId = "";
        renderSvg();
      });
      g.addEventListener("pointerdown", (ev) => {
        ev.stopPropagation();
        dragNodeId = n.id;
        hoveredNodeId = n.id;
        gState.selectedNodeId = n.id;
        gState.hasUserSelection = true;
        gState.selectedEdgeId = "";
        renderSvg();
        renderPivot();
        startGlobalDrag();
      });
      viewport.appendChild(g);
    }
  };

  const zoomAt = (factor, sx = GRAPH_VIEW_W / 2, sy = GRAPH_VIEW_H / 2) => {
    const prevZoom = gState.zoom;
    const nextZoom = Math.max(MIN_GRAPH_ZOOM, Math.min(MAX_GRAPH_ZOOM, prevZoom * factor));
    const wx = (sx - gState.pan.x) / prevZoom;
    const wy = (sy - gState.pan.y) / prevZoom;
    gState.zoom = nextZoom;
    gState.pan = { x: sx - wx * nextZoom, y: sy - wy * nextZoom };
  };

  svgEl.addEventListener("pointerdown", (ev) => {
    if (dragNodeId) return;
    panDrag = { sx: ev.clientX, sy: ev.clientY, ox: gState.pan.x, oy: gState.pan.y };
    startGlobalDrag();
  });
  svgEl.addEventListener("wheel", (ev) => {
    ev.preventDefault();
    const factor = ev.deltaY < 0 ? 1.14 : 0.88;
    const pt = svgEl.createSVGPoint();
    pt.x = ev.clientX;
    pt.y = ev.clientY;
    const ctm = svgEl.getScreenCTM();
    if (ctm) {
      const sp = pt.matrixTransform(ctm.inverse());
      zoomAt(factor, sp.x, sp.y);
    } else {
      zoomAt(factor);
    }
    renderSvg();
  }, { passive: false });

  // Correlation Insights Bar
  const nodeTiers = insights.tier_counts?.nodes || {};
  const noiseInfo = insights.suppressed_noise || { total: 0, by_reason: {}, samples: [] };
  const noiseBreakdown = Object.entries(noiseInfo.by_reason || {}).map(([k, v]) => `${k}: ${v}`).join(", ");
  const noiseTip = [noiseBreakdown, ...(noiseInfo.samples || []).slice(0, 6)].filter(Boolean).join(" · ");
  const bridges = insights.bridges || [];
  if (allNodes.length) {
    wrap.appendChild(h("div", { class: "corr-summary-bar" }, [
      h("span", { class: "tier-badge tier-verified", text: `Verified: ${nodeTiers.verified || 0}` }),
      h("span", { class: "tier-badge tier-corroborated", text: `Corroborated: ${nodeTiers.corroborated || 0}` }),
      h("span", { class: "badge badge-neutral", text: `Clusters: ${insights.clusters?.count ?? 1}` }),
      h("span", { class: "badge badge-neutral", title: noiseTip || "Free webmail, platform roots, CDN trackers, and generic handles", text: `Noise filtered: ${noiseInfo.total || 0}` }),
      bridges.length
        ? h("div", { style: "display:flex; align-items:center; gap:5px; flex-wrap:wrap; margin-left:auto;" }, [
            h("span", { class: "field-help", text: "Key Bridges:" }),
            ...bridges.slice(0, 5).map((b) =>
              h("button", {
                class: "corr-bridge-chip",
                type: "button",
                "data-i18n-skip": "1",
                onClick: () => selectNode(b.id),
                text: b.label,
              }),
            ),
          ])
        : null,
    ]));
  }

  const tierPills = [
    ["observed", "Observed+"],
    ["corroborated", "Corroborated+"],
    ["verified", "Verified only"],
    ["weak", "All (+Weak)"],
  ];
  const typesPresent = ALL_NODE_TYPES.filter((t) => allNodes.some((n) => n.type === t) || ["domain", "ip", "email", "username", "phone"].includes(t));
  wrap.appendChild(h("div", { class: "graph-toolbar" }, [
    h("div", { class: "graph-legend" }, typesPresent.map((t) => {
      const cnt = allNodes.filter((n) => n.type === t).length;
      const off = Boolean(gState.hiddenTypes[t]);
      return h("button", {
        class: `legend-pill${off ? " off" : ""}`,
        type: "button",
        onClick: () => {
          gState.hiddenTypes[t] = !off;
          gState.fitted = false;
          evTargetToggle(t);
        },
      }, [
        h("span", { class: "legend-dot", style: `background:${NODE_COLORS[t]}` }),
        h("span", { text: `${t} (${cnt})` }),
      ]);
    })),
    h("div", { style: "display:flex; gap:6px; flex-wrap:wrap; align-items:center;" }, [
      h("div", { class: "corr-filter-pills" }, tierPills.map(([tid, lbl]) =>
        h("button", {
          class: `legend-pill${gState.minTier === tid ? " active" : ""}`,
          type: "button",
          text: lbl,
          onClick: () => {
            gState.minTier = tid;
            gState.fitted = false;
            ctx.renderMain();
          },
        }),
      )),
      h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "+", onClick: () => { zoomAt(1.25); renderSvg(); } }),
      h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "−", onClick: () => { zoomAt(0.8); renderSvg(); } }),
      h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Fit", onClick: () => { fitGraph(); renderSvg(); } }),
      h("button", {
        class: "btn btn-secondary btn-sm",
        type: "button",
        text: gState.labelMode === "all" ? "Labels: All" : gState.labelMode === "off" ? "Labels: Off" : "Labels: Auto",
        onClick: () => {
          const nextIdx = (LABEL_MODES.indexOf(gState.labelMode) + 1) % LABEL_MODES.length;
          gState.labelMode = LABEL_MODES[nextIdx];
          ctx.renderMain();
        },
      }),
      h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Reset Layout", onClick: () => {
        gState.positions = {};
        gState.hasUserSelection = false;
        const dp = layoutGraphNodes(allNodes, allEdges, GRAPH_VIEW_W, GRAPH_VIEW_H);
        for (const n of allNodes) gState.positions[n.id] = dp.get(n.id) || { x: GRAPH_VIEW_W / 2, y: GRAPH_VIEW_H / 2 };
        fitGraph();
        renderSvg();
      } }),
    ]),
  ]));

  function evTargetToggle(_t) {
    ctx.renderMain();
  }

  if (!allNodes.length) {
    wrap.appendChild(h("div", { class: "panel empty-state" }, [
      icon("graph", 30),
      h("div", { style: "font-weight:600; color:var(--text-dark);", text: "Graph is empty" }),
      h("div", { class: "field-help", text: "Run searches, attach tool runs/workflows, or add findings and notes containing domains, emails, IPs, usernames, or phone numbers." }),
    ]));
    return wrap;
  }

  renderSvg();
  renderPivot();
  wrap.appendChild(h("div", { class: "graph-layout" }, [
    h("div", { class: "graph-canvas-wrap" }, [svgEl]),
    pivotHost,
  ]));
  return wrap;
}

export function renderCasesView(container, ctx, animate = false) {
  const { state, api, toast, renderSubHero } = ctx;
  state.caseSearch = state.caseSearch ?? "";
  state.caseTagFilter = state.caseTagFilter ?? "";
  state.caseStatusFilter = state.caseStatusFilter ?? "all";
  state.caseTab = state.caseTab || "findings";
  state.caseFindingFilter = state.caseFindingFilter ?? "";
  state.reportTemplateId = state.reportTemplateId || "executive";

  const openCase = async (cid) => {
    const seq = ++caseOpenSeq;
    try {
      const [cRes, tRes] = await Promise.all([
        api(`/api/cases/${cid}`),
        api("/api/reports/templates"),
      ]);
      if (seq !== caseOpenSeq) return;
      if (state.activeCaseId !== cid) state.dupResult = null;
      state.activeCase = cRes.case;
      state.activeCaseId = cid;
      state.reportTemplates = tRes.templates || [];
      if (!state.workflows?.length) {
        const wfRes = await api("/api/workflows").catch(() => ({ workflows: [] }));
        if (seq !== caseOpenSeq) return;
        state.workflows = wfRes.workflows || [];
      }
      ctx.renderMain();
    } catch (e) {
      if (seq === caseOpenSeq) toast(e.message, "err");
    }
  };

  const openCreateCaseModal = () => {
    const titleIn = h("input", { class: "input", type: "text", placeholder: "e.g. Acme Corp Recon" });
    const targetIn = h("input", { class: "input", type: "text", placeholder: "example.com, name@domain.com, or John Doe", required: true });
    const typeSel = h("select", { class: "select" }, [
      ["", "Auto-detect"],
      ["domain", "Domain"],
      ["email", "Email"],
      ["username", "Username"],
      ["person", "Person / Name"],
      ["ip", "IP Address"],
      ["phone", "Phone"],
    ].map(([v, l]) => h("option", { value: v, text: l })));
    const tagsIn = h("input", { class: "input", type: "text", placeholder: "recon, client, external" });
    const descIn = h("textarea", { class: "textarea", placeholder: "Scope & investigation goals…" });

    const modal = ctx.openCustomModal([
      h("div", { class: "modal-head" }, [
        h("span", { class: "tool-icon-tile lg cat-domain_web" }, [icon("cases", 20)]),
        h("div", {}, [
          h("h3", { text: "New Investigation Case" }),
          h("p", { text: "Group runs, searches, chains, graph nodes, findings, and notes in one dossier." }),
        ]),
        h("button", { class: "modal-close", type: "button", onClick: ctx.closeModal }, [icon("x", 16)]),
      ]),
      h("div", { class: "field" }, [h("label", { text: "Case Title" }), titleIn]),
      h("div", { style: "display:grid; grid-template-columns:1fr 150px; gap:10px;" }, [
        h("div", { class: "field" }, [h("label", { text: "Target" }), targetIn]),
        h("div", { class: "field" }, [h("label", { text: "Target Type" }), typeSel]),
      ]),
      h("div", { class: "field" }, [h("label", { text: "Tags (comma-separated)" }), tagsIn]),
      h("div", { class: "field" }, [h("label", { text: "Description" }), descIn]),
      h("div", { class: "modal-actions" }, [
        h("button", { class: "btn btn-ghost btn-sm", type: "button", text: "Cancel", onClick: ctx.closeModal }),
        h("button", {
          class: "btn btn-primary btn-sm",
          type: "button",
          text: "Create Case",
          onClick: async () => {
            try {
              const res = await api("/api/cases", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                  title: titleIn.value.trim(),
                  target: targetIn.value.trim(),
                  target_type: typeSel.value,
                  tags: tagsIn.value,
                  description: descIn.value.trim(),
                }),
              });
              ctx.closeModal();
              await ctx.refreshCases();
              await openCase(res.case.id);
              toast("Case created.", "ok");
            } catch (e) {
              toast(e.message, "err");
            }
          },
        }),
      ]),
    ], "New Investigation Case");
    void modal;
    targetIn.focus();
  };

  // === Detail View ===
  if (state.activeCase) {
    const c = state.activeCase;
    container.appendChild(renderSubHero(
      c.title,
      `Target: ${c.target} (${c.target_type}) · ${c.findings.length} findings · ${(c.graph?.nodes || []).length} graph nodes`,
      h("div", { style: "display:flex; gap:8px; flex-wrap:wrap;" }, [
        h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "← All Cases", onClick: () => {
          state.activeCase = null;
          state.activeCaseId = null;
          ctx.renderMain();
        } }),
        h("button", {
          class: "btn btn-danger btn-sm",
          type: "button",
          text: "Delete Case",
          onClick: async () => {
            if (!confirm(`Delete case "${c.title}"? Linked runs stay in History.`)) return;
            try {
              await api(`/api/cases/${c.id}`, { method: "DELETE" });
              state.activeCase = null;
              state.activeCaseId = null;
              await ctx.refreshCases();
              ctx.renderMain();
              toast("Case deleted.", "ok");
            } catch (e) {
              toast(e.message, "err");
            }
          },
        }),
      ]),
    ));

    const wrap = h("div", { class: `page-wrap${animate ? " view-enter" : ""}` });

    // Editable tags & status header
    const tagsInput = h("input", { class: "input", style: "max-width:260px; padding:5px 9px;", type: "text", value: (c.tags || []).join(", "), placeholder: "tag1, tag2" });
    const statusSel = h("select", { class: "select", style: "max-width:130px; padding:5px 9px;" }, ["active", "closed", "archived"].map((st) => h("option", { value: st, text: st, selected: c.status === st })));
    wrap.appendChild(h("div", { class: "panel", style: "margin-bottom:14px; display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap;" }, [
      h("div", { style: "display:flex; align-items:center; gap:8px; flex-wrap:wrap;" }, [
        icon("tag", 14),
        ...(c.tags || []).map((t) => h("span", { class: "tag-chip", text: `#${t}` })),
        !c.tags?.length ? h("span", { class: "field-help", text: "No tags" }) : null,
      ]),
      h("div", { style: "display:flex; align-items:center; gap:6px; flex-wrap:wrap;" }, [
        tagsInput,
        statusSel,
        h("button", {
          class: "btn btn-secondary btn-sm",
          type: "button",
          text: "Save Meta",
          onClick: async () => {
            try {
              await api(`/api/cases/${c.id}`, {
                method: "PATCH",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ tags: tagsInput.value, status: statusSel.value }),
              });
              await openCase(c.id);
              await ctx.refreshCases();
              toast("Case updated.", "ok");
            } catch (e) {
              toast(e.message, "err");
            }
          },
        }),
      ]),
    ]));

    // Tabs
    const tabs = [
      ["findings", `Findings (${c.findings.length})`, "search"],
      ["graph", `Graph (${(c.graph?.nodes || []).length})`, "graph"],
      ["activity", `Runs & Searches (${(c.runs || []).length + (c.searches || []).length + (c.workflow_runs || []).length})`, "history"],
      ["duplicates", "Duplicates", "diff"],
      ["notes", `Notes (${(c.notes || []).length})`, "note"],
      ["report", "Report Export", "download"],
    ];
    wrap.appendChild(h("div", { class: "tab-bar" }, tabs.map(([id, label, ic]) =>
      h("button", {
        class: `tab-btn${state.caseTab === id ? " active" : ""}`,
        type: "button",
        onClick: () => {
          state.caseTab = id;
          ctx.renderMain();
        },
      }, [icon(ic, 13), h("span", { text: label })]),
    )));

    if (state.caseTab === "findings") {
      const fVal = h("input", { class: "input", style: "flex:1; min-width:200px;", type: "text", placeholder: "Add manual finding (domain, URL, email, IP, note)…" });
      const fKind = h("input", { class: "input", style: "max-width:120px;", type: "text", value: "Manual", placeholder: "Type" });
      wrap.appendChild(h("form", {
        class: "panel",
        style: "margin-bottom:12px; display:flex; gap:8px; flex-wrap:wrap; align-items:center;",
        onSubmit: async (e) => {
          e.preventDefault();
          if (!fVal.value.trim()) return;
          try {
            await api(`/api/cases/${c.id}/attach`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                finding: { value: fVal.value.trim(), kind: fKind.value.trim() || "Manual" },
              }),
            });
            await openCase(c.id);
            toast("Finding added.", "ok");
          } catch (err) {
            toast(err.message, "err");
          }
        },
      }, [fVal, fKind, h("button", { class: "btn btn-primary btn-sm", type: "submit", text: "+ Add Finding" })]));

      const findingsHost = h("div", {});
      const renderFindingsList = () => {
        findingsHost.innerHTML = "";
        const fq = state.caseFindingFilter.trim().toLowerCase();
        const rows = (c.findings || []).filter((f) => !fq || `${f.value} ${f.kind} ${f.meta} ${(f.sources || []).join(" ")}`.toLowerCase().includes(fq));
        if (!rows.length) {
          findingsHost.appendChild(h("div", { class: "panel empty-state", text: "No findings yet. Run searches or workflows linked to this case." }));
          return;
        }
        const showAiProb = rows.some((f) => f.is_ai_probability && typeof f.probability_pct === "number");
        const fHeaders = showAiProb
          ? ["AI Prob", "Finding", "Type", "Found By & Source Code", ""]
          : ["Finding", "Type", "Found By & Source Code", ""];
        findingsHost.appendChild(h("div", { class: "table-wrap" }, [
          h("table", {}, [
            h("thead", {}, [h("tr", {}, fHeaders.map((l) => h("th", { text: l })))]),
            h("tbody", {}, rows.map((f) => {
              const tUrl = safeUrl(f.target_url || (typeof f.value === "string" && /^https?:\/\//i.test(f.value) ? f.value : ""));
              return h("tr", {}, [
                showAiProb
                  ? h("td", {}, [
                      f.is_ai_probability && typeof f.probability_pct === "number"
                        ? probBadge(f.probability_pct)
                        : h("span", { class: "field-help", text: "—" }),
                    ])
                  : null,
                h("td", { style: "word-break:break-word;" }, [
                  tUrl ? extLink(tUrl, f.value, { small: false }) : h("span", { class: "mono", text: f.value }),
                  f.meta ? h("div", { class: "field-help mono", text: f.meta }) : null,
                  f.links
                    ? h("div", { class: "links-inline-row" }, [
                        f.links.openstreetmap ? extLink(f.links.openstreetmap, "OpenStreetMap", { small: true, map: true }) : null,
                        f.links.google_maps ? extLink(f.links.google_maps, "Google Maps", { small: true, map: true }) : null,
                        f.links.bing_maps ? extLink(f.links.bing_maps, "Bing Maps", { small: true, map: true }) : null,
                      ])
                    : null,
                ]),
                h("td", {}, [h("span", { class: "badge badge-neutral", text: f.kind || "—" })]),
                h("td", {}, [
                  h("span", { class: (f.sources || []).length > 1 ? "badge badge-ok" : "badge badge-neutral", text: (f.sources || []).join(", ") || "—" }),
                  f.source_urls?.length ? renderSourceLinksRow(f.source_urls, true) : null,
                ]),
                h("td", {}, [
                  f.origin_type === "manual"
                    ? h("button", {
                        class: "btn btn-ghost btn-sm",
                        type: "button",
                        title: "Remove finding",
                        onClick: async () => {
                          try {
                            await api(`/api/cases/${c.id}/detach`, {
                              method: "POST",
                              headers: { "Content-Type": "application/json" },
                              body: JSON.stringify({ finding_id: f.id }),
                            });
                            await openCase(c.id);
                          } catch (err) {
                            toast(err.message, "err");
                          }
                        },
                      }, [icon("x", 12)])
                    : null,
                ]),
              ]);
            })),
          ]),
        ]));
      };

      const filterEl = h("input", {
        class: "basic-filter-input",
        style: "margin-bottom:10px; width:260px;",
        type: "text",
        placeholder: "Filter findings…",
        value: state.caseFindingFilter,
        onInput: (e) => {
          state.caseFindingFilter = e.target.value;
          renderFindingsList();
        },
      });
      wrap.appendChild(filterEl);
      renderFindingsList();
      wrap.appendChild(findingsHost);
    } else if (state.caseTab === "graph") {
      wrap.appendChild(buildGraphWidget(c, ctx, () => openCase(c.id)));
    } else if (state.caseTab === "activity") {
      // Attach existing search/run/workflow
      const unlinkedSearches = (state.searches || []).filter((s) => !(c.search_ids || []).includes(s.id));
      const unlinkedRuns = (state.runs || []).filter((r) => !(c.run_ids || []).includes(r.id));
      const sSel = h("select", { class: "select", style: "max-width:280px;" }, [
        h("option", { value: "", text: "Attach a recent search…" }),
        ...unlinkedSearches.slice(0, 25).map((s) => h("option", { value: s.id, text: `${s.goal_label}: ${s.target} (${s.unique_count})` })),
      ]);
      const rSel = h("select", { class: "select", style: "max-width:280px;" }, [
        h("option", { value: "", text: "Attach a recent tool run…" }),
        ...unlinkedRuns.slice(0, 25).map((r) => h("option", { value: r.id, text: `${r.tool_name} (${r.status})` })),
      ]);
      wrap.appendChild(h("div", { class: "panel", style: "margin-bottom:14px; display:flex; gap:8px; flex-wrap:wrap; align-items:center;" }, [
        sSel,
        h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Attach Search", onClick: async () => {
          if (!sSel.value) return;
          try {
            await api(`/api/cases/${c.id}/attach`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ search_id: sSel.value }) });
            await openCase(c.id);
            toast("Search attached & findings merged.", "ok");
          } catch (err) {
            toast(err.message, "err");
          }
        } }),
        rSel,
        h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Attach Run", onClick: async () => {
          if (!rSel.value) return;
          try {
            await api(`/api/cases/${c.id}/attach`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ run_id: rSel.value }) });
            await openCase(c.id);
            toast("Run attached.", "ok");
          } catch (err) {
            toast(err.message, "err");
          }
        } }),
      ]));

      const rows = [
        ...(c.searches || []).map((s) => ({ kind: "Search", title: `${s.goal_label}: ${s.target}`, status: s.status, meta: `${s.unique_count || 0} unique`, at: s.started_at, open: () => { state.activeSearch = s; state.activeSearchId = s.id; ctx.navigate("find"); }, detach: { search_id: s.id } })),
        ...(c.workflow_runs || []).map((wr) => ({ kind: "Chain", title: `${wr.workflow_name}: ${wr.target}`, status: wr.status, meta: `${(wr.findings || []).length} findings`, at: wr.started_at, open: () => { state.activeWorkflowRun = wr; state.activeWorkflowRunId = wr.id; ctx.navigate("workflows"); }, detach: { workflow_run_id: wr.id } })),
        ...(c.runs || []).map((r) => ({ kind: "Tool Run", title: `${r.tool_name}`, status: r.status, meta: r.command?.slice(0, 60) || "", at: r.started_at, open: () => ctx.openTool(r.tool_id, r.id), detach: { run_id: r.id } })),
      ].sort((a, b) => (b.at || "").localeCompare(a.at || ""));

      if (!rows.length) {
        wrap.appendChild(h("div", { class: "panel empty-state", text: "No linked runs, searches, or chains yet." }));
      } else {
        wrap.appendChild(h("div", { class: "table-wrap" }, [
          h("table", {}, [
            h("thead", {}, [h("tr", {}, ["Kind", "Target / Command", "Status", "Info", "Time", ""].map((l) => h("th", { text: l })))]),
            h("tbody", {}, rows.map((row) => h("tr", {}, [
              h("td", {}, [h("span", { class: "badge badge-neutral", text: row.kind })]),
              h("td", { class: "mono", text: row.title }),
              h("td", {}, [h("span", { class: `badge ${row.status === "completed" ? "badge-ok" : "badge-neutral"}`, text: row.status })]),
              h("td", { class: "field-help mono", text: row.meta }),
              h("td", { class: "field-help mono", text: formatTimeAgo(row.at) }),
              h("td", { style: "white-space:nowrap;" }, [
                h("div", { class: "table-actions" }, [
                  h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Open", onClick: row.open }),
                  h("button", { class: "btn btn-ghost btn-sm", type: "button", text: "Detach", onClick: async () => {
                    try {
                      await api(`/api/cases/${c.id}/detach`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(row.detach) });
                      await openCase(c.id);
                    } catch (err) {
                      toast(err.message, "err");
                    }
                  } }),
                ]),
              ]),
            ]))),
          ]),
        ]));
      }
    } else if (state.caseTab === "duplicates") {
      state.dupThreshold = state.dupThreshold ?? 10;
      state.dupScope = state.dupScope || "case";
      state.dupResult = state.dupResult || null;
      const runScan = async () => {
        try {
          const res = await api(`/api/cases/${c.id}/duplicates?threshold=${state.dupThreshold}&scope=${encodeURIComponent(state.dupScope)}`);
          state.dupResult = res;
          ctx.renderMain();
        } catch (err) {
          toast(err.message, "err");
        }
      };
      const thrLabel = h("label", { class: "field-help", text: `Threshold (bits): ${state.dupThreshold}` });
      wrap.appendChild(h("div", { class: "panel", style: "margin-bottom:14px; display:flex; gap:10px; flex-wrap:wrap; align-items:center;" }, [
        h("select", { class: "select", style: "max-width:210px;", onChange: (e) => (state.dupScope = e.target.value) }, [
          h("option", { value: "case", text: "Case Geo-Photo images", selected: state.dupScope === "case" }),
          h("option", { value: "all_geo", text: "All Geo-Photo jobs", selected: state.dupScope === "all_geo" }),
        ]),
        thrLabel,
        h("input", {
          type: "range",
          min: 0,
          max: 24,
          value: state.dupThreshold,
          onInput: (e) => {
            state.dupThreshold = Number(e.target.value);
            thrLabel.textContent = `Threshold (bits): ${state.dupThreshold}`;
          },
        }),
        h("button", { class: "btn btn-primary btn-sm", type: "button", text: "Scan Duplicates (ImageHash)", onClick: runScan }),
      ]));
      const dr = state.dupResult;
      if (!dr) {
        wrap.appendChild(h("div", { class: "panel empty-state", text: "Click Scan Duplicates (ImageHash) to group exact, resized, or cropped photo copies via pHash/dHash." }));
      } else if (!dr.imagehash_installed) {
        wrap.appendChild(h("div", { class: "panel empty-state" }, [
          h("div", { style: "font-weight:700; color:var(--text-dark);", text: "ImageHash is not installed yet" }),
          h("div", { class: "field-help", text: dr.install_hint || "Install ImageHash from Tools to run perceptual duplicate matching." }),
          h("button", { class: "btn btn-primary btn-sm", type: "button", text: "Open ImageHash", onClick: () => ctx.openTool("imagehash") }),
        ]));
      } else if (!(dr.clusters || []).length) {
        wrap.appendChild(h("div", { class: "panel empty-state", text: `Scanned ${dr.scanned_count} photo(s) — no duplicates within ${dr.threshold} Hamming bits.` }));
      } else {
        wrap.appendChild(h("div", { class: "field-help", style: "margin-bottom:8px;", text: `Scanned ${dr.scanned_count} photo(s) · ${dr.duplicate_groups} duplicate group(s) found` }));
        for (const cl of dr.clusters) {
          wrap.appendChild(h("div", { class: "panel", style: "margin-bottom:12px;" }, [
            h("div", { class: "panel-header" }, [
              h("span", { class: `badge ${cl.kind === "exact" ? "badge-err" : "badge-warn"}`, text: `${cl.kind === "exact" ? "Exact match" : "Near duplicate"} · ${cl.similarity_pct}%` }),
              h("span", { class: "field-help mono", text: `Hamming distance: ${cl.min_distance}–${cl.max_distance} bits (${cl.items.length} photos)` }),
            ]),
            h("div", { style: "display:grid; grid-template-columns:repeat(auto-fill, minmax(150px, 1fr)); gap:10px;" }, cl.items.map((it) => {
              const imgHref = safeMediaUrl(it.image_url);
              return h("div", { style: "border:1px solid var(--border); border-radius:6px; overflow:hidden; background:var(--surface-alt);" }, [
                imgHref ? h("img", { src: imgHref, alt: it.filename, style: "width:100%; height:100px; object-fit:cover; display:block;" }) : null,
                h("div", { style: "padding:6px;" }, [
                  h("div", { class: "mono", style: "font-size:calc(11px * var(--font-scale)); word-break:break-all;", text: it.filename }),
                  h("div", { class: "field-help mono", text: `${it.size || ""} · ${it.phash.slice(0, 8)}` }),
                ]),
              ]);
            })),
          ]));
        }
      }
    } else if (state.caseTab === "notes") {
      const noteArea = h("textarea", { class: "textarea", placeholder: "Write investigation notes, observations, entities (domains/emails/IPs mentioned here auto-appear in the Graph)…" });
      const pinCb = h("input", { type: "checkbox" });
      wrap.appendChild(h("form", {
        class: "panel",
        style: "margin-bottom:14px;",
        onSubmit: async (e) => {
          e.preventDefault();
          if (!noteArea.value.trim()) return;
          try {
            await api(`/api/cases/${c.id}/notes`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ text: noteArea.value.trim(), pinned: pinCb.checked }),
            });
            await openCase(c.id);
            toast("Note saved.", "ok");
          } catch (err) {
            toast(err.message, "err");
          }
        },
      }, [
        noteArea,
        h("div", { style: "display:flex; justify-content:space-between; align-items:center; margin-top:8px; flex-wrap:wrap; gap:8px;" }, [
          h("label", { style: "display:flex; align-items:center; gap:6px; font-size:calc(12px * var(--font-scale)); cursor:pointer;" }, [pinCb, "Pin note"]),
          h("button", { class: "btn btn-primary btn-sm", type: "submit", text: "Add Note" }),
        ]),
      ]));

      if (!(c.notes || []).length) {
        wrap.appendChild(h("div", { class: "panel empty-state", text: "No notes yet." }));
      } else {
        for (const n of c.notes) {
          wrap.appendChild(h("div", { class: `note-card${n.pinned ? " pinned" : ""}` }, [
            h("div", { style: "display:flex; justify-content:space-between; align-items:center; gap:8px;" }, [
              h("div", { class: "field-help mono", text: `${n.pinned ? "PINNED · " : ""}${(n.created_at || "").slice(0, 19).replace("T", " ")} UTC` }),
              h("div", { style: "display:flex; gap:4px;" }, [
                h("button", {
                  class: "btn btn-ghost btn-sm",
                  type: "button",
                  text: n.pinned ? "Unpin" : "Pin",
                  onClick: async () => {
                    try {
                      await api(`/api/cases/${c.id}/notes/${n.id}`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ pinned: !n.pinned }) });
                      await openCase(c.id);
                    } catch (err) {
                      toast(err.message, "err");
                    }
                  },
                }),
                h("button", {
                  class: "btn btn-ghost btn-sm",
                  type: "button",
                  onClick: async () => {
                    try {
                      await api(`/api/cases/${c.id}/notes/${n.id}`, { method: "DELETE" });
                      await openCase(c.id);
                    } catch (err) {
                      toast(err.message, "err");
                    }
                  },
                }, [icon("trash", 12)]),
              ]),
            ]),
            h("div", { class: "note-text", "data-i18n-skip": "1", text: n.text }),
          ]));
        }
      }
    } else if (state.caseTab === "report") {
      const templates = state.reportTemplates || [];
      const activeTpl = templates.find((t) => t.id === state.reportTemplateId) || templates[0];
      wrap.appendChild(h("div", { class: "panel", style: "margin-bottom:14px;" }, [
        h("div", { class: "panel-header" }, [
          h("h3", { class: "panel-title", text: "1. Choose Report Template" }),
          h("span", { class: "field-help", text: "Basic filter rules + custom reusable templates" }),
        ]),
        h("div", { class: "tpl-grid" }, templates.map((tpl) =>
          h("div", {
            class: `tpl-card${tpl.id === activeTpl?.id ? " active" : ""}`,
            onClick: () => {
              state.reportTemplateId = tpl.id;
              ctx.renderMain();
            },
          }, [
            h("div", { style: "display:flex; justify-content:space-between; align-items:center; gap:6px;" }, [
              h("strong", { style: "color:var(--text-dark); font-size:calc(13px * var(--font-scale));", text: tpl.name }),
              tpl.is_builtin
                ? h("span", { class: "badge badge-neutral", text: tpl.min_confidence > 0 ? `AI ≥${tpl.min_confidence}%` : `≤${tpl.max_findings}` })
                : h("button", {
                    class: "btn btn-ghost btn-sm",
                    type: "button",
                    title: "Delete custom template",
                    onClick: async (e) => {
                      e.stopPropagation();
                      try {
                        await api(`/api/reports/templates/${tpl.id}`, { method: "DELETE" });
                        state.reportTemplates = templates.filter((x) => x.id !== tpl.id);
                        if (state.reportTemplateId === tpl.id) state.reportTemplateId = "executive";
                        ctx.renderMain();
                      } catch (err) {
                        toast(err.message, "err");
                      }
                    },
                  }, [icon("x", 11)]),
            ]),
            h("div", { class: "field-help", text: tpl.description }),
          ]),
        )),
        h("div", { style: "display:flex; gap:8px; flex-wrap:wrap; align-items:center; margin-top:8px;" }, [
          h("span", { style: "font-weight:700; color:var(--text-dark); margin-right:6px;", text: "2. Export:" }),
          ...["pdf", "html", "md", "json", "csv"].map((fmt) =>
            h("a", {
              class: fmt === "pdf" || fmt === "html" ? "btn btn-primary btn-sm" : "btn btn-secondary btn-sm",
              href: `/api/cases/${c.id}/export?format=${fmt}&template=${encodeURIComponent(activeTpl?.id || "executive")}`,
              download: "",
            }, [icon("download", 12), h("span", { text: fmt.toUpperCase() })]),
          ),
          h("a", {
            class: "btn btn-secondary btn-sm",
            href: `/api/cases/${c.id}/export?format=html&inline=1&template=${encodeURIComponent(activeTpl?.id || "executive")}`,
            target: "_blank",
            rel: "noopener noreferrer",
            title: "Open printable Unicode HTML report (preserves Cyrillic, Uzbek, Arabic, CJK)",
          }, [icon("external", 12), h("span", { text: "Print / Unicode PDF" })]),
        ]),
      ]));

      // Custom template builder
      const tName = h("input", { class: "input", type: "text", placeholder: "Custom template name (e.g. High-Conf Subdomains)" });
      const tDesc = h("input", { class: "input", type: "text", placeholder: "Short description" });
      const tMin = h("input", { class: "input", type: "number", min: 0, max: 100, value: 0 });
      const tMax = h("input", { class: "input", type: "number", min: 1, max: 5000, value: 200 });
      const tKinds = h("input", { class: "input", type: "text", placeholder: "Optional types: Host, IP, HTTP, Registered" });
      const tExcl = h("input", { class: "input mono", type: "text", placeholder: "Exclude regex (optional)" });
      const cbNotes = h("input", { type: "checkbox", checked: true });
      const cbGraph = h("input", { type: "checkbox", checked: true });
      const cbRuns = h("input", { type: "checkbox", checked: false });
      const cbSrc = h("input", { type: "checkbox", checked: true });

      wrap.appendChild(h("form", {
        class: "panel",
        onSubmit: async (e) => {
          e.preventDefault();
          try {
            const res = await api("/api/reports/templates", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                name: tName.value.trim(),
                description: tDesc.value.trim(),
                min_confidence: Number(tMin.value || 0),
                max_findings: Number(tMax.value || 200),
                allowed_kinds: tKinds.value,
                exclude_regex: tExcl.value.trim(),
                include_notes: cbNotes.checked,
                include_graph_summary: cbGraph.checked,
                include_runs: cbRuns.checked,
                include_source_links: cbSrc.checked,
              }),
            });
            state.reportTemplates = [...(state.reportTemplates || []), res.template];
            state.reportTemplateId = res.template.id;
            toast(`Saved template "${res.template.name}".`, "ok");
            ctx.renderMain();
          } catch (err) {
            toast(err.message, "err");
          }
        },
      }, [
        h("div", { class: "panel-header" }, [h("h3", { class: "panel-title", text: "Create Custom Report Template" })]),
        h("div", { style: "display:grid; grid-template-columns:repeat(auto-fit, minmax(220px,1fr)); gap:10px;" }, [
          h("div", { class: "field" }, [h("label", { text: "Name" }), tName]),
          h("div", { class: "field" }, [h("label", { text: "Description" }), tDesc]),
          h("div", { class: "field" }, [h("label", { text: "Min AI Probability (%)" }), tMin]),
          h("div", { class: "field" }, [h("label", { text: "Max Findings" }), tMax]),
          h("div", { class: "field" }, [h("label", { text: "Allowed Types (comma-sep)" }), tKinds]),
          h("div", { class: "field" }, [h("label", { text: "Exclude Regex" }), tExcl]),
        ]),
        h("div", { style: "display:flex; gap:14px; flex-wrap:wrap; margin:8px 0 12px;" }, [
          h("label", { style: "display:flex; gap:6px; align-items:center;" }, [cbNotes, "Include notes"]),
          h("label", { style: "display:flex; gap:6px; align-items:center;" }, [cbGraph, "Include graph summary"]),
          h("label", { style: "display:flex; gap:6px; align-items:center;" }, [cbRuns, "Include timeline/runs"]),
          h("label", { style: "display:flex; gap:6px; align-items:center;" }, [cbSrc, "Include source code links"]),
        ]),
        h("button", { class: "btn btn-primary btn-sm", type: "submit", text: "Save Template" }),
      ]));
    }

    container.appendChild(wrap);
    return;
  }

  // === List View ===
  container.appendChild(renderSubHero(
    "Cases & Investigations",
    "One dossier per target: linked runs, searches, chains, graph pivots, notes, tags, and unified report exports.",
    h("button", { class: "btn btn-cta-orange btn-sm", type: "button", onClick: openCreateCaseModal }, [icon("plus", 13), h("span", { text: "New Case" })]),
  ));

  const wrap = h("div", { class: `page-wrap${animate ? " view-enter" : ""}` });
  const casesHost = h("div", {});

  const renderCasesList = () => {
    casesHost.innerHTML = "";
    const cases = state.cases || [];
    if (!cases.length) {
      casesHost.appendChild(h("div", { class: "panel empty-state" }, [
        icon("cases", 30),
        h("div", { style: "font-weight:700; color:var(--text-dark);", text: "No investigation cases yet" }),
        h("div", { class: "field-help", text: "Create a case for a person, domain, email, or username to collect findings, build an entity graph, and export reports." }),
        h("button", { class: "btn btn-primary btn-sm", type: "button", text: "+ Create First Case", onClick: openCreateCaseModal }),
      ]));
      return;
    }
    casesHost.appendChild(h("div", { class: "cases-grid" }, cases.map((c) =>
      h("div", { class: "case-card", onClick: () => openCase(c.id) }, [
        h("div", { style: "display:flex; justify-content:space-between; align-items:flex-start; gap:8px;" }, [
          h("div", { style: "min-width:0;" }, [
            h("div", { style: "font-weight:700; font-size:calc(15px * var(--font-scale)); color:var(--text-dark);", "data-i18n-skip": "1", text: c.title }),
            h("div", { class: "mono", style: "color:var(--primary); font-size:calc(12px * var(--font-scale)); word-break:break-all;", text: c.target || "—" }),
          ]),
          h("span", { class: `badge ${c.status === "active" ? "badge-ok" : "badge-neutral"}`, text: c.status }),
        ]),
        c.description ? h("div", { class: "field-help", "data-i18n-skip": "1", text: c.description.slice(0, 120) }) : null,
        (c.tags || []).length ? h("div", { style: "display:flex; flex-wrap:wrap; gap:4px;" }, c.tags.map((t) => h("span", { class: "tag-chip", text: `#${t}` }))) : null,
        h("div", { class: "meta-row", style: "margin-top:auto;" }, [
          h("span", { class: "badge badge-info", text: `${c.findings_count} findings` }),
          h("span", { class: "badge badge-neutral", text: `${c.runs_count + c.searches_count + c.workflow_runs_count} jobs` }),
          h("span", { class: "badge badge-neutral", text: `${c.notes_count} notes` }),
          h("span", { class: "field-help mono", style: "margin-left:auto;", text: formatTimeAgo(c.updated_at) }),
        ]),
      ]),
    )));
  };

  const fetchCasesOrdered = async () => {
    const seq = ++caseSearchSeq;
    const qs = new URLSearchParams();
    if (state.caseSearch) qs.set("q", state.caseSearch);
    if (state.caseTagFilter) qs.set("tag", state.caseTagFilter);
    if (state.caseStatusFilter && state.caseStatusFilter !== "all") qs.set("status", state.caseStatusFilter);
    try {
      const res = await api(`/api/cases?${qs.toString()}`);
      if (seq !== caseSearchSeq) return;
      state.cases = res.cases || [];
      state.caseTags = res.tags || [];
      renderCasesList();
    } catch (err) {
      if (seq === caseSearchSeq) toast(err.message, "err");
    }
  };

  const searchIn = h("input", {
    class: "input",
    style: "flex:1; min-width:220px;",
    type: "text",
    placeholder: "Search cases by title, target, tag, note, or finding…",
    value: state.caseSearch,
    onInput: (e) => {
      state.caseSearch = e.target.value;
      fetchCasesOrdered();
    },
  });
  const statusFilter = h("select", {
    class: "select",
    style: "max-width:140px;",
    onChange: (e) => {
      state.caseStatusFilter = e.target.value;
      fetchCasesOrdered();
    },
  }, [["all", "All Status"], ["active", "Active"], ["closed", "Closed"], ["archived", "Archived"]].map(([v, l]) => h("option", { value: v, text: l, selected: state.caseStatusFilter === v })));

  wrap.appendChild(h("div", { class: "panel", style: "margin-bottom:16px;" }, [
    h("div", { style: "display:flex; gap:8px; flex-wrap:wrap; align-items:center;" }, [searchIn, statusFilter]),
    (state.caseTags || []).length
      ? h("div", { style: "display:flex; gap:6px; flex-wrap:wrap; margin-top:10px;" }, [
          h("button", {
            class: `tag-chip${!state.caseTagFilter ? " active" : ""}`,
            type: "button",
            text: "All tags",
            onClick: async () => { state.caseTagFilter = ""; await fetchCasesOrdered(); ctx.renderMain(); },
          }),
          ...state.caseTags.map((tg) => h("button", {
            class: `tag-chip${state.caseTagFilter === tg ? " active" : ""}`,
            type: "button",
            text: `#${tg}`,
            onClick: async () => { state.caseTagFilter = state.caseTagFilter === tg ? "" : tg; await fetchCasesOrdered(); ctx.renderMain(); },
          })),
        ])
      : null,
  ]));

  renderCasesList();
  wrap.appendChild(casesHost);
  container.appendChild(wrap);
}
