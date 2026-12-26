// Geo-Photo Studio: Interactive OSM/Satellite/Split Map, Confidence Card + Satellite Compare,
// Batch Folder Analysis, Solar/Shadow Time-of-Day Estimator, and Offline OCR Sign Hints.
import { icon } from "/icons.js";
import { createGeoMap } from "/geo_map.js";
import { extLink, formatTimeAgo, h, probBadge, safeMediaUrl, safeUrl, sourceCodeLink } from "/ui_helpers.js";

function verdictBadge(card) {
  const v = card?.verdict || "none";
  const cls = v === "exif_verified" || v === "high" ? "badge-ok" : v === "medium" ? "badge-info" : v === "low" ? "badge-warn" : "badge-neutral";
  return h("span", { class: `badge ${cls}`, text: `${card?.verdict_label || "No data"} · ${card?.overall_pct ?? 0}%` });
}

function buildSolarSvg(solar) {
  const SVG_NS = "http://www.w3.org/2000/svg";
  const W = 520, H = 160, padL = 36, padR = 14, padT = 16, padB = 26;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  svg.setAttribute("class", "solar-svg");

  const xOf = (localH) => padL + (localH / 24) * plotW;
  const yOf = (el) => padT + ((90 - Math.max(-90, Math.min(90, el))) / 180) * plotH;
  const yZero = yOf(0);

  // Night shade below horizon
  const nightRect = document.createElementNS(SVG_NS, "rect");
  nightRect.setAttribute("x", String(padL));
  nightRect.setAttribute("y", String(yZero));
  nightRect.setAttribute("width", String(plotW));
  nightRect.setAttribute("height", String(padT + plotH - yZero));
  nightRect.setAttribute("fill", "rgba(20, 49, 98, 0.25)");
  svg.appendChild(nightRect);

  // Golden hour band (0..10 deg)
  const ghRect = document.createElementNS(SVG_NS, "rect");
  ghRect.setAttribute("x", String(padL));
  ghRect.setAttribute("y", String(yOf(10)));
  ghRect.setAttribute("width", String(plotW));
  ghRect.setAttribute("height", String(yZero - yOf(10)));
  ghRect.setAttribute("fill", "rgba(254, 164, 76, 0.16)");
  svg.appendChild(ghRect);

  // Horizon line
  const hor = document.createElementNS(SVG_NS, "line");
  hor.setAttribute("x1", String(padL));
  hor.setAttribute("x2", String(W - padR));
  hor.setAttribute("y1", String(yZero));
  hor.setAttribute("y2", String(yZero));
  hor.setAttribute("stroke", "rgba(160, 175, 200, 0.5)");
  hor.setAttribute("stroke-dasharray", "4 3");
  svg.appendChild(hor);

  // Solar arc path
  const curve = solar?.curve || [];
  if (curve.length) {
    const d = curve.map((p, i) => `${i === 0 ? "M" : "L"} ${xOf(p.local_h).toFixed(1)} ${yOf(p.elevation).toFixed(1)}`).join(" ");
    const path = document.createElementNS(SVG_NS, "path");
    path.setAttribute("d", d);
    path.setAttribute("fill", "none");
    path.setAttribute("stroke", "#fea44c");
    path.setAttribute("stroke-width", "2.4");
    svg.appendChild(path);
  }

  // Axis ticks
  for (const hr of [0, 4, 8, 12, 16, 20, 24]) {
    const tx = xOf(hr);
    const t = document.createElementNS(SVG_NS, "text");
    t.setAttribute("x", String(tx));
    t.setAttribute("y", String(H - 8));
    t.setAttribute("text-anchor", "middle");
    t.setAttribute("fill", "var(--text-dim)");
    t.setAttribute("font-size", "9.5");
    t.setAttribute("font-family", "monospace");
    t.textContent = `${String(hr).padStart(2, "0")}:00`;
    svg.appendChild(t);
  }
  for (const el of [60, 0, -60]) {
    const t = document.createElementNS(SVG_NS, "text");
    t.setAttribute("x", String(padL - 6));
    t.setAttribute("y", String(yOf(el) + 3));
    t.setAttribute("text-anchor", "end");
    t.setAttribute("fill", "var(--text-dim)");
    t.setAttribute("font-size", "9");
    t.setAttribute("font-family", "monospace");
    t.textContent = `${el}°`;
    svg.appendChild(t);
  }

  const drawDot = (hhmm, el, color, label) => {
    if (!hhmm || !hhmm.includes(":")) return;
    const [hh, mm] = hhmm.split(":").map(Number);
    const x = xOf(hh + (mm || 0) / 60);
    const y = yOf(el);
    const c = document.createElementNS(SVG_NS, "circle");
    c.setAttribute("cx", String(x));
    c.setAttribute("cy", String(y));
    c.setAttribute("r", "5");
    c.setAttribute("fill", color);
    c.setAttribute("stroke", "#ffffff");
    c.setAttribute("stroke-width", "1.6");
    svg.appendChild(c);
    const t = document.createElementNS(SVG_NS, "text");
    t.setAttribute("x", String(x));
    t.setAttribute("y", String(Math.max(11, y - 9)));
    t.setAttribute("text-anchor", "middle");
    t.setAttribute("fill", color);
    t.setAttribute("font-size", "9.5");
    t.setAttribute("font-weight", "700");
    t.setAttribute("font-family", "monospace");
    t.textContent = label;
    svg.appendChild(t);
  };

  if (solar?.exif_solar) {
    const tm = solar.exif_solar.exif_time_local.slice(11, 16);
    drawDot(tm, solar.exif_solar.elevation_deg, "#26a269", `EXIF ${tm}`);
  }
  if (solar?.shadow_estimate?.reachable) {
    const se = solar.shadow_estimate;
    drawDot(se.morning.local_time, se.implied_elevation_deg, "#367bf0", `AM ${se.morning.local_time}`);
    drawDot(se.afternoon.local_time, se.implied_elevation_deg, "#a855f7", `PM ${se.afternoon.local_time}`);
  }

  return svg;
}

const PHASE_TIME_LABELS = {
  night: "Nighttime",
  blue_hour: "Dawn or dusk",
  golden_hour: "Early morning or late afternoon",
  midday_high_sun: "Late morning to early afternoon (midday)",
  overcast_or_diffuse: "Daytime",
  daylight: "Morning or afternoon",
  indoor: "Indoor scene",
  indoor_dim: "Indoor scene",
};

const MONTH_ABBR = ["", "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

function formatMonthSpan(se) {
  if (se?.month_span) return String(se.month_span);
  const raw = Array.isArray(se?.reachable_months) ? se.reachable_months : [];
  const months = [...new Set(raw.map(Number).filter((m) => Number.isInteger(m) && m >= 1 && m <= 12))].sort((a, b) => a - b);
  if (!months.length) return "";
  if (months.length === 12) return "year-round";
  let runs = [[months[0]]];
  for (let i = 1; i < months.length; i += 1) {
    const m = months[i];
    const last = runs[runs.length - 1];
    if (m === last[last.length - 1] + 1) last.push(m);
    else runs.push([m]);
  }
  if (runs.length >= 2 && runs[0][0] === 1 && runs[runs.length - 1][runs[runs.length - 1].length - 1] === 12) {
    runs = [runs[runs.length - 1].concat(runs[0]), ...runs.slice(1, -1)];
  }
  return runs.map((r) => (r.length === 1 ? MONTH_ABBR[r[0]] : `${MONTH_ABBR[r[0]]}–${MONTH_ABBR[r[r.length - 1]]}`)).join(", ");
}

function buildBasicCaptureTime(curSolar, lighting, sunCons, vlmRes = null) {
  let headline = "Not enough data to estimate when the photo was taken.";
  let detail = "";
  let toneCls = "";

  if (curSolar?.exif_solar?.exif_time_local) {
    const tm = curSolar.exif_solar.exif_time_local.slice(0, 16);
    const tsSrc = curSolar.exif_solar.source || "exif";
    headline = `Taken around ${tm}`;
    if (tsSrc === "filename") {
      detail = "From filename timestamp";
    } else if (tsSrc === "ocr") {
      detail = "From timestamp visible in photo";
    } else if (tsSrc === "metadata") {
      detail = "From photo metadata (local time).";
    } else if (sunCons?.status === "matches") {
      detail = "Camera timestamp matches the lighting in the photo.";
      toneCls = "is-ok";
    } else if (sunCons?.status === "mismatch") {
      detail = "Lighting does not match the camera timestamp — clock or timezone may be off.";
      toneCls = "is-warn";
    } else {
      detail = "From photo EXIF metadata (camera local time).";
    }
    return { headline, detail, toneCls };
  }

  const phase = lighting?.detected_phase || "";
  if (
    lighting?.scene_environment === "indoor"
    || phase === "indoor"
    || phase === "indoor_dim"
    || vlmRes?.scene_environment === "indoor"
  ) {
    headline = "Indoor photo — time cannot be estimated from sunlight";
    detail = vlmRes?.estimated_time_window ? `Visual clue (VLM): ${vlmRes.estimated_time_window}` : "";
    return { headline, detail, toneCls };
  }

  const se = curSolar?.shadow_estimate;
  if (se?.reachable && (se.morning?.window || se.morning?.local_time || se.afternoon?.window || se.afternoon?.local_time)) {
    const am = se.morning?.window || se.morning?.local_time || "";
    const pm = se.afternoon?.window || se.afternoon?.local_time || "";
    headline = am && pm && am !== pm ? `Possibly taken around ${am} or ${pm}` : `Possibly taken around ${am || pm}`;
    detail = "Estimated local time";
    return { headline, detail, toneCls };
  }

  if (se && !se.reachable && (se.sample_morning_window || se.sample_morning || se.sample_afternoon_window || se.sample_afternoon)) {
    const am = se.sample_morning_window || se.sample_morning || "";
    const pm = se.sample_afternoon_window || se.sample_afternoon || "";
    const span = formatMonthSpan(se);
    headline = am && pm && am !== pm ? `Possibly taken around ${am} or ${pm}` : `Possibly taken around ${am || pm}`;
    detail = span && span !== "year-round" ? `Estimated local time (${span})` : "Estimated local time";
    return { headline, detail, toneCls };
  }

  if (vlmRes?.estimated_time_window) {
    headline = `Possibly taken: ${vlmRes.estimated_time_window}`;
    detail = "Estimated from visual clues (VLM)";
    return { headline, detail, toneCls };
  }

  const sr = curSolar?.sunrise_local || "";
  const ss = curSolar?.sunset_local || "";
  const sn = curSolar?.solar_noon_local || "";

  if (phase === "overcast_or_diffuse") {
    if (sr && ss) {
      headline = `Possibly taken between ${sr} and ${ss}`;
      detail = "Estimated local time (overcast — exact hour uncertain)";
    } else {
      headline = "Possibly taken during daytime";
    }
  } else if (phase === "night") {
    headline = ss && sr ? `Possibly taken between ${ss} and ${sr}` : "Possibly taken at night";
    detail = ss && sr ? "Estimated local time (night)" : "";
  } else if (phase === "blue_hour") {
    headline = sr && ss ? `Possibly taken around ${sr} or ${ss}` : "Possibly taken around dawn or dusk";
    detail = sr && ss ? "Estimated local time (dawn or dusk)" : "";
  } else if (phase === "golden_hour") {
    headline = sr && ss ? `Possibly taken around ${sr} or ${ss}` : "Possibly taken in early morning or late afternoon";
    detail = sr && ss ? "Estimated local time" : "";
  } else if (phase === "midday_high_sun") {
    headline = sn ? `Possibly taken around ${sn}` : "Possibly taken around midday";
    detail = sn ? "Estimated local time" : "";
  } else if (phase === "daylight") {
    if (sr && ss) {
      headline = `Possibly taken between ${sr} and ${ss}`;
      detail = "Estimated local time";
    } else {
      headline = "Possibly taken in the morning or afternoon";
    }
  } else if (sr && ss) {
    headline = `Possibly taken between ${sr} and ${ss}`;
    detail = "Estimated local time";
  } else if (lighting?.time_of_day_hint) {
    headline = `Possibly taken: ${PHASE_TIME_LABELS[phase] || lighting.time_of_day_hint}`;
  }

  return { headline, detail, toneCls };
}

function copyText(text, toast, label = "Copied") {
  const clean = String(text || "");
  if (!clean) return;
  if (navigator.clipboard?.writeText) {
    navigator.clipboard.writeText(clean).then(
      () => toast(`${label}.`, "ok"),
      () => toast("Clipboard copy failed.", "err"),
    );
  } else {
    const ta = document.createElement("textarea");
    ta.value = clean;
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      toast(`${label}.`, "ok");
    } catch {
      toast("Clipboard copy failed.", "err");
    }
    ta.remove();
  }
}

function browserSearchUrl(query) {
  return `https://duckduckgo.com/?q=${encodeURIComponent(String(query || "").trim())}`;
}

export const MANUAL_REVERSE_IMAGE_PORTALS = [
  { label: "Google Lens", url: "https://lens.google.com/" },
  { label: "Yandex Images", url: "https://yandex.com/images/" },
  { label: "Bing Visual Search", url: "https://www.bing.com/visualsearch" },
  { label: "TinEye", url: "https://tineye.com/" },
];

async function blobToPng(blob) {
  if (blob.type === "image/png") return blob;
  const objUrl = URL.createObjectURL(blob);
  try {
    const img = new Image();
    await new Promise((resolve, reject) => {
      img.onload = resolve;
      img.onerror = () => reject(new Error("decode failed"));
      img.src = objUrl;
    });
    const canvas = document.createElement("canvas");
    canvas.width = img.naturalWidth;
    canvas.height = img.naturalHeight;
    const ctx2d = canvas.getContext("2d");
    if (!ctx2d) throw new Error("canvas unavailable");
    ctx2d.drawImage(img, 0, 0);
    const png = await new Promise((resolve) => canvas.toBlob(resolve, "image/png"));
    if (!png) throw new Error("png encode failed");
    return png;
  } finally {
    URL.revokeObjectURL(objUrl);
  }
}

async function copyImageToClipboard(item, toast) {
  const safeSrc = safeMediaUrl(item?.image_url);
  const hasLocalUrl = Boolean(safeSrc && safeSrc.startsWith("/"));
  const localBlob = typeof Blob !== "undefined" && item?.local_blob instanceof Blob ? item.local_blob : null;
  if (!hasLocalUrl && !localBlob) {
    toast("No local photo preview to copy.", "err");
    return;
  }
  if (!navigator.clipboard?.write || typeof ClipboardItem === "undefined") {
    toast("Browser clipboard image copy is unavailable — drag or save the photo manually.", "err");
    return;
  }
  try {
    const pngPromise = (async () => {
      let blob = hasLocalUrl ? null : localBlob;
      if (!blob) {
        const res = await fetch(safeSrc);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        blob = await res.blob();
      }
      return blobToPng(blob);
    })();
    await navigator.clipboard.write([new ClipboardItem({ "image/png": pngPromise })]);
    toast("Image copied — paste (Ctrl+V) on the search site.", "ok");
  } catch {
    toast("Could not copy image to clipboard.", "err");
  }
}

export function buildManualReverseSearchPanel(item, toast) {
  const safeSrc = safeMediaUrl(item?.image_url);
  const hasLocalUrl = Boolean(safeSrc && safeSrc.startsWith("/"));
  const hasLocalBlob = typeof Blob !== "undefined" && item?.local_blob instanceof Blob;
  const canCopy = hasLocalUrl || hasLocalBlob;
  return h("div", { class: "panel", style: "margin-bottom:16px;" }, [
    h("div", { class: "panel-header" }, [
      h("div", { style: "display:flex; align-items:center; gap:7px;" }, [
        icon("search", 15),
        h("h3", { class: "panel-title", text: "Manual Reverse Image Search" }),
      ]),
      h("span", { class: "badge badge-neutral", text: "No auto-upload" }),
    ]),
    h("div", { class: "field-help", style: "margin-bottom:10px;", text: "Open an official search engine in your browser and paste or upload the photo yourself. This app never sends your file automatically." }),
    h("div", { class: "links-inline-row", style: "gap:8px; align-items:center; flex-wrap:wrap;" }, [
      h("button", {
        class: "btn btn-secondary btn-sm",
        type: "button",
        disabled: !canCopy,
        title: canCopy ? "Copy local photo to clipboard for pasting into a reverse image search site" : "No local photo preview to copy.",
        text: "Copy Photo",
        onClick: () => copyImageToClipboard(item, toast),
      }),
      ...MANUAL_REVERSE_IMAGE_PORTALS.map((p) => extLink(p.url, p.label)),
    ]),
  ]);
}

function extractOcrPivot(line) {
  const s = String(line || "");
  const em = s.match(/[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}/);
  if (em) return { goal: "emails", target: em[0] };
  const dm = s.match(/\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:com|org|net|de|at|ch|fr|es|it|nl|be|pl|cz|ru|ua|kz|uz|by|tr|uk|ca|au|jp|kr|cn|br|mx|in|se|no|fi|dk|pt|io|app|co)\b/i);
  if (dm) return { goal: "domain_intel", target: dm[0].toLowerCase() };
  return null;
}

function renderOcrLineRow(line, toast, onPivot = null) {
  const pivot = onPivot ? extractOcrPivot(line) : null;
  return h("div", { class: "geo-ocr-line" }, [
    h("span", { class: "geo-ocr-text mono", text: line }),
    h("div", { class: "geo-ocr-actions" }, [
      pivot
        ? h("button", {
            class: "btn btn-secondary btn-sm",
            type: "button",
            text: "Pivot in Find",
            onClick: () => onPivot(pivot),
          })
        : null,
      h("button", {
        class: "btn btn-secondary btn-sm",
        type: "button",
        text: "Copy",
        onClick: () => copyText(line, toast, "Copied sign text"),
      }),
      h("a", {
        class: "btn btn-secondary btn-sm geo-ext-btn",
        href: browserSearchUrl(line),
        target: "_blank",
        rel: "noopener noreferrer",
        text: "Search ↗",
      }),
    ]),
  ]);
}

function buildItemPoints(item) {
  const pts = [];
  if (item.exif_location) {
    const ex = item.exif_location;
    pts.push({
      id: `exif:${item.id}`,
      kind: "exif",
      pinLabel: "★",
      badge: "EXIF 100%",
      title: `${item.filename} (EXIF GPS)`,
      lat: ex.lat,
      lon: ex.lon,
      confidence: 1.0,
      probability_pct: 100,
      address: ex.address || "",
      source: ex.source || "EXIF GPS",
      links: ex.links,
    });
  }
  const sorted = [...(item.predictions || [])].sort((a, b) => (b.confidence || 0) - (a.confidence || 0));
  sorted.forEach((p, idx) => {
    const rank = p.rank || idx + 1;
    pts.push({
      id: `ai:${item.id}:${rank}`,
      kind: "ai",
      rank,
      pinLabel: String(rank),
      badge: `#${rank} · ${p.probability_pct ?? Math.round((p.confidence || 0) * 100)}%`,
      title: `${item.filename} — ${p.source || "GeoCLIP"} #${rank}`,
      lat: p.lat,
      lon: p.lon,
      confidence: p.confidence,
      probability_pct: p.probability_pct ?? Math.round((p.confidence || 0) * 100),
      address: p.address || "",
      source: p.source || "GeoCLIP (MIT)",
      osv5m_agreement: p.osv5m_agreement,
      osv5m_distance_km: p.osv5m_distance_km,
      dist_from_exif_km: p.dist_from_exif_km,
      links: p.links,
    });
  });
  return pts;
}

function openHeavyVlmConfirm(hw, title, bodyText, onConfirm, ctx) {
  const ack = h("input", { type: "checkbox" });
  const btn = h("button", {
    class: "btn btn-danger",
    type: "button",
    disabled: true,
    text: "I Understand — Proceed",
    onClick: async () => {
      ctx.closeModal?.();
      await onConfirm();
    },
  });
  ack.addEventListener("change", () => (btn.disabled = !ack.checked));
  ctx.openCustomModal?.(
    [
      h("div", { class: "modal-head" }, [
        h("div", {}, [
          h("h3", { text: title }),
          h("p", { text: "Separate 7B+ VLM mode — never auto-downloaded with base or 2B smart layer." }),
        ]),
        h("button", { class: "modal-close", type: "button", "aria-label": "Close", onClick: () => ctx.closeModal?.() }, [icon("x", 16)]),
      ]),
      h("div", { class: `sec-warn-banner${hw?.weak_hardware ? " is-err" : ""}`, text: hw?.heavy_7b_warning || bodyText }),
      h("div", { class: "geo-hw-grid", style: "margin-top:10px;" }, [
        h("div", { class: "diff-stat" }, [h("div", { class: "field-help", text: "RAM (free / total)" }), h("div", { class: "mono", style: "font-weight:700;", text: `${hw?.ram_avail_gb ?? "?"} / ${hw?.ram_total_gb ?? "?"} GB` })]),
        h("div", { class: "diff-stat" }, [h("div", { class: "field-help", text: "GPU / VRAM" }), h("div", { class: "mono", style: "font-weight:700;", text: hw?.gpu_name ? `${hw.vram_total_gb} GB` : "None (CPU)" })]),
        h("div", { class: "diff-stat" }, [h("div", { class: "field-help", text: "Risk Level" }), h("div", { class: "mono", style: "font-weight:700;", text: String(hw?.heavy_7b_risk || "high").toUpperCase() })]),
      ]),
      h("label", { class: "lawful-ack-box", style: "margin-top:12px;" }, [
        ack,
        h("span", { text: "I acknowledge 7B+ VLM is separate from the 2B smart layer, is never auto-downloaded, and may freeze or crash low-RAM/CPU machines." }),
      ]),
      h("div", { class: "modal-actions" }, [
        h("button", { class: "btn btn-secondary", type: "button", text: "Cancel", onClick: () => ctx.closeModal?.() }),
        btn,
      ]),
    ],
    title,
    { className: "modal modal-lawful-warn" },
  );
}

function buildItemStudioPanels(item, ctx) {
  const { api, toast, state } = ctx;
  const pts = buildItemPoints(item);
  const exifPt = pts.find((p) => p.kind === "exif");
  const topAi = pts.find((p) => p.kind === "ai");
  const initialFocusId = state.geoSelectedPinId && pts.some((p) => p.id === state.geoSelectedPinId)
    ? state.geoSelectedPinId
    : (exifPt?.id || topAi?.id || "");
  const selectedPt = pts.find((p) => p.id === initialFocusId) || pts[0] || null;
  const card = item.confidence_card || { verdict: "none", verdict_label: "No Location", overall_pct: 0, factors: [] };

  const host = h("div", { class: "geophoto-studio-grid" });

  // Main interactive map + Satellite compare map
  const mainMap = createGeoMap({
    height: 410,
    layer: state.geoMapLayer || "street",
    selectedId: initialFocusId,
    onLayerChange: (l) => (state.geoMapLayer = l),
    onSelectPoint: (pt) => {
      state.geoSelectedPinId = pt.id;
      satMap.setView(pt.lat, pt.lon, state.geoSatZoom || 17);
      satMap.setPoints([{ ...pt, hideRing: true }], { fit: false, selectId: pt.id });
    },
  });

  const satMap = createGeoMap({
    height: 310,
    layer: state.geoSatLayer || "satellite",
    zoom: state.geoSatZoom || 17,
    showPopup: false,
    showLayerBar: false,
    onLayerChange: (l) => (state.geoSatLayer = l),
  });
  ctx.registerCleanup?.(() => mainMap.destroy());
  ctx.registerCleanup?.(() => satMap.destroy());

  // 1. Main Map Panel
  const mapPanel = h("div", { class: "panel", style: "grid-column: 1 / -1; padding:12px;" }, [
    h("div", { class: "panel-header", style: "margin-bottom:8px; padding-bottom:8px;" }, [
      h("div", { style: "display:flex; align-items:center; gap:8px; flex-wrap:wrap;" }, [
        icon("map", 15),
        h("h3", { class: "panel-title", text: `Interactive Map · ${item.filename}` }),
        item.exif_location ? h("span", { class: "badge badge-ok", text: "★ EXIF GPS" }) : null,
        (item.predictions || []).length ? h("span", { class: "badge badge-info", text: `Top-${item.predictions.length} Local Cascade` }) : null,
        item.osv5m_fusion?.status === "fused" ? h("span", { class: "badge badge-ok", text: `OSV-5M: ${item.osv5m_fusion.best_agreement.replace(/_/g, " ")}` }) : null,
        h("span", { class: "badge badge-neutral", text: "Zero OSM Backend" }),
      ]),
      h("div", { style: "display:flex; gap:6px; flex-wrap:wrap;" }, [
        ...(item.source_urls || []).map((su) => sourceCodeLink(su.url, su.name)),
      ]),
    ]),
    pts.length
      ? mainMap.el
      : h("div", { class: "empty-state", style: "padding:32px;", text: "No EXIF GPS or GeoCLIP coordinates available for this image." }),
  ]);
  host.appendChild(mapPanel);

  // 2. Confidence Card + Ranked Top-5 List
  const confPanel = h("div", { class: "panel" }, [
    h("div", { class: "panel-header" }, [
      h("h3", { class: "panel-title", text: "Confidence Card" }),
      verdictBadge(card),
    ]),
    h("div", { class: "geo-conf-meter-wrap" }, [
      h("div", { class: "prob-bar", style: "width:100%; height:10px;" }, [
        h("span", {
          class: `prob-bar-fill ${card.overall_pct >= 68 ? "high" : card.overall_pct >= 40 ? "mid" : card.overall_pct >= 20 ? "low" : "dim"}`,
          style: `width:${card.overall_pct || 0}%`,
        }),
      ]),
      h("div", { class: "geo-factors-list" }, (card.factors || []).map((f) =>
        h("div", { class: "geo-factor-row" }, [
          h("span", { class: "field-help", text: f.label }),
          h("span", { class: `badge badge-${f.tone || "neutral"}`, text: f.value }),
        ]),
      )),
    ]),
    item.stage_errors && Object.keys(item.stage_errors).length
      ? h("div", { class: "sec-warn-banner is-err", style: "margin-top:10px;" }, [
          h("strong", { text: "Stage errors: " }),
          Object.entries(item.stage_errors).map(([k, v]) => `${k}: ${v}`).join(" · "),
        ])
      : null,
    item.precheck
      ? h("div", { class: "geo-precheck-box" }, [
          h("div", { class: "field-help", style: "font-weight:700; color:var(--text-dark);", text: "Stage 1 Pre-Check (EXIF + Sun Pruning)" }),
          h("div", { class: "field-help", text: item.precheck.models_skipped_due_to_exif ? "EXIF GPS present — ML models skipped (instant local result)." : item.precheck.latitude_rule }),
          item.precheck.utc_rule ? h("div", { class: "field-help mono", text: item.precheck.utc_rule }) : null,
          (item.pruned_predictions || []).length
            ? h("details", { style: "margin-top:4px;" }, [
                h("summary", { class: "field-help", style: "cursor:pointer;", text: `Show ${item.pruned_predictions.length} pruned impossible zone(s)` }),
                h("div", { style: "display:flex; flex-direction:column; gap:4px; margin-top:4px;" },
                  item.pruned_predictions.map((pp) => h("div", { class: "field-help mono", text: `${Number(pp.lat).toFixed(3)}, ${Number(pp.lon).toFixed(3)} — ${pp.solar_check?.reason || "pruned"}` })),
                ),
              ])
            : null,
        ])
      : null,
    h("div", { class: "key-group-title", style: "margin-top:12px;", text: "Ranked Locations (Highest Probability First)" }),
    !pts.length
      ? h("div", { class: "field-help", text: "No candidate coordinates." })
      : h("div", { class: "geo-pred-list" }, pts.map((pt) =>
          h("div", {
            class: `geo-pred-card${pt.id === initialFocusId ? " active" : ""}`,
            onClick: () => {
              state.geoSelectedPinId = pt.id;
              mainMap.focusPoint(pt.id, pt.kind === "exif" ? 16 : 14);
              satMap.setView(pt.lat, pt.lon, state.geoSatZoom || 17);
              satMap.setPoints([{ ...pt, hideRing: true }], { fit: false, selectId: pt.id });
            },
          }, [
            h("div", { style: "display:flex; align-items:center; justify-content:space-between; gap:8px;" }, [
              h("div", { style: "display:flex; align-items:center; gap:7px;" }, [
                h("span", {
                  class: "geo-rank-dot",
                  style: `background:${pt.kind === "exif" ? "#16a34a" : (pt.probability_pct >= 45 ? "#16a34a" : pt.probability_pct >= 20 ? "#367bf0" : pt.probability_pct >= 10 ? "#e5a50a" : "#8892a4")}`,
                  text: pt.pinLabel,
                }),
                h("strong", { style: "font-size:calc(12.5px * var(--font-scale)); color:var(--text-dark);", text: pt.kind === "exif" ? "EXIF GPS (Exact)" : `${pt.source || "GeoCLIP"} #${pt.rank}` }),
              ]),
              probBadge(pt.probability_pct, { withBar: false }),
            ]),
            pt.address ? h("div", { class: "field-help", style: "line-height:1.35;", text: pt.address }) : null,
            h("div", { class: "mono field-help", text: `${Number(pt.lat).toFixed(5)}, ${Number(pt.lon).toFixed(5)}${pt.dist_from_exif_km != null ? ` · ${pt.dist_from_exif_km} km from EXIF` : ""}${pt.osv5m_distance_km != null && pt.osv5m_agreement !== "backup" ? ` · OSV-5M Δ ${pt.osv5m_distance_km} km (${pt.osv5m_agreement})` : ""}` }),
            h("div", { class: "links-inline-row", onClick: (e) => e.stopPropagation() }, [
              extLink(pt.links?.openstreetmap || `https://www.openstreetmap.org/?mlat=${pt.lat}&mlon=${pt.lon}#map=16/${pt.lat}/${pt.lon}`, "OSM", { small: true, map: true }),
              extLink(pt.links?.google_maps || `https://www.google.com/maps?q=${pt.lat},${pt.lon}`, "Google", { small: true, map: true }),
              extLink(pt.links?.bing_maps || `https://www.bing.com/maps?cp=${pt.lat}~${pt.lon}&lvl=16`, "Bing", { small: true, map: true }),
              extLink(pt.links?.street_view || `https://www.google.com/maps/@?api=1&map_action=pano&viewpoint=${pt.lat},${pt.lon}`, "Street View", { small: true }),
            ]),
          ]),
        )),
  ]);
  host.appendChild(confPanel);

  // 3. Satellite Comparison Card (Original Photo vs Satellite / Split Slider)
  const satComparePanel = h("div", { class: "panel" }, [
    h("div", { class: "panel-header" }, [
      h("h3", { class: "panel-title", text: "Satellite Comparison" }),
      h("div", { style: "display:flex; gap:5px; flex-wrap:wrap;" }, [
        ...[[18, "Building"], [17, "Street"], [15, "Area"], [11, "Region"]].map(([z, lbl]) =>
          h("button", {
            class: `chip${(state.geoSatZoom || 17) === z ? " active" : ""}`,
            type: "button",
            text: lbl,
            onClick: () => {
              state.geoSatZoom = z;
              const cur = pts.find((p) => p.id === state.geoSelectedPinId) || selectedPt;
              if (cur) satMap.setView(cur.lat, cur.lon, z);
            },
          }),
        ),
        h("button", {
          class: "chip",
          type: "button",
          text: "SAT",
          onClick: () => satMap.setLayer("satellite"),
        }),
        h("button", {
          class: "chip",
          type: "button",
          text: "OSM",
          onClick: () => satMap.setLayer("osm"),
        }),
        h("button", {
          class: "chip",
          type: "button",
          text: "Split",
          onClick: () => satMap.setLayer("split"),
        }),
      ]),
    ]),
    h("div", { class: "geo-compare-split" }, [
      h("div", { class: "geo-photo-frame" }, [
        safeMediaUrl(item.image_url)
          ? h("img", { src: safeMediaUrl(item.image_url), alt: item.filename, class: "geo-preview-img" })
          : h("div", { class: "empty-state", style: "height:310px;", text: "No local photo preview (imported from search history)" }),
        h("div", { class: "geo-photo-cap mono", text: `${item.filename}${item.size_kb ? ` · ${item.size_kb} KB` : ""}` }),
      ]),
      h("div", {}, [
        selectedPt
          ? satMap.el
          : h("div", { class: "empty-state", style: "height:310px;", text: "No coordinates to preview on satellite." }),
      ]),
    ]),
    pts.length > 1
      ? h("div", { style: "display:flex; gap:6px; flex-wrap:wrap; margin-top:10px; align-items:center;" }, [
          h("span", { class: "field-help", text: "Compare candidate:" }),
          ...pts.slice(0, 5).map((pt) => h("button", {
            class: "chip",
            type: "button",
            text: pt.kind === "exif" ? "★ EXIF" : `#${pt.rank} (${pt.probability_pct}%)`,
            onClick: () => {
              state.geoSelectedPinId = pt.id;
              satMap.setView(pt.lat, pt.lon, state.geoSatZoom || 17);
              satMap.setPoints([{ ...pt, hideRing: true }], { fit: false, selectId: pt.id });
              mainMap.focusPoint(pt.id, pt.kind === "exif" ? 16 : 14);
            },
          })),
        ])
      : null,
  ]);
  host.appendChild(satComparePanel);

  // 4. Sun / Shadow Time-of-Day Card
  const solarHost = h("div", { class: "panel" });
  let curSolar = item.solar;
  const lighting = item.lighting;
  const refLoc = selectedPt || exifPt || topAi;
  const sunCons = item.sun_consistency;

  const renderSolarContent = () => {
    const isBasic = state.uiMode === "basic";
    solarHost.innerHTML = "";
    solarHost.appendChild(h("div", { class: "panel-header" }, [
      h("div", { style: "display:flex; align-items:center; gap:7px;" }, [
        icon("sun", 15),
        h("h3", { class: "panel-title", text: "Sun & Shadow Time-of-Day" }),
      ]),
      !isBasic && lighting?.detected_phase
        ? h("span", { class: "badge badge-info", text: lighting.detected_phase.replace(/_/g, " ") })
        : null,
    ]));

    if (isBasic) {
      const { headline, detail, toneCls } = buildBasicCaptureTime(curSolar, lighting, sunCons, item.vlm_verification);

      solarHost.appendChild(h("div", { class: `geo-sun-basic${toneCls ? ` ${toneCls}` : ""}` }, [
        h("div", { class: "geo-sun-basic-main", text: headline }),
        detail ? h("div", { class: "field-help", text: detail }) : null,
      ]));
      return;
    }

    if (sunCons && sunCons.status !== "unknown") {
      solarHost.appendChild(h("div", {
        class: `basic-notice`,
        style: `margin-bottom:10px; ${sunCons.status === "matches" ? "background:var(--ok-soft); border-color:rgba(38,162,105,0.3); color:var(--ok-text);" : ""}`,
      }, [h("span", { text: sunCons.message })]));
    }

    if (curSolar) {
      solarHost.appendChild(buildSolarSvg(curSolar));
      solarHost.appendChild(h("div", { class: "geo-sun-stats" }, [
        h("div", { class: "diff-stat" }, [h("div", { class: "field-help", text: "Sunrise" }), h("div", { class: "mono", style: "font-weight:700; color:var(--text-dark);", text: curSolar.sunrise_local || curSolar.polar_state })]),
        h("div", { class: "diff-stat" }, [h("div", { class: "field-help", text: "Solar Noon" }), h("div", { class: "mono", style: "font-weight:700; color:var(--text-dark);", text: curSolar.solar_noon_local || "—" })]),
        h("div", { class: "diff-stat" }, [h("div", { class: "field-help", text: "Sunset" }), h("div", { class: "mono", style: "font-weight:700; color:var(--text-dark);", text: curSolar.sunset_local || curSolar.polar_state })]),
        curSolar.tz_name
          ? h("div", { class: "diff-stat" }, [
              h("div", { class: "field-help", text: "Timezone" }),
              h("div", { class: "mono", style: "font-weight:700; color:var(--text-dark);", text: `${curSolar.tz_name} (UTC${curSolar.tz_offset_hours >= 0 ? "+" : ""}${curSolar.tz_offset_hours})` }),
            ])
          : null,
        curSolar.exif_solar
          ? h("div", { class: "diff-stat" }, [h("div", { class: "field-help", text: "EXIF Sun" }), h("div", { class: "mono", style: "font-weight:700; color:var(--ok-text);", text: `${curSolar.exif_solar.elevation_deg}° · az ${curSolar.exif_solar.azimuth_deg}°` })])
          : null,
      ]));
      if (curSolar.shadow_estimate?.reachable) {
        const se = curSolar.shadow_estimate;
        solarHost.appendChild(h("div", { class: "field-help", style: "margin-top:8px; line-height:1.45;" }, [
          `At shadow ratio `,
          h("strong", { class: "mono", text: `${se.shadow_ratio}:1` }),
          ` (sun elevation ~${se.implied_elevation_deg}°): possible local times `,
          h("span", { class: "badge badge-info mono", text: `AM ${se.morning.local_time} (shadow ${se.morning.shadow_bearing_deg}°)` }),
          " or ",
          h("span", { class: "badge badge-neutral mono", text: `PM ${se.afternoon.local_time} (shadow ${se.afternoon.shadow_bearing_deg}°)` }),
        ]));
      } else if (curSolar.shadow_estimate?.note) {
        solarHost.appendChild(h("div", { class: "field-help", style: "margin-top:8px;", text: curSolar.shadow_estimate.note }));
      }
    } else {
      solarHost.appendChild(h("div", { class: "field-help", text: "No coordinates available to compute NOAA solar arc." }));
    }

    if (lighting) {
      solarHost.appendChild(h("div", { class: "geo-factors-list", style: "margin-top:10px;" }, [
        h("div", { class: "geo-factor-row" }, [h("span", { class: "field-help", text: "Visual estimate" }), h("span", { text: PHASE_TIME_LABELS[lighting.detected_phase] || lighting.time_of_day_hint })]),
        h("div", { class: "geo-factor-row" }, [h("span", { class: "field-help", text: "Shadow side hint" }), h("span", { text: lighting.shadow_direction_hint })]),
        (lighting.scene_environment || lighting.season_cue)
          ? h("div", { class: "geo-factor-row" }, [
              h("span", { class: "field-help", text: "Scene / Season" }),
              h("span", { class: "mono", text: `${lighting.scene_environment || "uncertain"} / ${lighting.season_cue || "unknown"}` }),
            ])
          : null,
        h("div", { class: "geo-factor-row" }, [h("span", { class: "field-help", text: "Luminance / Warmth (R/B)" }), h("span", { class: "mono", text: `${lighting.mean_luminance} / ${lighting.warmth_rb_ratio}` })]),
      ]));
    }

    if (refLoc) {
      const ratioVal = curSolar?.shadow_estimate?.shadow_ratio || lighting?.suggested_shadow_ratio || 1.2;
      const slider = h("input", {
        type: "range",
        min: "0.15",
        max: "6.0",
        step: "0.05",
        value: String(ratioVal),
        style: "flex:1; accent-color:var(--cta-orange);",
      });
      const ratioLbl = h("span", { class: "mono", style: "min-width:56px; text-align:right; font-weight:700;", text: `${Number(ratioVal).toFixed(2)}:1` });
      slider.addEventListener("input", () => (ratioLbl.textContent = `${Number(slider.value).toFixed(2)}:1`));
      const curYear = (curSolar?.date || new Date().toISOString().slice(0, 10)).slice(0, 4);
      const dateIn = h("input", {
        class: "input mono",
        type: "date",
        style: "max-width:160px; padding:4px 8px; font-size:calc(12px * var(--font-scale));",
        value: curSolar?.date || new Date().toISOString().slice(0, 10),
      });
      const runEstimate = async (overrideDate = "") => {
        try {
          const dVal = overrideDate || dateIn.value || curSolar?.date || "";
          const res = await api("/api/geophoto/sun-estimate", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              lat: refLoc.lat,
              lon: refLoc.lon,
              date: dVal,
              exif_dt: overrideDate ? "" : (item.metadata?.["EXIF:DateTimeOriginal"] || ""),
              shadow_ratio: Number(slider.value),
            }),
          });
          curSolar = res.solar;
          item.solar = res.solar;
          renderSolarContent();
        } catch (e) {
          toast(e.message, "err");
        }
      };
      const recalcBtn = h("button", {
        class: "btn btn-secondary btn-sm",
        type: "button",
        text: "Estimate Time",
        onClick: () => runEstimate(""),
      });
      const seasonBtns = [
        ["Spring", `${curYear}-03-21`],
        ["Summer", `${curYear}-06-21`],
        ["Autumn", `${curYear}-09-22`],
        ["Winter", `${curYear}-12-21`],
      ].map(([lbl, dStr]) =>
        h("button", {
          class: `chip${curSolar?.date === dStr ? " active" : ""}`,
          type: "button",
          text: lbl,
          onClick: () => { dateIn.value = dStr; runEstimate(dStr); },
        }),
      );
      solarHost.appendChild(h("div", { style: "margin-top:12px; padding-top:10px; border-top:1px solid var(--border); display:flex; flex-direction:column; gap:8px;" }, [
        h("div", { class: "field-help", text: "Measure shadow length ÷ object height (e.g. pole/person) to solve local sun time:" }),
        h("div", { style: "display:flex; gap:8px; align-items:center;" }, [slider, ratioLbl, recalcBtn]),
        h("div", { style: "display:flex; gap:6px; flex-wrap:wrap; align-items:center;" }, [
          h("span", { class: "field-help", text: "Date / season:" }),
          dateIn,
          ...seasonBtns,
        ]),
      ]));
    }
  };
  renderSolarContent();
  host.appendChild(solarHost);

  // 5. RapidOCR Strictly Offline Sign Text Card (copy + manual browser search)
  const ocr = item.ocr;
  const ocrPanel = h("div", { class: "panel" }, [
    h("div", { class: "panel-header" }, [
      h("div", { style: "display:flex; align-items:center; gap:7px;" }, [
        icon("ocr", 15),
        h("h3", { class: "panel-title", text: "RapidOCR Sign Text (Offline)" }),
      ]),
      h("div", { style: "display:flex; gap:6px; align-items:center; flex-wrap:wrap;" }, [
        h("span", { class: "badge badge-neutral mono", text: ocr?.engine === "rapidocr" ? "rapidocr · offline" : "offline only" }),
        sourceCodeLink("https://github.com/RapidAI/RapidOCR", "RapidOCR"),
      ]),
    ]),
  ]);

  if (!ocr) {
    ocrPanel.appendChild(h("div", { class: "field-help", text: "RapidOCR not run for this photo." }));
  } else {
    if (ocr.lines?.length) {
      ocrPanel.appendChild(h("div", { style: "display:flex; gap:6px; flex-wrap:wrap; margin-bottom:10px; align-items:center;" }, [
        h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Copy All Text", onClick: () => copyText(ocr.lines.join("\n"), toast, "Copied all OCR text") }),
        h("a", { class: "btn btn-primary btn-sm", href: browserSearchUrl(ocr.lines.slice(0, 8).join(" ")), target: "_blank", rel: "noopener noreferrer", text: "Search All in Browser ↗" }),
        h("span", { class: "field-help", text: "No backend requests, no throttling, no cache." }),
      ]));
      const onOcrPivot = ctx.pivotToFind
        ? ({ goal, target }) => ctx.pivotToFind({ goal, target, caseId: state.activeGeoJob?.case_id || "" })
        : null;
      ocrPanel.appendChild(h("div", { class: "geo-ocr-list" }, ocr.lines.slice(0, 40).map((ln) => renderOcrLineRow(ln, toast, onOcrPivot))));
    } else {
      ocrPanel.appendChild(h("div", { class: "field-help", style: "margin-bottom:8px;", text: ocr.engine === "none" ? (ocr.error || "RapidOCR not installed yet. Install in the Models & Smart VLM tab (Apache-2.0, offline).") : "No readable signage text detected in this image." }));
    }
    if ((ocr.scripts || []).length) {
      ocrPanel.appendChild(h("div", { class: "links-inline-row", style: "margin-top:10px;" },
        ocr.scripts.map((sc) => h("span", { class: "badge badge-info mono", text: `${sc.script}: ${sc.pct}%` })),
      ));
    }
    if ((ocr.hints || []).length) {
      ocrPanel.appendChild(h("div", { class: "table-wrap", style: "margin-top:10px;" }, [
        h("table", {}, [
          h("thead", {}, [h("tr", {}, ["Prob", "Hint", "Region / Country", "Evidence"].map((l) => h("th", { text: l })))]),
          h("tbody", {}, ocr.hints.map((ht) => h("tr", {}, [
            h("td", {}, [probBadge(ht.probability_pct)]),
            h("td", {}, [h("span", { class: "badge badge-neutral", text: `${ht.kind}: ${ht.value}` })]),
            h("td", { style: "font-weight:600; color:var(--text-dark);", text: ht.region }),
            h("td", { class: "field-help mono", text: ht.evidence }),
          ]))),
        ]),
      ]));
    }
  }
  host.appendChild(ocrPanel);

  // 6. Optional Smart VLM Manual Cross-Check Card (OFF by default)
  const vlmInfo = state.geoCaps?.vlm;
  const vlmCfg = vlmInfo?.config || {};
  const vlmRes = item.vlm_verification;
  const canVerifyJob = Boolean(state.activeGeoJobId && !String(item.id || "").startsWith("hist-"));
  const triggerVlm = async (provider, confirmHeavy = false) => {
    try {
      toast("Running manual VLM cross-check…", "info");
      const res = await api("/api/geophoto/vlm-verify", {
        method: "POST",
        timeoutMs: 130000,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ job_id: state.activeGeoJobId, item_id: item.id, provider, confirm_heavy_vlm: confirmHeavy }),
      });
      item.vlm_verification = res.verification;
      if (res.solar) item.solar = res.solar;
      if (res.job) state.activeGeoJob = res.job;
      toast("Smart VLM review completed.", "ok");
      ctx.renderMain();
    } catch (err) {
      toast(err.message, "err");
    }
  };
  const vlmPanel = h("div", { class: "panel", style: "grid-column: 1 / -1;" }, [
    h("div", { class: "panel-header" }, [
      h("div", { style: "display:flex; align-items:center; gap:7px;" }, [
        icon("shield", 15),
        h("h3", { class: "panel-title", text: "Smart VLM Cross-Check (Manual Only — Off by Default)" }),
      ]),
      h("span", { class: `badge ${vlmCfg.smart_layer_enabled ? "badge-ok" : "badge-neutral"}`, text: vlmCfg.smart_layer_enabled ? `Enabled · ${vlmCfg.default_provider}` : "OFF by default" }),
    ]),
    !canVerifyJob
      ? h("div", { class: "field-help", text: "Run this photo inside Geo-Photo Studio to enable manual VLM cross-check." })
      : h("div", { style: "display:flex; gap:8px; flex-wrap:wrap; align-items:center;" }, [
          h("button", {
            class: "btn btn-secondary btn-sm",
            type: "button",
            disabled: !vlmCfg.smart_layer_enabled,
            text: vlmCfg.default_provider === "byok" ? `Verify via BYOK (${vlmCfg.byok_model || "VLM"})` : `Verify via Ollama 2B (${vlmCfg.ollama_2b_model || "qwen3-vl:2b"})`,
            onClick: () => triggerVlm(vlmCfg.default_provider || "ollama_2b", false),
          }),
          vlmCfg.heavy_7b_enabled
            ? h("button", {
                class: "btn btn-danger btn-sm",
                type: "button",
                text: `Run Separate 7B+ (${vlmCfg.heavy_7b_model || "qwen3-vl:8b"})`,
                onClick: () => openHeavyVlmConfirm(
                  vlmInfo?.hardware,
                  "Confirm Separate 7B+ VLM Run",
                  "7B+ VLM can freeze or crash low-RAM/CPU systems.",
                  () => triggerVlm("ollama_7b", true),
                  ctx,
                ),
              })
            : null,
          h("button", {
            class: "btn btn-ghost btn-sm",
            type: "button",
            text: "Configure Models & Smart VLM",
            onClick: () => { state.geoTab = "vlm"; ctx.renderMain(); },
          }),
        ]),
    vlmRes
      ? h("div", { class: "geo-vlm-result", "data-i18n-skip": "1", style: "margin-top:10px;" }, [
          h("div", { style: "display:flex; gap:6px; flex-wrap:wrap; margin-bottom:6px;" }, [
            h("span", { class: "badge badge-info mono", text: `${vlmRes.provider} · ${vlmRes.model}` }),
            vlmRes.best_candidate_rank ? h("span", { class: "badge badge-ok", text: `Best rank: #${vlmRes.best_candidate_rank}` }) : null,
            vlmRes.suggested_region ? h("span", { class: "badge badge-ok", text: vlmRes.suggested_region }) : null,
            h("span", { class: "badge badge-neutral mono", text: `Adj: ${vlmRes.confidence_adjustment >= 0 ? "+" : ""}${vlmRes.confidence_adjustment} pp · ${vlmRes.duration_s}s` }),
          ]),
          vlmRes.reasoning ? h("div", { class: "field-help", style: "line-height:1.45; color:var(--text);", text: vlmRes.reasoning }) : null,
          vlmRes.ocr_interpretation ? h("div", { class: "field-help", style: "margin-top:4px;", text: `OCR notes: ${vlmRes.ocr_interpretation}` }) : null,
          (vlmRes.visual_clues || []).length
            ? h("div", { class: "links-inline-row", style: "margin-top:6px;" }, vlmRes.visual_clues.map((cl) => h("span", { class: "badge badge-neutral", text: cl })))
            : null,
        ])
      : null,
  ]);
  host.appendChild(vlmPanel);

  // Initialize map markers after DOM attaches
  const initTimer = setTimeout(() => {
    if (pts.length) {
      mainMap.setPoints(pts, { fit: true, selectId: initialFocusId });
    }
    if (selectedPt) {
      satMap.setPoints([{ ...selectedPt, hideRing: true }], { fit: false, selectId: selectedPt.id });
      satMap.setView(selectedPt.lat, selectedPt.lon, state.geoSatZoom || 17);
    }
  }, 20);
  ctx.registerCleanup?.(() => clearTimeout(initTimer));

  return host;
}

export function searchSessionToGeoItem(search) {
  const preds = [];
  let exifLoc = null;
  (search.results || []).forEach((r) => {
    const m = String(r.meta || "").match(/(-?\d+\.\d+),\s*(-?\d+\.\d+)/);
    if (!m) return;
    const lat = parseFloat(m[1]);
    const lon = parseFloat(m[2]);
    const kind = String(r.kind || "");
    if (/exif gps/i.test(kind)) {
      exifLoc = {
        lat, lon, address: r.value, confidence: 1.0, probability_pct: 100,
        links: { ...(r.links || {}), street_view: `https://www.google.com/maps/@?api=1&map_action=pano&viewpoint=${lat},${lon}` },
        source: "EXIF GPS",
      };
    } else {
      const conf = typeof r.confidence === "number" ? r.confidence : 0.1;
      preds.push({
        lat, lon, confidence: conf, probability_pct: r.probability_pct ?? Math.round(conf * 100), address: r.value,
        links: { ...(r.links || {}), street_view: `https://www.google.com/maps/@?api=1&map_action=pano&viewpoint=${lat},${lon}` },
        source: "GeoCLIP",
      });
    }
  });
  preds.sort((a, b) => b.confidence - a.confidence);
  preds.forEach((p, idx) => (p.rank = idx + 1));

  const top1Pct = preds[0]?.probability_pct || 0;
  const top2Pct = preds[1]?.probability_pct || 0;
  const margin = top1Pct - top2Pct;
  const overall = exifLoc ? 100 : Math.min(95, Math.max(5, top1Pct + (margin >= 25 ? 14 : margin >= 10 ? 6 : 0)));
  return {
    id: `hist-${search.id}`,
    filename: search.target || `Search ${search.id}`,
    image_url: "",
    metadata: {},
    exif_location: exifLoc,
    predictions: preds,
    ocr: null,
    lighting: null,
    solar: null,
    sun_consistency: null,
    confidence_card: {
      verdict: exifLoc ? "exif_verified" : (overall >= 68 ? "high" : overall >= 40 ? "medium" : "low"),
      verdict_label: exifLoc ? "EXIF Verified" : (overall >= 68 ? "High Confidence" : overall >= 40 ? "Medium Confidence" : "Low — Verify Manually"),
      overall_pct: overall,
      top1_pct: top1Pct,
      margin_pp: margin,
      factors: preds.length
        ? [
            { label: "Top-1 Probability", value: `${top1Pct}%`, tone: top1Pct >= 45 ? "ok" : "info" },
            { label: "#1 vs #2 Separation", value: `+${margin} pp`, tone: margin >= 20 ? "ok" : "warn" },
            { label: "Imported from Find", value: "Run in Geo-Photo for Sun + OCR + preview", tone: "neutral" },
          ]
        : [],
    },
    source_urls: [{ name: "GeoCLIP", url: "https://github.com/VicenteVivan/geo-clip" }],
  };
}

function renderModelsAndVlmTab(wrap, ctx) {
  const { state, api, toast } = ctx;
  const caps = state.geoCaps || {};
  const osv = caps.osv5m || {};
  const ocr = caps.ocr || {};
  const inst = caps.install_state || {};
  const vlm = caps.vlm || {};
  const cfg = vlm.config || {};
  const hw = vlm.hardware || {};
  const ollama = vlm.ollama || {};

  const grid = h("div", { class: "geophoto-studio-grid" });

  // 0. Compute Device (GPU / CPU) & Idle Model Offload
  const rt = caps.runtime || {};
  const rtCfg = rt.config || { device_mode: "auto", offload_enabled: true, offload_idle_minutes: 5 };
  const rtRes = rt.resolved || { effective_torch_device: "cpu", effective_onnx_provider: "CPUExecutionProvider", supported: true, warning: "" };
  const rtBack = rt.backends || {};
  const rtModels = rt.models || {};
  const saveRtCfg = async (patch, msg = "Saved runtime settings.") => {
    try {
      const res = await api("/api/geophoto/runtime/config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(patch),
      });
      if (state.geoCaps) state.geoCaps.runtime = res.runtime;
      toast(msg, res.runtime?.resolved?.warning ? "warn" : "ok");
      ctx.renderMain();
    } catch (e) { toast(e.message, "err"); }
  };

  const devSel = h("select", {
    class: "select",
    onChange: (e) => saveRtCfg({ device_mode: e.target.value }, `Device set to ${e.target.value.toUpperCase()}.`),
  }, [
    h("option", { value: "auto", text: "Auto (GPU if supported, else CPU)", selected: (rtCfg.device_mode || "auto") === "auto" }),
    h("option", { value: "cuda", text: "CUDA (NVIDIA GPU)", selected: rtCfg.device_mode === "cuda" }),
    h("option", { value: "rocm", text: "ROCm (AMD GPU)", selected: rtCfg.device_mode === "rocm" }),
    h("option", { value: "mps", text: "MPS (Apple Silicon)", selected: rtCfg.device_mode === "mps" }),
    h("option", { value: "cpu", text: "CPU only", selected: rtCfg.device_mode === "cpu" }),
  ]);
  const offloadCb = h("input", {
    type: "checkbox",
    checked: rtCfg.offload_enabled !== false,
    onChange: (e) => saveRtCfg({ offload_enabled: e.target.checked }, e.target.checked ? "Idle model offload enabled." : "Idle model offload disabled."),
  });
  const idleSel = h("select", {
    class: "select",
    style: "max-width:130px;",
    onChange: (e) => saveRtCfg({ offload_idle_minutes: Number(e.target.value) }),
  }, [1, 2, 3, 5, 10, 15, 30].map((m) => h("option", { value: String(m), text: `${m} min`, selected: Number(rtCfg.offload_idle_minutes || 5) === m })));

  const nvGpus = rtBack.nvidia?.gpus || [];
  const torchInfo = rtBack.torch || {};
  const ortProvs = rtBack.onnxruntime?.providers || [];

  grid.appendChild(h("div", { class: "panel", style: "grid-column: 1 / -1;" }, [
    h("div", { class: "panel-header" }, [
      h("h3", { class: "panel-title", text: "0. Compute Device (GPU / CPU) & Idle Model Offload" }),
      h("div", { style: "display:flex; gap:6px; flex-wrap:wrap;" }, [
        h("span", { class: `badge ${rtRes.supported === false ? "badge-warn" : (rtRes.effective_torch_device !== "cpu" ? "badge-ok" : "badge-info")}`, text: `Device: ${String(rtRes.effective_torch_device || "cpu").toUpperCase()}` }),
        h("span", { class: "badge badge-neutral", text: `Loaded: ${rt.loaded_count || 0}` }),
        h("span", { class: "badge badge-neutral", text: `Offload: ${rtCfg.offload_enabled !== false ? `${rtCfg.offload_idle_minutes || 5} min` : "OFF"}` }),
      ]),
    ]),
    rtRes.warning
      ? h("div", { class: `sec-warn-banner${rtRes.supported === false ? " is-err" : ""}`, style: "margin-bottom:10px;", text: rtRes.warning })
      : null,
    h("div", { class: "security-grid" }, [
      h("div", { class: "sec-card" }, [
        h("div", { class: "field" }, [h("label", { text: "Compute Device" }), devSel]),
        h("div", { class: "meta-row", style: "margin-top:8px;" }, [
          h("span", { class: `badge ${nvGpus.length ? "badge-ok" : "badge-neutral"}`, text: nvGpus.length ? `NVIDIA: ${nvGpus[0].name} (${nvGpus[0].vram_free_gb}/${nvGpus[0].vram_total_gb} GB)` : "NVIDIA: None" }),
          h("span", { class: `badge ${torchInfo.cuda || torchInfo.mps || torchInfo.rocm ? "badge-ok" : "badge-neutral"} mono`, text: torchInfo.available ? `PyTorch ${torchInfo.version}` : "PyTorch: not installed" }),
          h("span", { class: "badge badge-neutral mono", text: `ONNX: ${ortProvs.length ? ortProvs.join(", ") : "not installed"}` }),
        ]),
        nvGpus.length && torchInfo.available && !torchInfo.cuda
          ? h("div", { style: "margin-top:10px; display:flex; gap:8px; flex-wrap:wrap; align-items:center;" }, [
              h("button", {
                class: "btn btn-primary btn-sm",
                type: "button",
                disabled: inst.cuda_torch?.status === "installing",
                text: inst.cuda_torch?.status === "installing" ? "Installing CUDA PyTorch…" : "Install CUDA PyTorch",
                onClick: async () => {
                  try {
                    await api("/api/geophoto/runtime/install-cuda", { method: "POST" });
                    toast("Started CUDA PyTorch (cu124) install.", "info");
                    await ctx.refreshGeoPhoto();
                    ctx.renderMain();
                  } catch (e) { toast(e.message, "err"); }
                },
              }),
              inst.cuda_torch?.message ? h("span", { class: "field-help mono", text: inst.cuda_torch.message }) : null,
            ])
          : null,
      ]),
      h("div", { class: "sec-card" }, [
        h("label", { class: "switch-row", style: "margin-bottom:8px;" }, [
          h("span", { text: "Auto-offload idle models from RAM/VRAM" }),
          offloadCb,
        ]),
        h("div", { style: "display:flex; gap:10px; align-items:center; flex-wrap:wrap;" }, [
          h("label", { style: "font-size:calc(12px * var(--font-scale)); color:var(--text-muted);", text: "Idle timeout" }),
          idleSel,
          h("button", {
            class: "btn btn-secondary btn-sm",
            type: "button",
            text: "Unload All Now",
            onClick: async () => {
              try {
                const res = await api("/api/geophoto/runtime/offload", { method: "POST" });
                if (state.geoCaps) state.geoCaps.runtime = res.runtime;
                const cnt = (res.offload?.unloaded?.length || 0) + (res.offload?.ollama_unloaded?.length || 0);
                toast(cnt ? `Unloaded ${cnt} model(s) from RAM/VRAM.` : "No models were loaded.", "ok");
                ctx.renderMain();
              } catch (e) { toast(e.message, "err"); }
            },
          }),
          h("button", {
            class: "btn btn-ghost btn-sm",
            type: "button",
            text: "Refresh Hardware",
            onClick: async () => {
              try {
                const fresh = await api("/api/geophoto/runtime?refresh=1");
                if (state.geoCaps) state.geoCaps.runtime = fresh;
                toast("Hardware status refreshed.", "ok");
                ctx.renderMain();
              } catch (e) { toast(e.message, "err"); }
            },
          }),
        ]),
        rt.last_offload_at
          ? h("div", { class: "field-help mono", style: "margin-top:6px;", text: `Last offload: ${formatTimeAgo(rt.last_offload_at)} (${rt.last_offload_reason || "manual"}, total: ${rt.offload_count || 0})` })
          : null,
      ]),
    ]),
    h("div", { class: "runtime-status-grid", style: "margin-top:10px;" }, ["geoclip", "osv5m", "rapidocr"].map((mk) => {
      const ms = rtModels[mk] || {};
      const title = mk === "geoclip" ? "GeoCLIP" : mk === "osv5m" ? "OSV-5M" : "RapidOCR";
      return h("div", { class: "diff-stat" }, [
        h("div", { style: "display:flex; justify-content:space-between; align-items:center; gap:6px;" }, [
          h("strong", { text: title }),
          h("span", { class: `badge ${ms.loaded ? "badge-ok" : "badge-neutral"}`, text: ms.loaded ? "Loaded" : "Unloaded" }),
        ]),
        h("div", { class: "field-help", style: "margin-top:4px; font-family:var(--font-mono);", text: ms.loaded ? `${String(ms.device || "cpu").toUpperCase()} · Idle ${ms.idle_seconds || 0}s${ms.offloads_in_seconds != null ? ` · Offloads in ${ms.offloads_in_seconds}s` : ""}` : "Spawns on demand, offloads on idle" }),
      ]);
    })),
  ]));

  // 1. Base Layer Local Models & License Exclusions
  const osvBusy = inst.osv5m?.status === "installing";
  const ocrBusy = inst.rapidocr?.status === "installing";
  const gnInfo = caps.geonames || {};
  const gnBusy = inst.geonames?.status === "installing";
  grid.appendChild(h("div", { class: "panel", style: "grid-column: 1 / -1;" }, [
    h("div", { class: "panel-header" }, [
      h("h3", { class: "panel-title", text: "1. Base Layer — CPU Only, 100% Local (Zero Backend OSM)" }),
      h("span", { class: "badge badge-ok", text: "OSM Backend: Removed" }),
    ]),
    h("div", { class: "security-grid" }, [
      h("div", { class: "sec-card" }, [
        h("div", { class: "sec-card-head" }, [
          h("strong", { text: "OSV-5M (MIT weights ONLY)" }),
          h("span", { class: `badge ${osv.installed ? "badge-ok" : "badge-neutral"}`, text: osv.installed ? `Ready · ${osv.weights_size_mb} MB` : "Not downloaded" }),
        ]),
        h("div", { class: "field-help", text: "Downloads osv5m/baseline weights only (~1.3 GB) for street-level backup and region-agreement confidence boosting. Never downloads osv5m dataset (CC BY-SA 4.0) or StreetCLIP (CC BY-NC 4.0)." }),
        inst.osv5m?.message ? h("div", { class: "field-help mono", text: inst.osv5m.message }) : null,
        h("div", { style: "display:flex; gap:8px; flex-wrap:wrap; margin-top:6px;" }, [
          h("button", {
            class: "btn btn-secondary btn-sm",
            type: "button",
            disabled: osvBusy || !caps.geoclip,
            text: osvBusy ? "Downloading…" : (osv.installed ? "Re-verify Weights" : "Download OSV-5M Weights (MIT)"),
            onClick: async () => {
              try {
                await api("/api/geophoto/osv5m/install", { method: "POST" });
                toast("Started OSV-5M MIT weights download.", "info");
                await ctx.refreshGeoPhoto();
                ctx.renderMain();
              } catch (e) { toast(e.message, "err"); }
            },
          }),
          sourceCodeLink("https://huggingface.co/osv5m/baseline", "Model card"),
        ]),
      ]),
      h("div", { class: "sec-card" }, [
        h("div", { class: "sec-card-head" }, [
          h("strong", { text: "RapidOCR (Offline Apache-2.0)" }),
          h("span", { class: `badge ${ocr.installed ? "badge-ok" : "badge-neutral"}`, text: ocr.installed ? `Ready (${ocr.module})` : "Not installed" }),
        ]),
        h("div", { class: "field-help", text: "Strictly offline OCR: zero network calls, zero throttling, zero cache. Extracted sign text gets Copy + Search in browser buttons." }),
        inst.rapidocr?.message ? h("div", { class: "field-help mono", text: inst.rapidocr.message }) : null,
        h("div", { style: "display:flex; gap:8px; flex-wrap:wrap; margin-top:6px;" }, [
          h("button", {
            class: "btn btn-secondary btn-sm",
            type: "button",
            disabled: ocrBusy,
            text: ocrBusy ? "Installing…" : (ocr.installed ? "Reinstall RapidOCR" : "Install RapidOCR (Offline)"),
            onClick: async () => {
              try {
                await api("/api/geophoto/rapidocr/install", { method: "POST" });
                toast("Started RapidOCR offline install.", "info");
                await ctx.refreshGeoPhoto();
                ctx.renderMain();
              } catch (e) { toast(e.message, "err"); }
            },
          }),
          sourceCodeLink("https://github.com/RapidAI/RapidOCR", "RapidOCR"),
        ]),
      ]),
      h("div", { class: "sec-card" }, [
        h("div", { class: "sec-card-head" }, [
          h("strong", { text: "Offline Reverse Geocoder (GeoNames)" }),
          h("span", { class: `badge ${gnInfo.installed ? "badge-ok" : "badge-neutral"}`, text: gnInfo.installed ? `Ready · ${gnInfo.db_size_mb} MB` : "Built-in gazetteer" }),
        ]),
        h("div", { class: "field-help", text: gnInfo.installed ? `Local SQLite database with ${gnInfo.city_count || 0} cities (zero network lookup).` : `Built-in offline gazetteer (${gnInfo.builtin_count || 200}+ cities). Optional GeoNames cities500 download adds full global town coverage (CC BY 4.0).` }),
        inst.geonames?.message ? h("div", { class: "field-help mono", text: inst.geonames.message }) : null,
        h("div", { style: "display:flex; gap:8px; flex-wrap:wrap; margin-top:6px;" }, [
          h("button", {
            class: "btn btn-secondary btn-sm",
            type: "button",
            disabled: gnBusy,
            text: gnBusy ? "Downloading…" : (gnInfo.installed ? "Update GeoNames cities500" : "Download GeoNames cities500"),
            onClick: async () => {
              try {
                await api("/api/geophoto/geonames/install", { method: "POST" });
                toast("Started GeoNames cities500 download.", "info");
                await ctx.refreshGeoPhoto();
                ctx.renderMain();
              } catch (e) { toast(e.message, "err"); }
            },
          }),
          sourceCodeLink("https://download.geonames.org/export/dump/cities500.zip", "GeoNames"),
        ]),
      ]),
    ]),
    h("div", { class: "sec-warn-banner", style: "margin-top:12px;" }, [
      h("strong", { text: "License Exclusions Enforced: " }),
      "StreetCLIP (CC BY-NC 4.0) and osv5m dataset (CC BY-SA 4.0) are blocked in backend code and never downloaded or bundled.",
    ]),
  ]));

  // 2. Smart Layer (OFF by default — Ollama 2B or BYOK)
  const saveVlmCfg = async (patch, msg = "Saved VLM settings.") => {
    try {
      const res = await api("/api/geophoto/vlm/config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(patch),
      });
      if (state.geoCaps) state.geoCaps.vlm = res.vlm;
      toast(msg, "ok");
      ctx.renderMain();
    } catch (e) { toast(e.message, "err"); }
  };

  const smartToggle = h("input", {
    type: "checkbox",
    checked: Boolean(cfg.smart_layer_enabled),
    onChange: (e) => saveVlmCfg({ smart_layer_enabled: e.target.checked }, e.target.checked ? "Smart VLM layer enabled (manual trigger only)." : "Smart VLM layer disabled."),
  });
  const provSel = h("select", { class: "select", onChange: (e) => saveVlmCfg({ default_provider: e.target.value }) }, [
    h("option", { value: "ollama_2b", text: "Ollama — Qwen3-VL-2B (Apache-2.0, local)", selected: (cfg.default_provider || "ollama_2b") === "ollama_2b" }),
    h("option", { value: "byok", text: "BYOK OpenAI-Compatible VLM API", selected: cfg.default_provider === "byok" }),
  ]);
  const ollamaUrlIn = h("input", { class: "input mono", value: cfg.ollama_url || "http://127.0.0.1:11434" });
  const m2bIn = h("input", { class: "input mono", value: cfg.ollama_2b_model || "qwen3-vl:2b" });
  const byokUrlIn = h("input", { class: "input mono", value: cfg.byok_endpoint || "https://api.openai.com/v1/chat/completions" });
  const byokModelIn = h("input", { class: "input mono", value: cfg.byok_model || "gpt-4o-mini" });
  const pull2b = vlm.manual_pull_commands?.qwen3_vl_2b || "ollama pull qwen3-vl:2b";

  grid.appendChild(h("div", { class: "panel" }, [
    h("div", { class: "panel-header" }, [
      h("h3", { class: "panel-title", text: "2. Smart Layer (Manual Only — OFF by Default)" }),
      h("span", { class: `badge ${cfg.smart_layer_enabled ? "badge-ok" : "badge-neutral"}`, text: cfg.smart_layer_enabled ? "ON (manual)" : "OFF" }),
    ]),
    h("label", { class: "switch-row" }, [
      h("span", { text: "Enable Smart VLM button for disputed photos (never runs in batch)" }),
      smartToggle,
    ]),
    h("div", { class: "field", style: "margin-top:10px;" }, [h("label", { text: "Provider" }), provSel]),
    h("div", { class: "field" }, [h("label", { text: "Local Ollama URL (loopback only)" }), ollamaUrlIn]),
    h("div", { class: "field" }, [
      h("label", { text: "2B Model Tag (Apache-2.0)" }),
      m2bIn,
      h("div", { class: "field-help", style: "font-family:var(--font-mono);", text: `Ollama CLI: ${ollama.cli_installed ? "found" : "missing"} · Daemon: ${ollama.daemon_running ? "running" : "stopped"} · qwen3-vl:2b: ${ollama.has_qwen3_vl_2b ? "pulled" : "not pulled"}` }),
    ]),
    h("div", { class: "geo-ocr-line", style: "margin-bottom:10px;" }, [
      h("span", { class: "geo-ocr-text mono", text: pull2b }),
      h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Copy", onClick: () => copyText(pull2b, toast, "Copied pull command") }),
    ]),
    h("div", { class: "field" }, [h("label", { text: "BYOK Endpoint (HTTPS or loopback)" }), byokUrlIn]),
    h("div", { class: "field" }, [
      h("label", { text: "BYOK Model" }),
      byokModelIn,
      h("div", { class: "field-help", text: `VLM_API_KEY in Settings → API Keys: ${vlm.byok_key_configured ? "configured" : "not set"}` }),
    ]),
    h("div", { style: "display:flex; gap:8px; flex-wrap:wrap;" }, [
      h("button", {
        class: "btn btn-primary btn-sm",
        type: "button",
        text: "Save Smart Layer",
        onClick: () => saveVlmCfg({ ollama_url: ollamaUrlIn.value, ollama_2b_model: m2bIn.value, byok_endpoint: byokUrlIn.value, byok_model: byokModelIn.value }),
      }),
      sourceCodeLink("https://ollama.com/library/qwen3-vl", "Qwen3-VL (Apache-2.0)"),
    ]),
  ]));

  // 3. Separate 7B+ VLM Mode (Strictly Isolated — NEVER Auto-Downloaded)
  const heavyToggle = h("input", {
    type: "checkbox",
    checked: Boolean(cfg.heavy_7b_enabled),
    onChange: async (e) => {
      if (!e.target.checked) {
        await saveVlmCfg({ heavy_7b_enabled: false }, "Separate 7B+ VLM mode disabled.");
        return;
      }
      e.target.checked = false;
      openHeavyVlmConfirm(
        hw,
        "Enable Separate 7B+ VLM Mode?",
        hw.heavy_7b_warning || "7B+ VLM requires substantial RAM or VRAM and is never auto-downloaded.",
        () => saveVlmCfg({ heavy_7b_enabled: true, confirm_heavy_vlm: true }, "Separate 7B+ VLM mode enabled (manual pull required)."),
        ctx,
      );
    },
  });
  const m7bIn = h("input", { class: "input mono", value: cfg.heavy_7b_model || "qwen3-vl:8b" });
  const pull7b = vlm.manual_pull_commands?.heavy_7b || "ollama pull qwen3-vl:8b";

  grid.appendChild(h("div", { class: `panel geo-heavy-panel${hw.weak_hardware ? " is-weak" : ""}` }, [
    h("div", { class: "panel-header" }, [
      h("h3", { class: "panel-title", text: "3. Separate 7B+ VLM Mode (Never Auto-Downloaded)" }),
      h("span", { class: `badge ${hw.weak_hardware ? "badge-err" : (hw.heavy_7b_risk === "medium" ? "badge-warn" : "badge-ok")}`, text: `Risk: ${String(hw.heavy_7b_risk || "high").toUpperCase()}` }),
    ]),
    hw.heavy_7b_warning
      ? h("div", { class: `sec-warn-banner${hw.weak_hardware ? " is-err" : ""}`, style: "margin-bottom:10px;", text: hw.heavy_7b_warning })
      : h("div", { class: "basic-notice", style: "margin-bottom:10px; background:var(--ok-soft); border-color:rgba(38,162,105,0.3); color:var(--ok-text);" }, [h("span", { text: "Hardware check looks capable for 7B+ VLM." })]),
    h("div", { class: "geo-hw-grid", style: "margin-bottom:10px;" }, [
      h("div", { class: "diff-stat" }, [h("div", { class: "field-help", text: "RAM (free / total)" }), h("div", { class: "mono", style: "font-weight:700;", text: `${hw.ram_avail_gb ?? "?"} / ${hw.ram_total_gb ?? "?"} GB` })]),
      h("div", { class: "diff-stat" }, [h("div", { class: "field-help", text: "CPU Threads" }), h("div", { class: "mono", style: "font-weight:700;", text: String(hw.cpu_cores ?? "?") })]),
      h("div", { class: "diff-stat" }, [h("div", { class: "field-help", text: "GPU / VRAM" }), h("div", { class: "mono", style: "font-weight:700;", text: hw.gpu_name ? `${hw.gpu_name} (${hw.vram_total_gb} GB)` : "None detected" })]),
      h("div", { class: "diff-stat" }, [h("div", { class: "field-help", text: "Disk Free" }), h("div", { class: "mono", style: "font-weight:700;", text: `${hw.disk_free_gb ?? "?"} GB` })]),
    ]),
    h("label", { class: "switch-row" }, [
      h("span", { text: "Unlock separate 7B+ manual verification button" }),
      heavyToggle,
    ]),
    h("div", { class: "field", style: "margin-top:10px;" }, [h("label", { text: "7B+ Model Tag (manual pull only)" }), m7bIn]),
    h("div", { class: "geo-ocr-line", style: "margin-bottom:10px;" }, [
      h("span", { class: "geo-ocr-text mono", text: pull7b }),
      h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Copy", onClick: () => copyText(pull7b, toast, "Copied manual 7B+ pull command") }),
    ]),
    h("div", { style: "display:flex; gap:8px; flex-wrap:wrap; align-items:center;" }, [
      h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Save 7B+ Tag", onClick: () => saveVlmCfg({ heavy_7b_model: m7bIn.value }) }),
      h("span", { class: "field-help", text: "This mode is never downloaded or run with the base or 2B smart layer." }),
    ]),
  ]));

  wrap.appendChild(grid);
}

export function renderGeoPhotoView(container, ctx, animate = false) {
  const { state, api, toast, renderSubHero } = ctx;
  state.geoTab = state.geoTab || "single";
  state.geoOpts = state.geoOpts || { run_exif: true, run_sun: true, run_geoclip: true, run_osv5m: true, run_ocr: true, skip_ml_on_exif: true, top_k: 5 };
  state.geoFolderPath = state.geoFolderPath ?? "";
  state.geoCaseId = state.geoCaseId ?? "";
  state.geoBatchUploads = state.geoBatchUploads || [];

  const caps = state.geoCaps;
  const ocrInfo = caps?.ocr;
  const osvInfo = caps?.osv5m;
  const rtInfo = caps?.runtime;
  const vlmCfg = caps?.vlm?.config;
  const ocrSummary = !ocrInfo ? "…" : (ocrInfo.installed ? `RapidOCR (${ocrInfo.module})` : "not installed");

  container.appendChild(renderSubHero(
    "Geo-Photo Studio",
    "100% local cascade: EXIF + sun-zone pruning + GeoCLIP (MIT) + OSV-5M (MIT weights only) + offline RapidOCR. Auto GPU when supported + idle offload. Zero backend OSM calls.",
    h("div", { style: "display:flex; gap:6px; flex-wrap:wrap;" }, [
      h("span", { class: `badge ${caps?.exiftool ? "badge-ok" : "badge-warn"}`, text: `ExifTool: ${caps?.exiftool ? "ok" : "fallback"}` }),
      h("span", { class: `badge ${caps?.geoclip ? "badge-ok" : "badge-warn"}`, text: `GeoCLIP: ${caps?.geoclip ? "MIT ready" : "missing"}` }),
      h("span", { class: `badge ${osvInfo?.installed ? "badge-ok" : "badge-neutral"}`, text: `OSV-5M: ${osvInfo?.installed ? "MIT weights" : "not downloaded"}` }),
      h("span", { class: `badge ${ocrInfo?.installed ? "badge-ok" : "badge-warn"}`, text: `OCR: ${ocrSummary}` }),
      rtInfo
        ? h("span", { class: `badge ${rtInfo.resolved?.supported === false ? "badge-warn" : (rtInfo.resolved?.effective_torch_device !== "cpu" ? "badge-ok" : "badge-info")}`, text: `Device: ${String(rtInfo.resolved?.effective_torch_device || "cpu").toUpperCase()}` })
        : null,
      rtInfo
        ? h("span", { class: "badge badge-neutral", text: `Offload: ${rtInfo.config?.offload_enabled !== false ? `${rtInfo.config?.offload_idle_minutes || 5} min` : "OFF"}` })
        : null,
      h("span", { class: "badge badge-ok", text: "OSM backend: OFF" }),
      h("span", { class: `badge ${vlmCfg?.smart_layer_enabled ? "badge-info" : "badge-neutral"}`, text: `Smart VLM: ${vlmCfg?.smart_layer_enabled ? "ON (manual)" : "OFF"}` }),
    ]),
  ));

  const wrap = h("div", { class: `page-wrap${animate ? " view-enter" : ""}` });

  const tabs = [
    ["single", "Single Photo Studio", "map"],
    ["batch", "Batch Folder", "cases"],
    ["video", "Video → Geo & Text", "video"],
    ["vlm", "Models & Smart VLM", "shield"],
    ["jobs", `Saved Jobs (${(state.geoJobs || []).length})`, "history"],
  ];
  wrap.appendChild(h("div", { class: "tab-bar" }, tabs.map(([id, label, ic]) =>
    h("button", {
      class: `tab-btn${state.geoTab === id ? " active" : ""}`,
      type: "button",
      onClick: () => { state.geoTab = id; ctx.renderMain(); },
    }, [icon(ic, 13), h("span", { text: label })]),
  )));

  const uploadSingle = async (file) => {
    try {
      const res = await api("/api/upload", {
        method: "POST",
        timeoutMs: 120000,
        headers: { "X-Filename": encodeURIComponent(file.name), "Content-Type": "application/octet-stream" },
        body: file,
      });
      state.geoSingleFile = res;
      state.geoSingleBlob = file;
      toast(`Ready: ${res.name}`, "ok");
      ctx.renderMain();
    } catch (e) {
      toast(e.message, "err");
    }
  };

  const uploadBatchFiles = async (fileList) => {
    const imgs = [...fileList].filter((f) => /\.(jpe?g|png|webp|tiff?|bmp|heic|heif)$/i.test(f.name)).slice(0, 100);
    if (!imgs.length) {
      toast("No image files selected.", "err");
      return;
    }
    toast(`Uploading ${imgs.length} photo(s)…`, "info");
    const uploaded = [];
    let failedCount = 0;
    let lastErr = "";
    for (const f of imgs) {
      try {
        const res = await api("/api/upload", {
          method: "POST",
          timeoutMs: 120000,
          headers: { "X-Filename": encodeURIComponent(f.name), "Content-Type": "application/octet-stream" },
          body: f,
        });
        uploaded.push(res);
      } catch (e) {
        failedCount += 1;
        lastErr = e.message || "upload failed";
      }
    }
    state.geoBatchUploads = uploaded;
    if (!uploaded.length) {
      toast(`All ${failedCount} upload(s) failed: ${lastErr}`, "err");
    } else if (failedCount > 0) {
      toast(`Staged ${uploaded.length} photo(s); ${failedCount} failed (${lastErr}).`, "warn");
    } else {
      toast(`Staged ${uploaded.length} photo(s) for batch analysis.`, "ok");
    }
    ctx.renderMain();
  };

  const optsBar = () => {
    const o = state.geoOpts;
    return h("div", { class: "tool-toggle-list", style: "margin-top:10px;" }, [
      ["run_exif", "EXIF GPS"],
      ["run_sun", "Sun / Zone Pruning"],
      ["run_geoclip", "GeoCLIP Top-5 (MIT)"],
      ["run_osv5m", "OSV-5M Fusion (MIT)"],
      ["run_ocr", "RapidOCR (Offline)"],
      ["skip_ml_on_exif", "Skip ML on EXIF GPS"],
    ].map(([k, lbl]) => h("label", { class: "tool-toggle" }, [
      h("input", { type: "checkbox", checked: Boolean(o[k]), onChange: (e) => (o[k] = e.target.checked) }),
      h("span", { text: lbl }),
    ])));
  };

  if (state.geoTab === "single") {
    const activeJob = state.activeGeoJob;
    const isRunning = activeJob?.status === "running";
    const fileInput = h("input", {
      type: "file",
      accept: "image/*",
      class: "hidden",
      onChange: (e) => { if (e.target.files?.[0]) uploadSingle(e.target.files[0]); },
    });
    const dz = h("div", {
      class: "dropzone",
      onClick: () => fileInput.click(),
      onDragover: (e) => { e.preventDefault(); dz.classList.add("dragover"); },
      onDragleave: () => dz.classList.remove("dragover"),
      onDrop: (e) => { e.preventDefault(); dz.classList.remove("dragover"); if (e.dataTransfer?.files?.[0]) uploadSingle(e.dataTransfer.files[0]); },
    }, [
      state.geoSingleFile
        ? h("div", {}, [
            h("div", { style: "color:var(--ok-text); font-weight:700;", text: state.geoSingleFile.name }),
            h("div", { class: "field-help", text: `${(state.geoSingleFile.size / 1024).toFixed(1)} KB · Click to replace` }),
          ])
        : h("div", {}, [
            h("div", { style: "font-weight:600; color:var(--text-dark);", text: "Drop a photo or click to choose" }),
            h("div", { class: "field-help", text: "100% local CPU cascade: EXIF + Sun Pruning + GeoCLIP (MIT) + OSV-5M (MIT weights) + Offline RapidOCR" }),
          ]),
      fileInput,
    ]);

    const imgSearches = (state.searches || []).filter((s) => s.goal === "image_location");
    const caseSel = h("select", { class: "select", style: "max-width:210px;", onChange: (e) => (state.geoCaseId = e.target.value) }, [
      h("option", { value: "", text: "No case (standalone)" }),
      ...(state.cases || []).map((c) => h("option", { value: c.id, text: `Case: ${c.title}`, selected: state.geoCaseId === c.id })),
    ]);

    wrap.appendChild(h("div", { class: "panel", style: "margin-bottom:16px;" }, [
      dz,
      optsBar(),
      h("div", { style: "display:flex; gap:8px; flex-wrap:wrap; align-items:center; margin-top:12px;" }, [
        caseSel,
        h("button", {
          class: "btn btn-primary",
          type: "button",
          disabled: isRunning || !state.geoSingleFile,
          text: isRunning ? `Analyzing (${activeJob.current_file || "…"})…` : "Analyze Photo",
          onClick: async () => {
            try {
              const res = await api("/api/geophoto/analyze", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ file_id: state.geoSingleFile.file_id, options: state.geoOpts, case_id: state.geoCaseId }),
              });
              state.activeGeoJob = res.job;
              state.activeGeoJobId = res.job.id;
              state.activeGeoItem = null;
              state.geoSelectedPinId = "";
              toast("Geo-Photo analysis started.", "ok");
              ctx.renderMain();
            } catch (e) {
              toast(e.message, "err");
            }
          },
        }),
        imgSearches.length
          ? h("select", {
              class: "select",
              style: "max-width:270px;",
              onChange: async (e) => {
                const sid = e.target.value;
                if (!sid) return;
                try {
                  const full = await api(`/api/search/${sid}`);
                  state.activeGeoItem = searchSessionToGeoItem(full);
                  state.geoSelectedPinId = "";
                  ctx.renderMain();
                } catch (err) {
                  toast(err.message, "err");
                }
                e.target.value = "";
              },
            }, [
              h("option", { value: "", text: "Load existing Locate Image search…" }),
              ...imgSearches.slice(0, 10).map((s) => h("option", { value: s.id, text: `${s.target} (${s.unique_count} hits)` })),
            ])
          : null,
        isRunning
          ? h("button", { class: "btn btn-danger btn-sm", type: "button", text: "Stop", onClick: async () => {
              try {
                await api(`/api/geophoto/jobs/${activeJob.id}/stop`, { method: "POST" });
              } catch (e) {
                toast(e.message, "err");
              }
            } })
          : null,
      ]),
      ocrInfo && !ocrInfo.installed
        ? h("div", { class: "basic-notice", style: "margin-top:10px; justify-content:space-between; align-items:center;" }, [
            h("span", { text: "RapidOCR (Apache-2.0, strictly offline) is not installed yet." }),
            h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Open Models & Smart VLM", onClick: () => { state.geoTab = "vlm"; ctx.renderMain(); } }),
          ])
        : null,
    ]));

    const itemToShow = state.activeGeoItem || activeJob?.items?.[0] || null;
    const reverseTarget = itemToShow || (state.geoSingleBlob ? { local_blob: state.geoSingleBlob } : null);
    wrap.appendChild(buildManualReverseSearchPanel(reverseTarget, toast));
    if (itemToShow) {
      wrap.appendChild(buildItemStudioPanels(itemToShow, ctx));
    } else if (isRunning) {
      wrap.appendChild(h("div", { class: "panel empty-state", text: `Analyzing ${activeJob.current_file || "image"}… (GeoCLIP loads model once)` }));
    }
  } else if (state.geoTab === "batch") {
    const activeJob = state.activeGeoJob;
    const isRunning = activeJob?.status === "running";
    const folderIn = h("input", {
      class: "input mono",
      style: "flex:1; min-width:260px;",
      type: "text",
      placeholder: "Local folder path (e.g. C:\\Users\\...\\Photos)",
      value: state.geoFolderPath,
      onInput: (e) => (state.geoFolderPath = e.target.value),
    });
    const dirInput = h("input", {
      type: "file",
      multiple: true,
      accept: "image/*",
      class: "hidden",
      onChange: (e) => { if (e.target.files?.length) uploadBatchFiles(e.target.files); },
    });
    dirInput.setAttribute("webkitdirectory", "");

    wrap.appendChild(h("div", { class: "panel", style: "margin-bottom:16px;" }, [
      h("div", { style: "display:flex; gap:8px; flex-wrap:wrap; align-items:center;" }, [
        folderIn,
        h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Or Pick Folder in Browser", onClick: () => dirInput.click() }),
        dirInput,
      ]),
      state.geoBatchUploads.length
        ? h("div", { class: "field-help", style: "margin-top:6px; color:var(--ok-text);", text: `Staged ${state.geoBatchUploads.length} uploaded image(s) (clear folder path to run staged uploads).` })
        : null,
      optsBar(),
      h("div", { style: "display:flex; gap:8px; flex-wrap:wrap; margin-top:12px; align-items:center;" }, [
        h("button", {
          class: "btn btn-primary",
          type: "button",
          disabled: isRunning,
          text: isRunning ? `Processing ${activeJob.completed_items}/${activeJob.total_items}…` : "Start Batch Analysis",
          onClick: async () => {
            try {
              const payload = state.geoFolderPath.trim()
                ? { folder_path: state.geoFolderPath.trim(), options: state.geoOpts, case_id: state.geoCaseId }
                : { file_ids: state.geoBatchUploads.map((f) => f.file_id), options: state.geoOpts, case_id: state.geoCaseId };
              const res = await api("/api/geophoto/batch", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(payload),
              });
              state.activeGeoJob = res.job;
              state.activeGeoJobId = res.job.id;
              state.activeGeoItem = null;
              toast("Batch Geo-Photo job started.", "ok");
              ctx.renderMain();
            } catch (e) {
              toast(e.message, "err");
            }
          },
        }),
        isRunning
          ? h("button", { class: "btn btn-danger btn-sm", type: "button", text: "Stop", onClick: async () => {
              try {
                await api(`/api/geophoto/jobs/${activeJob.id}/stop`, { method: "POST" });
              } catch (e) {
                toast(e.message, "err");
              }
            } })
          : null,
        activeJob
          ? h("a", { class: "btn btn-secondary btn-sm", href: `/api/geophoto/jobs/${activeJob.id}/export?format=csv`, download: "", text: "Export CSV" })
          : null,
        activeJob
          ? h("a", { class: "btn btn-secondary btn-sm", href: `/api/geophoto/jobs/${activeJob.id}/export?format=json`, download: "", text: "Export JSON" })
          : null,
      ]),
      isRunning
        ? h("div", { class: "progress-track", style: "margin-top:12px;" }, [
            h("div", { class: "progress-fill is-busy", style: `width:${Math.round(((activeJob.completed_items || 0) / Math.max(1, activeJob.total_items || 1)) * 100)}%` }),
          ])
        : null,
    ]));

    if (activeJob && (activeJob.items || []).length) {
      // Combined multi-photo map
      const batchPts = [];
      activeJob.items.forEach((it, idx) => {
        const best = it.exif_location || (it.predictions || [])[0];
        if (!best) return;
        batchPts.push({
          id: `batch:${it.id}`,
          kind: it.exif_location ? "exif" : "ai",
          rank: idx + 1,
          pinLabel: it.exif_location ? "★" : String(idx + 1),
          title: it.filename,
          lat: best.lat,
          lon: best.lon,
          confidence: best.confidence,
          probability_pct: best.probability_pct ?? Math.round((best.confidence || 0) * 100),
          address: best.address,
          links: best.links,
          hideRing: true,
        });
      });
      if (batchPts.length) {
        const bMap = createGeoMap({
          height: 360,
          layer: state.geoMapLayer || "street",
          onSelectPoint: (pt) => {
            const it = activeJob.items.find((x) => `batch:${x.id}` === pt.id);
            if (it) {
              state.activeGeoItem = it;
              state.geoTab = "single";
              ctx.renderMain();
            }
          },
        });
        wrap.appendChild(h("div", { class: "panel", style: "padding:12px; margin-bottom:14px;" }, [bMap.el]));
        ctx.registerCleanup?.(() => bMap.destroy());
        const batchInitTimer = setTimeout(() => bMap.setPoints(batchPts, { fit: true }), 20);
        ctx.registerCleanup?.(() => clearTimeout(batchInitTimer));
      }

      wrap.appendChild(h("div", { class: "table-wrap" }, [
        h("table", {}, [
          h("thead", {}, [h("tr", {}, ["Confidence", "Photo", "Top Location", "Sun / Lighting", "OCR Hints", ""].map((l) => h("th", { text: l })))]),
          h("tbody", {}, activeJob.items.map((it) => {
            const best = it.exif_location || (it.predictions || [])[0];
            const topHint = (it.ocr?.hints || [])[0];
            return h("tr", {}, [
              h("td", {}, [probBadge(it.confidence_card?.overall_pct ?? 0)]),
              h("td", {}, [
                h("div", { style: "display:flex; align-items:center; gap:8px;" }, [
                  safeMediaUrl(it.image_url) ? h("img", { src: safeMediaUrl(it.image_url), alt: it.filename, style: "width:38px; height:38px; object-fit:cover; border-radius:4px;" }) : null,
                  h("span", { class: "mono", text: it.filename }),
                ]),
              ]),
              h("td", {}, [
                best
                  ? h("div", {}, [
                      extLink(best.links?.openstreetmap, best.address?.slice(0, 64) || `${best.lat.toFixed(4)}, ${best.lon.toFixed(4)}`, { small: true, map: true }),
                      h("div", { class: "field-help mono", text: `${best.source} (${best.probability_pct}%)` }),
                    ])
                  : h("span", { class: "field-help", text: "—" }),
              ]),
              h("td", { class: "field-help", text: it.lighting?.detected_phase?.replace(/_/g, " ") || "—" }),
              h("td", { class: "field-help", text: topHint ? `${topHint.region} (${topHint.probability_pct}%)` : "—" }),
              h("td", {}, [
                h("button", {
                  class: "btn btn-secondary btn-sm",
                  type: "button",
                  text: "Inspect",
                  onClick: () => {
                    state.activeGeoItem = it;
                    state.geoSelectedPinId = "";
                    state.geoTab = "single";
                    ctx.renderMain();
                  },
                }),
              ]),
            ]);
          })),
        ]),
      ]));
    }
  } else if (state.geoTab === "video") {
    renderVideoTab(wrap, ctx);
  } else if (state.geoTab === "vlm") {
    renderModelsAndVlmTab(wrap, ctx);
  } else {
    const jobs = state.geoJobs || [];
    if (!jobs.length) {
      wrap.appendChild(h("div", { class: "panel empty-state", text: "No saved Geo-Photo jobs yet." }));
    } else {
      wrap.appendChild(h("div", { class: "table-wrap" }, [
        h("table", {}, [
          h("thead", {}, [h("tr", {}, ["Label", "Mode", "Progress", "Status", "Started", ""].map((l) => h("th", { text: l })))]),
          h("tbody", {}, jobs.map((j) => h("tr", {}, [
            h("td", { style: "font-weight:600; color:var(--text-dark);", text: j.label }),
            h("td", {}, [h("span", { class: "badge badge-neutral", text: j.mode })]),
            h("td", { class: "mono", text: `${j.completed_items}/${j.total_items}` }),
            h("td", {}, [h("span", { class: `badge ${j.status === "completed" ? "badge-ok" : "badge-neutral"}`, text: j.status })]),
            h("td", { class: "field-help mono", text: formatTimeAgo(j.started_at) }),
            h("td", { style: "white-space:nowrap;" }, [
              h("div", { class: "table-actions" }, [
                h("button", {
                  class: "btn btn-secondary btn-sm",
                  type: "button",
                  text: "Open",
                  onClick: async () => {
                    try {
                      const full = await api(`/api/geophoto/jobs/${j.id}`);
                      state.activeGeoJob = full.job;
                      state.activeGeoJobId = j.id;
                      state.activeGeoItem = null;
                      state.geoTab = j.total_items > 1 ? "batch" : "single";
                      ctx.renderMain();
                    } catch (e) {
                      toast(e.message, "err");
                    }
                  },
                }),
                h("button", {
                  class: "btn btn-danger btn-sm",
                  type: "button",
                  onClick: async () => {
                    try {
                      await api(`/api/geophoto/jobs/${j.id}`, { method: "DELETE" });
                      if (state.activeGeoJobId === j.id) {
                        state.activeGeoJob = null;
                        state.activeGeoJobId = "";
                        state.activeGeoItem = null;
                        state.geoSelectedPinId = "";
                      }
                      await ctx.refreshGeoPhoto();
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
  }

  container.appendChild(wrap);
}

function renderVideoTab(wrap, ctx) {
  const { state, api, toast } = ctx;
  const vcaps = state.videoCaps || {};
  state.videoUrl = state.videoUrl ?? "";
  state.videoFile = state.videoFile || null;
  state.videoOpts = state.videoOpts || {
    extract_frames: true,
    interval_s: 5,
    max_frames: 8,
    run_geophoto: true,
    run_whisper: true,
    whisper_model: "base",
    whisper_lang: "",
  };
  state.videoTranscriptFilter = state.videoTranscriptFilter ?? "";

  const uploadVideo = async (file) => {
    try {
      const res = await api("/api/upload", {
        method: "POST",
        timeoutMs: 240000,
        headers: { "X-Filename": encodeURIComponent(file.name), "Content-Type": "application/octet-stream" },
        body: file,
      });
      state.videoFile = res;
      state.videoUrl = "";
      toast(`Video staged: ${res.name}`, "ok");
      ctx.renderMain();
    } catch (e) {
      toast(e.message, "err");
    }
  };

  const fileInput = h("input", {
    type: "file",
    accept: "video/*,audio/*",
    class: "hidden",
    onChange: (e) => { if (e.target.files?.[0]) uploadVideo(e.target.files[0]); },
  });

  const activeJob = state.activeVideoJob;
  const isRunning = activeJob?.status === "running";

  const capBadge = (id, label, ok) => h("button", {
    class: `badge ${ok ? "badge-ok" : "badge-warn"}`,
    style: "cursor:pointer; border:none;",
    type: "button",
    title: ok ? `${label} installed` : `Open ${label} to install`,
    text: `${label}: ${ok ? "ready" : "install"}`,
    onClick: () => ctx.openTool(id),
  });

  const urlIn = h("input", {
    class: "input",
    style: "flex:1; min-width:240px;",
    type: "text",
    placeholder: "Public video URL (YouTube, TikTok, VK, X…) via yt-dlp",
    value: state.videoUrl,
    onInput: (e) => (state.videoUrl = e.target.value),
  });

  const caseSel = h("select", { class: "select", style: "max-width:210px;", onChange: (e) => (state.geoCaseId = e.target.value) }, [
    h("option", { value: "", text: "No case (standalone)" }),
    ...(state.cases || []).map((c) => h("option", { value: c.id, text: `Case: ${c.title}`, selected: state.geoCaseId === c.id })),
  ]);

  wrap.appendChild(h("div", { class: "panel", style: "margin-bottom:14px;" }, [
    h("div", { class: "panel-header" }, [
      h("h3", { class: "panel-title", text: "Video → Keyframes → Geo-Photo + Transcript" }),
      h("div", { style: "display:flex; gap:6px; flex-wrap:wrap;" }, [
        capBadge("yt-dlp", "yt-dlp", Boolean(vcaps.yt_dlp)),
        capBadge("ffmpeg", "FFmpeg", Boolean(vcaps.ffmpeg)),
        capBadge("faster-whisper", "faster-whisper", Boolean(vcaps.faster_whisper)),
      ]),
    ]),
    h("div", { style: "display:flex; gap:8px; flex-wrap:wrap; align-items:center; margin-bottom:10px;" }, [
      urlIn,
      h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Upload Video / Audio", onClick: () => fileInput.click() }),
      fileInput,
    ]),
    state.videoFile
      ? h("div", { class: "field-help", style: "color:var(--ok-text); margin-bottom:8px;", text: `Uploaded: ${state.videoFile.name} (${(state.videoFile.size / (1024 * 1024)).toFixed(1)} MB) — clear URL box to use uploaded file.` })
      : null,
    h("div", { class: "tool-toggle-list", style: "margin-bottom:10px;" }, [
      h("label", { class: "tool-toggle" }, [
        h("input", { type: "checkbox", checked: Boolean(state.videoOpts.extract_frames), onChange: (e) => (state.videoOpts.extract_frames = e.target.checked) }),
        h("span", { text: "Extract Keyframes (FFmpeg)" }),
      ]),
      h("label", { class: "tool-toggle" }, [
        h("input", { type: "checkbox", checked: Boolean(state.videoOpts.run_geophoto), onChange: (e) => (state.videoOpts.run_geophoto = e.target.checked) }),
        h("span", { text: "Run Geo-Photo + OCR on Frames" }),
      ]),
      h("label", { class: "tool-toggle" }, [
        h("input", { type: "checkbox", checked: Boolean(state.videoOpts.run_whisper), onChange: (e) => (state.videoOpts.run_whisper = e.target.checked) }),
        h("span", { text: "Transcribe Speech (faster-whisper)" }),
      ]),
    ]),
    h("div", { style: "display:flex; gap:10px; flex-wrap:wrap; align-items:center;" }, [
      h("label", { class: "field-help", text: "Interval (s):" }),
      h("input", { class: "input", style: "width:70px; padding:4px 8px;", type: "number", min: 1, max: 60, value: state.videoOpts.interval_s, onInput: (e) => (state.videoOpts.interval_s = Number(e.target.value) || 5) }),
      h("label", { class: "field-help", text: "Max frames:" }),
      h("input", { class: "input", style: "width:70px; padding:4px 8px;", type: "number", min: 1, max: 20, value: state.videoOpts.max_frames, onInput: (e) => (state.videoOpts.max_frames = Number(e.target.value) || 8) }),
      h("select", { class: "select", style: "max-width:130px; padding:4px 8px;", onChange: (e) => (state.videoOpts.whisper_model = e.target.value) },
        ["tiny", "base", "small", "medium"].map((m) => h("option", { value: m, text: `Whisper: ${m}`, selected: state.videoOpts.whisper_model === m })),
      ),
      caseSel,
      h("button", {
        class: "btn btn-primary",
        type: "button",
        disabled: isRunning || (!state.videoUrl.trim() && !state.videoFile),
        text: isRunning ? "Processing Video…" : "Run Video Pipeline",
        onClick: async () => {
          try {
            const payload = state.videoUrl.trim()
              ? { url: state.videoUrl.trim(), options: state.videoOpts, case_id: state.geoCaseId }
              : { file_id: state.videoFile?.file_id || "", options: state.videoOpts, case_id: state.geoCaseId };
            const res = await api("/api/video/analyze", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify(payload),
            });
            state.activeVideoJob = res.job;
            state.activeVideoJobId = res.job.id;
            toast("Video OSINT pipeline started.", "ok");
            ctx.renderMain();
          } catch (e) {
            toast(e.message, "err");
          }
        },
      }),
      isRunning
        ? h("button", { class: "btn btn-danger btn-sm", type: "button", text: "Stop", onClick: async () => {
            try { await api(`/api/video/jobs/${activeJob.id}/stop`, { method: "POST" }); } catch (e) { toast(e.message, "err"); }
          } })
        : null,
    ]),
  ]));

  if (activeJob) {
    const stages = activeJob.stages || {};
    const stageErrs = activeJob.stage_errors || {};
    wrap.appendChild(h("div", { class: "panel", style: "margin-bottom:14px;" }, [
      h("div", { class: "panel-header" }, [
        h("h3", { class: "panel-title", text: activeJob.label || "Video Job" }),
        h("div", { style: "display:flex; gap:6px; flex-wrap:wrap;" }, [
          ...Object.entries(stages).map(([k, st]) => h("span", {
            class: `badge ${st === "completed" ? "badge-ok" : st === "running" ? "badge-info" : st === "failed" ? "badge-err" : "badge-neutral"}`,
            text: `${k}: ${st}`,
          })),
        ]),
      ]),
      Object.keys(stageErrs).length
        ? h("div", { class: "basic-notice-list", style: "margin-bottom:10px;" }, Object.entries(stageErrs).map(([k, msg]) =>
            h("div", { class: "basic-notice" }, [icon("alert", 13), h("span", { text: `${k}: ${msg}` })]),
          ))
        : null,
      activeJob.geophoto_job_id
        ? h("div", { style: "margin-bottom:10px;" }, [
            h("button", {
              class: "btn btn-primary btn-sm",
              type: "button",
              onClick: async () => {
                try {
                  const full = await api(`/api/geophoto/jobs/${activeJob.geophoto_job_id}`);
                  state.activeGeoJob = full.job;
                  state.activeGeoJobId = activeJob.geophoto_job_id;
                  state.geoTab = "batch";
                  ctx.renderMain();
                } catch (e) {
                  toast(e.message, "err");
                }
              },
            }, [icon("map", 12), h("span", { text: "Open Keyframes on Batch Map" })]),
          ])
        : null,
      (activeJob.frames || []).length
        ? h("div", { style: "display:grid; grid-template-columns:repeat(auto-fill, minmax(120px, 1fr)); gap:8px; margin-bottom:12px;" },
            activeJob.frames.map((fr) => {
              const frameHref = safeMediaUrl(fr.url);
              return h("div", { style: "border:1px solid var(--border); border-radius:6px; overflow:hidden; background:var(--surface-alt);" }, [
                frameHref ? h("img", { src: frameHref, alt: fr.name, style: "width:100%; height:76px; object-fit:cover; display:block;" }) : null,
                h("div", { class: "field-help mono", style: "padding:3px 6px; text-align:center;", text: `${fr.timestamp_s}s` }),
              ]);
            }),
          )
        : null,
      (activeJob.entities || []).length
        ? h("div", { style: "margin-bottom:10px;" }, [
            h("div", { class: "key-group-title", style: "margin-top:0;", text: "Entities Mentioned in Speech" }),
            h("div", { style: "display:flex; gap:6px; flex-wrap:wrap;" }, activeJob.entities.slice(0, 20).map((ent) => {
              const goalMap = { email: "emails", domain: "domain_intel", ip: "domain_intel", phone: "phones" };
              const targetGoal = goalMap[ent.type];
              return targetGoal
                ? h("button", {
                    class: "tag-chip",
                    type: "button",
                    title: `Pivot in Find (${targetGoal})`,
                    text: `${ent.type}: ${ent.value}`,
                    onClick: () => ctx.pivotToFind?.({ goal: targetGoal, target: ent.value, caseId: activeJob.case_id || "" }),
                  })
                : h("span", { class: "badge badge-neutral mono", text: `${ent.type}: ${ent.value}` });
            })),
          ])
        : null,
      activeJob.transcript?.segments?.length
        ? h("div", {}, [
            h("div", { style: "display:flex; justify-content:space-between; align-items:center; gap:8px; margin-bottom:6px; flex-wrap:wrap;" }, [
              h("strong", { style: "font-size:calc(12.5px * var(--font-scale)); color:var(--text-dark);", text: `Transcript (${activeJob.transcript.language || "?"} · ${activeJob.transcript.segments.length} segments)` }),
              h("input", {
                class: "basic-filter-input",
                type: "text",
                placeholder: "Filter transcript…",
                value: state.videoTranscriptFilter,
                onInput: (e) => { state.videoTranscriptFilter = e.target.value; ctx.renderMain(); },
              }),
            ]),
            h("div", { class: "basic-kv-list", style: "max-height:260px; overflow:auto;" },
              activeJob.transcript.segments
                .filter((s) => !state.videoTranscriptFilter.trim() || s.text.toLowerCase().includes(state.videoTranscriptFilter.trim().toLowerCase()))
                .slice(0, 200)
                .map((s) => h("div", { class: "basic-kv-row" }, [
                  h("div", { class: "basic-kv-key mono", text: `${s.start.toFixed(1)}s` }),
                  h("div", { class: "basic-kv-val", "data-i18n-skip": "1", text: s.text }),
                ])),
            ),
          ])
        : null,
    ]));
  }

  const vJobs = state.videoJobs || [];
  if (vJobs.length) {
    wrap.appendChild(h("div", { class: "table-wrap" }, [
      h("table", {}, [
        h("thead", {}, [h("tr", {}, ["Video", "Source", "Frames", "Segments", "Status", "Started", ""].map((l) => h("th", { text: l })))]),
        h("tbody", {}, vJobs.map((j) => h("tr", {}, [
          h("td", { style: "font-weight:600; color:var(--text-dark);", text: j.label }),
          h("td", {}, [h("span", { class: "badge badge-neutral", text: j.source_kind })]),
          h("td", { class: "mono", text: String(j.frame_count || 0) }),
          h("td", { class: "mono", text: String(j.segment_count || 0) }),
          h("td", {}, [h("span", { class: `badge ${j.status === "completed" ? "badge-ok" : j.status === "failed" ? "badge-err" : "badge-neutral"}`, text: j.status })]),
          h("td", { class: "field-help mono", text: formatTimeAgo(j.started_at) }),
          h("td", { style: "white-space:nowrap;" }, [
            h("div", { class: "table-actions" }, [
              h("button", {
                class: "btn btn-secondary btn-sm",
                type: "button",
                text: "Open",
                onClick: async () => {
                  try {
                    const full = await api(`/api/video/jobs/${j.id}`);
                    state.activeVideoJob = full.job;
                    state.activeVideoJobId = j.id;
                    ctx.renderMain();
                  } catch (e) { toast(e.message, "err"); }
                },
              }),
              h("button", {
                class: "btn btn-danger btn-sm",
                type: "button",
                onClick: async () => {
                  try {
                    await api(`/api/video/jobs/${j.id}`, { method: "DELETE" });
                    if (state.activeVideoJobId === j.id) { state.activeVideoJob = null; state.activeVideoJobId = null; }
                    await ctx.refreshVideo?.();
                    ctx.renderMain();
                  } catch (e) { toast(e.message, "err"); }
                },
              }, [icon("trash", 11)]),
            ]),
          ]),
        ]))),
      ]),
    ]));
  }
}
