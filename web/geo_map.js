// Pure-JS Web Mercator (EPSG:3857) interactive slippy tile map (zero external CDN JS).
// Supports OSM Street, Esri World Imagery Satellite, OpenTopoMap, and draggable Split Compare mode.
import { extLink, h } from "/ui_helpers.js";

const TILE_SIZE = 256;
const MIN_ZOOM = 2;
const MAX_ZOOM = 18;
const MAX_MERCATOR_LAT = 85.05112878;
const MAX_TILES_PER_AXIS = 16;

function clampLat(lat) {
  const n = Number(lat);
  if (!Number.isFinite(n)) return 0;
  return Math.max(-MAX_MERCATOR_LAT, Math.min(MAX_MERCATOR_LAT, n));
}

function wrapLon(lon) {
  const n = Number(lon);
  if (!Number.isFinite(n)) return 0;
  return ((((n + 180) % 360) + 360) % 360) - 180;
}

function clampZoom(z, fallback = 3) {
  const n = Number(z);
  const v = Number.isFinite(n) ? Math.round(n) : fallback;
  return Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, v));
}

const LAYERS = {
  street: {
    label: "Street",
    url: (z, x, y) => `https://server.arcgisonline.com/ArcGIS/rest/services/World_Street_Map/MapServer/tile/${z}/${y}/${x}`,
    attr: "Tiles © Esri — Sources: Esri, HERE, Garmin, USGS, OpenStreetMap contributors",
  },
  osm: {
    label: "OSM",
    url: (z, x, y) => `https://tile.openstreetmap.org/${z}/${x}/${y}.png`,
    attr: "© OpenStreetMap contributors",
  },
  satellite: {
    label: "Satellite",
    url: (z, x, y) => `https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/${z}/${y}/${x}`,
    attr: "Tiles © Esri World Imagery",
  },
  topo: {
    label: "Topo",
    url: (z, x, y) => `https://tile.opentopomap.org/${z}/${x}/${y}.png`,
    attr: "© OpenTopoMap (CC-BY-SA)",
  },
};

function latLonToWorldPx(lat, lon, zoom) {
  const scale = TILE_SIZE * Math.pow(2, zoom);
  const clampedLat = clampLat(lat);
  const sinLat = Math.sin((clampedLat * Math.PI) / 180);
  const x = ((wrapLon(lon) + 180) / 360) * scale;
  const y = (0.5 - Math.log((1 + sinLat) / (1 - sinLat)) / (4 * Math.PI)) * scale;
  return { x, y };
}

function worldPxToLatLon(wx, wy, zoom) {
  const scale = TILE_SIZE * Math.pow(2, zoom);
  const clampedY = Math.max(0, Math.min(scale, Number.isFinite(wy) ? wy : scale / 2));
  const lon = wrapLon(((Number.isFinite(wx) ? wx : scale / 2) / scale) * 360 - 180);
  const n = Math.PI - (2 * Math.PI * clampedY) / scale;
  const lat = clampLat((180 / Math.PI) * Math.atan(0.5 * (Math.exp(n) - Math.exp(-n))));
  return { lat, lon };
}

function metersPerPx(lat, zoom) {
  const clampedLat = clampLat(lat);
  return (156543.03392 * Math.cos((clampedLat * Math.PI) / 180)) / Math.pow(2, zoom);
}

function haversineKm(lat1, lon1, lat2, lon2) {
  const R = 6371.0088;
  const p1 = (lat1 * Math.PI) / 180;
  const p2 = (lat2 * Math.PI) / 180;
  const dp = ((lat2 - lat1) * Math.PI) / 180;
  const dl = ((lon2 - lon1) * Math.PI) / 180;
  const a = Math.sin(dp / 2) ** 2 + Math.cos(p1) * Math.cos(p2) * Math.sin(dl / 2) ** 2;
  return 2 * R * Math.asin(Math.min(1, Math.sqrt(a)));
}

function pinColor(pt) {
  if (pt.kind === "exif") return "#16a34a";
  const pct = Number(pt.probability_pct ?? Math.round((pt.confidence || 0) * 100));
  if (pct >= 45) return "#16a34a";
  if (pct >= 20) return "#367bf0";
  if (pct >= 10) return "#e5a50a";
  return "#8892a4";
}

function uncertaintyKm(pt) {
  if (pt.kind === "exif") return 0.03;
  const pct = Math.max(1, Number(pt.probability_pct ?? Math.round((pt.confidence || 0.1) * 100)));
  // Visual ring only: tighter for high-prob guesses, wider for low-prob guesses.
  if (pct >= 60) return 1.5;
  if (pct >= 35) return 5;
  if (pct >= 15) return 18;
  return 45;
}

export function createGeoMap(opts = {}) {
  const heightPx = opts.height || 440;
  let layer = opts.layer || "street"; // street | osm | satellite | topo | split
  let splitPct = 50;
  let points = [];
  let selectedId = opts.selectedId || "";
  let zoom = clampZoom(opts.zoom, 3);
  let centerLat = clampLat(opts.lat ?? 48.5);
  let centerLon = wrapLon(opts.lon ?? 10.0);
  let showPopup = opts.showPopup !== false;
  let showLayerBar = opts.showLayerBar !== false;
  let tileFailCount = 0;
  let tileRenderGen = 0;
  let lastTileStateKey = "";
  let lastW = 0;
  let lastH = 0;

  const root = h("div", { class: "geomap-root", style: `height:${heightPx}px;` });
  const stage = h("div", { class: "geomap-stage" });
  const baseTiles = h("div", { class: "geomap-tiles geomap-tiles-base" });
  const splitTiles = h("div", { class: "geomap-tiles geomap-tiles-split hidden" });
  const svgOverlay = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svgOverlay.setAttribute("class", "geomap-svg-overlay");
  const pinsLayer = h("div", { class: "geomap-pins" });
  const popupHost = h("div", { class: "geomap-popup hidden" });
  const splitHandle = h("div", { class: "geomap-split-handle hidden", title: "Drag to compare Satellite vs Map" }, [
    h("div", { class: "geomap-split-knob", text: "⇔" }),
    h("span", { class: "geomap-split-tag left", text: "SAT" }),
    h("span", { class: "geomap-split-tag right", text: "MAP" }),
  ]);
  const attrBar = h("div", { class: "geomap-attr" });
  const tileWarn = h("div", { class: "geomap-tile-warn hidden", text: "Offline / tiles blocked — showing coordinate graticule" });

  // Toolbar controls
  const zoomLabel = h("span", { class: "geomap-zoom-lbl mono", text: `z${zoom}` });
  const layerBtns = {};
  const controlsTopLeft = h("div", { class: "geomap-ctrl-tl" }, [
    h("button", { class: "geomap-btn", type: "button", title: "Zoom in", text: "+", onClick: () => setZoom(zoom + 1) }),
    h("button", { class: "geomap-btn", type: "button", title: "Zoom out", text: "−", onClick: () => setZoom(zoom - 1) }),
    h("button", { class: "geomap-btn geomap-btn-fit", type: "button", title: "Fit all markers", text: "Fit", onClick: () => fitAll() }),
    zoomLabel,
  ]);
  const controlsTopRight = showLayerBar
    ? h("div", { class: "geomap-ctrl-tr" }, [
        ...["street", "osm", "satellite", "topo", "split"].map((lid) => {
          const btn = h("button", {
            class: `geomap-layer-btn${layer === lid ? " active" : ""}`,
            type: "button",
            text: lid === "split" ? "Split Compare" : LAYERS[lid].label,
            onClick: () => setLayer(lid),
          });
          layerBtns[lid] = btn;
          return btn;
        }),
      ])
    : null;

  stage.append(baseTiles, splitTiles, svgOverlay, pinsLayer, splitHandle, tileWarn, controlsTopLeft);
  if (controlsTopRight) stage.appendChild(controlsTopRight);
  stage.append(popupHost, attrBar);
  root.appendChild(stage);

  function stageSize() {
    const rect = stage.getBoundingClientRect();
    return { w: rect.width || 680, h: rect.height || heightPx };
  }

  function worldToScreen(lat, lon, w, ht) {
    const scale = TILE_SIZE * Math.pow(2, zoom);
    const c = latLonToWorldPx(centerLat, centerLon, zoom);
    const p = latLonToWorldPx(lat, lon, zoom);
    let dx = p.x - c.x;
    if (dx > scale / 2) dx -= scale;
    else if (dx < -scale / 2) dx += scale;
    return { x: dx + w / 2, y: p.y - c.y + ht / 2 };
  }

  function populateTileContainer(container, layerKey, w, ht, gen) {
    const def = LAYERS[layerKey] || LAYERS.osm;
    const c = latLonToWorldPx(centerLat, centerLon, zoom);
    const maxTile = Math.pow(2, zoom);
    let startX = Math.floor((c.x - w / 2) / TILE_SIZE);
    let endX = Math.floor((c.x + w / 2) / TILE_SIZE);
    let startY = Math.floor((c.y - ht / 2) / TILE_SIZE);
    let endY = Math.floor((c.y + ht / 2) / TILE_SIZE);
    if (endX - startX + 1 > MAX_TILES_PER_AXIS) {
      const midX = Math.floor((startX + endX) / 2);
      startX = midX - Math.floor(MAX_TILES_PER_AXIS / 2);
      endX = startX + MAX_TILES_PER_AXIS - 1;
    }
    if (endY - startY + 1 > MAX_TILES_PER_AXIS) {
      const midY = Math.floor((startY + endY) / 2);
      startY = midY - Math.floor(MAX_TILES_PER_AXIS / 2);
      endY = startY + MAX_TILES_PER_AXIS - 1;
    }

    const existing = new Map();
    for (const child of Array.from(container.children)) {
      if (child.dataset?.tileKey) existing.set(child.dataset.tileKey, child);
    }
    const neededKeys = new Set();
    const frag = document.createDocumentFragment();
    for (let ty = startY; ty <= endY; ty++) {
      if (ty < 0 || ty >= maxTile) continue;
      for (let tx = startX; tx <= endX; tx++) {
        const wrapX = ((tx % maxTile) + maxTile) % maxTile;
        const left = tx * TILE_SIZE - c.x + w / 2;
        const top = ty * TILE_SIZE - c.y + ht / 2;
        const key = `${layerKey}:${zoom}:${tx}:${ty}`;
        neededKeys.add(key);
        const reused = existing.get(key);
        if (reused) {
          reused.style.left = `${Math.round(left)}px`;
          reused.style.top = `${Math.round(top)}px`;
          continue;
        }
        const img = document.createElement("img");
        img.className = "geomap-tile";
        img.dataset.tileKey = key;
        img.style.left = `${Math.round(left)}px`;
        img.style.top = `${Math.round(top)}px`;
        img.width = TILE_SIZE;
        img.height = TILE_SIZE;
        img.alt = "";
        img.draggable = false;
        img.decoding = "async";
        img.referrerPolicy = "strict-origin-when-cross-origin";
        img.addEventListener("load", () => {
          if (gen !== tileRenderGen) return;
          tileFailCount = 0;
          tileWarn.classList.add("hidden");
        });
        img.addEventListener("error", () => {
          img.style.opacity = "0";
          if (gen !== tileRenderGen || !container.contains(img)) return;
          tileFailCount += 1;
          if (tileFailCount >= 4) tileWarn.classList.remove("hidden");
        });
        img.src = def.url(zoom, wrapX, ty);
        frag.appendChild(img);
      }
    }
    for (const [k, child] of existing.entries()) {
      if (!neededKeys.has(k)) child.remove();
    }
    container.appendChild(frag);
  }

  function renderPopup(pt) {
    if (!showPopup || !pt) {
      popupHost.classList.add("hidden");
      return;
    }
    const col = pinColor(pt);
    const latS = Number(pt.lat).toFixed(5);
    const lonS = Number(pt.lon).toFixed(5);
    popupHost.innerHTML = "";
    popupHost.append(
      h("div", { class: "geomap-pop-head" }, [
        h("span", { class: "badge", style: `background:${col}; color:#fff; border-color:${col};`, text: pt.badge || (pt.kind === "exif" ? "EXIF 100%" : `#${pt.rank || "?"} · ${pt.probability_pct ?? 0}%`) }),
        h("button", { class: "geomap-pop-close", type: "button", text: "×", onClick: () => popupHost.classList.add("hidden") }),
      ]),
      pt.title ? h("div", { style: "font-weight:700; color:var(--text-dark); font-size:calc(12.5px * var(--font-scale));", text: pt.title }) : null,
      h("div", { class: "mono field-help", text: `${latS}, ${lonS}${pt.dist_from_exif_km != null ? ` · ${pt.dist_from_exif_km} km from EXIF` : ""}` }),
      pt.address ? h("div", { class: "field-help", style: "margin-top:3px; line-height:1.35;", text: pt.address }) : null,
      h("div", { class: "links-inline-row", style: "margin-top:6px;" }, [
        extLink(pt.links?.openstreetmap || `https://www.openstreetmap.org/?mlat=${latS}&mlon=${lonS}#map=16/${latS}/${lonS}`, "OSM", { small: true, map: true }),
        extLink(pt.links?.google_maps || `https://www.google.com/maps?q=${latS},${lonS}`, "Google", { small: true, map: true }),
        extLink(pt.links?.bing_maps || `https://www.bing.com/maps?cp=${latS}~${lonS}&lvl=16`, "Bing", { small: true, map: true }),
        extLink(pt.links?.street_view || `https://www.google.com/maps/@?api=1&map_action=pano&viewpoint=${latS},${lonS}`, "Street View", { small: true }),
      ]),
    );
    popupHost.classList.remove("hidden");
  }

  function render({ tiles = true } = {}) {
    const { w, h: ht } = stageSize();
    lastW = w;
    lastH = ht;
    zoomLabel.textContent = `z${zoom}`;
    if (tiles) {
      const tileStateKey = `${layer}:${zoom}`;
      if (tileStateKey !== lastTileStateKey) {
        lastTileStateKey = tileStateKey;
        tileRenderGen += 1;
        tileFailCount = 0;
      }
      const gen = tileRenderGen;
      if (layer === "split") {
        populateTileContainer(baseTiles, "street", w, ht, gen);
        populateTileContainer(splitTiles, "satellite", w, ht, gen);
        splitTiles.classList.remove("hidden");
        splitTiles.style.clipPath = `inset(0 ${100 - splitPct}% 0 0)`;
        splitHandle.classList.remove("hidden");
        splitHandle.style.left = `${splitPct}%`;
        attrBar.textContent = `${LAYERS.satellite.attr}  |  ${LAYERS.street.attr}`;
      } else {
        populateTileContainer(baseTiles, layer, w, ht, gen);
        splitTiles.classList.add("hidden");
        splitTiles.style.clipPath = "";
        splitHandle.classList.add("hidden");
        attrBar.textContent = LAYERS[layer]?.attr || "";
      }
    }

    // SVG overlay: uncertainty rings + EXIF-to-AI distance line
    const SVG_NS = "http://www.w3.org/2000/svg";
    svgOverlay.setAttribute("viewBox", `0 0 ${w} ${ht}`);
    svgOverlay.innerHTML = "";

    const exifPt = points.find((p) => p.kind === "exif");
    const top1Pt = points.find((p) => p.kind === "ai" && p.rank === 1);

    for (const pt of points) {
      if (pt.hideRing) continue;
      const scr = worldToScreen(pt.lat, pt.lon, w, ht);
      const km = uncertaintyKm(pt);
      const rPx = Math.min(180, Math.max(10, (km * 1000) / Math.max(0.01, metersPerPx(pt.lat, zoom))));
      const col = pinColor(pt);
      const circ = document.createElementNS(SVG_NS, "circle");
      circ.setAttribute("cx", String(scr.x));
      circ.setAttribute("cy", String(scr.y));
      circ.setAttribute("r", String(rPx));
      circ.setAttribute("fill", col);
      circ.setAttribute("fill-opacity", pt.kind === "exif" ? "0.14" : "0.09");
      circ.setAttribute("stroke", col);
      circ.setAttribute("stroke-opacity", "0.55");
      circ.setAttribute("stroke-width", pt.id === selectedId ? "2" : "1.2");
      if (pt.kind !== "exif") circ.setAttribute("stroke-dasharray", "5 4");
      svgOverlay.appendChild(circ);
    }

    if (exifPt && top1Pt) {
      const s1 = worldToScreen(exifPt.lat, exifPt.lon, w, ht);
      const s2 = worldToScreen(top1Pt.lat, top1Pt.lon, w, ht);
      const line = document.createElementNS(SVG_NS, "line");
      line.setAttribute("x1", String(s1.x));
      line.setAttribute("y1", String(s1.y));
      line.setAttribute("x2", String(s2.x));
      line.setAttribute("y2", String(s2.y));
      line.setAttribute("stroke", "#fea44c");
      line.setAttribute("stroke-width", "2.2");
      line.setAttribute("stroke-dasharray", "6 4");
      svgOverlay.appendChild(line);

      const km = haversineKm(exifPt.lat, exifPt.lon, top1Pt.lat, top1Pt.lon);
      const midX = (s1.x + s2.x) / 2;
      const midY = (s1.y + s2.y) / 2 - 6;
      const lbl = document.createElementNS(SVG_NS, "text");
      lbl.setAttribute("x", String(midX));
      lbl.setAttribute("y", String(midY));
      lbl.setAttribute("text-anchor", "middle");
      lbl.setAttribute("fill", "#fea44c");
      lbl.setAttribute("stroke", "#080b12");
      lbl.setAttribute("stroke-width", "4");
      lbl.setAttribute("paint-order", "stroke");
      lbl.setAttribute("font-size", "11");
      lbl.setAttribute("font-weight", "700");
      lbl.setAttribute("font-family", "monospace");
      lbl.textContent = km < 1 ? `${Math.round(km * 1000)} m` : `${km.toFixed(1)} km`;
      svgOverlay.appendChild(lbl);
    }

    // DOM pins
    pinsLayer.innerHTML = "";
    for (const pt of points) {
      const scr = worldToScreen(pt.lat, pt.lon, w, ht);
      if (scr.x < -40 || scr.x > w + 40 || scr.y < -40 || scr.y > ht + 40) continue;
      const col = pinColor(pt);
      const isSel = pt.id === selectedId;
      const pinEl = h("button", {
        class: `geomap-pin${pt.kind === "exif" ? " is-exif" : ""}${isSel ? " selected" : ""}`,
        type: "button",
        style: `left:${Math.round(scr.x)}px; top:${Math.round(scr.y)}px; background:${col};`,
        title: `${pt.title || pt.kind} (${Number(pt.lat).toFixed(4)}, ${Number(pt.lon).toFixed(4)})`,
        onPointerdown: (e) => e.stopPropagation(),
        onClick: (e) => {
          e.stopPropagation();
          selectedId = pt.id;
          render({ tiles: false });
          renderPopup(pt);
          if (opts.onSelectPoint) opts.onSelectPoint(pt);
        },
      }, [h("span", { text: pt.pinLabel || (pt.kind === "exif" ? "★" : String(pt.rank || "•")) })]);
      pinsLayer.appendChild(pinEl);
    }
  }

  function setZoom(nextZ, anchorLat = centerLat, anchorLon = centerLon) {
    zoom = clampZoom(nextZ, zoom);
    centerLat = clampLat(anchorLat);
    centerLon = wrapLon(anchorLon);
    render();
  }

  function setLayer(nextLayer) {
    if (!["street", "osm", "satellite", "topo", "split"].includes(nextLayer)) return;
    layer = nextLayer;
    tileFailCount = 0;
    tileWarn.classList.add("hidden");
    Object.entries(layerBtns).forEach(([k, btn]) => btn.classList.toggle("active", k === layer));
    render();
    if (opts.onLayerChange) opts.onLayerChange(layer);
  }

  function fitAll() {
    if (!points.length) {
      render();
      return;
    }
    if (points.length === 1) {
      centerLat = clampLat(points[0].lat);
      centerLon = wrapLon(points[0].lon);
      zoom = clampZoom(opts.singleZoom ?? 14, 14);
      render();
      return;
    }
    let minLat = Infinity, maxLat = -Infinity;
    let stdMinLon = Infinity, stdMaxLon = -Infinity;
    let wrapMinLon = Infinity, wrapMaxLon = -Infinity;
    for (const p of points) {
      const pLat = clampLat(p.lat);
      const pLon = wrapLon(p.lon);
      const wLon = pLon < 0 ? pLon + 360 : pLon;
      minLat = Math.min(minLat, pLat);
      maxLat = Math.max(maxLat, pLat);
      stdMinLon = Math.min(stdMinLon, pLon);
      stdMaxLon = Math.max(stdMaxLon, pLon);
      wrapMinLon = Math.min(wrapMinLon, wLon);
      wrapMaxLon = Math.max(wrapMaxLon, wLon);
    }
    const useWrapped = (wrapMaxLon - wrapMinLon) < (stdMaxLon - stdMinLon);
    const minLon = useWrapped ? wrapMinLon : stdMinLon;
    const maxLon = useWrapped ? wrapMaxLon : stdMaxLon;
    centerLat = clampLat((minLat + maxLat) / 2);
    centerLon = wrapLon((minLon + maxLon) / 2);
    const lonSpanDeg = Math.max(0, maxLon - minLon);
    const { w, h: ht } = stageSize();
    const padW = Math.max(120, w * 0.72);
    const padH = Math.max(120, ht * 0.72);
    let chosen = MIN_ZOOM;
    for (let z = MAX_ZOOM - 2; z >= MIN_ZOOM; z--) {
      const a = latLonToWorldPx(maxLat, 0, z);
      const b = latLonToWorldPx(minLat, 0, z);
      const spanX = (lonSpanDeg / 360) * TILE_SIZE * Math.pow(2, z);
      if (spanX <= padW && Math.abs(b.y - a.y) <= padH) {
        chosen = z;
        break;
      }
    }
    zoom = chosen;
    render();
  }

  // Pan interactions
  let panState = null;
  const onPanMove = (e) => {
    if (!panState) return;
    const dx = e.clientX - panState.sx;
    const dy = e.clientY - panState.sy;
    const c = latLonToWorldPx(panState.lat, panState.lon, zoom);
    const next = worldPxToLatLon(c.x - dx, c.y - dy, zoom);
    centerLat = clampLat(next.lat);
    centerLon = wrapLon(next.lon);
    render();
  };
  const onPanUp = () => {
    panState = null;
    window.removeEventListener("pointermove", onPanMove);
    window.removeEventListener("pointerup", onPanUp);
    window.removeEventListener("pointercancel", onPanUp);
  };
  stage.addEventListener("pointerdown", (e) => {
    if (e.target.closest(".geomap-ctrl-tl, .geomap-ctrl-tr, .geomap-popup, .geomap-split-handle, .geomap-pin")) return;
    panState = { sx: e.clientX, sy: e.clientY, lat: centerLat, lon: centerLon };
    window.addEventListener("pointermove", onPanMove);
    window.addEventListener("pointerup", onPanUp);
    window.addEventListener("pointercancel", onPanUp);
  });

  // Wheel zoom
  stage.addEventListener("wheel", (e) => {
    e.preventDefault();
    setZoom(zoom + (e.deltaY < 0 ? 1 : -1));
  }, { passive: false });

  // Double-click zoom in
  stage.addEventListener("dblclick", (e) => {
    if (e.target.closest(".geomap-ctrl-tl, .geomap-ctrl-tr, .geomap-popup")) return;
    setZoom(zoom + 1);
  });

  // Split divider drag
  let splitDragging = false;
  const onSplitMove = (e) => {
    if (!splitDragging) return;
    const rect = stage.getBoundingClientRect();
    splitPct = Math.max(5, Math.min(95, ((e.clientX - rect.left) / Math.max(1, rect.width)) * 100));
    splitTiles.style.clipPath = `inset(0 ${100 - splitPct}% 0 0)`;
    splitHandle.style.left = `${splitPct}%`;
  };
  const onSplitUp = () => {
    splitDragging = false;
    window.removeEventListener("pointermove", onSplitMove);
    window.removeEventListener("pointerup", onSplitUp);
    window.removeEventListener("pointercancel", onSplitUp);
  };
  splitHandle.addEventListener("pointerdown", (e) => {
    e.stopPropagation();
    splitDragging = true;
    window.addEventListener("pointermove", onSplitMove);
    window.addEventListener("pointerup", onSplitUp);
    window.addEventListener("pointercancel", onSplitUp);
  });

  // Resize observer keeps tiles crisp after layout shifts
  let ro = null;
  if (typeof ResizeObserver !== "undefined") {
    ro = new ResizeObserver(() => {
      const { w, h: ht } = stageSize();
      if (Math.abs(w - lastW) >= 2 || Math.abs(ht - lastH) >= 2) render();
    });
    ro.observe(stage);
  }

  return {
    el: root,
    setPoints(nextPts, { fit = true, selectId = "", openPopup = false } = {}) {
      points = Array.isArray(nextPts)
        ? nextPts.filter((p) => p && Number.isFinite(Number(p.lat)) && Number.isFinite(Number(p.lon)))
        : [];
      if (selectId) selectedId = selectId;
      else if (selectedId && !points.some((p) => p.id === selectedId)) selectedId = "";
      if (fit) fitAll();
      else render();
      const sel = points.find((p) => p.id === selectedId);
      if (sel && showPopup && openPopup) renderPopup(sel);
      else popupHost.classList.add("hidden");
    },
    focusPoint(ptId, targetZoom = 16) {
      const pt = points.find((p) => p.id === ptId);
      if (!pt) return;
      selectedId = ptId;
      centerLat = clampLat(pt.lat);
      centerLon = wrapLon(pt.lon);
      zoom = clampZoom(targetZoom, zoom);
      render();
      if (showPopup) renderPopup(pt);
    },
    setLayer,
    fitAll,
    setView(lat, lon, z) {
      centerLat = clampLat(lat);
      centerLon = wrapLon(lon);
      zoom = clampZoom(z, zoom);
      render();
    },
    render,
    destroy() {
      if (ro) {
        ro.disconnect();
        ro = null;
      }
      onPanUp();
      onSplitUp();
    },
  };
}
