// Crisp inline SVG icon library for OSINT (zero external requests).
// Every category, UI action, and all 29 tools have their own distinct glyph.

const SVG_NS = "http://www.w3.org/2000/svg";

export const ICON_PATHS = {
  // --- UI & Navigation ---
  overview: [
    ["rect", { x: 3, y: 3, width: 7, height: 7, rx: 1 }],
    ["rect", { x: 14, y: 3, width: 7, height: 7, rx: 1 }],
    ["rect", { x: 14, y: 14, width: 7, height: 7, rx: 1 }],
    ["rect", { x: 3, y: 14, width: 7, height: 7, rx: 1 }],
  ],
  downloads: [
    ["path", { d: "M12 3v12" }],
    ["path", { d: "M7 10l5 5 5-5" }],
    ["path", { d: "M5 20h14" }],
  ],
  history: [
    ["circle", { cx: 12, cy: 12, r: 9 }],
    ["path", { d: "M12 7v5l3 2" }],
  ],
  settings: [
    ["circle", { cx: 12, cy: 12, r: 3 }],
    ["path", { d: "M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.01a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.01a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" }],
  ],
  search: [
    ["circle", { cx: 11, cy: 11, r: 7 }],
    ["path", { d: "M21 21l-4.35-4.35" }],
  ],
  chevron: [["polyline", { points: "6 9 12 15 18 9" }]],
  external: [
    ["path", { d: "M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" }],
    ["path", { d: "M15 3h6v6M10 14L21 3" }],
  ],
  key: [
    ["circle", { cx: 7.5, cy: 15.5, r: 4.5 }],
    ["path", { d: "M10.7 12.3L21 2" }],
    ["path", { d: "M17 6l3 3" }],
    ["path", { d: "M14.5 8.5l2 2" }],
  ],
  eye: [
    ["path", { d: "M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7-10-7-10-7z" }],
    ["circle", { cx: 12, cy: 12, r: 3 }],
  ],
  "eye-off": [
    ["path", { d: "M17.94 17.94A10.94 10.94 0 0 1 12 19c-6.4 0-10-7-10-7a18.5 18.5 0 0 1 5.06-5.94" }],
    ["path", { d: "M9.9 4.24A10.94 10.94 0 0 1 12 4c6.4 0 10 7 10 7a18.5 18.5 0 0 1-2.16 3.19" }],
    ["path", { d: "M1 1l22 22" }],
  ],
  alert: [
    ["path", { d: "M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" }],
    ["line", { x1: 12, y1: 9, x2: 12, y2: 13 }],
    ["line", { x1: 12, y1: 17, x2: 12.01, y2: 17 }],
  ],
  x: [
    ["line", { x1: 18, y1: 6, x2: 6, y2: 18 }],
    ["line", { x1: 6, y1: 6, x2: 18, y2: 18 }],
  ],
  check: [["polyline", { points: "4 12.5 9.5 18 20 6.5" }]],
  cases: [
    ["path", { d: "M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z" }],
  ],
  graph: [
    ["circle", { cx: 6, cy: 6, r: 2.5 }],
    ["circle", { cx: 18, cy: 6, r: 2.5 }],
    ["circle", { cx: 12, cy: 18, r: 2.5 }],
    ["line", { x1: 8.3, y1: 6.8, x2: 15.7, y2: 6.8 }],
    ["line", { x1: 7.4, y1: 8.1, x2: 10.6, y2: 15.9 }],
    ["line", { x1: 16.6, y1: 8.1, x2: 13.4, y2: 15.9 }],
  ],
  workflow: [
    ["rect", { x: 2.5, y: 8.5, width: 6, height: 7, rx: 1.5 }],
    ["rect", { x: 15.5, y: 3, width: 6, height: 6, rx: 1.5 }],
    ["rect", { x: 15.5, y: 15, width: 6, height: 6, rx: 1.5 }],
    ["path", { d: "M8.5 12h3.5M12 12V6h3.5M12 12v6h3.5" }],
  ],
  monitor: [
    ["circle", { cx: 12, cy: 12, r: 9 }],
    ["polyline", { points: "12 7 12 12 15.5 14" }],
  ],
  bell: [
    ["path", { d: "M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9" }],
    ["path", { d: "M13.73 21a2 2 0 0 1-3.46 0" }],
  ],
  code: [
    ["polyline", { points: "8 6 2 12 8 18" }],
    ["polyline", { points: "16 6 22 12 16 18" }],
    ["line", { x1: 14, y1: 4, x2: 10, y2: 20 }],
  ],
  tag: [
    ["path", { d: "M20.59 13.41l-7.17 7.17a2 2 0 0 1-2.83 0L2 12V2h10l8.59 8.59a2 2 0 0 1 0 2.82z" }],
    ["circle", { cx: 7, cy: 7, r: 1.2, fill: "currentColor", stroke: "none" }],
  ],
  note: [
    ["path", { d: "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" }],
    ["polyline", { points: "14 2 14 8 20 8" }],
    ["line", { x1: 8, y1: 13, x2: 16, y2: 13 }],
    ["line", { x1: 8, y1: 17, x2: 13, y2: 17 }],
  ],
  pin: [
    ["path", { d: "M12 17v5" }],
    ["path", { d: "M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V17h14v-1.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V6h1a2 2 0 0 0 0-4H8a2 2 0 0 0 0 4h1v4.76z" }],
  ],
  plus: [
    ["line", { x1: 12, y1: 5, x2: 12, y2: 19 }],
    ["line", { x1: 5, y1: 12, x2: 19, y2: 12 }],
  ],
  trash: [
    ["polyline", { points: "3 6 5 6 21 6" }],
    ["path", { d: "M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6" }],
    ["path", { d: "M10 11v6M14 11v6M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2" }],
  ],
  play: [
    ["polygon", { points: "6 4 20 12 6 20 6 4" }],
  ],
  stop: [
    ["rect", { x: 5, y: 5, width: 14, height: 14, rx: 1.5 }],
  ],
  download: [
    ["path", { d: "M12 3v12" }],
    ["path", { d: "M7 10l5 5 5-5" }],
    ["path", { d: "M5 20h14" }],
  ],
  diff: [
    ["line", { x1: 12, y1: 5, x2: 12, y2: 13 }],
    ["line", { x1: 8, y1: 9, x2: 16, y2: 9 }],
    ["line", { x1: 8, y1: 18, x2: 16, y2: 18 }],
  ],
  phone: [
    ["path", { d: "M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6A19.79 19.79 0 0 1 2.12 4.18 2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72c.13.96.36 1.9.7 2.81a2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45c.91.34 1.85.57 2.81.7A2 2 0 0 1 22 16.92z" }],
  ],
  ip: [
    ["rect", { x: 2, y: 4, width: 20, height: 7, rx: 1.5 }],
    ["rect", { x: 2, y: 13, width: 20, height: 7, rx: 1.5 }],
    ["circle", { cx: 6, cy: 7.5, r: 0.9, fill: "currentColor", stroke: "none" }],
    ["circle", { cx: 6, cy: 16.5, r: 0.9, fill: "currentColor", stroke: "none" }],
  ],
  map: [
    ["polygon", { points: "1 6 1 22 8 18 16 22 23 18 23 2 16 6 8 2 1 6" }],
    ["line", { x1: 8, y1: 2, x2: 8, y2: 18 }],
    ["line", { x1: 16, y1: 6, x2: 16, y2: 22 }],
  ],
  sun: [
    ["circle", { cx: 12, cy: 12, r: 4 }],
    ["line", { x1: 12, y1: 2, x2: 12, y2: 4 }],
    ["line", { x1: 12, y1: 20, x2: 12, y2: 22 }],
    ["line", { x1: 4.93, y1: 4.93, x2: 6.34, y2: 6.34 }],
    ["line", { x1: 17.66, y1: 17.66, x2: 19.07, y2: 19.07 }],
    ["line", { x1: 2, y1: 12, x2: 4, y2: 12 }],
    ["line", { x1: 20, y1: 12, x2: 22, y2: 12 }],
    ["line", { x1: 4.93, y1: 19.07, x2: 6.34, y2: 17.66 }],
    ["line", { x1: 17.66, y1: 6.34, x2: 19.07, y2: 4.93 }],
  ],
  ocr: [
    ["path", { d: "M4 7V4h3M20 7V4h-3M4 17v3h3M20 17v3h-3" }],
    ["line", { x1: 8, y1: 10, x2: 16, y2: 10 }],
    ["line", { x1: 8, y1: 14, x2: 14, y2: 14 }],
  ],
  telegram: [
    ["polygon", { points: "22 2 11 13 2 9 22 2" }],
    ["polyline", { points: "22 2 15 22 11 13" }],
  ],
  shield: [
    ["path", { d: "M12 2l8 3.6v5.8c0 5.1-3.4 9.2-8 10.6-4.6-1.4-8-5.5-8-10.6V5.6L12 2z" }],
    ["polyline", { points: "9 12 11.2 14.2 15.5 9.8" }],
  ],
  lock: [
    ["rect", { x: 4, y: 11, width: 16, height: 10, rx: 2 }],
    ["path", { d: "M8 11V7a4 4 0 0 1 8 0v4" }],
  ],
  video: [
    ["rect", { x: 2, y: 5, width: 14, height: 14, rx: 2 }],
    ["polygon", { points: "16 10 22 7 22 17 16 14 16 10" }],
  ],

  // --- Categories ---
  username: [
    ["circle", { cx: 12, cy: 8, r: 4 }],
    ["path", { d: "M4 20c0-4 3.6-7 8-7s8 3 8 7" }],
  ],
  email_phone: [
    ["rect", { x: 3, y: 5, width: 18, height: 14, rx: 2 }],
    ["path", { d: "M3 7l9 6 9-6" }],
  ],
  domain_web: [
    ["circle", { cx: 12, cy: 12, r: 9 }],
    ["path", { d: "M3 12h18" }],
    ["path", { d: "M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18" }],
  ],
  network_ssl: [
    ["path", { d: "M12 3l8 3v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6l8-3z" }],
  ],
  metadata: [
    ["path", { d: "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" }],
    ["path", { d: "M14 2v6h6" }],
  ],
  automation: [
    ["polygon", { points: "12 2 2 7 12 12 22 7 12 2" }],
    ["polyline", { points: "2 17 12 22 22 17" }],
    ["polyline", { points: "2 12 12 17 22 12" }],
  ],
  byok: [
    ["circle", { cx: 7.5, cy: 15.5, r: 4.5 }],
    ["path", { d: "M10.7 12.3L21 2" }],
    ["path", { d: "M17 6l3 3" }],
  ],

  // --- Per-Tool Distinct Icons (29 tools) ---
  "tool-sherlock": [
    ["circle", { cx: 10.5, cy: 10.5, r: 6.5 }],
    ["path", { d: "M15.5 15.5L21 21" }],
    ["circle", { cx: 10.5, cy: 8.8, r: 1.8 }],
    ["path", { d: "M7.5 13.8c.7-1.6 5.3-1.6 6 0" }],
  ],
  "tool-maigret": [
    ["rect", { x: 4, y: 3, width: 16, height: 18, rx: 2 }],
    ["circle", { cx: 12, cy: 9.5, r: 2.5 }],
    ["path", { d: "M8 16.5c.8-2 7.2-2 8 0" }],
    ["line", { x1: 8, y1: 19, x2: 16, y2: 19 }],
  ],
  "tool-enola": [
    ["polygon", { points: "13 2 4 14 11 14 10 22 20 10 13 10 13 2" }],
  ],
  "tool-socialscan": [
    ["circle", { cx: 9, cy: 8, r: 3.5 }],
    ["path", { d: "M3 19c0-3.2 2.8-5.5 6-5.5" }],
    ["polyline", { points: "15 15 17.5 17.5 22 12.5" }],
  ],
  "tool-instaloader": [
    ["rect", { x: 3, y: 3, width: 18, height: 18, rx: 5 }],
    ["circle", { cx: 12, cy: 12, r: 4 }],
    ["circle", { cx: 17.5, cy: 6.5, r: 1, fill: "currentColor", stroke: "none" }],
  ],
  "tool-holehe": [
    ["rect", { x: 2.5, y: 5, width: 19, height: 14, rx: 2 }],
    ["path", { d: "M2.5 7l9.5 6 9.5-6" }],
    ["circle", { cx: 18.5, cy: 16.5, r: 2.5, fill: "currentColor", stroke: "none" }],
  ],
  "tool-h8mail": [
    ["path", { d: "M4 6h16a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2z" }],
    ["path", { d: "M2 8l10 6 10-6" }],
    ["line", { x1: 12, y1: 11, x2: 12, y2: 14.5 }],
  ],
  "tool-phoneinfoga": [
    ["path", { d: "M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6A19.79 19.79 0 0 1 2.12 4.18 2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72c.13.96.36 1.9.7 2.81a2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45c.91.34 1.85.57 2.81.7A2 2 0 0 1 22 16.92z" }],
  ],
  "tool-subfinder": [
    ["rect", { x: 9, y: 3, width: 6, height: 4, rx: 1 }],
    ["rect", { x: 2.5, y: 16, width: 5.5, height: 4, rx: 1 }],
    ["rect", { x: 9.25, y: 16, width: 5.5, height: 4, rx: 1 }],
    ["rect", { x: 16, y: 16, width: 5.5, height: 4, rx: 1 }],
    ["path", { d: "M12 7v4.5M5.25 16v-4.5h13.5V16M12 11.5V16" }],
  ],
  "tool-assetfinder": [
    ["circle", { cx: 12, cy: 12, r: 9 }],
    ["polygon", { points: "16.24 7.76 14.12 14.12 7.76 16.24 9.88 9.88 16.24 7.76" }],
  ],
  "tool-dnsx": [
    ["rect", { x: 3, y: 4, width: 18, height: 6, rx: 1.5 }],
    ["rect", { x: 3, y: 14, width: 18, height: 6, rx: 1.5 }],
    ["circle", { cx: 7, cy: 7, r: 0.9, fill: "currentColor", stroke: "none" }],
    ["circle", { cx: 7, cy: 17, r: 0.9, fill: "currentColor", stroke: "none" }],
    ["line", { x1: 11, y1: 7, x2: 17, y2: 7 }],
    ["line", { x1: 11, y1: 17, x2: 17, y2: 17 }],
  ],
  "tool-httpx": [
    ["circle", { cx: 12, cy: 12, r: 9 }],
    ["polyline", { points: "4 13 8 13 10.2 8.5 13.5 15.5 15.8 13 20 13" }],
  ],
  "tool-katana": [
    ["path", { d: "M20 4L4 20" }],
    ["path", { d: "M14.5 4H20v5.5" }],
    ["path", { d: "M8 14l2 2" }],
    ["path", { d: "M4 17l3 3" }],
  ],
  "tool-gau": [
    ["path", { d: "M3 12a9 9 0 1 0 3-6.7L3 8" }],
    ["polyline", { points: "3 3 3 8 8 8" }],
    ["path", { d: "M12 7v5l3.5 2" }],
  ],
  "tool-photon": [
    ["circle", { cx: 12, cy: 12, r: 4 }],
    ["path", { d: "M12 2v3M12 19v3M4.93 4.93l2.12 2.12M16.95 16.95l2.12 2.12M2 12h3M19 12h3M4.93 19.07l2.12-2.12M16.95 7.05l2.12-2.12" }],
  ],
  "tool-theharvester": [
    ["path", { d: "M12 22V4" }],
    ["path", { d: "M12 8c-3 0-5-2-5-4.5 3 0 5 2 5 4.5z" }],
    ["path", { d: "M12 11c3 0 5-2 5-4.5-3 0-5 2-5 4.5z" }],
    ["path", { d: "M12 15c-3.5 0-6-2-6-5 3.5 0 6 2 6 5z" }],
    ["path", { d: "M12 18c3.5 0 6-2 6-5-3.5 0-6 2-6 5z" }],
  ],
  "tool-rdap-inspector": [
    ["path", { d: "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" }],
    ["polyline", { points: "14 2 14 8 20 8" }],
    ["circle", { cx: 11.5, cy: 14, r: 2.5 }],
    ["path", { d: "M13.3 15.8L15.5 18" }],
  ],
  "tool-tlsx": [
    ["rect", { x: 4, y: 11, width: 16, height: 10, rx: 2 }],
    ["path", { d: "M8 11V7a4 4 0 0 1 8 0v4" }],
    ["circle", { cx: 12, cy: 16, r: 1.2, fill: "currentColor", stroke: "none" }],
  ],
  "tool-cdncheck": [
    ["path", { d: "M17.5 19H7a5 5 0 1 1 .9-9.92A6.5 6.5 0 0 1 20.4 11 4 4 0 0 1 17.5 19z" }],
    ["polyline", { points: "9.5 14 11.5 16 15.5 12" }],
  ],
  "tool-amass": [
    ["circle", { cx: 12, cy: 12, r: 9 }],
    ["circle", { cx: 12, cy: 12, r: 5 }],
    ["circle", { cx: 12, cy: 12, r: 1.5, fill: "currentColor", stroke: "none" }],
    ["path", { d: "M12 12l5.5-5.5" }],
  ],
  "tool-image-locator": [
    ["path", { d: "M21 10c0 6-9 12-9 12S3 16 3 10a9 9 0 1 1 18 0z" }],
    ["circle", { cx: 12, cy: 10, r: 3 }],
  ],
  "tool-geoclip": [
    ["rect", { x: 6, y: 6, width: 12, height: 12, rx: 2 }],
    ["path", { d: "M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4" }],
    ["circle", { cx: 12, cy: 12, r: 2 }],
  ],
  "tool-exiftool": [
    ["path", { d: "M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z" }],
    ["circle", { cx: 12, cy: 13, r: 4 }],
  ],
  "tool-gitleaks": [
    ["path", { d: "M12 2l8 3.5v6c0 5-3.4 8.7-8 10.5-4.6-1.8-8-5.5-8-10.5v-6L12 2z" }],
    ["circle", { cx: 12, cy: 10.5, r: 2 }],
    ["path", { d: "M12 12.5v3.5" }],
  ],
  "tool-spiderfoot": [
    ["polygon", { points: "12 2 20.5 7 20.5 17 12 22 3.5 17 3.5 7 12 2" }],
    ["circle", { cx: 12, cy: 12, r: 2.5 }],
    ["path", { d: "M12 2v7.5M20.5 7l-6.3 3.7M20.5 17l-6.3-3.7M12 22v-7.5M3.5 17l6.3-3.7M3.5 7l6.3 3.7" }],
  ],
  "tool-uncover": [
    ["path", { d: "M2 12s3.8-6.5 10-6.5S22 12 22 12s-3.8 6.5-10 6.5S2 12 2 12z" }],
    ["circle", { cx: 12, cy: 12, r: 3 }],
    ["path", { d: "M19 5l2-2M5 5L3 3" }],
  ],
  "tool-chaos": [
    ["path", { d: "M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9L12 3z" }],
    ["path", { d: "M19 17l.9 2.1L22 20l-2.1.9L19 23l-.9-2.1L16 20l2.1-.9L19 17z" }],
  ],
  "tool-mosint": [
    ["rect", { x: 2.5, y: 4.5, width: 13, height: 9.5, rx: 1.5 }],
    ["path", { d: "M2.5 6.5L9 10.5l6.5-4" }],
    ["circle", { cx: 19, cy: 17.5, r: 2.5 }],
    ["path", { d: "M15.5 14l1.7 1.7" }],
  ],
  "tool-shodan": [
    ["circle", { cx: 12, cy: 12, r: 9 }],
    ["ellipse", { cx: 12, cy: 12, rx: 4, ry: 9 }],
    ["line", { x1: 3, y1: 12, x2: 21, y2: 12 }],
    ["circle", { cx: 18, cy: 6.5, r: 1.8, fill: "currentColor", stroke: "none" }],
  ],
  "tool-greynoise": [
    ["path", { d: "M3 12h2l2-6 3 12 2.5-9 2 6 2-3h4.5" }],
  ],
  "tool-ignorant": [
    ["path", { d: "M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6A19.79 19.79 0 0 1 2.12 4.18 2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72" }],
    ["circle", { cx: 18, cy: 6, r: 3 }],
  ],
  "tool-asnmap": [
    ["circle", { cx: 5, cy: 12, r: 2.5 }],
    ["circle", { cx: 19, cy: 6, r: 2.5 }],
    ["circle", { cx: 19, cy: 18, r: 2.5 }],
    ["line", { x1: 7.3, y1: 11, x2: 16.7, y2: 7 }],
    ["line", { x1: 7.3, y1: 13, x2: 16.7, y2: 17 }],
  ],
  "tool-yt-dlp": [
    ["rect", { x: 2, y: 4, width: 20, height: 16, rx: 3 }],
    ["polygon", { points: "10 8.5 16 12 10 15.5 10 8.5" }],
  ],
  "tool-ffmpeg": [
    ["rect", { x: 3, y: 4, width: 18, height: 16, rx: 2 }],
    ["line", { x1: 7, y1: 4, x2: 7, y2: 20 }],
    ["line", { x1: 17, y1: 4, x2: 17, y2: 20 }],
    ["line", { x1: 3, y1: 9, x2: 21, y2: 9 }],
    ["line", { x1: 3, y1: 15, x2: 21, y2: 15 }],
  ],
  "tool-faster-whisper": [
    ["rect", { x: 9, y: 3, width: 6, height: 11, rx: 3 }],
    ["path", { d: "M5 11a7 7 0 0 0 14 0" }],
    ["line", { x1: 12, y1: 18, x2: 12, y2: 21 }],
    ["line", { x1: 8, y1: 21, x2: 16, y2: 21 }],
  ],
  "tool-imagehash": [
    ["rect", { x: 3, y: 3, width: 8, height: 8, rx: 1.5 }],
    ["rect", { x: 13, y: 3, width: 8, height: 8, rx: 1.5 }],
    ["rect", { x: 3, y: 13, width: 8, height: 8, rx: 1.5 }],
    ["rect", { x: 13, y: 13, width: 8, height: 8, rx: 1.5 }],
  ],
};

export function icon(name, size = 14, extraClass = "") {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", String(size));
  svg.setAttribute("height", String(size));
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.85");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  if (extraClass) svg.setAttribute("class", extraClass);
  const paths = ICON_PATHS[name] || ICON_PATHS.search;
  for (const [tag, attrs] of paths) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
    svg.appendChild(el);
  }
  return svg;
}

export function toolIcon(toolId, category = "domain_web", size = 14) {
  const key = `tool-${toolId}`;
  return icon(ICON_PATHS[key] ? key : category, size);
}
