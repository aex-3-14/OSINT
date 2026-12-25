// Converts raw OSINT CLI output into clean, filtered, human-readable results for Basic mode.

const ANSI_RE = /\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))/g;
const URL_RE = /https?:\/\/[^\s'"<>)\]\}]+/gi;
const EMAIL_RE = /[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}/g;
const HOST_RE = /^(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/;
const ART_RE = /[█▓▒░═║╔╗╚╝┌┐└┘│─▀▄]{3,}|^[_=\-~*+#]{6,}$/;
const MAX_LINE_SCAN_LEN = 4096;
const MAX_BASIC_ITEMS = 5000;

const IGNORED_PROFILE_FRAGMENTS = [
  "github.com/sherlock-project",
  "github.com/soxoj",
  "github.com/theyahya",
  "github.com/megadose",
  "github.com/iojw",
  "github.com/khast3x",
  "github.com/instaloader",
  "github.com/projectdiscovery",
  "github.com/laramies",
  "docs.projectdiscovery.io",
  "pypi.org/project/",
];

const NICE_LABELS = {
  ldhname: "Domain",
  handle: "Handle",
  name: "Name",
  type: "Type",
  country: "Country",
  startaddress: "Start IP",
  endaddress: "End IP",
  ipversion: "IP Version",
  status: "Status",
  nameserver: "Nameserver",
  entity: "Entity",
  protocol: "TLS Protocol",
  cipher: "Cipher",
  subject: "Subject",
  issuer: "Issuer",
  notbefore: "Valid From",
  notafter: "Expires",
  file: "File",
  sha256: "SHA-256",
  "exif:make": "Camera Make",
  "exif:model": "Camera Model",
  "exif:datetimeoriginal": "Date Taken",
  "exif:createdate": "Created",
  "exif:software": "Software",
  "file:imagewidth": "Width (px)",
  "file:imageheight": "Height (px)",
  "file:mimetype": "File Type",
  "event[registration]": "Registered",
  "event[expiration]": "Expires",
  "event[last changed]": "Last Updated",
  "event[last update of rdap database]": "RDAP Updated",
};

const WHOIS_NOISE_RE = /^(terms of use|notice:|for more information|url of the icann|>>>|last update of whois|by the following terms|access to .* whois)/i;

function cleanUrl(raw) {
  let s = String(raw || "");
  let end = s.length;
  while (end > 0 && ".,;:!?)'\"".includes(s[end - 1])) end -= 1;
  return end === s.length ? s : s.slice(0, end);
}

function safeHttpHref(raw) {
  const s = cleanUrl(String(raw || "").trim());
  if (!/^https?:\/\//i.test(s)) return "";
  try {
    const u = new URL(s);
    return (u.protocol === "http:" || u.protocol === "https:") && u.hostname ? s : "";
  } catch {
    return "";
  }
}

function normalizeInputLines(rawLines) {
  const out = [];
  for (const raw of Array.isArray(rawLines) ? rawLines : []) {
    const stripped = String(raw ?? "").replace(ANSI_RE, "");
    const parts = stripped.split(/\r?\n/);
    for (const part of parts) {
      // Handle carriage-return progress bar overwrites without dropping lines ending in bare "\r".
      const crSegs = part.split("\r").filter((seg) => seg.trim() !== "");
      const finalSeg = crSegs.length ? crSegs[crSegs.length - 1] : "";
      out.push(finalSeg.length > MAX_LINE_SCAN_LEN ? finalSeg.slice(0, MAX_LINE_SCAN_LEN) : finalSeg);
    }
  }
  return out;
}

function hostFromUrl(url) {
  try {
    return new URL(url).hostname.replace(/^www\./i, "").toLowerCase();
  } catch {
    return "";
  }
}

function isIgnoredUrl(url) {
  const low = url.toLowerCase();
  return IGNORED_PROFILE_FRAGMENTS.some((frag) => low.includes(frag));
}

function prettyLabel(rawKey) {
  const key = String(rawKey || "").trim();
  const low = key.toLowerCase();
  if (NICE_LABELS[low]) return NICE_LABELS[low];
  if (low.startsWith("event[") && low.endsWith("]")) {
    return key.slice(6, -1).replace(/\b\w/g, (c) => c.toUpperCase());
  }
  return key.replace(/^(EXIF|File|Composite|XMP|IPTC):/i, "").replace(/[_-]+/g, " ").replace(/\s+/g, " ").trim();
}

function isNoiseLine(raw) {
  const s = raw.trim();
  if (!s) return true;
  if (s.startsWith("$ ")) return true;
  if (s === "Done." || s.startsWith("Target:") && s.includes("| Mode:")) return true;
  if (ART_RE.test(s)) return true;
  if (/^\[(debug|info|inf|\*|~)\]/i.test(s)) return true;
  if (/^(?:checking|loading model|downloading|initializing|scanning|searching|fetching|enumerating|querying|starting)(?:\s|:|$)/i.test(s)) return true;
  if (/^(?:metadata reader:|stop requested)/i.test(s)) return true;
  if (/^\d+%\|/.test(s) || /\bit\/s\]/.test(s)) return true;
  if (s.startsWith("[-]") || s.startsWith("[x]")) return true;
  if (/^(not found|no results found|email used|0 results)/i.test(s)) return true;
  return false;
}

function stripErrorPrefix(s) {
  return s.replace(/^\[(error|warn|warning|err|wrn)\]\s*/i, "").replace(/^error:\s*/i, "").trim();
}

function statusToneForHttp(code) {
  const n = Number(code);
  if (n >= 200 && n < 300) return "ok";
  if (n >= 300 && n < 400) return "warn";
  if (n >= 400) return "err";
  return "neutral";
}

function buildSummary(toolId, count, run, rawCount = 0) {
  if (run?.status === "running" && count === 0) return "Scanning — waiting for matching findings…";
  if (rawCount === 0 && count === 0) return "Results";
  if (count === 0) {
    if (toolId === "image-locator") return "No GPS location embedded in this image.";
    if (run?.status === "failed") return "Run finished with errors and no parsed results.";
    return "No key findings extracted from output.";
  }
  const nounMap = {
    sherlock: "profile",
    maigret: "profile",
    enola: "profile",
    socialscan: "account hit",
    instaloader: "Instagram item",
    holehe: "registered service",
    h8mail: "breach / hit",
    mosint: "email finding",
    subfinder: "subdomain",
    assetfinder: "subdomain",
    amass: "subdomain",
    chaos: "subdomain",
    gau: "URL",
    katana: "URL",
    photon: "URL",
    "image-locator": "detail",
    geoclip: "predicted location",
    gitleaks: "potential secret",
    ignorant: "registered service",
    asnmap: "ASN / CIDR",
    "faster-whisper": "transcript segment",
    imagehash: "perceptual hash",
  };
  const noun = nounMap[toolId] || "finding";
  return `${count} ${noun}${count === 1 ? "" : "s"} found`;
}

function scoreBasicItem(item) {
  if (typeof item.confidence === "number") return Math.max(0, Math.min(1, item.confidence));
  const badge = String(item.badge || "");
  if (/exact gps/i.test(badge)) return 1.0;
  const pctMatch = badge.match(/(\d+(?:\.\d+)?)\s*%/);
  if (pctMatch) return Math.max(0, Math.min(1, parseFloat(pctMatch[1]) / 100));
  const httpMatch = badge.match(/HTTP\s*(\d{3})/i);
  if (httpMatch) {
    const code = Number(httpMatch[1]);
    if (code >= 200 && code < 300) return 0.78;
    if (code >= 300 && code < 400) return 0.65;
    return 0.42;
  }
  if (/registered/i.test(badge)) return 0.76;
  if (item.kind === "location") return 0.60;
  if (item.kind === "link") return 0.62;
  if (item.kind === "service") return 0.72;
  if (item.kind === "host") return 0.58;
  if (item.kind === "finding") return 0.56;
  return 0.50;
}

function finalizeBasicResult(items, notices, hiddenCount, rawCount, summary, tool) {
  const repoUrl = tool?.repo_url || "";
  const isAiTool = tool?.id === "geoclip";
  const enriched = items.map((it) => {
    const sortScore = scoreBasicItem(it);
    const hasAiPct = isAiTool && it.kind === "location" && typeof it.badge === "string" && /\d+(?:\.\d+)?\s*%/.test(it.badge);
    const out = {
      ...it,
      sortScore,
      is_ai_probability: hasAiPct,
      sourceUrl: repoUrl,
    };
    if (hasAiPct) {
      out.confidence = sortScore;
      out.probability_pct = Math.round(sortScore * 100);
    }
    return out;
  });
  // Sort highest internal score first inside each group (without displaying fake percentages on non-AI tools).
  const groupMax = new Map();
  for (const it of enriched) {
    const g = it.group || "Findings";
    const prev = groupMax.get(g) ?? -1;
    if (it.sortScore > prev) groupMax.set(g, it.sortScore);
  }
  enriched.sort((a, b) => {
    if (a.group === b.group) {
      if (b.sortScore !== a.sortScore) return b.sortScore - a.sortScore;
      return String(a.value || "").localeCompare(String(b.value || ""));
    }
    if (a.kind === "kv" && b.kind !== "kv") return 1;
    if (b.kind === "kv" && a.kind !== "kv") return -1;
    return (groupMax.get(b.group) ?? 0) - (groupMax.get(a.group) ?? 0);
  });
  return { items: enriched, notices, hiddenCount, rawCount, summary, toolRepoUrl: repoUrl };
}

export function parseBasicOutput(tool, rawLines = [], run = null) {
  const lines = normalizeInputLines(rawLines);
  const toolId = tool?.id || "";
  const items = [];
  const notices = [];
  const seen = new Set();
  const seenNotices = new Set();
  let hiddenCount = 0;
  let section = "";

  const addItem = (item) => {
    const key = `${item.kind}|${item.group || ""}|${item.label || ""}|${item.value || ""}|${item.url || ""}`.toLowerCase();
    if (seen.has(key) || items.length >= MAX_BASIC_ITEMS) {
      hiddenCount += 1;
      return false;
    }
    seen.add(key);
    items.push(item);
    return true;
  };

  const addNotice = (msg) => {
    const clean = stripErrorPrefix(msg);
    if (!clean) return;
    const key = clean.toLowerCase();
    if (seenNotices.has(key)) {
      hiddenCount += 1;
      return;
    }
    seenNotices.add(key);
    if (notices.length < 8) notices.push(clean);
    else hiddenCount += 1;
  };

  // Stateful parser for image-locator & geoclip (multi-line blocks).
  if (toolId === "image-locator" || toolId === "geoclip") {
    let curLoc = null;
    for (const raw of lines) {
      const s = String(raw || "").trim();
      if (!s) {
        hiddenCount += 1;
        continue;
      }
      if (s.startsWith("===")) {
        section = s.includes("Reverse Image") ? "Manual Image Search" : "";
        hiddenCount += 1;
        continue;
      }
      if (/^\[(error|warn)\]/i.test(s)) {
        addNotice(s);
        continue;
      }
      if (s.startsWith("Tip:") || s.startsWith("$ ") || s === "Done." || s.startsWith("metadata reader:") || s.startsWith("Loading model")) {
        hiddenCount += 1;
        continue;
      }

      // GeoCLIP prediction line
      const geoAi = s.match(/^\[\+\]\s*#(\d+):\s*(-?\d+(?:\.\d+)?),\s*(-?\d+(?:\.\d+)?)\s*\(confidence:\s*([\d.]+%)\)/i);
      if (geoAi) {
        const lat = Number(geoAi[2]);
        const lon = Number(geoAi[3]);
        if (!Number.isFinite(lat) || !Number.isFinite(lon) || Math.abs(lat) > 90 || Math.abs(lon) > 180) {
          hiddenCount += 1;
          continue;
        }
        curLoc = {
          kind: "location",
          group: "Predicted Locations",
          label: `Match #${geoAi[1]}`,
          value: `${geoAi[2]}, ${geoAi[3]}`,
          meta: "",
          badge: `${geoAi[4]} match`,
          badgeTone: parseFloat(geoAi[4]) >= 50 ? "ok" : parseFloat(geoAi[4]) >= 20 ? "info" : "neutral",
          links: {
            openstreetmap: `https://www.openstreetmap.org/?mlat=${geoAi[2]}&mlon=${geoAi[3]}#map=14/${geoAi[2]}/${geoAi[3]}`,
            google_maps: `https://www.google.com/maps?q=${geoAi[2]},${geoAi[3]}`,
            bing_maps: `https://www.bing.com/maps?cp=${geoAi[2]}~${geoAi[3]}&lvl=14`,
          },
        };
        addItem(curLoc);
        continue;
      }

      // EXIF GPS line
      const exifGps = s.match(/^\[\+\]\s*GPS found:\s*(-?\d+(?:\.\d+)?),\s*(-?\d+(?:\.\d+)?)(.*)$/i);
      if (exifGps) {
        const lat = Number(exifGps[1]);
        const lon = Number(exifGps[2]);
        if (!Number.isFinite(lat) || !Number.isFinite(lon) || Math.abs(lat) > 90 || Math.abs(lon) > 180) {
          hiddenCount += 1;
          continue;
        }
        curLoc = {
          kind: "location",
          group: "Detected Location",
          label: "EXIF GPS",
          value: `${exifGps[1]}, ${exifGps[2]}`,
          meta: exifGps[3].replace(/[()]/g, "").trim(),
          badge: "Exact GPS",
          badgeTone: "ok",
          links: {
            openstreetmap: `https://www.openstreetmap.org/?mlat=${exifGps[1]}&mlon=${exifGps[2]}#map=16/${exifGps[1]}/${exifGps[2]}`,
            google_maps: `https://www.google.com/maps?q=${exifGps[1]},${exifGps[2]}`,
            bing_maps: `https://www.bing.com/maps?cp=${exifGps[1]}~${exifGps[2]}&lvl=16`,
          },
        };
        addItem(curLoc);
        continue;
      }

      if (curLoc && s.startsWith("[+] Address:")) {
        curLoc.meta = curLoc.meta ? `${s.slice(12).trim()} · ${curLoc.meta}` : s.slice(12).trim();
        continue;
      }
      if (curLoc && s.startsWith("Address:")) {
        curLoc.meta = s.slice(8).trim();
        continue;
      }
      if (curLoc && s.startsWith("OpenStreetMap:")) {
        const href = safeHttpHref(s.slice(14));
        if (href) curLoc.links.openstreetmap = href;
        continue;
      }
      if (curLoc && s.startsWith("Google Maps:")) {
        const href = safeHttpHref(s.slice(12));
        if (href) curLoc.links.google_maps = href;
        continue;
      }
      if (curLoc && s.startsWith("Bing Maps:")) {
        const href = safeHttpHref(s.slice(10));
        if (href) curLoc.links.bing_maps = href;
        continue;
      }
      if (curLoc && s.startsWith("Map:")) {
        const href = safeHttpHref(s.slice(4));
        if (href) curLoc.links.openstreetmap = href;
        continue;
      }

      // Manual reverse search portal links
      if (section === "Manual Image Search") {
        const m = s.match(/^([^:]+):\s*(https?:\/\/\S+)/i);
        if (m) {
          addItem({
            kind: "link",
            group: "Manual Reverse Image Search",
            label: m[1].trim(),
            value: m[2].trim(),
            url: m[2].trim(),
            meta: "Open in browser — image is NOT auto-uploaded",
          });
          continue;
        }
      }

      // Key: value EXIF metadata
      const kv = s.match(/^([A-Za-z0-9_:\s.-]{2,36}):\s+(.+)$/);
      if (kv && !kv[2].startsWith("http")) {
        const rawVal = kv[2].trim();
        const val = kv[1].toLowerCase() === "sha256" && rawVal.length > 20 ? `${rawVal.slice(0, 16)}…${rawVal.slice(-8)}` : rawVal;
        addItem({
          kind: "kv",
          group: "Image Details",
          label: prettyLabel(kv[1]),
          value: val,
        });
        continue;
      }

      hiddenCount += 1;
    }

    const locCount = items.filter((i) => i.kind === "location").length;
    const summary = locCount
      ? `${locCount} location${locCount === 1 ? "" : "s"} identified`
      : buildSummary(toolId, items.length, run, lines.length);
    return finalizeBasicResult(items, notices, hiddenCount, lines.length, summary, tool);
  }

  // Standard line-by-line filtered parser for all other tools.
  for (const raw of lines) {
    const s = String(raw || "").trim();
    if (!s) {
      hiddenCount += 1;
      continue;
    }

    if (s.startsWith("===") && s.endsWith("===")) {
      const title = s.replace(/=+/g, "").trim();
      if (/RDAP/i.test(title)) section = "Registration (RDAP)";
      else if (/DNS/i.test(title)) section = "DNS Records";
      else if (/TLS/i.test(title)) section = "TLS Certificate";
      else if (/WHOIS/i.test(title)) section = "WHOIS";
      else section = title;
      hiddenCount += 1;
      continue;
    }

    if (/^\[(error|err|warn|warning|wrn)\]/i.test(s) || /^error:/i.test(s)) {
      addNotice(s);
      continue;
    }

    if (isNoiseLine(s)) {
      hiddenCount += 1;
      continue;
    }

    // Username profile finders
    if (toolId === "sherlock" || toolId === "maigret" || toolId === "enola" || toolId === "socialscan") {
      if (toolId === "socialscan") {
        const um = s.match(/^([A-Za-z0-9._-]+)\s*:\s*Unavailable\b(.*)$/i);
        if (um) {
          addItem({
            kind: "service",
            group: "Registered Accounts",
            label: um[1],
            value: um[2]?.trim() || "Account exists on this platform",
            badge: "Registered",
            badgeTone: "ok",
          });
          continue;
        }
        if (/:\s*Available\b/i.test(s)) {
          hiddenCount += 1;
          continue;
        }
      }
      const urls = (s.match(URL_RE) || []).map(cleanUrl).filter((u) => !isIgnoredUrl(u));
      if (urls.length && !/not found/i.test(s)) {
        for (const u of urls) {
          addItem({
            kind: "link",
            group: "Matching Profiles",
            label: hostFromUrl(u) || "Profile",
            value: u,
            url: u,
          });
        }
        continue;
      }
      hiddenCount += 1;
      continue;
    }

    // Holehe (email registration check)
    if (toolId === "holehe") {
      if (s.startsWith("[+]")) {
        const svc = s.slice(3).trim().split(/\s+/)[0];
        if (svc && svc.includes(".") && !/email/i.test(svc)) {
          addItem({
            kind: "service",
            group: "Registered Services",
            label: svc.toLowerCase(),
            value: `Email appears registered on ${svc}`,
            badge: "Registered",
            badgeTone: "ok",
          });
          continue;
        }
      }
      hiddenCount += 1;
      continue;
    }

    // h8mail / mosint
    if (toolId === "h8mail" || toolId === "mosint") {
      if (/found|breach|leak|registered|\[\+\]/i.test(s)) {
        const url = (s.match(URL_RE) || [])[0];
        addItem({
          kind: url ? "link" : "finding",
          group: toolId === "h8mail" ? "Breach / Exposure Hits" : "Email Intelligence",
          label: toolId === "h8mail" ? "Hit" : "Finding",
          value: s.replace(/^\[\+\]\s*/, ""),
          url: url ? cleanUrl(url) : undefined,
        });
        continue;
      }
      hiddenCount += 1;
      continue;
    }

    // Subdomain tools
    if (toolId === "subfinder" || toolId === "assetfinder" || toolId === "amass" || toolId === "chaos") {
      const cleanedHost = s.replace(/^\[[^\]]+\]\s*/, "").split(/\s+/)[0].replace(/^\*\./, "").replace(/\.$/, "").toLowerCase();
      if (HOST_RE.test(cleanedHost)) {
        addItem({
          kind: "host",
          group: "Subdomains",
          label: "Host",
          value: cleanedHost,
          url: `https://${cleanedHost}`,
        });
        continue;
      }
      hiddenCount += 1;
      continue;
    }

    // URL crawlers
    if (toolId === "gau" || toolId === "katana" || toolId === "photon") {
      const urls = (s.match(URL_RE) || []).map(cleanUrl).filter((u) => !isIgnoredUrl(u));
      if (urls.length) {
        for (const u of urls) {
          addItem({
            kind: "link",
            group: "Discovered URLs",
            label: hostFromUrl(u) || "URL",
            value: u,
            url: u,
          });
        }
        continue;
      }
      hiddenCount += 1;
      continue;
    }

    // theHarvester
    if (toolId === "theharvester") {
      const emails = s.match(EMAIL_RE) || [];
      if (emails.length) {
        for (const em of emails) {
          addItem({ kind: "finding", group: "Emails", label: "Email", value: em.toLowerCase() });
        }
        continue;
      }
      const noTag = s.replace(/^\[[^\]]+\]\s*/, "").trim();
      const hostPart = noTag.split(":")[0].trim().toLowerCase();
      if (HOST_RE.test(hostPart)) {
        const ipMatch = noTag.match(IPV4_RE);
        addItem({
          kind: "host",
          group: "Hosts",
          label: "Host",
          value: hostPart,
          meta: ipMatch ? ipMatch[0] : "",
          url: `https://${hostPart}`,
        });
        continue;
      }
      if (IPV4_RE.test(noTag) && noTag.length <= 45) {
        addItem({ kind: "finding", group: "IP Addresses", label: "IP", value: noTag.match(IPV4_RE)[0] });
        continue;
      }
      hiddenCount += 1;
      continue;
    }

    // httpx (live web probing)
    if (toolId === "httpx") {
      const urlMatch = s.match(URL_RE);
      if (urlMatch) {
        const url = cleanUrl(urlMatch[0]);
        const rest = s.slice(s.indexOf(urlMatch[0]) + urlMatch[0].length).trim();
        const tags = [...rest.matchAll(/\[([^\]]+)\]/g)].map((m) => m[1].trim()).filter(Boolean);
        const statusTag = tags.find((t) => /^\d{3}$/.test(t));
        const otherTags = tags.filter((t) => t !== statusTag);
        addItem({
          kind: "link",
          group: "Live Web Endpoints",
          label: hostFromUrl(url) || "Web",
          value: url,
          url,
          badge: statusTag ? `HTTP ${statusTag}` : undefined,
          badgeTone: statusTag ? statusToneForHttp(statusTag) : "neutral",
          meta: otherTags.join(" · "),
        });
        continue;
      }
      hiddenCount += 1;
      continue;
    }

    // RDAP / DNS / TLS / WHOIS inspector
    if (toolId === "rdap-inspector") {
      if (section === "DNS Records") {
        const dm = s.match(/^([A-Z]+)\s*->\s*(.+)$/);
        if (dm) {
          const ttlMatch = dm[2].match(/\(TTL\s+(\d+)\)/i);
          addItem({
            kind: "kv",
            group: "DNS Records",
            label: dm[1],
            value: dm[2].replace(/\s*\(TTL\s+\d+\)/i, "").trim(),
            meta: ttlMatch ? `TTL ${ttlMatch[1]}s` : "",
          });
          continue;
        }
        const ptr = s.match(/^PTR\s*\([^)]+\):\s*(.+)$/i);
        if (ptr) {
          addItem({ kind: "kv", group: "DNS Records", label: "PTR", value: ptr[1].trim() });
          continue;
        }
      }
      if (section === "WHOIS" && (s.startsWith("%") || WHOIS_NOISE_RE.test(s))) {
        hiddenCount += 1;
        continue;
      }
      const san = s.match(/^SAN\s*\((\d+)\):\s*(.+)$/);
      if (san) {
        addItem({ kind: "kv", group: section || "TLS Certificate", label: `Alt Names (${san[1]})`, value: san[2].trim() });
        continue;
      }
      const kv = s.match(/^([A-Za-z0-9\[\] _-]{2,36}):\s+(.+)$/);
      if (kv && !kv[1].startsWith("...")) {
        addItem({
          kind: "kv",
          group: section || "Summary",
          label: prettyLabel(kv[1]),
          value: kv[2].trim(),
        });
        continue;
      }
      hiddenCount += 1;
      continue;
    }

    // dnsx / tlsx / cdncheck
    if (toolId === "dnsx" || toolId === "tlsx" || toolId === "cdncheck") {
      const stripped = s.replace(/^\[[^\]]+\]\s*/, "").trim();
      const brackets = [...s.matchAll(/\[([^\]]+)\]/g)].map((m) => m[1].trim()).filter((t) => !/^(INF|WRN|ERR|DBG)$/i.test(t));
      if (stripped && !s.startsWith("http://docs")) {
        const primary = stripped.split(/\s+/)[0];
        const rest = stripped.slice(primary.length).replace(/\[[^\]]+\]/g, "").trim();
        const lowerTags = brackets.join(" ").toLowerCase();
        const tone = lowerTags.includes("cdn") || lowerTags.includes("waf") ? "info" : "neutral";
        addItem({
          kind: "finding",
          group: toolId === "dnsx" ? "DNS Records" : toolId === "tlsx" ? "TLS Certificates" : "CDN / WAF Detection",
          label: primary.length <= 42 ? primary : "Result",
          value: rest || brackets.join(" · ") || primary,
          badge: brackets[0] && brackets[0].length <= 18 ? brackets[0] : undefined,
          badgeTone: tone,
          meta: brackets.length > 1 ? brackets.slice(1).join(" · ") : "",
        });
        continue;
      }
      hiddenCount += 1;
      continue;
    }

    // ExifTool
    if (toolId === "exiftool") {
      const kv = s.match(/^([^:]{2,40}):\s+(.+)$/);
      if (kv) {
        const rawKey = kv[1].trim();
        if (/^(exiftool version|file permissions|directory|warning)/i.test(rawKey)) {
          hiddenCount += 1;
          continue;
        }
        const group = /gps/i.test(rawKey)
          ? "GPS"
          : /make|model|lens|iso|aperture|exposure|focal|flash|date/i.test(rawKey)
            ? "Camera & Capture"
            : /file|mime|image|width|height|size/i.test(rawKey)
              ? "File Info"
              : "Metadata";
        addItem({ kind: "kv", group, label: prettyLabel(rawKey), value: kv[2].trim() });
        continue;
      }
      hiddenCount += 1;
      continue;
    }

    // PhoneInfoga
    if (toolId === "phoneinfoga") {
      const kv = s.match(/^([A-Za-z0-9 /_-]{2,32}):\s+(.+)$/);
      if (kv) {
        addItem({ kind: "kv", group: "Phone Details", label: prettyLabel(kv[1]), value: kv[2].trim() });
        continue;
      }
      const urls = (s.match(URL_RE) || []).map(cleanUrl);
      if (urls.length) {
        addItem({ kind: "link", group: "Lookup Links", label: hostFromUrl(urls[0]) || "Link", value: urls[0], url: urls[0] });
        continue;
      }
      hiddenCount += 1;
      continue;
    }

    // Ignorant (phone registration check)
    if (toolId === "ignorant") {
      if (s.startsWith("[+]")) {
        const svc = s.slice(3).trim();
        if (svc && !/phone number/i.test(svc)) {
          addItem({ kind: "service", group: "Registered Services", label: svc, value: svc, badge: "Registered", badgeTone: "ok" });
          continue;
        }
      }
      hiddenCount += 1;
      continue;
    }

    // ASNmap
    if (toolId === "asnmap") {
      if (!s.startsWith("[") && (/\//.test(s) || /^AS\d+/i.test(s))) {
        addItem({ kind: "host", group: "ASN / CIDR Ranges", label: "Netblock", value: s, badge: s.includes("/") ? "CIDR" : "ASN", badgeTone: "info" });
        continue;
      }
      hiddenCount += 1;
      continue;
    }

    // Instaloader (Instagram public profile & posts)
    if (toolId === "instaloader") {
      const mProf = s.match(/^\[\+\]\s*Profile:\s*(https?:\/\/\S+)/i);
      if (mProf) {
        const u = cleanUrl(mProf[1]);
        addItem({ kind: "link", group: "Profile", label: "Instagram Profile", value: u, url: u, badge: "Public", badgeTone: "ok" });
        continue;
      }
      const mBio = s.match(/^\[\+\]\s*(Bio Link|Bio Email|Bio Mention)\s*\(([^)]+)\):\s*(.+)$/i);
      if (mBio) {
        const val = mBio[3].trim();
        const isUrl = /^https?:\/\//i.test(val);
        addItem({
          kind: isUrl ? "link" : "finding",
          group: "Bio Links & Emails",
          label: mBio[1],
          value: isUrl ? cleanUrl(val) : val,
          url: isUrl ? cleanUrl(val) : undefined,
          meta: mBio[2].trim(),
        });
        continue;
      }
      const mLoc = s.match(/^\[\+\]\s*Post Location\s*\(([^)]+)\):\s*(.+)$/i);
      if (mLoc) {
        const val = mLoc[2].trim();
        const cm = val.match(/\((-?\d+(?:\.\d+)?),\s*(-?\d+(?:\.\d+)?)\)/);
        const locItem = {
          kind: "location",
          group: "Post Locations",
          label: "Geotag",
          value: val.split("|")[0].trim(),
          meta: mLoc[1].trim(),
        };
        if (cm) {
          locItem.links = {
            openstreetmap: `https://www.openstreetmap.org/?mlat=${cm[1]}&mlon=${cm[2]}#map=15/${cm[1]}/${cm[2]}`,
            google_maps: `https://www.google.com/maps?q=${cm[1]},${cm[2]}`,
            bing_maps: `https://www.bing.com/maps?cp=${cm[1]}~${cm[2]}&lvl=15`,
          };
        }
        addItem(locItem);
        continue;
      }
      const mPost = s.match(/^\[\+\]\s*Post\s+([A-Za-z0-9_-]+):\s*(https?:\/\/\S+)\s*\|\s*(.+)$/i);
      if (mPost) {
        const u = cleanUrl(mPost[2]);
        addItem({ kind: "link", group: "Recent Posts", label: `Post ${mPost[1]}`, value: u, url: u, meta: mPost[3].trim().slice(0, 140) });
        continue;
      }
      const kv = s.match(/^(Username|User ID|Full Name|Biography|External URL|Category|Account|Stats):\s*(.+)$/i);
      if (kv) {
        const v = kv[2].trim();
        const isUrl = /^https?:\/\//i.test(v);
        addItem(
          isUrl
            ? { kind: "link", group: "Bio Links & Emails", label: kv[1], value: cleanUrl(v), url: cleanUrl(v) }
            : { kind: "kv", group: "Account Details", label: kv[1], value: v },
        );
        continue;
      }
      hiddenCount += 1;
      continue;
    }

    // faster-whisper timestamped lines
    if (toolId === "faster-whisper") {
      const tm = s.match(/^\[([0-9.]+s\s*->\s*[0-9.]+s)\]\s*(.+)$/);
      if (tm) {
        addItem({ kind: "finding", group: "Transcript", label: tm[1], value: tm[2] });
        continue;
      }
      hiddenCount += 1;
      continue;
    }

    // Gitleaks
    if (toolId === "gitleaks") {
      const kv = s.match(/^(RuleID|Description|File|Line|Commit|Author|Date|Email|Entropy|Secret|Match):\s+(.+)$/i);
      if (kv) {
        const label = kv[1];
        const val = kv[2].trim();
        addItem({
          kind: "kv",
          group: "Secret Findings",
          label,
          value: val,
          badge: /^RuleID$/i.test(label) ? "Finding" : undefined,
          badgeTone: /^RuleID$/i.test(label) ? "warn" : undefined,
        });
        continue;
      }
      hiddenCount += 1;
      continue;
    }

    // Generic fallback (uncover, shodan, greynoise, spiderfoot CLI, anything else)
    const urls = (s.match(URL_RE) || []).map(cleanUrl).filter((u) => !isIgnoredUrl(u));
    if (urls.length) {
      addItem({
        kind: "link",
        group: "Links",
        label: hostFromUrl(urls[0]) || "URL",
        value: urls[0],
        url: urls[0],
        meta: s.replace(urls[0], "").trim().slice(0, 80),
      });
      continue;
    }
    const emails = s.match(EMAIL_RE) || [];
    if (emails.length) {
      addItem({ kind: "finding", group: "Emails", label: "Email", value: emails[0], meta: s.replace(emails[0], "").trim().slice(0, 80) });
      continue;
    }
    const kv = s.match(/^([A-Za-z0-9 _.-]{2,32}):\s+(.+)$/);
    if (kv && !/^http/i.test(kv[1])) {
      const val = kv[2].trim();
      const tone = /malicious/i.test(val) ? "err" : /benign|clean|valid/i.test(val) ? "ok" : undefined;
      addItem({
        kind: "kv",
        group: "Details",
        label: prettyLabel(kv[1]),
        value: val,
        badge: tone ? val.slice(0, 18) : undefined,
        badgeTone: tone,
      });
      continue;
    }
    if (s.startsWith("[+]") || IPV4_RE.test(s) || HOST_RE.test(s)) {
      addItem({ kind: "finding", group: "Findings", label: "Hit", value: s.replace(/^\[\+\]\s*/, "") });
      continue;
    }

    hiddenCount += 1;
  }

  return finalizeBasicResult(items, notices, hiddenCount, lines.length, buildSummary(toolId, items.length, run, lines.length), tool);
}
