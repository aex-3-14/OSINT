import { icon } from "/icons.js";
import { h } from "/ui_helpers.js";

const LAWFUL_RULES = [
  {
    title: "Explicit Authorization",
    text: "Scan or query only domains, IP ranges, emails, phone numbers, or accounts that you own or have explicit written permission to assess.",
  },
  {
    title: "Public Data & Legal Compliance",
    text: "Comply with local laws, privacy regulations, and target Terms of Service. Collect only what is necessary for legitimate research, defense, or education.",
  },
  {
    title: "No Abuse or Unauthorized Access",
    text: "Do not use this tool for stalking, doxxing, harassment, credential abuse, service disruption, or bypassing access controls.",
  },
  {
    title: "Local Execution & Accountability",
    text: "All tools run locally on 127.0.0.1 using your network and BYOK API keys. You are solely responsible for the targets you enter and any generated reports.",
  },
  {
    title: "Safety Defaults Enabled",
    text: "Private, loopback, link-local, and reserved IP ranges are blocked by default. Enable Lab Mode or add explicit CIDRs only for your own labs and testbeds.",
  },
  {
    title: "AS-IS Warranty & Legal Responsibility",
    text: "Licensed under GNU GPL-3.0 and provided AS IS without warranty of any kind. The authors accept no liability for misuse or damages; you bear full legal responsibility for your actions.",
  },
];

const KIND_BADGE_MAP = {
  domain: { label: "DOMAIN", cls: "badge-info" },
  ip: { label: "IP", cls: "badge-warn" },
  cidr: { label: "CIDR", cls: "badge-warn" },
  url: { label: "URL", cls: "badge-info" },
  email: { label: "EMAIL", cls: "badge-ok" },
  email_domain: { label: "EMAIL DOM", cls: "badge-ok" },
  username: { label: "USER", cls: "badge-neutral" },
  phone: { label: "PHONE", cls: "badge-neutral" },
};

function fmtDate(iso) {
  if (!iso) return "";
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

export function updateFooterSecurity(security) {
  const pill = document.getElementById("footerScopePill");
  const lawfulBtn = document.getElementById("footerLawfulBtn");
  const lu = security?.lawful_use || {};
  const privAll = Boolean(security?.allow_private_ranges);
  const labCount = (security?.allowed_private_cidrs || []).length;
  const alOn = Boolean(security?.allowlist_enabled);
  const alCount = (security?.allowlist || []).length;

  if (lawfulBtn) {
    lawfulBtn.classList.toggle("is-pending", !lu.accepted_current);
    lawfulBtn.textContent = lu.accepted_current ? "Lawful Use" : "Lawful Use (Required)";
  }
  if (pill) {
    const parts = [];
    if (privAll) parts.push("Lab Mode: ON");
    else if (labCount > 0) parts.push(`Private IPs: Blocked (+${labCount} lab)`);
    else parts.push("Private IPs: Blocked");
    if (alOn) parts.push(`Allowlist: ${alCount}`);
    pill.textContent = parts.join(" · ");
    pill.classList.toggle("is-lab", privAll);
    pill.classList.toggle("is-allowlist", !privAll && alOn);
  }
}

export function openLawfulUseModal(ctx, { required = false } = {}) {
  const sec = ctx.getSecurity() || {};
  const lu = sec.lawful_use || {};
  const acceptedCurrent = Boolean(lu.accepted_current);
  const mustAccept = Boolean(required || !acceptedCurrent);

  if (mustAccept) {
    const existingBackdrop = document.getElementById("consentBackdrop");
    const existingAck = document.getElementById("lawfulAckCb");
    if (existingAck && existingBackdrop && !existingBackdrop.classList.contains("hidden")) {
      existingAck.focus();
      return existingBackdrop.querySelector("#consentModal") || null;
    }
  }

  const ackCb = h("input", { type: "checkbox", checked: false, id: "lawfulAckCb" });
  const acceptBtn = h("button", {
    class: "btn btn-primary btn-sm",
    type: "button",
    disabled: mustAccept,
    text: mustAccept ? "Accept & Continue" : "Acknowledge Again",
    onClick: async () => {
      if (mustAccept && !ackCb.checked) return;
      acceptBtn.disabled = true;
      try {
        const updated = await ctx.api("/api/security/accept", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ accepted: true }),
        });
        ctx.setSecurity(updated);
        ctx.setModalLocked(false);
        ctx.closeModal();
        ctx.toast("Lawful Use agreement accepted.", "ok");
        if (ctx.getActiveView() === "settings") ctx.renderMain();
      } catch (err) {
        acceptBtn.disabled = false;
        ctx.toast(err.message, "err");
      }
    },
  });

  if (mustAccept) {
    ackCb.addEventListener("change", () => {
      acceptBtn.disabled = !ackCb.checked;
    });
  }

  const revokeBtn = !mustAccept && acceptedCurrent
    ? h("button", {
        class: "btn btn-danger btn-sm",
        type: "button",
        text: "Revoke Acceptance",
        onClick: async () => {
          try {
            const updated = await ctx.api("/api/security/accept", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ accepted: false }),
            });
            ctx.setSecurity(updated);
            ctx.closeModal();
            ctx.toast("Lawful Use acceptance revoked.", "info");
            openLawfulUseModal(ctx, { required: true });
          } catch (err) {
            ctx.toast(err.message, "err");
          }
        },
      })
    : null;

  const closeBtn = !mustAccept
    ? h("button", {
        class: "modal-close",
        type: "button",
        title: "Close",
        onClick: () => ctx.closeModal(),
      }, [icon("x", 16)])
    : null;

  const statusBadge = acceptedCurrent
    ? h("span", { class: "badge badge-ok", text: `Accepted v${lu.version || "1.0"} · ${fmtDate(lu.accepted_at)}` })
    : h("span", { class: "badge badge-warn", text: `Policy v${lu.current_version || "1.0"} · Acceptance Required` });

  const children = [
    h("div", { class: "modal-head" }, [
      h("span", { class: "tool-icon-tile lg cat-network_ssl" }, [icon("shield", 21)]),
      h("div", { style: "min-width:0; flex:1;" }, [
        h("h3", { text: "Authorized & Lawful Use" }),
        h("p", { text: "Read and confirm before running OSINT scans, workflows, or scheduled monitors." }),
        h("div", { style: "margin-top:6px;" }, [statusBadge]),
      ]),
      closeBtn,
    ]),
    h("div", { class: "lawful-rules" }, LAWFUL_RULES.map((rule, idx) =>
      h("div", { class: "lawful-rule-item" }, [
        h("span", { class: "lawful-rule-num", text: String(idx + 1) }),
        h("div", {}, [
          h("div", { class: "lawful-rule-title", text: rule.title }),
          h("div", { class: "lawful-rule-text", text: rule.text }),
        ]),
      ]),
    )),
    mustAccept
      ? h("label", { class: "lawful-ack-box" }, [
          ackCb,
          h("span", {
            text: "I confirm that I will use OSINT exclusively for lawful, authorized research, accept it AS IS without warranty, and assume full legal responsibility for my actions.",
          }),
        ])
      : h("div", { class: "modal-keys-box", style: "margin:10px 0 0;" }, [
          h("div", { class: "modal-key-line" }, [
            h("span", { text: "Private / Internal Ranges" }),
            h("span", {
              class: sec.allow_private_ranges ? "badge badge-warn" : "badge badge-ok",
              text: sec.allow_private_ranges ? "Lab Override ON" : "Blocked by default",
            }),
          ]),
          h("div", { class: "modal-key-line" }, [
            h("span", { text: "Target Allowlist" }),
            h("span", {
              class: sec.allowlist_enabled ? "badge badge-info" : "badge badge-neutral",
              text: sec.allowlist_enabled ? `ON (${(sec.allowlist || []).length} rules)` : "OFF",
            }),
          ]),
        ]),
    h("div", { class: "modal-actions", style: "justify-content: space-between; align-items:center;" }, [
      h("div", { style: "display:flex; gap:8px; align-items:center;" }, [
        !mustAccept
          ? h("button", {
              class: "btn btn-ghost btn-sm",
              type: "button",
              text: "Open Security Settings",
              onClick: () => {
                ctx.closeModal();
                ctx.navigate("settings");
              },
            })
          : h("span", { class: "field-help", style: "margin:0;", text: "Stored locally in data/security.json" }),
        revokeBtn,
      ]),
      h("div", { style: "display:flex; gap:8px;" }, [
        !mustAccept
          ? h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Close", onClick: () => ctx.closeModal() })
          : null,
        acceptBtn,
      ]),
    ]),
  ];

  const modalEl = ctx.openCustomModal(children, "Authorized and Lawful Use", {
    locked: mustAccept,
    className: "modal modal-lawful",
  });
  if (modalEl && mustAccept) {
    setTimeout(() => ackCb.focus(), 50);
  }
}

export function openLabOverrideModal(ctx, onChanged) {
  const sec = ctx.getSecurity() || {};
  const noteInput = h("input", {
    class: "input",
    type: "text",
    value: sec.private_lab_note || "",
    placeholder: "e.g. Home Proxmox lab, VirtualBox testbed 192.168.56.0/24",
    maxlength: 200,
  });
  const confirmCb = h("input", { type: "checkbox", checked: false });
  const enableBtn = h("button", {
    class: "btn btn-danger btn-sm",
    type: "button",
    disabled: true,
    text: "Enable Lab Mode",
    onClick: async () => {
      if (!confirmCb.checked) return;
      enableBtn.disabled = true;
      try {
        const updated = await ctx.api("/api/security", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            allow_private_ranges: true,
            confirm_lab_override: true,
            private_lab_note: noteInput.value.trim(),
          }),
        });
        ctx.setSecurity(updated);
        ctx.closeModal();
        ctx.toast("Private lab ranges enabled manually.", "ok");
        if (onChanged) onChanged();
        else ctx.renderMain();
      } catch (err) {
        enableBtn.disabled = false;
        ctx.toast(err.message, "err");
      }
    },
  });
  confirmCb.addEventListener("change", () => {
    enableBtn.disabled = !confirmCb.checked;
  });

  const children = [
    h("div", { class: "modal-head" }, [
      h("span", { class: "tool-icon-tile lg cat-metadata" }, [icon("alert", 20)]),
      h("div", { style: "min-width:0; flex:1;" }, [
        h("h3", { text: "Enable Private Ranges (Lab Mode)?" }),
        h("p", { text: "Allows scanning RFC 1918 (10.x, 172.16.x, 192.168.x), loopback (127.0.0.1, ::1), link-local, and *.local targets." }),
      ]),
      h("button", { class: "modal-close", type: "button", title: "Close", onClick: () => ctx.closeModal() }, [icon("x", 16)]),
    ]),
    h("div", { class: "modal-keys-box" }, [
      h("div", { class: "field-help", style: "margin:0; line-height:1.5;", text: "Tip: For tighter safety, leave global Lab Mode OFF and add only specific lab subnets under Lab CIDR Exceptions (e.g. 192.168.56.0/24)." }),
    ]),
    h("div", { class: "field", style: "margin-top:10px;" }, [
      h("label", { text: "Lab / Testbed Note (optional)" }),
      noteInput,
    ]),
    h("label", { class: "lawful-ack-box", style: "margin-top:10px;" }, [
      confirmCb,
      h("span", { text: "I confirm these private/local IP ranges belong to my own lab or authorized testbed." }),
    ]),
    h("div", { class: "modal-actions" }, [
      h("button", { class: "btn btn-ghost btn-sm", type: "button", text: "Cancel", onClick: () => ctx.closeModal() }),
      enableBtn,
    ]),
  ];

  ctx.openCustomModal(children, "Confirm Lab Mode Override", { className: "modal modal-lawful-warn" });
}

export function renderSecurityPanel(ctx) {
  const sec = ctx.getSecurity() || {};
  const lu = sec.lawful_use || {};
  const privAll = Boolean(sec.allow_private_ranges);
  const privEntries = sec.allowed_private_entries || [];
  const alOn = Boolean(sec.allowlist_enabled);
  const alEntries = sec.allowlist_entries || [];
  const resolveDns = sec.resolve_dns !== false;
  const strictChecksums = Boolean(sec.require_verified_checksums);

  async function savePatch(patch, okMsg = "Security policy updated.") {
    try {
      const updated = await ctx.api("/api/security", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(patch),
      });
      ctx.setSecurity(updated);
      ctx.toast(okMsg, "ok");
      ctx.renderMain();
    } catch (err) {
      if (err.status === 428 && err.data?.policy_code === "lab_confirm_required") {
        openLabOverrideModal(ctx);
        return;
      }
      ctx.toast(err.message, "err");
      ctx.renderMain();
    }
  }

  // --- Card 1: Lawful Use ---
  const lawfulCard = h("div", { class: "sec-card" }, [
    h("div", { class: "sec-card-head" }, [
      h("div", { style: "display:flex; align-items:center; gap:8px;" }, [
        icon("shield", 15),
        h("strong", { text: "Lawful Use Agreement" }),
      ]),
      h("span", {
        class: lu.accepted_current ? "badge badge-ok" : "badge badge-warn",
        text: lu.accepted_current ? `Accepted v${lu.version}` : "Pending",
      }),
    ]),
    h("p", {
      class: "field-help",
      style: "margin:0 0 10px; line-height:1.5;",
      text: lu.accepted_current
        ? `Accepted on ${fmtDate(lu.accepted_at)}. Re-open any time to review ethical rules, or revoke to re-trigger the first-launch screen.`
        : "Acceptance is required before running searches, tools, chains, or monitors.",
    }),
    h("div", { style: "display:flex; gap:8px; flex-wrap:wrap;" }, [
      h("button", {
        class: "btn btn-secondary btn-sm",
        type: "button",
        text: "Open Lawful Use Screen",
        onClick: () => openLawfulUseModal(ctx, { required: !lu.accepted_current }),
      }),
      lu.accepted_current
        ? h("button", {
            class: "btn btn-ghost btn-sm",
            type: "button",
            text: "Revoke Acceptance",
            onClick: async () => {
              try {
                const updated = await ctx.api("/api/security/accept", {
                  method: "POST",
                  headers: { "Content-Type": "application/json" },
                  body: JSON.stringify({ accepted: false }),
                });
                ctx.setSecurity(updated);
                ctx.toast("Lawful Use acceptance revoked.", "info");
                openLawfulUseModal(ctx, { required: true });
              } catch (err) {
                ctx.toast(err.message, "err");
              }
            },
          })
        : null,
    ]),
  ]);

  // --- Card 2: Private Ranges & Lab Testbed Exceptions ---
  const labToggle = h("input", {
    type: "checkbox",
    checked: privAll,
    onChange: (e) => {
      if (e.target.checked) {
        e.target.checked = false;
        openLabOverrideModal(ctx);
      } else {
        savePatch({ allow_private_ranges: false }, "Private ranges blocked again.");
      }
    },
  });

  const dnsToggle = h("input", {
    type: "checkbox",
    checked: resolveDns,
    onChange: (e) => savePatch({ resolve_dns: e.target.checked }, "DNS private-IP check updated."),
  });

  const strictChecksumToggle = h("input", {
    type: "checkbox",
    checked: strictChecksums,
    onChange: (e) => savePatch(
      { require_verified_checksums: e.target.checked },
      e.target.checked ? "Strict checksum verification enabled." : "Strict checksum verification disabled.",
    ),
  });

  const labInput = h("input", {
    class: "input mono",
    type: "text",
    placeholder: "e.g. 192.168.56.0/24, 10.10.10.5, *.lab.local",
  });
  const labAlsoAlCb = h("input", { type: "checkbox", checked: alOn });

  async function addLabRule() {
    const raw = labInput.value.trim();
    if (!raw) return;
    try {
      const res = await ctx.api("/api/security/rules", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          list: "allowed_private_cidrs",
          entries: raw,
          also_allowlist: alOn && labAlsoAlCb.checked,
        }),
      });
      ctx.setSecurity(res.security);
      if (res.errors?.length) ctx.toast(res.errors[0], "err");
      else if (res.added?.length) ctx.toast(`Added lab exception: ${res.added.join(", ")}`, "ok");
      else ctx.toast("Already present.", "info");
      ctx.renderMain();
    } catch (err) {
      ctx.toast(err.message, "err");
    }
  }
  labInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      addLabRule();
    }
  });

  const privCard = h("div", { class: "sec-card" }, [
    h("div", { class: "sec-card-head" }, [
      h("div", { style: "display:flex; align-items:center; gap:8px;" }, [
        icon("lock", 15),
        h("strong", { text: "Private IP Ranges & Lab Override" }),
      ]),
      h("span", {
        class: privAll ? "badge badge-warn" : privEntries.length ? "badge badge-info" : "badge badge-ok",
        text: privAll ? "Lab Mode: ON" : privEntries.length ? `Blocked (+${privEntries.length} lab)` : "Blocked (Default)",
      }),
    ]),
    h("p", {
      class: "field-help",
      style: "margin:0 0 10px; line-height:1.5;",
      text: "Blocks 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8, 169.254.0.0/16, 100.64.0.0/10, fc00::/7, fe80::/10, ::1, localhost, *.local, and *.internal by default.",
    }),
    privAll
      ? h("div", { class: "sec-warn-banner" }, [
          h("span", {
            text: `All private ranges are manually enabled${sec.private_lab_note ? ` — ${sec.private_lab_note}` : ""}${sec.private_lab_enabled_at ? ` (${fmtDate(sec.private_lab_enabled_at)})` : ""}.`,
          }),
        ])
      : null,
    h("label", { class: "switch-row", style: "margin-bottom:8px;" }, [
      h("span", { text: "Manually allow ALL private ranges (own lab / testbed)" }),
      labToggle,
    ]),
    h("label", { class: "switch-row", style: "margin-bottom:12px;" }, [
      h("span", { text: "Resolve DNS to block domains pointing to private IPs" }),
      dnsToggle,
    ]),
    h("div", { class: "field" }, [
      h("label", { text: "Scoped Lab Exceptions (CIDR, IP, or hostname)" }),
      h("div", { class: "sec-add-row" }, [
        labInput,
        h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Add", onClick: addLabRule }),
      ]),
      alOn
        ? h("label", { class: "sec-inline-check" }, [
            labAlsoAlCb,
            h("span", { text: "Also add to Target Allowlist" }),
          ])
        : null,
    ]),
    h("div", { class: "sec-chips" }, privEntries.length
      ? privEntries.map((entry) => {
          const meta = KIND_BADGE_MAP[entry.kind] || { label: entry.kind.toUpperCase(), cls: "badge-neutral" };
          return h("span", { class: "sec-rule-chip" }, [
            h("span", { class: `badge ${meta.cls}`, text: meta.label }),
            h("span", { class: "mono", text: entry.value }),
            h("button", {
              class: "sec-chip-del",
              type: "button",
              title: `Remove ${entry.value}`,
              onClick: async () => {
                try {
                  const res = await ctx.api("/api/security/rules/remove", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ list: "allowed_private_cidrs", value: entry.value }),
                  });
                  ctx.setSecurity(res.security);
                  ctx.renderMain();
                } catch (err) {
                  ctx.toast(err.message, "err");
                }
              },
            }, [icon("x", 12)]),
          ]);
        })
      : [h("span", { class: "field-help", style: "margin:0;", text: "No lab exceptions configured." })]),
  ]);

  // --- Card 3: Target Allowlist ---
  const alToggle = h("input", {
    type: "checkbox",
    checked: alOn,
    onChange: (e) => savePatch({ allowlist_enabled: e.target.checked }, e.target.checked ? "Target Allowlist enabled." : "Target Allowlist disabled."),
  });

  const alInput = h("input", {
    class: "input mono",
    type: "text",
    placeholder: "example.com, *.corp.test, 93.184.216.34, alice@example.com, octocat",
  });
  const bulkArea = h("textarea", {
    class: "input mono",
    rows: 4,
    placeholder: "One target per line:\nexample.com\n*.example.org\n93.184.216.0/24\n@example.com",
  });
  const bulkBox = h("div", { class: "hidden", style: "margin-top:8px;" }, [
    bulkArea,
    h("div", { style: "display:flex; justify-content:flex-end; margin-top:6px;" }, [
      h("button", {
        class: "btn btn-primary btn-sm",
        type: "button",
        text: "Import Rules",
        onClick: async () => {
          const text = bulkArea.value.trim();
          if (!text) return;
          try {
            const res = await ctx.api("/api/security/rules", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ list: "allowlist", entries: text }),
            });
            ctx.setSecurity(res.security);
            const msg = `Added ${res.added?.length || 0} rule(s)${res.errors?.length ? ` · ${res.errors.length} rejected (${res.errors[0]})` : ""}.`;
            ctx.toast(msg, res.errors?.length ? "info" : "ok");
            ctx.renderMain();
          } catch (err) {
            ctx.toast(err.message, "err");
          }
        },
      }),
    ]),
  ]);

  async function addAllowRule() {
    const raw = alInput.value.trim();
    if (!raw) return;
    try {
      const res = await ctx.api("/api/security/rules", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ list: "allowlist", entries: raw }),
      });
      ctx.setSecurity(res.security);
      if (res.errors?.length) ctx.toast(res.errors[0], "err");
      else if (res.added?.length) ctx.toast(`Added to allowlist: ${res.added.join(", ")}`, "ok");
      else ctx.toast("Already in allowlist.", "info");
      ctx.renderMain();
    } catch (err) {
      ctx.toast(err.message, "err");
    }
  }
  alInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      addAllowRule();
    }
  });

  const allowlistCard = h("div", { class: "sec-card", style: "grid-column: 1 / -1;" }, [
    h("div", { class: "sec-card-head" }, [
      h("div", { style: "display:flex; align-items:center; gap:8px;" }, [
        icon("check", 15),
        h("strong", { text: "Target Allowlist (Whitelist)" }),
      ]),
      h("span", {
        class: alOn ? (alEntries.length ? "badge badge-info" : "badge badge-err") : "badge badge-neutral",
        text: alOn ? `ON · ${alEntries.length} rule${alEntries.length === 1 ? "" : "s"}` : `OFF · ${alEntries.length} saved`,
      }),
    ]),
    h("label", { class: "switch-row", style: "margin-bottom:10px;" }, [
      h("span", { text: "Restrict all searches, tools, chains, and monitors strictly to allowlisted targets" }),
      alToggle,
    ]),
    alOn && alEntries.length === 0
      ? h("div", { class: "sec-warn-banner is-err" }, [
          h("span", { text: "Allowlist is ON with 0 rules — all non-file tool runs are currently blocked until you add at least one approved target." }),
        ])
      : null,
    h("div", { class: "sec-add-row" }, [
      alInput,
      h("button", { class: "btn btn-primary btn-sm", type: "button", text: "Add Rule", onClick: addAllowRule }),
      h("button", {
        class: "btn btn-ghost btn-sm",
        type: "button",
        text: "Bulk Paste",
        onClick: () => bulkBox.classList.toggle("hidden"),
      }),
    ]),
    bulkBox,
    h("div", { class: "field-help", style: "margin:6px 0 10px;" }, [
      "Formats: ",
      h("span", { class: "mono", text: "example.com" }), " (incl. subdomains), ",
      h("span", { class: "mono", text: "*.corp.test" }), ", ",
      h("span", { class: "mono", text: "93.184.216.34" }), ", ",
      h("span", { class: "mono", text: "192.168.56.0/24" }), ", ",
      h("span", { class: "mono", text: "https://example.com/api" }), ", ",
      h("span", { class: "mono", text: "alice@example.com" }), ", ",
      h("span", { class: "mono", text: "@example.com" }), ", ",
      h("span", { class: "mono", text: "octocat" }), ", ",
      h("span", { class: "mono", text: "+1415555*" }),
    ]),
    h("div", { class: "sec-chips" }, alEntries.length
      ? alEntries.map((entry) => {
          const meta = KIND_BADGE_MAP[entry.kind] || { label: entry.kind.toUpperCase(), cls: "badge-neutral" };
          return h("span", { class: "sec-rule-chip" }, [
            h("span", { class: `badge ${meta.cls}`, text: meta.label }),
            h("span", { class: "mono", text: entry.value }),
            h("button", {
              class: "sec-chip-del",
              type: "button",
              title: `Remove ${entry.value}`,
              onClick: async () => {
                try {
                  const res = await ctx.api("/api/security/rules/remove", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ list: "allowlist", value: entry.value }),
                  });
                  ctx.setSecurity(res.security);
                  ctx.renderMain();
                } catch (err) {
                  ctx.toast(err.message, "err");
                }
              },
            }, [icon("x", 12)]),
          ]);
        })
      : [h("span", { class: "field-help", style: "margin:0;", text: "No allowlist rules added yet." })]),
  ]);

  // --- Card 4: Live Target Scope Tester ---
  const testInput = h("input", {
    class: "input mono",
    type: "text",
    value: ctx.getScopeTestQuery() || "",
    placeholder: "Test any target: 192.168.1.1, 127.0.0.1, example.com, https://...",
  });
  const testKind = h("select", { class: "select", style: "max-width: 135px;" }, [
    ["auto", "Auto"],
    ["domain", "Domain"],
    ["url", "URL"],
    ["ip", "IP / CIDR"],
    ["email", "Email"],
    ["username", "Username"],
    ["phone", "Phone"],
  ].map(([val, lbl]) => h("option", { value: val, text: lbl })));
  const testOut = h("div", { style: "margin-top:8px;" });

  function renderVerdict(v) {
    testOut.innerHTML = "";
    if (!v) return;
    const extra = [];
    if (v.resolved_ips?.length) extra.push(`Resolved: ${v.resolved_ips.join(", ")}`);
    if (v.matched_lab_rule) extra.push(v.matched_lab_rule === "global_lab_override" ? "Lab Mode override" : `Lab rule: ${v.matched_lab_rule}`);
    if (v.matched_allowlist_rule) extra.push(`Allowlist rule: ${v.matched_allowlist_rule}`);
    testOut.appendChild(h("div", { class: `sec-verdict ${v.allowed ? "is-allow" : "is-block"}` }, [
      h("span", { class: `badge ${v.allowed ? "badge-ok" : "badge-err"}`, text: v.allowed ? "ALLOWED" : "BLOCKED" }),
      h("div", { style: "min-width:0; flex:1;" }, [
        h("div", { style: "font-weight:600; color: var(--text-dark);", text: v.reason }),
        extra.length ? h("div", { class: "field-help mono", style: "margin:2px 0 0;", text: extra.join(" · ") }) : null,
      ]),
    ]));
  }
  if (ctx.getScopeTestResult()) renderVerdict(ctx.getScopeTestResult());

  async function runScopeTest() {
    const t = testInput.value.trim();
    if (!t) return;
    ctx.setScopeTestQuery(t);
    try {
      const res = await ctx.api("/api/security/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: t, kind: testKind.value }),
      });
      ctx.setScopeTestResult(res.result);
      renderVerdict(res.result);
    } catch (err) {
      ctx.toast(err.message, "err");
    }
  }
  testInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      runScopeTest();
    }
  });

  const testerCard = h("div", { class: "sec-card", style: "grid-column: 1 / -1;" }, [
    h("div", { class: "sec-card-head" }, [
      h("div", { style: "display:flex; align-items:center; gap:8px;" }, [
        icon("search", 15),
        h("strong", { text: "Test Target Against Policy" }),
      ]),
    ]),
    h("div", { class: "sec-add-row" }, [
      testInput,
      testKind,
      h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Check", onClick: runScopeTest }),
    ]),
    testOut,
  ]);

  const integrityCard = h("div", { class: "sec-card", style: "grid-column: 1 / -1;" }, [
    h("div", { class: "sec-card-head" }, [
      h("div", { style: "display:flex; align-items:center; gap:8px;" }, [
        icon("shield", 15),
        h("strong", { text: "Supply-Chain & Tool Integrity" }),
      ]),
      h("span", {
        class: strictChecksums ? "badge badge-ok" : "badge badge-neutral",
        text: strictChecksums ? "Strict Mode ON" : "Standard Mode",
      }),
    ]),
    h("label", { class: "switch-row", style: "margin-bottom:6px;" }, [
      h("span", { text: "Require verified SHA-256 / commit-SHA pins on install and run" }),
      strictChecksumToggle,
    ]),
    h("p", {
      class: "field-help",
      style: "margin:0; line-height:1.5;",
      text: "When enabled, installs reject releases without a verified SHA-256 checksum, block unhashed direct fallbacks (such as ExifTool or FFmpeg fallback URLs without pinned hashes), block unpinned Python dependency relaxation, and require recorded integrity baselines before executing tools.",
    }),
  ]);

  return h("div", { class: "panel", style: "grid-column: 1 / -1;", id: "securityPanel" }, [
    h("div", { class: "panel-header" }, [
      h("div", { style: "display:flex; align-items:center; gap:8px;" }, [
        icon("shield", 16),
        h("h3", { class: "panel-title", text: "Security, Ethics & Target Scope" }),
      ]),
      h("div", { style: "display:flex; gap:6px; flex-wrap:wrap;" }, [
        h("span", {
          class: lu.accepted_current ? "badge badge-ok" : "badge badge-warn",
          text: lu.accepted_current ? "Lawful Use OK" : "Lawful Use Pending",
        }),
        h("span", {
          class: privAll ? "badge badge-warn" : "badge badge-ok",
          text: privAll ? "Lab Mode ON" : "Private IPs Blocked",
        }),
        strictChecksums
          ? h("span", { class: "badge badge-ok", text: "Strict Checksums" })
          : null,
        alOn
          ? h("span", { class: "badge badge-info", text: `Allowlist: ${alEntries.length}` })
          : null,
      ]),
    ]),
    h("div", { class: "security-grid" }, [lawfulCard, privCard, integrityCard, allowlistCard, testerCard]),
  ]);
}
