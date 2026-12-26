// Automated OSINT Chains, Presets, Visual Workflow Constructor, and Live Execution View.
import { icon, toolIcon } from "/icons.js";
import { extLink, formatTimeAgo, h, probBadge, renderSourceLinksRow, safeUrl, sourceCodeLink } from "/ui_helpers.js";

export function renderWorkflowsView(container, ctx, animate = false) {
  const { state, api, toast, renderSubHero } = ctx;
  const workflows = state.workflows || [];
  const availableTools = state.availableStepTools || [];
  state.wfTarget = state.wfTarget ?? "";
  state.wfCaseId = state.wfCaseId ?? "";

  if (!state.wfDraft) {
    state.wfDraft = {
      id: "",
      name: "Custom Domain Chain",
      description: "Drag nodes, connect output port (blue dot) to input port, configure input piping.",
      target_type: "domain",
      steps: [
        { id: "s1", tool_id: "subfinder", label: "Subfinder", input_mode: "target", max_inputs: 50, params: { silent: true }, continue_on_error: true, skip_if_missing: true, x: 50, y: 120 },
        { id: "s2", tool_id: "dnsx", label: "dnsx", input_mode: "from_prev_hosts", max_inputs: 50, params: { rec_a: true }, continue_on_error: true, skip_if_missing: true, x: 260, y: 120 },
        { id: "s3", tool_id: "httpx", label: "httpx", input_mode: "from_prev_hosts", max_inputs: 30, params: { status_code: true, title: true }, continue_on_error: true, skip_if_missing: true, x: 470, y: 120 },
        { id: "s4", tool_id: "tlsx", label: "tlsx", input_mode: "from_prev_hosts", max_inputs: 20, params: { port: 443, san: true }, continue_on_error: true, skip_if_missing: true, x: 680, y: 120 },
      ],
      edges: [
        { from: "s1", to: "s2", transform: "hosts" },
        { from: "s2", to: "s3", transform: "hosts" },
        { from: "s3", to: "s4", transform: "hosts" },
      ],
    };
  }
  state.wfSelectedStepId = state.wfSelectedStepId || state.wfDraft.steps[0]?.id || "";
  state.wfConnectFromId = state.wfConnectFromId || "";
  state.wfTab = state.wfTab || "presets";

  container.appendChild(renderSubHero(
    "Automated Chains & Visual Workflows",
    "Pipe outputs between tools automatically (e.g. domain → subfinder → dnsx → httpx → tlsx) or build custom DAG pipelines.",
    h("button", {
      class: "btn btn-cta-orange btn-sm",
      type: "button",
      onClick: () => { state.wfTab = "builder"; ctx.renderMain(); },
    }, [icon("workflow", 13), h("span", { text: "Visual Builder" })]),
  ));

  const wrap = h("div", { class: `page-wrap${animate ? " view-enter" : ""}` });

  const tabs = [
    ["presets", `Presets & Saved (${workflows.length})`, "play"],
    ["builder", "Visual Constructor", "workflow"],
    ["runs", `Live & Past Runs (${(state.workflowRuns || []).length})`, "history"],
  ];
  wrap.appendChild(h("div", { class: "tab-bar" }, tabs.map(([id, label, ic]) =>
    h("button", {
      class: `tab-btn${state.wfTab === id ? " active" : ""}`,
      type: "button",
      onClick: () => { state.wfTab = id; ctx.renderMain(); },
    }, [icon(ic, 13), h("span", { text: label })]),
  )));

  const runWorkflow = async (wf, targetStr) => {
    const tgt = (targetStr || state.wfTarget || "").trim();
    if (!tgt) {
      toast("Enter a target first.", "err");
      return;
    }
    try {
      const res = await api(`/api/workflows/${wf.id}/run`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: tgt, case_id: state.wfCaseId || "" }),
      });
      state.activeWorkflowRunId = res.run.id;
      state.activeWorkflowRun = res.run;
      state.workflowRuns = [res.run, ...(state.workflowRuns || []).filter((x) => x.id !== res.run.id)];
      state.wfTab = "runs";
      toast(`Started chain "${wf.name}" on ${tgt}.`, "ok");
      ctx.renderMain();
    } catch (e) {
      toast(e.message, "err");
    }
  };

  if (state.wfTab === "presets") {
    const tgtIn = h("input", {
      class: "input mono",
      style: "flex:1; min-width:240px;",
      type: "text",
      placeholder: "Target (example.com, octocat, name@example.com)",
      value: state.wfTarget,
      onInput: (e) => (state.wfTarget = e.target.value),
    });
    const caseSel = h("select", {
      class: "select",
      style: "max-width:220px;",
      onChange: (e) => (state.wfCaseId = e.target.value),
    }, [
      h("option", { value: "", text: "No case (standalone)" }),
      ...(state.cases || []).map((c) => h("option", { value: c.id, text: `Case: ${c.title}`, selected: state.wfCaseId === c.id })),
    ]);

    wrap.appendChild(h("div", { class: "panel", style: "margin-bottom:16px; display:flex; gap:10px; flex-wrap:wrap; align-items:center;" }, [
      tgtIn,
      caseSel,
    ]));

    wrap.appendChild(h("div", { class: "wf-preset-grid" }, workflows.map((wf) => {
      const chainNodes = [];
      (wf.steps || []).forEach((s, i) => {
        if (i > 0) chainNodes.push(h("span", { class: "wf-arrow", text: "→" }));
        chainNodes.push(h("span", { class: "wf-step-pill", title: s.repo_url || s.tool_id, text: s.label || s.tool_id }));
      });
      return h("div", { class: "wf-preset-card" }, [
        h("div", { style: "display:flex; justify-content:space-between; align-items:center; gap:6px;" }, [
          h("strong", { style: "color:var(--text-dark);", ...(wf.is_preset ? {} : { "data-i18n-skip": "1" }), text: wf.name }),
          h("span", { class: wf.is_preset ? "badge badge-info" : "badge badge-ok", text: wf.is_preset ? "Preset" : "Custom" }),
        ]),
        h("div", { class: "field-help", ...(wf.is_preset ? {} : { "data-i18n-skip": "1" }), text: wf.description || `Target type: ${wf.target_type}` }),
        h("div", { class: "wf-chain-pills" }, chainNodes),
        h("div", { style: "display:flex; gap:6px; flex-wrap:wrap; margin-top:auto; padding-top:6px;" }, [
          h("button", { class: "btn btn-primary btn-sm", type: "button", onClick: () => runWorkflow(wf, tgtIn.value) }, [icon("play", 11), h("span", { text: "Run" })]),
          h("button", {
            class: "btn btn-secondary btn-sm",
            type: "button",
            text: wf.is_preset ? "Customize" : "Edit",
            onClick: () => {
              state.wfDraft = JSON.parse(JSON.stringify({ ...wf, id: wf.is_preset ? "" : wf.id, name: wf.is_preset ? `${wf.name} (Copy)` : wf.name }));
              state.wfSelectedStepId = state.wfDraft.steps[0]?.id || "";
              state.wfConnectFromId = "";
              state.wfTab = "builder";
              ctx.renderMain();
            },
          }),
          !wf.is_preset
            ? h("button", {
                class: "btn btn-danger btn-sm",
                type: "button",
                onClick: async () => {
                  if (!confirm(`Delete workflow "${wf.name}"?`)) return;
                  try {
                    await api(`/api/workflows/${wf.id}`, { method: "DELETE" });
                    state.workflows = workflows.filter((x) => x.id !== wf.id);
                    toast("Workflow deleted.", "ok");
                    ctx.renderMain();
                  } catch (e) {
                    toast(e.message, "err");
                  }
                },
              }, [icon("trash", 11)])
            : null,
        ]),
      ]);
    })));
  } else if (state.wfTab === "builder") {
    const draft = state.wfDraft;
    const nameIn = h("input", { class: "input", style: "max-width:260px;", type: "text", value: draft.name, onInput: (e) => (draft.name = e.target.value) });
    const descIn = h("input", { class: "input", style: "flex:1; min-width:180px;", type: "text", placeholder: "Description…", value: draft.description || "", onInput: (e) => (draft.description = e.target.value) });
    const typeSel = h("select", { class: "select", style: "max-width:120px;", onChange: (e) => (draft.target_type = e.target.value) },
      ["domain", "username", "email", "ip", "phone", "any"].map((t) => h("option", { value: t, text: t, selected: draft.target_type === t })),
    );
    const addToolSel = h("select", { class: "select", style: "max-width:170px;" },
      (availableTools.length ? availableTools : ["subfinder", "dnsx", "httpx", "tlsx", "crtsh", "cdncheck", "katana", "gau", "sherlock", "maigret", "holehe"]).map((tid) => h("option", { value: tid, text: tid })),
    );

    wrap.appendChild(h("div", { class: "panel", style: "margin-bottom:12px; display:flex; gap:8px; flex-wrap:wrap; align-items:center;" }, [
      nameIn,
      descIn,
      typeSel,
      addToolSel,
      h("button", {
        class: "btn btn-secondary btn-sm",
        type: "button",
        onClick: () => {
          const tid = addToolSel.value;
          const sid = `s${Date.now().toString(36).slice(-5)}`;
          const tObj = (state.tools || []).find((x) => x.id === tid);
          const x = Math.min(820, 60 + (draft.steps.length % 5) * 190);
          const y = Math.min(340, 80 + Math.floor(draft.steps.length / 5) * 120);
          draft.steps.push({
            id: sid,
            tool_id: tid,
            label: tObj?.name || tid,
            input_mode: draft.steps.length === 0 ? "target" : "from_prev_hosts",
            max_inputs: 50,
            params: {},
            continue_on_error: true,
            skip_if_missing: true,
            x,
            y,
          });
          state.wfSelectedStepId = sid;
          ctx.renderMain();
        },
      }, [icon("plus", 12), h("span", { text: "Add Node" })]),
      h("button", {
        class: "btn btn-primary btn-sm",
        type: "button",
        text: "Save Workflow",
        onClick: async () => {
          try {
            const res = await api("/api/workflows", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify(draft),
            });
            state.wfDraft.id = res.workflow.id;
            const wfRes = await api("/api/workflows");
            state.workflows = wfRes.workflows || [];
            toast(`Saved workflow "${res.workflow.name}".`, "ok");
            ctx.renderMain();
          } catch (e) {
            toast(e.message, "err");
          }
        },
      }),
    ]));

    // Canvas
    const SVG_NS = "http://www.w3.org/2000/svg";
    const edgesSvg = document.createElementNS(SVG_NS, "svg");
    edgesSvg.setAttribute("class", "wf-edges-svg");
    edgesSvg.setAttribute("viewBox", "0 0 1100 520");

    const canvasInner = h("div", { class: "wf-canvas-inner" }, [edgesSvg]);
    const drawEdges = () => {
      edgesSvg.innerHTML = "";
      for (const e of draft.edges || []) {
        const s = draft.steps.find((x) => x.id === e.from);
        const t = draft.steps.find((x) => x.id === e.to);
        if (!s || !t) continue;
        const x1 = s.x + 158;
        const y1 = s.y + 34;
        const x2 = t.x;
        const y2 = t.y + 34;
        const dx = Math.max(40, Math.abs(x2 - x1) * 0.45);
        const path = document.createElementNS(SVG_NS, "path");
        path.setAttribute("class", "wf-edge-line");
        path.setAttribute("d", `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`);
        const titleEl = document.createElementNS(SVG_NS, "title");
        titleEl.textContent = "Click to remove edge";
        path.appendChild(titleEl);
        path.addEventListener("click", () => {
          draft.edges = draft.edges.filter((ed) => !(ed.from === e.from && ed.to === e.to));
          ctx.renderMain();
        });
        edgesSvg.appendChild(path);
      }
    };
    drawEdges();

    let activeDragCleanup = null;
    ctx.registerCleanup?.(() => {
      if (activeDragCleanup) activeDragCleanup();
    });

    for (const step of draft.steps) {
      const nodeEl = h("div", {
        class: `wf-node${step.id === state.wfSelectedStepId ? " selected" : ""}${step.id === state.wfConnectFromId ? " connecting" : ""}`,
        style: `left:${step.x}px; top:${step.y}px;`,
      });
      const tObj = (state.tools || []).find((x) => x.id === step.tool_id);
      const outPort = h("button", {
        class: "wf-port wf-port-out",
        type: "button",
        title: "Click to connect output to another node",
        onPointerdown: (e) => e.stopPropagation(),
        onClick: (e) => {
          e.stopPropagation();
          state.wfConnectFromId = state.wfConnectFromId === step.id ? "" : step.id;
          ctx.renderMain();
        },
      });
      const inPort = h("button", {
        class: "wf-port wf-port-in",
        type: "button",
        title: state.wfConnectFromId ? "Click to connect incoming edge" : "Input port",
        onPointerdown: (e) => e.stopPropagation(),
        onClick: (e) => {
          e.stopPropagation();
          if (state.wfConnectFromId && state.wfConnectFromId !== step.id) {
            const exists = draft.edges.some((ed) => ed.from === state.wfConnectFromId && ed.to === step.id);
            if (!exists) draft.edges.push({ from: state.wfConnectFromId, to: step.id, transform: "hosts" });
            state.wfConnectFromId = "";
            ctx.renderMain();
          }
        },
      });

      nodeEl.append(
        inPort,
        outPort,
        h("div", { style: "display:flex; align-items:center; gap:6px; margin-bottom:4px;" }, [
          toolIcon(step.tool_id, tObj?.category, 13),
          h("strong", { style: "font-size:calc(12.5px * var(--font-scale)); color:var(--text-dark); overflow:hidden; text-overflow:ellipsis; white-space:nowrap;", text: step.label }),
        ]),
        h("div", { class: "field-help mono", style: "font-size:calc(10.5px * var(--font-scale));", text: `${step.input_mode}` }),
      );

      let dragging = null;
      const onNodeMove = (e) => {
        if (!dragging) return;
        const nx = Math.max(0, Math.min(920, dragging.ox + (e.clientX - dragging.sx)));
        const ny = Math.max(0, Math.min(430, dragging.oy + (e.clientY - dragging.sy)));
        if (Math.abs(nx - dragging.ox) > 3 || Math.abs(ny - dragging.oy) > 3) dragging.moved = true;
        step.x = nx;
        step.y = ny;
        nodeEl.style.left = `${nx}px`;
        nodeEl.style.top = `${ny}px`;
        drawEdges();
      };
      const onNodeUp = () => {
        const wasClick = dragging && !dragging.moved;
        dragging = null;
        activeDragCleanup = null;
        window.removeEventListener("pointermove", onNodeMove);
        window.removeEventListener("pointerup", onNodeUp);
        if (wasClick) ctx.renderMain();
      };
      nodeEl.addEventListener("pointerdown", (e) => {
        if (activeDragCleanup) activeDragCleanup();
        dragging = { sx: e.clientX, sy: e.clientY, ox: step.x, oy: step.y, moved: false };
        state.wfSelectedStepId = step.id;
        activeDragCleanup = () => {
          dragging = null;
          activeDragCleanup = null;
          window.removeEventListener("pointermove", onNodeMove);
          window.removeEventListener("pointerup", onNodeUp);
        };
        window.addEventListener("pointermove", onNodeMove);
        window.addEventListener("pointerup", onNodeUp);
      });

      canvasInner.appendChild(nodeEl);
    }

    // Inspector for selected node
    const sel = draft.steps.find((x) => x.id === state.wfSelectedStepId);
    const inspector = h("div", { class: "panel" });
    if (!sel) {
      inspector.appendChild(h("div", { class: "field-help", text: "Click a node on the canvas to configure it." }));
    } else {
      const tObj = (state.tools || []).find((x) => x.id === sel.tool_id);
      inspector.appendChild(
        h("div", { class: "panel-header" }, [
          h("h3", { class: "panel-title", text: `Node: ${sel.label}` }),
          tObj?.repo_url ? sourceCodeLink(tObj.repo_url, "Code") : null,
        ]),
      );
      if (state.wfConnectFromId) {
        inspector.appendChild(
          h("div", { class: "basic-notice", style: "margin-bottom:10px;" }, [h("span", { text: "Connecting mode: click the LEFT dot of a target node to link." })]),
        );
      }
      inspector.append(
        h("div", { class: "field" }, [
          h("label", { text: "Label" }),
          h("input", { class: "input", type: "text", value: sel.label, onInput: (e) => (sel.label = e.target.value) }),
        ]),
        h("div", { class: "field" }, [
          h("label", { text: "Input Source" }),
          h("select", { class: "select", onChange: (e) => { sel.input_mode = e.target.value; ctx.renderMain(); } }, [
            ["target", "Root Target"],
            ["from_prev_hosts", "Hosts from Upstream"],
            ["from_prev_urls", "URLs from Upstream"],
            ["from_prev_ips", "IPs from Upstream"],
          ].map(([v, l]) => h("option", { value: v, text: l, selected: sel.input_mode === v }))),
        ]),
        h("div", { class: "field" }, [
          h("label", { text: "Max Piped Inputs" }),
          h("input", { class: "input", type: "number", min: 1, max: 200, value: sel.max_inputs, onInput: (e) => (sel.max_inputs = Number(e.target.value) || 50) }),
        ]),
        h("label", { class: "switch-row" }, [
          h("span", { text: "Skip if tool missing" }),
          h("input", { type: "checkbox", checked: Boolean(sel.skip_if_missing), onChange: (e) => (sel.skip_if_missing = e.target.checked) }),
        ]),
        h("label", { class: "switch-row" }, [
          h("span", { text: "Continue chain on error" }),
          h("input", { type: "checkbox", checked: Boolean(sel.continue_on_error), onChange: (e) => (sel.continue_on_error = e.target.checked) }),
        ]),
        h("div", { class: "field-help", style: "margin:8px 0;", text: "Drag nodes to arrange. Click blue right dot → left dot to connect. Click any line to delete." }),
        h("button", {
          class: "btn btn-danger btn-sm",
          type: "button",
          text: "Remove Node",
          onClick: () => {
            draft.steps = draft.steps.filter((x) => x.id !== sel.id);
            draft.edges = draft.edges.filter((ed) => ed.from !== sel.id && ed.to !== sel.id);
            state.wfSelectedStepId = draft.steps[0]?.id || "";
            ctx.renderMain();
          },
        }),
      );
    }

    wrap.appendChild(h("div", { class: "wf-builder-layout" }, [
      h("div", { class: "wf-canvas" }, [canvasInner]),
      inspector,
    ]));
  } else {
    // Runs tab
    const activeRun = state.activeWorkflowRun;
    if (activeRun) {
      wrap.appendChild(h("div", { class: "panel", style: "margin-bottom:14px;" }, [
        h("div", { class: "panel-header" }, [
          h("div", { style: "display:flex; align-items:center; gap:8px; flex-wrap:wrap;" }, [
            h("h3", { class: "panel-title", text: `${activeRun.workflow_name}: ${activeRun.target}` }),
            h("span", { class: `badge ${activeRun.status === "completed" ? "badge-ok" : activeRun.status === "running" ? "badge-info" : "badge-warn"}`, text: activeRun.status }),
            activeRun.duration_s != null ? h("span", { class: "field-help mono", text: `${activeRun.duration_s}s` }) : null,
          ]),
          activeRun.status === "running"
            ? h("button", { class: "btn btn-danger btn-sm", type: "button", text: "Stop", onClick: async () => {
                try {
                  await api(`/api/workflow-runs/${activeRun.id}/stop`, { method: "POST" });
                } catch (e) {
                  toast(e.message, "err");
                }
              } })
            : null,
        ]),
        // Pipeline steps visual status
        h("div", { style: "display:flex; align-items:center; gap:8px; flex-wrap:wrap; margin-bottom:14px;" },
          (activeRun.steps || []).flatMap((s, idx) => {
            const st = activeRun.step_states?.[s.id] || {};
            const cls = st.status === "completed" ? "badge-ok" : st.status === "running" ? "badge-info" : st.status === "failed" ? "badge-err" : st.status === "skipped" ? "badge-warn" : "badge-neutral";
            const box = h("div", {
              class: "panel",
              style: "padding:9px 12px; min-width:140px; cursor:pointer;",
              onClick: () => { state.wfActiveLogStepId = state.wfActiveLogStepId === s.id ? "" : s.id; ctx.renderMain(); },
            }, [
              h("div", { style: "display:flex; justify-content:space-between; gap:6px; align-items:center;" }, [
                h("strong", { style: "font-size:calc(12.5px * var(--font-scale)); color:var(--text-dark);", text: s.label }),
                s.repo_url ? sourceCodeLink(s.repo_url, "src") : null,
              ]),
              h("div", { style: "display:flex; gap:5px; align-items:center; margin-top:4px;" }, [
                h("span", { class: `badge ${cls}`, text: st.status || "queued" }),
                h("span", { class: "field-help mono", text: `${st.output_count || 0} out` }),
              ]),
              st.reason ? h("div", { class: "field-help", text: st.reason }) : null,
            ]);
            return idx > 0 ? [h("span", { class: "wf-arrow", text: "→" }), box] : [box];
          }),
        ),
        state.wfActiveLogStepId && activeRun.step_states?.[state.wfActiveLogStepId]
          ? h("div", { class: "terminal-wrap", style: "min-height:140px; max-height:240px; margin-bottom:14px;" }, [
              h("div", { class: "terminal-toolbar" }, [
                h("div", { class: "terminal-title", text: `Step log · ${activeRun.step_states[state.wfActiveLogStepId].label}` }),
              ]),
              h("pre", {
                id: "wfActiveStepLog",
                "data-step-id": state.wfActiveLogStepId,
                class: "terminal-body",
                text: (activeRun.step_states[state.wfActiveLogStepId].logs || []).join("\n") || "No output yet.",
              }),
            ])
          : null,
        (activeRun.findings || []).length
          ? h("div", { class: "table-wrap" }, [
              h("table", {}, [
                h("thead", {}, [h("tr", {}, ["Finding", "Type", "Found By & Source Code"].map((l) => h("th", { text: l })))]),
                h("tbody", {}, activeRun.findings.slice(0, 200).map((f) => {
                  const tUrl = safeUrl(f.target_url || (typeof f.value === "string" && /^https?:\/\//i.test(f.value) ? f.value : ""));
                  return h("tr", {}, [
                    h("td", { style: "word-break:break-word;" }, [
                      tUrl ? extLink(tUrl, f.value, { small: false }) : h("span", { class: "mono", text: f.value }),
                      f.is_ai_probability && typeof f.probability_pct === "number"
                        ? h("span", { style: "margin-left:6px; display:inline-block;" }, [probBadge(f.probability_pct, { withBar: false })])
                        : null,
                      f.meta ? h("div", { class: "field-help mono", text: f.meta }) : null,
                    ]),
                    h("td", {}, [h("span", { class: "badge badge-neutral", text: f.kind || "—" })]),
                    h("td", {}, [
                      h("span", { class: (f.sources || []).length > 1 ? "badge badge-ok" : "badge badge-neutral", text: (f.sources || []).join(", ") }),
                      f.source_urls?.length ? renderSourceLinksRow(f.source_urls, true) : null,
                    ]),
                  ]);
                })),
              ]),
            ])
          : h("div", { class: "field-help", text: "Waiting for findings from chain steps…" }),
      ]));
    }

    const runs = state.workflowRuns || [];
    if (!runs.length) {
      wrap.appendChild(h("div", { class: "panel empty-state", text: "No workflow chain runs yet. Launch a preset from the first tab." }));
    } else {
      wrap.appendChild(h("div", { class: "table-wrap" }, [
        h("table", {}, [
          h("thead", {}, [h("tr", {}, ["Workflow", "Target", "Steps", "Findings", "Status", "Started", ""].map((l) => h("th", { text: l })))]),
          h("tbody", {}, runs.map((r) => h("tr", {}, [
            h("td", { style: "font-weight:600; color:var(--text-dark);", text: r.workflow_name }),
            h("td", { class: "mono", text: r.target }),
            h("td", { class: "mono", text: `${r.steps_completed ?? 0}/${r.steps_total ?? 0}` }),
            h("td", { class: "mono", text: String(r.findings_count ?? (r.findings || []).length) }),
            h("td", {}, [h("span", { class: `badge ${r.status === "completed" ? "badge-ok" : "badge-neutral"}`, text: r.status })]),
            h("td", { class: "field-help mono", text: formatTimeAgo(r.started_at) }),
            h("td", {}, [
              h("button", {
                class: "btn btn-secondary btn-sm",
                type: "button",
                text: "Open",
                onClick: async () => {
                  try {
                    const full = await api(`/api/workflow-runs/${r.id}`);
                    state.activeWorkflowRun = full.run;
                    state.activeWorkflowRunId = full.run.id;
                    state.wfActiveLogStepId = "";
                    ctx.renderMain();
                  } catch (e) {
                    toast(e.message, "err");
                  }
                },
              }),
            ]),
          ]))),
        ]),
      ]));
    }
  }

  container.appendChild(wrap);
}
