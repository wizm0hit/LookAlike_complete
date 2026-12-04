// Multimodal phishing report rendering, Explainable AI (Ollama SLM), and dark SOC views
const SEV_TEXT = {
  c: "text-red-400",
  w: "text-amber-400",
  s: "text-emerald-400",
};

const SEV_HEX = {
  c: "#EF4444",
  w: "#F59E0B",
  s: "#22C55E",
};

const pg = (t, sub, b) =>
  `<div class="max-w-7xl mx-auto px-4 sm:px-8 py-8 space-y-6">
    <div>
      <h1 class="text-2xl sm:text-3xl font-bold tracking-tight text-slate-50">${t}</h1>
      <p class="text-sm text-slate-400 mt-1">${sub}</p>
    </div>
    ${b}
  </div>`;

const bx = (t, b, extra = "") =>
  `<section class="bg-[#111827] border border-slate-800 rounded-xl p-5 sm:p-6 ${extra}">
    ${t ? `<h2 class="text-sm font-semibold text-slate-100 mb-4">${t}</h2>` : ""}
    ${b}
  </section>`;

const btn = (id, t, c = "bg-red-600 hover:bg-red-700 text-white") =>
  `<button id="${id}" type="button" class="${c} text-xs font-semibold px-4 py-2 rounded-lg whitespace-nowrap shrink-0 transition-colors">${t}</button>`;

const bdg = (s, k) => {
  const cls = SEV_TEXT[k] || SEV_TEXT.w;
  return `<span class="font-mono text-xs font-semibold ${cls} tabular-nums">${esc(s)}</span>`;
};

const tbl = (h, rows, rowAttrs = []) =>
  `<div class="overflow-x-auto">
    <table class="w-full text-sm border-collapse">
      <thead>
        <tr class="border-b border-slate-800 text-left text-xs font-semibold text-slate-400">
          ${h.map((x, idx) => `<th class="py-2.5 px-3 ${idx === h.length - 1 ? "text-right" : ""}">${x}</th>`).join("")}
        </tr>
      </thead>
      <tbody class="divide-y divide-slate-800">
        ${rows
          .map(
            (r, rIdx) =>
              `<tr ${rowAttrs[rIdx] || ""} class="hover:bg-slate-800/50 transition-colors">${r
                .map((x, cIdx) => `<td class="py-2.5 px-3 ${cIdx === r.length - 1 ? "text-right" : ""}">${x}</td>`)
                .join("")}</tr>`
          )
          .join("")}
      </tbody>
    </table>
  </div>`;

const rowH = (r) => [
  `<span class="font-mono text-xs font-medium text-slate-300 tabular-nums">${esc(r.id)}</span>`,
  `<span class="font-mono text-xs text-slate-100 break-all">${esc(r.host)}</span>`,
  `<span class="font-mono text-xs font-semibold text-slate-100 tabular-nums">${r.score}/100</span>`,
  bdg(r.v[0], r.v[2]),
  `<span class="font-mono text-xs text-slate-400 tabular-nums">${esc(r.t)}</span>`,
];

function setScannerError(msg) {
  const el = $("#scanner-error-banner");
  if (!el) return;
  if (!msg) {
    el.classList.add("hidden");
    el.textContent = "";
  } else {
    el.classList.remove("hidden");
    el.textContent = msg;
  }
}

function renderScannerLoading(label = "Running multimodal phishing inspection…") {
  const box = $("#live-result");
  if (!box) return;
  box.innerHTML = `
    <div class="bg-[#111827] border border-slate-800 rounded-xl p-6 space-y-5">
      <div class="flex items-center justify-between gap-4">
        <div class="space-y-2 flex-1">
          <div class="text-sm font-semibold text-slate-100">${esc(label)}</div>
          <div class="h-3 w-2/3 bg-slate-800 rounded animate-pulse"></div>
        </div>
        <div class="w-16 h-16 rounded-full bg-slate-800 animate-pulse shrink-0"></div>
      </div>
      <div class="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2 border-t border-slate-800">
        <div class="h-24 bg-slate-800 rounded-lg animate-pulse"></div>
        <div class="h-24 bg-slate-800 rounded-lg animate-pulse"></div>
      </div>
    </div>`;
}

function renderScannerEmptyOrLatest() {
  const box = $("#live-result");
  if (!box) return;
  if (currentReport) {
    renderReportIntoDashboard(mapReportToSummary(currentReport), false);
    return;
  }

  const recentRows = hist.slice(0, 5);
  const recentHtml = recentRows.length
    ? `<div class="pt-5 border-t border-slate-800 space-y-3">
        <div class="flex items-center justify-between">
          <h3 class="text-xs font-semibold text-slate-300">Recent Phishing Investigations</h3>
          <button id="empty-view-all-btn" type="button" class="text-xs font-medium text-red-400 hover:text-red-300 hover:underline">View all in Overview</button>
        </div>
        <div class="divide-y divide-slate-800 border border-slate-800 rounded-lg bg-[#0B1120]">
          ${recentRows
            .map(
              (r) => `<button type="button" data-open-inv="${esc(r.id)}" class="w-full text-left px-4 py-2.5 hover:bg-slate-800/60 flex items-center justify-between gap-4 transition-colors">
                <div class="min-w-0">
                  <div class="font-mono text-xs text-slate-100 truncate">${esc(r.url)}</div>
                  <div class="text-xs text-slate-400 mt-0.5">${esc(r.id)} · ${esc(r.t)}</div>
                </div>
                <div class="flex items-center gap-3 shrink-0 font-mono text-xs tabular-nums">
                  ${bdg(r.v[0], r.v[2])}
                  <span class="font-semibold text-slate-100">${r.score}/100</span>
                </div>
              </button>`
            )
            .join("")}
        </div>
      </div>`
    : "";

  box.innerHTML = `
    <div class="bg-[#111827] border border-slate-800 rounded-xl p-6 space-y-5">
      <div class="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div class="space-y-1 max-w-2xl">
          <h2 class="text-base font-semibold text-slate-100">Ready for Phishing Triage</h2>
          <p class="text-sm text-slate-400">Submit a suspicious URL, raw inbound email, or spoofed login screenshot above to detect lookalike domains, credential harvesting forms, and brand impersonation.</p>
        </div>
        <div class="flex items-center gap-2 shrink-0">
          <button id="empty-run-sample-btn" type="button" class="px-4 py-2 rounded-lg bg-red-600 hover:bg-red-700 text-white text-xs font-semibold whitespace-nowrap shrink-0 transition-colors">Scan Sample Lookalike</button>
          <button id="empty-config-ollama-btn" type="button" class="px-4 py-2 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-200 text-xs font-semibold whitespace-nowrap shrink-0 transition-colors">Configure Ollama</button>
        </div>
      </div>
      ${recentHtml}
    </div>`;

  const sampleBtn = $("#empty-run-sample-btn");
  if (sampleBtn) sampleBtn.onclick = () => runScan($("#target-url-input")?.value || "https://secure-login.apple-verification.test/auth/recovery");
  const cfgBtn = $("#empty-config-ollama-btn");
  if (cfgBtn) cfgBtn.onclick = () => go("model-performance");
  const viewAllBtn = $("#empty-view-all-btn");
  if (viewAllBtn) viewAllBtn.onclick = () => go("overview");

  $$("button[data-open-inv]").forEach((b) => {
    b.onclick = async () => {
      try {
        renderScannerLoading("Loading saved investigation…");
        const { item } = await loadInvestigationById(b.dataset.openInv);
        renderReportIntoDashboard(item, true);
      } catch (e) {
        setScannerError(e.message || "Could not load investigation.");
        renderScannerEmptyOrLatest();
      }
    };
  });
}

function card(item) {
  const report = item.report;
  const k = item.v[2] || "w";
  const c = SEV_HEX[k] || SEV_HEX.w;

  if (!report) {
    return `<div class="bg-[#111827] border border-slate-800 rounded-xl p-5">
      <div class="text-sm font-semibold text-slate-100">${esc(item.id)} — ${esc(item.url)} (${item.score}/100)</div>
    </div>`;
  }

  const tf = report.threat_fusion || {};
  const cb = tf.confidence_boundary || {};
  const radar = tf.radar_metrics || {};
  const nlp = report.nlp_intent || {};
  const dom = report.domain_analysis || {};
  const web = report.web_sandbox || {};
  const vis = report.vision_analysis || {};
  const story = report.attack_story || {};
  const email = report.email_forensics || {};
  const targetDom = dom.primary_target_domain || {};

  const slmStatus = story.slm_status || (story.generator_backend === "ollama_slm" ? "connected" : "fallback_ollama_unreachable");
  const slmModeText =
    story.generator_backend === "ollama_slm"
      ? `Ollama · ${story.model_name || story.ollama_configured_model || "SLM"}`
      : slmStatus === "disabled"
      ? "Disabled · Grounded Deterministic Summary"
      : "Grounded Fallback · Ollama unreachable";
  const slmStatusClass =
    story.generator_backend === "ollama_slm" ? "text-emerald-400" : slmStatus === "disabled" ? "text-slate-400" : "text-amber-400";

  const whyPoints = (story.why_flagged_points || []).length
    ? story.why_flagged_points
    : (tf.signals || []).filter((s) => s.status === "DETECTED").map((s) => `${s.signal_id}: ${s.summary}`);

  const signalsHtml = (tf.signals || [])
    .map((s) => {
      const statusCls =
        s.status === "DETECTED" ? "text-red-400" : s.status === "UNDEFINED" ? "text-amber-400" : "text-emerald-400";
      const rightLabel =
        s.contribution > 0
          ? `<span class="font-mono text-xs font-semibold text-red-400 tabular-nums whitespace-nowrap">+${s.contribution} pts</span>`
          : `<span class="font-mono text-xs text-slate-400 tabular-nums whitespace-nowrap">${esc(s.status)}</span>`;
      return `<div class="py-3 flex items-start justify-between gap-4">
        <div class="min-w-0 space-y-0.5">
          <div class="flex flex-wrap items-center gap-2 text-sm">
            <span class="font-semibold text-slate-100">${esc(s.signal_id)}</span>
            <span class="text-slate-600" aria-hidden="true">·</span>
            <span class="font-mono text-xs text-slate-400">${esc(s.modality)}</span>
            <span class="text-slate-600" aria-hidden="true">·</span>
            <span class="font-mono text-xs font-medium ${statusCls}">${esc(s.status)}</span>
          </div>
          <p class="text-xs text-slate-300 leading-relaxed">${esc(s.summary)}</p>
        </div>
        ${rightLabel}
      </div>`;
    })
    .join("");

  const stagesHtml = (story.stages || [])
    .map((st) => {
      const sk =
        st.severity === "CRITICAL" || st.severity === "HIGH"
          ? "c"
          : st.severity === "MEDIUM" || st.severity === "UNDEFINED"
          ? "w"
          : "s";
      return `<div class="p-3 rounded-lg bg-[#0B1120] border border-slate-800 space-y-1.5">
        <div class="flex items-center justify-between gap-2 text-xs">
          <span class="font-mono text-slate-400 tabular-nums">Stage ${st.stage_number}</span>
          ${bdg(st.severity, sk)}
        </div>
        <div class="text-xs font-semibold text-slate-100">${esc(st.stage_name)}</div>
        <div class="font-mono text-[11px] text-slate-400 break-words leading-relaxed">${esc(st.concrete_evidence)}</div>
      </div>`;
    })
    .join("");

  const radarBars = [
    ["Email Forensics", radar.email_forensics || 0],
    ["Domain Consistency", radar.domain_consistency || 0],
    ["NLP Coercion", radar.nlp_coercion || 0],
    ["Visual Spoofing", radar.visual_spoofing || 0],
    ["Credential Harvesting", radar.credential_harvesting || 0],
  ]
    .map(
      ([lbl, val]) => `<div class="space-y-1">
        <div class="flex justify-between text-xs">
          <span class="text-slate-300">${lbl}</span>
          <span class="font-mono font-semibold text-slate-100 tabular-nums">${val}/100</span>
        </div>
        <div class="h-1.5 bg-slate-800 rounded-full overflow-hidden">
          <div class="h-full rounded-full" style="width:${val}%;background:${val >= 65 ? "#EF4444" : val >= 35 ? "#F59E0B" : "#22C55E"}"></div>
        </div>
      </div>`
    )
    .join("");

  const shotHtml = vis.annotated_screenshot_id
    ? `<section class="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-3">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <h3 class="text-sm font-semibold text-slate-100">Annotated Vision Output</h3>
          <span class="font-mono text-xs text-slate-400">${esc(vis.vision_backend)}${vis.form_classification ? " · Form: " + esc(vis.form_classification) : ""}</span>
        </div>
        <div class="bg-[#0B1120] border border-slate-800 rounded-lg p-3 flex justify-center">
          <img src="/api/v1/investigations/${encodeURIComponent(report.investigation_id)}/screenshot?annotated=true" class="max-h-80 rounded border border-slate-800" alt="Annotated screenshot" referrerpolicy="no-referrer">
        </div>
      </section>`
    : "";

  const formsHtml =
    web.forms && web.forms.length
      ? `<section class="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-3">
          <h3 class="text-sm font-semibold text-slate-100">Inspected DOM Credential Forms (${web.forms.length})</h3>
          <div class="divide-y divide-slate-800">
            ${web.forms
              .map(
                (f) => `<div class="py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div class="font-mono text-slate-200 break-all">
                    <span class="font-semibold">${esc(f.method)}</span> → <span class="text-red-400">${esc(f.resolved_action_url || "(self)")}</span>
                  </div>
                  <div class="flex items-center gap-3 font-mono text-xs">
                    ${f.has_password_input ? '<span class="text-red-400 font-semibold">Password field</span>' : '<span class="text-slate-400">No password</span>'}
                    ${f.is_cross_domain_submission ? '<span class="text-red-400 font-semibold">· Cross-domain sink</span>' : ""}
                  </div>
                </div>`
              )
              .join("")}
          </div>
        </section>`
      : "";

  return `<div class="space-y-6">
    <!-- Primary Threat Verdict & Actions Header -->
    <section class="bg-[#111827] border border-slate-800 rounded-xl p-6 space-y-5">
      <div class="flex flex-col md:flex-row gap-6 md:items-center">
        <div class="relative w-24 h-24 shrink-0">
          <svg viewBox="0 0 36 36" class="w-24 h-24 -rotate-90">
            <circle cx="18" cy="18" r="15.9" fill="none" stroke="#1E293B" stroke-width="3"/>
            <circle cx="18" cy="18" r="15.9" fill="none" stroke="${c}" stroke-width="3" stroke-dasharray="${item.score} 100" stroke-linecap="round"/>
          </svg>
          <div class="absolute inset-0 flex flex-col items-center justify-center">
            <span class="text-2xl font-bold font-mono tabular-nums" style="color:${c}">${item.score}</span>
            <span class="text-[11px] text-slate-400 font-mono">/100</span>
          </div>
        </div>

        <div class="flex-1 min-w-0 space-y-2">
          <div class="flex flex-wrap items-center gap-2 text-xs text-slate-400 font-mono tabular-nums">
            ${bdg(item.v[0], k)}
            <span aria-hidden="true">·</span>
            <span>${esc(item.id)}</span>
            <span aria-hidden="true">·</span>
            <span>Confidence ${Math.round((cb.calibrated_confidence || 0) * 100)}%</span>
            <span aria-hidden="true">·</span>
            <span>${item.ms} ms</span>
            <span aria-hidden="true">·</span>
            <span>${esc(item.t)} UTC</span>
          </div>
          <h2 class="text-xl font-bold text-slate-50">${esc(item.v[1])}</h2>
          <p class="font-mono text-xs text-slate-300 break-all">${esc(item.url)}</p>

          <div class="flex flex-wrap items-center gap-x-6 gap-y-2 pt-2 text-xs text-slate-400 font-mono tabular-nums">
            <span>Vector: <strong class="text-slate-100 font-medium">${esc(report.journey_type)}</strong></span>
            <span>NLP: <strong class="text-slate-100 font-medium">${esc(nlp.present ? nlp.model_backend : "skipped")}</strong></span>
            <span>Web Sandbox: <strong class="text-slate-100 font-medium">${esc(web.capture_status || "UNDEFINED")}</strong></span>
            <span>Domain Entropy: <strong class="text-slate-100 font-medium">${targetDom.subdomain_entropy ?? 0}</strong></span>
          </div>
        </div>
      </div>

      <div class="pt-4 border-t border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <div class="flex flex-wrap items-center gap-2">
          <button type="button" data-report-action="quarantine" class="px-3.5 py-1.5 rounded-lg bg-red-600 hover:bg-red-700 text-white text-xs font-semibold whitespace-nowrap shrink-0 transition-colors">Quarantine Domain</button>
          <button type="button" data-report-action="whitelist" class="px-3.5 py-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-200 text-xs font-semibold whitespace-nowrap shrink-0 transition-colors">Whitelist Entity</button>
          <button type="button" data-report-action="false_positive" class="px-3.5 py-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-200 text-xs font-semibold whitespace-nowrap shrink-0 transition-colors">Mark False Positive</button>
          <button type="button" data-report-action="escalate" class="px-3.5 py-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-200 text-xs font-semibold whitespace-nowrap shrink-0 transition-colors">Escalate Verdict</button>
        </div>
        <div class="flex items-center gap-2">
          <button type="button" data-report-action="export_stix" class="px-3.5 py-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-200 text-xs font-semibold whitespace-nowrap shrink-0 transition-colors">Export STIX 2.1</button>
          <button type="button" data-report-action="export_json" class="px-3.5 py-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-200 text-xs font-semibold whitespace-nowrap shrink-0 transition-colors">View JSON</button>
        </div>
      </div>
    </section>

    <!-- Explainable AI (Ollama SLM) -->
    <section class="bg-[#111827] border border-slate-800 rounded-xl p-6 space-y-4">
      <div class="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-800">
        <div class="space-y-0.5">
          <h3 class="text-sm font-semibold text-slate-100">Explainable AI Phishing Analysis</h3>
          <div class="text-xs font-mono ${slmStatusClass}">${esc(slmModeText)}${story.ollama_base_url ? ` · ${esc(story.ollama_base_url)}` : ""}</div>
        </div>
        <div class="flex items-center gap-2">
          <button id="rerun-ollama-btn" type="button" class="px-3.5 py-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-200 text-xs font-semibold whitespace-nowrap shrink-0 transition-colors">Re-run with Ollama</button>
          <button id="open-ollama-settings-btn" type="button" class="px-3.5 py-1.5 rounded-lg bg-red-600 hover:bg-red-700 text-white text-xs font-semibold whitespace-nowrap shrink-0 transition-colors">Configure Ollama</button>
        </div>
      </div>

      ${
        story.slm_error
          ? `<div class="rounded-lg border border-amber-700/60 bg-amber-950/50 px-3.5 py-2.5 text-xs text-amber-200">
              <span class="font-semibold">Ollama note:</span> ${esc(story.slm_error)}. Showing grounded multi-signal phishing explanation instead.
            </div>`
          : ""
      }

      <p class="text-sm text-slate-200 leading-relaxed">${esc(story.narrative_summary || "")}</p>

      <div class="grid grid-cols-1 md:grid-cols-2 gap-6 pt-2">
        <div class="space-y-2">
          <h4 class="text-xs font-semibold text-slate-300">Why this was flagged</h4>
          <ul class="space-y-1.5 text-xs text-slate-300 list-disc pl-4">
            ${whyPoints.map((pt) => `<li class="leading-relaxed">${esc(pt)}</li>`).join("")}
          </ul>
        </div>
        <div class="space-y-2">
          <h4 class="text-xs font-semibold text-slate-300">Recommended containment actions</h4>
          <ul class="space-y-1.5 text-xs text-slate-300 list-disc pl-4">
            ${(story.recommended_actions || []).map((a) => `<li class="leading-relaxed">${esc(a)}</li>`).join("")}
          </ul>
        </div>
      </div>
    </section>

    <!-- Modality Breakdown & Evidence Confidence Boundary -->
    <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
      <section class="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-3">
        <h3 class="text-sm font-semibold text-slate-100">Phishing Vector Risk Breakdown</h3>
        <div class="space-y-3">${radarBars}</div>
      </section>

      <section class="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-2.5 text-xs text-slate-300">
        <h3 class="text-sm font-semibold text-slate-100 mb-3">Evidence Confidence Boundary</h3>
        <div><span class="text-slate-400">Modalities evaluated:</span> <span class="font-mono text-slate-100">${esc((cb.modalities_evaluated || []).join(", ") || "none")}</span></div>
        <div><span class="text-slate-400">Missing / Undefined:</span> <span class="font-mono text-slate-100">${esc((cb.modalities_missing || []).join(", ") || "none")}</span></div>
        <div><span class="text-slate-400">Corroborated factors (+${tf.corroboration_bonus || 0} pts):</span> <span class="font-mono text-slate-100">${esc((tf.corroborated_factors || []).join(" · ") || "None")}</span></div>
        ${email.present ? `<div><span class="text-slate-400">Email Auth (SPF/DKIM/DMARC):</span> <span class="font-mono text-slate-100">${esc(email.auth?.spf)} / ${esc(email.auth?.dkim)} / ${esc(email.auth?.dmarc)}</span></div>` : ""}
        <p class="text-slate-400 pt-2 border-t border-slate-800 leading-relaxed">${esc(cb.boundary_note || "")}</p>
      </section>
    </div>

    <!-- Signal Evidence Rows -->
    <section class="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-2">
      <h3 class="text-sm font-semibold text-slate-100">Evaluated Phishing Signals (${(tf.signals || []).length})</h3>
      <div class="divide-y divide-slate-800">${signalsHtml}</div>
    </section>

    ${formsHtml}
    ${shotHtml}

    <!-- 7-Stage Attack Story -->
    <section class="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-3">
      <h3 class="text-sm font-semibold text-slate-100">Phishing Kill-Chain Stages</h3>
      <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-7 gap-3">${stagesHtml}</div>
    </section>
  </div>`;
}

function renderReportIntoDashboard(item, scroll = true) {
  const box = $("#live-result");
  if (!box) return;
  box.innerHTML = card(item);
  bindReportActions();
  if (scroll) box.scrollIntoView({ behavior: "smooth", block: "start" });
}

async function runScan(raw) {
  const u = String(raw || "").trim();
  if (!u) {
    setScannerError("Enter a URL or domain to analyze.");
    $("#target-url-input")?.focus();
    return;
  }
  if (/\s/.test(u)) {
    setScannerError("URL cannot contain spaces.");
    $("#target-url-input")?.focus();
    return;
  }
  setScannerError(null);
  const normalized = /^[a-z]+:\/\//i.test(u) ? u : `http://${u}`;
  go("threat-scanner");
  switchScannerMode("url");
  const inp = $("#target-url-input");
  if (inp) inp.value = normalized;
  renderScannerLoading(`Scanning ${normalized}…`);
  try {
    const { item } = await analyzeWithBackend({ target_url: normalized });
    renderReportIntoDashboard(item);
    if (typeof refreshSidebarOllamaStatus === "function") refreshSidebarOllamaStatus();
    toast(`Scan complete: ${item.v[0]} (${item.score}/100)`);
  } catch (e) {
    setScannerError(e.message || "Scan failed");
    renderScannerEmptyOrLatest();
  }
}

async function runEmailScan(rawEml) {
  if (!String(rawEml || "").trim()) {
    setScannerError("Paste email content or upload an .eml file first.");
    return;
  }
  setScannerError(null);
  go("threat-scanner");
  switchScannerMode("email");
  renderScannerLoading("Analyzing email headers, social-engineering intent, and destination URLs…");
  try {
    const { item } = await analyzeWithBackend({ raw_eml: rawEml });
    renderReportIntoDashboard(item);
    if (typeof refreshSidebarOllamaStatus === "function") refreshSidebarOllamaStatus();
    toast(`Email scan complete: ${item.v[0]} (${item.score}/100)`);
  } catch (e) {
    setScannerError(e.message || "Email scan failed");
    renderScannerEmptyOrLatest();
  }
}

async function runVisualScan(file, landingUrl) {
  if (!file) return;
  setScannerError(null);
  go("threat-scanner");
  switchScannerMode("visual");
  renderScannerLoading("Running spoofed login form and brand identity analysis…");
  try {
    const fd = new FormData();
    fd.append("screenshot_file", file);
    if (landingUrl) fd.append("target_url", landingUrl);
    fd.append("enable_web_sandbox", "true");
    fd.append("enable_live_dns", "true");
    fd.append("enable_slm", "true");

    const resp = await fetch("/api/v1/analyze/multipart", { method: "POST", body: fd });
    const report = await resp.json();
    if (!resp.ok) throw new Error(report.detail || "Visual scan failed");
    currentReport = report;
    const item = mapReportToSummary(report);
    hist = [item, ...hist.filter((x) => x.id !== item.id)];
    renderReportIntoDashboard(item);

    const imgEl = $("#visual-preview-img");
    if (imgEl && report.vision_analysis?.annotated_screenshot_id) {
      imgEl.src = `/api/v1/investigations/${encodeURIComponent(report.investigation_id)}/screenshot?annotated=true`;
    }
    const infoEl = $("#visual-preview-info");
    if (infoEl && report.vision_analysis) {
      const v = report.vision_analysis;
      infoEl.innerHTML = `<div class="text-xs font-semibold text-slate-100">Brand: ${esc(v.detected_primary_brand || "None detected")} (${Math.round((v.detected_brand_confidence || 0) * 100)}%) · Form: ${esc(v.form_classification || (v.visual_crp_detected ? "credential_form" : "none"))}</div>
      <p class="text-xs text-slate-400">${esc(v.brand_domain_mismatch_reason || "Vision inference complete and saved.")}</p>`;
    }
    toast(`Visual scan complete: ${item.v[0]} (${item.score}/100)`);
  } catch (e) {
    setScannerError(e.message || "Visual scan failed");
    renderScannerEmptyOrLatest();
  }
}

const V = {
  overview() {
    return pg("Overview", "Phishing investigation history, severity metrics, and quick access to saved reports.", `<div id="ov-body" class="text-sm text-slate-400">Loading investigations…</div>`);
  },
  "brand-intelligence"() {
    return pg(
      "Brand Intelligence",
      "Monitored brand registry, lookalike domain detection, and logo spoofing verification.",
      bx(
        "Check a Domain for Lookalike Impersonation",
        `<div class="flex flex-col sm:flex-row gap-2">
          <input id="br-in" class="flex-1 border border-slate-700 bg-[#0B1120] rounded-lg px-3.5 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-red-500 focus:outline-none" placeholder="e.g. paypa1-secure.com">
          ${btn("br-go", "Check Domain")}
        </div>
        <div id="br-out" class="mt-3 text-sm"></div>`
      ) + '<div id="br-table" class="text-sm text-slate-400">Loading monitored brands…</div>'
    );
  },
  "threat-intelligence"() {
    return pg(
      "Threat Intelligence",
      "Confirmed phishing IOC feed, domain quarantine policies, and STIX 2.1 bundle export.",
      `<div id="ti-body" class="text-sm text-slate-400">Loading threat intelligence…</div>`
    );
  },
  "model-performance"() {
    return pg(
      "Models & Ollama AI",
      "Configure Ollama explanation runtime, adjust risk sensitivity, and inspect active phishing detection models.",
      `<div id="mp-body" class="text-sm text-slate-400">Loading runtime settings and model metrics…</div>`
    );
  },
};

const BIND = {
  async overview() {
    await refreshHistoryFromDb();
    let stats = { total_investigations: hist.length, average_latency_ms: 0, by_severity: {} };
    try {
      stats = await apiJson("/api/v1/investigations/stats");
    } catch (_) {}
    const crit = (stats.by_severity?.CRITICAL || 0) + (stats.by_severity?.HIGH || 0);
    const susp = stats.by_severity?.MEDIUM || 0;
    const avgScore = hist.length ? Math.round(hist.reduce((a, r) => a + r.score, 0) / hist.length) : 0;

    let filterQuery = "";
    let filterSev = "ALL";

    const renderOverviewTable = () => {
      const filtered = hist.filter((r) => {
        const matchesSev = filterSev === "ALL" || String(r.v[0]).toUpperCase() === filterSev;
        const q = filterQuery.trim().toLowerCase();
        const matchesQ = !q || r.host.toLowerCase().includes(q) || r.url.toLowerCase().includes(q) || r.id.toLowerCase().includes(q);
        return matchesSev && matchesQ;
      });
      const wrap = $("#ov-table-wrap");
      if (!wrap) return;
      if (!filtered.length) {
        wrap.innerHTML = `<div class="py-8 text-center space-y-3">
          <p class="text-sm text-slate-400">${hist.length ? "No investigations match your current filter." : "No phishing investigations recorded yet."}</p>
          ${btn("ov-empty-scan", hist.length ? "Clear Filters" : "Run First Scan")}
        </div>`;
        const b = $("#ov-empty-scan");
        if (b) {
          b.onclick = hist.length
            ? () => {
                filterQuery = "";
                filterSev = "ALL";
                $("#ov-search").value = "";
                $$("button[data-ov-sev]").forEach((x) => {
                  const act = x.dataset.ovSev === "ALL";
                  x.className = `px-3 py-1.5 rounded-md text-xs whitespace-nowrap shrink-0 ${act ? "bg-red-600 text-white font-semibold" : "text-slate-300 hover:text-white font-medium"}`;
                });
                renderOverviewTable();
              }
            : quick;
        }
        return;
      }
      wrap.innerHTML = tbl(
        ["ID", "Target", "Score", "Severity", "Timestamp"],
        filtered.slice(0, 25).map(rowH),
        filtered.slice(0, 25).map((r) => `data-inv-row="${esc(r.id)}" style="cursor:pointer"`)
      );
      $$("tr[data-inv-row]").forEach((tr) => {
        tr.onclick = async () => {
          try {
            const { item } = await loadInvestigationById(tr.dataset.invRow);
            go("threat-scanner");
            renderReportIntoDashboard(item, true);
          } catch (e) {
            toast(e.message || "Failed to load investigation");
          }
        };
      });
    };

    $("#ov-body").innerHTML = `
      <div class="grid grid-cols-2 lg:grid-cols-4 gap-4">
        ${[
          ["Total Scans", stats.total_investigations],
          ["Critical & High", crit],
          ["Medium Risk", susp],
          ["Avg Threat Score", `${avgScore}/100`],
        ]
          .map(
            ([label, val]) => `<div class="bg-[#111827] border border-slate-800 rounded-xl p-5">
              <div class="text-xs font-medium text-slate-400">${label}</div>
              <div class="text-2xl sm:text-3xl font-bold font-mono text-slate-50 mt-1 tabular-nums">${val}</div>
            </div>`
          )
          .join("")}
      </div>
      ${bx(
        "Investigation History",
        `<div class="flex flex-col md:flex-row md:items-center justify-between gap-3 mb-4">
          <input id="ov-search" type="text" placeholder="Filter by domain, URL, or ID…" class="w-full md:w-72 border border-slate-700 bg-[#0B1120] rounded-lg px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-red-500 focus:outline-none">
          <div class="inline-flex flex-wrap items-center gap-1 p-1 bg-slate-950 rounded-lg border border-slate-800">
            ${["ALL", "CRITICAL", "HIGH", "MEDIUM", "BENIGN"]
              .map(
                (s) =>
                  `<button type="button" data-ov-sev="${s}" class="px-3 py-1.5 rounded-md text-xs whitespace-nowrap shrink-0 ${
                    s === "ALL" ? "bg-red-600 text-white font-semibold" : "text-slate-300 hover:text-white font-medium"
                  }">${s === "ALL" ? "All" : s.charAt(0) + s.slice(1).toLowerCase()}</button>`
              )
              .join("")}
          </div>
        </div>
        <div id="ov-table-wrap"></div>`
      )}`;

    $("#ov-search").oninput = (e) => {
      filterQuery = e.target.value;
      renderOverviewTable();
    };
    $$("button[data-ov-sev]").forEach((b) => {
      b.onclick = () => {
        filterSev = b.dataset.ovSev;
        $$("button[data-ov-sev]").forEach((x) => {
          const act = x.dataset.ovSev === filterSev;
          x.className = `px-3 py-1.5 rounded-md text-xs whitespace-nowrap shrink-0 ${
            act ? "bg-red-600 text-white font-semibold" : "text-slate-300 hover:text-white font-medium"
          }`;
        });
        renderOverviewTable();
      };
    });
    renderOverviewTable();
  },

  async "brand-intelligence"() {
    const runCheck = async () => {
      const val = ($("#br-in").value || "").trim();
      if (!val) {
        $("#br-out").innerHTML = `<span class="text-amber-400 text-xs">Enter a domain or URL to check.</span>`;
        return;
      }
      try {
        const d = await apiJson("/api/v1/domain/check", {
          method: "POST",
          body: JSON.stringify({ domain_or_url: val }),
        });
        if (d.typosquat_match && d.typosquat_match.is_lookalike) {
          $("#br-out").innerHTML = `${bdg(`LOOKALIKE (${d.typosquat_match.technique.toUpperCase()})`, "c")} <span class="text-slate-200 ml-2"><strong>${esc(d.registered_domain)}</strong> impersonates <strong>${esc(d.typosquat_match.target_brand)}</strong> (official: ${esc(d.typosquat_match.official_domain)}, risk ${Math.round(d.domain_risk_score * 100)}%).</span>`;
        } else {
          $("#br-out").innerHTML = `${bdg(d.domain_risk_score >= 0.35 ? "SUSPICIOUS" : "NO LOOKALIKE", d.domain_risk_score >= 0.35 ? "w" : "s")} <span class="text-slate-200 ml-2">${esc(d.registered_domain || d.host)} · flags: ${esc((d.flags || []).join(", ") || "none")}</span>`;
        }
      } catch (e) {
        $("#br-out").innerHTML = `<span class="text-red-400">${esc(e.message)}</span>`;
      }
    };
    $("#br-go").onclick = runCheck;
    $("#br-in").onkeydown = (e) => {
      if (e.key === "Enter") runCheck();
    };
    try {
      const data = await apiJson("/api/v1/brands");
      $("#br-table").innerHTML = bx(
        "Monitored Brand Registry",
        tbl(
          ["Brand", "Official Domains", "Impersonation Hits"],
          data.brands.map((b) => [
            `<span class="font-medium text-slate-100">${esc(b.name)}</span>`,
            `<span class="font-mono text-xs text-slate-400">${esc(b.official_domains.slice(0, 3).join(", "))}</span>`,
            `<span class="font-mono font-semibold text-slate-100 tabular-nums">${b.impersonation_hits}</span>`,
          ])
        )
      );
    } catch (e) {
      $("#br-table").innerHTML = bx("Monitored Brand Registry", `<p class="text-sm text-red-400">${esc(e.message)}</p>`);
    }
  },

  async "threat-intelligence"() {
    await refreshHistoryFromDb();
    await refreshPoliciesFromDb();
    const ioc = hist.filter((r) => r.score >= 45);
    let stixPreview = "";
    if (currentReport && currentReport.investigation_id) {
      try {
        stixPreview = JSON.stringify(
          await apiJson(`/api/v1/investigations/${encodeURIComponent(currentReport.investigation_id)}/export?format=stix`),
          null,
          2
        );
      } catch (_) {}
    }
    if (!stixPreview) {
      stixPreview = JSON.stringify(
        {
          type: "bundle",
          spec_version: "2.1",
          objects: ioc.map((r) => ({
            type: "indicator",
            pattern: `[domain-name:value = '${r.host}']`,
            labels: [r.v[0].toLowerCase()],
            confidence: r.score,
          })),
        },
        null,
        2
      );
    }

    const policiesHtml = policyRowsCache.length
      ? tbl(
          ["Domain", "Policy", "Reason", "Action"],
          policyRowsCache.map((p) => [
            `<span class="font-mono text-xs text-slate-100">${esc(p.domain)}</span>`,
            bdg(p.policy_type, p.policy_type === "QUARANTINED" ? "c" : p.policy_type === "WHITELISTED" ? "s" : "w"),
            `<span class="text-xs text-slate-400">${esc(p.reason || "—")}</span>`,
            `<button type="button" data-del-policy="${esc(p.domain)}" class="text-xs font-semibold text-red-400 hover:text-red-300 hover:underline">Remove</button>`,
          ])
        )
      : `<p class="text-sm text-slate-400">No domain policies saved yet. Use Quarantine, Whitelist, or False Positive on any scan report.</p>`;

    $("#ti-body").innerHTML =
      bx(
        "Phishing IOC Feed (Score ≥ 45)",
        ioc.length
          ? tbl(
              ["Indicator", "Type", "Score", "Severity"],
              ioc.map((r) => [
                `<span class="font-mono text-xs text-slate-100">${esc(r.host)}</span>`,
                `<span class="text-xs text-slate-400">domain</span>`,
                `<span class="font-mono text-xs font-semibold text-slate-100 tabular-nums">${r.score}/100</span>`,
                bdg(r.v[0], r.v[2]),
              ])
            )
          : '<p class="text-sm text-slate-400">No high-risk phishing indicators recorded yet.</p>'
      ) +
      bx("Domain Policy Rules", policiesHtml) +
      bx(
        "STIX 2.1 Bundle Preview",
        `<div class="flex justify-end mb-2">
          <button id="copy-stix-btn" type="button" class="px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-200 text-xs font-semibold">Copy Bundle</button>
        </div>
        <pre class="bg-[#0B1120] border border-slate-800 rounded-lg p-4 font-mono text-xs text-slate-200 overflow-x-auto max-h-80">${esc(stixPreview)}</pre>`
      );

    $("#copy-stix-btn").onclick = () => {
      navigator.clipboard.writeText(stixPreview).then(
        () => toast("STIX 2.1 bundle copied"),
        () => toast("Copy blocked by browser")
      );
    };

    $$("button[data-del-policy]").forEach((b) => {
      b.onclick = async () => {
        try {
          await apiJson(`/api/v1/policies/${encodeURIComponent(b.dataset.delPolicy)}`, { method: "DELETE" });
          toast(`Removed policy for ${b.dataset.delPolicy}`);
          BIND["threat-intelligence"]();
        } catch (e) {
          toast(e.message || "Failed to remove policy");
        }
      };
    });
  },

  async "model-performance"() {
    try {
      const [settings, metrics] = await Promise.all([apiJson("/api/v1/settings"), apiJson("/api/v1/models/metrics")]);
      const ollama = metrics.ollama || {};

      const renderOllamaStatusBox = (res) => {
        const box = $("#ollama-test-result");
        if (!box) return;
        if (!res.reachable) {
          box.className = "rounded-lg border border-amber-700/60 bg-amber-950/50 p-3.5 text-xs text-amber-200 space-y-1";
          box.innerHTML = `<div class="font-semibold">Ollama unreachable at ${esc(res.base_url || settings.ollama_base_url)}</div>
            <div>Error: ${esc(res.error || "Connection refused")}. While offline, LookAlike automatically uses deterministic multi-signal explanations.</div>`;
        } else {
          const avail = (res.models_available || []).map((m) => `<button type="button" data-pick-model="${esc(m)}" class="font-mono text-xs text-emerald-300 hover:underline mr-3">${esc(m)}</button>`).join("");
          box.className = "rounded-lg border border-emerald-700/60 bg-emerald-950/50 p-3.5 text-xs text-emerald-200 space-y-1.5";
          box.innerHTML = `<div class="font-semibold">Connected to Ollama at ${esc(res.base_url)} (${res.model_ready ? `model '${esc(res.model)}' ready` : `model '${esc(res.model)}' not pulled yet`})</div>
            ${avail ? `<div>Available models (click to select): ${avail}</div>` : "<div>No models pulled in Ollama yet. Run <code class='font-mono'>ollama pull qwen2.5:3b</code>.</div>"}`;
          $$("button[data-pick-model]").forEach((mb) => {
            mb.onclick = () => {
              const inp = $("#cfg-ollama-model");
              if (inp) inp.value = mb.dataset.pickModel;
            };
          });
        }
      };

      $("#mp-body").innerHTML =
        bx(
          "Ollama Explanation AI Configuration",
          `<div class="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div class="space-y-1.5">
              <label for="cfg-ollama-url" class="block text-xs font-semibold text-slate-300">Ollama Base URL</label>
              <input id="cfg-ollama-url" type="text" value="${esc(settings.ollama_base_url || "http://localhost:11434")}" class="w-full border border-slate-700 bg-[#0B1120] rounded-lg px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-red-500 focus:outline-none" placeholder="http://localhost:11434">
            </div>
            <div class="space-y-1.5">
              <label for="cfg-ollama-model" class="block text-xs font-semibold text-slate-300">Ollama Model Name</label>
              <input id="cfg-ollama-model" type="text" value="${esc(settings.ollama_model || "qwen2.5:3b")}" class="w-full border border-slate-700 bg-[#0B1120] rounded-lg px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-red-500 focus:outline-none" placeholder="qwen2.5:3b">
            </div>
            <div class="space-y-1.5">
              <label for="cfg-ollama-timeout" class="block text-xs font-semibold text-slate-300">Request Timeout (seconds)</label>
              <input id="cfg-ollama-timeout" type="number" min="10" max="300" step="5" value="${settings.slm_timeout_seconds ?? 60}" class="w-full border border-slate-700 bg-[#0B1120] rounded-lg px-3 py-2 font-mono text-xs text-slate-100 tabular-nums focus:border-red-500 focus:outline-none">
            </div>
          </div>
          <div class="grid grid-cols-1 md:grid-cols-2 gap-4 mt-4 items-center">
            <label class="inline-flex items-center gap-2.5 text-xs font-medium text-slate-300 cursor-pointer">
              <input id="cfg-slm-enabled" type="checkbox" ${settings.slm_enabled ? "checked" : ""} class="rounded border-slate-600 bg-[#0B1120] text-red-600 focus:ring-red-500">
              <span>Enable Ollama Explanation AI on scans</span>
            </label>
            <div class="space-y-1">
              <div class="flex justify-between text-xs text-slate-300">
                <label for="cfg-sensitivity" class="font-medium">Risk Sensitivity Offset</label>
                <span id="cfg-sensitivity-val" class="font-mono font-semibold tabular-nums text-slate-100">${settings.sensitivity_offset ?? 0}</span>
              </div>
              <input id="cfg-sensitivity" type="range" min="-5" max="5" step="1" value="${settings.sensitivity_offset ?? 0}" class="w-full accent-red-600">
            </div>
          </div>
          <div class="flex flex-wrap items-center gap-2 mt-5">
            ${btn("cfg-save-test", "Save & Test Ollama")}
            ${btn("cfg-test-only", "Test Connection", "border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-200")}
          </div>
          <div id="ollama-test-result" class="mt-4"></div>`
        ) +
        bx(
          "Phishing Detection & Reasoning Engines",
          tbl(
            ["Engine", "Role", "Benchmark / Endpoint", "Status"],
            metrics.models.map((m) => {
              const statsTxt = m.f1_score
                ? `Acc ${(m.accuracy * 100).toFixed(2)}% · F1 ${(m.f1_score * 100).toFixed(2)}%`
                : m.map50
                ? `P ${m.precision} · R ${m.recall} · mAP@50 ${m.map50}`
                : `${m.dataset || (m.modalities ? `${m.modalities.length} modalities` : "Active")}`;
              return [
                `<span class="font-semibold text-slate-100">${esc(m.name)}</span>`,
                `<span class="text-xs text-slate-400">${esc(m.role)}</span>`,
                `<span class="font-mono text-xs text-slate-300 tabular-nums">${esc(statsTxt)}</span>`,
                bdg(m.active ? "ACTIVE" : "STANDBY", m.active ? "s" : "w"),
              ];
            })
          )
        );

      renderOllamaStatusBox(ollama);

      $("#cfg-sensitivity").oninput = (e) => {
        $("#cfg-sensitivity-val").textContent = e.target.value;
      };

      $("#cfg-test-only").onclick = async () => {
        const res = await apiJson("/api/v1/ollama/test", {
          method: "POST",
          body: JSON.stringify({
            ollama_base_url: $("#cfg-ollama-url").value.trim(),
            ollama_model: $("#cfg-ollama-model").value.trim(),
          }),
        });
        renderOllamaStatusBox(res);
      };

      $("#cfg-save-test").onclick = async () => {
        try {
          await apiJson("/api/v1/settings", {
            method: "PATCH",
            body: JSON.stringify({
              slm_enabled: $("#cfg-slm-enabled").checked,
              ollama_base_url: $("#cfg-ollama-url").value.trim(),
              ollama_model: $("#cfg-ollama-model").value.trim(),
              slm_timeout_seconds: Number($("#cfg-ollama-timeout").value),
              sensitivity_offset: Number($("#cfg-sensitivity").value),
            }),
          });
          const res = await apiJson("/api/v1/ollama/test", { method: "POST", body: "{}" });
          renderOllamaStatusBox(res);
          if (typeof refreshSidebarOllamaStatus === "function") refreshSidebarOllamaStatus();
          toast(res.reachable ? "Ollama connected and settings saved." : "Settings saved (Ollama currently unreachable).");
        } catch (e) {
          toast(e.message || "Failed to save settings");
        }
      };
    } catch (e) {
      $("#mp-body").innerHTML = bx("Error", esc(e.message));
    }
  },
};
