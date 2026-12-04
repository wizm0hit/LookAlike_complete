// Analyst actions, DB-persisted policy controls, STIX/JSON export, sample triggers, and file upload handlers
const SAMPLE = {
  id: "TR-09827",
  host: "apple-verification.test",
  url: "https://secure-login.apple-verification.test/auth/recovery",
  score: 94,
  v: ["CRITICAL", "Targeted Credential Harvesting & Brand Impersonation", "c"],
  t: new Date().toISOString().replace("T", " ").slice(0, 19),
};
const tgt = () => (currentReport ? mapReportToSummary(currentReport) : hist[0] || SAMPLE);

function toast(m) {
  const existing = $("#app-toast");
  if (existing) existing.remove();
  const t = document.createElement("div");
  t.id = "app-toast";
  t.className = "fixed bottom-6 right-6 z-[200] bg-slate-900 text-slate-100 text-xs font-medium px-4 py-3 rounded-lg shadow-2xl border border-slate-700 max-w-sm";
  t.textContent = m;
  document.body.appendChild(t);
  setTimeout(() => t.remove(), 3400);
}

function modal(title, body, copy) {
  const m = document.createElement("div");
  m.className = "fixed inset-0 z-[100] bg-black/70 flex items-start justify-center pt-20 px-4 overflow-auto";
  m.innerHTML = `
    <div class="bg-[#111827] border border-slate-700 rounded-xl shadow-2xl p-5 w-[640px] max-w-full space-y-4">
      <div class="text-base font-semibold text-slate-100">${title}</div>
      <div>${body}</div>
      <div class="flex justify-end gap-2">
        ${copy ? '<button class="mc border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-200 text-xs font-semibold px-4 py-2 rounded-lg">Copy</button>' : ""}
        <button class="mx bg-red-600 hover:bg-red-700 text-white text-xs font-semibold px-4 py-2 rounded-lg">Close</button>
      </div>
    </div>`;
  document.body.appendChild(m);
  m.querySelector(".mx").onclick = () => m.remove();
  m.onclick = (e) => {
    if (e.target === m) m.remove();
  };
  const c = m.querySelector(".mc");
  if (c) {
    c.onclick = () => {
      navigator.clipboard.writeText(copy).then(
        () => toast("Copied to clipboard"),
        () => toast("Copy blocked — select the text manually")
      );
    };
  }
  return m;
}

const pre = (j) =>
  `<pre class="bg-[#0B1120] border border-slate-800 rounded-lg p-3 font-mono text-xs text-slate-200 overflow-auto max-h-80">${esc(j)}</pre>`;

async function savePolicy(domain, policyType, reason) {
  const r = tgt();
  await apiJson("/api/v1/policies", {
    method: "POST",
    body: JSON.stringify({
      domain,
      policy_type: policyType,
      investigation_id: currentReport?.investigation_id || r.id,
      reason,
    }),
  });
  await refreshPoliciesFromDb();
}

function bindReportActions() {
  const rerunBtn = $("#rerun-ollama-btn");
  if (rerunBtn) {
    rerunBtn.onclick = async () => {
      if (!currentReport?.investigation_id) return;
      rerunBtn.disabled = true;
      rerunBtn.textContent = "Generating with Ollama…";
      try {
        const updated = await apiJson(`/api/v1/investigations/${encodeURIComponent(currentReport.investigation_id)}/explain`, {
          method: "POST",
          body: "{}",
        });
        currentReport = updated;
        renderReportIntoDashboard(mapReportToSummary(updated), false);
        toast(
          updated.attack_story?.slm_status === "connected"
            ? "Ollama explanation updated."
            : updated.attack_story?.slm_error || "Ollama unreachable — refreshed grounded summary."
        );
      } catch (e) {
        rerunBtn.disabled = false;
        rerunBtn.textContent = "Re-run with Ollama";
        toast(e.message || "Failed to re-run Ollama explanation");
      }
    };
  }

  const cfgBtn = $("#open-ollama-settings-btn");
  if (cfgBtn) cfgBtn.onclick = () => go("model-performance");

  $$("button[data-report-action]").forEach((btnEl) => {
    btnEl.onclick = async () => {
      const act = btnEl.dataset.reportAction;
      const r = tgt();
      if (act === "quarantine") {
        try {
          await savePolicy(r.host, "QUARANTINED", "Quarantined via LookAlike SOC Dashboard");
          if (currentReport?.investigation_id) {
            await apiJson(`/api/v1/investigations/${encodeURIComponent(currentReport.investigation_id)}/verdict`, {
              method: "PATCH",
              body: JSON.stringify({ verdict: "CONFIRMED_PHISHING", analyst_notes: "Quarantined via dashboard" }),
            });
          }
          toast(`${r.host} quarantined.`);
        } catch (e) {
          toast(e.message);
        }
      } else if (act === "whitelist") {
        try {
          await savePolicy(r.host, "WHITELISTED", "Whitelisted by SOC analyst");
          toast(`${r.host} whitelisted.`);
        } catch (e) {
          toast(e.message);
        }
      } else if (act === "false_positive") {
        try {
          await savePolicy(r.host, "FALSE_POSITIVE", "Marked as false positive");
          if (currentReport?.investigation_id) {
            await apiJson(`/api/v1/investigations/${encodeURIComponent(currentReport.investigation_id)}/verdict`, {
              method: "PATCH",
              body: JSON.stringify({ verdict: "BENIGN_FP", analyst_notes: "Marked as false positive" }),
            });
          }
          toast(`Recorded false positive for ${r.host}.`);
        } catch (e) {
          toast(e.message);
        }
      } else if (act === "escalate") {
        try {
          if (currentReport?.investigation_id) {
            await apiJson(`/api/v1/investigations/${encodeURIComponent(currentReport.investigation_id)}/verdict`, {
              method: "PATCH",
              body: JSON.stringify({ verdict: "ESCALATED", analyst_notes: "Escalated to Tier-2 SOC" }),
            });
          }
          toast(`Investigation ${r.id} escalated.`);
        } catch (e) {
          toast(e.message);
        }
      } else if (act === "export_stix") {
        const invId = currentReport?.investigation_id || hist[0]?.id;
        if (invId && !String(invId).startsWith("TR-")) {
          try {
            const bundle = await apiJson(`/api/v1/investigations/${encodeURIComponent(invId)}/export?format=stix`);
            const j = JSON.stringify(bundle, null, 2);
            modal("STIX 2.1 Bundle", pre(j), j);
            return;
          } catch (_) {}
        }
        const fallback = JSON.stringify(
          {
            type: "bundle",
            spec_version: "2.1",
            objects: [{ type: "indicator", pattern: `[domain-name:value = '${r.host}']`, pattern_type: "stix", confidence: r.score }],
          },
          null,
          2
        );
        modal("STIX 2.1 Bundle", pre(fallback), fallback);
      } else if (act === "export_json") {
        const invId = currentReport?.investigation_id || hist[0]?.id;
        let data = currentReport;
        if (invId && !String(invId).startsWith("TR-")) {
          try {
            data = await apiJson(`/api/v1/investigations/${encodeURIComponent(invId)}/export?format=json`);
          } catch (_) {}
        }
        const j = JSON.stringify(data || tgt(), null, 2);
        modal("Investigation JSON", pre(j), j);
      }
    };
  });
}

const archiveBtn = $("#archive-history-btn");
if (archiveBtn) {
  archiveBtn.onclick = async () => {
    try {
      const res = await apiJson("/api/v1/investigations", { method: "DELETE" });
      hist = [];
      currentReport = null;
      renderScannerEmptyOrLatest();
      toast(`${res.archived_count || 0} investigation(s) cleared.`);
    } catch (e) {
      toast(e.message);
    }
  };
}

const clearViewBtn = $("#clear-results-btn");
if (clearViewBtn) {
  clearViewBtn.onclick = () => {
    currentReport = null;
    setScannerError(null);
    if (cur !== "threat-scanner") go("threat-scanner");
    renderScannerEmptyOrLatest();
    toast("Scanner view cleared.");
  };
}

const execUrlBtn = $("#exec-url-scan-btn");
if (execUrlBtn) {
  execUrlBtn.onclick = () => runScan($("#target-url-input")?.value);
}

const urlInput = $("#target-url-input");
if (urlInput) {
  urlInput.onkeydown = (e) => {
    if (e.key === "Enter") runScan(urlInput.value);
  };
}

const samplePhishBtn = $("#sample-phish-url-btn");
if (samplePhishBtn) {
  samplePhishBtn.onclick = () => {
    switchScannerMode("url");
    runScan("https://secure-login.apple-verification.test/auth/recovery");
  };
}

const sampleBenignBtn = $("#sample-benign-url-btn");
if (sampleBenignBtn) {
  sampleBenignBtn.onclick = () => {
    switchScannerMode("url");
    runScan("https://github.com");
  };
}

const sampleEmailBtn = $("#sample-email-btn");
if (sampleEmailBtn) {
  sampleEmailBtn.onclick = () => {
    switchScannerMode("email");
    const from = $("#email-from-input")?.value || '"Apple Security" <support@account-recovery-notice.test>';
    const subj = $("#email-subject-input")?.value || "Urgent: Your account credentials have been restricted";
    const body = $("#email-body-input")?.value || "";
    const rawEml = `From: ${from}\r\nSubject: ${subj}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n${body}`;
    runEmailScan(rawEml);
  };
}

const emailScanBtn = $("#exec-email-scan-btn");
if (emailScanBtn) {
  emailScanBtn.onclick = () => {
    const from = $("#email-from-input")?.value || "";
    const subj = $("#email-subject-input")?.value || "";
    const body = $("#email-body-input")?.value || "";
    const rawEml =
      body.includes("From:") && body.includes("Subject:")
        ? body
        : `From: ${from}\r\nSubject: ${subj}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n${body}`;
    runEmailScan(rawEml);
  };
}

const uploadEmlBtn = $("#upload-eml-btn");
if (uploadEmlBtn) {
  uploadEmlBtn.onclick = () => {
    const f = document.createElement("input");
    f.type = "file";
    f.accept = ".eml,.txt,message/rfc822";
    f.onchange = () => {
      const file = f.files[0];
      if (!file) return;
      const rd = new FileReader();
      rd.onload = () => {
        const raw = String(rd.result || "");
        const bodyEl = $("#email-body-input");
        if (bodyEl) bodyEl.value = raw;
        runEmailScan(raw);
      };
      rd.readAsText(file);
    };
    f.click();
  };
}

const selectVisualBtn = $("#select-visual-file-btn");
if (selectVisualBtn) {
  selectVisualBtn.onclick = () => {
    const f = document.createElement("input");
    f.type = "file";
    f.onchange = () => {
      const file = f.files[0];
      if (!file) return;
      if (file.type.startsWith("image/")) {
        const landingUrl = ($("#visual-url-input")?.value || "").trim() || null;
        runVisualScan(file, landingUrl);
      } else {
        const rd = new FileReader();
        rd.onload = async () => {
          const us = [
            ...new Set(
              String(rd.result).match(/(https?:\/\/[^\s,"'<>)]+|(?:[a-z0-9-]+\.)+[a-z]{2,}(?:\/[^\s,"'<>)]*)?)/gi) || []
            ),
          ].slice(0, 15);
          if (!us.length) return toast("No URLs found in " + file.name);
          toast(`Scanning ${us.length} URL(s)…`);
          for (const u of us) {
            try {
              await analyzeWithBackend({ target_url: /^[a-z]+:\/\//i.test(u) ? u : `http://${u}` });
            } catch (_) {}
          }
          go("threat-scanner");
          renderScannerEmptyOrLatest();
          toast(`${us.length} URL(s) scanned and saved.`);
        };
        rd.readAsText(file);
      }
    };
    f.click();
  };
}
