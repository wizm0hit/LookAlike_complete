// Unified LookAlike Frontend State, API Helpers, and Multimodal Report Adapter
const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];
const esc = (s) =>
  String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

let hist = [];
let cur = "threat-scanner";
let currentReport = null;
let policyCache = { QUARANTINED: [], WHITELISTED: [], FALSE_POSITIVE: [] };
let policyRowsCache = [];

async function apiJson(url, opts = {}) {
  const resp = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts,
  });
  let data = {};
  try {
    data = await resp.json();
  } catch (_) {}
  if (!resp.ok) {
    throw new Error(data.detail || data.error || `API error (${resp.status})`);
  }
  return data;
}

function severityKey(sev) {
  const s = String(sev || "").toUpperCase();
  if (s === "CRITICAL" || s === "HIGH") return "c";
  if (s === "MEDIUM" || s === "LOW" || s === "SUSPICIOUS") return "w";
  return "s";
}

function extractHostClient(raw) {
  try {
    const u = /^[a-z]+:\/\//i.test(raw) ? raw : `http://${raw}`;
    return new URL(u).hostname.toLowerCase();
  } catch (_) {
    return String(raw || "").trim().toLowerCase();
  }
}

function mapReportToSummary(report) {
  const tf = report.threat_fusion || {};
  const dom = report.domain_analysis || {};
  const web = report.web_sandbox || {};
  const primary = dom.primary_target_domain || dom.sender_domain_detail || {};
  const targetUrl =
    web.final_url ||
    web.initial_url ||
    primary.url_or_domain ||
    (report.email_forensics && report.email_forensics.subject) ||
    "Artifact";
  const host =
    web.final_host ||
    primary.registered_domain ||
    primary.host ||
    extractHostClient(targetUrl) ||
    "artifact";
  return {
    id: report.investigation_id,
    url: targetUrl,
    host,
    score: tf.threat_score ?? 0,
    v: [tf.severity || "BENIGN", tf.primary_classification || "Assessment Complete", severityKey(tf.severity)],
    ms: Math.round(report.total_latency_ms || 0),
    t: String(report.created_at || new Date().toISOString()).replace("T", " ").slice(0, 19),
    verdict: report.verdict || "PENDING_TRIAGE",
    journey: report.journey_type || "",
    report,
  };
}

async function refreshHistoryFromDb() {
  try {
    const rows = await apiJson("/api/v1/investigations?limit=50");
    hist = rows.map((r) => ({
      id: r.investigation_id,
      url: r.subject_or_target,
      host: extractHostClient(r.subject_or_target) || r.subject_or_target,
      score: r.threat_score,
      v: [r.severity, r.primary_classification, severityKey(r.severity)],
      ms: Math.round(r.total_latency_ms || 0),
      t: String(r.created_at || "").replace("T", " ").slice(0, 19),
      verdict: r.verdict,
      journey: r.journey_type,
      report: currentReport && currentReport.investigation_id === r.investigation_id ? currentReport : null,
    }));
  } catch (_) {}
}

async function refreshPoliciesFromDb() {
  try {
    const rows = await apiJson("/api/v1/policies");
    policyRowsCache = rows;
    policyCache = { QUARANTINED: [], WHITELISTED: [], FALSE_POSITIVE: [] };
    rows.forEach((p) => {
      if (policyCache[p.policy_type]) policyCache[p.policy_type].push(p.domain);
    });
  } catch (_) {}
}

async function loadInvestigationById(invId) {
  const report = await apiJson(`/api/v1/investigations/${encodeURIComponent(invId)}`);
  currentReport = report;
  const item = mapReportToSummary(report);
  hist = [item, ...hist.filter((x) => x.id !== item.id)];
  return { report, item };
}

async function analyzeWithBackend(payload) {
  const body = {
    enable_web_sandbox: true,
    enable_live_dns: true,
    enable_slm: true,
    ...payload,
  };
  const report = await apiJson("/api/v1/analyze", {
    method: "POST",
    body: JSON.stringify(body),
  });
  currentReport = report;
  const item = mapReportToSummary(report);
  hist = [item, ...hist.filter((x) => x.id !== item.id)];
  return { report, item };
}
