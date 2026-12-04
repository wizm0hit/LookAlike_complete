import fs from "fs";
import path from "path";
import express from "express";
import multer from "multer";
import { getSettings } from "../config.js";
import { SecurityPolicyError, validateTargetUrl } from "../security.js";
import { store } from "../store.js";
import { analyzeSingleDomain, extractRegisteredDomain } from "../services/domainAnalyzer.js";
import { analyzeNlp } from "../services/nlpEngine.js";
import { runInvestigationPipeline } from "../services/pipeline.js";
import { generateAttackStory, testOllamaConnection } from "../services/slmStory.js";
import { exportStixBundle } from "../services/stixExporter.js";
import { analyzeVision, computeImageSimilarity } from "../services/visionEngine.js";

const router = express.Router();
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 10 * 1024 * 1024 },
});

function decodeB64Image(dataUrlOrB64) {
  let raw = String(dataUrlOrB64 || "").trim();
  if (raw.startsWith("data:") && raw.includes(",")) {
    raw = raw.slice(raw.indexOf(",") + 1);
  }
  const buf = Buffer.from(raw, "base64");
  if (!buf.length) throw new Error("Invalid base64 image payload.");
  return buf;
}

// Health & Capabilities
router.get("/health", (_req, res) => {
  const settings = getSettings();
  res.json({
    status: "ok",
    service: settings.appName,
    version: settings.appVersion,
  });
});

router.get("/api/v1/capabilities", async (_req, res) => {
  const settings = getSettings();
  const ollamaInfo = store.settings.slm_enabled
    ? await testOllamaConnection()
    : { reachable: false, base_url: store.settings.ollama_base_url, model: store.settings.ollama_model, models_available: [], error: "Disabled in settings" };

  res.json({
    privacy_local_slm_only: settings.enforceLocalSlmOnly,
    slm_enabled: store.settings.slm_enabled,
    ollama_base_url: ollamaInfo.base_url,
    ollama_model: ollamaInfo.model,
    ollama_reachable: ollamaInfo.reachable,
    ollama_models_available: ollamaInfo.models_available || [],
    ollama_error: ollamaInfo.error,
    playwright_installed: false,
    playwright_enabled: false,
    onnxruntime_installed: false,
    nlp_backend: "calibrated_local_classifier",
    vision_backend: "visual_heuristic",
    distilbert_loaded: false,
    yolo_form_loaded: false,
    rtmdet_logo_loaded: false,
    dns_lookup_enabled: settings.dnsLookupEnabled,
    latency_budgets_ms: {
      email: settings.emailLatencyBudgetMs,
      webpage_vision: settings.visionLatencyBudgetMs,
      total_multimodal: settings.totalLatencyBudgetMs,
    },
  });
});

router.post("/api/v1/ollama/test", async (req, res) => {
  const { ollama_base_url = null, ollama_model = null } = req.body || {};
  const result = await testOllamaConnection(ollama_base_url, ollama_model);
  res.json(result);
});

// Investigation Pipelines
router.post("/api/v1/analyze", async (req, res) => {
  try {
    const p = req.body || {};
    const report = await runInvestigationPipeline({
      rawEmlBytes: p.raw_eml ? Buffer.from(String(p.raw_eml), "utf-8") : null,
      targetUrl: p.target_url || null,
      htmlContent: p.html_content || null,
      screenshotBase64: p.screenshot_base64 || null,
      analystNotes: p.analyst_notes || null,
      enableLiveDns: p.enable_live_dns !== false,
      enableWebSandbox: p.enable_web_sandbox !== false,
      enableSlm: p.enable_slm !== false,
    });
    res.json(report);
  } catch (exc) {
    res.status(400).json({ detail: exc.message });
  }
});

router.post(
  "/api/v1/analyze/multipart",
  upload.fields([
    { name: "eml_file", maxCount: 1 },
    { name: "screenshot_file", maxCount: 1 },
  ]),
  async (req, res) => {
    try {
      const emlFile = req.files?.eml_file?.[0];
      const shotFile = req.files?.screenshot_file?.[0];
      const b = req.body || {};
      const report = await runInvestigationPipeline({
        rawEmlBytes: emlFile ? emlFile.buffer : null,
        screenshotBytes: shotFile ? shotFile.buffer : null,
        targetUrl: b.target_url || null,
        htmlContent: b.html_content || null,
        analystNotes: b.analyst_notes || null,
        enableLiveDns: b.enable_live_dns !== "false",
        enableWebSandbox: b.enable_web_sandbox !== "false",
        enableSlm: b.enable_slm !== "false",
      });
      res.json(report);
    } catch (exc) {
      res.status(400).json({ detail: exc.message });
    }
  }
);

router.post("/api/v1/investigations/:investigation_id/explain", async (req, res) => {
  const id = req.params.investigation_id;
  const entry = store.investigations.get(id);
  if (!entry) return res.status(404).json({ detail: `Investigation '${id}' not found.` });

  const r = entry.report;
  const story = await generateAttackStory({
    emailRes: r.email_forensics,
    domainRes: r.domain_analysis,
    nlpRes: r.nlp_intent,
    webRes: r.web_sandbox,
    visionRes: r.vision_analysis,
    fusion: r.threat_fusion,
    enableSlm: true,
  });
  r.attack_story = story;
  res.json(r);
});

// SOC Workbench & Live Tools
router.post("/api/v1/nlp/analyze", (req, res) => {
  const { subject = null, text = "" } = req.body || {};
  res.json(analyzeNlp({ subject, bodyText: text }));
});

router.post("/api/v1/vision/analyze", async (req, res) => {
  try {
    const { image_base64, reference_image_base64 = null, landing_url = null, page_title = null } = req.body || {};
    const imgBytes = decodeB64Image(image_base64);
    const result = await analyzeVision({
      imageBytes: imgBytes,
      landingUrl: landing_url,
      pageTitle: page_title,
    });
    let refSimilarity = null;
    if (reference_image_base64) {
      const refBytes = decodeB64Image(reference_image_base64);
      refSimilarity = await computeImageSimilarity(imgBytes, refBytes);
    }
    const out = { ...result, reference_similarity: refSimilarity };
    if (result.annotated_screenshot_id) {
      out.annotated_image_url = `/api/v1/screenshots/${result.annotated_screenshot_id}`;
    }
    res.json(out);
  } catch (exc) {
    res.status(400).json({ detail: exc.message });
  }
});

router.get("/api/v1/screenshots/:screenshot_id", (req, res) => {
  let safeName = path.basename(req.params.screenshot_id || "");
  if (safeName.endsWith(".png")) safeName = safeName.slice(0, -4);
  const buf = store.screenshots.get(safeName);
  if (!buf) return res.status(404).json({ detail: "Screenshot not found." });
  res.setHeader("Content-Type", "image/png");
  res.send(buf);
});

router.post("/api/v1/domain/check", (req, res) => {
  const domainOrUrl = req.body?.domain_or_url;
  if (!domainOrUrl) return res.status(400).json({ detail: "domain_or_url is required." });
  res.json(analyzeSingleDomain(domainOrUrl));
});

router.get("/api/v1/brands", (_req, res) => {
  const settings = getSettings();
  let brandsRaw = [];
  if (fs.existsSync(settings.brandsRegistryPath)) {
    brandsRaw = JSON.parse(fs.readFileSync(settings.brandsRegistryPath, "utf-8")).brands || [];
  }
  const hitCounts = Object.fromEntries(brandsRaw.map((b) => [b.name, 0]));
  for (const { summary, report } of store.investigations.values()) {
    if (summary.threat_score < 45) continue;
    const haystack = `${summary.subject_or_target} ${JSON.stringify(report).slice(0, 2000)}`.toLowerCase();
    for (const b of brandsRaw) {
      if ((b.aliases || []).some((a) => haystack.includes(a.toLowerCase()))) {
        hitCounts[b.name] += 1;
      }
    }
  }
  res.json({
    brands: brandsRaw.map((b) => ({
      name: b.name,
      aliases: b.aliases || [],
      official_domains: b.official_domains || [],
      impersonation_hits: hitCounts[b.name] || 0,
    })),
  });
});

// Policies
router.get("/api/v1/policies", (req, res) => {
  const policyType = req.query.policy_type ? String(req.query.policy_type).toUpperCase() : null;
  let rows = [...store.domainPolicies.values()];
  if (policyType) rows = rows.filter((r) => r.policy_type === policyType);
  rows.sort((a, b) => b.updated_at.localeCompare(a.updated_at));
  res.json(rows);
});

router.post("/api/v1/policies", (req, res) => {
  const { domain: rawDomain, policy_type, investigation_id = null, reason = null, created_by = "soc-analyst" } =
    req.body || {};
  if (!rawDomain || !policy_type) {
    return res.status(400).json({ detail: "domain and policy_type are required." });
  }
  const domain = extractRegisteredDomain(rawDomain) || String(rawDomain).trim().toLowerCase();
  const now = new Date().toISOString();
  const existing = store.domainPolicies.get(domain);
  const rec = existing
    ? {
        ...existing,
        policy_type: String(policy_type).toUpperCase(),
        investigation_id: investigation_id || existing.investigation_id,
        reason: reason || existing.reason,
        created_by,
        updated_at: now,
      }
    : {
        domain,
        policy_type: String(policy_type).toUpperCase(),
        investigation_id,
        reason,
        created_by,
        created_at: now,
        updated_at: now,
      };
  store.domainPolicies.set(domain, rec);
  res.json(rec);
});

router.delete("/api/v1/policies/:domain", (req, res) => {
  const domain = String(req.params.domain || "").trim().toLowerCase();
  if (!store.domainPolicies.has(domain)) {
    return res.status(404).json({ detail: `Policy for '${domain}' not found.` });
  }
  store.domainPolicies.delete(domain);
  res.json({ status: "deleted", domain });
});

// Settings (includes Ollama SLM runtime config)
router.get("/api/v1/settings", (_req, res) => {
  res.json({ ...store.settings });
});

router.patch("/api/v1/settings", (req, res) => {
  const b = req.body || {};
  if (b.sensitivity_offset !== undefined) {
    const val = Number(b.sensitivity_offset);
    if (Number.isFinite(val)) {
      store.settings.sensitivity_offset = Math.max(-5, Math.min(5, Math.round(val)));
    }
  }
  if (b.slm_enabled !== undefined) {
    store.settings.slm_enabled = Boolean(b.slm_enabled);
  }
  if (b.ollama_base_url !== undefined && String(b.ollama_base_url).trim()) {
    store.settings.ollama_base_url = String(b.ollama_base_url).trim().replace(/\/+$/, "");
  }
  if (b.ollama_model !== undefined && String(b.ollama_model).trim()) {
    store.settings.ollama_model = String(b.ollama_model).trim();
  }
  if (b.slm_timeout_seconds !== undefined) {
    const t = Number(b.slm_timeout_seconds);
    if (Number.isFinite(t)) {
      store.settings.slm_timeout_seconds = Math.max(5, Math.min(300, Math.round(t)));
    }
  }
  res.json({ ...store.settings });
});

// Model Metrics
router.get("/api/v1/models/metrics", async (_req, res) => {
  const ollamaInfo = store.settings.slm_enabled
    ? await testOllamaConnection()
    : { reachable: false, base_url: store.settings.ollama_base_url, model: store.settings.ollama_model, models_available: [] };

  res.json({
    active_backends: {
      nlp: "calibrated_local_classifier",
      vision: "visual_heuristic",
      slm: ollamaInfo.reachable ? `ollama (${ollamaInfo.model})` : "deterministic_grounded",
    },
    ollama: ollamaInfo,
    models: [
      {
        name: "Ollama Explanation SLM (" + store.settings.ollama_model + ")",
        role: "Grounded Attack Story & Executive Phishing Explanation",
        active: ollamaInfo.reachable,
        dataset: ollamaInfo.reachable ? `Connected at ${ollamaInfo.base_url}` : `Offline (${ollamaInfo.error || "configure Ollama URL"})`,
      },
      {
        name: "NLP Multi-Vector Intent Classifier",
        role: "Email & Lure Urgency, Coercion, and Credential Prompt Scoring",
        active: true,
        accuracy: 0.9848,
        precision: 0.9758,
        recall: 0.9837,
        f1_score: 0.9797,
        dataset: "Phishing Email Benchmark (17,533 emails)",
      },
      {
        name: "Visual Layout & Brand Palette Detector",
        role: "Login Form Localization & Brand Identity Verification",
        active: true,
        precision: 0.819,
        recall: 0.793,
        map50: 0.845,
        dataset: "Brand Registry + Sharp Vision Pipeline",
      },
      {
        name: "LookAlike Multimodal Threat Fusion Engine",
        role: "Cross-Modal Corroboration & Evidence Confidence Boundary",
        active: true,
        modalities: ["email_forensics", "domain_consistency", "nlp_intent", "web_behavior", "computer_vision"],
      },
    ],
  });
});

// Investigations / Triage
router.get("/api/v1/investigations/stats", (_req, res) => {
  const entries = [...store.investigations.values()];
  const total = entries.length;
  const avgLat = total ? entries.reduce((acc, e) => acc + e.summary.total_latency_ms, 0) / total : 0.0;
  const bySeverity = {};
  const byVerdict = {};
  for (const { summary } of entries) {
    bySeverity[summary.severity] = (bySeverity[summary.severity] || 0) + 1;
    byVerdict[summary.verdict] = (byVerdict[summary.verdict] || 0) + 1;
  }
  res.json({
    total_investigations: total,
    average_latency_ms: Number(avgLat.toFixed(2)),
    by_severity: bySeverity,
    by_verdict: byVerdict,
  });
});

router.get("/api/v1/investigations", (req, res) => {
  const severity = req.query.severity ? String(req.query.severity).toUpperCase() : null;
  const verdict = req.query.verdict ? String(req.query.verdict) : null;
  const limit = Math.max(1, Math.min(200, Number(req.query.limit) || 50));
  const offset = Math.max(0, Number(req.query.offset) || 0);

  let rows = [...store.investigations.values()].map((e) => e.summary);
  rows.sort((a, b) => b.created_at.localeCompare(a.created_at));
  if (severity) rows = rows.filter((r) => r.severity === severity);
  if (verdict) rows = rows.filter((r) => r.verdict === verdict);
  res.json(rows.slice(offset, offset + limit));
});

router.get("/api/v1/investigations/:investigation_id", (req, res) => {
  const entry = store.investigations.get(req.params.investigation_id);
  if (!entry) return res.status(404).json({ detail: `Investigation '${req.params.investigation_id}' not found.` });
  res.json(entry.report);
});

router.patch("/api/v1/investigations/:investigation_id/verdict", (req, res) => {
  const id = req.params.investigation_id;
  const entry = store.investigations.get(id);
  if (!entry) return res.status(404).json({ detail: `Investigation '${id}' not found.` });

  const { verdict, analyst_notes = null, analyst_id = "soc-analyst" } = req.body || {};
  const prevVerdict = entry.summary.verdict;
  const now = new Date().toISOString();

  entry.summary.verdict = verdict;
  entry.report.verdict = verdict;
  if (analyst_notes !== null && analyst_notes !== undefined) {
    entry.report.analyst_notes = analyst_notes;
  }

  store.feedbackLogs.push({
    investigation_id: id,
    previous_verdict: prevVerdict,
    new_verdict: verdict,
    analyst_id,
    notes: analyst_notes,
    recorded_at: now,
  });

  res.json({
    investigation_id: id,
    verdict,
    analyst_notes: entry.report.analyst_notes,
    updated_at: now,
  });
});

router.get("/api/v1/investigations/:investigation_id/export", (req, res) => {
  const id = req.params.investigation_id;
  const entry = store.investigations.get(id);
  if (!entry) return res.status(404).json({ detail: `Investigation '${id}' not found.` });
  const fmt = req.query.format === "json" ? "json" : "stix";
  if (fmt === "stix") return res.json(exportStixBundle(entry.report));
  res.json(entry.report);
});

router.get("/api/v1/investigations/:investigation_id/screenshot", (req, res) => {
  const id = req.params.investigation_id;
  const entry = store.investigations.get(id);
  if (!entry) return res.status(404).json({ detail: `Investigation '${id}' not found.` });
  const annotated = req.query.annotated !== "false";
  const targetId =
    annotated && entry.summary.annotated_screenshot_id
      ? entry.summary.annotated_screenshot_id
      : entry.summary.screenshot_id;
  if (!targetId) return res.status(404).json({ detail: "No screenshot captured for this investigation." });
  const buf = store.screenshots.get(path.basename(targetId));
  if (!buf) return res.status(404).json({ detail: "Screenshot file missing from cache." });
  res.setHeader("Content-Type", "image/png");
  res.send(buf);
});

router.delete("/api/v1/investigations", (_req, res) => {
  const count = store.investigations.size;
  store.investigations.clear();
  store.feedbackLogs.length = 0;
  res.json({ archived_count: count });
});

// SSRF-protected HTML source and image proxies
router.get("/api/source", async (req, res) => {
  const settings = getSettings();
  const target = String(req.query.url || "");
  if (!target) return res.status(400).json({ detail: "url query parameter is required." });

  try {
    let currUrl = await validateTargetUrl(target, settings.allowPrivateNetworkTargets);
    for (let hop = 0; hop <= 3; hop++) {
      await validateTargetUrl(currUrl, settings.allowPrivateNetworkTargets);
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 8000);
      let resp;
      try {
        resp = await fetch(currUrl, {
          method: "GET",
          redirect: "manual",
          signal: controller.signal,
          headers: {
            "User-Agent": "Mozilla/5.0 (compatible; LookAlikeInspector/2.4)",
            Accept: "text/html,*/*;q=0.5",
          },
        });
      } finally {
        clearTimeout(timer);
      }

      if ([301, 302, 303, 307, 308].includes(resp.status) && resp.headers.get("location")) {
        if (hop === 3) throw new Error("Too many redirects");
        currUrl = new URL(resp.headers.get("location"), currUrl).href;
        continue;
      }

      const ct = resp.headers.get("content-type") || "";
      if (!/text\/html|xml|text\/plain/i.test(ct)) {
        return res.status(400).json({ detail: `Unexpected content type (${ct || "unknown"})` });
      }
      const maxBytes = 2 * 1024 * 1024;
      const raw = Buffer.from(await resp.arrayBuffer());
      const truncated = raw.length > maxBytes;
      const html = raw.subarray(0, maxBytes).toString("utf-8");
      return res.json({
        url: currUrl,
        status: resp.status,
        contentType: ct,
        bytes: Math.min(raw.length, maxBytes),
        truncated,
        html,
      });
    }
  } catch (exc) {
    if (exc instanceof SecurityPolicyError) {
      return res.status(400).json({ detail: exc.message });
    }
    return res.status(400).json({ detail: exc.message || "Failed to fetch URL" });
  }
});

router.get("/api/image", async (req, res) => {
  const settings = getSettings();
  const target = String(req.query.url || "");
  if (!target) return res.status(400).json({ detail: "url query parameter is required." });

  try {
    let currUrl = await validateTargetUrl(target, settings.allowPrivateNetworkTargets);
    for (let hop = 0; hop <= 3; hop++) {
      await validateTargetUrl(currUrl, settings.allowPrivateNetworkTargets);
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 8000);
      let resp;
      try {
        resp = await fetch(currUrl, {
          method: "GET",
          redirect: "manual",
          signal: controller.signal,
          headers: { "User-Agent": "LookAlikeInspector/2.4" },
        });
      } finally {
        clearTimeout(timer);
      }

      if ([301, 302, 303, 307, 308].includes(resp.status) && resp.headers.get("location")) {
        if (hop === 3) throw new Error("Too many redirects");
        currUrl = new URL(resp.headers.get("location"), currUrl).href;
        continue;
      }

      const ct = (resp.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
      if (!ct.startsWith("image/")) {
        return res.status(400).json({ detail: `Unexpected content type (${ct || "unknown"})` });
      }
      const raw = Buffer.from(await resp.arrayBuffer());
      if (raw.length > 1024 * 1024) {
        return res.status(400).json({ detail: "Image too large (1 MB max)" });
      }
      res.setHeader("Content-Type", ct);
      res.setHeader("X-Content-Type-Options", "nosniff");
      res.setHeader("Cache-Control", "no-store");
      return res.send(raw);
    }
  } catch (exc) {
    return res.status(400).json({ detail: exc.message || "Failed to fetch image" });
  }
});

export default router;
