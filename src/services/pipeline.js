import crypto from "crypto";
import { getSettings } from "../config.js";
import { store } from "../store.js";
import { analyzeDomainsAndConsistency, detectBrandInText } from "./domainAnalyzer.js";
import { parseEmlBytes } from "./emailForensics.js";
import { analyzeNlp } from "./nlpEngine.js";
import { generateAttackStory } from "./slmStory.js";
import { fuseMultimodalEvidence } from "./threatFusion.js";
import { analyzeVision } from "./visionEngine.js";
import { runWebSandbox } from "./webSandbox.js";

function decodeScreenshotBase64(data) {
  if (!data) return null;
  let raw = String(data).trim();
  if (raw.startsWith("data:") && raw.includes(",")) {
    raw = raw.slice(raw.indexOf(",") + 1);
  }
  const buf = Buffer.from(raw, "base64");
  if (!buf.length) throw new Error("Invalid base64 screenshot payload.");
  return buf;
}

export async function runInvestigationPipeline({
  rawEmlBytes = null,
  targetUrl = null,
  htmlContent = null,
  screenshotBytes = null,
  screenshotBase64 = null,
  analystNotes = null,
  enableLiveDns = true,
  enableWebSandbox = true,
  enableSlm = true,
} = {}) {
  const settings = getSettings();
  if (!screenshotBytes && screenshotBase64) {
    screenshotBytes = decodeScreenshotBase64(screenshotBase64);
  }

  if (!rawEmlBytes && !targetUrl && !htmlContent && !screenshotBytes) {
    throw new Error("At least one artifact (.eml, target_url, html_content, or screenshot) must be supplied.");
  }

  const totalStart = performance.now();
  const hasEmail = Boolean(rawEmlBytes);
  const hasWeb = Boolean(targetUrl || htmlContent || screenshotBytes);
  let journey = hasEmail && hasWeb ? "COMPREHENSIVE_MULTIMODAL" : hasEmail ? "EMAIL_INVESTIGATION" : "WEBPAGE_BRAND_INVESTIGATION";

  // Step 1: Email Forensics
  let emailRes = {
    present: false,
    message_id: null,
    subject: null,
    date: null,
    from_info: {},
    reply_to: {},
    return_path: {},
    reply_to_mismatch: false,
    return_path_mismatch: false,
    display_name_spoofing: false,
    spoofed_brand_in_display_name: null,
    received_hops: [],
    auth: { spf: "Undefined", dkim: "Undefined", dmarc: "Undefined", anomalies: [], notes: [] },
    extracted_links: [],
    attachments: [],
    out_of_scope_executable_attachments: [],
    text_body: "",
    html_body: "",
    forensic_flags: [],
    latency_ms: 0.0,
  };

  if (rawEmlBytes) {
    if (rawEmlBytes.length > settings.maxEmlBytes) {
      throw new Error(`.eml exceeds maximum allowed size (${settings.maxEmlBytes} bytes).`);
    }
    emailRes = await parseEmlBytes(rawEmlBytes, enableLiveDns);
    if (!targetUrl && emailRes.extracted_links.length > 0) {
      targetUrl = emailRes.extracted_links[0].url;
      journey = hasEmail ? "COMPREHENSIVE_MULTIMODAL" : "WEBPAGE_BRAND_INVESTIGATION";
    }
  }

  const claimedBrandHint =
    emailRes.spoofed_brand_in_display_name ||
    detectBrandInText(`${emailRes.from_info?.display_name || ""} ${emailRes.subject || ""}`);

  // Step 2: Parallel NLP + Web Sandbox
  let [nlpRes, webOut] = await Promise.all([
    emailRes.present
      ? Promise.resolve(analyzeNlp({ subject: emailRes.subject, bodyText: emailRes.text_body }))
      : Promise.resolve(analyzeNlp({})),
    runWebSandbox({
      targetUrl,
      htmlContent,
      claimedBrand: claimedBrandHint,
      enableLiveCapture: enableWebSandbox,
    }),
  ]);

  const { webResult: webRes, screenshotBytes: capturedShot } = webOut;
  if (!nlpRes.present && webRes.page_text_snippet) {
    nlpRes = analyzeNlp({ subject: webRes.page_title, bodyText: webRes.page_text_snippet });
  }

  // Step 3: Domain Consistency & Computer Vision
  const effectiveScreenshot = screenshotBytes || capturedShot;
  if (effectiveScreenshot && effectiveScreenshot.length > settings.maxImageBytes) {
    throw new Error(`Screenshot exceeds maximum allowed size (${settings.maxImageBytes} bytes).`);
  }

  const domainRes = analyzeDomainsAndConsistency({
    emailResult: emailRes.present ? emailRes : null,
    targetUrl,
    finalLandingUrl: webRes.final_url,
  });

  const visionRes = await analyzeVision({
    imageBytes: effectiveScreenshot,
    landingUrl: webRes.final_url || targetUrl,
    pageTitle: webRes.page_title,
    pageText: webRes.page_text_snippet,
    domHasCrp: webRes.is_credential_requiring_page,
    expectedBrandHint: claimedBrandHint,
  });

  // Step 4: Multimodal Threat Fusion
  const fusionRes = fuseMultimodalEvidence({
    emailRes,
    domainRes,
    nlpRes,
    webRes,
    visionRes,
  });

  const offset = Number(store.settings.sensitivity_offset || 0);
  if (offset !== 0) {
    const adj = Math.max(0, Math.min(100, fusionRes.threat_score + offset * 5));
    fusionRes.threat_score = adj;
    fusionRes.severity =
      adj >= 85 ? "CRITICAL" : adj >= 70 ? "HIGH" : adj >= 45 ? "MEDIUM" : adj >= 25 ? "LOW" : "BENIGN";
  }

  // Step 5: Attack Story & Evidence Graph
  const storyRes = await generateAttackStory({
    emailRes,
    domainRes,
    nlpRes,
    webRes,
    visionRes,
    fusion: fusionRes,
    enableSlm,
  });

  const totalLatencyMs = Number((performance.now() - totalStart).toFixed(2));
  const invId = `INV-${crypto.randomBytes(6).toString("hex").toUpperCase()}`;
  const createdAt = new Date().toISOString();
  const slaMs =
    journey === "EMAIL_INVESTIGATION"
      ? settings.emailLatencyBudgetMs
      : journey === "WEBPAGE_BRAND_INVESTIGATION"
      ? settings.visionLatencyBudgetMs
      : settings.totalLatencyBudgetMs;

  const report = {
    investigation_id: invId,
    created_at: createdAt,
    journey_type: journey,
    verdict: "PENDING_TRIAGE",
    analyst_notes: analystNotes || null,
    email_forensics: emailRes,
    domain_analysis: domainRes,
    nlp_intent: nlpRes,
    web_sandbox: webRes,
    vision_analysis: visionRes,
    threat_fusion: fusionRes,
    attack_story: storyRes,
    total_latency_ms: totalLatencyMs,
    within_latency_sla: totalLatencyMs <= slaMs,
    latency_breakdown_ms: {
      email_forensics_ms: emailRes.latency_ms,
      domain_analysis_ms: domainRes.latency_ms,
      nlp_intent_ms: nlpRes.latency_ms,
      web_sandbox_ms: webRes.latency_ms,
      vision_analysis_ms: visionRes.latency_ms,
      attack_story_ms: storyRes.latency_ms,
      total_ms: totalLatencyMs,
    },
  };

  const subjectOrTarget = String(
    emailRes.subject || webRes.final_url || targetUrl || "Uploaded Screenshot Artifact"
  ).slice(0, 500);

  const summary = {
    investigation_id: invId,
    created_at: createdAt,
    journey_type: journey,
    threat_score: fusionRes.threat_score,
    severity: fusionRes.severity,
    primary_classification: fusionRes.primary_classification,
    subject_or_target: subjectOrTarget,
    verdict: "PENDING_TRIAGE",
    total_latency_ms: totalLatencyMs,
    screenshot_id: webRes.screenshot_id,
    annotated_screenshot_id: visionRes.annotated_screenshot_id,
  };

  store.investigations.set(invId, { summary, report });
  return report;
}
