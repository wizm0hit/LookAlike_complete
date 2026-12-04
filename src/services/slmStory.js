import { getSettings } from "../config.js";
import { validateLocalSlmUrl } from "../security.js";
import { store } from "../store.js";

function buildDeterministicStagesAndGraph({ emailRes, domainRes, nlpRes, webRes, visionRes, fusion }) {
  const stages = [];
  const nodes = [];
  const edges = [];

  // Stage 1: Sender Impersonation
  if (emailRes.present) {
    const senderDisp = emailRes.from_info?.display_name || "(No Display Name)";
    const senderAddr = emailRes.from_info?.address || "Unknown";
    const s1Sev = emailRes.display_name_spoofing ? "HIGH" : emailRes.reply_to_mismatch ? "MEDIUM" : "CLEAN";
    const s1Interp = emailRes.display_name_spoofing
      ? `Display-name spoofing targeting '${emailRes.spoofed_brand_in_display_name || "external brand"}' detected.`
      : emailRes.reply_to_mismatch
      ? "Reply-To/Return-Path domain mismatch observed."
      : "Sender header extracted without display-name spoofing indicators.";
    stages.push({
      stage_number: 1,
      stage_name: "Sender Impersonation",
      concrete_evidence: `Display Name: ${senderDisp} | Sender: ${senderAddr}`,
      forensic_interpretation: s1Interp,
      severity: s1Sev,
      observed: true,
    });
    nodes.push({ id: "sender", label: `${senderDisp} <${senderAddr}>`, node_type: "sender", risk_level: s1Sev, metadata: {} });
  } else {
    stages.push({
      stage_number: 1,
      stage_name: "Sender Impersonation",
      concrete_evidence: "No .eml email artifact supplied.",
      forensic_interpretation: "Sender identity stage is Undefined for URL/screenshot-only investigation.",
      severity: "UNDEFINED",
      observed: false,
    });
  }

  // Stage 2: Header Authentication
  if (emailRes.present) {
    const auth = emailRes.auth || {};
    const authEv = `SPF: ${auth.spf} | DKIM: ${auth.dkim} | DMARC: ${auth.dmarc}`;
    const vals = [auth.spf, auth.dkim, auth.dmarc];
    const anyFail = vals.some((v) => v === "FAIL" || v === "SOFTFAIL");
    const allUndef = vals.every((v) => v === "Undefined");
    const s2Sev = anyFail ? "HIGH" : allUndef ? "UNDEFINED" : "CLEAN";
    const s2Interp = anyFail
      ? "Email failed cryptographic sender identity verification."
      : allUndef
      ? "Authentication headers absent (Undefined); never treated as affirmative proof of legitimacy."
      : "Observed authentication checks passed.";
    stages.push({
      stage_number: 2,
      stage_name: "Header Authentication",
      concrete_evidence: authEv,
      forensic_interpretation: s2Interp,
      severity: s2Sev,
      observed: !allUndef,
    });
    nodes.push({ id: "auth", label: authEv, node_type: "auth", risk_level: s2Sev, metadata: {} });
    if (nodes.some((n) => n.id === "sender")) {
      edges.push({ source: "sender", target: "auth", relation: "authenticated_via", suspicious: anyFail });
    }
  }

  // Stage 3: Psychological Coercion
  if (nlpRes.present) {
    const topPhrases = (nlpRes.evidence_spans || []).slice(0, 3).map((s) => `"${s.phrase}"`).join(", ") || "None";
    const s3Sev = nlpRes.overall_nlp_risk >= 0.65 ? "HIGH" : nlpRes.overall_nlp_risk >= 0.40 ? "MEDIUM" : "CLEAN";
    stages.push({
      stage_number: 3,
      stage_name: "Psychological Coercion",
      concrete_evidence: `NLP Urgency: ${nlpRes.urgency_score.toFixed(2)} | Coercion: ${nlpRes.coercion_score.toFixed(2)} | Credential Prompt: ${nlpRes.credential_prompt_score.toFixed(2)} (Cues: ${topPhrases})`,
      forensic_interpretation:
        nlpRes.overall_nlp_risk >= 0.45
          ? "Artificial urgency and/or coercive threats used to compel immediate credential action."
          : "Linguistic content shows low social-engineering coercion.",
      severity: s3Sev,
      observed: true,
    });
    nodes.push({
      id: "message",
      label: `${nlpRes.intent_label} (${nlpRes.overall_nlp_risk.toFixed(2)})`,
      node_type: "message",
      risk_level: s3Sev,
      metadata: {},
    });
    if (nodes.some((n) => n.id === "sender")) {
      edges.push({
        source: "sender",
        target: "message",
        relation: "delivers_lure",
        suspicious: nlpRes.overall_nlp_risk >= 0.45,
      });
    }
  }

  // Stage 4: Deceptive Navigation
  const primaryLink = emailRes.extracted_links?.[0] || null;
  const targetUrl = webRes.initial_url || primaryLink?.url || null;
  const finalUrl = webRes.final_url || targetUrl;
  if (targetUrl || domainRes.email_url_consistency?.evaluated) {
    const cons = domainRes.email_url_consistency || {};
    let navEv = "No URL extracted.";
    if (primaryLink && primaryLink.anchor_href_mismatch) {
      navEv = `Display Link: ${primaryLink.anchor_text} -> Target: ${primaryLink.url}`;
    } else if (webRes.cross_domain_redirect) {
      navEv = `Initial URL: ${targetUrl} -> Final Landing: ${finalUrl}`;
    } else if (targetUrl) {
      navEv = `Target URL: ${targetUrl} (Consistency: ${cons.consistency_status || "UNDEFINED"})`;
    }
    const navBad =
      cons.consistency_status === "MISMATCH_DETECTED" ||
      webRes.cross_domain_redirect ||
      domainRes.max_domain_risk_score >= 0.45;
    const s4Sev = navBad ? "HIGH" : "CLEAN";
    stages.push({
      stage_number: 4,
      stage_name: "Deceptive Navigation",
      concrete_evidence: navEv,
      forensic_interpretation: navBad
        ? "Deceptive link/redirect or lookalike domain divergence detected between claimed identity and target host."
        : "Navigation path shows no cross-domain redirect or anchor mismatch.",
      severity: s4Sev,
      observed: Boolean(targetUrl),
    });
    nodes.push({
      id: "destination",
      label: domainRes.primary_target_domain?.registered_domain || finalUrl || "URL",
      node_type: "link",
      risk_level: s4Sev,
      metadata: {},
    });
    const prevId = nodes.some((n) => n.id === "message")
      ? "message"
      : nodes.some((n) => n.id === "sender")
      ? "sender"
      : null;
    if (prevId) edges.push({ source: prevId, target: "destination", relation: "redirects_to", suspicious: navBad });
  }

  // Stage 5: Visual Brand Spoofing
  if (visionRes.present && visionRes.vision_backend !== "skipped") {
    const brandName = visionRes.detected_primary_brand || "None detected";
    const landingReg =
      webRes.final_registered_domain || domainRes.primary_target_domain?.registered_domain || "Unknown";
    const s5Sev = visionRes.brand_domain_mismatch
      ? "CRITICAL"
      : visionRes.detected_primary_brand
      ? "CLEAN"
      : "INFO";
    stages.push({
      stage_number: 5,
      stage_name: "Visual Brand Spoofing",
      concrete_evidence: `Vision detected '${brandName}' logo (Confidence: ${visionRes.detected_brand_confidence.toFixed(2)}) on domain '${landingReg}'`,
      forensic_interpretation:
        visionRes.brand_domain_mismatch_reason ||
        "Visual brand identity matches domain or no impersonation detected.",
      severity: s5Sev,
      observed: true,
    });
    nodes.push({ id: "brand", label: `Visual Brand: ${brandName}`, node_type: "brand", risk_level: s5Sev, metadata: {} });
    if (nodes.some((n) => n.id === "destination")) {
      edges.push({
        source: "destination",
        target: "brand",
        relation: "renders_brand",
        suspicious: visionRes.brand_domain_mismatch,
      });
    }
  } else {
    stages.push({
      stage_number: 5,
      stage_name: "Visual Brand Spoofing",
      concrete_evidence: "Webpage screenshot not captured or supplied.",
      forensic_interpretation: "Visual brand inspection is Undefined; absence of screenshot does not imply legitimacy.",
      severity: "UNDEFINED",
      observed: false,
    });
  }

  // Stage 6: Credential Harvesting
  if (webRes.present && ((webRes.forms || []).length || webRes.is_credential_requiring_page)) {
    const actionSummary = (webRes.external_submission_targets || []).length
      ? webRes.external_submission_targets.join(", ")
      : webRes.forms[0]?.resolved_action_url || "DOM password input";
    const s6Sev = webRes.external_credential_submission
      ? "CRITICAL"
      : webRes.is_credential_requiring_page
      ? "MEDIUM"
      : "CLEAN";
    stages.push({
      stage_number: 6,
      stage_name: "Credential Harvesting",
      concrete_evidence: `Credential form detected (CRP=${webRes.is_credential_requiring_page}); <form action='${actionSummary}'>`,
      forensic_interpretation: webRes.external_credential_submission
        ? "Form configured to harvest and exfiltrate credentials to an external/unauthorized endpoint."
        : "Credential input interface present; verify authorization of submission domain.",
      severity: s6Sev,
      observed: true,
    });
    nodes.push({ id: "form", label: `Credential Form -> ${actionSummary}`, node_type: "form", risk_level: s6Sev, metadata: {} });
    const srcId = nodes.some((n) => n.id === "brand")
      ? "brand"
      : nodes.some((n) => n.id === "destination")
      ? "destination"
      : null;
    if (srcId) {
      edges.push({
        source: srcId,
        target: "form",
        relation: "collects_credentials_to",
        suspicious: webRes.external_credential_submission || webRes.is_credential_requiring_page,
      });
    }
  } else {
    stages.push({
      stage_number: 6,
      stage_name: "Credential Harvesting",
      concrete_evidence: `DOM capture status: ${webRes.capture_status}`,
      forensic_interpretation: "No observable credential-harvesting form captured in DOM.",
      severity: ["OFFLINE_SKIPPED", "UNDEFINED"].includes(webRes.capture_status) ? "UNDEFINED" : "CLEAN",
      observed: ["CAPTURED", "CAPTURED_HTTP_STATIC", "STATIC_HTML"].includes(webRes.capture_status),
    });
  }

  // Stage 7: Attack Objective
  stages.push({
    stage_number: 7,
    stage_name: "Attack Objective",
    concrete_evidence: `Composite Assessment: ${fusion.primary_classification} | Threat Score: ${fusion.threat_score}/100 (${fusion.severity})`,
    forensic_interpretation: fusion.corroborated_factors.length
      ? `Corroborated indicators: ${fusion.corroborated_factors.join(", ")}`
      : "Insufficient corroborated indicators for active brand-spoofing credential theft.",
    severity: fusion.severity,
    observed: true,
  });
  nodes.push({
    id: "objective",
    label: `${fusion.primary_classification} (${fusion.threat_score}/100)`,
    node_type: "objective",
    risk_level: fusion.severity,
    metadata: {},
  });
  const tailId = ["form", "brand", "destination", "message", "sender"].find((id) =>
    nodes.some((n) => n.id === id)
  );
  if (tailId) {
    edges.push({
      source: tailId,
      target: "objective",
      relation: "assesses_as",
      suspicious: fusion.threat_score >= 45,
    });
  }

  const headline = `[${fusion.severity}] ${fusion.primary_classification} (Score: ${fusion.threat_score}/100)`;
  const detectedSignals = fusion.signals.filter((s) => s.status === "DETECTED");
  const detectedSummaries = detectedSignals.map((s) => s.summary);

  const whyFlaggedPoints = detectedSignals.map((s) => `${s.signal_id.replace(/_/g, " ")}: ${s.summary}`);
  if (!whyFlaggedPoints.length) {
    whyFlaggedPoints.push("No malicious lookalike, credential-harvesting, or social-engineering signals triggered across evaluated modalities.");
  }
  if (fusion.corroborated_factors.length >= 2) {
    whyFlaggedPoints.push(`Cross-modal corroboration (+${fusion.corroboration_bonus} pts): ${fusion.corroborated_factors.join(", ")}.`);
  }

  const narrative = detectedSummaries.length
    ? `LookAlike evaluated ${fusion.confidence_boundary.modalities_evaluated.join(", ")} and scored this artifact ${fusion.threat_score}/100 (${fusion.severity}). ${detectedSummaries.slice(0, 4).join(" ")}`
    : `LookAlike evaluated ${fusion.confidence_boundary.modalities_evaluated.join(", ") || "available signals"} and assigned a threat score of ${fusion.threat_score}/100 (${fusion.severity}). No confirmed brand spoofing or credential harvesting was detected in the observed evidence.`;

  const actions =
    fusion.threat_score >= 70
      ? [
          "Quarantine message and block sender/lookalike destination domains in SEG/DNS.",
          "Reset credentials and revoke active sessions if any user interacted with the landing form.",
          "Export STIX 2.1 bundle for SOC threat intelligence sharing.",
        ]
      : fusion.threat_score >= 45
      ? [
          "Escalate to Tier-2 SOC analyst for manual verification of missing/Undefined modalities.",
          "Avoid treating missing SPF/DKIM or skipped web capture as proof of legitimacy.",
        ]
      : ["Log investigation telemetry and monitor if additional user reports arrive."];

  return { stages, graph: { nodes, edges }, headline, narrative, whyFlaggedPoints, actions };
}

export async function testOllamaConnection(customUrl = null, customModel = null) {
  const settings = getSettings();
  const baseUrl = String(customUrl || store.settings.ollama_base_url || settings.ollamaBaseUrl).replace(/\/+$/, "");
  const model = String(customModel || store.settings.ollama_model || settings.ollamaModel).trim();
  try {
    validateLocalSlmUrl(baseUrl, settings.enforceLocalSlmOnly);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    try {
      const resp = await fetch(`${baseUrl}/api/tags`, { signal: controller.signal });
      if (!resp.ok) {
        return { reachable: false, base_url: baseUrl, model, models_available: [], error: `HTTP ${resp.status}` };
      }
      const data = await resp.json();
      const modelsAvailable = (data.models || []).map((m) => m.name || m.model).filter(Boolean);
      const modelReady = !model || modelsAvailable.some((m) => m === model || m.startsWith(`${model}:`) || model.startsWith(`${m}:`));
      return {
        reachable: true,
        base_url: baseUrl,
        model,
        model_ready: modelReady,
        models_available: modelsAvailable,
        error: null,
      };
    } finally {
      clearTimeout(timer);
    }
  } catch (exc) {
    return {
      reachable: false,
      base_url: baseUrl,
      model,
      model_ready: false,
      models_available: [],
      error: exc.name === "AbortError" ? "Connection timed out (3s)" : exc.message,
    };
  }
}

export async function generateAttackStory({
  emailRes,
  domainRes,
  nlpRes,
  webRes,
  visionRes,
  fusion,
  enableSlm = true,
}) {
  const settings = getSettings();
  const start = performance.now();
  const built = buildDeterministicStagesAndGraph({
    emailRes,
    domainRes,
    nlpRes,
    webRes,
    visionRes,
    fusion,
  });

  const slmActive = Boolean(enableSlm && store.settings.slm_enabled);
  const ollamaUrl = store.settings.ollama_base_url || settings.ollamaBaseUrl;
  const ollamaModel = store.settings.ollama_model || settings.ollamaModel;

  let backendUsed = "deterministic_grounded";
  let modelUsed = null;
  let narrative = built.narrative;
  let slmStatus = slmActive ? "fallback_ollama_unreachable" : "disabled";
  let slmError = null;

  if (slmActive) {
    try {
      const safeUrl = validateLocalSlmUrl(ollamaUrl, settings.enforceLocalSlmOnly);
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), settings.slmTimeoutMs);
      try {
        const groundedPayload = {
          threat_score: fusion.threat_score,
          severity: fusion.severity,
          classification: fusion.primary_classification,
          corroborated_factors: fusion.corroborated_factors,
          detected_signals: built.whyFlaggedPoints,
          stages: built.stages.map((s) => ({
            stage: s.stage_name,
            evidence: s.concrete_evidence,
            severity: s.severity,
          })),
        };
        const resp = await fetch(`${safeUrl.replace(/\/+$/, "")}/api/generate`, {
          method: "POST",
          signal: controller.signal,
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            model: ollamaModel,
            prompt:
              "You are LookAlike, a SOC phishing analyst assistant. Explain in 3 concise sentences why this artifact was scored as shown, grounded strictly in the JSON evidence below. Never invent domains, brands, or indicators not present in the JSON.\nJSON:\n" +
              JSON.stringify(groundedPayload),
            stream: false,
            options: { temperature: 0.1, num_predict: 220 },
          }),
        });
        if (resp.ok) {
          const data = await resp.json();
          const text = String(data.response || "").trim();
          if (text) {
            narrative = text;
            backendUsed = "ollama_slm";
            modelUsed = ollamaModel;
            slmStatus = "connected";
          } else {
            slmError = "Ollama returned an empty response.";
          }
        } else {
          const errTxt = await resp.text().catch(() => "");
          slmError = `Ollama HTTP ${resp.status}${errTxt ? `: ${errTxt.slice(0, 120)}` : ""}`;
        }
      } finally {
        clearTimeout(timer);
      }
    } catch (exc) {
      slmError =
        exc.name === "AbortError"
          ? `Ollama request timed out after ${Math.round(settings.slmTimeoutMs / 1000)}s`
          : `Ollama unreachable at ${ollamaUrl} (${exc.message})`;
    }
  }

  return {
    generator_backend: backendUsed,
    model_name: modelUsed,
    slm_status: slmStatus,
    slm_error: slmError,
    ollama_base_url: ollamaUrl,
    ollama_configured_model: ollamaModel,
    privacy_guaranteed_local: true,
    headline: built.headline,
    narrative_summary: narrative,
    why_flagged_points: built.whyFlaggedPoints,
    stages: built.stages,
    evidence_graph: built.graph,
    recommended_actions: built.actions,
    latency_ms: Number((performance.now() - start).toFixed(2)),
  };
}
