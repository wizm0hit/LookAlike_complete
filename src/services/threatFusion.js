export function fuseMultimodalEvidence({ emailRes, domainRes, nlpRes, webRes, visionRes }) {
  const signals = [];
  const boundaryWarnings = [];

  let emailScore = 0.0;
  let domainScore = 0.0;
  let nlpScore = 0.0;
  let visionScore = 0.0;
  let credScore = 0.0;

  const modalitiesEvaluated = [];
  const modalitiesMissing = [];

  if (emailRes.present) {
    modalitiesEvaluated.push("email_forensics");
    if (emailRes.display_name_spoofing) {
      emailScore += 38.0;
      signals.push({
        signal_id: "email_display_spoof",
        modality: "email",
        status: "DETECTED",
        weight: 18.0,
        contribution: 18.0,
        summary: `Display-name spoofing detected (${emailRes.spoofed_brand_in_display_name || "brand/domain mismatch"}).`,
      });
    } else {
      signals.push({
        signal_id: "email_display_spoof",
        modality: "email",
        status: "CLEAN",
        weight: 18.0,
        contribution: 0.0,
        summary: "No display-name brand spoofing detected.",
      });
    }

    if (emailRes.reply_to_mismatch || emailRes.return_path_mismatch) {
      emailScore += 24.0;
      signals.push({
        signal_id: "email_header_mismatch",
        modality: "email",
        status: "DETECTED",
        weight: 12.0,
        contribution: 12.0,
        summary: "Reply-To or Return-Path domain diverges from From domain.",
      });
    }

    const authPairs = [
      ["SPF", emailRes.auth?.spf || "Undefined"],
      ["DKIM", emailRes.auth?.dkim || "Undefined"],
      ["DMARC", emailRes.auth?.dmarc || "Undefined"],
    ];
    const authFails = authPairs.filter(([, st]) => st === "FAIL" || st === "SOFTFAIL").map(([p]) => p);
    const authUndefined = authPairs.filter(([, st]) => st === "Undefined").map(([p]) => p);

    if (authFails.length) {
      emailScore += Math.min(38.0, authFails.length * 14.0);
      signals.push({
        signal_id: "email_auth_failure",
        modality: "dns_auth",
        status: "DETECTED",
        weight: 16.0,
        contribution: Number(Math.min(16.0, authFails.length * 6.0).toFixed(2)),
        summary: `Email cryptographic authentication failed for: ${authFails.join(", ")}.`,
      });
    } else if (authUndefined.length === 3) {
      signals.push({
        signal_id: "email_auth_missing",
        modality: "dns_auth",
        status: "UNDEFINED",
        weight: 16.0,
        contribution: 0.0,
        summary: "SPF/DKIM/DMARC headers are Undefined (not treated as proof of legitimacy).",
      });
    } else {
      signals.push({
        signal_id: "email_auth_pass",
        modality: "dns_auth",
        status: "CLEAN",
        weight: 16.0,
        contribution: 0.0,
        summary: "Observed SPF/DKIM/DMARC records passed without explicit failure.",
      });
    }

    if ((emailRes.out_of_scope_executable_attachments || []).length) {
      boundaryWarnings.push(
        `Out-of-scope executable attachment(s) detected: ${emailRes.out_of_scope_executable_attachments.join(", ")}. Dynamic malware detonation is outside LookAlike v1 threat boundary; quarantined without execution.`
      );
      signals.push({
        signal_id: "executable_attachment_boundary",
        modality: "email",
        status: "OUT_OF_SCOPE",
        weight: 0.0,
        contribution: 0.0,
        summary: "Executable attachment flagged as out-of-scope (not executed).",
      });
    }
  } else {
    modalitiesMissing.push("email_forensics");
  }

  if (domainRes.present) {
    modalitiesEvaluated.push("domain_consistency");
    domainScore = Number((domainRes.max_domain_risk_score * 100.0).toFixed(1));
    const allDomDetails = [
      ...(domainRes.sender_domain_detail ? [domainRes.sender_domain_detail] : []),
      ...(domainRes.url_domains || []),
    ];
    const lookalikeHits = allDomDetails.filter((d) => d.typosquat_match && d.typosquat_match.is_lookalike);

    if (lookalikeHits.length) {
      const hit = lookalikeHits[0];
      const isStrongLookalike = ["homoglyph", "homoglyph_lookalike", "punycode", "levenshtein"].includes(
        hit.typosquat_match.technique
      );
      const lookalikePts = isStrongLookalike ? 52.0 : 45.0;
      signals.push({
        signal_id: "domain_lookalike",
        modality: "domain",
        status: "DETECTED",
        weight: lookalikePts,
        contribution: lookalikePts,
        summary: `Lookalike domain '${hit.registered_domain}' impersonates '${hit.typosquat_match.target_brand}' via ${hit.typosquat_match.technique}.`,
      });
    } else if (domainRes.max_domain_risk_score >= 0.35) {
      signals.push({
        signal_id: "domain_lexical_anomaly",
        modality: "domain",
        status: "DETECTED",
        weight: 14.0,
        contribution: Number((domainRes.max_domain_risk_score * 18.0).toFixed(2)),
        summary: `Suspicious domain characteristics detected: ${(domainRes.flags || []).slice(0, 3).join(", ")}`,
      });
    } else {
      signals.push({
        signal_id: "domain_lexical_clean",
        modality: "domain",
        status: "CLEAN",
        weight: 14.0,
        contribution: 0.0,
        summary: "No typosquatting, homoglyph, or high-entropy subdomain anomalies detected.",
      });
    }

    const cons = domainRes.email_url_consistency;
    if (cons && cons.evaluated) {
      if (cons.consistency_status === "MISMATCH_DETECTED") {
        domainScore = Math.max(domainScore, 72.0);
        signals.push({
          signal_id: "email_url_consistency",
          modality: "cross_modal",
          status: "DETECTED",
          weight: 16.0,
          contribution: 16.0,
          summary: (cons.findings || []).join("; ") || "Email identity mismatches destination URL.",
        });
      } else if (cons.consistency_status === "CONSISTENT") {
        signals.push({
          signal_id: "email_url_consistency",
          modality: "cross_modal",
          status: "CLEAN",
          weight: 16.0,
          contribution: 0.0,
          summary: "Sender domain and destination URL domain are consistent.",
        });
      }
    }
  } else {
    modalitiesMissing.push("domain_consistency");
  }

  if (nlpRes.present) {
    modalitiesEvaluated.push("nlp_intent");
    nlpScore = Number((nlpRes.overall_nlp_risk * 100.0).toFixed(1));
    if (nlpRes.overall_nlp_risk >= 0.45) {
      signals.push({
        signal_id: "nlp_coercion_intent",
        modality: "nlp",
        status: "DETECTED",
        weight: 18.0,
        contribution: Number((nlpRes.overall_nlp_risk * 18.0).toFixed(2)),
        summary: `NLP intent '${nlpRes.intent_label}' (urgency=${nlpRes.urgency_score.toFixed(2)}, coercion=${nlpRes.coercion_score.toFixed(2)}, cred_prompt=${nlpRes.credential_prompt_score.toFixed(2)}).`,
      });
    } else {
      signals.push({
        signal_id: "nlp_coercion_intent",
        modality: "nlp",
        status: "CLEAN",
        weight: 18.0,
        contribution: 0.0,
        summary: "No significant urgency, coercion, or credential solicitation detected in text.",
      });
    }
  } else {
    modalitiesMissing.push("nlp_intent");
  }

  if (webRes.present && !["OFFLINE_SKIPPED", "UNDEFINED", "BLOCKED_POLICY"].includes(webRes.capture_status)) {
    modalitiesEvaluated.push("web_behavior");
    if (webRes.external_credential_submission) {
      credScore = 95.0;
      signals.push({
        signal_id: "credential_form_external_exfil",
        modality: "web_behavior",
        status: "DETECTED",
        weight: 26.0,
        contribution: 26.0,
        summary: `Credential form submits to unrelated external target(s): ${(webRes.external_submission_targets || []).join(", ")}`,
      });
    } else if (webRes.is_credential_requiring_page) {
      credScore = 55.0;
      signals.push({
        signal_id: "credential_requiring_page",
        modality: "web_behavior",
        status: "DETECTED",
        weight: 12.0,
        contribution: 12.0,
        summary: "Webpage is a Credential-Requiring Page (CRP) with password/login inputs.",
      });
    } else {
      signals.push({
        signal_id: "credential_requiring_page",
        modality: "web_behavior",
        status: "CLEAN",
        weight: 12.0,
        contribution: 0.0,
        summary: "No credential-harvesting forms detected in inspected DOM.",
      });
    }

    if (webRes.cross_domain_redirect) {
      domainScore = Math.max(domainScore, 70.0);
      signals.push({
        signal_id: "cross_domain_redirect",
        modality: "web_behavior",
        status: "DETECTED",
        weight: 12.0,
        contribution: 12.0,
        summary: `Cross-domain redirect chain terminated at '${webRes.final_registered_domain}'.`,
      });
    }
  } else {
    modalitiesMissing.push("web_behavior");
    if (webRes.present && ["OFFLINE_SKIPPED", "BLOCKED_POLICY"].includes(webRes.capture_status)) {
      signals.push({
        signal_id: "web_sandbox_unavailable",
        modality: "web_behavior",
        status: "UNDEFINED",
        weight: 12.0,
        contribution: 0.0,
        summary: `Web rendering status is ${webRes.capture_status}; missing capture is not treated as benign.`,
      });
    }
  }

  if (visionRes.present && visionRes.vision_backend !== "skipped") {
    modalitiesEvaluated.push("computer_vision");
    if (visionRes.brand_domain_mismatch) {
      visionScore = Number(Math.max(80.0, visionRes.detected_brand_confidence * 100.0).toFixed(1));
      signals.push({
        signal_id: "visual_brand_domain_mismatch",
        modality: "vision",
        status: "DETECTED",
        weight: 24.0,
        contribution: 24.0,
        summary:
          visionRes.brand_domain_mismatch_reason ||
          `Visual brand '${visionRes.detected_primary_brand}' mismatches landing domain.`,
      });
    } else if (visionRes.detected_primary_brand) {
      visionScore = 15.0;
      signals.push({
        signal_id: "visual_brand_match",
        modality: "vision",
        status: "CLEAN",
        weight: 14.0,
        contribution: 0.0,
        summary: `Detected brand '${visionRes.detected_primary_brand}' aligns with domain or no mismatch observed.`,
      });
    }

    if (visionRes.visual_crp_detected) {
      credScore = Math.max(credScore, 60.0);
      if (!webRes.is_credential_requiring_page) {
        signals.push({
          signal_id: "visual_login_form",
          modality: "vision",
          status: "DETECTED",
          weight: 12.0,
          contribution: 12.0,
          summary: "Visual detector identified login form / password field UI components.",
        });
      }
    }
  } else {
    modalitiesMissing.push("computer_vision");
  }

  const allDoms = [
    ...(domainRes.sender_domain_detail ? [domainRes.sender_domain_detail] : []),
    ...(domainRes.url_domains || []),
  ];
  const brandSpoofTrue =
    emailRes.display_name_spoofing ||
    visionRes.brand_domain_mismatch ||
    allDoms.some((d) => d.typosquat_match && d.typosquat_match.is_lookalike);

  const credFormTrue =
    webRes.is_credential_requiring_page ||
    webRes.external_credential_submission ||
    visionRes.visual_crp_detected;

  const domainMismatchTrue =
    domainRes.email_url_consistency?.consistency_status === "MISMATCH_DETECTED" ||
    visionRes.brand_domain_mismatch ||
    webRes.cross_domain_redirect ||
    webRes.external_credential_submission;

  const urgencyHighTrue = nlpRes.overall_nlp_risk >= 0.55;

  const corroboratedFactors = [];
  if (brandSpoofTrue) corroboratedFactors.push("Brand Impersonation = TRUE");
  if (credFormTrue) corroboratedFactors.push("Credential Form Present = TRUE");
  if (domainMismatchTrue) corroboratedFactors.push("Domain Mismatch = TRUE");
  if (urgencyHighTrue) corroboratedFactors.push("Urgency / Coercion High = TRUE");

  let corroborationBonus = 0.0;
  if (corroboratedFactors.length >= 4) corroborationBonus = 24.0;
  else if (corroboratedFactors.length === 3) corroborationBonus = 16.0;
  else if (corroboratedFactors.length === 2) corroborationBonus = 8.0;

  const rawTotal = signals.reduce((acc, s) => acc + s.contribution, 0) + corroborationBonus;
  const threatScore = Math.round(Math.max(0.0, Math.min(100.0, rawTotal)));

  const severity =
    threatScore >= 85
      ? "CRITICAL"
      : threatScore >= 70
      ? "HIGH"
      : threatScore >= 45
      ? "MEDIUM"
      : threatScore >= 25
      ? "LOW"
      : "BENIGN";

  let primaryClassification;
  if (threatScore >= 70 && credFormTrue) primaryClassification = "Credential Harvesting Phishing";
  else if (threatScore >= 60 && brandSpoofTrue) primaryClassification = "Brand Spoofing & Deceptive Lure";
  else if (threatScore >= 45) primaryClassification = "Suspicious Social Engineering / Lookalike Artifact";
  else if (threatScore >= 25) primaryClassification = "Low-Confidence Anomaly (Review Recommended)";
  else primaryClassification = "No Verified Brand Spoofing or Credential Harvesting Indicators";

  const detCount = signals.filter((s) => s.status === "DETECTED").length;
  const cleanCount = signals.filter((s) => s.status === "CLEAN").length;
  const undefCount = signals.filter((s) => s.status === "UNDEFINED" || s.status === "SKIPPED").length;
  const oosCount = signals.filter((s) => s.status === "OUT_OF_SCOPE").length;

  const totalPossible = Math.max(modalitiesEvaluated.length + modalitiesMissing.length, 1);
  const completeness = Number((modalitiesEvaluated.length / totalPossible).toFixed(3));
  const calibratedConf =
    detCount > 0
      ? Number(Math.min(0.99, 0.45 + 0.35 * completeness + 0.05 * Math.min(detCount, 4)).toFixed(3))
      : Number(Math.min(0.95, 0.25 + 0.65 * completeness).toFixed(3));

  return {
    threat_score: threatScore,
    severity,
    primary_classification: primaryClassification,
    corroboration_bonus: corroborationBonus,
    corroborated_factors: corroboratedFactors,
    radar_metrics: {
      email_forensics: Number(Math.min(100.0, emailScore).toFixed(1)),
      domain_consistency: Number(Math.min(100.0, domainScore).toFixed(1)),
      nlp_coercion: Number(Math.min(100.0, nlpScore).toFixed(1)),
      visual_spoofing: Number(Math.min(100.0, visionScore).toFixed(1)),
      credential_harvesting: Number(Math.min(100.0, credScore).toFixed(1)),
    },
    signals,
    confidence_boundary: {
      detected_malicious_count: detCount,
      clean_signal_count: cleanCount,
      missing_or_undefined_count: undefCount,
      out_of_scope_count: oosCount,
      modalities_evaluated: modalitiesEvaluated,
      modalities_missing: modalitiesMissing,
      evidence_completeness: completeness,
      calibrated_confidence: calibratedConf,
      boundary_note:
        "Missing or Undefined signals (e.g. absent SPF/DKIM or offline DNS/screenshot) are never treated as affirmative proof of legitimacy.",
    },
    threat_class_boundary_warnings: boundaryWarnings,
  };
}
