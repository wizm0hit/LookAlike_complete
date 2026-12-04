import crypto from "crypto";

function uuid5Like(input) {
  const hash = crypto.createHash("sha256").update(String(input)).digest("hex");
  return `${hash.slice(0, 8)}-${hash.slice(8, 12)}-5${hash.slice(13, 16)}-8${hash.slice(17, 20)}-${hash.slice(20, 32)}`;
}

export function exportStixBundle(report) {
  const nowIso = new Date().toISOString();
  const identityId = "identity--41a10000-0000-4000-8000-000000000021";
  const objects = [
    {
      type: "identity",
      spec_version: "2.1",
      id: identityId,
      created: nowIso,
      modified: nowIso,
      name: "LookAlike Multimodal Phishing Detection Engine (Project 21)",
      identity_class: "system",
    },
  ];
  const objectRefs = [identityId];

  const observedUrls = [];
  if (report.web_sandbox?.initial_url) observedUrls.push(report.web_sandbox.initial_url);
  if (report.web_sandbox?.final_url && !observedUrls.includes(report.web_sandbox.final_url)) {
    observedUrls.push(report.web_sandbox.final_url);
  }
  for (const link of (report.email_forensics?.extracted_links || []).slice(0, 10)) {
    if (link.url && !observedUrls.includes(link.url)) observedUrls.push(link.url);
  }

  for (const url of observedUrls) {
    const indId = `indicator--${uuid5Like(`url:${url}`)}`;
    const escaped = url.replace(/'/g, "\\'");
    objects.push({
      type: "indicator",
      spec_version: "2.1",
      id: indId,
      created: nowIso,
      modified: nowIso,
      created_by_ref: identityId,
      name: `Suspect Phishing URL (${report.threat_fusion.severity})`,
      description: report.attack_story.headline,
      indicator_types: report.threat_fusion.threat_score >= 45 ? ["malicious-activity"] : ["anomalous-activity"],
      pattern: `[url:value = '${escaped}']`,
      pattern_type: "stix",
      valid_from: nowIso,
      confidence: Math.round((report.threat_fusion.confidence_boundary?.calibrated_confidence || 0) * 100),
    });
    objectRefs.push(indId);
  }

  if (report.email_forensics?.present && report.email_forensics.from_info?.address) {
    const addr = report.email_forensics.from_info.address;
    const indId = `indicator--${uuid5Like(`email:${addr}`)}`;
    objects.push({
      type: "indicator",
      spec_version: "2.1",
      id: indId,
      created: nowIso,
      modified: nowIso,
      created_by_ref: identityId,
      name: "Suspect Phishing Sender Address",
      pattern: `[email-addr:value = '${addr}']`,
      pattern_type: "stix",
      valid_from: nowIso,
    });
    objectRefs.push(indId);
  }

  const reportId = `report--${uuid5Like(`report:${report.investigation_id}`)}`;
  objects.push({
    type: "report",
    spec_version: "2.1",
    id: reportId,
    created: nowIso,
    modified: nowIso,
    created_by_ref: identityId,
    name: `LookAlike Incident Report ${report.investigation_id}: ${report.attack_story.headline}`,
    description: report.attack_story.narrative_summary,
    published: nowIso,
    report_types: ["threat-report"],
    object_refs: objectRefs,
    x_lookalike_threat_score: report.threat_fusion.threat_score,
    x_lookalike_severity: report.threat_fusion.severity,
    x_lookalike_verdict: report.verdict,
  });

  return {
    type: "bundle",
    id: `bundle--${crypto.randomUUID()}`,
    objects,
  };
}
