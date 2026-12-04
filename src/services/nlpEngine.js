const VECTOR_PATTERNS = {
  urgency: [
    [/\bwithin\s+(?:\d+\s+)?(?:hours?|hrs?|minutes?|mins?|24h|48h)\b/gi, 0.42],
    [/\bimmediate(?:ly)?\s+(?:action|attention|verification|response|update)\b/gi, 0.40],
    [/\burgent(?:ly)?\b/gi, 0.28],
    [/\bact\s+now\b/gi, 0.34],
    [/\bexpires?\s+(?:today|soon|in\s+\d+)\b/gi, 0.35],
    [/\bfinal\s+(?:warning|notice|reminder)\b/gi, 0.38],
    [/\btime[- ]sensitive\b/gi, 0.30],
    [/\brequired\s+immediately\b/gi, 0.35],
    [/\bas\s+soon\s+as\s+possible\b/gi, 0.28],
    [/\bwithout\s+delay\b/gi, 0.30],
    [/\blimited\s+time\b/gi, 0.28],
  ],
  coercion: [
    [/\baccount\s+(?:will\s+be\s+|has\s+been\s+)?(?:suspended|locked|disabled|terminated|restricted|closed)\b/gi, 0.48],
    [/\bimmediate\s+account\s+suspension\b/gi, 0.50],
    [/\bunauthorized\s+(?:access|login|sign[- ]?in|activity)\b/gi, 0.36],
    [/\bunusual\s+activity\b/gi, 0.34],
    [/\bsecurity\s+(?:alert|breach|violation|hold)\b/gi, 0.32],
    [/\bfailure\s+to\s+(?:verify|comply|update)\b/gi, 0.40],
    [/\bpermanent(?:ly)?\s+(?:deleted|suspended|locked|lost)\b/gi, 0.44],
    [/\blegal\s+action\b/gi, 0.38],
  ],
  credential_prompt: [
    [/\bverify\s+your\s+(?:account|identity|password|credentials|login|email)\b/gi, 0.46],
    [/\bconfirm\s+your\s+(?:password|identity|account|credentials|pin|otp)\b/gi, 0.46],
    [/\b(?:re-?enter|update|reset|validate|review)\s+your\s+(?:password|credentials|login|identity|account)\b/gi, 0.45],
    [/\baccount\s+requires\s+verification\b/gi, 0.42],
    [/\bsign\s+in\s+(?:here|below|now|to\s+continue|to\s+verify)\b/gi, 0.34],
    [/\bclick\s+(?:here|below|the\s+link)\b/gi, 0.32],
    [/\bclick\s+(?:here|below|the\s+link)\s+to\s+(?:login|verify|unlock|restore)\b/gi, 0.42],
    [/\bmfa|2fa|one[- ]time\s+(?:code|password)|security\s+code\b/gi, 0.25],
    [/\bauthentication\s+required\b/gi, 0.34],
  ],
  financial_prompt: [
    [/\b(?:invoice|payment|billing|wire\s+transfer|remittance)\s+(?:overdue|failed|declined|pending|update)\b/gi, 0.42],
    [/\bupdate\s+(?:your\s+)?(?:payment|billing|credit\s+card|bank)\s+(?:method|details|information)\b/gi, 0.48],
    [/\bbank\s+account\s+details\b/gi, 0.44],
    [/\btax\s+refund\b/gi, 0.35],
    [/\bdirect\s+deposit\b/gi, 0.30],
    [/\bpayroll\b/gi, 0.28],
    [/\bgift\s+card\b/gi, 0.36],
  ],
};

const EVIDENCE_PATTERNS = {
  suspicious_phrases: [
    /\bverify your account\b/gi,
    /\baccount (?:has been )?suspended\b/gi,
    /\bconfirm your password\b/gi,
    /\bclick here\b/gi,
    /\bunusual activity\b/gi,
    /\bupdate your credentials\b/gi,
    /\bvalidate your identity\b/gi,
    /\bbank account details\b/gi,
    /\baccount requires verification\b/gi,
    /\breview your account\b/gi,
    /\breset your password\b/gi,
  ],
  urgency_phrases: [
    /\bimmediately\b/gi,
    /\burgent action required\b/gi,
    /\bact now\b/gi,
    /\bwithin 24 hours\b/gi,
    /\baccount will be closed\b/gi,
    /\bfinal warning\b/gi,
    /\bexpires today\b/gi,
    /\blimited time\b/gi,
    /\bas soon as possible\b/gi,
    /\bwithout delay\b/gi,
  ],
};

function sigmoid(x) {
  return 1.0 / (1.0 + Math.exp(-x));
}

function detectEvidencePhrases(text) {
  const evidence = [];
  for (const [category, patterns] of Object.entries(EVIDENCE_PATTERNS)) {
    for (const pattern of patterns) {
      const matches = text.match(pattern);
      if (matches && matches.length > 0) {
        evidence.push({ category, phrase: matches[0], count: matches.length });
      }
    }
  }
  return evidence;
}

function extractSpans(text) {
  const spans = [];
  const seen = new Set();
  for (const [category, patterns] of Object.entries(VECTOR_PATTERNS)) {
    for (const [regex, weight] of patterns) {
      for (const m of text.matchAll(regex)) {
        const phrase = m[0].replace(/\s+/g, " ").trim();
        const key = `${category}::${phrase.toLowerCase()}`;
        if (!seen.has(key)) {
          seen.add(key);
          spans.push({ category, phrase, weight });
        }
      }
    }
  }
  return spans;
}

function classifyIntentLabel(urgency, coercion, cred, fin) {
  if (cred >= 0.60 && (urgency >= 0.55 || coercion >= 0.55)) return "COERCIVE_CREDENTIAL_HARVESTING";
  if (cred >= 0.60) return "CREDENTIAL_SOLICITATION";
  if (fin >= 0.60) return "FINANCIAL_BEC_PROMPT";
  if (coercion >= 0.60 || urgency >= 0.65) return "SOCIAL_ENGINEERING_COERCION";
  return "BENIGN_INFORMATIONAL";
}

export function analyzeNlp({ subject = null, bodyText = null } = {}) {
  const start = performance.now();
  const combined = [subject || "", bodyText || ""].map((s) => s.trim()).filter(Boolean).join("\n");
  if (!combined) {
    return {
      present: false,
      model_backend: "calibrated_local_classifier",
      urgency_score: 0.0,
      coercion_score: 0.0,
      credential_prompt_score: 0.0,
      financial_prompt_score: 0.0,
      overall_nlp_risk: 0.0,
      intent_label: "BENIGN_INFORMATIONAL",
      evidence_spans: [],
      distilbert_prediction: null,
      distilbert_confidence: null,
      evidence_phrases: [],
      warnings: [],
      latency_ms: Number((performance.now() - start).toFixed(2)),
    };
  }

  const evidencePhrases = detectEvidencePhrases(combined);
  const spans = extractSpans(combined);
  const rawSums = { urgency: 0.0, coercion: 0.0, credential_prompt: 0.0, financial_prompt: 0.0 };
  for (const sp of spans) rawSums[sp.category] += sp.weight;

  const urgency = rawSums.urgency > 0 ? Number(sigmoid((rawSums.urgency - 0.30) * 5.2).toFixed(3)) : 0.02;
  const coercion = rawSums.coercion > 0 ? Number(sigmoid((rawSums.coercion - 0.30) * 5.2).toFixed(3)) : 0.02;
  const cred = rawSums.credential_prompt > 0 ? Number(sigmoid((rawSums.credential_prompt - 0.28) * 5.2).toFixed(3)) : 0.02;
  const fin = rawSums.financial_prompt > 0 ? Number(sigmoid((rawSums.financial_prompt - 0.30) * 5.0).toFixed(3)) : 0.02;

  const topVec = Math.max(urgency, coercion, cred, fin);
  const weighted = 0.28 * urgency + 0.28 * coercion + 0.32 * cred + 0.12 * fin;
  const overall = Number(Math.min(1.0, 0.55 * topVec + 0.45 * weighted).toFixed(3));
  const intentLabel = classifyIntentLabel(urgency, coercion, cred, fin);

  return {
    present: true,
    model_backend: "calibrated_local_classifier",
    urgency_score: urgency,
    coercion_score: coercion,
    credential_prompt_score: cred,
    financial_prompt_score: fin,
    overall_nlp_risk: overall,
    intent_label: intentLabel,
    evidence_spans: spans,
    distilbert_prediction: null,
    distilbert_confidence: null,
    evidence_phrases: evidencePhrases,
    warnings: [],
    latency_ms: Number((performance.now() - start).toFixed(2)),
  };
}
