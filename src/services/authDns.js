import dns from "dns/promises";
import { getSettings } from "../config.js";

const STATUS_MAP = {
  pass: "PASS",
  fail: "FAIL",
  hardfail: "FAIL",
  softfail: "SOFTFAIL",
  neutral: "NEUTRAL",
  none: "NONE",
  temperror: "TEMPERROR",
  permerror: "PERMERROR",
};

function parseVerdict(token) {
  if (!token) return "Undefined";
  return STATUS_MAP[token.trim().toLowerCase()] || "Undefined";
}

export function parseAuthHeaders(authResultsHeaders = [], receivedSpfHeaders = [], hasDkimSignature = false) {
  const evaluation = {
    spf: "Undefined",
    dkim: "Undefined",
    dmarc: "Undefined",
    spf_dns_record: null,
    dmarc_dns_record: null,
    dns_lookup_performed: false,
    dns_lookup_error: null,
    header_auth_results_raw: authResultsHeaders,
    anomalies: [],
    notes: [],
  };

  for (const header of authResultsHeaders) {
    const lowered = String(header).toLowerCase();
    const spfM = lowered.match(/\bspf\s*=\s*(pass|fail|hardfail|softfail|neutral|none|temperror|permerror)/);
    if (spfM && evaluation.spf === "Undefined") evaluation.spf = parseVerdict(spfM[1]);

    const dkimM = lowered.match(/\bdkim\s*=\s*(pass|fail|neutral|none|temperror|permerror)/);
    if (dkimM && evaluation.dkim === "Undefined") evaluation.dkim = parseVerdict(dkimM[1]);

    const dmarcM = lowered.match(/\bdmarc\s*=\s*(pass|fail|bestguesspass|none|temperror|permerror)/);
    if (dmarcM && evaluation.dmarc === "Undefined") {
      evaluation.dmarc = dmarcM[1] === "bestguesspass" ? "PASS" : parseVerdict(dmarcM[1]);
    }
  }

  if (evaluation.spf === "Undefined") {
    for (const spfHdr of receivedSpfHeaders) {
      const m = String(spfHdr).toLowerCase().match(/^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b/);
      if (m) {
        evaluation.spf = parseVerdict(m[1]);
        break;
      }
    }
  }

  if (evaluation.dkim === "Undefined" && !hasDkimSignature) {
    evaluation.notes.push("No DKIM-Signature or Authentication-Results DKIM verdict present (Undefined).");
  }

  for (const [proto, status] of [
    ["SPF", evaluation.spf],
    ["DKIM", evaluation.dkim],
    ["DMARC", evaluation.dmarc],
  ]) {
    if (status === "FAIL" || status === "SOFTFAIL") {
      evaluation.anomalies.push(`${proto} authentication ${status}`);
    } else if (status === "Undefined") {
      evaluation.notes.push(`${proto} verdict absent in headers; represented as Undefined.`);
    }
  }

  return evaluation;
}

async function resolveTxtWithTimeout(domain, timeoutMs) {
  let timer;
  try {
    const res = await Promise.race([
      dns.resolveTxt(domain),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error("DNS timeout")), timeoutMs);
      }),
    ]);
    return res.map((chunks) => chunks.join(""));
  } finally {
    clearTimeout(timer);
  }
}

export async function enrichWithDnsRecords(evaluation, senderDomain, enableLiveDns = true) {
  const settings = getSettings();
  if (!senderDomain || !enableLiveDns || !settings.dnsLookupEnabled) {
    return evaluation;
  }

  evaluation.dns_lookup_performed = true;
  const [spfRes, dmarcRes] = await Promise.allSettled([
    resolveTxtWithTimeout(senderDomain, settings.dnsTimeoutMs),
    resolveTxtWithTimeout(`_dmarc.${senderDomain}`, settings.dnsTimeoutMs),
  ]);

  if (spfRes.status === "fulfilled") {
    const spfTxt = spfRes.value.find((t) => t.toLowerCase().startsWith("v=spf1"));
    if (spfTxt) evaluation.spf_dns_record = spfTxt;
    else evaluation.anomalies.push(`Domain ${senderDomain} publishes no SPF DNS TXT record.`);
  } else {
    evaluation.notes.push(`SPF DNS lookup unavailable (${spfRes.reason?.message || "error"}).`);
  }

  if (dmarcRes.status === "fulfilled") {
    const dmarcTxt = dmarcRes.value.find((t) => t.toLowerCase().startsWith("v=dmarc1"));
    if (dmarcTxt) evaluation.dmarc_dns_record = dmarcTxt;
    else evaluation.anomalies.push(`Domain ${senderDomain} publishes no DMARC policy (_dmarc).`);
  } else {
    evaluation.notes.push(`DMARC DNS lookup unavailable (${dmarcRes.reason?.message || "error"}).`);
  }

  return evaluation;
}
