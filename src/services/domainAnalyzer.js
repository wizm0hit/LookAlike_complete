import fs from "fs";
import net from "net";
import { domainToUnicode } from "url";
import { parse as parseTld } from "tldts";
import { getSettings } from "../config.js";

const HOMOGLYPH_MAP = {
  "\u0430": "a",
  "\u0435": "e",
  "\u043e": "o",
  "\u0440": "p",
  "\u0441": "c",
  "\u0443": "y",
  "\u0445": "x",
  "\u0456": "i",
  "\u0458": "j",
  "\u04bb": "h",
  "\u03b1": "a",
  "\u03bf": "o",
  "\u03c1": "p",
  "\u03b5": "e",
  "\u03b9": "i",
  "\u0131": "i",
  "\u0261": "g",
};

const LEET_MAP = { "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b" };

const RISKY_TLDS = new Set([
  "xyz", "top", "club", "online", "site", "info", "icu", "vip", "work",
  "click", "link", "live", "rest", "tk", "ml", "ga", "cf", "gq", "ru",
  "su", "buzz", "fit", "loan", "win", "bid", "support", "security",
]);

const AUTH_KEYWORDS = [
  "login", "signin", "sign-in", "auth", "verify", "verification", "secure",
  "security", "account", "update", "billing", "portal", "support", "confirm",
  "webmail", "sso", "recovery", "unlock", "password", "mfa", "alert",
];

let _cachedBrands = null;

export function loadBrandRegistry() {
  if (_cachedBrands) return _cachedBrands;
  const settings = getSettings();
  if (!fs.existsSync(settings.brandsRegistryPath)) {
    _cachedBrands = [];
    return _cachedBrands;
  }
  const raw = JSON.parse(fs.readFileSync(settings.brandsRegistryPath, "utf-8"));
  _cachedBrands = (raw.brands || []).map((item) => {
    const officialDomains = (item.official_domains || []).map((d) => d.toLowerCase());
    return {
      name: item.name,
      aliases: (item.aliases || []).map((a) => a.toLowerCase()),
      official_domains: officialDomains,
      official_registered_domains: new Set(officialDomains.map((d) => extractRegisteredDomain(d))),
      brand_colors_rgb: item.brand_colors_rgb || [],
    };
  });
  return _cachedBrands;
}

export function extractHost(urlOrDomain) {
  const value = String(urlOrDomain || "").trim();
  if (!value) return "";
  if (value.includes("://")) {
    try {
      const parsed = new URL(value);
      return (parsed.hostname || "").toLowerCase().replace(/^\.+|\.+$/g, "").replace(/^\[|\]$/g, "");
    } catch {
      // fall through
    }
  }
  if (value.includes("@") && !value.includes("/")) {
    return value.split("@").pop().toLowerCase().replace(/^\.+|\.+$/g, "");
  }
  return value.split("/")[0].split(":")[0].toLowerCase().replace(/^\.+|\.+$/g, "");
}

export function extractDomainParts(hostOrUrl) {
  const host = extractHost(hostOrUrl);
  if (!host) return { host: "", subdomain: "", registered: "", tld: "" };
  if (net.isIP(host)) {
    return { host, subdomain: "", registered: host, tld: "" };
  }
  const ext = parseTld(host, { allowPrivateDomains: true });
  const registered = (ext.domain || host).toLowerCase();
  const subdomain = (ext.subdomain || "").toLowerCase();
  const tld = (ext.publicSuffix || "").toLowerCase();
  return { host, subdomain, registered, tld };
}

export function extractRegisteredDomain(hostOrUrl) {
  return extractDomainParts(hostOrUrl).registered;
}

export function damerauLevenshtein(a, b) {
  const la = a.length;
  const lb = b.length;
  if (la === 0) return lb;
  if (lb === 0) return la;
  const dp = Array.from({ length: la + 1 }, () => new Array(lb + 1).fill(0));
  for (let i = 0; i <= la; i++) dp[i][0] = i;
  for (let j = 0; j <= lb; j++) dp[0][j] = j;
  for (let i = 1; i <= la; i++) {
    for (let j = 1; j <= lb; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        dp[i][j] = Math.min(dp[i][j], dp[i - 2][j - 2] + cost);
      }
    }
  }
  return dp[la][lb];
}

export function shannonEntropy(text) {
  if (!text) return 0.0;
  const freq = new Map();
  for (const ch of text) freq.set(ch, (freq.get(ch) || 0) + 1);
  const len = text.length;
  let sum = 0;
  for (const c of freq.values()) {
    const p = c / len;
    sum -= p * Math.log2(p);
  }
  return Number(sum.toFixed(3));
}

export function normalizeHomoglyphs(text) {
  let changed = false;
  let out = "";
  for (const ch of text) {
    if (HOMOGLYPH_MAP[ch]) {
      out += HOMOGLYPH_MAP[ch];
      changed = true;
    } else {
      out += ch;
    }
  }
  if (out.includes("xn--")) {
    try {
      const decoded = domainToUnicode(out);
      if (decoded && decoded !== out) {
        const inner = normalizeHomoglyphs(decoded);
        return { normalized: inner.normalized, changed: true };
      }
    } catch {
      // ignore
    }
  }
  return { normalized: out, changed };
}

function translateLeet(str) {
  return str
    .replace(/[0134578]/g, (c) => LEET_MAP[c] || c)
    .replace(/rn/g, "m")
    .replace(/vv/g, "w");
}

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function detectBrandInText(text, brands = null) {
  if (!text) return null;
  const list = brands || loadBrandRegistry();
  const lowered = text.toLowerCase();
  for (const brand of list) {
    const sorted = [...brand.aliases].sort((a, b) => b.length - a.length);
    for (const alias of sorted) {
      const re = new RegExp(`\\b${escapeRegExp(alias)}\\b`, "i");
      if (re.test(lowered)) return brand.name;
    }
  }
  return null;
}

export function matchTyposquatOrLookalike(host, registeredDomain, brands = null) {
  if (!registeredDomain) return null;
  const list = brands || loadBrandRegistry();

  for (const brand of list) {
    if (brand.official_domains.includes(host) || brand.official_registered_domains.has(registeredDomain)) {
      return {
        inspected_domain: registeredDomain,
        target_brand: brand.name,
        official_domain: brand.official_domains[0],
        technique: "exact_official",
        edit_distance: 0,
        similarity_score: 1.0,
        is_lookalike: false,
      };
    }
  }

  const { normalized: normHost, changed: hasHomoglyph } = normalizeHomoglyphs(host);
  const normReg = hasHomoglyph ? extractRegisteredDomain(normHost) : registeredDomain;
  const normLabel = normReg.includes(".") ? normReg.split(".")[0] : normReg;
  const leetLabel = translateLeet(normLabel);
  const fullHostClean = normHost.replace(/[0134578]/g, (c) => LEET_MAP[c] || c);

  let bestMatch = null;
  let bestSim = 0.0;

  for (const brand of list) {
    for (const official of brand.official_domains) {
      const officialReg = extractRegisteredDomain(official);
      const officialLabel = officialReg.split(".")[0];
      if (officialLabel.length < 3) continue;

      if (hasHomoglyph && (normReg === officialReg || normLabel === officialLabel)) {
        return {
          inspected_domain: registeredDomain,
          target_brand: brand.name,
          official_domain: officialReg,
          technique: host.includes("xn--") ? "punycode" : "homoglyph",
          edit_distance: 0,
          similarity_score: 0.98,
          is_lookalike: true,
        };
      }

      if (leetLabel !== normLabel && leetLabel === officialLabel) {
        return {
          inspected_domain: registeredDomain,
          target_brand: brand.name,
          official_domain: officialReg,
          technique: "homoglyph_lookalike",
          edit_distance: damerauLevenshtein(normLabel, officialLabel),
          similarity_score: 0.96,
          is_lookalike: true,
        };
      }

      for (const alias of brand.aliases) {
        const compactAlias = alias.replace(/\s+/g, "");
        if (
          compactAlias.length >= 4 &&
          (fullHostClean.includes(compactAlias) || leetLabel.includes(compactAlias))
        ) {
          const sim = AUTH_KEYWORDS.some((k) => fullHostClean.includes(k)) ? 0.90 : 0.82;
          if (sim > bestSim) {
            bestSim = sim;
            bestMatch = {
              inspected_domain: registeredDomain,
              target_brand: brand.name,
              official_domain: officialReg,
              technique: "combosquat",
              edit_distance: damerauLevenshtein(normLabel, officialLabel),
              similarity_score: sim,
              is_lookalike: true,
            };
          }
        }
      }

      for (const candidateLabel of new Set([normLabel, leetLabel])) {
        const dist = damerauLevenshtein(candidateLabel, officialLabel);
        const maxLen = Math.max(candidateLabel.length, officialLabel.length, 1);
        const sim = Number((1.0 - dist / maxLen).toFixed(3));
        const threshold = officialLabel.length <= 5 ? 1 : 2;
        if (dist > 0 && dist <= threshold && sim >= 0.65 && sim > bestSim) {
          bestSim = sim;
          bestMatch = {
            inspected_domain: registeredDomain,
            target_brand: brand.name,
            official_domain: officialReg,
            technique: "levenshtein",
            edit_distance: dist,
            similarity_score: sim,
            is_lookalike: true,
          };
        }
      }
    }
  }

  return bestMatch;
}

export function analyzeSingleDomain(urlOrDomain, brands = null) {
  const list = brands || loadBrandRegistry();
  const raw = String(urlOrDomain || "").trim();
  let hasAtObfuscation = false;
  if (raw.includes("://")) {
    try {
      const parsed = new URL(raw);
      hasAtObfuscation = Boolean(parsed.username || parsed.password || raw.split("/")[2]?.includes("@"));
    } catch {
      // ignore
    }
  }

  const { host, subdomain, registered, tld } = extractDomainParts(raw);
  const isIp = Boolean(host && net.isIP(host));
  const { changed: hasHomoglyph } = normalizeHomoglyphs(host);
  const hasPunycode = host.includes("xn--");
  const subClean = subdomain.replace(/\./g, "");
  const subEntropy = shannonEntropy(subClean);
  const highEntropySub = (subClean.length >= 12 && subEntropy >= 3.4) || (subdomain.match(/\./g) || []).length >= 3;
  const riskyTld = RISKY_TLDS.has(tld);
  const typo = isIp ? null : matchTyposquatOrLookalike(host, registered, list);

  let risk = 0.0;
  const flags = [];

  if (isIp) {
    risk += 0.55;
    flags.push("ip_literal_host");
  }
  if (hasAtObfuscation) {
    risk += 0.45;
    flags.push("url_at_symbol_obfuscation");
  }
  if (hasPunycode) {
    risk += 0.35;
    flags.push("idn_punycode_domain");
  }
  if (hasHomoglyph) {
    risk += 0.45;
    flags.push("unicode_homoglyph_detected");
  }
  if (highEntropySub) {
    risk += 0.25;
    flags.push(`high_entropy_or_deep_subdomain(H=${subEntropy})`);
  }
  if (riskyTld) {
    risk += 0.20;
    flags.push(`elevated_risk_tld(.${tld})`);
  }
  if (typo && typo.is_lookalike) {
    risk += ["homoglyph", "homoglyph_lookalike", "punycode", "levenshtein"].includes(typo.technique) ? 0.65 : 0.50;
    flags.push(
      `lookalike_brand(${typo.target_brand}, technique=${typo.technique}, dist=${typo.edit_distance})`
    );
  } else if (!typo && ["365", "verification", "secure-update", "auth-portal"].some((k) => host.includes(k))) {
    risk += 0.25;
    flags.push("suspicious_credential_lure_hostname");
  }

  return {
    url_or_domain: raw,
    host,
    subdomain: subdomain || null,
    registered_domain: registered,
    tld: tld || null,
    subdomain_entropy: subEntropy,
    high_entropy_subdomain: highEntropySub,
    is_ip_literal: isIp,
    has_punycode: hasPunycode,
    has_homoglyph: hasHomoglyph,
    has_at_obfuscation: hasAtObfuscation,
    risky_tld: riskyTld,
    dns_resolves: null,
    typosquat_match: typo,
    domain_risk_score: Number(Math.min(risk, 1.0).toFixed(3)),
    flags,
  };
}

export function analyzeDomainsAndConsistency({ emailResult = null, targetUrl = null, finalLandingUrl = null } = {}) {
  const start = performance.now();
  const brands = loadBrandRegistry();
  let senderDetail = null;
  const urlDetails = [];
  const seenUrls = new Set();
  const flags = [];

  if (emailResult && emailResult.present && emailResult.from_info?.domain) {
    senderDetail = analyzeSingleDomain(emailResult.from_info.domain, brands);
    for (const f of senderDetail.flags) flags.push(`sender:${f}`);
  }

  const candidates = [];
  if (targetUrl) candidates.push(targetUrl);
  if (finalLandingUrl && finalLandingUrl !== targetUrl) candidates.push(finalLandingUrl);
  if (emailResult && emailResult.present) {
    for (const link of (emailResult.extracted_links || []).slice(0, 25)) {
      candidates.push(link.url);
    }
  }

  for (const url of candidates) {
    if (!seenUrls.has(url)) {
      seenUrls.add(url);
      const detail = analyzeSingleDomain(url, brands);
      urlDetails.push(detail);
      for (const f of detail.flags) {
        if (!flags.includes(f)) flags.push(f);
      }
    }
  }

  let primaryTarget = urlDetails[0] || null;
  if (finalLandingUrl) {
    const found = urlDetails.find((d) => d.url_or_domain === finalLandingUrl);
    if (found) primaryTarget = found;
  }

  const consistency = {
    evaluated: false,
    sender_domain: null,
    sender_claimed_brand: null,
    destination_domain: null,
    anchor_text_mismatch_count: 0,
    sender_to_url_domain_mismatch: false,
    brand_to_destination_mismatch: false,
    consistency_status: "UNDEFINED",
    findings: [],
  };

  if (emailResult && emailResult.present) {
    consistency.evaluated = true;
    const senderReg = emailResult.from_info?.registered_domain || null;
    consistency.sender_domain = senderReg;
    const claimedBrand =
      emailResult.spoofed_brand_in_display_name ||
      detectBrandInText(
        `${emailResult.from_info?.display_name || ""} ${emailResult.subject || ""}`,
        brands
      );
    consistency.sender_claimed_brand = claimedBrand;

    const destReg = primaryTarget?.registered_domain || null;
    consistency.destination_domain = destReg;

    const anchorMismatches = (emailResult.extracted_links || []).filter((l) => l.anchor_href_mismatch).length;
    consistency.anchor_text_mismatch_count = anchorMismatches;
    if (anchorMismatches > 0) {
      consistency.findings.push(
        `${anchorMismatches} link(s) display a misleading anchor host different from their href target.`
      );
    }

    if (senderReg && destReg && senderReg !== destReg) {
      const sameBrand = brands.some(
        (b) =>
          b.official_registered_domains.has(senderReg) &&
          b.official_registered_domains.has(destReg)
      );
      if (!sameBrand) {
        consistency.sender_to_url_domain_mismatch = true;
        consistency.findings.push(
          `Sender domain (${senderReg}) diverges from destination URL domain (${destReg}).`
        );
      }
    }

    if (claimedBrand && destReg) {
      const brandEntry = brands.find((b) => b.name === claimedBrand);
      if (brandEntry && !brandEntry.official_registered_domains.has(destReg)) {
        consistency.brand_to_destination_mismatch = true;
        consistency.findings.push(
          `Claimed/displayed brand '${claimedBrand}' does not match destination domain (${destReg}).`
        );
      }
    }

    if (
      consistency.anchor_text_mismatch_count > 0 ||
      consistency.sender_to_url_domain_mismatch ||
      consistency.brand_to_destination_mismatch
    ) {
      consistency.consistency_status = "MISMATCH_DETECTED";
      flags.push("email_to_url_consistency_mismatch");
    } else if (destReg) {
      consistency.consistency_status = "CONSISTENT";
    } else {
      consistency.consistency_status = "UNDEFINED";
    }
  }

  const allScores = urlDetails.map((d) => d.domain_risk_score);
  if (senderDetail) allScores.push(senderDetail.domain_risk_score);
  let maxRisk = allScores.length ? Math.max(...allScores) : 0.0;
  if (consistency.consistency_status === "MISMATCH_DETECTED") {
    maxRisk = Math.max(maxRisk, 0.65);
  }

  return {
    present: Boolean(senderDetail || urlDetails.length),
    sender_domain_detail: senderDetail,
    url_domains: urlDetails,
    primary_target_domain: primaryTarget,
    email_url_consistency: consistency,
    max_domain_risk_score: Number(Math.min(maxRisk, 1.0).toFixed(3)),
    flags,
    latency_ms: Number((performance.now() - start).toFixed(2)),
  };
}
