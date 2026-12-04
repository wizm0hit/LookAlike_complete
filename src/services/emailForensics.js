import crypto from "crypto";
import path from "path";
import * as cheerio from "cheerio";
import { simpleParser } from "mailparser";
import { DANGEROUS_EXECUTABLE_EXTENSIONS } from "../security.js";
import { enrichWithDnsRecords, parseAuthHeaders } from "./authDns.js";
import {
  detectBrandInText,
  extractHost,
  extractRegisteredDomain,
  loadBrandRegistry,
} from "./domainAnalyzer.js";

const URL_REGEX = /https?:\/\/[^\s<>'"()\[\]]+/gi;
const EMAIL_IN_TEXT_REGEX = /[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/;

function parseAddressField(addrObj, rawText = null) {
  if (addrObj && addrObj.value && addrObj.value.length > 0) {
    const first = addrObj.value[0];
    const displayName = (first.name || "").trim() || null;
    const address = (first.address || "").trim().toLowerCase() || null;
    if (!address || !address.includes("@")) {
      return { display_name: displayName, address, local_part: null, domain: null, registered_domain: null };
    }
    const [localPart, domain] = address.split("@");
    return {
      display_name: displayName,
      address,
      local_part: localPart,
      domain,
      registered_domain: extractRegisteredDomain(domain) || null,
    };
  }
  if (rawText) {
    const m = String(rawText).match(/^(?:"?([^"<]*)"?\s*)?<?([^\s<>@]+@[^\s<>@]+)>?$/);
    if (m) {
      const displayName = (m[1] || "").trim() || null;
      const address = (m[2] || "").trim().toLowerCase();
      const [localPart, domain] = address.split("@");
      return {
        display_name: displayName,
        address,
        local_part: localPart,
        domain,
        registered_domain: extractRegisteredDomain(domain) || null,
      };
    }
  }
  return { display_name: null, address: null, local_part: null, domain: null, registered_domain: null };
}

function parseReceivedHops(headers) {
  const arr = Array.isArray(headers) ? headers : headers ? [headers] : [];
  return [...arr].reverse().map((rawVal, idx) => {
    const raw = String(rawVal);
    const fromM = raw.match(/\bfrom\s+([^\s(;]+)/i);
    const byM = raw.match(/\bby\s+([^\s(;]+)/i);
    const ts = raw.includes(";") ? raw.split(";").pop().trim() : null;
    return {
      hop_index: idx + 1,
      raw: raw.replace(/\s+/g, " ").trim(),
      from_host: fromM ? fromM[1] : null,
      by_host: byM ? byM[1] : null,
      timestamp: ts,
    };
  });
}

function extractLinksFromBodies(textBody, htmlBody) {
  const links = [];
  const seenPairs = new Set();

  if (htmlBody) {
    const $ = cheerio.load(htmlBody);
    $("a[href]").each((_, el) => {
      const href = ($(el).attr("href") || "").trim();
      if (!/^https?:\/\//i.test(href)) return;
      const anchorText = $(el).text().replace(/\s+/g, " ").trim() || null;
      const urlHost = extractHost(href) || null;
      const urlReg = extractRegisteredDomain(href) || null;

      let claimedHost = null;
      let mismatch = false;
      if (anchorText) {
        const anchorUrlM = anchorText.match(/https?:\/\/[^\s<>'"()\[\]]+/i);
        if (anchorUrlM) {
          claimedHost = extractHost(anchorUrlM[0]) || null;
        } else if (/^[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:\/\S*)?$/.test(anchorText)) {
          claimedHost = extractHost(anchorText) || null;
        }
        if (claimedHost && urlReg) {
          const claimedReg = extractRegisteredDomain(claimedHost);
          if (claimedReg && claimedReg !== urlReg) mismatch = true;
        }
      }

      const key = `${href}::${anchorText || ""}`;
      if (!seenPairs.has(key)) {
        seenPairs.add(key);
        links.push({
          url: href,
          anchor_text: anchorText,
          anchor_claimed_host: claimedHost,
          url_host: urlHost,
          url_registered_domain: urlReg,
          anchor_href_mismatch: mismatch,
          source: "html_anchor",
        });
      }
    });
  }

  const anchorDisplayUrls = new Set(
    links
      .filter((l) => l.anchor_text && /^https?:\/\/[^\s<>'"()\[\]]+$/i.test(l.anchor_text.trim()))
      .map((l) => l.anchor_text.trim().replace(/[.,;:]+$/, ""))
  );

  let htmlWithoutAnchors = "";
  if (htmlBody) {
    const $ = cheerio.load(htmlBody);
    $("a").remove();
    htmlWithoutAnchors = $.text().replace(/\s+/g, " ").trim();
  }

  const combined = `${textBody}\n${htmlWithoutAnchors}`;
  for (const m of combined.matchAll(URL_REGEX)) {
    const url = m[0].replace(/[.,;:]+$/, "");
    if (anchorDisplayUrls.has(url) || links.some((l) => l.url === url)) continue;
    try {
      const parsed = new URL(url);
      if (!parsed.hostname) continue;
      links.push({
        url,
        anchor_text: null,
        anchor_claimed_host: null,
        url_host: parsed.hostname.toLowerCase(),
        url_registered_domain: extractRegisteredDomain(parsed.hostname) || null,
        anchor_href_mismatch: false,
        source: "plaintext",
      });
    } catch {
      // ignore invalid url
    }
  }

  return links;
}

function getHeaderList(headersMap, key) {
  if (!headersMap) return [];
  const val = headersMap.get(key.toLowerCase());
  if (!val) return [];
  if (Array.isArray(val)) return val.map((v) => (typeof v === "string" ? v : v.text || String(v)));
  return [typeof val === "string" ? val : val.text || String(val)];
}

export async function parseEmlBytes(rawInput, enableLiveDns = true) {
  const start = performance.now();
  const buf = Buffer.isBuffer(rawInput) ? rawInput : Buffer.from(String(rawInput || ""), "utf-8");
  if (!buf.length || !buf.toString("utf-8").trim()) {
    throw new Error("Empty .eml payload.");
  }

  const parsed = await simpleParser(buf);
  const fromInfo = parseAddressField(parsed.from, getHeaderList(parsed.headers, "from")[0]);
  const replyToInfo = parseAddressField(parsed.replyTo, getHeaderList(parsed.headers, "reply-to")[0]);
  const returnPathInfo = parseAddressField(null, getHeaderList(parsed.headers, "return-path")[0]);

  if (!fromInfo.address && !parsed.subject && !parsed.headers.has("received")) {
    throw new Error("Malformed email: missing core RFC 5322 headers (From/Subject/Received).");
  }

  const replyToMismatch = Boolean(
    replyToInfo.domain && fromInfo.registered_domain && replyToInfo.registered_domain !== fromInfo.registered_domain
  );
  const returnPathMismatch = Boolean(
    returnPathInfo.domain && fromInfo.registered_domain && returnPathInfo.registered_domain !== fromInfo.registered_domain
  );

  const brands = loadBrandRegistry();
  let displaySpoof = false;
  let spoofedBrand = null;
  if (fromInfo.display_name) {
    const emb = fromInfo.display_name.match(EMAIL_IN_TEXT_REGEX);
    if (emb && fromInfo.registered_domain) {
      const embReg = extractRegisteredDomain(emb[1]);
      if (embReg && embReg !== fromInfo.registered_domain) displaySpoof = true;
    }
    const detectedBrand = detectBrandInText(fromInfo.display_name, brands);
    if (detectedBrand && fromInfo.registered_domain) {
      const brandEntry = brands.find((b) => b.name === detectedBrand);
      if (brandEntry && !brandEntry.official_registered_domains.has(fromInfo.registered_domain)) {
        displaySpoof = true;
        spoofedBrand = detectedBrand;
      }
    }
  }

  const attachments = [];
  const outOfScopeExecs = [];
  for (const att of parsed.attachments || []) {
    const fname = att.filename || "unnamed_attachment";
    const ext = path.extname(fname).toLowerCase();
    const isExec = DANGEROUS_EXECUTABLE_EXTENSIONS.has(ext);
    if (isExec) outOfScopeExecs.push(fname);
    const contentBuf = att.content || Buffer.alloc(0);
    attachments.push({
      filename: fname,
      content_type: att.contentType || "application/octet-stream",
      size_bytes: contentBuf.length,
      sha256: crypto.createHash("sha256").update(contentBuf).digest("hex"),
      is_executable_out_of_scope: isExec,
    });
  }

  const htmlBody = typeof parsed.html === "string" ? parsed.html.trim() : "";
  let textBody = (parsed.text || "").trim();
  if (!textBody && htmlBody) {
    textBody = cheerio.load(htmlBody).text().replace(/\s+/g, " ").trim();
  }

  const links = extractLinksFromBodies(textBody, htmlBody);

  const authResultsHdrs = getHeaderList(parsed.headers, "authentication-results");
  const receivedSpfHdrs = getHeaderList(parsed.headers, "received-spf");
  const hasDkimSig = parsed.headers.has("dkim-signature");
  let authEval = parseAuthHeaders(authResultsHdrs, receivedSpfHdrs, hasDkimSig);
  authEval = await enrichWithDnsRecords(authEval, fromInfo.domain, enableLiveDns);

  const forensicFlags = [];
  if (displaySpoof) {
    forensicFlags.push(`display_name_spoofing(${spoofedBrand || "embedded_domain_mismatch"})`);
  }
  if (replyToMismatch) {
    forensicFlags.push(`reply_to_mismatch(${fromInfo.registered_domain} -> ${replyToInfo.registered_domain})`);
  }
  if (returnPathMismatch) {
    forensicFlags.push(`return_path_mismatch(${fromInfo.registered_domain} -> ${returnPathInfo.registered_domain})`);
  }
  if (links.some((l) => l.anchor_href_mismatch)) {
    forensicFlags.push("anchor_text_href_mismatch");
  }
  for (const anomaly of authEval.anomalies) forensicFlags.push(anomaly);
  if (outOfScopeExecs.length) {
    forensicFlags.push(`out_of_scope_executable_attachment(${outOfScopeExecs.join(", ")})`);
  }

  const hops = parseReceivedHops(getHeaderList(parsed.headers, "received"));

  return {
    present: true,
    message_id: parsed.messageId || null,
    subject: parsed.subject || null,
    date: parsed.date ? parsed.date.toISOString() : null,
    from_info: fromInfo,
    reply_to: replyToInfo,
    return_path: returnPathInfo,
    reply_to_mismatch: replyToMismatch,
    return_path_mismatch: returnPathMismatch,
    display_name_spoofing: displaySpoof,
    spoofed_brand_in_display_name: spoofedBrand,
    received_hops: hops,
    auth: authEval,
    extracted_links: links,
    attachments,
    out_of_scope_executable_attachments: outOfScopeExecs,
    text_body: textBody,
    html_body: htmlBody,
    forensic_flags: forensicFlags,
    latency_ms: Number((performance.now() - start).toFixed(2)),
  };
}
