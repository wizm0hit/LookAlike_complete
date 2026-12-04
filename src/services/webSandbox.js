import * as cheerio from "cheerio";
import { getSettings } from "../config.js";
import { SecurityPolicyError, validateTargetUrl } from "../security.js";
import {
  extractHost,
  extractRegisteredDomain,
  loadBrandRegistry,
} from "./domainAnalyzer.js";

export function inspectDomForms(htmlContent, { baseUrl = null, claimedBrand = null } = {}) {
  if (!htmlContent) {
    return {
      isCrp: false,
      forms: [],
      externalSubmission: false,
      externalTargets: [],
      pageTitle: null,
      textSnippet: null,
    };
  }

  const $ = cheerio.load(htmlContent);
  const pageTitle = $("title").first().text().replace(/\s+/g, " ").trim() || null;
  const textSnippet = $.text().replace(/\s+/g, " ").trim().slice(0, 500) || null;

  const baseReg = baseUrl ? extractRegisteredDomain(baseUrl) : "";
  const brands = loadBrandRegistry();
  let claimedOfficialRegs = new Set();
  if (claimedBrand) {
    const entry = brands.find((b) => b.name.toLowerCase() === claimedBrand.toLowerCase());
    if (entry) claimedOfficialRegs = entry.official_registered_domains;
  }

  const formsInfo = [];
  let anyCrp = false;
  let externalSubmission = false;
  const externalTargets = [];

  $("form").each((idx, formEl) => {
    const $form = $(formEl);
    const rawAction = ($form.attr("action") || "").trim();
    const method = ($form.attr("method") || "GET").trim().toUpperCase();
    let resolvedAction = rawAction || baseUrl;
    if (baseUrl && rawAction) {
      try {
        resolvedAction = new URL(rawAction, baseUrl).href;
      } catch {
        resolvedAction = rawAction;
      }
    }
    const actionHost = resolvedAction ? extractHost(resolvedAction) : null;
    const actionReg = resolvedAction ? extractRegisteredDomain(resolvedAction) : null;

    const inputNames = [];
    const submitLabels = [];
    let hasPassword = false;
    let hasUser = false;
    let hasOtp = false;

    $form.find("input, button").each((_, el) => {
      const tagName = (el.tagName || "").toLowerCase();
      const $el = $(el);
      const itype = ($el.attr("type") || "").toLowerCase();
      const iname = ($el.attr("name") || $el.attr("id") || "").toLowerCase();
      const placeholder = ($el.attr("placeholder") || "").toLowerCase();
      const aria = ($el.attr("aria-label") || "").toLowerCase();
      const combined = `${itype} ${iname} ${placeholder} ${aria}`;

      if (iname) inputNames.push(iname);
      if (itype === "password" || ["password", "passwd", "passcode"].some((k) => combined.includes(k))) {
        hasPassword = true;
      }
      if (itype === "email" || ["email", "user", "login", "account", "uname"].some((k) => combined.includes(k))) {
        hasUser = true;
      }
      if (["otp", "mfa", "2fa", "token", "pin", "verification code"].some((k) => combined.includes(k))) {
        hasOtp = true;
      }
      if (tagName === "button" || itype === "submit" || itype === "button") {
        const lbl = ($el.text() || $el.attr("value") || "").replace(/\s+/g, " ").trim();
        if (lbl) submitLabels.push(lbl);
      }
    });

    const isCredForm =
      hasPassword ||
      (hasUser && hasOtp) ||
      (hasUser &&
        ["sign in", "log in", "login", "verify", "continue"].some((k) =>
          submitLabels.join(" ").toLowerCase().includes(k)
        ));

    if (isCredForm) anyCrp = true;

    const crossDomain = Boolean(isCredForm && actionReg && baseReg && actionReg !== baseReg);
    const divergesBrand = Boolean(
      isCredForm && actionReg && claimedOfficialRegs.size > 0 && !claimedOfficialRegs.has(actionReg)
    );

    if (crossDomain || divergesBrand) {
      externalSubmission = true;
      if (resolvedAction && !externalTargets.includes(resolvedAction)) {
        externalTargets.push(resolvedAction);
      }
    }

    formsInfo.push({
      form_index: idx,
      raw_action: rawAction,
      resolved_action_url: resolvedAction,
      action_host: actionHost,
      action_registered_domain: actionReg,
      method,
      has_password_input: hasPassword,
      has_username_or_email_input: hasUser,
      has_otp_or_pin_input: hasOtp,
      input_names: inputNames.slice(0, 20),
      submit_button_labels: submitLabels.slice(0, 10),
      is_cross_domain_submission: crossDomain,
      diverges_from_brand_domain: divergesBrand,
    });
  });

  if (!anyCrp) {
    $("input").each((_, el) => {
      const itype = ($(el).attr("type") || "").toLowerCase();
      const iname = ($(el).attr("name") || $(el).attr("id") || "").toLowerCase();
      if (itype === "password" || iname.includes("password")) {
        anyCrp = true;
        return false;
      }
    });
  }

  return {
    isCrp: anyCrp,
    forms: formsInfo,
    externalSubmission,
    externalTargets,
    pageTitle,
    textSnippet,
  };
}

export async function runWebSandbox({
  targetUrl = null,
  htmlContent = null,
  claimedBrand = null,
  enableLiveCapture = true,
} = {}) {
  const settings = getSettings();
  const start = performance.now();

  if (!targetUrl && !htmlContent) {
    return {
      webResult: {
        present: false,
        capture_status: "UNDEFINED",
        capture_error: null,
        initial_url: null,
        final_url: null,
        final_host: null,
        final_registered_domain: null,
        page_title: null,
        redirect_chain: [],
        cross_domain_redirect: false,
        is_credential_requiring_page: false,
        forms: [],
        external_credential_submission: false,
        external_submission_targets: [],
        screenshot_id: null,
        screenshot_path: null,
        page_text_snippet: null,
        flags: [],
        latency_ms: Number((performance.now() - start).toFixed(2)),
      },
      screenshotBytes: null,
    };
  }

  if (htmlContent && !targetUrl) {
    const dom = inspectDomForms(htmlContent, { baseUrl: null, claimedBrand });
    const flags = [];
    if (dom.isCrp) flags.push("credential_requiring_page_detected");
    if (dom.externalSubmission) flags.push(`external_credential_form_action(${dom.externalTargets.join(", ")})`);
    return {
      webResult: {
        present: true,
        capture_status: "STATIC_HTML",
        capture_error: null,
        initial_url: null,
        final_url: null,
        final_host: null,
        final_registered_domain: null,
        page_title: dom.pageTitle,
        redirect_chain: [],
        cross_domain_redirect: false,
        is_credential_requiring_page: dom.isCrp,
        forms: dom.forms,
        external_credential_submission: dom.externalSubmission,
        external_submission_targets: dom.externalTargets,
        screenshot_id: null,
        screenshot_path: null,
        page_text_snippet: dom.textSnippet,
        flags,
        latency_ms: Number((performance.now() - start).toFixed(2)),
      },
      screenshotBytes: null,
    };
  }

  let validatedUrl;
  try {
    validatedUrl = await validateTargetUrl(targetUrl, settings.allowPrivateNetworkTargets);
  } catch (exc) {
    return {
      webResult: {
        present: true,
        capture_status: "BLOCKED_POLICY",
        capture_error: exc.message,
        initial_url: targetUrl,
        final_url: null,
        final_host: null,
        final_registered_domain: null,
        page_title: null,
        redirect_chain: [],
        cross_domain_redirect: false,
        is_credential_requiring_page: false,
        forms: [],
        external_credential_submission: false,
        external_submission_targets: [],
        screenshot_id: null,
        screenshot_path: null,
        page_text_snippet: null,
        flags: ["blocked_ssrf_or_unsafe_scheme"],
        latency_ms: Number((performance.now() - start).toFixed(2)),
      },
      screenshotBytes: null,
    };
  }

  if (!enableLiveCapture) {
    if (htmlContent) {
      const dom = inspectDomForms(htmlContent, { baseUrl: validatedUrl, claimedBrand });
      return {
        webResult: {
          present: true,
          capture_status: "STATIC_HTML",
          capture_error: null,
          initial_url: validatedUrl,
          final_url: validatedUrl,
          final_host: extractHost(validatedUrl),
          final_registered_domain: extractRegisteredDomain(validatedUrl),
          page_title: dom.pageTitle,
          redirect_chain: [],
          cross_domain_redirect: false,
          is_credential_requiring_page: dom.isCrp,
          forms: dom.forms,
          external_credential_submission: dom.externalSubmission,
          external_submission_targets: dom.externalTargets,
          screenshot_id: null,
          screenshot_path: null,
          page_text_snippet: dom.textSnippet,
          flags: dom.isCrp ? ["credential_requiring_page_detected"] : [],
          latency_ms: Number((performance.now() - start).toFixed(2)),
        },
        screenshotBytes: null,
      };
    }
    return {
      webResult: {
        present: true,
        capture_status: "OFFLINE_SKIPPED",
        capture_error: null,
        initial_url: validatedUrl,
        final_url: validatedUrl,
        final_host: extractHost(validatedUrl),
        final_registered_domain: extractRegisteredDomain(validatedUrl),
        page_title: null,
        redirect_chain: [],
        cross_domain_redirect: false,
        is_credential_requiring_page: false,
        forms: [],
        external_credential_submission: false,
        external_submission_targets: [],
        screenshot_id: null,
        screenshot_path: null,
        page_text_snippet: null,
        flags: [],
        latency_ms: Number((performance.now() - start).toFixed(2)),
      },
      screenshotBytes: null,
    };
  }

  let capturedHtml = htmlContent || "";
  let finalUrl = validatedUrl;
  const redirectHops = [];
  let captureStatus = "OFFLINE_SKIPPED";
  let captureError = null;

  try {
    let currUrl = validatedUrl;
    for (let hop = 0; hop <= settings.maxRedirectHops; hop++) {
      await validateTargetUrl(currUrl, settings.allowPrivateNetworkTargets);
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), settings.webCaptureTimeoutMs);
      let resp;
      try {
        resp = await fetch(currUrl, {
          method: "GET",
          redirect: "manual",
          signal: controller.signal,
          headers: { "User-Agent": "LookAlike-Sandbox/2.4" },
        });
      } finally {
        clearTimeout(timer);
      }

      redirectHops.push({
        step: hop + 1,
        url: currUrl,
        status_code: resp.status,
        host: extractHost(currUrl),
        registered_domain: extractRegisteredDomain(currUrl),
      });

      if ([301, 302, 303, 307, 308].includes(resp.status) && resp.headers.get("location")) {
        currUrl = new URL(resp.headers.get("location"), currUrl).href;
        continue;
      }

      finalUrl = currUrl;
      const buf = Buffer.from(await resp.arrayBuffer());
      capturedHtml = buf.subarray(0, 2 * 1024 * 1024).toString("utf-8");
      captureStatus = "CAPTURED_HTTP_STATIC";
      break;
    }
  } catch (exc) {
    captureError = `${exc.name || "Error"}: ${exc.message}`;
    captureStatus = htmlContent ? "STATIC_HTML" : "OFFLINE_SKIPPED";
    if (htmlContent) capturedHtml = htmlContent;
    if (exc instanceof SecurityPolicyError) {
      captureStatus = "BLOCKED_POLICY";
    }
  }

  const initReg = extractRegisteredDomain(validatedUrl);
  const finalReg = extractRegisteredDomain(finalUrl);
  const crossDomainRedir = Boolean(initReg && finalReg && initReg !== finalReg);
  const dom = inspectDomForms(capturedHtml, { baseUrl: finalUrl, claimedBrand });

  const flags = [];
  if (crossDomainRedir) flags.push(`cross_domain_redirect(${initReg} -> ${finalReg})`);
  if (dom.isCrp) flags.push("credential_requiring_page_detected");
  if (dom.externalSubmission) flags.push(`external_credential_form_action(${dom.externalTargets.join(", ")})`);

  return {
    webResult: {
      present: true,
      capture_status: captureStatus,
      capture_error: captureError,
      initial_url: validatedUrl,
      final_url: finalUrl,
      final_host: extractHost(finalUrl),
      final_registered_domain: finalReg,
      page_title: dom.pageTitle,
      redirect_chain: redirectHops,
      cross_domain_redirect: crossDomainRedir,
      is_credential_requiring_page: dom.isCrp,
      forms: dom.forms,
      external_credential_submission: dom.externalSubmission,
      external_submission_targets: dom.externalTargets,
      screenshot_id: null,
      screenshot_path: null,
      page_text_snippet: dom.textSnippet,
      flags,
      latency_ms: Number((performance.now() - start).toFixed(2)),
    },
    screenshotBytes: null,
  };
}
