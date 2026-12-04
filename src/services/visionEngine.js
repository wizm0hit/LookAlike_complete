import crypto from "crypto";
import sharp from "sharp";
import { store } from "../store.js";
import {
  detectBrandInText,
  extractRegisteredDomain,
  loadBrandRegistry,
} from "./domainAnalyzer.js";

function escapeXml(s) {
  return String(s || "").replace(/[&<>'"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&apos;", '"': "&quot;" }[c]));
}

export async function computeImageSimilarity(bytesA, bytesB) {
  const [dA, dB, hA, hB] = await Promise.all([
    sharp(bytesA).resize(9, 8, { fit: "fill" }).grayscale().raw().toBuffer(),
    sharp(bytesB).resize(9, 8, { fit: "fill" }).grayscale().raw().toBuffer(),
    sharp(bytesA).resize(64, 64, { fit: "fill" }).removeAlpha().raw().toBuffer(),
    sharp(bytesB).resize(64, 64, { fit: "fill" }).removeAlpha().raw().toBuffer(),
  ]);

  let diffBits = 0;
  for (let y = 0; y < 8; y++) {
    for (let x = 0; x < 8; x++) {
      const idx = y * 9 + x;
      const bitA = dA[idx] > dA[idx + 1];
      const bitB = dB[idx] > dB[idx + 1];
      if (bitA !== bitB) diffBits++;
    }
  }
  const dh = 1.0 - diffBits / 64.0;

  const histA = new Float32Array(64);
  const histB = new Float32Array(64);
  const pixCount = 64 * 64;
  for (let i = 0; i < pixCount * 3; i += 3) {
    const bA = ((hA[i] >> 6) * 16) + ((hA[i + 1] >> 6) * 4) + (hA[i + 2] >> 6);
    const bB = ((hB[i] >> 6) * 16) + ((hB[i + 1] >> 6) * 4) + (hB[i + 2] >> 6);
    histA[bA] += 1 / pixCount;
    histB[bB] += 1 / pixCount;
  }
  let ch = 0;
  for (let i = 0; i < 64; i++) ch += Math.min(histA[i], histB[i]);

  return Number((0.5 * dh + 0.5 * ch).toFixed(4));
}

export async function analyzeVision({
  imageBytes = null,
  landingUrl = null,
  pageTitle = null,
  pageText = null,
  domHasCrp = false,
  expectedBrandHint = null,
} = {}) {
  const start = performance.now();
  if (!imageBytes || !imageBytes.length) {
    return {
      present: false,
      vision_backend: "skipped",
      image_width: null,
      image_height: null,
      brand_detections: [],
      ui_detections: [],
      detected_primary_brand: null,
      detected_brand_confidence: 0.0,
      visual_crp_detected: false,
      brand_domain_mismatch: false,
      brand_domain_mismatch_reason: null,
      detected_forms: [],
      form_classification: null,
      layout_score: null,
      annotated_screenshot_id: null,
      annotated_screenshot_path: null,
      latency_ms: Number((performance.now() - start).toFixed(2)),
    };
  }

  const meta = await sharp(imageBytes).metadata();
  const width = meta.width || 640;
  const height = meta.height || 480;

  const sw = Math.min(320, width);
  const sh = Math.min(200, height);
  const smallBuf = await sharp(imageBytes).resize(sw, sh, { fit: "fill" }).removeAlpha().raw().toBuffer();

  const brands = loadBrandRegistry();
  let bestBrand = detectBrandInText(`${pageTitle || ""} ${pageText || ""}`, brands);
  let bestScore = 0.0;

  const topMaxY = Math.floor(sh * 0.45);
  const xMin = Math.floor(sw * 0.15);
  const xMax = Math.floor(sw * 0.85);
  const topPixelCount = Math.max(1, topMaxY * Math.max(1, xMax - xMin));

  for (const brand of brands) {
    const palette = brand.brand_colors_rgb || [];
    if (!palette.length) continue;
    let matchRatio = 0.0;
    for (const [pr, pg, pb] of palette) {
      let hits = 0;
      for (let y = 0; y < topMaxY; y++) {
        for (let x = xMin; x < xMax; x++) {
          const idx = (y * sw + x) * 3;
          const dr = smallBuf[idx] - pr;
          const dg = smallBuf[idx + 1] - pg;
          const db = smallBuf[idx + 2] - pb;
          if (Math.sqrt(dr * dr + dg * dg + db * db) < 48.0) hits++;
        }
      }
      const ratio = hits / topPixelCount;
      matchRatio += Math.min(ratio * 4.0, 0.35);
    }
    if (brand.name === bestBrand) matchRatio += 0.48;
    else if (expectedBrandHint && brand.name === expectedBrandHint) matchRatio += 0.30;

    if (matchRatio > bestScore) {
      bestScore = matchRatio;
      if (matchRatio >= 0.55) bestBrand = brand.name;
    }
  }

  const brandDetections = [];
  if (bestBrand && bestScore >= 0.55) {
    brandDetections.push({
      brand: bestBrand,
      confidence: Number(Math.min(0.96, Math.max(0.72, bestScore)).toFixed(3)),
      bbox: {
        x1: Math.round(width * 0.38),
        y1: Math.round(height * 0.14),
        x2: Math.round(width * 0.62),
        y2: Math.round(height * 0.28),
      },
      detector_source: "visual_heuristic",
    });
  } else if (expectedBrandHint && bestBrand === expectedBrandHint) {
    brandDetections.push({
      brand: expectedBrandHint,
      confidence: 0.86,
      bbox: {
        x1: Math.round(width * 0.38),
        y1: Math.round(height * 0.14),
        x2: Math.round(width * 0.62),
        y2: Math.round(height * 0.28),
      },
      detector_source: "visual_heuristic",
    });
  }

  // Edge & CTA saturation check in central layout region
  const cY1 = Math.floor(sh * 0.25);
  const cY2 = Math.floor(sh * 0.85);
  const cX1 = Math.floor(sw * 0.25);
  const cX2 = Math.floor(sw * 0.75);
  let edgeHits = 0;
  let edgeTotal = 0;
  for (let y = cY1; y < cY2 - 1; y++) {
    for (let x = cX1; x < cX2; x++) {
      const idx1 = (y * sw + x) * 3;
      const idx2 = ((y + 1) * sw + x) * 3;
      const g1 = (smallBuf[idx1] + smallBuf[idx1 + 1] + smallBuf[idx1 + 2]) / 3;
      const g2 = (smallBuf[idx2] + smallBuf[idx2 + 1] + smallBuf[idx2 + 2]) / 3;
      if (Math.abs(g1 - g2) > 12.0) edgeHits++;
      edgeTotal++;
    }
  }
  const centralEdges = edgeHits / Math.max(1, edgeTotal);

  const bY1 = Math.floor(sh * 0.45);
  const bY2 = Math.floor(sh * 0.85);
  const bX1 = Math.floor(sw * 0.28);
  const bX2 = Math.floor(sw * 0.72);
  let ctaHits = 0;
  let ctaTotal = 0;
  for (let y = bY1; y < bY2; y++) {
    for (let x = bX1; x < bX2; x++) {
      const idx = (y * sw + x) * 3;
      const r = smallBuf[idx], g = smallBuf[idx + 1], b = smallBuf[idx + 2];
      if (Math.max(r, g, b) - Math.min(r, g, b) > 65) ctaHits++;
      ctaTotal++;
    }
  }
  const ctaRatio = ctaHits / Math.max(1, ctaTotal);

  const uiDetections = [];
  const detectedForms = [];
  let formClassification = null;
  let layoutScore = null;

  if (domHasCrp || (centralEdges >= 0.04 && ctaRatio >= 0.015)) {
    const formConf = domHasCrp ? 0.92 : Number(Math.min(0.89, 0.65 + centralEdges * 2.0).toFixed(3));
    const formBbox = [
      Math.round(width * 0.30),
      Math.round(height * 0.20),
      Math.round(width * 0.70),
      Math.round(height * 0.80),
    ];
    uiDetections.push(
      {
        element_type: "login_form",
        confidence: formConf,
        bbox: { x1: formBbox[0], y1: formBbox[1], x2: formBbox[2], y2: formBbox[3] },
        detector_source: "visual_heuristic",
      },
      {
        element_type: "password_field",
        confidence: Number(Math.min(0.94, formConf).toFixed(3)),
        bbox: {
          x1: Math.round(width * 0.34),
          y1: Math.round(height * 0.48),
          x2: Math.round(width * 0.66),
          y2: Math.round(height * 0.56),
        },
        detector_source: "visual_heuristic",
      },
      {
        element_type: "login_button",
        confidence: Number(Math.min(0.91, 0.70 + ctaRatio * 2.0).toFixed(3)),
        bbox: {
          x1: Math.round(width * 0.34),
          y1: Math.round(height * 0.62),
          x2: Math.round(width * 0.66),
          y2: Math.round(height * 0.70),
        },
        detector_source: "visual_heuristic",
      }
    );
    formClassification = "credential_form";
    layoutScore = Math.round(Math.min(100, 62 + centralEdges * 120));
    detectedForms.push({
      bbox: formBbox,
      input_count: 2,
      button_count: 1,
      label_count: 2,
      confidence: formConf,
      classification: formClassification,
      ocr_text: "",
    });
  }

  let primaryBrand = null;
  let primaryConf = 0.0;
  if (brandDetections.length) {
    const topBrand = brandDetections.reduce((a, b) => (b.confidence > a.confidence ? b : a));
    primaryBrand = topBrand.brand;
    primaryConf = topBrand.confidence;
  }

  const visualCrp =
    ["credential_form", "potential_credential_form"].includes(formClassification) ||
    uiDetections.some((u) => ["login_form", "password_field", "login_button"].includes(u.element_type));

  let brandMismatch = false;
  let mismatchReason = null;
  if (primaryBrand && landingUrl) {
    const landingReg = extractRegisteredDomain(landingUrl);
    const entry = brands.find((b) => b.name.toLowerCase() === primaryBrand.toLowerCase());
    if (entry && landingReg && !entry.official_registered_domains.has(landingReg)) {
      brandMismatch = true;
      mismatchReason = `Detected '${primaryBrand}' visual brand identity on unauthorized registered domain '${landingReg}'.`;
    }
  }

  // Render SVG bounding-box overlay onto PNG buffer and store in memory
  const svgShapes = [];
  for (const b of brandDetections) {
    const w = Math.max(1, b.bbox.x2 - b.bbox.x1);
    const h = Math.max(1, b.bbox.y2 - b.bbox.y1);
    svgShapes.push(
      `<rect x="${b.bbox.x1}" y="${b.bbox.y1}" width="${w}" height="${h}" fill="none" stroke="#DC2626" stroke-width="3"/>`,
      `<text x="${b.bbox.x1 + 4}" y="${Math.max(14, b.bbox.y1 - 4)}" fill="#DC2626" font-size="13" font-family="monospace" font-weight="bold">BRAND: ${escapeXml(b.brand)} (${b.confidence.toFixed(2)})</text>`
    );
  }
  for (const u of uiDetections) {
    const w = Math.max(1, u.bbox.x2 - u.bbox.x1);
    const h = Math.max(1, u.bbox.y2 - u.bbox.y1);
    const col = ["password_field", "input"].includes(u.element_type) ? "#EA580C" : "#2563EB";
    svgShapes.push(
      `<rect x="${u.bbox.x1}" y="${u.bbox.y1}" width="${w}" height="${h}" fill="none" stroke="${col}" stroke-width="2"/>`,
      `<text x="${u.bbox.x1 + 4}" y="${Math.max(12, u.bbox.y1 - 4)}" fill="${col}" font-size="11" font-family="monospace">${escapeXml(u.element_type)} (${u.confidence.toFixed(2)})</text>`
    );
  }

  const svgOverlay = Buffer.from(
    `<svg width="${width}" height="${height}" xmlns="http://www.w3.org/2000/svg">${svgShapes.join("")}</svg>`
  );
  const annotatedPng = await sharp(imageBytes)
    .ensureAlpha()
    .composite([{ input: svgOverlay, top: 0, left: 0 }])
    .png()
    .toBuffer();

  const annotatedId = `annotated_${crypto.randomBytes(12).toString("hex")}`;
  store.screenshots.set(annotatedId, annotatedPng);

  return {
    present: true,
    vision_backend: "visual_heuristic",
    image_width: width,
    image_height: height,
    brand_detections: brandDetections,
    ui_detections: uiDetections,
    detected_primary_brand: primaryBrand,
    detected_brand_confidence: Number(primaryConf.toFixed(3)),
    visual_crp_detected: visualCrp,
    brand_domain_mismatch: brandMismatch,
    brand_domain_mismatch_reason: mismatchReason,
    detected_forms: detectedForms,
    form_classification: formClassification,
    layout_score: layoutScore,
    annotated_screenshot_id: annotatedId,
    annotated_screenshot_path: `/api/v1/screenshots/${annotatedId}`,
    latency_ms: Number((performance.now() - start).toFixed(2)),
  };
}
