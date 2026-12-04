// Logo detection powered by backend Vision Engine
async function detectLogo(src, name, refSrc) {
  const targetDomain = (hist[0] && hist[0].url) || "";
  toast("Running backend logo detection…");
  try {
    const data = await apiJson("/api/v1/vision/analyze", {
      method: "POST",
      body: JSON.stringify({
        image_base64: src,
        reference_image_base64: refSrc || null,
        landing_url: targetDomain || null,
      }),
    });

    const dets = data.brand_detections || [];
    const bars = dets.length
      ? dets
          .map(
            (d) =>
              `<div class="mb-3 space-y-1">
                <div class="flex justify-between text-xs">
                  <span class="font-semibold text-slate-100">${esc(d.brand)}</span>
                  <span class="font-mono text-slate-300 tabular-nums">${Math.round(d.confidence * 100)}% (${esc(d.detector_source)})</span>
                </div>
                <div class="h-1.5 bg-slate-800 rounded-full overflow-hidden">
                  <div class="h-full bg-red-500 rounded-full" style="width:${Math.round(d.confidence * 100)}%"></div>
                </div>
              </div>`
          )
          .join("")
      : '<p class="text-sm text-slate-400">No known brand logo detected in this image.</p>';

    const simHtml =
      data.reference_similarity != null
        ? `<div class="mt-3 text-xs text-slate-300">Similarity to reference: <strong class="font-mono tabular-nums text-slate-100">${(
            data.reference_similarity * 100
          ).toFixed(1)}%</strong> · ${
            data.reference_similarity >= 0.85
              ? bdg("NEAR-IDENTICAL", "c")
              : data.reference_similarity >= 0.6
              ? bdg("PARTIAL", "w")
              : bdg("DIFFERENT", "s")
          }</div>`
        : "";

    const mismatchHtml = data.brand_domain_mismatch
      ? `<div class="mt-3 text-xs">${bdg("MISMATCH", "c")} <span class="text-slate-300 ml-1">${esc(data.brand_domain_mismatch_reason)}</span></div>`
      : data.detected_primary_brand && targetDomain
      ? `<div class="mt-3 text-xs">${bdg("CONSISTENT", "s")} <span class="text-slate-300 ml-1">Detected brand matches scanned domain.</span></div>`
      : "";

    const previewSrc = data.annotated_image_url || src;
    modal(
      `Logo Detection (${esc(data.vision_backend)}): ${esc(name)}`,
      `<div class="flex flex-col sm:flex-row gap-4">
        <img src="${previewSrc}" alt="Analyzed screenshot" referrerpolicy="no-referrer" class="w-48 h-48 object-contain border border-slate-700 rounded-lg bg-[#0B1120]">
        <div class="flex-1">${bars}${simHtml}${mismatchHtml}</div>
      </div>
      <p class="text-xs font-mono text-slate-400 mt-3 tabular-nums">Backend: ${esc(data.vision_backend)} · Latency: ${data.latency_ms}ms · Form class: ${esc(
        data.form_classification || "none"
      )}</p>`
    );
  } catch (e) {
    toast(e.message || "Vision analysis failed");
  }
}

function logoModal() {
  const m = modal(
    "Brand Logo Detection",
    `<div class="space-y-3">
      <div>
        <label class="block text-xs font-semibold text-slate-300 mb-1">Suspect Screenshot or Logo</label>
        <input id="lg-a" type="file" accept="image/*" class="block w-full text-xs text-slate-300">
      </div>
      <div>
        <label class="block text-xs font-semibold text-slate-300 mb-1">Genuine Reference (optional)</label>
        <input id="lg-b" type="file" accept="image/*" class="block w-full text-xs text-slate-300">
      </div>
      ${btn("lg-go", "Analyze Image")}
    </div>`
  );
  const rd = (f) =>
    new Promise((ok) => {
      if (!f) return ok(null);
      const r = new FileReader();
      r.onload = () => ok(r.result);
      r.readAsDataURL(f);
    });
  m.querySelector("#lg-go").onclick = async () => {
    const a = m.querySelector("#lg-a").files[0];
    if (!a) return toast("Choose a suspect image first.");
    const [s, r] = await Promise.all([rd(a), rd(m.querySelector("#lg-b").files[0])]);
    m.remove();
    detectLogo(s, a.name, r);
  };
}

const vbr = V["brand-intelligence"];
V["brand-intelligence"] = () =>
  vbr() +
  `<div class="max-w-7xl mx-auto px-4 sm:px-8 pb-8">` +
  bx(
    "Screenshot Brand Logo Verification",
    `<p class="text-sm text-slate-400 mb-4">Upload a suspect screenshot (and optionally a genuine reference logo) to verify brand palette and layout consistency.</p>` +
      btn("lg-open", "Upload Screenshot for Logo Check")
  ) +
  `</div>`;
const bbr = BIND["brand-intelligence"];
BIND["brand-intelligence"] = () => {
  bbr();
  $("#lg-open").onclick = logoModal;
};
