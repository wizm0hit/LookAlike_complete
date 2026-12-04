// Login-screenshot layout & form detector analysis
async function analyzeLayout(src, name) {
  toast("Analyzing login screenshot layout…");
  try {
    const data = await apiJson("/api/v1/vision/analyze", {
      method: "POST",
      body: JSON.stringify({
        image_base64: src,
        landing_url: (hist[0] && hist[0].url) || null,
      }),
    });
    const forms = data.detected_forms || [];
    const ui = data.ui_detections || [];
    const score = data.layout_score != null ? data.layout_score : data.visual_crp_detected ? 78 : 40;
    const verdict =
      data.form_classification === "credential_form" || data.visual_crp_detected
        ? ["CREDENTIAL FORM DETECTED", "c"]
        : forms.length
        ? [String(data.form_classification || "FORM DETECTED").toUpperCase(), "w"]
        : ["NO FORM FOUND", "s"];

    const details = forms.length
      ? forms
          .map(
            (f, idx) =>
              `<div class="text-xs py-2 border-t border-slate-800 flex flex-wrap items-center justify-between gap-2 text-slate-200">
                <div><strong>Form ${idx + 1}:</strong> ${bdg(f.classification, f.classification.includes("credential") ? "c" : "w")}</div>
                <span class="font-mono text-slate-400 tabular-nums">inputs=${f.input_count} · buttons=${f.button_count} · labels=${f.label_count} · conf=${f.confidence}</span>
              </div>`
          )
          .join("")
      : `<div class="text-xs text-slate-400 py-2">Detected ${ui.length} UI element(s) via ${esc(data.vision_backend)}.</div>`;

    const imgUrl = data.annotated_image_url || src;
    const m = modal(
      `Login Layout Analysis: ${esc(name)}`,
      `<div class="flex flex-wrap items-center gap-3 mb-3">
        <span class="text-3xl font-bold font-mono text-slate-100 tabular-nums">${score}<span class="text-sm text-slate-400">/100</span></span>
        ${bdg(verdict[0], verdict[1])}
        <span class="font-mono text-xs text-slate-400 tabular-nums">${esc(data.vision_backend)} · ${data.latency_ms}ms</span>
      </div>
      <img src="${imgUrl}" alt="Annotated login layout" referrerpolicy="no-referrer" class="max-h-72 mx-auto border border-slate-700 rounded-lg mb-3">
      ${details}
      <div class="mt-4">${btn("lay-logo", "Run Brand Logo Check", "border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-200")}</div>`
    );
    m.querySelector("#lay-logo").onclick = () => {
      m.remove();
      detectLogo(src, name);
    };
  } catch (e) {
    toast(e.message || "Layout analysis failed");
  }
}

function pickLayout() {
  const f = document.createElement("input");
  f.type = "file";
  f.accept = "image/*";
  f.onchange = () => {
    const file = f.files[0];
    if (!file) return;
    const r = new FileReader();
    r.onload = () => analyzeLayout(r.result, file.name);
    r.readAsDataURL(file);
  };
  f.click();
}

const vcd = V["credential-detection"];
V["credential-detection"] = () =>
  vcd() +
  `<div class="max-w-7xl mx-auto px-4 sm:px-8 pb-8">` +
  bx(
    "Login Screenshot Form Detection",
    `<p class="text-sm text-slate-400 mb-4">Upload a webpage screenshot to detect form geometry, input fields, and credential-harvesting layouts.</p>` +
      btn("lay-open", "Upload Login Screenshot")
  ) +
  `</div>`;
const bcd = BIND["credential-detection"];
BIND["credential-detection"] = () => {
  bcd();
  $("#lay-open").onclick = pickLayout;
};
