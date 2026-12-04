function switchScannerMode(mode) {
  const panels = ["url", "email", "visual"];
  panels.forEach((p) => {
    const el = document.getElementById("mode-panel-" + p);
    const btn = document.getElementById("tab-btn-" + p);
    if (!el || !btn) return;
    if (p === mode) {
      el.classList.remove("hidden");
      btn.classList.add("bg-red-600", "text-white", "font-semibold");
      btn.classList.remove("text-slate-300", "hover:text-white", "font-medium");
      btn.setAttribute("aria-selected", "true");
    } else {
      el.classList.add("hidden");
      btn.classList.remove("bg-red-600", "text-white", "font-semibold");
      btn.classList.add("text-slate-300", "hover:text-white", "font-medium");
      btn.setAttribute("aria-selected", "false");
    }
  });
}
