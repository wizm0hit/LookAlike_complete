// Navigation, dynamic top breadcrumb, mobile drawer, Quick Scan modal, and initial hydration
const mainEl = $("#scanner-main");
const alt = document.createElement("main");
alt.className = "flex-1 w-full bg-[#0B1120]";
alt.style.display = "none";
mainEl.after(alt);

const VIEW_TITLES = {
  "threat-scanner": "Threat Scanner",
  overview: "Overview",
  "brand-intelligence": "Brand Intelligence",
  "credential-detection": "Credential Detection",
  "threat-intelligence": "Threat Intelligence",
  "model-performance": "Models & Ollama AI",
};

const ACTIVE_NAV_CLS =
  "flex items-center gap-3 px-3 py-2.5 rounded-lg bg-red-950/50 text-red-300 border border-red-900/60 font-semibold text-sm whitespace-nowrap shrink-0 transition-colors";
const INACTIVE_NAV_CLS =
  "flex items-center gap-3 px-3 py-2.5 rounded-lg text-slate-300 hover:bg-slate-800/80 hover:text-white font-medium text-sm whitespace-nowrap shrink-0 transition-colors";

const links = $$("a[data-path]");
const sidebarEl = $("#app-sidebar");
const mobileBackdrop = $("#mobile-nav-backdrop");
const mobileMenuBtn = $("#mobile-menu-btn");

function closeMobileNav() {
  if (!sidebarEl || !mobileBackdrop) return;
  sidebarEl.classList.add("-translate-x-full");
  mobileBackdrop.classList.add("hidden");
}

function openMobileNav() {
  if (!sidebarEl || !mobileBackdrop) return;
  sidebarEl.classList.remove("-translate-x-full");
  mobileBackdrop.classList.remove("hidden");
}

if (mobileMenuBtn) mobileMenuBtn.onclick = openMobileNav;
if (mobileBackdrop) mobileBackdrop.onclick = closeMobileNav;

function go(p) {
  cur = p;
  links.forEach((a) => {
    const on = a.dataset.path === p;
    a.className = on ? ACTIVE_NAV_CLS : INACTIVE_NAV_CLS;
    if (on) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  });

  const crumb = $("#header-breadcrumb-current");
  if (crumb) crumb.textContent = VIEW_TITLES[p] || "Workspace";

  if (p === "threat-scanner") {
    mainEl.style.display = "";
    alt.style.display = "none";
  } else {
    mainEl.style.display = "none";
    alt.style.display = "";
    alt.innerHTML = V[p]();
    if (BIND[p]) BIND[p]();
  }
  closeMobileNav();
  window.scrollTo(0, 0);
}

links.forEach((a) => {
  a.onclick = (e) => {
    e.preventDefault();
    go(a.dataset.path);
  };
});

const sidebarOllamaBtn = $("#sidebar-ollama-btn");
if (sidebarOllamaBtn) {
  sidebarOllamaBtn.onclick = () => go("model-performance");
}

function quick() {
  let m = $("#qs");
  if (m) m.remove();
  m = document.createElement("div");
  m.id = "qs";
  m.className = "fixed inset-0 z-[100] bg-black/70 flex items-start justify-center pt-28 px-4";
  m.innerHTML = `
    <div class="bg-[#111827] border border-slate-700 rounded-xl shadow-2xl p-5 w-[520px] max-w-full space-y-4">
      <div class="flex items-center justify-between">
        <h2 class="text-base font-semibold text-slate-100">Quick Phishing URL Scan</h2>
        <button id="qs-x" type="button" class="text-slate-400 hover:text-slate-200 text-sm font-medium">Close</button>
      </div>
      <input id="qs-in" class="w-full border border-slate-700 bg-[#0B1120] rounded-lg px-3.5 py-2.5 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-red-500 focus:outline-none" placeholder="https://suspicious-login.example.com">
      <div class="flex justify-end gap-2">
        <button id="qs-cancel" type="button" class="border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-200 text-xs font-semibold px-4 py-2 rounded-lg whitespace-nowrap shrink-0">Cancel</button>
        <button id="qs-go" type="button" class="bg-red-600 hover:bg-red-700 text-white text-xs font-semibold px-4 py-2 rounded-lg whitespace-nowrap shrink-0">Scan URL</button>
      </div>
    </div>`;
  document.body.appendChild(m);
  const i = $("#qs-in");
  i.focus();
  const submitQuick = () => {
    const v = i.value;
    m.remove();
    switchScannerMode("url");
    runScan(v);
  };
  $("#qs-go").onclick = submitQuick;
  $("#qs-x").onclick = () => m.remove();
  $("#qs-cancel").onclick = () => m.remove();
  i.onkeydown = (e) => {
    if (e.key === "Enter") submitQuick();
    if (e.key === "Escape") m.remove();
  };
  m.onclick = (e) => {
    if (e.target === m) m.remove();
  };
}

const quickBtn = $("#quick-scan-trigger");
if (quickBtn) quickBtn.onclick = quick;

const clearUrlBtn = $("#clear-url-input-btn");
if (clearUrlBtn) {
  clearUrlBtn.onclick = () => {
    const inp = $("#target-url-input");
    if (inp) {
      inp.value = "";
      inp.focus();
    }
  };
}

async function refreshSidebarOllamaStatus() {
  const el = $("#sidebar-ollama-status");
  if (!el) return;
  try {
    const cap = await apiJson("/api/v1/capabilities");
    if (!cap.slm_enabled) {
      el.textContent = "Disabled (fallback mode)";
      el.className = "font-mono text-[11px] text-slate-400 truncate tabular-nums";
    } else if (cap.ollama_reachable) {
      el.textContent = `Connected · ${cap.ollama_model}`;
      el.className = "font-mono text-[11px] text-emerald-400 truncate tabular-nums";
    } else {
      el.textContent = `Unreachable · ${cap.ollama_model}`;
      el.className = "font-mono text-[11px] text-amber-400 truncate tabular-nums";
    }
  } catch (_) {
    el.textContent = "Status unavailable";
  }
}

// Initial hydration
(async () => {
  await Promise.all([refreshHistoryFromDb(), refreshPoliciesFromDb(), refreshSidebarOllamaStatus()]);
  if (typeof renderScannerEmptyOrLatest === "function") {
    renderScannerEmptyOrLatest();
  }
})();
