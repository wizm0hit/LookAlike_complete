// SSRF-guarded live webpage source & credential form inspection
async function fetchSource(u) {
  const r = await fetch("/api/source?url=" + encodeURIComponent(u));
  let j = {};
  try {
    j = await r.json();
  } catch (_) {}
  if (!r.ok) throw new Error(j.detail || j.error || "API error " + r.status);
  return j;
}

function srcAnalyze(d) {
  const doc = new DOMParser().parseFromString(d.html, "text/html");
  let fin;
  try {
    fin = new URL(d.url);
  } catch (_) {
    fin = new URL("http://x");
  }
  const forms = [...doc.querySelectorAll("form")];
  let pw = false;
  let cross = false;
  const fh = forms.map((f, idx) => {
    let abs = fin.href;
    try {
      abs = new URL(f.getAttribute("action") || "", fin).href;
    } catch (_) {}
    const x = new URL(abs, fin).hostname !== fin.hostname;
    const p = f.querySelectorAll("input[type=password]").length;
    const hid = f.querySelectorAll("input[type=hidden]").length;
    if (p) {
      pw = true;
      if (x) cross = true;
    }
    return bx(
      `Form ${idx + 1} → ${esc(abs)}`,
      `<div class="flex flex-wrap items-center gap-3 text-xs font-mono">
        ${p ? bdg("PASSWORD FIELD", "c") : bdg("NO PASSWORD", "s")}
        ${x ? bdg("CROSS-ORIGIN SINK", "c") : ""}
        ${/^http:/.test(abs) ? bdg("UNENCRYPTED", "c") : ""}
      </div>
      <div class="text-xs text-slate-400 mt-2 font-mono tabular-nums">Method ${(f.method || "get").toUpperCase()} · ${p} password · ${hid} hidden field(s)</div>`
    );
  });

  const ext = [...doc.querySelectorAll("script[src]")].filter((s) => {
    try {
      return new URL(s.getAttribute("src"), fin).hostname !== fin.hostname;
    } catch (_) {
      return false;
    }
  }).length;
  const ifr = doc.querySelectorAll("iframe").length;
  const mr = !!doc.querySelector("meta[http-equiv=refresh i]");
  const info = bx(
    "Fetched Page Summary",
    `<div class="text-sm font-semibold text-slate-100">${esc((doc.title || "(no title)").slice(0, 120))}</div>
    <div class="font-mono text-xs text-slate-300 break-all mt-1">${esc(d.url)}</div>
    <div class="text-xs text-slate-400 mt-2 font-mono tabular-nums">HTTP ${d.status} · ${Math.round(d.bytes / 1024)} KB${
      d.truncated ? " (truncated at 2 MB)" : ""
    } · ${forms.length} form(s) · ${ext} external script(s) · ${ifr} iframe(s)${mr ? " · meta-refresh redirect" : ""}</div>`
  );
  return {
    pw,
    cross,
    html:
      info +
      (fh.join("") || bx("Forms", '<p class="text-sm text-slate-400">No forms found on the page.</p>')) +
      bx("Raw Source (first 4 KB)", pre(d.html.slice(0, 4096))),
  };
}

V["credential-detection"] = () => {
  return pg(
    "Credential Detection",
    "Inspect live webpage HTML for credential-harvesting forms and analyze login screenshots.",
    bx(
      "Inspect Live Page Source",
      `<div class="flex flex-col sm:flex-row gap-2">
        <input id="cd-url" class="flex-1 border border-slate-700 bg-[#0B1120] rounded-lg px-3.5 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-red-500 focus:outline-none" placeholder="https://example.com/login">
        ${btn("cd-clear", "Clear", "border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-200")}
        ${btn("cd-go", "Fetch & Inspect")}
      </div>
      <div id="cd-st" class="text-xs text-slate-400 mt-2"></div>`
    ) + '<div id="cd-out" class="space-y-4"></div>'
  );
};

BIND["credential-detection"] = () => {
  const go2 = async () => {
    const u = $("#cd-url").value.trim();
    const st = $("#cd-st");
    const out = $("#cd-out");
    if (!u) {
      st.textContent = "Enter a URL to inspect.";
      $("#cd-url").focus();
      return;
    }
    if (/\s/.test(u)) {
      st.textContent = "Enter a valid http:// or https:// URL.";
      $("#cd-url").focus();
      return;
    }
    const targetUrl = /^[a-z]+:\/\//i.test(u) ? u : "http://" + u;
    try {
      const parsedUrl = new URL(targetUrl);
      if (!["http:", "https:"].includes(parsedUrl.protocol) || !parsedUrl.hostname) {
        throw new Error("Invalid URL");
      }
    } catch (_) {
      st.textContent = "Enter a valid http:// or https:// URL.";
      $("#cd-url").focus();
      return;
    }
    st.textContent = "Fetching source via SSRF-protected backend…";
    out.innerHTML = "";
    try {
      const d = await fetchSource(targetUrl);
      st.textContent = "";
      out.innerHTML = srcAnalyze(d).html;
    } catch (e) {
      st.innerHTML = `<span class="text-red-400">${esc(e.message)}</span>`;
    }
  };
  $("#cd-clear").onclick = () => {
    $("#cd-url").value = "";
    $("#cd-st").textContent = "";
    $("#cd-out").innerHTML = "";
    $("#cd-url").focus();
  };
  $("#cd-go").onclick = go2;
  $("#cd-url").onkeydown = (e) => {
    if (e.key === "Enter") go2();
  };
};
