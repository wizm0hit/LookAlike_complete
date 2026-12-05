# LookAlike — Complete Technical Documentation

- **Live Deployment:** https://lookalike-rplq.onrender.com/
- **Package Name & Version:** `lookalike-soc-engine` (`v2.4.0`)
- **Service Name:** `LookAlike Phishing Detection Engine`
- **Architecture:** Node.js 22 (ESM) + Express backend serving a dark-slate Security Operations Center (SOC) single-page dashboard and REST APIs, with optional Ollama Small Language Model (SLM) narrative generation.

---

## 1. Technology Stack & Dependencies

### Runtime & Server
- **Node.js 22** (`"type": "module"`, entrypoint `server.js`)
- **Built-in Node.js Modules Used:**
  - `crypto` — Investigation IDs (`INV-...`), SHA-256 attachment hashing, STIX deterministic UUIDv5-like IDs, screenshot IDs, `crypto.randomUUID()`
  - `dns/promises` — SSRF pre-flight DNS lookups (`dns.lookup`) and SPF/DMARC TXT queries (`dns.resolveTxt`)
  - `net` — IPv4/IPv6 validation (`net.isIP`, `net.isIPv4`)
  - `url` — URL parsing and Punycode-to-Unicode conversion (`domainToUnicode`)
  - `fs`, `path` — Reading `data/brands_registry.json`, resolving `frontend/` static paths, `path.basename` sanitization
  - Native `fetch` + `AbortController` — SSRF-guarded HTTP capture, HTML/image proxy endpoints, and streaming Ollama `/api/generate` & `/api/tags`

### NPM Dependencies (`package.json`)
| Package | Version | Purpose |
| --- | --- | --- |
| `express` | `^4.21.2` | HTTP server (`0.0.0.0:3000`), JSON/URL-encoded body parsing (`12mb` limit), CORS headers, static asset serving, REST router |
| `cheerio` | `^1.0.0` | Server-side HTML DOM parsing for email `<a>` link/anchor spoofing detection and `<form>` / `<input>` credential-harvesting analysis |
| `mailparser` | `^3.7.2` | RFC 5322 `.eml` parsing (`simpleParser`) extracting headers, `From`/`Reply-To`/`Return-Path`, `Received` hops, bodies, and attachments |
| `multer` | `^1.4.5-lts.1` | Multipart file upload handling (`memoryStorage()`, `10 MB` file size limit for `eml_file` and `screenshot_file`) |
| `sharp` | `^0.33.5` | Image metadata inspection, resizing/raw RGB extraction, brand palette matching, SVG bounding-box PNG compositing, and dHash + color histogram image similarity |
| `tldts` | `^6.1.86` | Accurate public suffix, registered domain, and subdomain extraction (`allowPrivateDomains: true`) |

### Frontend Stack (`frontend/`)
- **Markup & Layout:** Vanilla HTML5 (`frontend/index.html`) with responsive sidebar + top header shell (`bg-[#0B1120]` dark-slate canvas, `#0F172A` sidebar/header, `#111827` cards, `#DC2626`/`#EF4444` threat crimson accents)
- **Styling:** Tailwind CSS Play CDN (`https://cdn.tailwindcss.com/3.4.17?plugins=forms,container-queries`) + custom theme config (`frontend/js/tailwind-config.js`) + custom CSS utilities (`frontend/css/base.css`)
- **Typography & Icons (Google Fonts):**
  - `Plus Jakarta Sans` (weights `400`, `500`, `600`, `700`) for UI & headings
  - `JetBrains Mono` (weights `400`, `500`, `600`) for domains, hashes, latency, threat scores, and HTML source inspection
  - `Material Symbols Outlined` for navigation and status icons
- **Client Scripts:** Modular vanilla JavaScript (`frontend/js/` — no bundler step required)

### External AI / Deployment Infrastructure
- **Ollama (Optional Remote or Local SLM):** Uses `/api/tags` and `/api/generate` (`stream: true`) for concise natural-language phishing explanations (`qwen2.5:3b` default)
- **Hosting / Containerization:** Configured for Render Web Service (`render.yaml`) and Docker (`Dockerfile` based on `node:22-slim`)

---

## 2. Project File Structure

```text
.
├── server.js                      # Express app setup, CORS, static mounts (/css, /js, /assets), port 3000 listener
├── package.json                   # Node 22 ESM manifest and dependencies
├── render.yaml                    # Render Web Service blueprint (Node runtime, /health check, default env vars)
├── Dockerfile                     # Production container (node:22-slim, EXPOSE 3000)
├── .env.example                   # Environment variable template
├── README.md                      # Quickstart, live URL, and project overview
├── DOCS.md                        # Complete technical reference (this document)
├── data/
│   └── brands_registry.json       # 15 monitored brands with aliases, official domains, and RGB signatures
├── src/
│   ├── config.js                  # Environment parser, timeouts, latency budgets, and file paths
│   ├── store.js                   # In-memory persistence (investigations, policies, feedbackLogs, screenshots, settings)
│   ├── security.js                # SSRF IPv4/IPv6 validator, DNS resolution guard, Ollama URL guard, executable extension list
│   ├── routes/
│   │   └── api.js                 # All REST endpoints (/health, /api/v1/*, /api/source, /api/image)
│   └── services/
│       ├── pipeline.js            # 5-step multimodal orchestration, SLA checks, report assembly
│       ├── emailForensics.js      # .eml parser, header mismatches, anchor-to-href spoofing, attachment hashing
│       ├── authDns.js             # Authentication-Results / Received-SPF parser + bounded DNS TXT lookups
│       ├── domainAnalyzer.js      # Typosquat, homoglyph, Punycode, entropy, risky TLD, email-URL consistency
│       ├── nlpEngine.js           # 4-vector social engineering regex classifier + sigmoid risk calibration
│       ├── webSandbox.js          # SSRF-guarded HTTP redirect follower + DOM credential-form detector
│       ├── visionEngine.js        # Brand palette & login layout heuristic, SVG PNG annotator, image similarity
│       ├── threatFusion.js        # Multimodal signal aggregation, corroboration bonus, severity & confidence
│       ├── slmStory.js            # 7-stage kill chain, evidence graph, streaming Ollama client & grounded fallback
│       └── stixExporter.js        # STIX 2.1 JSON bundle generator
└── frontend/
    ├── index.html                 # Single-page SOC shell and Threat Scanner workspace
    ├── css/
    │   └── base.css               # Custom dark-slate base styles, scrollbar, code surface rules
    ├── assets/                    # Static visual assets (logo.png, visual-placeholder.svg, sample baselines/clones)
    └── js/
        ├── tailwind-config.js     # Tailwind Play CDN font & color extensions
        ├── scanner-modes.js       # Scanner input tabs (URL, .eml, Screenshot), file drop/drag, test artifact loader
        ├── engine.js              # Global state, fetch helpers, scan execution, live Ollama re-run, STIX/JSON download
        ├── views.js               # Renderers for Overview, Brand Intelligence, Credential Detection, Threat Intelligence, Models & Ollama AI
        ├── nav.js                 # Sidebar navigation, mobile drawer, Quick Scan modal, initial hydration
        ├── actions.js             # Domain policy save/delete helpers and event bindings
        ├── source.js              # SSRF-protected HTML source inspector view (/api/source)
        ├── logo.js                # Screenshot visual brand/form detector & baseline comparator (/api/v1/vision/analyze)
        └── layout.js              # Responsive layout adjustments
```

> **Note on Legacy Files:** The repository also retains earlier Python/FastAPI/ML directories (`app/`, `nlp/`, `vision/`, `models/`, `scripts/`, `tests/`, `requirements.txt`, `pyproject.toml`, `run.py`, `docker-compose.yml`). In production on Render, Docker (`Dockerfile`), and `npm start` / `npm run dev`, the active application runtime is **Node.js 22 (`server.js` + `src/`)**. Note that `docker-compose.yml` is a legacy multi-container draft referencing port `8000` and `DATABASE_URL`.

---

## 3. Investigation Pipeline (`src/services/pipeline.js`)

`runInvestigationPipeline()` accepts `.eml` bytes, `target_url`, `html_content`, and/or `screenshot` (base64 or multipart upload). At least one artifact is required.

### Journey Classification & Latency Budgets
- **`COMPREHENSIVE_MULTIMODAL`**: Both email (`.eml`) and web/screenshot artifacts present — SLA budget **`3500 ms`** (`totalLatencyBudgetMs`)
- **`EMAIL_INVESTIGATION`**: Email only — SLA budget **`2000 ms`** (`emailLatencyBudgetMs`)
- **`WEBPAGE_BRAND_INVESTIGATION`**: URL, HTML, or screenshot only — SLA budget **`2500 ms`** (`visionLatencyBudgetMs`)

### Execution Steps
1. **Email Forensics (`parseEmlBytes`)**: Parses `.eml` (`maxEmlBytes: 10 MB`), extracts links, and sets `targetUrl` to the first extracted link if no explicit `targetUrl` was provided.
2. **Parallel NLP & Web Sandbox (`analyzeNlp`, `runWebSandbox`)**: Runs NLP analysis on email subject/body in parallel with SSRF-checked HTTP capture and DOM form inspection. If no `.eml` was supplied, NLP runs on the captured webpage `<title>` and text snippet.
3. **Domain Consistency & Computer Vision (`analyzeDomainsAndConsistency`, `analyzeVision`)**: Evaluates sender domain, target URL, final landing URL, up to 25 extracted email links, email-to-URL consistency, and screenshot analysis (`maxImageBytes: 10 MB`).
4. **Multimodal Threat Fusion (`fuseMultimodalEvidence`)**: Computes composite `0–100` threat score, severity, classification, radar metrics, and applies `store.settings.sensitivity_offset` (`offset * 5` points, clamped `0–100`).
5. **Attack Story & Persistence (`generateAttackStory`)**: Builds the 7-stage kill-chain timeline, evidence graph, grounded bullet points, containment recommendations, and optional Ollama narrative, then stores `{ summary, report }` in `store.investigations` under `INV-<12 hex chars>`.

---

## 4. Detection Engines & Scoring Mechanics

### 4.1 Email Forensics (`src/services/emailForensics.js`)
- Uses `mailparser.simpleParser` to extract `From`, `Reply-To`, `Return-Path`, `Subject`, `Date`, `Message-ID`, `Received` hops, HTML/plaintext bodies, and attachments.
- Validates core RFC 5322 presence (`From`, `Subject`, or `Received`).
- **Checks Performed:**
  - **Display-Name Spoofing:** Flags if `From` display name embeds an email address with a different registered domain, or contains a monitored brand alias while the sender's registered domain is not in that brand's `official_domains`.
  - **Header Domain Mismatches:** `reply_to_mismatch` (`Reply-To` registered domain != `From`) and `return_path_mismatch` (`Return-Path` registered domain != `From`).
  - **Link & Anchor Spoofing:** Extracts `a[href]` HTTP(S) links via `cheerio` plus plaintext URLs; detects `anchor_href_mismatch` when anchor text displays a URL/hostname whose registered domain differs from `href`.
  - **Attachments:** Computes `size_bytes` and `sha256`; flags `DANGEROUS_EXECUTABLE_EXTENSIONS` as `is_executable_out_of_scope` without executing them.

### 4.2 Email Authentication & DNS (`src/services/authDns.js`)
- Parses `Authentication-Results` (`spf`, `dkim`, `dmarc` verdicts) and `Received-SPF` headers.
- Recognizes `PASS`, `FAIL`, `SOFTFAIL`, `NEUTRAL`, `NONE`, `TEMPERROR`, `PERMERROR`, mapping `hardfail` -> `FAIL` and `bestguesspass` -> `PASS`.
- Missing headers remain explicitly **`Undefined`** (never treated as proof of legitimacy).
- When `enableLiveDns` and `DNS_LOOKUP_ENABLED` are true, runs bounded `Promise.race` TXT queries (`DNS_TIMEOUT_SECONDS`, default `1.0s`) for SPF (`v=spf1`) on the sender domain and DMARC (`v=dmarc1`) on `_dmarc.<domain>`.

### 4.3 Domain & Lookalike Analyzer (`src/services/domainAnalyzer.js`)
- Uses `tldts` (`parse`) to split `host`, `subdomain`, `registered_domain`, and `tld`.
- **Normalization & Lookalike Techniques:**
  - **Unicode / Punycode Homoglyphs:** Maps 17 Cyrillic/Greek/Latin confusables (`HOMOGLYPH_MAP`) and decodes `xn--` Punycode via `url.domainToUnicode`.
  - **Leet & Digraph Spoofing:** Translates `0->o, 1->l, 3->e, 4->a, 5->s, 7->t, 8->b` and `rn->m`, `vv->w` (catching lookalikes such as `rnicrosoft.com` as `homoglyph_lookalike`, similarity `0.96`).
  - **Combosquatting:** Detects brand alias (`length >= 4`) embedded in host/leet label; similarity `0.90` when paired with 21 `AUTH_KEYWORDS` (`login`, `signin`, `verify`, `mfa`, `sso`, etc.), else `0.82`.
  - **Damerau-Levenshtein Typosquatting:** Edit distance `<= 1` (for brand labels `<= 5` chars) or `<= 2` (longer labels) with `similarity_score >= 0.65`.
- **Lexical Risk Weights (`domain_risk_score` capped at `1.0`):**
  - IP-literal host: `+0.55`
  - URL `@` username/password obfuscation: `+0.45`
  - Unicode homoglyph characters: `+0.45`
  - IDN Punycode (`xn--`): `+0.35`
  - Strong lookalike (`homoglyph`, `homoglyph_lookalike`, `punycode`, `levenshtein`): `+0.65`
  - Combosquat lookalike: `+0.50`
  - High-entropy or deep subdomain (length >= 12 with Shannon entropy >= 3.4, or >= 3 dots): `+0.25`
  - Elevated-risk TLD (`RISKY_TLDS`, 27 TLDs including `.xyz`, `.top`, `.click`, `.tk`, `.ru`, `.support`, `.security`, etc.): `+0.20`
  - Suspicious lure keywords without brand hit (`365`, `verification`, `secure-update`, `auth-portal`): `+0.25`
- **Email-to-URL Consistency:** Marks `MISMATCH_DETECTED` (raising `max_domain_risk_score >= 0.65`) if anchor mismatches > 0, sender domain diverges from destination domain (outside shared official brand domains), or claimed brand does not own destination domain.

### 4.4 NLP Intent Engine (`src/services/nlpEngine.js`)
- Evaluates combined subject + body text across 4 weighted regex pattern vectors:
  1. `urgency` (`within 24h`, `act now`, `final warning`, `expires today`, etc.) — sigmoid `((sum - 0.30) * 5.2)`
  2. `coercion` (`account suspended/locked`, `unauthorized access`, `legal action`, etc.) — sigmoid `((sum - 0.30) * 5.2)`
  3. `credential_prompt` (`verify your account`, `confirm your password`, `mfa/2fa`, etc.) — sigmoid `((sum - 0.28) * 5.2)`
  4. `financial_prompt` (`invoice overdue`, `update payment method`, `bank account details`, `gift card`, etc.) — sigmoid `((sum - 0.30) * 5.0)`
- Baseline floor per vector when zero patterns match: `0.02`.
- **Composite NLP Risk:**
  `overall_nlp_risk = min(1.0, 0.55 * max(vectors) + 0.45 * (0.28*urgency + 0.28*coercion + 0.32*cred + 0.12*fin))`
- **Intent Labels:** `COERCIVE_CREDENTIAL_HARVESTING`, `CREDENTIAL_SOLICITATION`, `FINANCIAL_BEC_PROMPT`, `SOCIAL_ENGINEERING_COERCION`, `BENIGN_INFORMATIONAL`.

### 4.5 Web Sandbox & DOM Inspector (`src/services/webSandbox.js`)
- Validates initial URL and every redirect hop (up to `maxRedirectHops: 10`, timeout `WEB_CAPTURE_TIMEOUT_MS`, default `3500 ms`, `2 MB` HTML cap) via `validateTargetUrl`.
- Capture statuses: `CAPTURED_HTTP_STATIC`, `STATIC_HTML`, `OFFLINE_SKIPPED`, `BLOCKED_POLICY`, `UNDEFINED`.
- Inspects DOM forms via `cheerio`:
  - Marks `is_credential_requiring_page` (CRP) when `<form>` contains password inputs, user+OTP inputs, user+auth-button labels (`sign in`, `log in`, `verify`, `continue`), or standalone password inputs.
  - Marks `external_credential_submission` when a credential form's resolved `action` registered domain differs from the page base domain or from the claimed brand's official domains.
  - Detects `cross_domain_redirect` when initial and final registered domains differ.

### 4.6 Computer Vision Engine (`src/services/visionEngine.js`)
- Powered by `sharp` (`vision_backend: "visual_heuristic"`):
  - **Brand Logo / Palette Detection:** Resizes screenshot up to `320x200` RGB, scans upper-center region (`y < 45%`, `x` `15%–85%`) for Euclidean RGB distance `< 48.0` against each brand's `brand_colors_rgb`, combined with title/text brand hints. Scores `>= 0.55` emit a brand detection bounding box (`x: 38%-62%, y: 14%-28%`).
  - **Login Form Layout Heuristic:** Measures vertical luminance edges in the center card (`centralEdges >= 0.04`) and high-saturation CTA pixels (`max-min RGB > 65`, `ctaRatio >= 0.015`) or `domHasCrp`; emits `login_form`, `password_field`, and `login_button` bounding boxes and computes `layout_score`.
  - **Brand-Domain Mismatch:** Flags `brand_domain_mismatch` when detected visual brand does not own the landing registered domain.
  - **Annotated PNG Overlay:** Composites SVG bounding boxes onto the screenshot via `sharp` and stores it in `store.screenshots` (`/api/v1/screenshots/<id>`).
  - **Image Similarity (`computeImageSimilarity`):** Blends `50%` 8x8 grayscale dHash similarity and `50%` 64-bin quantized RGB color histogram intersection (`0.0–1.0`).

### 4.7 Multimodal Threat Fusion (`src/services/threatFusion.js`)
Aggregates detected signal contributions plus cross-modal corroboration bonus, clamped to `0–100`:

| Signal ID | Condition | Contribution |
| --- | --- | --- |
| `email_display_spoof` | Display-name brand/domain spoof | `18.0` |
| `email_header_mismatch` | `Reply-To` or `Return-Path` mismatch | `12.0` |
| `email_auth_failure` | SPF/DKIM/DMARC `FAIL` or `SOFTFAIL` | `min(16.0, fails * 6.0)` |
| `domain_lookalike` | Strong (`homoglyph`, `homoglyph_lookalike`, `punycode`, `levenshtein`) / `combosquat` | `52.0` / `45.0` |
| `domain_lexical_anomaly` | `max_domain_risk_score >= 0.35` (without brand lookalike) | `max_domain_risk_score * 18.0` |
| `email_url_consistency` | Email identity mismatches destination URL | `16.0` |
| `nlp_coercion_intent` | `overall_nlp_risk >= 0.45` | `overall_nlp_risk * 18.0` |
| `credential_form_external_exfil` | Credential form submits externally | `26.0` |
| `credential_requiring_page` | Login/password form detected in DOM | `12.0` |
| `cross_domain_redirect` | Redirect across registered domains | `12.0` |
| `visual_brand_domain_mismatch` | Visual brand mismatches landing domain | `24.0` |
| `visual_login_form` | Visual login UI detected without DOM CRP | `12.0` |

- **Cross-Modal Corroboration Factors:** `Brand Impersonation`, `Credential Form Present`, `Domain Mismatch`, `Urgency / Coercion High` (`overall_nlp_risk >= 0.55`):
  - 2 factors: **`+8`**, 3 factors: **`+16`**, 4 factors: **`+24`**
- **Severity Thresholds:** `>= 85 CRITICAL` | `>= 70 HIGH` | `>= 45 MEDIUM` | `>= 25 LOW` | `< 25 BENIGN`
- **Evidence Confidence Boundary:** Explicitly separates `CLEAN`, `DETECTED`, `UNDEFINED`/`SKIPPED`, and `OUT_OF_SCOPE` signals and computes `evidence_completeness` and `calibrated_confidence` so missing telemetry is never treated as benign proof.

### 4.8 Explainable AI & 7-Stage Attack Story (`src/services/slmStory.js`)
- Constructs a deterministic 7-stage kill chain (`Sender Impersonation`, `Header Authentication`, `Psychological Coercion`, `Deceptive Navigation`, `Visual Brand Spoofing`, `Credential Harvesting`, `Attack Objective`) and an `evidence_graph` (`nodes` + `edges`).
- **Ollama Streaming Client (`callOllamaGenerate`):**
  - Sends a compact fact-grounded prompt (~80 tokens) to `<OLLAMA_BASE_URL>/api/generate` with:
    - `stream: true`, `keep_alive: "15m"`
    - `options: { temperature: 0.1, num_predict: 110, num_ctx: 1024 }`
  - Timeout defaults to `60s` (`SLM_TIMEOUT_SECONDS=60.0`; legacy values `<= 15s` are auto-upgraded to `60s`; adjustable `5–300s` via API / UI).
  - If HTTP `404` occurs, probes `/api/tags` and automatically falls back to the first installed model.
  - If an `AbortError` occurs after `>= 50` streamed characters, truncates to the last complete sentence boundary and returns the streamed explanation.
  - If Ollama is offline or unreachable, sets `generator_backend: "deterministic_grounded"` and returns a multi-signal narrative without failing the scan.

### 4.9 STIX 2.1 Exporter (`src/services/stixExporter.js`)
- Produces a STIX 2.1 JSON `bundle` containing:
  - System `identity` object (`LookAlike Multimodal Phishing Detection Engine (Project 21)`)
  - URL `indicator` objects (`[url:value = '...']`, up to 10 email links + initial/final web URLs)
  - Sender email `indicator` (`[email-addr:value = '...']`)
  - Threat `report` object referencing all indicators plus `x_lookalike_threat_score`, `x_lookalike_severity`, and `x_lookalike_verdict`.

---

## 5. Monitored Brand Registry (`data/brands_registry.json`)

The registry monitors **15 protected brands**, each with aliases, official domains, and RGB brand color signatures:

| Brand | Key Official Domains |
| --- | --- |
| **Microsoft** | `microsoft.com`, `office.com`, `live.com`, `outlook.com`, `microsoftonline.com`, `onedrive.com`, `azure.com`, `msftauth.net` |
| **Google** | `google.com`, `gmail.com`, `accounts.google.com`, `drive.google.com`, `googleapis.com`, `youtube.com` |
| **PayPal** | `paypal.com`, `paypalobjects.com` |
| **Apple** | `apple.com`, `icloud.com`, `mzstatic.com` |
| **Amazon** | `amazon.com`, `amazon.in`, `amazon.co.uk`, `aws.amazon.com`, `signin.aws.amazon.com` |
| **Meta** | `facebook.com`, `meta.com`, `instagram.com`, `whatsapp.com`, `fb.com` |
| **Netflix** | `netflix.com`, `nflxext.com` |
| **LinkedIn** | `linkedin.com`, `licdn.com` |
| **Dropbox** | `dropbox.com`, `dropboxstatic.com` |
| **DocuSign** | `docusign.com`, `docusign.net` |
| **Chase** | `chase.com`, `jpmorgan.com`, `jpmorganchase.com` |
| **HDFC Bank** | `hdfcbank.com` |
| **State Bank of India** | `sbi.co.in`, `onlinesbi.sbi`, `onlinesbi.com` |
| **Adobe** | `adobe.com`, `adobesign.com` |
| **GitHub** | `github.com`, `githubusercontent.com` |

---

## 6. Security Controls (`src/security.js`)

- **SSRF Protection (`validateTargetUrl`):**
  - Enforces `http:` or `https:` schemes only.
  - Blocks `localhost`, `localhost.localdomain`, `*.local`, and private/reserved IPv4 (`0.0.0.0/8`, `10.0.0.0/8`, `127.0.0.0/8`, `100.64.0.0/10`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `192.0.0.0/24`, `198.18.0.0/15`, `>=224.0.0.0`) and IPv6 (`::1`, `::`, `fc00::/7`, `fe80::/10`, `ff00::/8`, `2001:db8::/32`, IPv4-mapped `::ffff:`) addresses unless `ALLOW_PRIVATE_NETWORK_TARGETS=true`.
  - Resolves target hostnames via `dns.lookup(host, { all: true })` and blocks any hostname resolving to private/reserved IPs; applied on initial URL and every redirect hop across Web Sandbox, `/api/source`, and `/api/image`.
- **Executable Attachment Boundary (`DANGEROUS_EXECUTABLE_EXTENSIONS`):**
  - Detects and isolates 22 dangerous file extensions (`.exe`, `.scr`, `.vbs`, `.vbe`, `.js`, `.jse`, `.wsf`, `.wsh`, `.bat`, `.cmd`, `.ps1`, `.psm1`, `.msi`, `.msp`, `.hta`, `.cpl`, `.dll`, `.sys`, `.jar`, `.lnk`, `.iso`, `.img`) without executing them.
- **Ollama Host Policy (`validateLocalSlmUrl`):**
  - When `ENFORCE_LOCAL_SLM_ONLY=true`, restricts Ollama URLs to `localhost`, `127.0.0.1`, `::1`, `slm-runtime`, `ollama`, or private IP ranges. Defaults to `false` so remote Cloudflare/tunnel endpoints work out of the box.
- **Path & Proxy Hardening:**
  - `/api/v1/screenshots/:screenshot_id` sanitizes keys with `path.basename`.
  - `/api/image` enforces `image/*` MIME type, `1 MB` cap, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`.

---

## 7. Persistence Model (`src/store.js`)

The Node.js backend stores runtime state in memory inside `src/store.js`:
- `store.investigations` (`Map`): `investigation_id -> { summary, report }`
- `store.feedbackLogs` (`Array`): Analyst verdict audit records (`investigation_id`, `previous_verdict`, `new_verdict`, `analyst_id`, `notes`, `recorded_at`)
- `store.domainPolicies` (`Map`): `registered_domain -> { domain, policy_type, investigation_id, reason, created_by, created_at, updated_at }`
- `store.screenshots` (`Map`): `annotated_<hex> -> PNG Buffer`
- `store.settings` (`Object`): `{ sensitivity_offset, slm_enabled, ollama_base_url, ollama_model, slm_timeout_seconds }`

> **Operational Note:** Because storage is in-memory without an external database, investigations, policies, screenshots, and runtime UI settings reset when the Node process restarts. Persistent defaults should be configured via environment variables (`OLLAMA_BASE_URL`, `OLLAMA_MODEL`, `SLM_TIMEOUT_SECONDS`, etc.).

---

## 8. Complete REST API Reference (`src/routes/api.js`)

### Health & Capabilities
- `GET /health` — Returns `{ status: "ok", service, version }`.
- `GET /api/v1/capabilities` — Reports active NLP/vision backends, live Ollama reachability/models, DNS flag, and SLA latency budgets.
- `POST /api/v1/ollama/test` — Body `{ ollama_base_url?, ollama_model? }`; tests `<base_url>/api/tags` and model readiness.

### Scanning & Investigations
- `POST /api/v1/analyze` — JSON body `{ target_url?, raw_eml?, html_content?, screenshot_base64?, analyst_notes?, enable_live_dns?, enable_web_sandbox?, enable_slm? }`.
- `POST /api/v1/analyze/multipart` — Multipart form (`eml_file`, `screenshot_file`, plus optional `target_url`, `html_content`, `analyst_notes`, boolean flags).
- `POST /api/v1/investigations/:investigation_id/explain` — Re-runs `generateAttackStory()` with current Ollama settings on a stored investigation.
- `GET /api/v1/investigations` — Query params `severity`, `verdict`, `limit` (`1–200`, default `50`), `offset`.
- `GET /api/v1/investigations/stats` — Aggregate `total_investigations`, `average_latency_ms`, `by_severity`, `by_verdict`.
- `GET /api/v1/investigations/:investigation_id` — Full JSON investigation report.
- `PATCH /api/v1/investigations/:investigation_id/verdict` — Body `{ verdict, analyst_notes?, analyst_id? }`.
- `GET /api/v1/investigations/:investigation_id/export?format=stix|json` — Downloads STIX 2.1 bundle (`format=stix`, default) or raw report JSON.
- `GET /api/v1/investigations/:investigation_id/screenshot?annotated=true|false` — Serves `image/png` from memory.
- `DELETE /api/v1/investigations` — Clears stored investigations and feedback logs.

### SOC Tools, Brands, Policies & Settings
- `POST /api/v1/domain/check` — Body `{ domain_or_url }`; returns `analyzeSingleDomain()` lexical/lookalike report.
- `GET /api/v1/brands` — Lists all 15 monitored brands with live `impersonation_hits` count (from investigations with `threat_score >= 45`).
- `POST /api/v1/nlp/analyze` — Body `{ subject?, text }`; returns `analyzeNlp()` breakdown.
- `POST /api/v1/vision/analyze` — Body `{ image_base64, reference_image_base64?, landing_url?, page_title? }`; returns brand/form detections, optional `reference_similarity`, and `annotated_image_url`.
- `GET /api/v1/screenshots/:screenshot_id` — Serves annotated PNG by ID.
- `GET /api/v1/policies?policy_type=...` — Lists domain quarantine/whitelist/false-positive rules.
- `POST /api/v1/policies` — Body `{ domain, policy_type, investigation_id?, reason?, created_by? }`.
- `DELETE /api/v1/policies/:domain` — Deletes domain policy.
- `GET /api/v1/settings` — Returns current `store.settings`.
- `PATCH /api/v1/settings` — Updates `sensitivity_offset` (`-5..5`), `slm_enabled`, `ollama_base_url`, `ollama_model`, `slm_timeout_seconds` (`5..300`).
- `GET /api/v1/models/metrics` — Returns active backends, live Ollama status, and model metadata.
- `GET /api/source?url=...` — SSRF-guarded HTML fetch proxy (`8s` timeout, max `3` redirects, `2 MB` cap) returning `{ url, status, contentType, bytes, truncated, html }`.
- `GET /api/image?url=...` — SSRF-guarded image proxy (`image/*`, `1 MB` cap).

---

## 9. Frontend Dashboard Views (`frontend/`)

1. **Threat Scanner (`threat-scanner`)**: Multi-mode artifact submission (URL, raw/uploaded `.eml`, PNG/JPG screenshot, or combined test presets), 0–100 threat score & severity panel, 5-axis modality breakdown, Explainable AI Phishing Analysis card (with **Re-run with Ollama** button), 7-stage kill-chain timeline, IOCs, and STIX/JSON export.
2. **Overview (`overview`)**: Aggregate KPI counters, severity/verdict breakdown, live text & severity filters, and clickable investigation history.
3. **Brand Intelligence (`brand-intelligence`)**: Single-domain typosquatting/homoglyph checker (`POST /api/v1/domain/check`), monitored 15-brand table (`GET /api/v1/brands`), and visual screenshot impersonation & baseline comparison (`frontend/js/logo.js`).
4. **Credential Detection (`credential-detection`)**: SSRF-protected live webpage HTML source inspector (`GET /api/source`) and screenshot login-form detector (`POST /api/v1/vision/analyze`).
5. **Threat Intelligence (`threat-intelligence`)**: High-risk investigation IOC feed (`threat_score >= 45`), quarantine/whitelist/false-positive domain policy management (`POST/DELETE /api/v1/policies`), and STIX 2.1 exports.
6. **Models & Ollama AI (`model-performance`)**: Configure `ollama_base_url`, `ollama_model`, `slm_timeout_seconds`, `slm_enabled`, and `sensitivity_offset`; test live Ollama connectivity (`POST /api/v1/ollama/test`); inspect model metrics.

---

## 10. Environment Variables & Deployment

### Environment Variables (`.env.example` & `src/config.js`)
| Variable | Default | Description |
| --- | --- | --- |
| `APP_NAME` | `LookAlike Phishing Detection Engine` | Service name shown in `/health` |
| `APP_ENV` | `development` (`production` on Render) | Runtime mode (`NODE_ENV` fallback) |
| `LOG_LEVEL` | `INFO` | Logging verbosity |
| `HOST` | `0.0.0.0` | HTTP bind host |
| `PORT` | `3000` | HTTP listen port |
| `DNS_LOOKUP_ENABLED` | `true` | Enable live DNS SPF/DMARC TXT checks |
| `DNS_TIMEOUT_SECONDS` | `1.0` | Timeout per DNS TXT lookup |
| `WEB_CAPTURE_TIMEOUT_MS` | `3500` | Web sandbox HTTP fetch timeout (`ms`) |
| `ALLOW_PRIVATE_NETWORK_TARGETS` | `false` | Allow scanning loopback/private IPs (keep `false` in production) |
| `SLM_ENABLED` | `true` | Enable Ollama narrative generation |
| `OLLAMA_BASE_URL` | `http://localhost:11434` | Ollama base URL (local or HTTPS tunnel) |
| `OLLAMA_MODEL` | `qwen2.5:3b` | Default Ollama model tag |
| `SLM_TIMEOUT_SECONDS` | `60.0` | Ollama `/api/generate` timeout in seconds (legacy `<=15` upgraded to `60`) |
| `ENFORCE_LOCAL_SLM_ONLY` | `false` | When `true`, block non-local/non-private Ollama hosts |

### Render Deployment (`render.yaml`)
- Live production URL: **https://lookalike-rplq.onrender.com/**
- Build command: `npm install --omit=dev`
- Start command: `npm start` (`node server.js`)
- Health check path: `/health`

### Connecting Ollama Over a Tunnel (for Render)
1. Start Ollama locally with a pulled model (`ollama pull qwen2.5:3b`).
2. Expose port `11434` using Cloudflare Tunnel:
   ```bash
   cloudflared tunnel --url http://localhost:11434
   ```
3. Either set `OLLAMA_BASE_URL` in Render environment variables or paste the `https://...trycloudflare.com` URL into **Models & Ollama AI** in the live UI, set timeout to `60–120s` for CPU inference, and click **Save & Test Ollama**.

### Docker (`Dockerfile`)
```bash
docker build -t lookalike-soc .
docker run -p 3000:3000 -e OLLAMA_BASE_URL=http://host.docker.internal:11434 lookalike-soc
```
