# LookAlike — Phishing Defense & Brand Spoofing Workbench

**Live Deployment:** https://lookalike-rplq.onrender.com/  
**Full Technical Documentation:** See [DOCS.md](./DOCS.md) for a complete breakdown of the tech stack, dependencies, detection engines, scoring weights, SSRF controls, REST API endpoints, and deployment configuration.

A multimodal phishing detection, lookalike domain analysis, and Ollama-assisted explanation platform built on Node.js 22, Express, and a dark-slate Security Operations Center (SOC) dashboard.

## Architecture

### 1. Phishing SOC Frontend (`frontend/`)
- **Threat Scanner (`frontend/index.html`)**: Inspect suspicious URLs, inbound `.eml` emails, and spoofed login screenshots in one workspace.
- **Explainable AI Phishing Analysis**: Displays grounded `why_flagged_points`, containment recommendations, 7-stage kill-chain progression, and live Ollama narrative generation with one-click **Re-run with Ollama**.
- **Overview**: Live KPI summary, severity/text filters, and clickable investigation history.
- **Brand Intelligence**: Lookalike domain checker and monitored brand registry (`data/brands_registry.json`) with screenshot logo verification.
- **Credential Detection**: SSRF-protected live HTML source inspection (`GET /api/source`) and login form screenshot analysis.
- **Threat Intelligence**: High-risk IOC feed, domain quarantine/whitelist/false-positive policy rules, and STIX 2.1 bundle export.
- **Models & Ollama AI**: Runtime configuration and connection testing for Ollama URL, model selection, request timeout, and risk sensitivity offset.

### 2. Node.js + Express Backend (`server.js` & `src/`)
- **Email Forensics (`src/services/emailForensics.js`)**: Parses `.eml` messages via `mailparser`, detecting display-name spoofing, `Reply-To`/`Return-Path` mismatches, anchor-to-`href` spoofing, and executable attachments.
- **SPF / DKIM / DMARC & DNS Verifier (`src/services/authDns.js`)**: Evaluates `Authentication-Results` and `Received-SPF` headers with bounded DNS TXT lookups and explicit `Undefined` tracking.
- **Domain & Lookalike Analyzer (`src/services/domainAnalyzer.js`)**: Detects Damerau-Levenshtein typosquatting, homoglyphs (`rn` -> `m`, Unicode, Punycode `xn--`), combosquatting, risky TLDs, and high-entropy subdomains.
- **NLP Intent Engine (`src/services/nlpEngine.js`)**: Scores urgency, coercion, credential prompts, and financial lures with highlighted evidence spans.
- **Web Sandbox & DOM Inspector (`src/services/webSandbox.js`)**: SSRF-guarded HTTP capture via `src/security.js` and `cheerio` DOM inspection for password/OTP harvesting forms and cross-domain exfiltration sinks.
- **Vision Engine (`src/services/visionEngine.js`)**: Image analysis with `sharp` for login layout scoring, brand palette matching, annotated visual overlays, and reference screenshot similarity.
- **Multimodal Threat Fusion (`src/services/threatFusion.js`)**: Combines modality scores, cross-modal corroboration bonuses, and an Evidence Confidence Boundary into a `0–100` threat score.
- **Ollama Explanation AI (`src/services/slmStory.js`)**: Generates 7-stage kill-chain summaries and streams concise explanations from a configured Ollama server (`keep_alive`, model auto-fallback, and grounded deterministic fallback when Ollama is unreachable).
- **STIX 2.1 Exporter (`src/services/stixExporter.js`)**: Exports investigation indicators as STIX 2.1 JSON bundles.

---

## Quickstart (Local)

Requires **Node.js 22+**.

```bash
npm install
npm run dev
```

Open **http://localhost:3000** in your browser.

For production mode:

```bash
npm start
```

---

## Connecting Ollama (Local or Tunnel)

1. Ensure Ollama is running and has a model pulled (for example, `ollama pull qwen2.5:3b`).
2. If connecting from a cloud deployment (such as Render) to your local machine, expose Ollama via a tunnel (e.g., Cloudflare Tunnel `cloudflared tunnel --url http://localhost:11434`).
3. Open **Models & Ollama AI** in the dashboard:
   - Set **Ollama Base URL** (default `http://localhost:11434`, or your `https://...trycloudflare.com` URL).
   - Set **Ollama Model Name** (default `qwen2.5:3b`).
   - Adjust **Request Timeout (seconds)** (default `60`, recommended `60–120` for CPU inference over tunnels).
   - Click **Save & Test Ollama**.

If Ollama is offline or unreachable, LookAlike automatically provides grounded multi-signal explanations without failing scans.

---

## Environment Variables

See `.env.example` for all supported variables:

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `3000` | HTTP server port |
| `HOST` | `0.0.0.0` | Bind address |
| `APP_NAME` | `LookAlike Phishing Detection Engine` | Service name reported by `/health` |
| `APP_ENV` | `development` | Runtime environment (`development` / `production`) |
| `SLM_ENABLED` | `true` | Enable Ollama explanation AI (`true` / `false`) |
| `OLLAMA_BASE_URL` | `http://localhost:11434` | Ollama server base URL |
| `OLLAMA_MODEL` | `qwen2.5:3b` | Default Ollama model name |
| `SLM_TIMEOUT_SECONDS` | `60.0` | Ollama `/api/generate` timeout in seconds |
| `ENFORCE_LOCAL_SLM_ONLY` | `false` | Restrict Ollama URLs to localhost/private hosts only |
| `DNS_LOOKUP_ENABLED` | `true` | Enable DNS TXT/lookup checks |
| `DNS_TIMEOUT_SECONDS` | `1.0` | DNS lookup timeout |
| `WEB_CAPTURE_TIMEOUT_MS` | `3500` | Web sandbox fetch timeout in milliseconds |
| `ALLOW_PRIVATE_NETWORK_TARGETS` | `false` | Allow scanning private/loopback URLs (keep `false` in production) |

---

## Key API Endpoints

- `GET /health` — Service health check
- `GET /api/v1/capabilities` — Runtime backends and live Ollama status
- `POST /api/v1/analyze` — Run multimodal phishing scan (`target_url`, `raw_eml`, `html_content`, `screenshot_base64`)
- `POST /api/v1/analyze/multipart` — Upload `.eml` and/or screenshot files for analysis
- `POST /api/v1/investigations/:id/explain` — Re-run Ollama explanation on an existing investigation
- `GET /api/v1/investigations` / `GET /api/v1/investigations/:id` / `DELETE /api/v1/investigations` — Manage investigations
- `PATCH /api/v1/investigations/:id/verdict` — Record analyst verdict (`CONFIRMED_PHISHING`, `BENIGN_FP`, `ESCALATED`)
- `GET /api/v1/investigations/:id/export?format=stix|json` — Export STIX 2.1 or JSON report
- `POST /api/v1/domain/check` & `GET /api/v1/brands` — Lookalike domain check and brand registry
- `GET /api/v1/policies` / `POST /api/v1/policies` / `DELETE /api/v1/policies/:domain` — Domain quarantine/whitelist policies
- `GET /api/v1/settings` / `PATCH /api/v1/settings` & `POST /api/v1/ollama/test` — Runtime settings and Ollama connectivity test
- `GET /api/source` — SSRF-protected HTML source inspector

---

## Deployment (Render & Docker)

### Render
The repository includes `render.yaml` configured for Node.js (`npm install --omit=dev` / `npm start` with `/health` check). Connect the repo in Render as a Blueprint or Web Service and optionally set `OLLAMA_BASE_URL` if using a remote Ollama endpoint.

### Docker

```bash
docker build -t lookalike-soc .
docker run -p 3000:3000 -e OLLAMA_BASE_URL=http://host.docker.internal:11434 lookalike-soc
```
