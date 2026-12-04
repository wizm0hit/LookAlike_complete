import path from "path";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const BASE_DIR = path.resolve(__dirname, "..");

function envBool(name, fallback) {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === "") return fallback;
  return raw.trim().toLowerCase() === "true";
}

function envStr(name, fallback) {
  const raw = process.env[name];
  return raw !== undefined && raw.trim() !== "" ? raw.trim() : fallback;
}

function envNum(name, fallback) {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === "") return fallback;
  const n = Number(raw);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

export function getSettings() {
  const rawSlmTimeoutSec = envNum("SLM_TIMEOUT_SECONDS", 60.0);
  const effectiveSlmTimeoutSec = rawSlmTimeoutSec <= 15.0 ? 60.0 : rawSlmTimeoutSec;
  return {
    appName: envStr("APP_NAME", "LookAlike Phishing Detection Engine"),
    appVersion: "2.4.0",
    appEnv: envStr("APP_ENV", envStr("NODE_ENV", "development")),
    logLevel: envStr("LOG_LEVEL", "INFO"),
    port: envNum("PORT", 3000),
    host: envStr("HOST", "0.0.0.0"),
    baseDir: BASE_DIR,
    frontendDir: path.join(BASE_DIR, "frontend"),
    brandsRegistryPath: path.join(BASE_DIR, "data", "brands_registry.json"),
    slmEnabled: envBool("SLM_ENABLED", true),
    ollamaBaseUrl: envStr("OLLAMA_BASE_URL", "http://localhost:11434"),
    ollamaModel: envStr("OLLAMA_MODEL", "qwen2.5:3b"),
    slmTimeoutMs: Math.round(effectiveSlmTimeoutSec * 1000),
    enforceLocalSlmOnly: envBool("ENFORCE_LOCAL_SLM_ONLY", false),
    dnsLookupEnabled: envBool("DNS_LOOKUP_ENABLED", true),
    dnsTimeoutMs: Math.round(envNum("DNS_TIMEOUT_SECONDS", 1.0) * 1000),
    playwrightEnabled: false,
    webCaptureTimeoutMs: envNum("WEB_CAPTURE_TIMEOUT_MS", 3500),
    allowPrivateNetworkTargets: envBool("ALLOW_PRIVATE_NETWORK_TARGETS", false),
    maxEmlBytes: 10 * 1024 * 1024,
    maxImageBytes: 10 * 1024 * 1024,
    maxRedirectHops: 10,
    totalLatencyBudgetMs: 3500.0,
    emailLatencyBudgetMs: 2000.0,
    visionLatencyBudgetMs: 2500.0,
  };
}
