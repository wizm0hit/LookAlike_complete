import dns from "dns/promises";
import net from "net";

export class SecurityPolicyError extends Error {
  constructor(message) {
    super(message);
    this.name = "SecurityPolicyError";
  }
}

const LOCAL_SLM_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "slm-runtime", "ollama"]);

export const DANGEROUS_EXECUTABLE_EXTENSIONS = new Set([
  ".exe", ".scr", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
  ".bat", ".cmd", ".ps1", ".psm1", ".msi", ".msp", ".hta", ".cpl",
  ".dll", ".sys", ".jar", ".lnk", ".iso", ".img",
]);

export function isPrivateOrReservedIp(ipStr) {
  const version = net.isIP(ipStr);
  if (!version) return true;
  if (version === 6) {
    const low = ipStr.toLowerCase();
    if (low.startsWith("::ffff:") && net.isIPv4(low.slice(7))) {
      return isPrivateOrReservedIp(low.slice(7));
    }
    return (
      low === "::1" ||
      low === "::" ||
      /^f[cd]/.test(low) ||
      /^fe[89ab]/.test(low) ||
      low.startsWith("ff") ||
      low.startsWith("2001:db8")
    );
  }
  const p = ipStr.split(".").map(Number);
  return (
    p[0] === 0 ||
    p[0] === 10 ||
    p[0] === 127 ||
    p[0] >= 224 ||
    (p[0] === 100 && p[1] >= 64 && p[1] <= 127) ||
    (p[0] === 169 && p[1] === 254) ||
    (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
    (p[0] === 192 && p[1] === 168) ||
    (p[0] === 192 && p[1] === 0 && p[2] === 0) ||
    (p[0] === 198 && (p[1] === 18 || p[1] === 19))
  );
}

export function validateLocalSlmUrl(rawUrl, enforceLocal = true) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new SecurityPolicyError(`Invalid SLM URL: ${rawUrl}`);
  }
  if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname) {
    throw new SecurityPolicyError(`Invalid SLM URL: ${rawUrl}`);
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (enforceLocal) {
    if (LOCAL_SLM_HOSTS.has(host)) return rawUrl;
    if (net.isIP(host) && isPrivateOrReservedIp(host)) return rawUrl;
    throw new SecurityPolicyError(
      `Privacy violation blocked: SLM host '${host}' is not a local/private runtime.`
    );
  }
  return rawUrl;
}

export async function validateTargetUrl(rawUrl, allowPrivate = false) {
  if (!rawUrl || typeof rawUrl !== "string") {
    throw new SecurityPolicyError("URL must be a non-empty string.");
  }
  const cleaned = rawUrl.trim();
  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw new SecurityPolicyError(`Invalid URL: ${cleaned}`);
  }
  if (!["http:", "https:"].includes(parsed.protocol)) {
    throw new SecurityPolicyError(`Unsupported URL scheme: '${parsed.protocol}'. Only http/https allowed.`);
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (!host) {
    throw new SecurityPolicyError("URL is missing a hostname.");
  }

  if (!allowPrivate) {
    if (host === "localhost" || host === "localhost.localdomain" || host.endsWith(".local")) {
      throw new SecurityPolicyError(`Blocked SSRF target hostname: '${host}'`);
    }
    if (net.isIP(host)) {
      if (isPrivateOrReservedIp(host)) {
        throw new SecurityPolicyError(`Blocked private/reserved IP target: '${host}'`);
      }
    } else {
      try {
        const infos = await dns.lookup(host, { all: true });
        for (const info of infos) {
          if (isPrivateOrReservedIp(info.address)) {
            throw new SecurityPolicyError(
              `Blocked SSRF target '${host}' resolving to private IP ${info.address}`
            );
          }
        }
      } catch (err) {
        if (err instanceof SecurityPolicyError) throw err;
        // Offline or non-existent domain: allow downstream static/lexical analysis
      }
    }
  }
  return cleaned;
}
