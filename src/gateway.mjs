import { WORKFORCE_AGENTS, getAgentBySlug, resolveAgentBaseUrl } from "./registry.mjs";

const ALLOWED_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE"]);

export function validateTargetUrl(urlStr, allowedBaseUrls = null) {
  let parsed;
  try {
    parsed = new URL(urlStr);
  } catch {
    throw new Error(`Invalid URL: ${urlStr}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`SSRF Guard: blocked disallowed URL scheme '${parsed.protocol}'.`);
  }
  const host = parsed.hostname.toLowerCase();
  if (host === "169.254.169.254" || host.startsWith("169.254.") || host === "metadata.google.internal") {
    throw new Error(`SSRF Guard: blocked cloud metadata host '${host}'.`);
  }
  if (Array.isArray(allowedBaseUrls) && allowedBaseUrls.length > 0) {
    const allowedOrigins = new Set(allowedBaseUrls.map((u) => new URL(u).origin));
    if (!allowedOrigins.has(parsed.origin)) {
      throw new Error(`SSRF Guard: origin '${parsed.origin}' is outside configured workforce agent URLs.`);
    }
  } else {
    const isLoopback = host === "127.0.0.1" || host === "localhost" || host === "::1";
    if (!isLoopback) {
      throw new Error(`SSRF Guard: remote origin '${parsed.origin}' requires explicit configuration.`);
    }
  }
  return parsed;
}

export function listWorkforceAgents({ phase } = {}) {
  const filter = phase ? String(phase).trim().toLowerCase() : null;
  const rows = WORKFORCE_AGENTS.filter((a) => !filter || a.phase.toLowerCase() === filter).map((a) => ({
    ...a,
    baseUrl: resolveAgentBaseUrl(a),
  }));
  return { count: rows.length, agents: rows };
}

export async function callWorkforceApi({
  slug,
  method = "GET",
  path = "/api/v1/health",
  body = undefined,
  timeoutMs = 5000,
}) {
  const agent = getAgentBySlug(slug);
  const upperMethod = String(method || "GET").trim().toUpperCase();
  if (!ALLOWED_METHODS.has(upperMethod)) {
    throw new Error(`Unsupported HTTP method '${method}'.`);
  }

  const reqPath = String(path || "").trim();
  if (!reqPath.startsWith("/api/v1/") && reqPath !== "/api/v1/health") {
    throw new Error(`Security Guard: path '${reqPath}' must begin with '/api/v1/'.`);
  }
  if (reqPath.includes("..") || reqPath.includes("//")) {
    throw new Error(`Security Guard: disallowed traversal sequence in path '${reqPath}'.`);
  }

  const baseUrl = resolveAgentBaseUrl(agent);
  const targetUrl = `${baseUrl}${reqPath}`;
  validateTargetUrl(targetUrl, [baseUrl]);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.max(500, Math.min(30000, Number(timeoutMs) || 5000)));
  try {
    const init = {
      method: upperMethod,
      headers: { Accept: "application/json" },
      signal: controller.signal,
    };
    if (body !== undefined && upperMethod !== "GET") {
      init.headers["Content-Type"] = "application/json";
      init.body = typeof body === "string" ? body : JSON.stringify(body);
    }

    const res = await fetch(targetUrl, init);
    const rawText = await res.text();
    let data = rawText;
    try {
      data = rawText ? JSON.parse(rawText) : null;
    } catch {
      // keep raw text fallback
    }

    if (res.status === 409) {
      const detail = typeof data === "object" && data !== null && "detail" in data ? data.detail : data;
      return {
        agent: agent.slug,
        status: 409,
        ok: false,
        hitlRequired: true,
        message: "HTTP 409 Conflict — Human-in-the-Loop (HITL) approval gate blocked autonomous execution.",
        detail,
        hitlGateHint: agent.hitlGatePath,
        nextStep: "Request explicit human sign-off via the platform approve endpoint before retrying.",
      };
    }

    return {
      agent: agent.slug,
      status: res.status,
      ok: res.ok,
      hitlRequired: false,
      data,
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function checkAgentHealth({ slug, timeoutMs = 5000 }) {
  return callWorkforceApi({ slug, method: "GET", path: "/api/v1/health", timeoutMs });
}

export async function getAgentDashboard({ slug, timeoutMs = 5000 }) {
  return callWorkforceApi({ slug, method: "GET", path: "/api/v1/dashboard/summary", timeoutMs });
}

export async function verifyAgentAuditChain({ slug, timeoutMs = 5000 }) {
  return callWorkforceApi({ slug, method: "GET", path: "/api/v1/audit/verify", timeoutMs });
}
