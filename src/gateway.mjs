import crypto from "node:crypto";
import {
  PLATFORM_ORCHESTRATOR,
  WORKFORCE_AGENTS,
  getAgentBySlug,
  resolveAgentBaseUrl,
  resolvePlatformBaseUrl,
} from "./registry.mjs";

const ALLOWED_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE"]);
const ALLOWED_WORKFLOWS = new Set(PLATFORM_ORCHESTRATOR.supportedWorkflows);
const SAFE_TASK_KEY_RE = /^[a-zA-Z0-9._-]+$/;

export const SIGNATURE_HEADER = "X-Workforce-Signature";
export const TIMESTAMP_HEADER = "X-Workforce-Timestamp";
export const SIGNATURE_PREFIX = "v1=";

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

function validateApiPath(reqPath, { allowRootHealthAndMetrics = false } = {}) {
  const normalized = String(reqPath || "").trim();
  const isAllowed =
    normalized.startsWith("/api/v1/") ||
    (allowRootHealthAndMetrics && (normalized === "/health" || normalized === "/metrics"));
  if (!isAllowed) {
    throw new Error(
      `Security Guard: path '${normalized}' must begin with '/api/v1/'${allowRootHealthAndMetrics ? " or be '/health' or '/metrics'" : ""}.`,
    );
  }
  if (normalized.includes("..") || normalized.includes("//") || normalized.includes("\\")) {
    throw new Error(`Security Guard: disallowed traversal sequence in path '${normalized}'.`);
  }
  return normalized;
}

function parsePrometheusSummary(rawText) {
  const lines = String(rawText || "").split(/\r?\n/);
  const metricLines = lines.filter((line) => {
    const trimmed = line.trim();
    return trimmed.length > 0 && !trimmed.startsWith("#");
  });
  const metricNames = Array.from(
    new Set(
      metricLines
        .map((line) => line.trim().split(/[\s{]/, 1)[0])
        .filter(Boolean),
    ),
  );
  return {
    metricCount: metricLines.length,
    metricNames,
    metricLines,
  };
}

export function listWorkforceAgents({ phase } = {}) {
  const filter = phase ? String(phase).trim().toLowerCase() : null;
  const rows = WORKFORCE_AGENTS.filter((a) => !filter || a.phase.toLowerCase() === filter).map((a) => ({
    ...a,
    baseUrl: resolveAgentBaseUrl(a),
  }));
  return { count: rows.length, agents: rows };
}

export function signHandoffPayload(rawBody, secret, timestamp = null) {
  if (!secret || typeof secret !== "string") {
    throw new Error("Signing secret is required (pass signingSecret or set WORKFORCE_SIGNING_SECRET).");
  }
  const ts = timestamp === null || timestamp === undefined ? Math.floor(Date.now() / 1000) : Number(timestamp);
  if (!Number.isFinite(ts) || ts <= 0) {
    throw new Error(`Invalid timestamp for handoff signing: ${timestamp}`);
  }
  const bodyBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(String(rawBody), "utf8");
  const signingInput = Buffer.concat([Buffer.from(`${Math.trunc(ts)}.`, "utf8"), bodyBuf]);
  const digest = crypto.createHmac("sha256", Buffer.from(secret, "utf8")).update(signingInput).digest("hex");
  return {
    timestamp: String(Math.trunc(ts)),
    signature: `${SIGNATURE_PREFIX}${digest}`,
    headers: {
      [TIMESTAMP_HEADER]: String(Math.trunc(ts)),
      [SIGNATURE_HEADER]: `${SIGNATURE_PREFIX}${digest}`,
    },
  };
}

async function performGuardedRequest({
  targetName,
  baseUrl,
  method = "GET",
  path = "/api/v1/health",
  body = undefined,
  headers = {},
  accept = "application/json",
  timeoutMs = 5000,
  hitlGateHint = null,
}) {
  const upperMethod = String(method || "GET").trim().toUpperCase();
  if (!ALLOWED_METHODS.has(upperMethod)) {
    throw new Error(`Unsupported HTTP method '${method}'.`);
  }
  const reqPath = validateApiPath(path, { allowRootHealthAndMetrics: true });
  const targetUrl = `${baseUrl}${reqPath}`;
  validateTargetUrl(targetUrl, [baseUrl]);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.max(500, Math.min(30000, Number(timeoutMs) || 5000)));
  try {
    const reqHeaders = { Accept: accept, ...headers };
    const init = {
      method: upperMethod,
      headers: reqHeaders,
      signal: controller.signal,
    };
    if (body !== undefined && upperMethod !== "GET") {
      if (!Object.keys(reqHeaders).some((k) => k.toLowerCase() === "content-type")) {
        reqHeaders["Content-Type"] = "application/json";
      }
      init.body = typeof body === "string" || Buffer.isBuffer(body) ? body : JSON.stringify(body);
    }

    const res = await fetch(targetUrl, init);
    const rawText = await res.text();
    let data = rawText;
    if (accept !== "text/plain" || res.status === 409) {
      try {
        data = rawText ? JSON.parse(rawText) : null;
      } catch {
        // keep raw text fallback
      }
    }

    if (res.status === 409) {
      const detail = typeof data === "object" && data !== null && "detail" in data ? data.detail : data;
      return {
        agent: targetName,
        status: 409,
        ok: false,
        hitlRequired: true,
        message: "HTTP 409 Conflict — Human-in-the-Loop (HITL) approval gate blocked autonomous execution.",
        detail,
        hitlGateHint,
        nextStep: "Request explicit human sign-off via the platform approve endpoint before retrying.",
      };
    }

    return {
      agent: targetName,
      status: res.status,
      ok: res.ok,
      hitlRequired: false,
      data,
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function callWorkforceApi({
  slug,
  method = "GET",
  path = "/api/v1/health",
  body = undefined,
  headers = undefined,
  timeoutMs = 5000,
}) {
  const agent = getAgentBySlug(slug);
  const baseUrl = resolveAgentBaseUrl(agent);
  return performGuardedRequest({
    targetName: agent.slug,
    baseUrl,
    method,
    path,
    body,
    headers: headers || {},
    timeoutMs,
    hitlGateHint: agent.hitlGatePath,
  });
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

export async function listAgentWorkerSchedules({ slug, timeoutMs = 5000 }) {
  const agent = getAgentBySlug(slug);
  return callWorkforceApi({ slug, method: "GET", path: agent.workersSchedulePath, timeoutMs });
}

export async function runAgentWorkerTask({
  slug,
  taskKey,
  forceInline = true,
  actor = undefined,
  role = undefined,
  timeoutMs = 15000,
}) {
  const agent = getAgentBySlug(slug);
  const cleanedKey = String(taskKey || "").trim();
  if (!cleanedKey || !SAFE_TASK_KEY_RE.test(cleanedKey) || cleanedKey.includes("..")) {
    throw new Error(`Security Guard: invalid worker task key '${taskKey}'.`);
  }
  const headers = {};
  if (actor) headers["X-Actor"] = String(actor);
  if (role) headers["X-Role"] = String(role);
  return callWorkforceApi({
    slug,
    method: "POST",
    path: `${agent.workersRunPathPrefix}/${encodeURIComponent(cleanedKey)}/run`,
    body: { force_inline: Boolean(forceInline) },
    headers,
    timeoutMs,
  });
}

export async function getAgentMetrics({ slug, timeoutMs = 5000 }) {
  const agent = getAgentBySlug(slug);
  const baseUrl = resolveAgentBaseUrl(agent);
  const res = await performGuardedRequest({
    targetName: agent.slug,
    baseUrl,
    method: "GET",
    path: agent.metricsPath,
    accept: "text/plain",
    timeoutMs,
    hitlGateHint: agent.hitlGatePath,
  });
  if (res.hitlRequired) return res;
  const raw = typeof res.data === "string" ? res.data : String(res.data ?? "");
  const summary = parsePrometheusSummary(raw);
  return {
    agent: res.agent,
    status: res.status,
    ok: res.ok,
    hitlRequired: false,
    raw,
    metricCount: summary.metricCount,
    metricNames: summary.metricNames,
    metricLines: summary.metricLines,
  };
}

export async function callPlatformApi({
  method = "GET",
  path = "/health",
  body = undefined,
  headers = undefined,
  timeoutMs = 5000,
}) {
  const baseUrl = resolvePlatformBaseUrl();
  return performGuardedRequest({
    targetName: PLATFORM_ORCHESTRATOR.slug,
    baseUrl,
    method,
    path,
    body,
    headers: headers || {},
    timeoutMs,
    hitlGateHint: `${PLATFORM_ORCHESTRATOR.handoffsPathPrefix}/{workflow}/approve`,
  });
}

export async function getPlatformHealth({ timeoutMs = 5000 } = {}) {
  return callPlatformApi({ method: "GET", path: PLATFORM_ORCHESTRATOR.healthPath, timeoutMs });
}

export async function listPlatformDlq({ timeoutMs = 5000 } = {}) {
  return callPlatformApi({ method: "GET", path: PLATFORM_ORCHESTRATOR.dlqPath, timeoutMs });
}

export async function verifyPlatformAuditChain({ timeoutMs = 5000 } = {}) {
  return callPlatformApi({ method: "GET", path: PLATFORM_ORCHESTRATOR.auditVerifyPath, timeoutMs });
}

export async function dispatchPlatformHandoff({
  workflow,
  payload,
  signingSecret = undefined,
  timestamp = undefined,
  timeoutMs = 10000,
}) {
  const normalizedWorkflow = String(workflow || "").trim().toLowerCase();
  if (!ALLOWED_WORKFLOWS.has(normalizedWorkflow)) {
    throw new Error(
      `Unsupported handoff workflow '${workflow}'. Valid workflows: ${Array.from(ALLOWED_WORKFLOWS).join(", ")}`,
    );
  }
  const secret = signingSecret || process.env.WORKFORCE_SIGNING_SECRET;
  const rawBody = typeof payload === "string" ? payload : JSON.stringify(payload ?? {});
  const signed = signHandoffPayload(rawBody, secret, timestamp);
  return callPlatformApi({
    method: "POST",
    path: `${PLATFORM_ORCHESTRATOR.handoffsPathPrefix}/${normalizedWorkflow}`,
    body: rawBody,
    headers: {
      "Content-Type": "application/json",
      ...signed.headers,
    },
    timeoutMs,
  });
}
