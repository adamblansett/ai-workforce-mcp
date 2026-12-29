import readline from "node:readline";
import {
  callWorkforceApi,
  checkAgentHealth,
  dispatchPlatformHandoff,
  getAgentDashboard,
  getAgentMetrics,
  listAgentWorkerSchedules,
  listPlatformDlq,
  listWorkforceAgents,
  runAgentWorkerTask,
  verifyAgentAuditChain,
  verifyPlatformAuditChain,
} from "./gateway.mjs";

const SERVER_INFO = { name: "ai-workforce-mcp", version: "1.2.0" };
const PROTOCOL_VERSION = "2024-11-05";

const TOOLS = [
  {
    name: "list_workforce_agents",
    description:
      "List all 17 self-hosted Phase 1-3 AI Workforce platforms (ai-sdr, ai-it-admin, ai-dba, ai-soc-analyst, ai-bookkeeper, etc.), their resolved base URLs, and HITL gate paths.",
    inputSchema: {
      type: "object",
      properties: {
        phase: { type: "string", enum: ["Phase 1", "Phase 2", "Phase 3"], description: "Optional roadmap phase filter." },
      },
    },
  },
  {
    name: "check_agent_health",
    description: "Probe GET /api/v1/health on a running AI Workforce agent.",
    inputSchema: {
      type: "object",
      properties: {
        slug: { type: "string", description: "Agent repository slug (e.g. ai-dba, ai-soc-analyst)." },
        timeoutMs: { type: "number", description: "Request timeout in ms (default: 5000)." },
      },
      required: ["slug"],
    },
  },
  {
    name: "get_agent_dashboard",
    description: "Fetch operational KPI metrics from GET /api/v1/dashboard/summary on a running AI Workforce agent.",
    inputSchema: {
      type: "object",
      properties: {
        slug: { type: "string", description: "Agent repository slug." },
        timeoutMs: { type: "number", description: "Request timeout in ms (default: 5000)." },
      },
      required: ["slug"],
    },
  },
  {
    name: "verify_agent_audit_chain",
    description: "Verify end-to-end SHA-256 hash-chain audit integrity via GET /api/v1/audit/verify.",
    inputSchema: {
      type: "object",
      properties: {
        slug: { type: "string", description: "Agent repository slug." },
        timeoutMs: { type: "number", description: "Request timeout in ms (default: 5000)." },
      },
      required: ["slug"],
    },
  },
  {
    name: "call_workforce_api",
    description:
      "Invoke any /api/v1/*, /health, or /metrics endpoint on a configured AI Workforce platform with SSRF checks and explicit HTTP 409 HITL approval gate interception.",
    inputSchema: {
      type: "object",
      properties: {
        slug: { type: "string", description: "Agent repository slug." },
        method: { type: "string", enum: ["GET", "POST", "PUT", "PATCH", "DELETE"], description: "HTTP method." },
        path: { type: "string", description: "API path beginning with /api/v1/, or /health or /metrics." },
        body: { type: "object", description: "Optional JSON request body for mutating calls." },
        timeoutMs: { type: "number", description: "Request timeout in ms (default: 5000)." },
      },
      required: ["slug", "path"],
    },
  },
  {
    name: "list_agent_worker_schedules",
    description: "List scheduled Celery Beat worker tasks via GET /api/v1/workers/schedule on a running AI Workforce agent.",
    inputSchema: {
      type: "object",
      properties: {
        slug: { type: "string", description: "Agent repository slug." },
        timeoutMs: { type: "number", description: "Request timeout in ms (default: 5000)." },
      },
      required: ["slug"],
    },
  },
  {
    name: "run_agent_worker_task",
    description:
      "Trigger a scheduled worker sweep on demand via POST /api/v1/workers/tasks/{taskKey}/run with optional inline execution and RBAC headers.",
    inputSchema: {
      type: "object",
      properties: {
        slug: { type: "string", description: "Agent repository slug." },
        taskKey: { type: "string", description: "Worker task key from list_agent_worker_schedules." },
        forceInline: { type: "boolean", description: "Run inline rather than enqueueing on Celery (default: true)." },
        actor: { type: "string", description: "Optional X-Actor header for audit logging." },
        role: { type: "string", description: "Optional X-Role header for RBAC enforcement." },
        timeoutMs: { type: "number", description: "Request timeout in ms (default: 15000)." },
      },
      required: ["slug", "taskKey"],
    },
  },
  {
    name: "get_agent_metrics",
    description: "Scrape Prometheus exposition metrics from GET /metrics on a running AI Workforce agent.",
    inputSchema: {
      type: "object",
      properties: {
        slug: { type: "string", description: "Agent repository slug." },
        timeoutMs: { type: "number", description: "Request timeout in ms (default: 5000)." },
      },
      required: ["slug"],
    },
  },
  {
    name: "list_platform_dlq",
    description: "List dead-letter queue (DLQ) entries from ai-workforce-platform via GET /api/v1/dlq.",
    inputSchema: {
      type: "object",
      properties: {
        timeoutMs: { type: "number", description: "Request timeout in ms (default: 5000)." },
      },
    },
  },
  {
    name: "verify_platform_audit_chain",
    description: "Verify SHA-256 audit hash-chain integrity on ai-workforce-platform via GET /api/v1/audit/verify.",
    inputSchema: {
      type: "object",
      properties: {
        timeoutMs: { type: "number", description: "Request timeout in ms (default: 5000)." },
      },
    },
  },
  {
    name: "dispatch_platform_handoff",
    description:
      "Sign and dispatch a Phase 3 HMAC-SHA256 (v1=) inter-agent event handoff to ai-workforce-platform with HTTP 409 HITL gate interception.",
    inputSchema: {
      type: "object",
      properties: {
        workflow: {
          type: "string",
          enum: ["procurement-to-finance", "compliance-to-governance", "qa-to-it-admin"],
          description: "Target handoff workflow route.",
        },
        payload: { type: "object", description: "Event payload matching the workflow JSON Schema contract." },
        signingSecret: {
          type: "string",
          description: "Optional HMAC secret override (defaults to WORKFORCE_SIGNING_SECRET env var).",
        },
        timeoutMs: { type: "number", description: "Request timeout in ms (default: 10000)." },
      },
      required: ["workflow", "payload"],
    },
  },
];

function send(msg) {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

function textResult(data) {
  return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
}

async function handleRequest(req) {
  const { id, method, params } = req;
  if (method === "notifications/initialized" || method === "$/cancelRequest") return;

  if (method === "initialize") {
    return send({
      jsonrpc: "2.0",
      id,
      result: { protocolVersion: PROTOCOL_VERSION, capabilities: { tools: {} }, serverInfo: SERVER_INFO },
    });
  }

  if (method === "ping") return send({ jsonrpc: "2.0", id, result: {} });
  if (method === "tools/list") return send({ jsonrpc: "2.0", id, result: { tools: TOOLS } });

  if (method === "tools/call") {
    const toolName = params?.name;
    const args = params?.arguments || {};

    try {
      switch (toolName) {
        case "list_workforce_agents":
          return send({ jsonrpc: "2.0", id, result: textResult(listWorkforceAgents(args)) });
        case "check_agent_health":
          return send({ jsonrpc: "2.0", id, result: textResult(await checkAgentHealth(args)) });
        case "get_agent_dashboard":
          return send({ jsonrpc: "2.0", id, result: textResult(await getAgentDashboard(args)) });
        case "verify_agent_audit_chain":
          return send({ jsonrpc: "2.0", id, result: textResult(await verifyAgentAuditChain(args)) });
        case "call_workforce_api":
          return send({ jsonrpc: "2.0", id, result: textResult(await callWorkforceApi(args)) });
        case "list_agent_worker_schedules":
          return send({ jsonrpc: "2.0", id, result: textResult(await listAgentWorkerSchedules(args)) });
        case "run_agent_worker_task":
          return send({ jsonrpc: "2.0", id, result: textResult(await runAgentWorkerTask(args)) });
        case "get_agent_metrics":
          return send({ jsonrpc: "2.0", id, result: textResult(await getAgentMetrics(args)) });
        case "list_platform_dlq":
          return send({ jsonrpc: "2.0", id, result: textResult(await listPlatformDlq(args)) });
        case "verify_platform_audit_chain":
          return send({ jsonrpc: "2.0", id, result: textResult(await verifyPlatformAuditChain(args)) });
        case "dispatch_platform_handoff":
          return send({ jsonrpc: "2.0", id, result: textResult(await dispatchPlatformHandoff(args)) });
        default:
          return send({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${toolName}` } });
      }
    } catch (err) {
      return send({
        jsonrpc: "2.0",
        id,
        result: { isError: true, content: [{ type: "text", text: err instanceof Error ? err.message : String(err) }] },
      });
    }
  }

  if (id !== undefined) {
    return send({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } });
  }
}

export function startMcpServer() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      void handleRequest(JSON.parse(trimmed));
    } catch (err) {
      send({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: `Parse error: ${err instanceof Error ? err.message : String(err)}` },
      });
    }
  });
}
