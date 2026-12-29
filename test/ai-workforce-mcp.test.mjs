import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import http from "node:http";
import test from "node:test";
import {
  SIGNATURE_HEADER,
  TIMESTAMP_HEADER,
  callWorkforceApi,
  checkAgentHealth,
  dispatchPlatformHandoff,
  getAgentDashboard,
  getAgentMetrics,
  getPlatformHealth,
  listAgentWorkerSchedules,
  listPlatformDlq,
  listWorkforceAgents,
  runAgentWorkerTask,
  signHandoffPayload,
  validateTargetUrl,
  verifyAgentAuditChain,
  verifyPlatformAuditChain,
} from "../src/gateway.mjs";

function startMockAgentServer() {
  return new Promise((resolve) => {
    let approved = false;
    const server = http.createServer((req, res) => {
      let raw = "";
      req.on("data", (chunk) => {
        raw += chunk.toString();
      });
      req.on("end", () => {
        if (req.url === "/metrics") {
          res.setHeader("Content-Type", "text/plain; version=0.0.4");
          res.end(
            [
              "# HELP workforce_worker_runs_total Total worker runs",
              "# TYPE workforce_worker_runs_total counter",
              'workforce_worker_runs_total{task="slow_query_sweep"} 3',
              'workforce_http_requests_total{status="200"} 12',
            ].join("\n"),
          );
          return;
        }
        res.setHeader("Content-Type", "application/json");
        if (req.url === "/api/v1/health") {
          res.end(JSON.stringify({ status: "ok", service: "ai-dba", app_name: "AI Database Administrator" }));
          return;
        }
        if (req.url === "/api/v1/dashboard/summary") {
          res.end(JSON.stringify({ slow_queries_count: 2, pending_hitl_actions: 1 }));
          return;
        }
        if (req.url === "/api/v1/audit/verify") {
          res.end(JSON.stringify({ valid: true, total_entries: 4 }));
          return;
        }
        if (req.url === "/api/v1/workers/schedule") {
          res.end(
            JSON.stringify({
              tasks: [{ task_key: "slow_query_sweep", enabled: true, cron: "*/15 * * * *" }],
            }),
          );
          return;
        }
        if (req.url === "/api/v1/workers/tasks/slow_query_sweep/run" && req.method === "POST") {
          const parsed = raw ? JSON.parse(raw) : {};
          res.end(
            JSON.stringify({
              task_key: "slow_query_sweep",
              force_inline: parsed.force_inline,
              actor: req.headers["x-actor"] || null,
              role: req.headers["x-role"] || null,
              status: "completed",
            }),
          );
          return;
        }
        if (req.url === "/api/v1/reliability/actions/act-1/execute" && req.method === "POST") {
          if (!approved) {
            res.statusCode = 409;
            res.end(JSON.stringify({ detail: "HITL DBA approval required before executing maintenance." }));
            return;
          }
          res.end(JSON.stringify({ id: "act-1", status: "executed" }));
          return;
        }
        if (req.url === "/api/v1/reliability/actions/act-1/approve" && req.method === "POST") {
          approved = true;
          res.end(JSON.stringify({ id: "act-1", status: "approved" }));
          return;
        }
        res.statusCode = 404;
        res.end(JSON.stringify({ detail: "Not found" }));
      });
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function startMockPlatformServer(secret) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      let raw = "";
      req.on("data", (chunk) => {
        raw += chunk.toString();
      });
      req.on("end", () => {
        res.setHeader("Content-Type", "application/json");
        if (req.url === "/health") {
          res.end(JSON.stringify({ status: "ok", service: "ai-workforce-platform", dlq_depth: 1 }));
          return;
        }
        if (req.url === "/api/v1/dlq") {
          res.end(JSON.stringify({ count: 1, entries: [{ id: "dlq-1", workflow: "procurement-to-finance" }] }));
          return;
        }
        if (req.url === "/api/v1/audit/verify") {
          res.end(JSON.stringify({ valid: true, total_entries: 7 }));
          return;
        }
        if (req.url?.startsWith("/api/v1/handoffs/") && req.method === "POST") {
          const ts = req.headers[TIMESTAMP_HEADER.toLowerCase()];
          const sig = req.headers[SIGNATURE_HEADER.toLowerCase()];
          const expected = `v1=${crypto.createHmac("sha256", secret).update(`${ts}.${raw}`).digest("hex")}`;
          if (sig !== expected) {
            res.statusCode = 401;
            res.end(JSON.stringify({ error: "signature_verification_failed" }));
            return;
          }
          const payload = JSON.parse(raw);
          if (payload.total_usd >= 10000) {
            res.statusCode = 409;
            res.end(JSON.stringify({ detail: { status: "hitl_required", reason: "PO >= $10,000" } }));
            return;
          }
          res.end(JSON.stringify({ status: "accepted", workflow: req.url.split("/").pop(), verified: true }));
          return;
        }
        res.statusCode = 404;
        res.end(JSON.stringify({ detail: "Not found" }));
      });
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

test("listWorkforceAgents returns all 17 implemented platforms across Phases 1-3", () => {
  const all = listWorkforceAgents();
  assert.equal(all.count, 17);
  const p3 = listWorkforceAgents({ phase: "Phase 3" });
  assert.equal(p3.count, 7);
  assert.equal(all.agents[0].workersSchedulePath, "/api/v1/workers/schedule");
  assert.equal(all.agents[0].metricsPath, "/metrics");
});

test("validateTargetUrl blocks SSRF metadata hosts, file schemes, and traversal", async () => {
  assert.throws(() => validateTargetUrl("http://169.254.169.254/latest/meta-data"), /SSRF Guard/);
  assert.throws(() => validateTargetUrl("file:///etc/passwd"), /SSRF Guard/);
  await assert.rejects(
    () => callWorkforceApi({ slug: "ai-dba", path: "/api/v1/../../etc/passwd" }),
    /Security Guard/,
  );
  await assert.rejects(
    () => callWorkforceApi({ slug: "ai-dba", path: "/admin/secrets" }),
    /Security Guard/,
  );
  await assert.rejects(
    () => runAgentWorkerTask({ slug: "ai-dba", taskKey: "../evil" }),
    /Security Guard/,
  );
  await assert.rejects(
    () => dispatchPlatformHandoff({ workflow: "unknown-flow", payload: {}, signingSecret: "s" }),
    /Unsupported handoff workflow/,
  );
});

test("gateway proxies health, dashboard, workers, metrics, audit verify, and HTTP 409 HITL gate", async () => {
  const { server, baseUrl } = await startMockAgentServer();
  const prevUrl = process.env.AI_DBA_URL;
  process.env.AI_DBA_URL = baseUrl;

  try {
    const health = await checkAgentHealth({ slug: "ai-dba" });
    assert.equal(health.ok, true);
    assert.equal(health.data.service, "ai-dba");

    const dash = await getAgentDashboard({ slug: "ai-dba" });
    assert.equal(dash.data.slow_queries_count, 2);

    const verify = await verifyAgentAuditChain({ slug: "ai-dba" });
    assert.equal(verify.data.valid, true);

    const schedules = await listAgentWorkerSchedules({ slug: "ai-dba" });
    assert.equal(schedules.ok, true);
    assert.equal(schedules.data.tasks[0].task_key, "slow_query_sweep");

    const runRes = await runAgentWorkerTask({
      slug: "ai-dba",
      taskKey: "slow_query_sweep",
      forceInline: true,
      actor: "oncall@example.com",
      role: "admin",
    });
    assert.equal(runRes.ok, true);
    assert.equal(runRes.data.force_inline, true);
    assert.equal(runRes.data.actor, "oncall@example.com");
    assert.equal(runRes.data.role, "admin");

    const metricsRes = await getAgentMetrics({ slug: "ai-dba" });
    assert.equal(metricsRes.ok, true);
    assert.equal(metricsRes.metricCount, 2);
    assert.deepEqual(metricsRes.metricNames, [
      "workforce_worker_runs_total",
      "workforce_http_requests_total",
    ]);

    const blocked = await callWorkforceApi({
      slug: "ai-dba",
      method: "POST",
      path: "/api/v1/reliability/actions/act-1/execute",
    });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.hitlRequired, true);
    assert.match(blocked.message, /Human-in-the-Loop/);

    await callWorkforceApi({
      slug: "ai-dba",
      method: "POST",
      path: "/api/v1/reliability/actions/act-1/approve",
      body: { approved_by: "Lead DBA" },
    });

    const executed = await callWorkforceApi({
      slug: "ai-dba",
      method: "POST",
      path: "/api/v1/reliability/actions/act-1/execute",
    });
    assert.equal(executed.ok, true);
    assert.equal(executed.data.status, "executed");
  } finally {
    if (prevUrl === undefined) delete process.env.AI_DBA_URL;
    else process.env.AI_DBA_URL = prevUrl;
    await new Promise((r) => server.close(r));
  }
});

test("platform orchestrator helpers verify health, DLQ, audit chain, HMAC v1= signing, and 409 HITL", async () => {
  const secret = "test-signing-secret-123";
  const { server, baseUrl } = await startMockPlatformServer(secret);
  const prevUrl = process.env.AI_WORKFORCE_PLATFORM_URL;
  process.env.AI_WORKFORCE_PLATFORM_URL = baseUrl;

  try {
    const signed = signHandoffPayload('{"hello":"world"}', secret, 1700000000);
    assert.equal(signed.timestamp, "1700000000");
    assert.ok(signed.signature.startsWith("v1="));

    const health = await getPlatformHealth();
    assert.equal(health.ok, true);
    assert.equal(health.data.dlq_depth, 1);

    const dlq = await listPlatformDlq();
    assert.equal(dlq.ok, true);
    assert.equal(dlq.data.count, 1);

    const audit = await verifyPlatformAuditChain();
    assert.equal(audit.data.valid, true);

    const accepted = await dispatchPlatformHandoff({
      workflow: "procurement-to-finance",
      payload: { po_id: "PO-101", total_usd: 2500 },
      signingSecret: secret,
    });
    assert.equal(accepted.ok, true);
    assert.equal(accepted.data.status, "accepted");

    const hitl = await dispatchPlatformHandoff({
      workflow: "procurement-to-finance",
      payload: { po_id: "PO-999", total_usd: 25000 },
      signingSecret: secret,
    });
    assert.equal(hitl.status, 409);
    assert.equal(hitl.hitlRequired, true);
  } finally {
    if (prevUrl === undefined) delete process.env.AI_WORKFORCE_PLATFORM_URL;
    else process.env.AI_WORKFORCE_PLATFORM_URL = prevUrl;
    await new Promise((r) => server.close(r));
  }
});

test("stdio MCP server handles initialize, tools/list (11 tools), and new worker/platform calls", async () => {
  const secret = "mcp-test-secret";
  const agent = await startMockAgentServer();
  const platform = await startMockPlatformServer(secret);

  const child = spawn(process.execPath, ["bin/mcp.mjs"], {
    cwd: process.cwd(),
    stdio: ["pipe", "pipe", "pipe"],
    env: {
      ...process.env,
      AI_DBA_URL: agent.baseUrl,
      AI_WORKFORCE_PLATFORM_URL: platform.baseUrl,
      WORKFORCE_SIGNING_SECRET: secret,
    },
  });

  try {
    const responses = [];
    let buffer = "";
    child.stdout.on("data", (chunk) => {
      buffer += chunk.toString();
      let idx;
      while ((idx = buffer.indexOf("\n")) >= 0) {
        const line = buffer.slice(0, idx).trim();
        buffer = buffer.slice(idx + 1);
        if (line) responses.push(JSON.parse(line));
      }
    });

    const msgs = [
      { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
      { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
      { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "list_workforce_agents", arguments: { phase: "Phase 3" } } },
      { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "get_agent_metrics", arguments: { slug: "ai-dba" } } },
      { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "list_platform_dlq", arguments: {} } },
      {
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: { name: "dispatch_platform_handoff", arguments: { workflow: "qa-to-it-admin", payload: { total_usd: 0 } } },
      },
    ];
    for (const m of msgs) child.stdin.write(`${JSON.stringify(m)}\n`);

    for (let i = 0; i < 60 && responses.length < msgs.length; i += 1) {
      await new Promise((r) => setTimeout(r, 25));
    }

    assert.equal(responses.length, msgs.length);
    const byId = new Map(responses.map((r) => [r.id, r]));
    assert.equal(byId.get(1).result.serverInfo.version, "1.2.0");
    assert.equal(byId.get(2).result.tools.length, 11);
    assert.equal(JSON.parse(byId.get(3).result.content[0].text).count, 7);
    assert.equal(JSON.parse(byId.get(4).result.content[0].text).metricCount, 2);
    assert.equal(JSON.parse(byId.get(5).result.content[0].text).data.count, 1);
    assert.equal(JSON.parse(byId.get(6).result.content[0].text).data.status, "accepted");
  } finally {
    child.kill();
    await new Promise((r) => agent.server.close(r));
    await new Promise((r) => platform.server.close(r));
  }
});
