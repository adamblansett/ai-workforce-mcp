import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import http from "node:http";
import test from "node:test";
import {
  callWorkforceApi,
  checkAgentHealth,
  getAgentDashboard,
  listWorkforceAgents,
  validateTargetUrl,
  verifyAgentAuditChain,
} from "../src/gateway.mjs";

function startMockAgentServer() {
  return new Promise((resolve) => {
    let approved = false;
    const server = http.createServer((req, res) => {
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
});

test("gateway proxies health, dashboard, audit verify, and intercepts HTTP 409 HITL gate", async () => {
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

test("stdio MCP server handles initialize, tools/list, and list_workforce_agents", async () => {
  const child = spawn(process.execPath, ["bin/mcp.mjs"], {
    cwd: process.cwd(),
    stdio: ["pipe", "pipe", "pipe"],
  });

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

  child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} })}\n`);
  child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} })}\n`);
  child.stdin.write(
    `${JSON.stringify({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "list_workforce_agents", arguments: { phase: "Phase 3" } },
    })}\n`,
  );

  for (let i = 0; i < 40 && responses.length < 3; i += 1) {
    await new Promise((r) => setTimeout(r, 25));
  }
  child.kill();

  assert.equal(responses.length, 3);
  assert.equal(responses[0].result.serverInfo.name, "ai-workforce-mcp");
  assert.equal(responses[1].result.tools.length, 5);
  const out = JSON.parse(responses[2].result.content[0].text);
  assert.equal(out.count, 7);
});
