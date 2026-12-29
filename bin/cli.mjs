#!/usr/bin/env node
import fs from "node:fs";
import {
  checkAgentHealth,
  dispatchPlatformHandoff,
  getAgentMetrics,
  getPlatformHealth,
  listAgentWorkerSchedules,
  listPlatformDlq,
  listWorkforceAgents,
  runAgentWorkerTask,
  verifyPlatformAuditChain,
} from "../src/gateway.mjs";
import { startMcpServer } from "../src/mcp.mjs";

const USAGE = [
  "Usage: ai-workforce <command> [options] [--mcp]",
  "Commands:",
  "  list [--phase <1|2|3>]                       List all 17 AI Workforce platforms",
  "  health <slug>                                Check GET /api/v1/health on an agent",
  "  workers <slug>                               List scheduled worker tasks on an agent",
  "  run-worker <slug> <taskKey> [--async]        Trigger a scheduled worker task",
  "  metrics <slug>                               Scrape Prometheus GET /metrics from an agent",
  "  platform-health                              Check GET /health on ai-workforce-platform",
  "  platform-dlq                                 List DLQ entries on ai-workforce-platform",
  "  platform-audit                               Verify SHA-256 audit chain on ai-workforce-platform",
  "  platform-handoff <workflow> <jsonFile>       Sign & dispatch a Phase 3 HMAC handoff event",
].join("\n");

const args = process.argv.slice(2);
if (args.includes("--mcp")) {
  startMcpServer();
} else if (args.includes("--help") || args.includes("-h")) {
  console.log(USAGE);
  process.exit(0);
} else if (args.includes("--version") || args.includes("-v")) {
  console.log("1.2.0");
  process.exit(0);
} else {
  const cmd = args[0] || "list";
  const phaseIdx = args.indexOf("--phase");
  const phaseVal = phaseIdx >= 0 ? args[phaseIdx + 1] : undefined;
  const phase = phaseVal && /^[123]$/.test(phaseVal) ? `Phase ${phaseVal}` : phaseVal;

  try {
    let res;
    switch (cmd) {
      case "health": {
        const slug = args[1];
        if (!slug) throw new Error("Missing <slug> argument for health command.");
        res = await checkAgentHealth({ slug });
        break;
      }
      case "workers": {
        const slug = args[1];
        if (!slug) throw new Error("Missing <slug> argument for workers command.");
        res = await listAgentWorkerSchedules({ slug });
        break;
      }
      case "run-worker": {
        const slug = args[1];
        const taskKey = args[2];
        if (!slug || !taskKey) throw new Error("Usage: ai-workforce run-worker <slug> <taskKey> [--async]");
        const forceInline = !args.includes("--async");
        const actorIdx = args.indexOf("--actor");
        const roleIdx = args.indexOf("--role");
        res = await runAgentWorkerTask({
          slug,
          taskKey,
          forceInline,
          actor: actorIdx >= 0 ? args[actorIdx + 1] : undefined,
          role: roleIdx >= 0 ? args[roleIdx + 1] : undefined,
        });
        break;
      }
      case "metrics": {
        const slug = args[1];
        if (!slug) throw new Error("Missing <slug> argument for metrics command.");
        res = await getAgentMetrics({ slug });
        break;
      }
      case "platform-health":
        res = await getPlatformHealth();
        break;
      case "platform-dlq":
        res = await listPlatformDlq();
        break;
      case "platform-audit":
        res = await verifyPlatformAuditChain();
        break;
      case "platform-handoff": {
        const workflow = args[1];
        const jsonFile = args[2];
        if (!workflow || !jsonFile) {
          throw new Error("Usage: ai-workforce platform-handoff <workflow> <jsonFile>");
        }
        const payload = JSON.parse(fs.readFileSync(jsonFile, "utf8"));
        res = await dispatchPlatformHandoff({ workflow, payload });
        break;
      }
      default:
        res = listWorkforceAgents({ phase });
        break;
    }
    console.log(JSON.stringify(res, null, 2));
  } catch (err) {
    console.error(`ai-workforce error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}
