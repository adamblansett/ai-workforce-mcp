#!/usr/bin/env node
import { checkAgentHealth, listWorkforceAgents } from "../src/gateway.mjs";
import { startMcpServer } from "../src/mcp.mjs";

const args = process.argv.slice(2);
if (args.includes("--mcp")) {
  startMcpServer();
} else if (args.includes("--help") || args.includes("-h")) {
  console.log("Usage: ai-workforce [list [--phase <1|2|3>]|health <slug>] [--json] [--mcp]");
  process.exit(0);
} else if (args.includes("--version") || args.includes("-v")) {
  console.log("1.0.0");
  process.exit(0);
} else {
  const cmd = args[0] || "list";
  const phaseIdx = args.indexOf("--phase");
  const phaseVal = phaseIdx >= 0 ? args[phaseIdx + 1] : undefined;
  const phase = phaseVal && /^[123]$/.test(phaseVal) ? `Phase ${phaseVal}` : phaseVal;

  try {
    if (cmd === "health") {
      const slug = args[1];
      if (!slug) throw new Error("Missing <slug> argument for health command.");
      const res = await checkAgentHealth({ slug });
      console.log(JSON.stringify(res, null, 2));
    } else {
      const res = listWorkforceAgents({ phase });
      console.log(JSON.stringify(res, null, 2));
    }
  } catch (err) {
    console.error(`ai-workforce error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}
