# ai-workforce-mcp

[![npm version](https://img.shields.io/npm/v/@adamblansett/ai-workforce-mcp.svg)](https://www.npmjs.com/package/@adamblansett/ai-workforce-mcp)
[![MCP Registry](https://img.shields.io/badge/MCP%20Registry-active-brightgreen)](https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.adamblansett/ai-workforce-mcp)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> Zero-dependency CLI and stdio MCP gateway connecting Claude Desktop, Cursor, Windsurf, and Antigravity to Adam Blansett's 17 self-hosted Phase 1–3 AI Workforce platforms with explicit HTTP `409` Human-in-the-Loop (HITL) approval interception and SSRF guards.

## Exposed MCP Tools (`stdio`)

| Tool | What it does |
|---|---|
| `list_workforce_agents` | Lists all 17 Phase 1–3 AI Workforce platforms, resolved base URLs, and HITL approve paths |
| `check_agent_health` | Probes `GET /api/v1/health` on any configured AI Workforce instance |
| `get_agent_dashboard` | Fetches KPI summary metrics from `GET /api/v1/dashboard/summary` |
| `verify_agent_audit_chain` | Verifies SHA-256 tamper-evident audit hash-chain integrity via `GET /api/v1/audit/verify` |
| `call_workforce_api` | Invokes any `/api/v1/*` endpoint with SSRF/path guards and structured HTTP `409` HITL sign-off interception |

## Client Configuration (Claude Desktop / Cursor / Antigravity)

```json
{
  "mcpServers": {
    "ai-workforce": {
      "command": "npx",
      "args": ["-y", "-p", "github:adamblansett/ai-workforce-mcp#v1.0.0", "ai-workforce-mcp"]
    }
  }
}
```

Override agent URLs with `AI_WORKFORCE_URLS='{"ai-dba":"http://127.0.0.1:8013"}'` or per-agent `AI_DBA_URL`.

## License

MIT
