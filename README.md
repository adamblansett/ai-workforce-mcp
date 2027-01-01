# ai-workforce-mcp

[![npm version](https://img.shields.io/npm/v/@adamblansett/ai-workforce-mcp.svg)](https://www.npmjs.com/package/@adamblansett/ai-workforce-mcp)
[![MCP Registry](https://img.shields.io/badge/MCP%20Registry-active-brightgreen)](https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.adamblansett/ai-workforce-mcp)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> Zero-dependency CLI and stdio MCP gateway connecting Claude Desktop, Cursor, Windsurf, and Antigravity to Adam Blansett's 17 self-hosted Phase 1–3 AI Workforce platforms and the `ai-workforce-platform` orchestrator — with worker scheduling, Prometheus `/metrics` scraping, HMAC-SHA256 (`v1=`) signed handoffs, explicit HTTP `409` Human-in-the-Loop (HITL) approval interception, and SSRF guards.

> **Important MCP Gateway Disclaimer (Review Permissions & Downstream Actions):**
> `ai-workforce-mcp`—a CLI and stdio MCP gateway connecting AI clients to self-hosted AI Workforce platforms—is provided **"as is"**, without warranty of any kind, under the MIT License. Users are solely responsible for tenant isolation, secret management, HITL approval enforcement, SSRF allowlists, and regulatory compliance across connected downstream services.
> **AI & Automated Output Notice:** AI models and automated tools can make mistakes—outputs may be inaccurate, incomplete, outdated, or hallucinated and do not constitute financial, investment, accounting, tax, legal, or other professional advice. Always verify results independently with a qualified professional before acting or relying on them.
> **No Liability (Use at Your Own Risk):** Neither the author nor any contributors shall be held liable for any direct, indirect, incidental, consequential, financial, or other damages, losses, penalties, or decisions arising from the use of or reliance on this software or its outputs.

## Exposed MCP Tools (`stdio` — 11 tools)

| Tool | What it does |
|---|---|
| `list_workforce_agents` | Lists all 17 Phase 1–3 AI Workforce platforms, resolved base URLs, and HITL approve paths |
| `check_agent_health` | Probes `GET /api/v1/health` on any configured AI Workforce instance |
| `get_agent_dashboard` | Fetches KPI summary metrics from `GET /api/v1/dashboard/summary` |
| `verify_agent_audit_chain` | Verifies SHA-256 tamper-evident audit hash-chain integrity via `GET /api/v1/audit/verify` |
| `call_workforce_api` | Invokes any `/api/v1/*`, `/health`, or `/metrics` endpoint with SSRF/path guards and structured HTTP `409` HITL sign-off interception |
| `list_agent_worker_schedules` | Lists scheduled Celery Beat worker tasks via `GET /api/v1/workers/schedule` |
| `run_agent_worker_task` | Triggers a worker sweep via `POST /api/v1/workers/tasks/{taskKey}/run` (inline by default; supports `X-Actor` / `X-Role`) |
| `get_agent_metrics` | Scrapes Prometheus exposition text from `GET /metrics` and returns metric names + lines |
| `list_platform_dlq` | Lists dead-letter queue entries from `ai-workforce-platform` via `GET /api/v1/dlq` |
| `verify_platform_audit_chain` | Verifies SHA-256 audit hash-chain integrity on `ai-workforce-platform` via `GET /api/v1/audit/verify` |
| `dispatch_platform_handoff` | Signs (`X-Workforce-Timestamp` + `X-Workforce-Signature: v1=<hmac>`) and dispatches a Phase 3 event handoff with `409` HITL interception |

## CLI Usage

```bash
ai-workforce list [--phase <1|2|3>]
ai-workforce health <slug>
ai-workforce workers <slug>
ai-workforce run-worker <slug> <taskKey> [--async] [--actor <id>] [--role <role>]
ai-workforce metrics <slug>
ai-workforce platform-health
ai-workforce platform-dlq
ai-workforce platform-audit
ai-workforce platform-handoff <workflow> <jsonFile>
ai-workforce --mcp
```

## Client Configuration (Claude Desktop / Cursor / Antigravity)

```json
{
  "mcpServers": {
    "ai-workforce": {
      "command": "npx",
      "args": ["-y", "-p", "github:adamblansett/ai-workforce-mcp#v1.2.0", "ai-workforce-mcp"]
    }
  }
}
```

### Environment Variables

- `AI_WORKFORCE_URLS='{"ai-dba":"http://127.0.0.1:8013","ai-workforce-platform":"http://127.0.0.1:8090"}'` — JSON override map
- `AI_DBA_URL` (and per-agent `AI_<SLUG>_URL`) — individual agent base URL
- `AI_WORKFORCE_PLATFORM_URL` — `ai-workforce-platform` base URL (default: `http://127.0.0.1:8090`)
- `WORKFORCE_SIGNING_SECRET` — shared HMAC-SHA256 signing secret for `dispatch_platform_handoff`

## License

MIT
