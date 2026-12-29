const RAW_WORKFORCE_AGENTS = [
  {
    slug: "ai-sdr",
    name: "AI Sales Development Representative",
    phase: "Phase 1",
    defaultPort: 8001,
    hitlGatePath: "/api/v1/sequences/approve",
    description: "Outbound prospecting, buying signals, 5-dimension ICP scoring, and manager-gated sequences.",
  },
  {
    slug: "ai-it-admin",
    name: "AI IT Administrator",
    phase: "Phase 1",
    defaultPort: 8002,
    hitlGatePath: "/api/v1/provisioning/approve",
    description: "SCIM 2.0 JML dry-run diffs, incident triage, SaaS/MFA audits, and advisory runbooks RAG.",
  },
  {
    slug: "ai-insurance-ops",
    name: "AI Insurance Operations",
    phase: "Phase 1",
    defaultPort: 8003,
    hitlGatePath: "/api/v1/claims/approve",
    description: "ACORD policy indexing, FNOL claims triage, SIU scoring, and coverage verification.",
  },
  {
    slug: "ai-logistics-coordinator",
    name: "AI Logistics Coordinator",
    phase: "Phase 1",
    defaultPort: 8004,
    hitlGatePath: "/api/v1/comms/send",
    description: "X12 EDI 214 freight tracking, route optimization, and 409-gated carrier communications.",
  },
  {
    slug: "ai-admin-agent",
    name: "AI Administrative Agent",
    phase: "Phase 2",
    defaultPort: 8005,
    hitlGatePath: "/api/v1/correspondence/send",
    description: "IANA timezone multi-party scheduling, travel disruption planning, and HITL draft approvals.",
  },
  {
    slug: "ai-qa-release-engineer",
    name: "AI QA & Release Engineer",
    phase: "Phase 2",
    defaultPort: 8006,
    hitlGatePath: "/api/v1/releases/signoff",
    description: "Playwright/pytest E2E test synthesis, CI log classification, and Go/No-Go release gates.",
  },
  {
    slug: "ai-compliance-auditor",
    name: "AI Compliance & Regulatory Auditor",
    phase: "Phase 2",
    defaultPort: 8007,
    hitlGatePath: "/api/v1/dsar/release",
    description: "SOC 2 / HIPAA / GDPR control scanning, tamper-evident evidence bundles, and 409 DSAR holds.",
  },
  {
    slug: "ai-procurement-manager",
    name: "AI Procurement & Vendor Manager",
    phase: "Phase 2",
    defaultPort: 8008,
    hitlGatePath: "/api/v1/purchase-orders/approve",
    description: "MSA/DPA playbook diffing, SaaS pricing benchmarks, and tiered quote-to-PO approvals.",
  },
  {
    slug: "ai-localization-manager",
    name: "AI Content Localization & Translation Manager",
    phase: "Phase 2",
    defaultPort: 8009,
    hitlGatePath: "/api/v1/releases/publish",
    description: "Round-trip JSON/PO/ARB catalog sync, pgvector translation memory, and ICU/BiDi QA gates.",
  },
  {
    slug: "ai-data-governance",
    name: "AI Data Governance & Cleanup",
    phase: "Phase 2",
    defaultPort: 8010,
    hitlGatePath: "/api/v1/dedup/merge",
    description: "Checksum-validated PII masking/vault tokenization, undoable HITL record merges, and schema hygiene.",
  },
  {
    slug: "ai-bookkeeper",
    name: "AI Bookkeeper & Tax Prep Assistant",
    phase: "Phase 3",
    defaultPort: 8011,
    hitlGatePath: "/api/v1/workpapers/signoff",
    description: "COA categorization, receipt matching, 1099-NEC checks, and 409-guarded CPA workpapers.",
  },
  {
    slug: "ai-soc-analyst",
    name: "AI Security Operations & SOC Analyst",
    phase: "Phase 3",
    defaultPort: 8012,
    hitlGatePath: "/api/v1/containment/execute",
    description: "Alert normalization, entity-graph incident clustering, MITRE ATT&CK mapping, and 409 containment gates.",
  },
  {
    slug: "ai-dba",
    name: "AI Database Administrator",
    phase: "Phase 3",
    defaultPort: 8013,
    hitlGatePath: "/api/v1/reliability/actions/{id}/execute",
    description: "Slow-query EXPLAIN CONCURRENTLY tuning, DDL lock linter, pool diagnostics, and 409 HITL maintenance gate.",
  },
  {
    slug: "ai-property-ops",
    name: "AI Property Operations Coordinator",
    phase: "Phase 3",
    defaultPort: 8014,
    hitlGatePath: "/api/v1/leases/notices/{id}/send",
    description: "Emergency maintenance triage, vendor quote dispatch, turnover inspections, and 409 notice gates.",
  },
  {
    slug: "ai-tech-writer",
    name: "AI Technical Writer & Knowledge Base Engineer",
    phase: "Phase 3",
    defaultPort: 8015,
    hitlGatePath: "/api/v1/publishing/prs/{id}/publish",
    description: "OpenAPI/changelog ingestion, API drift detection, Markdown style linter, and 409 editorial publish gates.",
  },
  {
    slug: "ai-customer-success",
    name: "AI Account & Customer Success Manager",
    phase: "Phase 3",
    defaultPort: 8016,
    hitlGatePath: "/api/v1/renewals/offers/{id}/send",
    description: "Composite account health scoring, onboarding playbooks, QBR briefs, and 409 commercial save gates.",
  },
  {
    slug: "ai-project-manager",
    name: "AI Project & Program Manager",
    phase: "Phase 3",
    defaultPort: 8017,
    hitlGatePath: "/api/v1/digests/{id}/publish",
    description: "Backlog hygiene linting, cross-team dependency cycle risks, P50/P85/P95 forecasting, and 409 digest gates.",
  },
];

const DEFAULT_AGENT_ENDPOINTS = {
  workersSchedulePath: "/api/v1/workers/schedule",
  workersRunPathPrefix: "/api/v1/workers/tasks",
  metricsPath: "/metrics",
};

export const WORKFORCE_AGENTS = RAW_WORKFORCE_AGENTS.map((agent) => ({
  ...DEFAULT_AGENT_ENDPOINTS,
  ...agent,
}));

export const PLATFORM_ORCHESTRATOR = {
  slug: "ai-workforce-platform",
  name: "AI Workforce Platform Orchestrator",
  phase: "Phase 3",
  defaultPort: 8090,
  envVar: "AI_WORKFORCE_PLATFORM_URL",
  healthPath: "/health",
  metricsPath: "/metrics",
  dlqPath: "/api/v1/dlq",
  auditVerifyPath: "/api/v1/audit/verify",
  handoffsPathPrefix: "/api/v1/handoffs",
  supportedWorkflows: [
    "procurement-to-finance",
    "compliance-to-governance",
    "qa-to-it-admin",
  ],
  description:
    "Signed HMAC-SHA256 inter-agent event handoffs, DLQ management, SHA-256 audit chain, and Prometheus metrics.",
};

function readUrlEnvMap() {
  if (!process.env.AI_WORKFORCE_URLS) return {};
  try {
    const parsed = JSON.parse(process.env.AI_WORKFORCE_URLS);
    if (parsed && typeof parsed === "object") return parsed;
  } catch {
    // ignore invalid JSON override and fall back cleanly
  }
  return {};
}

export function resolveAgentBaseUrl(agent) {
  const envMap = readUrlEnvMap();
  const slugEnvKey = `AI_${agent.slug.replace(/^ai-/, "").replace(/-/g, "_").toUpperCase()}_URL`;
  const configured = envMap[agent.slug] || process.env[slugEnvKey] || `http://127.0.0.1:${agent.defaultPort}`;
  return String(configured).replace(/\/+$/, "");
}

export function resolvePlatformBaseUrl() {
  const envMap = readUrlEnvMap();
  const configured =
    envMap[PLATFORM_ORCHESTRATOR.slug] ||
    process.env[PLATFORM_ORCHESTRATOR.envVar] ||
    `http://127.0.0.1:${PLATFORM_ORCHESTRATOR.defaultPort}`;
  return String(configured).replace(/\/+$/, "");
}

export function getAgentBySlug(slug) {
  const normalized = String(slug || "").trim().toLowerCase();
  const agent = WORKFORCE_AGENTS.find((a) => a.slug === normalized);
  if (!agent) {
    throw new Error(
      `Unknown workforce agent '${slug}'. Valid slugs: ${WORKFORCE_AGENTS.map((a) => a.slug).join(", ")}`,
    );
  }
  return agent;
}
