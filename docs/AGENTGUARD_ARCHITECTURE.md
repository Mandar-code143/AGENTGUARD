# AGENTGUARD System Architecture

## 1. Product Purpose (TECHNEX-26 R5)
AGENTGUARD is an organisation-centric **AI Agent Access Control and Activity Monitoring System** designed for enterprises adopting AI assistants across file management, record updates, and communications. It sits directly between AI agents and protected organisational tools so that AI agents never hold raw backend credentials or unrestricted access.

## 2. High-Level Request & Enforcement Flow

```text
User / Demo Runner
  ▼
AI Agent Proposal (DEMO_AGENT simulated or OPTIONAL_LLM_AGENT Gemini)
  ▼
AGENTGUARD Action Gateway (internal/agentguard/gateway)
  ├─ 1. Canonical JSON validation (RFC 8785 via internal/jcs)
  ├─ 2. Server-side Auth & Tenant Isolation (internal/agentguard/identity)
  ├─ 3. Agent Registry & Status Check (ACTIVE vs SUSPENDED)
  ├─ 4. RBAC + ABAC Policy Evaluation (internal/agentguard/authorization, default-deny)
  ├─ 5. Data Protection, Indian PII, Injection & Lineage Scan (internal/agentguard/data_protection + Pipelock internal/scanner & internal/redact)
  ├─ 6. Contextual Risk Assessment 0–100 (internal/agentguard/risk)
  ▼
Decision Engine
  ├─ ALLOW ────────────▶ Controlled Tool Executor (internal/agentguard/tools) ─▶ Output Scan & Provenance ─▶ Audit Event
  ├─ REQUIRE_APPROVAL ─▶ Human Approval Queue (PENDING, SHA-256 payload-bound, 15m TTL) ─▶ Revalidate & Execute Once
  └─ DENY ─────────────▶ Security Alert + Blocked Response (zero tool side effects) ─▶ Audit Event
  ▼
Tamper-Evident Audit Chain (SHA-256 linked + Ed25519 Checkpoints)
  ▼
React Administrator Dashboard (embedded SPA via internal/agentguard/webassets)
```

## 3. Package Layout
### Original AGENTGUARD Packages (`internal/agentguard/` & `cmd/agentguard/`)
- `cmd/agentguard/main.go`: Single-binary server entry point serving the REST API, SSE stream, health/readiness probes, and embedded React SPA.
- `internal/agentguard/models`: Core structs, RBAC roles, operations, decisions, and RFC 8785 canonical hashing (`CanonicalizePayload`, `ComputeAuditEventHash`).
- `internal/agentguard/storage`: PostgreSQL (`pgx/v5/stdlib`) & local SQLite (`modernc.org/sqlite`) persistence, embedded DDL migrations, transactional approval claiming, and serialized hash-chain appends.
- `internal/agentguard/identity`: Bcrypt password verification, HMAC-SHA256 signed session cookies + Bearer tokens, CSRF verification, and role capability matrix.
- `internal/agentguard/authorization`: Deterministic default-deny RBAC + ABAC evaluator.
- `internal/agentguard/data_protection`: Adapter over Pipelock Community's `scanner.Scanner` and `redact.Matcher`, plus Indian PAN/Aadhaar/phone detectors and session data-lineage tracking.
- `internal/agentguard/risk`: Configurable 0–100 contextual risk engine with hard-deny preservation.
- `internal/agentguard/tools`: Sandboxed synthetic adapters (`FILE_MANAGER`, `CUSTOMER_DATABASE`, `EMAIL_SENDER`, `CRM_MANAGER`) invoked exclusively by `gateway`.
- `internal/agentguard/audit`: Hash-chain verification and Ed25519 checkpoint signing (`AUDIT_SIGNING_KEY`).
- `internal/agentguard/gateway`: Single mandatory enforcement choke-point and SSE publisher.
- `internal/agentguard/demo`: Deterministic `DEMO_AGENT`, optional `GEMINI_API_KEY` function-calling adapter, and 8 end-to-end R5 scenarios.
- `internal/agentguard/api`: Versioned `/api/v1/*` HTTP handlers, security headers, CORS, rate limiting, and `/healthz` + `/readyz`.

### Reused Pipelock Community Packages (Apache-2.0)
- `internal/scanner`: Text DLP credential patterns, checksum validators, and response/injection scanning.
- `internal/redact`: Irreversible typed placeholder redaction (`<pl:CLASS:N>`).
- `internal/jcs`: RFC 8785 JSON canonicalizer rejecting duplicate keys and trailing tokens.
- `internal/config`: Shared scanner defaults and action constants.

## 4. Single-Service Deployment Architecture
For Render Free Web Service deployment, the React SPA (`web/`) is compiled during the Docker build and embedded directly into the Go binary (`internal/agentguard/webassets/dist`). One Go process serves both the UI and API while persisting authoritative governance, approval, and audit state in external **Supabase Free PostgreSQL** (`DATABASE_URL`).
