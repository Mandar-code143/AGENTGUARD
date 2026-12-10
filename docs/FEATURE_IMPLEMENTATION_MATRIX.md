# AGENTGUARD Feature Implementation Matrix (TECHNEX-26 R5)

> Allowed statuses: `IMPLEMENTED` | `PARTIALLY IMPLEMENTED` | `PLANNED` | `NOT INCLUDED`

| Feature / Capability | Origin | Status | Notes & Evidence |
|---|---|---|---|
| **Module 1: Agent Identity & Registry** | Original (AGENTGUARD) | `IMPLEMENTED` | `internal/agentguard/storage`, `api` (`/api/v1/agents*`): register, view, edit, assign policies, suspend/activate, recent activity. |
| **Module 1: 5-Role Organisational RBAC** | Original (AGENTGUARD) | `IMPLEMENTED` | `internal/agentguard/identity`: `ORGANIZATION_ADMIN`, `SECURITY_ADMIN`, `APPROVER`, `AGENT_OPERATOR`, `AUDITOR` enforced server-side. |
| **Module 1: Resource-Level RBAC + ABAC (Default-Deny)** | Original (AGENTGUARD) | `IMPLEMENTED` | `internal/agentguard/authorization`: evaluates org, user role, agent status, tool, operation (`read/create/update/delete/send/export`), resource classification, ownership, policy version, expiry. |
| **Module 2: Credential & Secret DLP** | Upstream Reused + Adapted (`internal/scanner`, `internal/redact`, `data_protection`) | `IMPLEMENTED` | Reuses Pipelock Community `ScanTextForDLP` (74+ patterns, checksums, encoded views) and `redact.Matcher` (`<pl:CLASS:N>`). |
| **Module 2: Indian PII & Org Confidential Detection** | Original (AGENTGUARD) | `IMPLEMENTED` | `internal/agentguard/data_protection`: email, phone, synthetic Indian PAN, synthetic Aadhaar, passwords/DB credentials, payroll/salary field keywords. |
| **Module 2: Data Provenance / Lineage Tracking** | Original (AGENTGUARD) | `IMPLEMENTED` | Explicit session provenance tracking from confidential reads (e.g. `customer:1042`) into downstream outbound tool calls (`EMAIL_SENDER`). |
| **Module 2: Prompt Injection Scanning** | Upstream Reused + Adapted (`internal/scanner`) | `PARTIALLY IMPLEMENTED` | Reuses `ScanResponse` wording/injection scanner + untrusted document marker; regex/wording scanning mitigates but does not mathematically eliminate all prompt injection phrasing; hard policy locks remain authoritative. |
| **Module 3: Contextual Risk Engine (0–100)** | Original (AGENTGUARD) | `IMPLEMENTED` | `internal/agentguard/risk`: configurable weights (25/25/20/20/10), `ALLOW`/`REQUIRE_APPROVAL`/`DENY` ranges, explicit signals & explanations, hard-deny non-override invariant. |
| **Module 4: Human Approval Workflow** | Original (AGENTGUARD) | `IMPLEMENTED` | `internal/agentguard/gateway`, `storage`: `PENDING`, `APPROVED`, `REJECTED`, `EXPIRED`, `EXECUTED`, `EXECUTION_FAILED`; SHA-256 canonical payload binding; single-use transactional claim; self-approval forbidden; pre-execution permission revalidation. |
| **Module 5: Tamper-Evident Audit Chain & Checkpoints** | Original (AGENTGUARD) + Upstream `internal/jcs` | `IMPLEMENTED` | Serialized SHA-256 chain (`H(i) = SHA256(H(i-1) | canonical_event(i))`), Ed25519 signed checkpoints, integrity verifier, JSON export. |
| **Controlled Synthetic Tools (4 Adapters)** | Original (AGENTGUARD) | `IMPLEMENTED` | `internal/agentguard/tools`: `FILE_MANAGER`, `CUSTOMER_DATABASE`, `EMAIL_SENDER` (simulated outbox only), `CRM_MANAGER` reachable only through gateway. |
| **Agent Providers (`DEMO_AGENT` & `OPTIONAL_LLM_AGENT`)** | Original (AGENTGUARD) | `IMPLEMENTED` | Deterministic simulated `DEMO_AGENT` (no API key required) + optional server-side Gemini function-calling adapter (`GEMINI_API_KEY`). |
| **8 End-to-End R5 Attack & Governance Scenarios** | Original (AGENTGUARD) | `IMPLEMENTED` | Interactive Security Playground + automated Go tests proving zero unauthorized side effects. |
| **React + TypeScript + Tailwind Admin Dashboard** | Original (AGENTGUARD) | `IMPLEMENTED` | 9-view SPA (`web/`) compiled and embedded into single Go binary (`internal/agentguard/webassets`). |
| **PostgreSQL (Supabase Free) + SQLite Persistence** | Original (AGENTGUARD) | `IMPLEMENTED` | `pgx/v5/stdlib` (SimpleProtocol for Supabase Pooler) + `modernc.org/sqlite` local dev mode; embedded SQL migrations for all 16+ tables. |
| **Render Free Docker Deployment Config** | Original (AGENTGUARD) | `IMPLEMENTED` | Community-only `deploy/render/Dockerfile` + `render.yaml` + `.env.example`; cold-start wake-up handling in UI. |
| **Upstream Pipelock Network Proxy / Linux Containment** | Upstream Community (`internal/proxy`, `internal/mcp`, `internal/contain`) | `NOT INCLUDED` (in public web surface) | Retained intact in upstream packages for CLI use; intentionally excluded from public Render web exposure to avoid hosting an open proxy. |
| **Pipelock Enterprise Dashboard / Fleet / Conductor** | Upstream Proprietary (`enterprise/`, ELv2) | `NOT INCLUDED` | Strictly excluded; `-tags enterprise` is never enabled. |
| **Independent External Transparency Log Witnessing** | — | `PLANNED` | Anchoring AGENTGUARD governance checkpoints to an external Rekor witness (upstream `internal/anchor` exists for Pipelock receipts). |
