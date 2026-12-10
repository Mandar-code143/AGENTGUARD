# AGENTGUARD

**Secure AI Agent Access Control and Activity Monitoring System**  
*TECHNEX-26 CSI Hackathon — Problem Statement R5*

AGENTGUARD sits between AI assistants and the organisational tools they use (`FILE_MANAGER`, `CUSTOMER_DATABASE`, `EMAIL_SENDER`, `CRM_MANAGER`). Every requested action is evaluated server-side across identity, default-deny RBAC+ABAC permissions, sensitive data & lineage protection, and contextual risk before producing `ALLOW`, `REQUIRE_APPROVAL`, or `DENY` — with every decision and execution outcome persisted to a tamper-evident SHA-256 hash chain with Ed25519-signed checkpoints.

---

## 1. Product Overview & R5 Problem Statement
Organisations adopting AI assistants for **managing files**, **updating records**, and **communicating information** face three core risks:
1. **Unauthorized actions** (over-privileged agents accessing restricted records like payroll).
2. **Accidental exposure of sensitive information** (exfiltrating customer PII, Indian PAN/Aadhaar identifiers, or credentials externally).
3. **Limited oversight and accountability** (no human-in-the-loop gate or verifiable audit trail).

AGENTGUARD ensures AI assistants:
- **Operate within defined permissions** (default-deny RBAC + ABAC).
- **Protect sensitive information** (Pipelock Community DLP + Indian PII + provenance lineage + automatic secret redaction).
- **Remain accountable** (tamper-evident audit chain + Ed25519 checkpoints + cryptographic single-use human approvals).
- **Enable safe AI adoption** (agents never receive direct backend credentials; kill switch revokes access immediately).

---

## 2. System Architecture & Technology Stack
- **Backend (`cmd/agentguard/`, `internal/agentguard/`)**: Go 1.26+ / 1.27, standard `net/http` (`ServeMux`), `pgx/v5/stdlib` (PostgreSQL / Supabase), `modernc.org/sqlite` (local dev), `bcrypt`, HMAC-SHA256 sessions, Ed25519 signatures, Server-Sent Events (SSE).
- **Security Foundation (Upstream Pipelock Community, Apache-2.0)**: `internal/scanner` (DLP & injection scanning), `internal/redact` (typed placeholder redaction), `internal/jcs` (RFC 8785 canonical JSON).
- **Frontend (`web/`)**: React 19, TypeScript, Vite 6, Tailwind CSS v4, Recharts, Lucide Icons, compiled and embedded directly into the Go binary (`internal/agentguard/webassets`).
- **Deployment Target**: Single Docker Web Service on **Render Free** + **Supabase Free PostgreSQL**.

See [docs/AGENTGUARD_ARCHITECTURE.md](docs/AGENTGUARD_ARCHITECTURE.md) and [docs/UPSTREAM_ARCHITECTURE_AUDIT.md](docs/UPSTREAM_ARCHITECTURE_AUDIT.md).

---

## 3. Core Features
1. **Agent Identity & Registry**: Register, inspect, edit, suspend (kill switch), and reactivate AI agents with per-agent permissions and activity history.
2. **Organisational RBAC & ABAC**: 5 roles (`ORGANIZATION_ADMIN`, `SECURITY_ADMIN`, `APPROVER`, `AGENT_OPERATOR`, `AUDITOR`), tenant isolation, resource classifications (`PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `RESTRICTED`), ownership checks, and policy versioning.
3. **Sensitive Data Protection & Lineage**: Credential/API key/DB password detection, Indian PAN-like & Aadhaar-like synthetic PII detection, phone/email detection, prompt-injection scanning, session data-lineage tracking (e.g., confidential customer read -> external email block), and secret redaction before logging.
4. **Contextual Risk Engine (0–100)**: Deterministic scoring across sensitive operations (`+25`), sensitive data (`+25`), external destinations (`+20`), suspicious sequences (`+20`), and unusual frequency (`+10`). Hard-deny rules can never be overridden by a low risk score.
5. **Human Approval Centre**: `PENDING -> APPROVED/REJECTED/EXPIRED -> EXECUTED/EXECUTION_FAILED` state machine with SHA-256 canonical payload binding, single-use transactional consumption, self-approval prevention, and pre-execution permission revalidation.
6. **Tamper-Evident Audit & Verification**: Serialized SHA-256 hash chain, periodic Ed25519 checkpoints, integrity verification endpoint, and JSON export.
7. **Interactive Security Playground (8 Scenarios)**: Live end-to-end execution of all 8 R5 scenarios plus custom prompt testing (`DEMO_AGENT` simulated mode or optional server-side `GEMINI_API_KEY`).

---

## 4. Security Model
See [docs/AGENTGUARD_SECURITY_MODEL.md](docs/AGENTGUARD_SECURITY_MODEL.md) for the complete RBAC matrix, approval replay/tamper defenses, CSRF/CORS/rate-limit controls, and fail-closed production requirements.

---

## 5. Local Setup & Run Commands

### Prerequisites
- Go 1.26+ (`go version`)
- Node.js 20+ / 22+ LTS and npm (`node --version`)

### Build Frontend & Start AGENTGUARD Locally (SQLite Dev Mode)
```bash
# 1. Build React dashboard into internal/agentguard/webassets/dist
cd web
npm ci
npm run lint
npm run build
cd ..

# 2. Run AGENTGUARD server (local SQLite DB created automatically at agentguard_dev.db)
go run ./cmd/agentguard
```
Open `http://localhost:8080` in your browser and use **Demo Role Access** to sign in as Security Admin, Approver, Agent Operator, Auditor, or Org Admin.

### Run All Tests & Verification Checks
```bash
# Format & static analysis
gofmt -l ./cmd/agentguard ./internal/agentguard
go vet ./...

# AGENTGUARD unit, security, and 8-scenario end-to-end tests
go test -v -count=1 ./internal/agentguard/... ./cmd/agentguard/...

# Retained upstream Community tests (reused packages)
go test -count=1 ./internal/redact/... ./internal/jcs/... ./internal/signing/... ./internal/killswitch/... ./internal/health/...

# Frontend typecheck & production build
cd web && npm ci && npm run lint && npm run build
```

### Build & Run Community Docker Image Locally
```bash
docker build -f deploy/render/Dockerfile -t agentguard-community:local .
docker run --rm -p 8080:8080 \
  -e DEMO_MODE=true \
  -e DEMO_ACCESS_CODE=local-demo \
  agentguard-community:local
```

---

## 6. API & Environment Variables
- Full API reference: [docs/AGENTGUARD_API.md](docs/AGENTGUARD_API.md)
- Environment template: [.env.example](.env.example)
- Key variables: `PORT`, `ENVIRONMENT`, `DATABASE_URL`, `REQUIRE_DATABASE_URL`, `APP_SESSION_SECRET`, `AUDIT_SIGNING_KEY`, `DEMO_MODE`, `DEMO_ACCESS_CODE`, `ALLOWED_ORIGINS`, `SECURE_COOKIES`, `GEMINI_API_KEY`.

---

## 7. Free-Tier Deployment (Render Free + Supabase Free PostgreSQL)
See [docs/DEPLOYMENT_RENDER.md](docs/DEPLOYMENT_RENDER.md) and [render.yaml](render.yaml).

---

## 8. Upstream Attribution, Distinction & Licensing
AGENTGUARD builds on the **Apache License 2.0** Community core of [Pipelock](https://github.com/luckyPipewrench/pipelock) (`LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES.md`).

- **Upstream Community Security Components (Retained)**: `internal/scanner`, `internal/redact`, `internal/jcs`, `internal/config`, `internal/signing`, `internal/receipt`, `internal/recorder`, `internal/proxy`, `internal/mcp`.
- **Original AGENTGUARD Modules**: `cmd/agentguard/`, `internal/agentguard/*`, `web/*`, `deploy/render/Dockerfile`, `render.yaml`.
- **Modified Upstream Files**: `go.mod`, `go.sum` (added `github.com/jackc/pgx/v5`), `README.md` (replaced with AGENTGUARD documentation).
- **Excluded Proprietary Code**: `enterprise/` and `//go:build enterprise` files (Elastic License 2.0) are **never compiled or shipped** in AGENTGUARD.
- **Planned (Not Yet Implemented)**: External Rekor transparency log anchoring for AGENTGUARD governance checkpoints.

See [docs/FEATURE_IMPLEMENTATION_MATRIX.md](docs/FEATURE_IMPLEMENTATION_MATRIX.md) and [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md).

---

## 9. Honest Limitations
- Cloud web deployment enforces access control over APIs and tools mediated by the AGENTGUARD gateway, not host-kernel OS/network containment.
- Regex/wording prompt-injection scanning cannot eliminate all possible adversarial phrasings; hard RBAC+ABAC rules remain authoritative.
- Database hash chains and application-held Ed25519 checkpoints detect post-write storage tampering, not omission prior to persistence or compromise of the host holding `AUDIT_SIGNING_KEY`.
