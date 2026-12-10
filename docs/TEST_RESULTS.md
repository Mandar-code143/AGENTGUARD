# AGENTGUARD Test & Verification Results

> All results below reflect commands actually executed in this workspace (`go1.27.5 windows/amd64`, Node `v24.17.0`, npm `11.12.1`) after the final code edits.

---

## 1. Go Formatting, Vet & Dependency Hygiene

| Check | Command | Outcome | Notes |
|---|---|---|---|
| `gofmt` | `gofmt -l ./cmd/agentguard ./internal/agentguard` | **PASS** | Zero unformatted files |
| `go vet` | `go vet ./...` | **PASS** | Zero diagnostics across full module |
| Enterprise boundary check | `go list -deps ./cmd/agentguard \| Select-String "enterprise"` | **PASS** | Zero `enterprise/` dependencies |
| Community `pipelock` build | `go build ./cmd/pipelock` | **PASS** | Upstream Community binary still builds cleanly |
| `AGENTGUARD` build | `go build ./cmd/agentguard` | **PASS** | Single binary with embedded React assets |

---

## 2. AGENTGUARD Package & Security Test Suite
Command: `go test -v -count=1 ./internal/agentguard/... ./cmd/agentguard/...`

| Package | Result | Duration | Verified Scope |
|---|---|---|---|
| `internal/agentguard/audit` | **PASS** | `2.885s` | SHA-256 hash chain, Ed25519 checkpoint signing & verification, middle-event tamper detection |
| `internal/agentguard/authorization` | **PASS** | `1.034s` | Cross-tenant deny, `AUDITOR` read-only enforcement, suspended agent deny, deny-by-default on unregistered resources, expired permissions ignored, hard-deny non-override invariant |
| `internal/agentguard/data_protection` | **PASS** | `3.972s` | Synthetic AWS/password secret detection & redaction, Indian PAN/Aadhaar/phone PII detection, session data-lineage provenance, prompt injection detection |
| `internal/agentguard/gateway` | **PASS** | `7.818s` | All **8 R5 scenarios** end-to-end with zero unauthorized side-effect assertions; self-approval rejection; unauthorized role rejection; 10-goroutine concurrent approval race (1 win, 9 conflicts); replay rejection; expired approval rejection; tampered canonical payload hash mismatch; duplicate JSON key rejection; missing production secrets/DB fail-closed; HTTP 401/403 CSRF/RBAC & `/readyz` 200→503 |
| `internal/agentguard/identity` | **PASS** | `9.283s` | Bcrypt password auth, demo access code validation, capability checks, signed session verification |
| `internal/agentguard/risk` | **PASS** | `7.511s` | Low/Medium/High/Critical 0–100 scoring and decision bands |
| `internal/agentguard/storage` | **PASS** | `5.031s` | 12-goroutine concurrent audit append hash-chain integrity; `ResetDemoData` preserving audit history |

---

## 3. Upstream Community Package Checks (Reused & Baseline)

| Package / Test | Command | Outcome | Notes |
|---|---|---|---|
| `internal/redact` | `go test -count=1 ./internal/redact/...` | **PASS** (`1.670s`) | Reused by `data_protection` |
| `internal/jcs` | `go test -count=1 ./internal/jcs/...` | **PASS** (`1.029s`) | Reused for canonical payload & audit digests |
| `internal/killswitch` | `go test -count=1 ./internal/killswitch/...` | **PASS** (`2.032s`) | Retained Community baseline |
| `internal/health` | `go test -count=1 ./internal/health/...` | **PASS** (`3.412s`) | Retained Community baseline |
| `internal/scanner` (DLP/Response) | `go test -count=1 ./internal/scanner -run "TestScanTextForDLP\|TestScanResponse"` | **PASS** (`113.376s`) | Reused by `data_protection` |
| `internal/signing` | `go test -count=1 ./internal/signing/...` | **FAIL (1 Windows test)** (`30.742s`) | `TestLoadPublicKey/inline_versioned_key_wins_over_same_named_file` failed due to Windows NTFS rejecting `\n` in a test file path (`signing_test.go:1271`). Upstream test left unmodified. |

---

## 4. Frontend Build & Typecheck (`web/`)
Commands executed in `web/`:
- `npm install`: **PASS** (123 packages, 0 vulnerabilities)
- `npm run lint` (`tsc --noEmit`): **PASS** (0 TypeScript errors)
- `npm run build` (`tsc -b && vite build`): **PASS** (`3.13s`, output embedded into `internal/agentguard/webassets/dist`)

---

## 5. Live Local Binary & Blueprint Validation

| Check | Outcome | Observed Result |
|---|---|---|
| Live `agentguard` HTTP smoke test (`PORT=18080`, SQLite) | **PASS** | `/healthz` `200 OK`, `/readyz` `200 OK` (`dialect=sqlite`), `/` `200 OK` (`text/html; charset=utf-8` serving React `<div id="root">`), demo login + Scenario 1 + `/api/v1/audit/verify` `chain_verified=true` |
| `render.yaml` YAML validation | **PASS** | `YAML valid: agentguard-r5 free ./deploy/render/Dockerfile` |

---

## 6. Checks Not Run in Local Environment (Blocked by External Dependencies)

| Check | Status | Reason |
|---|---|---|
| Local Docker image build & container run (`deploy/render/Dockerfile`) | **NOT RUN** | Docker CLI v29.2.0 is installed, but the Docker Desktop Linux engine daemon (`//./pipe/dockerDesktopLinuxEngine`) was not running on this machine. |
| Live PostgreSQL / Supabase integration test & Render cloud deploy | **NOT RUN** | Requires user's Supabase Free `DATABASE_URL` and Render account authorization. Schema migrations (`001_init.sql`) and `pgx` SimpleProtocol pooler configuration are implemented and ready. |
| Full upstream Pipelock multi-shard test suite (`make test-sharded`) | **NOT RUN** | 31 CI shards (~1 hr); targeted checks were run on all reused upstream Community packages instead. |
