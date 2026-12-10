# Upstream Architecture Audit: Pipelock Community Foundation for AGENTGUARD

> **Audit Scope:** This document records the repository inventory, runtime architecture, security primitives, Enterprise licensing boundaries, and integration plan observed in the upstream Pipelock source tree (`github.com/luckyPipewrench/pipelock`) prior to implementing AGENTGUARD for TECHNEX-26 Problem Statement R5.

---

## 1. Repository & Licensing Inventory

| Item | Observed Value |
|---|---|
| Upstream Module | `github.com/luckyPipewrench/pipelock` (`go.mod`, `go 1.26.0`) |
| Core License | Apache License 2.0 (`LICENSE`, `NOTICE`) |
| Enterprise License | Elastic License 2.0 (`enterprise/LICENSE`), covering `enterprise/` and `//go:build enterprise` files |
| Upstream Entry Points | `cmd/pipelock`, `cmd/pipelock-verifier`, `cmd/pipelock-verifier-wasm`, `cmd/pipelock-replay-capture`, `cmd/pipelock-playground-*`, `cmd/license-service` |
| Existing Frontend | **None** in Community. `enterprise/dashboard/` contains Go `html/template` server-rendered pages (ELv2 — **must not be copied or compiled**). |
| Upstream `Dockerfile` | Builds with `go build -tags enterprise ./cmd/pipelock` (**unsuitable for Community-only AGENTGUARD deployment**). |
| Key Dependencies (`go.mod`) | `spf13/cobra`, `rs/zerolog`, `prometheus/client_golang`, `golang.org/x/crypto`, `golang.org/x/time`, `modernc.org/sqlite`, `santhosh-tekuri/jsonschema/v6`, `gobwas/ws`, `go-jose/v4`. (No PostgreSQL driver present yet.) |

---

## 2. Actual Runtime Architecture & Execution Flow

### 2.1 CLI Startup & Server Lifecycle
1. `cmd/pipelock/main.go` handles sandbox/guard re-exec modes (`guardruntime.IsExecMode()`, `sandbox.IsInitMode()`, `sandbox.IsStandaloneInitMode()`) and then invokes `cli.Execute()` in `internal/cli/root.go`.
2. `internal/cli/root.go` wires Cobra subcommands (`run`, `mcp`, `audit`, `evidence`, `verify-receipt`, `anchor`, `contain`, `sandbox`, `scan`, etc.). In Enterprise builds, `cmd/pipelock/enterprise.go` (`//go:build enterprise`) registers extra commands via `cli.RegisterCommand` and hooks `edition.NewEditionFunc`, `config.ValidateAgentsFunc`, `config.EnforceLicenseGateFunc`, and `config.MergeAgentProfileFunc`.
3. `internal/cli/runtime/run.go` (`RunCmd`) parses flags into `ServerOpts` and constructs `Server` (`internal/cli/runtime/server.go`, `NewServer`), which loads `config.Config`, constructs the `scanner.Scanner`, `audit.Logger`, `metrics.Metrics`, `killswitch.Controller`, `proxy.Proxy`, `recorder.Recorder`, `receipt.Emitter`, and `envelope.Emitter`.
4. `internal/cli/runtime/server_lifecycle.go` binds HTTP listeners (fetch/forward proxy, optional MCP HTTP listener, optional reverse proxy) and starts file-watching hot reload (`fsnotify`/SIGHUP) and `filesentry`.

### 2.2 Proxy & MCP Mediation Entry Points
- **HTTP Proxy (`internal/proxy/proxy.go`, `forward.go`, `reverse.go`, `websocket.go`)**:
  - Fetch (`/fetch?url=...`), Forward (`CONNECT` and absolute-URI), Reverse proxy (`ReverseProxyHandler`), and WebSocket (`/ws?url=...`).
  - Checks `killswitch.Controller` (`internal/killswitch/killswitch.go`), resolves agent identity (`internal/edition` + `internal/proxy/agent.go`), runs `scanner.Scanner`, forwards through SSRF-safe dialer, inspects responses (`ScanResponse`), emits audit logs and signed receipts.
  - Admin session API (`internal/proxy/session_api.go`) exposes `/api/v1/sessions/...` gated by `kill_switch.api_token` using strict JSON decoding (`decodeJSONBody` with `io.LimitReader`, `jsonscan.RejectDuplicateFields`, `DisallowUnknownFields`).
- **MCP Proxy (`internal/mcp/proxy.go`, `proxy_http.go`, `pipeline_decision.go`, `taint.go`)**:
  - Mediates JSON-RPC tool calls over stdio, HTTP/SSE, and WebSocket.
  - Layers: header/input DLP (`ScanTextForDLP`), prompt injection (`ScanBufferedInjection`), tool policy (`internal/mcp/policy/policy.go`), tool poisoning/drift (`internal/mcp/tools`), chain detection (`internal/mcp/chains`), session taint (`internal/session/risk.go`, `task_permission.go`), redaction, and `EmitMCPDecision`.

### 2.3 Scanner, Redaction & DLP Pipeline
- **URL Scanner (`internal/scanner/scanner.go`)**: 16-stage pipeline (length/scheme, CRLF, path traversal, strict allowlist, blocklist, core SSRF literal IP, SigV4 carve-out, core DLP floor, configured DLP + checksums + env/file secrets, path/subdomain entropy, nested URLs, DNS/SSRF rebinding check, rate limit, data budget, context).
- **Text DLP (`internal/scanner/text_dlp.go`)**: `ScanTextForDLP`, `ScanRequestBodyTextForDLP`, `ScanTextForDLPInbound`. Applies zero-width stripping, NFKC normalization, and multi-encoding decoding (base64, hex, base32) across 74+ credential patterns plus checksum validators (`luhn`, `mod97`, `aba`, `wif`, `dea`, `npi`).
- **Response & Prompt Injection (`internal/scanner/response.go`, `prompt_injection.go`)**: `ScanResponse`, `ScanResponseBodyWithSuppress`, `ScanBufferedInjection`. Detects prompt injection wording, credential solicitation, system prompt disclosure, memory persistence directives, and high combining-mark steganography.
- **Redaction (`internal/redact/redact.go`, `matcher.go`)**: `NewDefaultMatcher()`, `NewRedactor()` with deterministic per-request typed placeholders (`<pl:CLASS:N>`) and JSON scalar walking (`walker.go`).

### 2.4 Audit, Evidence & Health Architecture
- **Structured Audit (`internal/audit/logger.go`, `events.go`, `redaction.go`)**: `zerolog`-based structured logging with `redactedContentFields` ensuring query strings, fragments, and matched secret values are never logged verbatim.
- **Flight Recorder & Signed Receipts (`internal/recorder/recorder.go`, `internal/receipt/chain.go`, `internal/signing/signing.go`)**: JSONL append-only hash-chained entries, Ed25519-signed receipts, `ReceiptHash` (SHA-256 over canonical JSON), `VerifyChainTrusted`, and checkpoint anchoring (`internal/anchor/anchor.go`).
- **Watchdog Health (`internal/health/watchdog.go`)**: Hybrid liveness monitor combining subsystem pointer checks, atomic heartbeats, and bounded synthetic scanner probes.

---

## 3. Package Dependency Map (Relevant Community Subsystems)

```text
cmd/pipelock
  └─ internal/cli ─▶ internal/cli/runtime
                       ├─ internal/config (schema, defaults, dlp_patterns)
                       ├─ internal/scanner (URL, Text DLP, Response/Injection)
                       │    └─ internal/redact, internal/normalize, internal/carddlp
                       ├─ internal/proxy (HTTP fetch/forward/reverse/WS, session_api)
                       │    ├─ internal/edition (noopEdition in Community)
                       │    ├─ internal/session (taint & task permissions)
                       │    ├─ internal/killswitch
                       │    ├─ internal/health
                       │    └─ internal/audit, internal/recorder, internal/receipt
                       └─ internal/mcp (JSON-RPC mediation, policy, chains, tools)
```

---

## 4. Enterprise Build Boundaries (Strictly Excluded)

| Area | License | Status in AGENTGUARD |
|---|---|---|
| `enterprise/dashboard/*` | ELv2 | **Excluded** — never imported or compiled. AGENTGUARD builds an original React/TypeScript SPA. |
| `enterprise/conductor/*`, `enterprise/fleet/*` | ELv2 | **Excluded** — single-instance Community binary only. |
| `enterprise/licenseservice/*` | ELv2 | **Excluded**. |
| `//go:build enterprise` files (`cmd/pipelock/enterprise.go`, etc.) | ELv2 | **Excluded** — all builds and Docker images omit `-tags enterprise`. |

---

## 5. Gap Analysis Against R5 Requirements

| R5 Requirement | Upstream Community Capability | Missing for AGENTGUARD |
|---|---|---|
| **Org Identity & RBAC** | `noopEdition` returns `"anonymous"` in Community; no user login or org roles. | Users, sessions/auth, 5 roles (`ORGANIZATION_ADMIN`, `SECURITY_ADMIN`, `APPROVER`, `AGENT_OPERATOR`, `AUDITOR`), tenant isolation, persistent Agent Registry with suspend/reactivate. |
| **Resource-Level RBAC + ABAC** | `mcp/policy` inspects tool args via regex; `session.PolicyMatrix` models taint risk. | Deterministic default-deny RBAC+ABAC policy engine over `(org, user, agent, tool, operation[read/create/update/delete/send/export], resource, classification, ownership, policy_version)`. |
| **Sensitive Data Protection & Lineage** | Strong secret/credential DLP (`scanner.ScanTextForDLP`), `redact.Matcher`, prompt injection scanning. | Indian PAN-like, Aadhaar-like, phone number, and confidential organizational field detection; data-lineage provenance tracking across tool calls (e.g., DB read -> outbound email block). |
| **Contextual Risk Engine** | Taint levels (`0..5`) and heuristic entropy scores. | Deterministic, configurable `0..100` risk scorer with explicit signal breakdown, explanation strings, `ALLOW` / `REQUIRE_APPROVAL` / `DENY` thresholds, and hard-deny non-override invariant. |
| **Human Approval Workflow** | `internal/hitl` supports terminal/session prompts; no persistent multi-user queue. | Persistent `approval_requests` workflow (`PENDING`, `APPROVED`, `REJECTED`, `EXPIRED`, `EXECUTED`, `EXECUTION_FAILED`), canonical payload SHA-256 binding, single-use transactional consumption, self-approval prevention, permission revalidation before execution. |
| **Governance Audit & Verification** | `internal/receipt` and `internal/recorder` hash-chain proxy/MCP JSONL files. | Database-backed, concurrency-safe hash chain (`H(i) = SHA256(H(i-1) + canonical_event(i))`) with periodic Ed25519-signed checkpoints, API verification endpoint, and tamper-detection reporting. |
| **Protected Demo Tools & Scenarios** | Network proxy & toy MCP/playground demos. | Single enforced Action Gateway mediating 4 synthetic tools (`FILE_MANAGER`, `CUSTOMER_DATABASE`, `EMAIL_SENDER`, `CRM_MANAGER`), `DEMO_AGENT` + optional LLM provider, and 8 end-to-end R5 security scenarios. |
| **Admin UI & Free Deployment** | CLI + read-only evidence HTML export. | Original React + TypeScript + Vite + Tailwind SPA embedded into a single Go binary, PostgreSQL (Supabase) + local SQLite dev mode, Community-only `deploy/render/Dockerfile`, and `render.yaml`. |

---

## 6. Recommended Integration Plan

1. **Extend the existing Go module (`github.com/luckyPipewrench/pipelock`)** with:
   - `cmd/agentguard/` — dedicated AGENTGUARD server + CLI entry point (Community-only, no `enterprise` tag).
   - `internal/agentguard/` — modular packages (`identity`, `agents`, `policies`, `authorization`, `risk`, `data_protection`, `approvals`, `audit`, `tools`, `demo`, `gateway`, `storage`, `api`).
2. **Directly reuse upstream Community packages**:
   - `internal/scanner` (`ScanTextForDLP`, `ScanRequestBodyTextForDLP`, `ScanResponse`, `PromptInjectionMode`) inside `internal/agentguard/data_protection`.
   - `internal/redact` (`NewDefaultMatcher`, `NewRedactor`) for placeholder-safe payload redaction.
   - `internal/signing` (`GenerateKeyPair`, Ed25519 signing/verification) and `internal/jcs` / canonical JSON hashing for audit checkpoints and canonical payload hashes.
   - `internal/config` action/severity constants (`ActionAllow`, `ActionBlock`, etc.).
3. **Strict Gateway Invariant**: All four synthetic tools are private to `internal/agentguard/tools` and are only invoked by `internal/agentguard/gateway` after identity verification, agent status check, RBAC+ABAC policy check, DLP + provenance scan, contextual risk scoring, and (when required) single-use approval verification.
4. **Build & Deployment Safety**:
   - Create `deploy/render/Dockerfile` using Node LTS + Go 1.27 Alpine without `-tags enterprise`, running as non-root, binding `0.0.0.0:$PORT`, exposing `/healthz` and `/readyz`.
   - Preserve upstream `LICENSE`, `NOTICE`, and add `THIRD_PARTY_NOTICES.md`.
