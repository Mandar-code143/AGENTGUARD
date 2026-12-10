# AGENTGUARD REST API Documentation (`/api/v1`)

All endpoints (except `/healthz`, `/readyz`, `/api/v1/auth/login`, `/api/v1/auth/logout`) require either a valid `agentguard_session` cookie (with `X-CSRF-Token` header on `POST`/`PUT`/`PATCH`/`DELETE`) or an `Authorization: Bearer <token>` header.

## Health & Readiness
- `GET /healthz` — Liveness probe (`200 OK`).
- `GET /readyz` — Readiness probe checking PostgreSQL/SQLite connectivity (`Ping`), DLP engine, and audit subsystem (`200 OK` or `503 Service Unavailable`).

## Authentication
- `POST /api/v1/auth/login` — Body: `{"email","password"}` or (when `DEMO_MODE=true`) `{"email","access_code"}`. Sets HttpOnly cookie and returns `user`, `token`, `csrf_token`, `demo_mode`, `llm_configured`.
- `POST /api/v1/auth/logout` — Clears session cookie.
- `GET /api/v1/auth/me` — Returns authenticated user, organisation, CSRF token, and audit public key info.

## Dashboard & Directory
- `GET /api/v1/dashboard/summary` — Real counts (`active_agents`, `total_actions`, `allowed_actions`, `blocked_actions`, `pending_approvals`, `risk_distribution`, `recent_events`, `recent_alerts`).
- `GET /api/v1/users` — Organisation user directory.
- `GET /api/v1/resources` — Governed organisational resources and sensitivity classifications.

## Agent Management
- `GET /api/v1/agents` — List agents in the authenticated user's organisation.
- `POST /api/v1/agents` — Register new agent (`ORGANIZATION_ADMIN`, `SECURITY_ADMIN`).
- `GET /api/v1/agents/{id}` — Agent metadata, permissions, and recent activity.
- `PATCH /api/v1/agents/{id}` — Edit agent metadata/policies (`ORGANIZATION_ADMIN`, `SECURITY_ADMIN`).
- `POST /api/v1/agents/{id}/suspend` — Suspend agent & revoke pending approvals (`ORGANIZATION_ADMIN`, `SECURITY_ADMIN`).
- `POST /api/v1/agents/{id}/activate` — Reactivate suspended agent (`ORGANIZATION_ADMIN`, `SECURITY_ADMIN`).
- `POST /api/v1/agents/{id}/permissions` — Add scoped agent permission.
- `DELETE /api/v1/agents/{id}/permissions/{permId}` — Revoke agent permission.

## Policies
- `GET /api/v1/policies` — List versioned ABAC policies and agent permissions.
- `POST /api/v1/policies` — Create policy rule (`ORGANIZATION_ADMIN`, `SECURITY_ADMIN`).
- `GET /api/v1/policies/{id}` — Fetch single policy rule.
- `PUT /api/v1/policies/{id}` — Update policy rule (increments version and appends `policy_versions`).
- `POST /api/v1/policies/{id}/disable` — Disable policy rule.

## Action Gateway
- `POST /api/v1/actions/evaluate` — Evaluate identity, RBAC+ABAC, DLP, and risk without executing tool side effects.
- `POST /api/v1/actions/execute` — Full gateway evaluation; executes tool only on `ALLOW`.

## Human Approval Centre
- `GET /api/v1/approvals` — List all approvals (optional `?status=PENDING`).
- `GET /api/v1/approvals/pending` — List pending approvals (auto-expires stale records).
- `POST /api/v1/approvals/{id}/decision` — Body: `{"decision":"APPROVE"|"REJECT","note":"..."}`. Requires `APPROVER`, `SECURITY_ADMIN`, or `ORGANIZATION_ADMIN`; rejects self-approval (`403`) and replays/expired (`409`).

## Monitoring, Alerts & Audit
- `GET /api/v1/activity` — Filterable activity events (`?agent_id=&decision=&tool=&q=`).
- `GET /api/v1/security/alerts` — Security alert feed.
- `GET /api/v1/monitoring/summary` — Summary counters.
- `GET /api/v1/events/stream` — Server-Sent Events (`audit_event`, `security_alert`, `approval_update`).
- `GET /api/v1/audit/events` — Audit chain events + signed checkpoints.
- `POST /api/v1/audit/verify` — Verify SHA-256 chain links and Ed25519 checkpoint signatures.
- `GET /api/v1/audit/export` — Downloadable JSON audit bundle with verification report.

## Security Playground & Demo State
- `GET /api/v1/playground/scenarios` — List the 8 R5 scenarios.
- `POST /api/v1/playground/scenarios/{id}/run` — Execute a scenario through the gateway.
- `POST /api/v1/playground/prompt` — Run custom prompt via `DEMO_AGENT` or optional `OPTIONAL_LLM_AGENT`.
- `GET /api/v1/demo/state` — Read-only view of synthetic workspace files, outbox, and CRM 202.
- `POST /api/v1/demo/reset` — Reset synthetic tool records & agents while preserving audit history.
