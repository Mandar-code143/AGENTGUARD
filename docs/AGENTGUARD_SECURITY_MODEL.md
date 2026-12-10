# AGENTGUARD Security Model

## 1. Security Objectives (R5)
1. **Least-Privilege Access (Default-Deny)**: No agent can invoke any tool operation unless an active policy or non-expired agent permission explicitly permits it for the exact tenant, tool, operation, and resource.
2. **Non-Overridable Hard Denies**: Explicit `DENY` rules, suspended agent state, cross-tenant mismatches, and secret/exfiltration blocks cannot be overridden by a low contextual risk score.
3. **Zero Direct Tool Credentials**: AI agents interact only with the Action Gateway; synthetic database, file, CRM, and outbox adapters are unreachable outside the gateway.
4. **Data Protection & Provenance**: Outbound payloads and tool outputs are scanned via Pipelock Community DLP + AGENTGUARD PII detectors. Raw secrets are redacted (`<pl:CLASS:N>`) before audit persistence or UI display. Session provenance tracks confidential reads (e.g. `customer:1042`) and blocks downstream external email transfers carrying that data.
5. **Cryptographically Bound Human Approvals**:
   - Proposals needing approval generate a `PENDING` record bound to `SHA256(RFC8785(tool, operation, resource, arguments))` and a 15-minute expiry.
   - **Separation of Duties**: The initiating user cannot approve their own sensitive operation (`ErrSelfApprovalForbidden`), and only `APPROVER`, `SECURITY_ADMIN`, or `ORGANIZATION_ADMIN` roles can decide approvals.
   - **Single-Use & Race-Safe**: `ClaimApprovalForExecution` atomically transitions `APPROVED -> EXECUTING` inside a DB transaction checking both `payload_hash` and `expires_at > now`, preventing double-execution or replay.
   - **Pre-Execution Revalidation**: Immediately before executing an approved action, the gateway re-checks agent `ACTIVE` status, RBAC+ABAC permissions, and payload hash integrity.
6. **Tamper-Evident Audit Chain**:
   - Events are chained sequentially via `H(i) = SHA256(H(i-1) + "|" + canonical_event(i))` serialized under mutex + PostgreSQL transaction advisory lock.
   - Checkpoints are signed with Ed25519 (`AUDIT_SIGNING_KEY`). Production refuses to start without `AUDIT_SIGNING_KEY` and `APP_SESSION_SECRET`.

## 2. RBAC Role Permissions Matrix

| Role | View Dashboard & Audit | Run Playground / Propose Actions | Approve / Reject | Manage Agents & Policies | Reset Demo |
|---|---|---|---|---|---|
| `ORGANIZATION_ADMIN` | Yes | Yes | Yes (non-self) | Yes | Yes |
| `SECURITY_ADMIN` | Yes | Yes | Yes (non-self) | Yes | Yes |
| `APPROVER` | Yes | Yes | Yes (non-self) | No | No |
| `AGENT_OPERATOR` | Yes | Yes | No | No | No |
| `AUDITOR` | Yes (read-only) | No | No | No | No |

## 3. Contextual Risk Engine Weights & Ranges
Default configurable weights:
- Sensitive operation (`delete`, `send`, `export`, `update`) or `CONFIDENTIAL`/`RESTRICTED` resource: `+25`
- Sensitive data (DLP secret, PII, confidential field) in payload: `+25`
- External destination (external email / untrusted boundary): `+20`
- Suspicious action sequence (confidential provenance carried to outbound action or prompt injection): `+20`
- Unusual activity frequency (>= 12 actions / minute): `+10`

Decision ranges:
- `0–29`: `ALLOW` (when RBAC+ABAC permits)
- `30–59`: `REQUIRE_APPROVAL`
- `60–100`: `DENY`

## 4. Web & API Hardening
- `HttpOnly`, `SameSite=Lax`, `Secure` (HTTPS) HMAC-signed session cookies + `X-CSRF-Token` validation on cookie-authenticated mutations.
- Strict JSON decoding (`io.LimitReader` 256 KiB cap, `DisallowUnknownFields`, trailing-token rejection, JCS duplicate-key rejection).
- Security headers (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`).
- Explicit CORS allowlist (`ALLOWED_ORIGINS`) and per-IP token-bucket rate limiting.
- Fail-closed production checks: refuses startup if `DATABASE_URL` (with TLS), `APP_SESSION_SECRET`, or `AUDIT_SIGNING_KEY` is missing when `ENVIRONMENT=production`.

## 5. Honest Technical Limitations
1. **Application-Scope Containment**: A cloud web demonstration enforces access control over APIs and tools mediated by the AGENTGUARD gateway; unlike Pipelock's Linux `contain` / `sandbox` modes, it does not enforce host-kernel network namespaces or syscall confinement.
2. **Heuristic Prompt Injection**: Wording/regex-based injection scanning flags untrusted document instructions, but cannot mathematically eliminate all prompt injection phrasing; security relies on hard RBAC+ABAC boundaries so an injected model still cannot elevate permissions or exfiltrate restricted data.
3. **Database Hash Chains**: Application-level SHA-256 hash chains and Ed25519 checkpoints detect post-write tampering in storage, but cannot prove an event was never omitted before reaching the database or protect against an attacker who compromises the host holding `AUDIT_SIGNING_KEY`.
