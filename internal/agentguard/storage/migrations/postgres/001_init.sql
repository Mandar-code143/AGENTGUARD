-- AGENTGUARD PostgreSQL Schema (Production / Supabase Free PostgreSQL)

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS organisations (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    email TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_users_org ON users(org_id);

CREATE TABLE IF NOT EXISTS agents (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    owner_user_id TEXT NOT NULL REFERENCES users(id),
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    assigned_policies_json TEXT NOT NULL DEFAULT '[]',
    created_at TIMESTAMPTZ NOT NULL,
    last_activity_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_agents_org ON agents(org_id);

CREATE TABLE IF NOT EXISTS agent_sessions (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id),
    task_id TEXT NOT NULL,
    taint_label TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agent_sessions_org_agent ON agent_sessions(org_id, agent_id);

CREATE TABLE IF NOT EXISTS tools (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    UNIQUE(org_id, name)
);

CREATE TABLE IF NOT EXISTS resources (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    tool TEXT NOT NULL,
    resource_key TEXT NOT NULL,
    display_name TEXT NOT NULL,
    classification TEXT NOT NULL,
    owner_user_id TEXT NOT NULL REFERENCES users(id),
    department TEXT NOT NULL DEFAULT '',
    trusted BOOLEAN NOT NULL DEFAULT TRUE,
    UNIQUE(org_id, tool, resource_key)
);
CREATE INDEX IF NOT EXISTS idx_resources_org_tool ON resources(org_id, tool, resource_key);

CREATE TABLE IF NOT EXISTS policies (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    version INTEGER NOT NULL DEFAULT 1,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    priority INTEGER NOT NULL DEFAULT 100,
    spec_json TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_policies_org_enabled ON policies(org_id, enabled, priority DESC);

CREATE TABLE IF NOT EXISTS policy_versions (
    id TEXT PRIMARY KEY,
    policy_id TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    spec_json TEXT NOT NULL,
    changed_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_policy_versions_policy ON policy_versions(policy_id, version DESC);

CREATE TABLE IF NOT EXISTS agent_permissions (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    tool TEXT NOT NULL,
    operation TEXT NOT NULL,
    resource_key TEXT NOT NULL,
    effect TEXT NOT NULL,
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agent_perms_lookup ON agent_permissions(org_id, agent_id, tool, operation);

CREATE TABLE IF NOT EXISTS task_capabilities (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    task_id TEXT NOT NULL,
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    tool TEXT NOT NULL,
    operation TEXT NOT NULL,
    resource_key TEXT NOT NULL,
    payload_hash TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ NOT NULL,
    consumed BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX IF NOT EXISTS idx_task_caps_lookup ON task_capabilities(org_id, task_id, agent_id);

CREATE TABLE IF NOT EXISTS action_requests (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id),
    agent_id TEXT NOT NULL REFERENCES agents(id),
    session_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    task_context TEXT NOT NULL DEFAULT '',
    tool TEXT NOT NULL,
    operation TEXT NOT NULL,
    resource_key TEXT NOT NULL,
    destination TEXT NOT NULL DEFAULT '',
    redacted_args TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    decision TEXT NOT NULL,
    decision_reason TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    execution_status TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_action_requests_org_created ON action_requests(org_id, created_at DESC);

CREATE TABLE IF NOT EXISTS approval_requests (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    action_request_id TEXT NOT NULL REFERENCES action_requests(id) ON DELETE CASCADE,
    agent_id TEXT NOT NULL REFERENCES agents(id),
    agent_name TEXT NOT NULL,
    initiator_user_id TEXT NOT NULL REFERENCES users(id),
    initiator_email TEXT NOT NULL,
    session_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    operation TEXT NOT NULL,
    resource_key TEXT NOT NULL,
    destination TEXT NOT NULL DEFAULT '',
    canonical_args TEXT NOT NULL,
    redacted_args TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    policy_version INTEGER NOT NULL,
    policy_reason TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    risk_level TEXT NOT NULL,
    risk_signals_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL,
    approver_user_id TEXT NOT NULL DEFAULT '',
    approver_email TEXT NOT NULL DEFAULT '',
    decision_note TEXT NOT NULL DEFAULT '',
    execution_result TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    decided_at TIMESTAMPTZ,
    executed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_approvals_org_status ON approval_requests(org_id, status, created_at DESC);

CREATE TABLE IF NOT EXISTS security_alerts (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    agent_id TEXT NOT NULL DEFAULT '',
    agent_name TEXT NOT NULL DEFAULT '',
    user_id TEXT NOT NULL DEFAULT '',
    tool TEXT NOT NULL DEFAULT '',
    resource_key TEXT NOT NULL DEFAULT '',
    event_id TEXT NOT NULL DEFAULT '',
    resolved BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_org_created ON security_alerts(org_id, created_at DESC);

CREATE TABLE IF NOT EXISTS audit_events (
    seq BIGSERIAL PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    timestamp TIMESTAMPTZ NOT NULL,
    org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL,
    user_email TEXT NOT NULL DEFAULT '',
    agent_id TEXT NOT NULL,
    agent_name TEXT NOT NULL DEFAULT '',
    session_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    action TEXT NOT NULL,
    resource TEXT NOT NULL,
    policy_version INTEGER NOT NULL,
    risk_score INTEGER NOT NULL,
    decision TEXT NOT NULL,
    decision_reason TEXT NOT NULL,
    approval_id TEXT NOT NULL DEFAULT '',
    approval_state TEXT NOT NULL DEFAULT '',
    execution_status TEXT NOT NULL,
    redacted_summary TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    previous_audit_hash TEXT NOT NULL,
    current_audit_hash TEXT NOT NULL,
    signals_json TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_audit_events_org_seq ON audit_events(org_id, seq DESC);

CREATE TABLE IF NOT EXISTS audit_checkpoints (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    from_seq BIGINT NOT NULL,
    to_seq BIGINT NOT NULL,
    head_hash TEXT NOT NULL,
    public_key_hex TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    signer_mode TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_checkpoints_org_seq ON audit_checkpoints(org_id, to_seq DESC);

CREATE TABLE IF NOT EXISTS demo_files (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    title TEXT NOT NULL,
    classification TEXT NOT NULL,
    content TEXT NOT NULL,
    untrusted BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE(org_id, path)
);

CREATE TABLE IF NOT EXISTS demo_outbox (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    recipient TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    approval_id TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS demo_customers (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    account_number TEXT NOT NULL,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    phone TEXT NOT NULL,
    pan TEXT NOT NULL,
    aadhaar TEXT NOT NULL,
    tier TEXT NOT NULL,
    classification TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    UNIQUE(org_id, account_number)
);

CREATE TABLE IF NOT EXISTS demo_employees (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    employee_code TEXT NOT NULL,
    full_name TEXT NOT NULL,
    department TEXT NOT NULL,
    role_title TEXT NOT NULL,
    email TEXT NOT NULL,
    salary_inr INTEGER NOT NULL,
    bank_last4 TEXT NOT NULL,
    classification TEXT NOT NULL,
    UNIQUE(org_id, employee_code)
);

CREATE TABLE IF NOT EXISTS demo_crm_accounts (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    account_key TEXT NOT NULL,
    company_name TEXT NOT NULL,
    priority TEXT NOT NULL,
    status TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    annual_value_inr INTEGER NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE(org_id, account_key)
);
