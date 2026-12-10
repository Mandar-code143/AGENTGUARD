import type {
  Agent,
  AgentPermission,
  ApprovalRequest,
  AuditCheckpoint,
  AuditEvent,
  AuditVerificationReport,
  DashboardSummary,
  DemoState,
  GatewayEvaluation,
  MeResponse,
  PolicyRule,
  Resource,
  ScenarioDefinition,
  ScenarioResult,
  SecurityAlert,
} from './types';

let csrfToken = '';
let coldStartHook: ((waking: boolean) => void) | null = null;

export function setCsrfToken(token: string) {
  csrfToken = token;
}

export function setColdStartHook(fn: ((waking: boolean) => void) | null) {
  coldStartHook = fn;
}

async function request<T>(path: string, init: RequestInit = {}, retries = 2): Promise<T> {
  const headers: Record<string, string> = {
    ...(init.headers as Record<string, string> | undefined),
  };
  if (init.body && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  const method = (init.method || 'GET').toUpperCase();
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method) && csrfToken) {
    headers['X-CSRF-Token'] = csrfToken;
  }

  let slowTimer: number | undefined;
  if (coldStartHook) {
    slowTimer = window.setTimeout(() => coldStartHook?.(true), 1600);
  }

  try {
    const res = await fetch(path, {
      ...init,
      headers,
      credentials: 'include',
    });

    // Retry transient 502/503 during Render Free cold start.
    if ((res.status === 502 || res.status === 503) && retries > 0) {
      coldStartHook?.(true);
      await new Promise((r) => setTimeout(r, 2000));
      return request<T>(path, init, retries - 1);
    }

    if (!res.ok) {
      let msg = `HTTP ${res.status}`;
      try {
        const errBody = await res.json();
        if (errBody?.error) msg = errBody.error;
      } catch {
        // ignore JSON parse error
      }
      throw new Error(msg);
    }

    return (await res.json()) as T;
  } finally {
    if (slowTimer !== undefined) window.clearTimeout(slowTimer);
    coldStartHook?.(false);
  }
}

export const api = {
  authConfig: () =>
    request<{ demo_mode: boolean; demo_code_required: boolean; llm_configured: boolean }>('/api/v1/auth/config'),

  login: async (payload: { email: string; password?: string; access_code?: string }) => {
    const res = await request<{
      user: MeResponse['user'];
      token: string;
      csrf_token: string;
      demo_mode: boolean;
      llm_configured: boolean;
    }>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    if (res.csrf_token) setCsrfToken(res.csrf_token);
    return res;
  },

  logout: async () => {
    await request('/api/v1/auth/logout', { method: 'POST' });
    setCsrfToken('');
  },

  me: async () => {
    const res = await request<MeResponse>('/api/v1/auth/me');
    if (res.csrf_token) setCsrfToken(res.csrf_token);
    return res;
  },

  dashboardSummary: () =>
    request<{
      summary: DashboardSummary;
      recent_events: AuditEvent[];
      recent_alerts: SecurityAlert[];
    }>('/api/v1/dashboard/summary'),

  listUsers: () =>
    request<{ users: Array<{ id: string; email: string; display_name: string; role: string; active: boolean }> }>('/api/v1/users'),

  listResources: () => request<{ resources: Resource[] }>('/api/v1/resources'),

  listAgents: () => request<{ agents: Agent[] }>('/api/v1/agents'),

  getAgent: (id: string) =>
    request<{ agent: Agent; permissions: AgentPermission[]; activity: AuditEvent[] }>(`/api/v1/agents/${id}`),

  createAgent: (payload: { name: string; description: string; owner_user_id: string; assigned_policies: string[] }) =>
    request<{ agent: Agent }>('/api/v1/agents', { method: 'POST', body: JSON.stringify(payload) }),

  suspendAgent: (id: string) =>
    request<{ agent: Agent }>(`/api/v1/agents/${id}/suspend`, { method: 'POST' }),

  activateAgent: (id: string) =>
    request<{ agent: Agent }>(`/api/v1/agents/${id}/activate`, { method: 'POST' }),

  addPermission: (agentId: string, payload: { tool: string; operation: string; resource_key: string; effect: string; ttl_minutes?: number }) =>
    request<{ permission: AgentPermission }>(`/api/v1/agents/${agentId}/permissions`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  deletePermission: (agentId: string, permId: string) =>
    request<{ status: string }>(`/api/v1/agents/${agentId}/permissions/${permId}`, { method: 'DELETE' }),

  listPolicies: () =>
    request<{ policies: PolicyRule[]; agent_permissions: AgentPermission[] }>('/api/v1/policies'),

  createPolicy: (pol: Partial<PolicyRule>) =>
    request<{ policy: PolicyRule }>('/api/v1/policies', { method: 'POST', body: JSON.stringify(pol) }),

  updatePolicy: (id: string, pol: Partial<PolicyRule>) =>
    request<{ policy: PolicyRule }>(`/api/v1/policies/${id}`, { method: 'PUT', body: JSON.stringify(pol) }),

  disablePolicy: (id: string) =>
    request<{ policy: PolicyRule }>(`/api/v1/policies/${id}/disable`, { method: 'POST' }),

  listActivity: (params?: { agent_id?: string; decision?: string; tool?: string; q?: string }) => {
    const qs = new URLSearchParams();
    if (params?.agent_id) qs.set('agent_id', params.agent_id);
    if (params?.decision) qs.set('decision', params.decision);
    if (params?.tool) qs.set('tool', params.tool);
    if (params?.q) qs.set('q', params.q);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request<{ events: AuditEvent[] }>(`/api/v1/activity${suffix}`);
  },

  listApprovals: (status?: string) =>
    request<{ approvals: ApprovalRequest[] }>(status ? `/api/v1/approvals?status=${encodeURIComponent(status)}` : '/api/v1/approvals'),

  decideApproval: (id: string, decision: 'APPROVE' | 'REJECT', note: string) =>
    request<{ approval: ApprovalRequest; evaluation?: GatewayEvaluation }>(`/api/v1/approvals/${id}/decision`, {
      method: 'POST',
      body: JSON.stringify({ decision, note }),
    }),

  listAlerts: () => request<{ alerts: SecurityAlert[] }>('/api/v1/security/alerts'),

  listAuditEvents: () =>
    request<{
      events: AuditEvent[];
      checkpoints: AuditCheckpoint[];
      signer_mode: string;
      public_key_hex: string;
    }>('/api/v1/audit/events'),

  verifyAudit: () => request<AuditVerificationReport>('/api/v1/audit/verify', { method: 'POST' }),

  listScenarios: () =>
    request<{ scenarios: ScenarioDefinition[]; llm_configured: boolean }>('/api/v1/playground/scenarios'),

  runScenario: (id: string) =>
    request<ScenarioResult>(`/api/v1/playground/scenarios/${id}/run`, { method: 'POST' }),

  runPrompt: (payload: { agent_id: string; prompt: string; use_llm: boolean }) =>
    request<{ proposal: { provider_mode: string; simulated: boolean; reasoning: string; action: unknown }; evaluation: GatewayEvaluation }>(
      '/api/v1/playground/prompt',
      { method: 'POST', body: JSON.stringify(payload) }
    ),

  getDemoState: () => request<DemoState>('/api/v1/demo/state'),

  resetDemo: () => request<{ status: string }>('/api/v1/demo/reset', { method: 'POST' }),
};
