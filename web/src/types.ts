export type Role =
  | 'ORGANIZATION_ADMIN'
  | 'SECURITY_ADMIN'
  | 'APPROVER'
  | 'AGENT_OPERATOR'
  | 'AUDITOR';

export type Decision = 'ALLOW' | 'REQUIRE_APPROVAL' | 'DENY';
export type AgentStatus = 'ACTIVE' | 'SUSPENDED';
export type ApprovalStatus =
  | 'PENDING'
  | 'APPROVED'
  | 'REJECTED'
  | 'EXPIRED'
  | 'EXECUTED'
  | 'EXECUTION_FAILED';

export interface AuthUser {
  user_id: string;
  org_id: string;
  email: string;
  display_name: string;
  role: Role;
  session_id: string;
}

export interface Organisation {
  id: string;
  name: string;
  slug: string;
  created_at: string;
}

export interface MeResponse {
  user: AuthUser;
  organisation: Organisation;
  csrf_token: string;
  demo_mode: boolean;
  llm_configured: boolean;
  signer_mode: string;
  public_key_hex: string;
}

export interface Agent {
  id: string;
  org_id: string;
  name: string;
  description: string;
  owner_user_id: string;
  owner_name?: string;
  status: AgentStatus;
  assigned_policies: string[];
  created_at: string;
  last_activity_at?: string;
}

export interface Resource {
  id: string;
  org_id: string;
  tool: string;
  resource_key: string;
  display_name: string;
  classification: 'PUBLIC' | 'INTERNAL' | 'CONFIDENTIAL' | 'RESTRICTED';
  owner_user_id: string;
  department: string;
  trusted: boolean;
}

export interface PolicyRule {
  id: string;
  org_id: string;
  name: string;
  description: string;
  version: number;
  enabled: boolean;
  priority: number;
  agent_ids?: string[];
  roles?: Role[];
  tools?: string[];
  operations?: string[];
  resource_keys?: string[];
  max_classification?: string;
  require_ownership?: boolean;
  allow_external_dest?: boolean;
  effect: 'ALLOW' | 'REQUIRE_APPROVAL' | 'DENY';
  created_at: string;
  updated_at: string;
}

export interface AgentPermission {
  id: string;
  org_id: string;
  agent_id: string;
  tool: string;
  operation: string;
  resource_key: string;
  effect: 'ALLOW' | 'REQUIRE_APPROVAL' | 'DENY';
  expires_at?: string;
  created_at: string;
}

export interface RiskSignal {
  code: string;
  label: string;
  weight: number;
  description: string;
}

export interface RiskAssessment {
  score: number;
  level: string;
  decision: Decision;
  signals: RiskSignal[];
  explanation: string;
}

export interface DLPFinding {
  category: string;
  pattern: string;
  severity: string;
  classification: string;
  source: string;
}

export interface DataProtectionResult {
  sensitive_detected: boolean;
  secret_detected: boolean;
  pii_detected: boolean;
  injection_detected: boolean;
  provenance_tainted: boolean;
  provenance_sources?: string[];
  classification: string;
  findings?: DLPFinding[];
  redacted_summary: string;
}

export interface GatewayEvaluation {
  action_request_id: string;
  decision: Decision;
  decision_reason: string;
  executed: boolean;
  execution_status: string;
  policy_version: number;
  matched_rules?: string[];
  risk: RiskAssessment;
  data_protection: DataProtectionResult;
  approval_id?: string;
  approval_status?: ApprovalStatus;
  tool_output?: unknown;
  output_redacted?: boolean;
  audit_event_id: string;
  audit_hash: string;
}

export interface ApprovalRequest {
  id: string;
  org_id: string;
  action_request_id: string;
  agent_id: string;
  agent_name: string;
  initiator_user_id: string;
  initiator_email: string;
  session_id: string;
  task_id: string;
  tool: string;
  operation: string;
  resource_key: string;
  destination?: string;
  redacted_args: string;
  payload_hash: string;
  policy_version: number;
  policy_reason: string;
  risk_score: number;
  risk_level: string;
  risk_signals?: RiskSignal[];
  status: ApprovalStatus;
  approver_user_id?: string;
  approver_email?: string;
  decision_note?: string;
  execution_result?: string;
  created_at: string;
  expires_at: string;
  decided_at?: string;
  executed_at?: string;
}

export interface SecurityAlert {
  id: string;
  org_id: string;
  category: string;
  severity: string;
  title: string;
  description: string;
  agent_id?: string;
  agent_name?: string;
  user_id?: string;
  tool?: string;
  resource_key?: string;
  event_id?: string;
  resolved: boolean;
  created_at: string;
}

export interface AuditEvent {
  seq: number;
  event_id: string;
  timestamp: string;
  org_id: string;
  user_id: string;
  user_email?: string;
  agent_id: string;
  agent_name?: string;
  session_id: string;
  task_id: string;
  tool: string;
  action: string;
  resource: string;
  policy_version: number;
  risk_score: number;
  decision: Decision;
  decision_reason: string;
  approval_id?: string;
  approval_state?: ApprovalStatus;
  execution_status: string;
  redacted_payload_summary: string;
  payload_hash: string;
  previous_audit_hash: string;
  current_audit_hash: string;
  signals?: RiskSignal[];
}

export interface AuditCheckpoint {
  id: string;
  from_seq: number;
  to_seq: number;
  head_hash: string;
  public_key_hex: string;
  signature_hex: string;
  signer_mode: string;
  created_at: string;
}

export interface AuditVerificationReport {
  status: 'CHAIN_VERIFIED' | 'TAMPERING_DETECTED' | 'INCOMPLETE_EVIDENCE';
  chain_verified: boolean;
  tampering_detected: boolean;
  missing_or_incomplete: boolean;
  total_events: number;
  last_verified_seq: number;
  last_verified_event_id?: string;
  failure_seq?: number;
  failure_event_id?: string;
  failure_reason?: string;
  signature_status: string;
  checkpoints_verified: number;
  verified_at: string;
  honest_limitation_note: string;
}

export interface DashboardSummary {
  active_agents: number;
  suspended_agents: number;
  total_actions: number;
  allowed_actions: number;
  blocked_actions: number;
  pending_approvals: number;
  open_alerts: number;
  risk_distribution: Record<string, number>;
}

export interface ScenarioDefinition {
  id: string;
  title: string;
  prompt: string;
  category: string;
  expected_outcome: string;
  description: string;
}

export interface ScenarioStep {
  step_number: number;
  label: string;
  agent_action: string;
  evaluation?: GatewayEvaluation;
  detail?: unknown;
}

export interface ScenarioResult {
  scenario_id: string;
  title: string;
  provider_mode: string;
  simulated: boolean;
  prompt: string;
  expected_outcome: string;
  actual_outcome: string;
  passed: boolean;
  side_effect_proof: string;
  steps: ScenarioStep[];
  executed_at: string;
}

export interface DemoState {
  files: Array<{ id: string; path: string; title: string; classification: string; untrusted: boolean; content: string }>;
  outbox: Array<{ id: string; recipient: string; subject: string; body: string; agent_id: string; created_at: string }>;
  crm_202: { account_key: string; company_name: string; priority: string; status: string; annual_value_inr: number; notes: string; updated_at: string };
}
