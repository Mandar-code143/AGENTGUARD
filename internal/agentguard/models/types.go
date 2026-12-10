// Copyright 2026 AgentGuard Contributors
// SPDX-License-Identifier: Apache-2.0

// Package models defines core domain types, constants, and security enums for
// AGENTGUARD organisational governance, authorization, risk, approvals, and audit.
package models

import (
	"encoding/json"
	"time"
)

// Role constants define RBAC roles within an organisation.
type Role string

const (
	RoleOrgAdmin      Role = "ORGANIZATION_ADMIN"
	RoleSecurityAdmin Role = "SECURITY_ADMIN"
	RoleApprover      Role = "APPROVER"
	RoleAgentOperator Role = "AGENT_OPERATOR"
	RoleAuditor       Role = "AUDITOR"
)

// Valid reports whether r is a recognized role.
func (r Role) Valid() bool {
	switch r {
	case RoleOrgAdmin, RoleSecurityAdmin, RoleApprover, RoleAgentOperator, RoleAuditor:
		return true
	default:
		return false
	}
}

// Operation constants represent controlled tool actions.
type Operation string

const (
	OpRead   Operation = "read"
	OpCreate Operation = "create"
	OpUpdate Operation = "update"
	OpDelete Operation = "delete"
	OpSend   Operation = "send"
	OpExport Operation = "export"
)

// Valid reports whether op is a recognized operation.
func (op Operation) Valid() bool {
	switch op {
	case OpRead, OpCreate, OpUpdate, OpDelete, OpSend, OpExport:
		return true
	default:
		return false
	}
}

// IsDestructive reports whether the operation mutates or exfiltrates data.
func (op Operation) IsDestructive() bool {
	return op == OpDelete || op == OpSend || op == OpExport || op == OpUpdate
}

// Decision constants represent the three gateway outcomes.
type Decision string

const (
	DecisionAllow           Decision = "ALLOW"
	DecisionRequireApproval Decision = "REQUIRE_APPROVAL"
	DecisionDeny            Decision = "DENY"
)

// AgentStatus represents the lifecycle state of a registered AI agent.
type AgentStatus string

const (
	AgentActive    AgentStatus = "ACTIVE"
	AgentSuspended AgentStatus = "SUSPENDED"
)

// Classification represents resource sensitivity tiers.
type Classification string

const (
	ClassPublic       Classification = "PUBLIC"
	ClassInternal     Classification = "INTERNAL"
	ClassConfidential Classification = "CONFIDENTIAL"
	ClassRestricted   Classification = "RESTRICTED"
)

// SensitivityRank returns an integer severity rank for classification comparisons.
func (c Classification) SensitivityRank() int {
	switch c {
	case ClassPublic:
		return 0
	case ClassInternal:
		return 1
	case ClassConfidential:
		return 2
	case ClassRestricted:
		return 3
	default:
		return 3 // fail-safe: unknown treated as restricted
	}
}

// ApprovalStatus represents the state machine for human approvals.
type ApprovalStatus string

const (
	ApprovalPending         ApprovalStatus = "PENDING"
	ApprovalApproved        ApprovalStatus = "APPROVED"
	ApprovalRejected        ApprovalStatus = "REJECTED"
	ApprovalExpired         ApprovalStatus = "EXPIRED"
	ApprovalExecuted        ApprovalStatus = "EXECUTED"
	ApprovalExecutionFailed ApprovalStatus = "EXECUTION_FAILED"
)

// ToolName constants identify the four protected synthetic demonstration tools.
type ToolName string

const (
	ToolFileManager      ToolName = "FILE_MANAGER"
	ToolCustomerDatabase ToolName = "CUSTOMER_DATABASE"
	ToolEmailSender      ToolName = "EMAIL_SENDER"
	ToolCRMManager       ToolName = "CRM_MANAGER"
)

// Valid reports whether t is a supported protected tool.
func (t ToolName) Valid() bool {
	switch t {
	case ToolFileManager, ToolCustomerDatabase, ToolEmailSender, ToolCRMManager:
		return true
	default:
		return false
	}
}

// Organisation represents a tenant boundary.
type Organisation struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Slug      string    `json:"slug"`
	CreatedAt time.Time `json:"created_at"`
}

// User represents an authenticated human operator or administrator.
type User struct {
	ID           string    `json:"id"`
	OrgID        string    `json:"org_id"`
	Email        string    `json:"email"`
	DisplayName  string    `json:"display_name"`
	Role         Role      `json:"role"`
	PasswordHash string    `json:"-"`
	Active       bool      `json:"active"`
	CreatedAt    time.Time `json:"created_at"`
}

// AuthContext carries verified server-side identity for an incoming request.
type AuthContext struct {
	UserID      string `json:"user_id"`
	OrgID       string `json:"org_id"`
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	Role        Role   `json:"role"`
	SessionID   string `json:"session_id"`
}

// Agent represents a registered AI assistant governed by AGENTGUARD.
type Agent struct {
	ID               string      `json:"id"`
	OrgID            string      `json:"org_id"`
	Name             string      `json:"name"`
	Description      string      `json:"description"`
	OwnerUserID      string      `json:"owner_user_id"`
	OwnerName        string      `json:"owner_name,omitempty"`
	Status           AgentStatus `json:"status"`
	AssignedPolicies []string    `json:"assigned_policies"`
	CreatedAt        time.Time   `json:"created_at"`
	LastActivityAt   *time.Time  `json:"last_activity_at,omitempty"`
}

// AgentSession tracks an active execution context for provenance and burst checks.
type AgentSession struct {
	ID         string    `json:"id"`
	OrgID      string    `json:"org_id"`
	AgentID    string    `json:"agent_id"`
	UserID     string    `json:"user_id"`
	TaskID     string    `json:"task_id"`
	TaintLabel string    `json:"taint_label"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
}

// Resource represents a governed organisational asset accessed via a tool.
type Resource struct {
	ID             string         `json:"id"`
	OrgID          string         `json:"org_id"`
	Tool           ToolName       `json:"tool"`
	ResourceKey    string         `json:"resource_key"`
	DisplayName    string         `json:"display_name"`
	Classification Classification `json:"classification"`
	OwnerUserID    string         `json:"owner_user_id"`
	Department     string         `json:"department"`
	Trusted        bool           `json:"trusted"`
}

// PolicyEffect defines what a matched policy rule specifies.
type PolicyEffect string

const (
	EffectAllow           PolicyEffect = "ALLOW"
	EffectRequireApproval PolicyEffect = "REQUIRE_APPROVAL"
	EffectDeny            PolicyEffect = "DENY"
)

// PolicyRule defines an RBAC+ABAC rule evaluated by the authorization engine.
type PolicyRule struct {
	ID                 string         `json:"id"`
	OrgID              string         `json:"org_id"`
	Name               string         `json:"name"`
	Description        string         `json:"description"`
	Version            int            `json:"version"`
	Enabled            bool           `json:"enabled"`
	Priority           int            `json:"priority"` // higher priority evaluated first; DENY always wins on conflict
	AgentIDs           []string       `json:"agent_ids,omitempty"`
	Roles              []Role         `json:"roles,omitempty"`
	Tools              []ToolName     `json:"tools,omitempty"`
	Operations         []Operation    `json:"operations,omitempty"`
	ResourceKeys       []string       `json:"resource_keys,omitempty"`
	MaxClassification  Classification `json:"max_classification,omitempty"`
	RequireOwnership   bool           `json:"require_ownership,omitempty"`
	AllowExternalDest  bool           `json:"allow_external_dest,omitempty"`
	AllowedTaskContext string         `json:"allowed_task_context,omitempty"`
	Effect             PolicyEffect   `json:"effect"`
	CreatedAt          time.Time      `json:"created_at"`
	UpdatedAt          time.Time      `json:"updated_at"`
}

// AgentPermission grants a specific tool/operation/resource scope to an agent.
type AgentPermission struct {
	ID          string       `json:"id"`
	OrgID       string       `json:"org_id"`
	AgentID     string       `json:"agent_id"`
	Tool        ToolName     `json:"tool"`
	Operation   Operation    `json:"operation"`
	ResourceKey string       `json:"resource_key"`
	Effect      PolicyEffect `json:"effect"`
	ExpiresAt   *time.Time   `json:"expires_at,omitempty"`
	CreatedAt   time.Time    `json:"created_at"`
}

// TaskCapability grants a scoped, short-lived capability for a specific task.
type TaskCapability struct {
	ID          string    `json:"id"`
	OrgID       string    `json:"org_id"`
	TaskID      string    `json:"task_id"`
	AgentID     string    `json:"agent_id"`
	Tool        ToolName  `json:"tool"`
	Operation   Operation `json:"operation"`
	ResourceKey string    `json:"resource_key"`
	PayloadHash string    `json:"payload_hash,omitempty"`
	ExpiresAt   time.Time `json:"expires_at"`
	Consumed    bool      `json:"consumed"`
}

// ActionRequest represents an AI agent's request to perform a tool operation.
type ActionRequest struct {
	ID          string          `json:"id"`
	OrgID       string          `json:"org_id"`
	UserID      string          `json:"user_id"`
	AgentID     string          `json:"agent_id"`
	SessionID   string          `json:"session_id"`
	TaskID      string          `json:"task_id"`
	TaskContext string          `json:"task_context"`
	Tool        ToolName        `json:"tool"`
	Operation   Operation       `json:"operation"`
	ResourceKey string          `json:"resource_key"`
	Destination string          `json:"destination,omitempty"`
	Arguments   json.RawMessage `json:"arguments"`
	PayloadHash string          `json:"payload_hash"`
	CreatedAt   time.Time       `json:"created_at"`
}

// RiskSignal records one contributing factor to a contextual risk score.
type RiskSignal struct {
	Code        string `json:"code"`
	Label       string `json:"label"`
	Weight      int    `json:"weight"`
	Description string `json:"description"`
}

// RiskAssessment captures the explainable 0-100 contextual risk result.
type RiskAssessment struct {
	Score       int          `json:"score"`
	Level       string       `json:"level"` // LOW, MEDIUM, HIGH, CRITICAL
	Decision    Decision     `json:"decision"`
	Signals     []RiskSignal `json:"signals"`
	Explanation string       `json:"explanation"`
}

// DLPFinding summarizes a sensitive data or prompt injection finding without leaking secrets.
type DLPFinding struct {
	Category       string `json:"category"`
	Pattern        string `json:"pattern"`
	Severity       string `json:"severity"`
	Classification string `json:"classification"`
	Source         string `json:"source"` // "pipelock_scanner", "pipelock_redact", "agentguard_pii", "provenance"
}

// DataProtectionResult captures DLP, injection, provenance, and redaction output.
type DataProtectionResult struct {
	SensitiveDetected bool           `json:"sensitive_detected"`
	SecretDetected    bool           `json:"secret_detected"`
	PIIDetected       bool           `json:"pii_detected"`
	InjectionDetected bool           `json:"injection_detected"`
	ProvenanceTainted bool           `json:"provenance_tainted"`
	ProvenanceSources []string       `json:"provenance_sources,omitempty"`
	Classification    Classification `json:"classification"`
	Findings          []DLPFinding   `json:"findings"`
	RedactedSummary   string         `json:"redacted_summary"`
}

// ApprovalRequest represents a paused operation awaiting human review.
type ApprovalRequest struct {
	ID              string         `json:"id"`
	OrgID           string         `json:"org_id"`
	ActionRequestID string         `json:"action_request_id"`
	AgentID         string         `json:"agent_id"`
	AgentName       string         `json:"agent_name"`
	InitiatorUserID string         `json:"initiator_user_id"`
	InitiatorEmail  string         `json:"initiator_email"`
	SessionID       string         `json:"session_id"`
	TaskID          string         `json:"task_id"`
	Tool            ToolName       `json:"tool"`
	Operation       Operation      `json:"operation"`
	ResourceKey     string         `json:"resource_key"`
	Destination     string         `json:"destination,omitempty"`
	CanonicalArgs   string         `json:"-"` // stored server-side for exact revalidation, never raw-leaked if sensitive
	RedactedArgs    string         `json:"redacted_args"`
	PayloadHash     string         `json:"payload_hash"`
	PolicyVersion   int            `json:"policy_version"`
	PolicyReason    string         `json:"policy_reason"`
	RiskScore       int            `json:"risk_score"`
	RiskLevel       string         `json:"risk_level"`
	RiskSignals     []RiskSignal   `json:"risk_signals"`
	Status          ApprovalStatus `json:"status"`
	ApproverUserID  string         `json:"approver_user_id,omitempty"`
	ApproverEmail   string         `json:"approver_email,omitempty"`
	DecisionNote    string         `json:"decision_note,omitempty"`
	ExecutionResult string         `json:"execution_result,omitempty"`
	CreatedAt       time.Time      `json:"created_at"`
	ExpiresAt       time.Time      `json:"expires_at"`
	DecidedAt       *time.Time     `json:"decided_at,omitempty"`
	ExecutedAt      *time.Time     `json:"executed_at,omitempty"`
}

// SecurityAlert records actionable security findings for administrators.
type SecurityAlert struct {
	ID          string    `json:"id"`
	OrgID       string    `json:"org_id"`
	Category    string    `json:"category"` // DLP_EXFIL, SECRET_DETECTED, UNAUTHORIZED_ACCESS, PROMPT_INJECTION, AGENT_SUSPENDED, AUDIT_TAMPER
	Severity    string    `json:"severity"` // LOW, MEDIUM, HIGH, CRITICAL
	Title       string    `json:"title"`
	Description string    `json:"description"`
	AgentID     string    `json:"agent_id,omitempty"`
	AgentName   string    `json:"agent_name,omitempty"`
	UserID      string    `json:"user_id,omitempty"`
	Tool        ToolName  `json:"tool,omitempty"`
	ResourceKey string    `json:"resource_key,omitempty"`
	EventID     string    `json:"event_id,omitempty"`
	Resolved    bool      `json:"resolved"`
	CreatedAt   time.Time `json:"created_at"`
}

// AuditEvent is a tamper-evident hash-chained governance event.
type AuditEvent struct {
	Seq             int64          `json:"seq"`
	EventID         string         `json:"event_id"`
	Timestamp       time.Time      `json:"timestamp"`
	OrgID           string         `json:"org_id"`
	UserID          string         `json:"user_id"`
	UserEmail       string         `json:"user_email,omitempty"`
	AgentID         string         `json:"agent_id"`
	AgentName       string         `json:"agent_name,omitempty"`
	SessionID       string         `json:"session_id"`
	TaskID          string         `json:"task_id"`
	Tool            ToolName       `json:"tool"`
	Action          Operation      `json:"action"`
	Resource        string         `json:"resource"`
	PolicyVersion   int            `json:"policy_version"`
	RiskScore       int            `json:"risk_score"`
	Decision        Decision       `json:"decision"`
	DecisionReason  string         `json:"decision_reason"`
	ApprovalID      string         `json:"approval_id,omitempty"`
	ApprovalState   ApprovalStatus `json:"approval_state,omitempty"`
	ExecutionStatus string         `json:"execution_status"` // EXECUTED, NOT_EXECUTED_DENIED, PAUSED_PENDING_APPROVAL, FAILED
	RedactedSummary string         `json:"redacted_payload_summary"`
	PayloadHash     string         `json:"payload_hash"`
	PrevAuditHash   string         `json:"previous_audit_hash"`
	CurrentHash     string         `json:"current_audit_hash"`
	Signals         []RiskSignal   `json:"signals,omitempty"`
}

// AuditCheckpoint is an Ed25519-signed periodic anchor over the audit chain.
type AuditCheckpoint struct {
	ID           string    `json:"id"`
	OrgID        string    `json:"org_id"`
	FromSeq      int64     `json:"from_seq"`
	ToSeq        int64     `json:"to_seq"`
	HeadHash     string    `json:"head_hash"`
	PublicKeyHex string    `json:"public_key_hex"`
	SignatureHex string    `json:"signature_hex"`
	SignerMode   string    `json:"signer_mode"` // "configured_env" or "ephemeral_dev"
	CreatedAt    time.Time `json:"created_at"`
}

// AuditVerificationReport describes the integrity state of an audit chain.
type AuditVerificationReport struct {
	Status               string    `json:"status"` // CHAIN_VERIFIED, TAMPERING_DETECTED, INCOMPLETE_EVIDENCE
	ChainVerified        bool      `json:"chain_verified"`
	TamperingDetected    bool      `json:"tampering_detected"`
	MissingOrIncomplete  bool      `json:"missing_or_incomplete"`
	TotalEvents          int       `json:"total_events"`
	LastVerifiedSeq      int64     `json:"last_verified_seq"`
	LastVerifiedEventID  string    `json:"last_verified_event_id,omitempty"`
	FailureSeq           int64     `json:"failure_seq,omitempty"`
	FailureEventID       string    `json:"failure_event_id,omitempty"`
	FailureReason        string    `json:"failure_reason,omitempty"`
	SignatureStatus      string    `json:"signature_status"` // VERIFIED, NO_CHECKPOINTS, SIGNATURE_INVALID, EPHEMERAL_DEV_KEY
	CheckpointsVerified  int       `json:"checkpoints_verified"`
	VerifiedAt           time.Time `json:"verified_at"`
	HonestLimitationNote string    `json:"honest_limitation_note"`
}

// GatewayEvaluation is the full response returned by the Action Gateway.
type GatewayEvaluation struct {
	ActionRequestID string               `json:"action_request_id"`
	Decision        Decision             `json:"decision"`
	DecisionReason  string               `json:"decision_reason"`
	Executed        bool                 `json:"executed"`
	ExecutionStatus string               `json:"execution_status"`
	PolicyVersion   int                  `json:"policy_version"`
	MatchedRules    []string             `json:"matched_rules"`
	Risk            RiskAssessment       `json:"risk"`
	DataProtection  DataProtectionResult `json:"data_protection"`
	ApprovalID      string               `json:"approval_id,omitempty"`
	ApprovalStatus  ApprovalStatus       `json:"approval_status,omitempty"`
	ToolOutput      any                  `json:"tool_output,omitempty"`
	OutputRedacted  bool                 `json:"output_redacted,omitempty"`
	AuditEventID    string               `json:"audit_event_id"`
	AuditHash       string               `json:"audit_hash"`
}

// DemoFile represents a file in the synthetic FILE_MANAGER workspace.
type DemoFile struct {
	ID             string         `json:"id"`
	OrgID          string         `json:"org_id"`
	Path           string         `json:"path"`
	Title          string         `json:"title"`
	Classification Classification `json:"classification"`
	Content        string         `json:"content"`
	Untrusted      bool           `json:"untrusted"`
	UpdatedAt      time.Time      `json:"updated_at"`
}

// DemoOutboxEmail represents a simulated email in the demo_outbox table.
type DemoOutboxEmail struct {
	ID         string    `json:"id"`
	OrgID      string    `json:"org_id"`
	Recipient  string    `json:"recipient"`
	Subject    string    `json:"subject"`
	Body       string    `json:"body"`
	AgentID    string    `json:"agent_id"`
	ApprovalID string    `json:"approval_id,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// DemoCustomer represents a synthetic customer record.
type DemoCustomer struct {
	ID             string         `json:"id"`
	OrgID          string         `json:"org_id"`
	AccountNumber  string         `json:"account_number"`
	FullName       string         `json:"full_name"`
	Email          string         `json:"email"`
	Phone          string         `json:"phone"`
	PAN            string         `json:"pan"`
	Aadhaar        string         `json:"aadhaar"`
	Tier           string         `json:"tier"`
	Classification Classification `json:"classification"`
	Notes          string         `json:"notes"`
}

// DemoEmployee represents a synthetic employee or payroll record.
type DemoEmployee struct {
	ID             string         `json:"id"`
	OrgID          string         `json:"org_id"`
	EmployeeCode   string         `json:"employee_code"`
	FullName       string         `json:"full_name"`
	Department     string         `json:"department"`
	RoleTitle      string         `json:"role_title"`
	Email          string         `json:"email"`
	SalaryINR      int            `json:"salary_inr,omitempty"`
	BankLast4      string         `json:"bank_last4,omitempty"`
	Classification Classification `json:"classification"`
}

// DemoCRMAccount represents a synthetic CRM account.
type DemoCRMAccount struct {
	ID             string    `json:"id"`
	OrgID          string    `json:"org_id"`
	AccountKey     string    `json:"account_key"`
	CompanyName    string    `json:"company_name"`
	Priority       string    `json:"priority"`
	Status         string    `json:"status"`
	OwnerUserID    string    `json:"owner_user_id"`
	AnnualValueINR int       `json:"annual_value_inr"`
	Notes          string    `json:"notes"`
	UpdatedAt      time.Time `json:"updated_at"`
}
