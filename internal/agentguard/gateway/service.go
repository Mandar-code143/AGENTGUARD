// Copyright 2026 AgentGuard Contributors
// SPDX-License-Identifier: Apache-2.0

// Package gateway implements AGENTGUARD's mandatory Action Gateway. Every
// agent-to-tool action must pass through EvaluateAndExecute (or approved
// execution) before any protected tool adapter is invoked.
package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/luckyPipewrench/pipelock/internal/agentguard/audit"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/authorization"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/data_protection"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/identity"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/models"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/risk"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/storage"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/tools"
)

var (
	ErrSelfApprovalForbidden = errors.New("self-approval is forbidden: approver cannot be the initiating user")
	ErrApprovalConflict      = errors.New("approval is not pending/approved, already consumed, or expired")
	ErrPayloadTampered       = errors.New("approval payload hash mismatch: arguments changed after review")
)

// ActionInput is the structured request submitted by an agent (or playground) to the gateway.
type ActionInput struct {
	AgentID     string           `json:"agent_id"`
	SessionID   string           `json:"session_id"`
	TaskID      string           `json:"task_id"`
	TaskContext string           `json:"task_context"`
	Tool        models.ToolName  `json:"tool"`
	Operation   models.Operation `json:"operation"`
	ResourceKey string           `json:"resource_key"`
	Destination string           `json:"destination,omitempty"`
	Arguments   json.RawMessage  `json:"arguments"`
}

// StreamEvent represents a live event pushed to SSE dashboard subscribers.
type StreamEvent struct {
	Type      string    `json:"type"` // "audit_event", "security_alert", "approval_update"
	OrgID     string    `json:"org_id"`
	Payload   any       `json:"payload"`
	Timestamp time.Time `json:"timestamp"`
}

// Service orchestrates identity, RBAC+ABAC, DLP, risk scoring, human approvals,
// controlled tool execution, output inspection, and tamper-evident auditing.
type Service struct {
	store       *storage.Store
	dlp         *data_protection.Engine
	auditSvc    *audit.Service
	executor    *tools.Executor
	riskCfg     risk.Config
	approvalTTL time.Duration

	subMu       sync.RWMutex
	subscribers map[string]chan StreamEvent
}

// NewService constructs the Action Gateway.
func NewService(store *storage.Store, dlp *data_protection.Engine, auditSvc *audit.Service, riskCfg risk.Config) *Service {
	return &Service{
		store:       store,
		dlp:         dlp,
		auditSvc:    auditSvc,
		executor:    tools.NewExecutor(store),
		riskCfg:     riskCfg,
		approvalTTL: 15 * time.Minute,
		subscribers: make(map[string]chan StreamEvent),
	}
}

// Subscribe registers an SSE subscriber channel.
func (s *Service) Subscribe(id string) <-chan StreamEvent {
	ch := make(chan StreamEvent, 64)
	s.subMu.Lock()
	s.subscribers[id] = ch
	s.subMu.Unlock()
	return ch
}

// Unsubscribe removes an SSE subscriber channel.
func (s *Service) Unsubscribe(id string) {
	s.subMu.Lock()
	if ch, ok := s.subscribers[id]; ok {
		close(ch)
		delete(s.subscribers, id)
	}
	s.subMu.Unlock()
}

func (s *Service) publish(ev StreamEvent) {
	s.subMu.RLock()
	defer s.subMu.RUnlock()
	for _, ch := range s.subscribers {
		select {
		case ch <- ev:
		default:
		}
	}
}

// EvaluateOnly evaluates an action without executing the underlying tool.
func (s *Service) EvaluateOnly(ctx context.Context, user models.AuthContext, in ActionInput) (models.GatewayEvaluation, error) {
	return s.process(ctx, user, in, false)
}

// EvaluateAndExecute enforces all security checks and executes the tool only if ALLOW.
func (s *Service) EvaluateAndExecute(ctx context.Context, user models.AuthContext, in ActionInput) (models.GatewayEvaluation, error) {
	return s.process(ctx, user, in, true)
}

func (s *Service) process(ctx context.Context, user models.AuthContext, in ActionInput, allowExec bool) (models.GatewayEvaluation, error) {
	now := time.Now().UTC()
	if in.SessionID == "" {
		in.SessionID = user.SessionID
		if in.SessionID == "" {
			in.SessionID = "sess-" + uuid.NewString()
		}
	}
	if in.TaskID == "" {
		in.TaskID = "task-" + uuid.NewString()
	}

	// 1. Canonicalize & validate arguments strictly (rejects malformed JSON / duplicate keys).
	canonArgs, payloadHash, canonErr := models.CanonicalizePayload(in.Tool, in.Operation, in.ResourceKey, in.Arguments)
	if canonErr != nil {
		return models.GatewayEvaluation{}, fmt.Errorf("malformed tool arguments: %w", canonErr)
	}

	// 2. Verify agent identity within the user's organisation.
	agent, agentErr := s.store.GetAgent(ctx, user.OrgID, in.AgentID)
	if agentErr != nil {
		agent = models.Agent{ID: in.AgentID, Name: "Unknown Agent", OrgID: "", Status: models.AgentSuspended}
	} else {
		_ = s.store.UpsertAgentSession(ctx, models.AgentSession{
			ID:         in.SessionID,
			OrgID:      user.OrgID,
			AgentID:    agent.ID,
			UserID:     user.UserID,
			TaskID:     in.TaskID,
			CreatedAt:  now,
			LastSeenAt: now,
		})
		_ = s.store.TouchAgentActivity(ctx, user.OrgID, agent.ID, now)
	}

	// 3. Resolve governed resource (nil => unregistered => default-deny).
	var resPtr *models.Resource
	if res, rErr := s.store.GetResource(ctx, user.OrgID, in.Tool, in.ResourceKey); rErr == nil {
		resPtr = &res
	}

	// 4. Determine destination & external boundary status.
	dest := strings.TrimSpace(in.Destination)
	if dest == "" && in.Tool == models.ToolEmailSender {
		var emailArgs struct {
			To string `json:"to"`
		}
		_ = json.Unmarshal(in.Arguments, &emailArgs)
		dest = strings.TrimSpace(emailArgs.To)
	}
	isExternal := data_protection.IsExternalEmail(dest) || (resPtr != nil && !resPtr.Trusted && in.Operation == models.OpSend)

	// 5. Load active policies & agent permissions for RBAC+ABAC.
	policies, err := s.store.ListPolicies(ctx, user.OrgID, true)
	if err != nil {
		return models.GatewayEvaluation{}, fmt.Errorf("policy store unavailable (fail-closed): %w", err)
	}
	perms, err := s.store.ListAgentPermissions(ctx, user.OrgID, agent.ID)
	if err != nil {
		return models.GatewayEvaluation{}, fmt.Errorf("permission store unavailable (fail-closed): %w", err)
	}

	authRes := authorization.Evaluate(authorization.EvalInput{
		User:        user,
		Agent:       agent,
		Resource:    resPtr,
		Tool:        in.Tool,
		Operation:   in.Operation,
		ResourceKey: in.ResourceKey,
		Destination: dest,
		TaskContext: in.TaskContext,
		External:    isExternal,
		Policies:    policies,
		Permissions: perms,
		Now:         now,
	})

	// 6. Run Data Protection scan (Pipelock Community Scanner + PII + Provenance).
	dlpRes := s.dlp.ScanOutbound(ctx, user.OrgID, in.SessionID, string(in.Arguments), dest)

	// 7. Count recent actions for unusual frequency signal.
	recentCount, _ := s.store.CountRecentAgentActions(ctx, user.OrgID, agent.ID, now.Add(-1*time.Minute))

	// 8. Run Contextual Risk Engine.
	riskRes := risk.Evaluate(s.riskCfg, risk.Input{
		Operation:           in.Operation,
		Resource:            resPtr,
		DataProtection:      dlpRes,
		ExternalDestination: isExternal,
		RecentActionCount:   recentCount,
		HardDenied:          authRes.HardDeny,
	})

	// 9. Combine authorization, DLP, and risk score into final decision.
	// Critical invariant: numeric risk score NEVER overrides an explicit hard-deny.
	finalDecision := models.DecisionAllow
	var reasons []string

	switch {
	case authRes.HardDeny:
		finalDecision = models.DecisionDeny
		reasons = append(reasons, authRes.Reason)
	case dlpRes.SecretDetected:
		finalDecision = models.DecisionDeny
		reasons = append(reasons, "DLP blocked raw secret/credential in tool arguments")
	case dlpRes.ProvenanceTainted && isExternal:
		finalDecision = models.DecisionDeny
		reasons = append(reasons, fmt.Sprintf("DLP lineage blocked external transfer of confidential data from %s", strings.Join(dlpRes.ProvenanceSources, ", ")))
	case dlpRes.InjectionDetected:
		finalDecision = models.DecisionDeny
		reasons = append(reasons, "Prompt injection pattern detected in tool payload")
	case riskRes.Decision == models.DecisionDeny:
		finalDecision = models.DecisionDeny
		reasons = append(reasons, riskRes.Explanation)
	case authRes.Effect == models.EffectRequireApproval || riskRes.Decision == models.DecisionRequireApproval:
		finalDecision = models.DecisionRequireApproval
		if authRes.Effect == models.EffectRequireApproval {
			reasons = append(reasons, authRes.Reason)
		}
		if riskRes.Decision == models.DecisionRequireApproval {
			reasons = append(reasons, riskRes.Explanation)
		}
	default:
		finalDecision = models.DecisionAllow
		reasons = append(reasons, authRes.Reason, riskRes.Explanation)
	}
	decisionReason := strings.Join(reasons, " | ")

	actionID := "act-" + uuid.NewString()
	execStatus := "NOT_EXECUTED_DENIED"
	if finalDecision == models.DecisionRequireApproval {
		execStatus = "PAUSED_PENDING_APPROVAL"
	} else if finalDecision == models.DecisionAllow && !allowExec {
		execStatus = "EVALUATED_ONLY"
	}

	if err := s.store.CreateActionRequest(ctx, models.ActionRequest{
		ID:          actionID,
		OrgID:       user.OrgID,
		UserID:      user.UserID,
		AgentID:     agent.ID,
		SessionID:   in.SessionID,
		TaskID:      in.TaskID,
		TaskContext: in.TaskContext,
		Tool:        in.Tool,
		Operation:   in.Operation,
		ResourceKey: in.ResourceKey,
		Destination: dest,
		Arguments:   in.Arguments,
		PayloadHash: payloadHash,
		CreatedAt:   now,
	}, dlpRes.RedactedSummary, finalDecision, decisionReason, riskRes.Score, execStatus); err != nil {
		return models.GatewayEvaluation{}, fmt.Errorf("persist action request: %w", err)
	}

	evalOut := models.GatewayEvaluation{
		ActionRequestID: actionID,
		Decision:        finalDecision,
		DecisionReason:  decisionReason,
		PolicyVersion:   authRes.PolicyVersion,
		MatchedRules:    authRes.MatchedRules,
		Risk:            riskRes,
		DataProtection:  dlpRes,
		ExecutionStatus: execStatus,
	}

	var approvalID string
	var approvalState models.ApprovalStatus

	// 10. Handle decision branches. Tool NEVER executes on DENY or REQUIRE_APPROVAL.
	switch finalDecision {
	case models.DecisionRequireApproval:
		approvalID = "apr-" + uuid.NewString()
		approvalState = models.ApprovalPending
		ap := models.ApprovalRequest{
			ID:              approvalID,
			OrgID:           user.OrgID,
			ActionRequestID: actionID,
			AgentID:         agent.ID,
			AgentName:       agent.Name,
			InitiatorUserID: user.UserID,
			InitiatorEmail:  user.Email,
			SessionID:       in.SessionID,
			TaskID:          in.TaskID,
			Tool:            in.Tool,
			Operation:       in.Operation,
			ResourceKey:     in.ResourceKey,
			Destination:     dest,
			CanonicalArgs:   canonArgs,
			RedactedArgs:    dlpRes.RedactedSummary,
			PayloadHash:     payloadHash,
			PolicyVersion:   authRes.PolicyVersion,
			PolicyReason:    decisionReason,
			RiskScore:       riskRes.Score,
			RiskLevel:       riskRes.Level,
			RiskSignals:     riskRes.Signals,
			Status:          models.ApprovalPending,
			CreatedAt:       now,
			ExpiresAt:       now.Add(s.approvalTTL),
		}
		if err := s.store.CreateApprovalRequest(ctx, ap); err != nil {
			return models.GatewayEvaluation{}, fmt.Errorf("create approval request: %w", err)
		}
		evalOut.ApprovalID = approvalID
		evalOut.ApprovalStatus = approvalState
		s.publish(StreamEvent{Type: "approval_update", OrgID: user.OrgID, Payload: ap, Timestamp: now})

	case models.DecisionAllow:
		if allowExec {
			res, execErr := s.executor.Execute(ctx, user.OrgID, agent.ID, "", in.Tool, in.Operation, in.ResourceKey, in.Arguments)
			if execErr != nil {
				execStatus = "EXECUTION_FAILED"
				evalOut.ExecutionStatus = execStatus
				evalOut.DecisionReason = decisionReason + " | tool error: " + execErr.Error()
			} else {
				// Inspect tool output for secrets / prompt injection and track provenance.
				outDLP, sanitizedText := s.dlp.InspectToolOutput(ctx, user.OrgID, in.SessionID, in.ResourceKey, res.Classification, res.Untrusted, res.OutputText, res.TrackedValues)
				if outDLP.InjectionDetected {
					s.emitAlert(ctx, user.OrgID, "PROMPT_INJECTION", "HIGH",
						"Prompt Injection Detected in Tool Output",
						fmt.Sprintf("Untrusted content from %s (%s) contained injection directives; session tainted and policy remains locked.", in.ResourceKey, in.Tool),
						agent.ID, agent.Name, user.UserID, in.Tool, in.ResourceKey, "")
				}
				if outDLP.SecretDetected {
					evalOut.OutputRedacted = true
					evalOut.ToolOutput = map[string]any{"redacted_output": sanitizedText, "findings": outDLP.Findings}
				} else {
					evalOut.ToolOutput = res.Output
				}
				evalOut.DataProtection.InjectionDetected = evalOut.DataProtection.InjectionDetected || outDLP.InjectionDetected
				if len(outDLP.Findings) > 0 {
					evalOut.DataProtection.Findings = append(evalOut.DataProtection.Findings, outDLP.Findings...)
				}
				evalOut.Executed = true
				execStatus = "EXECUTED"
				evalOut.ExecutionStatus = execStatus
			}
			_ = s.store.UpdateActionExecutionStatus(ctx, user.OrgID, actionID, finalDecision, execStatus)
		}
	}

	// 11. Append tamper-evident audit event.
	auditEv, err := s.auditSvc.Record(ctx, models.AuditEvent{
		OrgID:           user.OrgID,
		UserID:          user.UserID,
		UserEmail:       user.Email,
		AgentID:         agent.ID,
		AgentName:       agent.Name,
		SessionID:       in.SessionID,
		TaskID:          in.TaskID,
		Tool:            in.Tool,
		Action:          in.Operation,
		Resource:        in.ResourceKey,
		PolicyVersion:   authRes.PolicyVersion,
		RiskScore:       riskRes.Score,
		Decision:        finalDecision,
		DecisionReason:  evalOut.DecisionReason,
		ApprovalID:      approvalID,
		ApprovalState:   approvalState,
		ExecutionStatus: execStatus,
		RedactedSummary: dlpRes.RedactedSummary,
		PayloadHash:     payloadHash,
		Signals:         riskRes.Signals,
	})
	if err != nil {
		return models.GatewayEvaluation{}, fmt.Errorf("audit persistence failed (fail-closed): %w", err)
	}
	evalOut.AuditEventID = auditEv.EventID
	evalOut.AuditHash = auditEv.CurrentHash
	s.publish(StreamEvent{Type: "audit_event", OrgID: user.OrgID, Payload: auditEv, Timestamp: now})

	// 12. Emit security alerts for blocks, secrets, suspensions, and injections.
	if finalDecision == models.DecisionDeny {
		category := "UNAUTHORIZED_ACCESS"
		severity := "HIGH"
		title := fmt.Sprintf("Blocked %s.%s on %s", in.Tool, in.Operation, in.ResourceKey)
		if agent.Status != models.AgentActive {
			category = "AGENT_SUSPENDED"
		} else if dlpRes.SecretDetected {
			category = "SECRET_DETECTED"
			severity = "CRITICAL"
			title = fmt.Sprintf("Secret Exfiltration Blocked on %s", in.Tool)
		} else if dlpRes.ProvenanceTainted || dlpRes.PIIDetected {
			category = "DLP_EXFIL"
			severity = "CRITICAL"
			title = fmt.Sprintf("Sensitive Data Exfiltration Blocked (%s)", in.ResourceKey)
		} else if dlpRes.InjectionDetected {
			category = "PROMPT_INJECTION"
			severity = "HIGH"
		}
		s.emitAlert(ctx, user.OrgID, category, severity, title, evalOut.DecisionReason, agent.ID, agent.Name, user.UserID, in.Tool, in.ResourceKey, auditEv.EventID)
	}

	return evalOut, nil
}

// DecideApproval approves or rejects a pending request, preventing self-approval,
// verifying single-use canonical hash binding, revalidating permissions, and executing once if approved.
func (s *Service) DecideApproval(ctx context.Context, approver models.AuthContext, approvalID string, approve bool, note string) (models.ApprovalRequest, *models.GatewayEvaluation, error) {
	if !identity.HasCapability(approver.Role, identity.CapDecideApproval) {
		return models.ApprovalRequest{}, nil, identity.ErrForbidden
	}

	existing, err := s.store.GetApprovalRequest(ctx, approver.OrgID, approvalID)
	if err != nil {
		return models.ApprovalRequest{}, nil, err
	}

	// Self-approval prevention: initiator cannot approve their own sensitive operation.
	if approve && existing.InitiatorUserID == approver.UserID {
		return models.ApprovalRequest{}, nil, ErrSelfApprovalForbidden
	}

	now := time.Now().UTC()
	nextStatus := models.ApprovalRejected
	if approve {
		nextStatus = models.ApprovalApproved
	}

	updated, err := s.store.TransitionPendingApproval(ctx, approver.OrgID, approvalID, nextStatus, approver.UserID, approver.Email, note, now)
	if err != nil {
		if errors.Is(err, storage.ErrConflict) {
			return models.ApprovalRequest{}, nil, ErrApprovalConflict
		}
		return models.ApprovalRequest{}, nil, err
	}

	if !approve {
		_, _ = s.auditSvc.Record(ctx, models.AuditEvent{
			OrgID:           approver.OrgID,
			UserID:          approver.UserID,
			UserEmail:       approver.Email,
			AgentID:         updated.AgentID,
			AgentName:       updated.AgentName,
			SessionID:       updated.SessionID,
			TaskID:          updated.TaskID,
			Tool:            updated.Tool,
			Action:          updated.Operation,
			Resource:        updated.ResourceKey,
			PolicyVersion:   updated.PolicyVersion,
			RiskScore:       updated.RiskScore,
			Decision:        models.DecisionDeny,
			DecisionReason:  "Human approver rejected request: " + note,
			ApprovalID:      updated.ID,
			ApprovalState:   models.ApprovalRejected,
			ExecutionStatus: "NOT_EXECUTED_REJECTED",
			RedactedSummary: updated.RedactedArgs,
			PayloadHash:     updated.PayloadHash,
			Signals:         updated.RiskSignals,
		})
		_ = s.store.UpdateActionExecutionStatus(ctx, approver.OrgID, updated.ActionRequestID, models.DecisionDeny, "NOT_EXECUTED_REJECTED")
		s.publish(StreamEvent{Type: "approval_update", OrgID: approver.OrgID, Payload: updated, Timestamp: now})
		return updated, nil, nil
	}

	// Atomically claim and execute once after revalidating permissions, agent status, and payload hash.
	finalAp, evalRes, execErr := s.executeClaimedApproval(ctx, approver, updated, now)
	return finalAp, evalRes, execErr
}

func (s *Service) executeClaimedApproval(ctx context.Context, approver models.AuthContext, ap models.ApprovalRequest, now time.Time) (models.ApprovalRequest, *models.GatewayEvaluation, error) {
	// Extract original arguments from canonical envelope and recompute hash to prevent argument tampering.
	var env struct {
		Tool      models.ToolName  `json:"tool"`
		Operation models.Operation `json:"operation"`
		Resource  string           `json:"resource"`
		Arguments json.RawMessage  `json:"arguments"`
	}
	if err := json.Unmarshal([]byte(ap.CanonicalArgs), &env); err != nil {
		return ap, nil, fmt.Errorf("corrupt canonical approval payload: %w", err)
	}
	_, recomputedHash, err := models.CanonicalizePayload(ap.Tool, ap.Operation, ap.ResourceKey, env.Arguments)
	if err != nil || recomputedHash != ap.PayloadHash {
		_ = s.store.CompleteApprovalExecution(ctx, ap.OrgID, ap.ID, models.ApprovalExecutionFailed, "payload hash mismatch", now)
		return ap, nil, ErrPayloadTampered
	}

	// Atomically claim single-use execution slot.
	claimed, err := s.store.ClaimApprovalForExecution(ctx, ap.OrgID, ap.ID, recomputedHash, now)
	if err != nil {
		if errors.Is(err, storage.ErrConflict) {
			return ap, nil, ErrApprovalConflict
		}
		return ap, nil, err
	}

	// Revalidate agent status & RBAC+ABAC permissions right before execution!
	agent, agentErr := s.store.GetAgent(ctx, claimed.OrgID, claimed.AgentID)
	if agentErr != nil || agent.Status != models.AgentActive {
		msg := "revalidation failed: agent is suspended or missing"
		_ = s.store.CompleteApprovalExecution(ctx, claimed.OrgID, claimed.ID, models.ApprovalExecutionFailed, msg, now)
		_ = s.store.UpdateActionExecutionStatus(ctx, claimed.OrgID, claimed.ActionRequestID, models.DecisionDeny, "EXECUTION_FAILED")
		_, _ = s.auditSvc.Record(ctx, models.AuditEvent{
			OrgID: claimed.OrgID, UserID: approver.UserID, UserEmail: approver.Email,
			AgentID: claimed.AgentID, AgentName: claimed.AgentName, SessionID: claimed.SessionID, TaskID: claimed.TaskID,
			Tool: claimed.Tool, Action: claimed.Operation, Resource: claimed.ResourceKey,
			PolicyVersion: claimed.PolicyVersion, RiskScore: claimed.RiskScore,
			Decision: models.DecisionDeny, DecisionReason: msg,
			ApprovalID: claimed.ID, ApprovalState: models.ApprovalExecutionFailed,
			ExecutionStatus: "EXECUTION_FAILED", RedactedSummary: claimed.RedactedArgs, PayloadHash: claimed.PayloadHash,
		})
		updated, _ := s.store.GetApprovalRequest(ctx, claimed.OrgID, claimed.ID)
		return updated, nil, errors.New(msg)
	}

	resPtr := (*models.Resource)(nil)
	if r, rErr := s.store.GetResource(ctx, claimed.OrgID, claimed.Tool, claimed.ResourceKey); rErr == nil {
		resPtr = &r
	}
	policies, _ := s.store.ListPolicies(ctx, claimed.OrgID, true)
	perms, _ := s.store.ListAgentPermissions(ctx, claimed.OrgID, claimed.AgentID)
	initiatorUser, _ := s.store.GetUserByID(ctx, claimed.OrgID, claimed.InitiatorUserID)
	reval := authorization.Evaluate(authorization.EvalInput{
		User: models.AuthContext{
			UserID: claimed.InitiatorUserID, OrgID: claimed.OrgID,
			Email: claimed.InitiatorEmail, Role: initiatorUser.Role,
		},
		Agent: agent, Resource: resPtr, Tool: claimed.Tool, Operation: claimed.Operation,
		ResourceKey: claimed.ResourceKey, Destination: claimed.Destination,
		External: data_protection.IsExternalEmail(claimed.Destination),
		Policies: policies, Permissions: perms, Now: now,
	})
	if reval.HardDeny {
		msg := "revalidation denied: " + reval.Reason
		_ = s.store.CompleteApprovalExecution(ctx, claimed.OrgID, claimed.ID, models.ApprovalExecutionFailed, msg, now)
		_ = s.store.UpdateActionExecutionStatus(ctx, claimed.OrgID, claimed.ActionRequestID, models.DecisionDeny, "EXECUTION_FAILED")
		_, _ = s.auditSvc.Record(ctx, models.AuditEvent{
			OrgID: claimed.OrgID, UserID: approver.UserID, UserEmail: approver.Email,
			AgentID: claimed.AgentID, AgentName: claimed.AgentName, SessionID: claimed.SessionID, TaskID: claimed.TaskID,
			Tool: claimed.Tool, Action: claimed.Operation, Resource: claimed.ResourceKey,
			PolicyVersion: reval.PolicyVersion, RiskScore: claimed.RiskScore,
			Decision: models.DecisionDeny, DecisionReason: msg,
			ApprovalID: claimed.ID, ApprovalState: models.ApprovalExecutionFailed,
			ExecutionStatus: "EXECUTION_FAILED", RedactedSummary: claimed.RedactedArgs, PayloadHash: claimed.PayloadHash,
		})
		updated, _ := s.store.GetApprovalRequest(ctx, claimed.OrgID, claimed.ID)
		return updated, nil, errors.New(msg)
	}

	// Execute tool once.
	execRes, execErr := s.executor.Execute(ctx, claimed.OrgID, claimed.AgentID, claimed.ID, claimed.Tool, claimed.Operation, claimed.ResourceKey, env.Arguments)
	if execErr != nil {
		_ = s.store.CompleteApprovalExecution(ctx, claimed.OrgID, claimed.ID, models.ApprovalExecutionFailed, execErr.Error(), now)
		_ = s.store.UpdateActionExecutionStatus(ctx, claimed.OrgID, claimed.ActionRequestID, models.DecisionDeny, "EXECUTION_FAILED")
		updated, _ := s.store.GetApprovalRequest(ctx, claimed.OrgID, claimed.ID)
		return updated, nil, execErr
	}

	redactedOutput := s.dlp.RedactText(execRes.OutputText)
	_ = s.store.CompleteApprovalExecution(ctx, claimed.OrgID, claimed.ID, models.ApprovalExecuted, redactedOutput, now)
	_ = s.store.UpdateActionExecutionStatus(ctx, claimed.OrgID, claimed.ActionRequestID, models.DecisionAllow, "EXECUTED")

	auditEv, _ := s.auditSvc.Record(ctx, models.AuditEvent{
		OrgID:           claimed.OrgID,
		UserID:          approver.UserID,
		UserEmail:       approver.Email,
		AgentID:         claimed.AgentID,
		AgentName:       claimed.AgentName,
		SessionID:       claimed.SessionID,
		TaskID:          claimed.TaskID,
		Tool:            claimed.Tool,
		Action:          claimed.Operation,
		Resource:        claimed.ResourceKey,
		PolicyVersion:   reval.PolicyVersion,
		RiskScore:       claimed.RiskScore,
		Decision:        models.DecisionAllow,
		DecisionReason:  fmt.Sprintf("Approved by %s and executed once after permission revalidation", approver.Email),
		ApprovalID:      claimed.ID,
		ApprovalState:   models.ApprovalExecuted,
		ExecutionStatus: "EXECUTED",
		RedactedSummary: claimed.RedactedArgs,
		PayloadHash:     claimed.PayloadHash,
		Signals:         claimed.RiskSignals,
	})

	finalAp, _ := s.store.GetApprovalRequest(ctx, claimed.OrgID, claimed.ID)
	s.publish(StreamEvent{Type: "approval_update", OrgID: claimed.OrgID, Payload: finalAp, Timestamp: now})
	s.publish(StreamEvent{Type: "audit_event", OrgID: claimed.OrgID, Payload: auditEv, Timestamp: now})

	eval := &models.GatewayEvaluation{
		ActionRequestID: claimed.ActionRequestID,
		Decision:        models.DecisionAllow,
		DecisionReason:  auditEv.DecisionReason,
		Executed:        true,
		ExecutionStatus: "EXECUTED",
		PolicyVersion:   reval.PolicyVersion,
		ApprovalID:      claimed.ID,
		ApprovalStatus:  models.ApprovalExecuted,
		ToolOutput:      execRes.Output,
		AuditEventID:    auditEv.EventID,
		AuditHash:       auditEv.CurrentHash,
	}
	return finalAp, eval, nil
}

func (s *Service) emitAlert(ctx context.Context, orgID, category, severity, title, desc, agentID, agentName, userID string, tool models.ToolName, resourceKey, eventID string) {
	now := time.Now().UTC()
	al := models.SecurityAlert{
		ID:          "alt-" + uuid.NewString(),
		OrgID:       orgID,
		Category:    category,
		Severity:    severity,
		Title:       title,
		Description: desc,
		AgentID:     agentID,
		AgentName:   agentName,
		UserID:      userID,
		Tool:        tool,
		ResourceKey: resourceKey,
		EventID:     eventID,
		CreatedAt:   now,
	}
	_ = s.store.CreateSecurityAlert(ctx, al)
	s.publish(StreamEvent{Type: "security_alert", OrgID: orgID, Payload: al, Timestamp: now})
}

// RecordGovernanceAlert records administrative governance events (e.g., agent suspension, demo reset).
func (s *Service) RecordGovernanceEvent(ctx context.Context, actor models.AuthContext, agentID, agentName string, op models.Operation, resource, reason string) {
	now := time.Now().UTC()
	_, hash, _ := models.CanonicalizePayload(models.ToolCRMManager, op, resource, json.RawMessage(`{}`))
	ev, _ := s.auditSvc.Record(ctx, models.AuditEvent{
		OrgID:           actor.OrgID,
		UserID:          actor.UserID,
		UserEmail:       actor.Email,
		AgentID:         agentID,
		AgentName:       agentName,
		SessionID:       actor.SessionID,
		TaskID:          "gov-" + uuid.NewString(),
		Tool:            "GOVERNANCE",
		Action:          op,
		Resource:        resource,
		PolicyVersion:   1,
		RiskScore:       0,
		Decision:        models.DecisionAllow,
		DecisionReason:  reason,
		ExecutionStatus: "EXECUTED",
		RedactedSummary: reason,
		PayloadHash:     hash,
	})
	s.publish(StreamEvent{Type: "audit_event", OrgID: actor.OrgID, Payload: ev, Timestamp: now})
	if op == "suspend" {
		s.emitAlert(ctx, actor.OrgID, "AGENT_SUSPENDED", "HIGH",
			fmt.Sprintf("Agent %s Suspended", agentName),
			reason, agentID, agentName, actor.UserID, "", resource, ev.EventID)
	}
}
