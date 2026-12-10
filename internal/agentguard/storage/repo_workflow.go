// Copyright 2026 AgentGuard Contributors
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/agentguard/models"
)

// CreateActionRequest inserts a proposed action record.
func (s *Store) CreateActionRequest(ctx context.Context, req models.ActionRequest, redactedArgs string, decision models.Decision, reason string, riskScore int, execStatus string) error {
	_, err := s.db.ExecContext(ctx, s.rebind(`
		INSERT INTO action_requests (
			id, org_id, user_id, agent_id, session_id, task_id, task_context,
			tool, operation, resource_key, destination, redacted_args, payload_hash,
			decision, decision_reason, risk_score, execution_status, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`), req.ID, req.OrgID, req.UserID, req.AgentID, req.SessionID, req.TaskID, req.TaskContext,
		string(req.Tool), string(req.Operation), req.ResourceKey, req.Destination, redactedArgs, req.PayloadHash,
		string(decision), reason, riskScore, execStatus, formatTime(req.CreatedAt))
	return err
}

// UpdateActionExecutionStatus updates the execution outcome of an action request.
func (s *Store) UpdateActionExecutionStatus(ctx context.Context, orgID, actionID string, decision models.Decision, execStatus string) error {
	_, err := s.db.ExecContext(ctx, s.rebind(`
		UPDATE action_requests SET decision = ?, execution_status = ? WHERE org_id = ? AND id = ?
	`), string(decision), execStatus, orgID, actionID)
	return err
}

// CountRecentAgentActions counts how many actions an agent initiated since the cutoff.
func (s *Store) CountRecentAgentActions(ctx context.Context, orgID, agentID string, since time.Time) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, s.rebind(`
		SELECT COUNT(*) FROM action_requests WHERE org_id = ? AND agent_id = ? AND created_at >= ?
	`), orgID, agentID, formatTime(since)).Scan(&count)
	return count, err
}

// CreateApprovalRequest persists a new PENDING approval request.
func (s *Store) CreateApprovalRequest(ctx context.Context, ap models.ApprovalRequest) error {
	sigJSON, err := json.Marshal(ap.RiskSignals)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, s.rebind(`
		INSERT INTO approval_requests (
			id, org_id, action_request_id, agent_id, agent_name,
			initiator_user_id, initiator_email, session_id, task_id,
			tool, operation, resource_key, destination,
			canonical_args, redacted_args, payload_hash,
			policy_version, policy_reason, risk_score, risk_level, risk_signals_json,
			status, created_at, expires_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`), ap.ID, ap.OrgID, ap.ActionRequestID, ap.AgentID, ap.AgentName,
		ap.InitiatorUserID, ap.InitiatorEmail, ap.SessionID, ap.TaskID,
		string(ap.Tool), string(ap.Operation), ap.ResourceKey, ap.Destination,
		ap.CanonicalArgs, ap.RedactedArgs, ap.PayloadHash,
		ap.PolicyVersion, ap.PolicyReason, ap.RiskScore, ap.RiskLevel, string(sigJSON),
		string(ap.Status), formatTime(ap.CreatedAt), formatTime(ap.ExpiresAt))
	return err
}

// GetApprovalRequest retrieves a single approval request within an organisation.
func (s *Store) GetApprovalRequest(ctx context.Context, orgID, approvalID string) (models.ApprovalRequest, error) {
	var ap models.ApprovalRequest
	var tool, op, sigJSON, status string
	var creTS, expTS, decTS, exeTS timeScanner
	err := s.db.QueryRowContext(ctx, s.rebind(`
		SELECT id, org_id, action_request_id, agent_id, agent_name,
			initiator_user_id, initiator_email, session_id, task_id,
			tool, operation, resource_key, destination,
			canonical_args, redacted_args, payload_hash,
			policy_version, policy_reason, risk_score, risk_level, risk_signals_json,
			status, approver_user_id, approver_email, decision_note, execution_result,
			created_at, expires_at, decided_at, executed_at
		FROM approval_requests
		WHERE org_id = ? AND id = ?
	`), orgID, approvalID).Scan(
		&ap.ID, &ap.OrgID, &ap.ActionRequestID, &ap.AgentID, &ap.AgentName,
		&ap.InitiatorUserID, &ap.InitiatorEmail, &ap.SessionID, &ap.TaskID,
		&tool, &op, &ap.ResourceKey, &ap.Destination,
		&ap.CanonicalArgs, &ap.RedactedArgs, &ap.PayloadHash,
		&ap.PolicyVersion, &ap.PolicyReason, &ap.RiskScore, &ap.RiskLevel, &sigJSON,
		&status, &ap.ApproverUserID, &ap.ApproverEmail, &ap.DecisionNote, &ap.ExecutionResult,
		&creTS, &expTS, &decTS, &exeTS,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return ap, ErrNotFound
	}
	if err != nil {
		return ap, err
	}
	ap.Tool = models.ToolName(tool)
	ap.Operation = models.Operation(op)
	ap.Status = models.ApprovalStatus(status)
	_ = json.Unmarshal([]byte(sigJSON), &ap.RiskSignals)
	ap.CreatedAt = creTS.Time()
	ap.ExpiresAt = expTS.Time()
	ap.DecidedAt = decTS.Ptr()
	ap.ExecutedAt = exeTS.Ptr()
	return ap, nil
}

// ListApprovalRequests lists approval requests for an organisation, optionally filtered by status.
func (s *Store) ListApprovalRequests(ctx context.Context, orgID string, statusFilter models.ApprovalStatus) ([]models.ApprovalRequest, error) {
	query := `
		SELECT id, org_id, action_request_id, agent_id, agent_name,
			initiator_user_id, initiator_email, session_id, task_id,
			tool, operation, resource_key, destination,
			canonical_args, redacted_args, payload_hash,
			policy_version, policy_reason, risk_score, risk_level, risk_signals_json,
			status, approver_user_id, approver_email, decision_note, execution_result,
			created_at, expires_at, decided_at, executed_at
		FROM approval_requests WHERE org_id = ?`
	args := []any{orgID}
	if statusFilter != "" {
		query += ` AND status = ?`
		args = append(args, string(statusFilter))
	}
	query += ` ORDER BY created_at DESC LIMIT 200`
	rows, err := s.db.QueryContext(ctx, s.rebind(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.ApprovalRequest
	for rows.Next() {
		var ap models.ApprovalRequest
		var tool, op, sigJSON, status string
		var creTS, expTS, decTS, exeTS timeScanner
		if err := rows.Scan(
			&ap.ID, &ap.OrgID, &ap.ActionRequestID, &ap.AgentID, &ap.AgentName,
			&ap.InitiatorUserID, &ap.InitiatorEmail, &ap.SessionID, &ap.TaskID,
			&tool, &op, &ap.ResourceKey, &ap.Destination,
			&ap.CanonicalArgs, &ap.RedactedArgs, &ap.PayloadHash,
			&ap.PolicyVersion, &ap.PolicyReason, &ap.RiskScore, &ap.RiskLevel, &sigJSON,
			&status, &ap.ApproverUserID, &ap.ApproverEmail, &ap.DecisionNote, &ap.ExecutionResult,
			&creTS, &expTS, &decTS, &exeTS,
		); err != nil {
			return nil, err
		}
		ap.Tool = models.ToolName(tool)
		ap.Operation = models.Operation(op)
		ap.Status = models.ApprovalStatus(status)
		_ = json.Unmarshal([]byte(sigJSON), &ap.RiskSignals)
		ap.CreatedAt = creTS.Time()
		ap.ExpiresAt = expTS.Time()
		ap.DecidedAt = decTS.Ptr()
		ap.ExecutedAt = exeTS.Ptr()
		out = append(out, ap)
	}
	return out, rows.Err()
}

// ExpireStaleApprovals transitions expired PENDING/APPROVED requests to EXPIRED.
func (s *Store) ExpireStaleApprovals(ctx context.Context, orgID string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, s.rebind(`
		UPDATE approval_requests
		SET status = ?
		WHERE org_id = ? AND status IN (?, ?) AND expires_at <= ?
	`), string(models.ApprovalExpired), orgID, string(models.ApprovalPending), string(models.ApprovalApproved), formatTime(now))
	return err
}

// TransitionPendingApproval atomically transitions a PENDING approval to APPROVED or REJECTED.
func (s *Store) TransitionPendingApproval(ctx context.Context, orgID, approvalID string, next models.ApprovalStatus, approverID, approverEmail, note string, now time.Time) (models.ApprovalRequest, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.ApprovalRequest{}, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, s.rebind(`
		UPDATE approval_requests
		SET status = ?, approver_user_id = ?, approver_email = ?, decision_note = ?, decided_at = ?
		WHERE org_id = ? AND id = ? AND status = ? AND expires_at > ?
	`), string(next), approverID, approverEmail, note, formatTime(now), orgID, approvalID, string(models.ApprovalPending), formatTime(now))
	if err != nil {
		return models.ApprovalRequest{}, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		// Distinguish expired vs already decided/not found.
		_, _ = tx.ExecContext(ctx, s.rebind(`
			UPDATE approval_requests SET status = ? WHERE org_id = ? AND id = ? AND status = ? AND expires_at <= ?
		`), string(models.ApprovalExpired), orgID, approvalID, string(models.ApprovalPending), formatTime(now))
		_ = tx.Commit()
		return models.ApprovalRequest{}, ErrConflict
	}
	if err := tx.Commit(); err != nil {
		return models.ApprovalRequest{}, err
	}
	return s.GetApprovalRequest(ctx, orgID, approvalID)
}

// ClaimApprovalForExecution atomically claims an APPROVED request for single-use execution.
// Only one concurrent caller can win the claim; replays or expired approvals fail with ErrConflict.
func (s *Store) ClaimApprovalForExecution(ctx context.Context, orgID, approvalID, expectedPayloadHash string, now time.Time) (models.ApprovalRequest, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.ApprovalRequest{}, err
	}
	defer func() { _ = tx.Rollback() }()

	// Transition APPROVED -> EXECUTING inside a single atomic statement checking hash & expiry.
	res, err := tx.ExecContext(ctx, s.rebind(`
		UPDATE approval_requests
		SET status = ?
		WHERE org_id = ? AND id = ? AND status = ? AND payload_hash = ? AND expires_at > ?
	`), "EXECUTING", orgID, approvalID, string(models.ApprovalApproved), expectedPayloadHash, formatTime(now))
	if err != nil {
		return models.ApprovalRequest{}, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return models.ApprovalRequest{}, ErrConflict
	}
	if err := tx.Commit(); err != nil {
		return models.ApprovalRequest{}, err
	}
	return s.GetApprovalRequest(ctx, orgID, approvalID)
}

// CompleteApprovalExecution finalizes a claimed approval as EXECUTED or EXECUTION_FAILED.
func (s *Store) CompleteApprovalExecution(ctx context.Context, orgID, approvalID string, finalStatus models.ApprovalStatus, resultSummary string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, s.rebind(`
		UPDATE approval_requests
		SET status = ?, execution_result = ?, executed_at = ?
		WHERE org_id = ? AND id = ?
	`), string(finalStatus), resultSummary, formatTime(now), orgID, approvalID)
	return err
}

// CreateSecurityAlert inserts an alert for administrators.
func (s *Store) CreateSecurityAlert(ctx context.Context, al models.SecurityAlert) error {
	_, err := s.db.ExecContext(ctx, s.rebind(`
		INSERT INTO security_alerts (
			id, org_id, category, severity, title, description,
			agent_id, agent_name, user_id, tool, resource_key, event_id, resolved, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`), al.ID, al.OrgID, al.Category, al.Severity, al.Title, al.Description,
		al.AgentID, al.AgentName, al.UserID, string(al.Tool), al.ResourceKey, al.EventID, al.Resolved, formatTime(al.CreatedAt))
	return err
}

// ListSecurityAlerts returns alerts in an organisation ordered newest first.
func (s *Store) ListSecurityAlerts(ctx context.Context, orgID string, limit int) ([]models.SecurityAlert, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, s.rebind(`
		SELECT id, org_id, category, severity, title, description,
			agent_id, agent_name, user_id, tool, resource_key, event_id, resolved, created_at
		FROM security_alerts WHERE org_id = ? ORDER BY created_at DESC LIMIT ?
	`), orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.SecurityAlert
	for rows.Next() {
		var al models.SecurityAlert
		var tool string
		var ts timeScanner
		if err := rows.Scan(&al.ID, &al.OrgID, &al.Category, &al.Severity, &al.Title, &al.Description,
			&al.AgentID, &al.AgentName, &al.UserID, &tool, &al.ResourceKey, &al.EventID, &al.Resolved, &ts); err != nil {
			return nil, err
		}
		al.Tool = models.ToolName(tool)
		al.CreatedAt = ts.Time()
		out = append(out, al)
	}
	return out, rows.Err()
}

// AppendAuditEvent appends an audit event to the tamper-evident hash chain
// under a serialized transaction so concurrent requests cannot fork the chain.
func (s *Store) AppendAuditEvent(ctx context.Context, ev models.AuditEvent) (models.AuditEvent, error) {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ev, err
	}
	defer func() { _ = tx.Rollback() }()

	if s.dialect == DialectPostgres {
		// Serialize across multiple connections/replicas using a transaction-scoped advisory lock.
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(92837465)`); err != nil {
			return ev, fmt.Errorf("audit advisory lock: %w", err)
		}
	}

	prevHash := models.GenesisAuditHash
	var lastHash string
	err = tx.QueryRowContext(ctx, s.rebind(`
		SELECT current_audit_hash FROM audit_events WHERE org_id = ? ORDER BY seq DESC LIMIT 1
	`), ev.OrgID).Scan(&lastHash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return ev, err
	}
	if err == nil && lastHash != "" {
		prevHash = lastHash
	}

	ev.Timestamp = ev.Timestamp.UTC()
	ev.PrevAuditHash = prevHash
	currHash, err := models.ComputeAuditEventHash(ev)
	if err != nil {
		return ev, err
	}
	ev.CurrentHash = currHash

	sigJSON, err := json.Marshal(ev.Signals)
	if err != nil {
		return ev, err
	}

	if s.dialect == DialectPostgres {
		err = tx.QueryRowContext(ctx, s.rebind(`
			INSERT INTO audit_events (
				event_id, timestamp, org_id, user_id, user_email, agent_id, agent_name,
				session_id, task_id, tool, action, resource, policy_version, risk_score,
				decision, decision_reason, approval_id, approval_state, execution_status,
				redacted_summary, payload_hash, previous_audit_hash, current_audit_hash, signals_json
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			RETURNING seq
		`), ev.EventID, formatTime(ev.Timestamp), ev.OrgID, ev.UserID, ev.UserEmail, ev.AgentID, ev.AgentName,
			ev.SessionID, ev.TaskID, string(ev.Tool), string(ev.Action), ev.Resource, ev.PolicyVersion, ev.RiskScore,
			string(ev.Decision), ev.DecisionReason, ev.ApprovalID, string(ev.ApprovalState), ev.ExecutionStatus,
			ev.RedactedSummary, ev.PayloadHash, ev.PrevAuditHash, ev.CurrentHash, string(sigJSON)).Scan(&ev.Seq)
		if err != nil {
			return ev, err
		}
	} else {
		res, iErr := tx.ExecContext(ctx, `
			INSERT INTO audit_events (
				event_id, timestamp, org_id, user_id, user_email, agent_id, agent_name,
				session_id, task_id, tool, action, resource, policy_version, risk_score,
				decision, decision_reason, approval_id, approval_state, execution_status,
				redacted_summary, payload_hash, previous_audit_hash, current_audit_hash, signals_json
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, ev.EventID, formatTime(ev.Timestamp), ev.OrgID, ev.UserID, ev.UserEmail, ev.AgentID, ev.AgentName,
			ev.SessionID, ev.TaskID, string(ev.Tool), string(ev.Action), ev.Resource, ev.PolicyVersion, ev.RiskScore,
			string(ev.Decision), ev.DecisionReason, ev.ApprovalID, string(ev.ApprovalState), ev.ExecutionStatus,
			ev.RedactedSummary, ev.PayloadHash, ev.PrevAuditHash, ev.CurrentHash, string(sigJSON))
		if iErr != nil {
			return ev, iErr
		}
		seq, _ := res.LastInsertId()
		ev.Seq = seq
	}

	if err := tx.Commit(); err != nil {
		return ev, err
	}
	return ev, nil
}

// ListAuditEvents returns audit events ordered ascending (for verification) or descending (for UI).
func (s *Store) ListAuditEvents(ctx context.Context, orgID string, limit int, ascending bool) ([]models.AuditEvent, error) {
	if limit <= 0 {
		limit = 500
	}
	order := "DESC"
	if ascending {
		order = "ASC"
	}
	rows, err := s.db.QueryContext(ctx, s.rebind(fmt.Sprintf(`
		SELECT seq, event_id, timestamp, org_id, user_id, user_email, agent_id, agent_name,
			session_id, task_id, tool, action, resource, policy_version, risk_score,
			decision, decision_reason, approval_id, approval_state, execution_status,
			redacted_summary, payload_hash, previous_audit_hash, current_audit_hash, signals_json
		FROM audit_events WHERE org_id = ? ORDER BY seq %s LIMIT ?
	`, order)), orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.AuditEvent
	for rows.Next() {
		var ev models.AuditEvent
		var tool, action, dec, apState, sigJSON string
		var ts timeScanner
		if err := rows.Scan(
			&ev.Seq, &ev.EventID, &ts, &ev.OrgID, &ev.UserID, &ev.UserEmail, &ev.AgentID, &ev.AgentName,
			&ev.SessionID, &ev.TaskID, &tool, &action, &ev.Resource, &ev.PolicyVersion, &ev.RiskScore,
			&dec, &ev.DecisionReason, &ev.ApprovalID, &apState, &ev.ExecutionStatus,
			&ev.RedactedSummary, &ev.PayloadHash, &ev.PrevAuditHash, &ev.CurrentHash, &sigJSON,
		); err != nil {
			return nil, err
		}
		ev.Timestamp = ts.Time()
		ev.Tool = models.ToolName(tool)
		ev.Action = models.Operation(action)
		ev.Decision = models.Decision(dec)
		ev.ApprovalState = models.ApprovalStatus(apState)
		_ = json.Unmarshal([]byte(sigJSON), &ev.Signals)
		out = append(out, ev)
	}
	return out, rows.Err()
}

// CreateAuditCheckpoint stores a signed checkpoint over the audit hash chain.
func (s *Store) CreateAuditCheckpoint(ctx context.Context, cp models.AuditCheckpoint) error {
	_, err := s.db.ExecContext(ctx, s.rebind(`
		INSERT INTO audit_checkpoints (id, org_id, from_seq, to_seq, head_hash, public_key_hex, signature_hex, signer_mode, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`), cp.ID, cp.OrgID, cp.FromSeq, cp.ToSeq, cp.HeadHash, cp.PublicKeyHex, cp.SignatureHex, cp.SignerMode, formatTime(cp.CreatedAt))
	return err
}

// ListAuditCheckpoints returns checkpoints in an organisation ordered ascending by to_seq.
func (s *Store) ListAuditCheckpoints(ctx context.Context, orgID string) ([]models.AuditCheckpoint, error) {
	rows, err := s.db.QueryContext(ctx, s.rebind(`
		SELECT id, org_id, from_seq, to_seq, head_hash, public_key_hex, signature_hex, signer_mode, created_at
		FROM audit_checkpoints WHERE org_id = ? ORDER BY to_seq ASC
	`), orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.AuditCheckpoint
	for rows.Next() {
		var cp models.AuditCheckpoint
		var ts timeScanner
		if err := rows.Scan(&cp.ID, &cp.OrgID, &cp.FromSeq, &cp.ToSeq, &cp.HeadHash, &cp.PublicKeyHex, &cp.SignatureHex, &cp.SignerMode, &ts); err != nil {
			return nil, err
		}
		cp.CreatedAt = ts.Time()
		out = append(out, cp)
	}
	return out, rows.Err()
}
