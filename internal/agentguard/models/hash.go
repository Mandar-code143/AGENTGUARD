// Copyright 2026 AgentGuard Contributors
// SPDX-License-Identifier: Apache-2.0

package models

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/jcs"
)

// GenesisAuditHash is the previous_audit_hash of the first event in an org's chain.
const GenesisAuditHash = "genesis"

// CanonicalizePayload produces RFC 8785 canonical JSON and its SHA-256 hex digest.
func CanonicalizePayload(tool ToolName, op Operation, resource string, rawArgs json.RawMessage) (canonical string, sha256Hex string, err error) {
	var parsedArgs any = map[string]any{}
	if len(rawArgs) > 0 {
		v, pErr := jcs.Parse(rawArgs)
		if pErr != nil {
			return "", "", fmt.Errorf("invalid JSON arguments: %w", pErr)
		}
		parsedArgs = v
	}
	envelope := map[string]any{
		"tool":      string(tool),
		"operation": string(op),
		"resource":  resource,
		"arguments": parsedArgs,
	}
	rawEnv, err := json.Marshal(envelope)
	if err != nil {
		return "", "", err
	}
	canonBytes, err := jcs.Canonicalize(rawEnv)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(canonBytes)
	return string(canonBytes), hex.EncodeToString(sum[:]), nil
}

// ComputeAuditEventHash computes H(i) = SHA256(H(i-1) + "|" + canonical_event(i)).
// Note: seq, current_audit_hash, and previous_audit_hash are excluded from the
// canonical event body, and previous_audit_hash is prepended explicitly.
func ComputeAuditEventHash(ev AuditEvent) (string, error) {
	body := map[string]any{
		"event_id":         ev.EventID,
		"timestamp":        ev.Timestamp.UTC().Format(time.RFC3339Nano),
		"org_id":           ev.OrgID,
		"user_id":          ev.UserID,
		"agent_id":         ev.AgentID,
		"session_id":       ev.SessionID,
		"task_id":          ev.TaskID,
		"tool":             string(ev.Tool),
		"action":           string(ev.Action),
		"resource":         ev.Resource,
		"policy_version":   ev.PolicyVersion,
		"risk_score":       ev.RiskScore,
		"decision":         string(ev.Decision),
		"decision_reason":  ev.DecisionReason,
		"approval_id":      ev.ApprovalID,
		"approval_state":   string(ev.ApprovalState),
		"execution_status": ev.ExecutionStatus,
		"redacted_summary": ev.RedactedSummary,
		"payload_hash":     ev.PayloadHash,
	}
	rawBody, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	canonBody, err := jcs.Canonicalize(rawBody)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, _ = h.Write([]byte(ev.PrevAuditHash))
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write(canonBody)
	return hex.EncodeToString(h.Sum(nil)), nil
}
