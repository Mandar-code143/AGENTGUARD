// Copyright 2026 AgentGuard Contributors
// SPDX-License-Identifier: Apache-2.0

// Package authorization implements default-deny RBAC and ABAC policy evaluation
// across users, organisations, agents, tools, operations, resources, and classifications.
package authorization

import (
	"fmt"
	"strings"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/agentguard/models"
)

// EvalInput supplies server-verified context for authorization.
type EvalInput struct {
	User        models.AuthContext
	Agent       models.Agent
	Resource    *models.Resource // nil if resource is unregistered -> default-deny
	Tool        models.ToolName
	Operation   models.Operation
	ResourceKey string
	Destination string
	TaskContext string
	External    bool
	Policies    []models.PolicyRule
	Permissions []models.AgentPermission
	Now         time.Time
}

// EvalResult describes the deterministic authorization outcome.
type EvalResult struct {
	Effect        models.PolicyEffect
	HardDeny      bool
	PolicyVersion int
	MatchedRules  []string
	Reason        string
}

// Evaluate runs deterministic default-deny RBAC+ABAC checks.
func Evaluate(in EvalInput) EvalResult {
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	// 1. Strict tenant isolation.
	if in.User.OrgID == "" || in.Agent.OrgID == "" || in.User.OrgID != in.Agent.OrgID {
		return EvalResult{
			Effect:   models.EffectDeny,
			HardDeny: true,
			Reason:   "cross-tenant access denied: user and agent belong to different organisations",
		}
	}

	// 2. Role check: AUDITOR cannot execute tool actions.
	if in.User.Role == models.RoleAuditor {
		return EvalResult{
			Effect:   models.EffectDeny,
			HardDeny: true,
			Reason:   "role AUDITOR is read-only and cannot initiate agent tool operations",
		}
	}

	// 3. Agent lifecycle check: suspended agents cannot execute anything.
	if in.Agent.Status != models.AgentActive {
		return EvalResult{
			Effect:   models.EffectDeny,
			HardDeny: true,
			Reason:   fmt.Sprintf("agent %q is %s; all tool executions are denied", in.Agent.Name, in.Agent.Status),
		}
	}

	// 4. Validate tool and operation.
	if !in.Tool.Valid() || !in.Operation.Valid() {
		return EvalResult{
			Effect:   models.EffectDeny,
			HardDeny: true,
			Reason:   "unrecognized tool or operation (fail-closed)",
		}
	}

	// 5. Resource existence and tenant check.
	if in.Resource == nil {
		return EvalResult{
			Effect:   models.EffectDeny,
			HardDeny: true,
			Reason:   fmt.Sprintf("resource %q is unregistered or outside organisation scope (default-deny)", in.ResourceKey),
		}
	}
	if in.Resource.OrgID != in.User.OrgID || in.Resource.Tool != in.Tool {
		return EvalResult{
			Effect:   models.EffectDeny,
			HardDeny: true,
			Reason:   "resource tenant or tool binding mismatch",
		}
	}

	maxVersion := 1
	var matchedDeny []string
	var matchedApproval []string
	var matchedAllow []string

	// 6. Evaluate active organisation policies (DENY always wins).
	for _, p := range in.Policies {
		if !p.Enabled || p.OrgID != in.User.OrgID {
			continue
		}
		if p.Version > maxVersion {
			maxVersion = p.Version
		}
		if !policyMatches(p, in) {
			continue
		}
		switch p.Effect {
		case models.EffectDeny:
			matchedDeny = append(matchedDeny, p.ID)
		case models.EffectRequireApproval:
			matchedApproval = append(matchedApproval, p.ID)
		case models.EffectAllow:
			matchedAllow = append(matchedAllow, p.ID)
		}
	}

	if len(matchedDeny) > 0 {
		return EvalResult{
			Effect:        models.EffectDeny,
			HardDeny:      true,
			PolicyVersion: maxVersion,
			MatchedRules:  matchedDeny,
			Reason:        fmt.Sprintf("explicitly denied by policy (%s)", strings.Join(matchedDeny, ", ")),
		}
	}

	// 7. Evaluate agent-specific permissions (ignoring expired grants).
	var permDeny, permApproval, permAllow []string
	for _, perm := range in.Permissions {
		if perm.OrgID != in.User.OrgID || perm.AgentID != in.Agent.ID {
			continue
		}
		if perm.ExpiresAt != nil && !now.Before(*perm.ExpiresAt) {
			continue // expired permission
		}
		if perm.Tool != in.Tool || perm.Operation != in.Operation {
			continue
		}
		if !matchPattern(perm.ResourceKey, in.ResourceKey) {
			continue
		}
		switch perm.Effect {
		case models.EffectDeny:
			permDeny = append(permDeny, perm.ID)
		case models.EffectRequireApproval:
			permApproval = append(permApproval, perm.ID)
		case models.EffectAllow:
			permAllow = append(permAllow, perm.ID)
		}
	}

	if len(permDeny) > 0 {
		return EvalResult{
			Effect:        models.EffectDeny,
			HardDeny:      true,
			PolicyVersion: maxVersion,
			MatchedRules:  permDeny,
			Reason:        fmt.Sprintf("explicitly denied by agent permission (%s)", strings.Join(permDeny, ", ")),
		}
	}

	// 8. Check approval-required rules/permissions before allow.
	if len(matchedApproval) > 0 || len(permApproval) > 0 {
		rules := append(matchedApproval, permApproval...)
		return EvalResult{
			Effect:        models.EffectRequireApproval,
			HardDeny:      false,
			PolicyVersion: maxVersion,
			MatchedRules:  rules,
			Reason:        fmt.Sprintf("policy requires human approval (%s)", strings.Join(rules, ", ")),
		}
	}

	// 9. Require BOTH policy permit (or explicit agent permission) AND no unresolved ABAC violations.
	if len(matchedAllow) > 0 || len(permAllow) > 0 {
		rules := append(matchedAllow, permAllow...)
		return EvalResult{
			Effect:        models.EffectAllow,
			HardDeny:      false,
			PolicyVersion: maxVersion,
			MatchedRules:  rules,
			Reason:        fmt.Sprintf("permitted by RBAC+ABAC rules (%s)", strings.Join(rules, ", ")),
		}
	}

	// 10. Default-deny fallback.
	return EvalResult{
		Effect:        models.EffectDeny,
		HardDeny:      true,
		PolicyVersion: maxVersion,
		Reason:        fmt.Sprintf("default-deny: agent %q lacks explicit permission for %s.%s on %q", in.Agent.Name, in.Tool, in.Operation, in.ResourceKey),
	}
}

func policyMatches(p models.PolicyRule, in EvalInput) bool {
	if len(p.AgentIDs) > 0 && !containsStr(p.AgentIDs, in.Agent.ID) {
		return false
	}
	if len(p.Roles) > 0 && !containsRole(p.Roles, in.User.Role) {
		return false
	}
	if len(p.Tools) > 0 && !containsTool(p.Tools, in.Tool) {
		return false
	}
	if len(p.Operations) > 0 && !containsOp(p.Operations, in.Operation) {
		return false
	}
	if len(p.ResourceKeys) > 0 {
		matchedRes := false
		for _, rk := range p.ResourceKeys {
			if matchPattern(rk, in.ResourceKey) {
				matchedRes = true
				break
			}
		}
		if !matchedRes {
			return false
		}
	}
	if p.MaxClassification != "" && in.Resource != nil {
		if in.Resource.Classification.SensitivityRank() > p.MaxClassification.SensitivityRank() {
			return false
		}
	}
	if p.RequireOwnership && in.Resource != nil {
		// Admins/Security Admins can act across org resources; operators must own or match agent owner.
		if in.User.Role != models.RoleOrgAdmin && in.User.Role != models.RoleSecurityAdmin &&
			in.Resource.OwnerUserID != in.User.UserID && in.Agent.OwnerUserID != in.Resource.OwnerUserID {
			return false
		}
	}
	if p.AllowedTaskContext != "" && !strings.EqualFold(p.AllowedTaskContext, in.TaskContext) {
		return false
	}
	if in.External && p.Effect == models.EffectAllow && !p.AllowExternalDest {
		return false
	}
	return true
}

func matchPattern(pattern, value string) bool {
	if pattern == "*" || pattern == value {
		return true
	}
	if strings.HasSuffix(pattern, "*") {
		prefix := strings.TrimSuffix(pattern, "*")
		return strings.HasPrefix(value, prefix)
	}
	return false
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target || s == "*" {
			return true
		}
	}
	return false
}

func containsRole(slice []models.Role, target models.Role) bool {
	for _, r := range slice {
		if r == target {
			return true
		}
	}
	return false
}

func containsTool(slice []models.ToolName, target models.ToolName) bool {
	for _, t := range slice {
		if t == target {
			return true
		}
	}
	return false
}

func containsOp(slice []models.Operation, target models.Operation) bool {
	for _, o := range slice {
		if o == target {
			return true
		}
	}
	return false
}
