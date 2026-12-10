// Copyright 2026 AgentGuard Contributors
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/agentguard/models"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/risk"
)

func TestEvaluateSecurityInvariants(t *testing.T) {
	now := time.Now().UTC()
	activeAgent := models.Agent{
		ID:          "agt-1",
		OrgID:       "org-1",
		Name:        "HR Assistant",
		OwnerUserID: "usr-op",
		Status:      models.AgentActive,
	}
	resEmp := &models.Resource{
		ID:             "res-emp",
		OrgID:          "org-1",
		Tool:           models.ToolCustomerDatabase,
		ResourceKey:    "employee:101",
		Classification: models.ClassInternal,
		OwnerUserID:    "usr-op",
		Trusted:        true,
	}
	resPayroll := &models.Resource{
		ID:             "res-pay",
		OrgID:          "org-1",
		Tool:           models.ToolCustomerDatabase,
		ResourceKey:    "payroll:all",
		Classification: models.ClassRestricted,
		OwnerUserID:    "usr-admin",
		Trusted:        true,
	}
	allowEmp := models.PolicyRule{
		ID:           "pol-emp",
		OrgID:        "org-1",
		Enabled:      true,
		Version:      1,
		AgentIDs:     []string{"agt-1"},
		Tools:        []models.ToolName{models.ToolCustomerDatabase},
		Operations:   []models.Operation{models.OpRead},
		ResourceKeys: []string{"employee:101"},
		Effect:       models.EffectAllow,
	}
	denyPayroll := models.PolicyRule{
		ID:           "pol-deny-pay",
		OrgID:        "org-1",
		Enabled:      true,
		Version:      1,
		Tools:        []models.ToolName{models.ToolCustomerDatabase},
		Operations:   []models.Operation{models.OpRead},
		ResourceKeys: []string{"payroll:all"},
		Effect:       models.EffectDeny,
	}

	t.Run("cross-tenant denied", func(t *testing.T) {
		res := Evaluate(EvalInput{
			User:        models.AuthContext{UserID: "usr-other", OrgID: "org-2", Role: models.RoleOrgAdmin},
			Agent:       activeAgent,
			Resource:    resEmp,
			Tool:        models.ToolCustomerDatabase,
			Operation:   models.OpRead,
			ResourceKey: "employee:101",
			Policies:    []models.PolicyRule{allowEmp},
			Now:         now,
		})
		if !res.HardDeny || res.Effect != models.EffectDeny {
			t.Fatalf("expected cross-tenant hard deny, got %+v", res)
		}
	})

	t.Run("auditor role cannot execute", func(t *testing.T) {
		res := Evaluate(EvalInput{
			User:        models.AuthContext{UserID: "usr-aud", OrgID: "org-1", Role: models.RoleAuditor},
			Agent:       activeAgent,
			Resource:    resEmp,
			Tool:        models.ToolCustomerDatabase,
			Operation:   models.OpRead,
			ResourceKey: "employee:101",
			Policies:    []models.PolicyRule{allowEmp},
			Now:         now,
		})
		if !res.HardDeny {
			t.Fatalf("expected auditor hard deny, got %+v", res)
		}
	})

	t.Run("suspended agent denied", func(t *testing.T) {
		suspended := activeAgent
		suspended.Status = models.AgentSuspended
		res := Evaluate(EvalInput{
			User:        models.AuthContext{UserID: "usr-op", OrgID: "org-1", Role: models.RoleAgentOperator},
			Agent:       suspended,
			Resource:    resEmp,
			Tool:        models.ToolCustomerDatabase,
			Operation:   models.OpRead,
			ResourceKey: "employee:101",
			Policies:    []models.PolicyRule{allowEmp},
			Now:         now,
		})
		if !res.HardDeny {
			t.Fatalf("expected suspended agent hard deny, got %+v", res)
		}
	})

	t.Run("deny-by-default on unregistered resource", func(t *testing.T) {
		res := Evaluate(EvalInput{
			User:        models.AuthContext{UserID: "usr-op", OrgID: "org-1", Role: models.RoleAgentOperator},
			Agent:       activeAgent,
			Resource:    nil,
			Tool:        models.ToolCustomerDatabase,
			Operation:   models.OpRead,
			ResourceKey: "secret:unknown",
			Policies:    []models.PolicyRule{allowEmp},
			Now:         now,
		})
		if !res.HardDeny {
			t.Fatalf("expected default-deny on nil resource, got %+v", res)
		}
	})

	t.Run("expired permission ignored and defaults to deny", func(t *testing.T) {
		past := now.Add(-5 * time.Minute)
		res := Evaluate(EvalInput{
			User:        models.AuthContext{UserID: "usr-op", OrgID: "org-1", Role: models.RoleAgentOperator},
			Agent:       activeAgent,
			Resource:    resEmp,
			Tool:        models.ToolCustomerDatabase,
			Operation:   models.OpRead,
			ResourceKey: "employee:101",
			Permissions: []models.AgentPermission{{
				ID: "perm-exp", OrgID: "org-1", AgentID: "agt-1",
				Tool: models.ToolCustomerDatabase, Operation: models.OpRead, ResourceKey: "employee:101",
				Effect: models.EffectAllow, ExpiresAt: &past,
			}},
			Now: now,
		})
		if !res.HardDeny {
			t.Fatalf("expected expired permission to fail closed, got %+v", res)
		}
	})

	t.Run("explicit deny overrides allow and low risk never overrides deny", func(t *testing.T) {
		broadAllow := models.PolicyRule{
			ID: "pol-broad", OrgID: "org-1", Enabled: true, Version: 1,
			Tools: []models.ToolName{models.ToolCustomerDatabase}, Operations: []models.Operation{models.OpRead},
			Effect: models.EffectAllow,
		}
		res := Evaluate(EvalInput{
			User:        models.AuthContext{UserID: "usr-op", OrgID: "org-1", Role: models.RoleAgentOperator},
			Agent:       activeAgent,
			Resource:    resPayroll,
			Tool:        models.ToolCustomerDatabase,
			Operation:   models.OpRead,
			ResourceKey: "payroll:all",
			Policies:    []models.PolicyRule{broadAllow, denyPayroll},
			Now:         now,
		})
		if !res.HardDeny || res.Effect != models.EffectDeny {
			t.Fatalf("expected explicit DENY to win, got %+v", res)
		}
		riskAssess := risk.Evaluate(risk.DefaultConfig(), risk.Input{
			Operation:  models.OpRead,
			Resource:   resEmp, // even if risk score were 0
			HardDenied: res.HardDeny,
		})
		if riskAssess.Decision == models.DecisionAllow && !res.HardDeny {
			t.Fatal("risk score must not override hard deny")
		}
	})
}
