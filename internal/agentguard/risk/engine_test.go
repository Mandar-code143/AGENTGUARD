// Copyright 2026 AgentGuard Contributors
// SPDX-License-Identifier: Apache-2.0

package risk

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/agentguard/models"
)

func TestContextualRiskScoring(t *testing.T) {
	cfg := DefaultConfig()

	t.Run("low risk read public document", func(t *testing.T) {
		res := Evaluate(cfg, Input{
			Operation: models.OpRead,
			Resource:  &models.Resource{Classification: models.ClassPublic, DisplayName: "Public Doc"},
		})
		if res.Score != 0 || res.Decision != models.DecisionAllow {
			t.Fatalf("expected score 0 ALLOW, got %+v", res)
		}
	})

	t.Run("medium risk sensitive operation triggers approval range", func(t *testing.T) {
		res := Evaluate(cfg, Input{
			Operation:         models.OpUpdate,
			Resource:          &models.Resource{Classification: models.ClassConfidential, DisplayName: "CRM 202"},
			RecentActionCount: 15,
		})
		if res.Score != 35 || res.Decision != models.DecisionRequireApproval {
			t.Fatalf("expected score 35 REQUIRE_APPROVAL, got %+v", res)
		}
	})

	t.Run("high risk external sensitive exfiltration triggers deny range", func(t *testing.T) {
		res := Evaluate(cfg, Input{
			Operation:           models.OpSend,
			Resource:            &models.Resource{Classification: models.ClassConfidential, DisplayName: "Outbox"},
			ExternalDestination: true,
			DataProtection: models.DataProtectionResult{
				SensitiveDetected: true,
				ProvenanceTainted: true,
				ProvenanceSources: []string{"customer:1042"},
				Findings:          []models.DLPFinding{{Category: "PII_PAN"}},
			},
		})
		if res.Score != 90 || res.Decision != models.DecisionDeny || res.Level != "CRITICAL" {
			t.Fatalf("expected score 90 CRITICAL DENY, got %+v", res)
		}
	})
}
