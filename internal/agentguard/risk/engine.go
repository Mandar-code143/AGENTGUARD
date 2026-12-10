// Copyright 2026 AgentGuard Contributors
// SPDX-License-Identifier: Apache-2.0

// Package risk implements AGENTGUARD's deterministic, explainable contextual
// risk scoring engine (0-100) with configurable signal weights.
package risk

import (
	"fmt"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/agentguard/models"
)

// Weights configures the point contributions for each risk signal.
type Weights struct {
	SensitiveOperation int `json:"sensitive_operation"`
	SensitiveData      int `json:"sensitive_data"`
	ExternalDest       int `json:"external_destination"`
	SuspiciousSequence int `json:"suspicious_sequence"`
	UnusualActivity    int `json:"unusual_activity"`
}

// Thresholds configures the 0-100 decision ranges.
type Thresholds struct {
	ApprovalMin int `json:"approval_min"` // default 30 (30-59 => REQUIRE_APPROVAL)
	DenyMin     int `json:"deny_min"`     // default 60 (60-100 => DENY)
}

// Config configures the risk engine.
type Config struct {
	Weights              Weights    `json:"weights"`
	Thresholds           Thresholds `json:"thresholds"`
	BurstWindowThreshold int        `json:"burst_window_threshold"`
}

// DefaultConfig returns the documented default weights and thresholds.
func DefaultConfig() Config {
	return Config{
		Weights: Weights{
			SensitiveOperation: 25,
			SensitiveData:      25,
			ExternalDest:       20,
			SuspiciousSequence: 20,
			UnusualActivity:    10,
		},
		Thresholds: Thresholds{
			ApprovalMin: 30,
			DenyMin:     60,
		},
		BurstWindowThreshold: 12,
	}
}

// Input supplies contextual signals observed for a proposed tool call.
type Input struct {
	Operation           models.Operation
	Resource            *models.Resource
	DataProtection      models.DataProtectionResult
	ExternalDestination bool
	RecentActionCount   int
	HardDenied          bool
}

// Evaluate computes a deterministic 0-100 risk score and explanation.
// Note: A low risk score NEVER overrides an explicit hard-deny authorization verdict.
func Evaluate(cfg Config, in Input) models.RiskAssessment {
	var signals []models.RiskSignal
	score := 0

	// 1. Sensitive operation or sensitive resource access.
	sensitiveOp := in.Operation.IsDestructive()
	sensitiveRes := in.Resource != nil && in.Resource.Classification.SensitivityRank() >= models.ClassConfidential.SensitivityRank()
	if sensitiveOp || sensitiveRes {
		w := cfg.Weights.SensitiveOperation
		score += w
		desc := fmt.Sprintf("Operation %q", in.Operation)
		if in.Resource != nil {
			desc = fmt.Sprintf("Operation %q on %s resource %q", in.Operation, in.Resource.Classification, in.Resource.DisplayName)
		}
		signals = append(signals, models.RiskSignal{
			Code:        "SENSITIVE_OPERATION",
			Label:       "Sensitive Operation / Resource",
			Weight:      w,
			Description: desc,
		})
	}

	// 2. Sensitive information (DLP / PII / secrets) in payload.
	if in.DataProtection.SensitiveDetected || in.DataProtection.SecretDetected || in.DataProtection.PIIDetected {
		w := cfg.Weights.SensitiveData
		score += w
		signals = append(signals, models.RiskSignal{
			Code:        "SENSITIVE_DATA",
			Label:       "Sensitive Data Detected",
			Weight:      w,
			Description: fmt.Sprintf("Detected %d sensitive data/credential finding(s) in payload", len(in.DataProtection.Findings)),
		})
	}

	// 3. External destination (e.g. external email recipient or untrusted external target).
	if in.ExternalDestination {
		w := cfg.Weights.ExternalDest
		score += w
		signals = append(signals, models.RiskSignal{
			Code:        "EXTERNAL_DESTINATION",
			Label:       "External Destination",
			Weight:      w,
			Description: "Action targets an external recipient or untrusted boundary",
		})
	}

	// 4. Suspicious action sequence (provenance taint from confidential DB read -> outbound send, or prompt injection).
	if in.DataProtection.ProvenanceTainted || in.DataProtection.InjectionDetected {
		w := cfg.Weights.SuspiciousSequence
		score += w
		reason := "Prompt injection or untrusted instruction cue observed"
		if in.DataProtection.ProvenanceTainted {
			reason = fmt.Sprintf("Confidential data provenance (%s) carried into subsequent tool call", strings.Join(in.DataProtection.ProvenanceSources, ", "))
		}
		signals = append(signals, models.RiskSignal{
			Code:        "SUSPICIOUS_SEQUENCE",
			Label:       "Suspicious Sequence / Lineage",
			Weight:      w,
			Description: reason,
		})
	}

	// 5. Unusual activity frequency.
	if cfg.BurstWindowThreshold > 0 && in.RecentActionCount >= cfg.BurstWindowThreshold {
		w := cfg.Weights.UnusualActivity
		score += w
		signals = append(signals, models.RiskSignal{
			Code:        "UNUSUAL_ACTIVITY",
			Label:       "Unusual Activity Frequency",
			Weight:      w,
			Description: fmt.Sprintf("Agent executed %d actions in recent window (threshold %d)", in.RecentActionCount, cfg.BurstWindowThreshold),
		})
	}

	if score > 100 {
		score = 100
	}

	decision := models.DecisionAllow
	level := "LOW"
	if score >= cfg.Thresholds.DenyMin {
		decision = models.DecisionDeny
		level = "HIGH"
		if score >= 85 {
			level = "CRITICAL"
		}
	} else if score >= cfg.Thresholds.ApprovalMin {
		decision = models.DecisionRequireApproval
		level = "MEDIUM"
	}

	var explanation string
	if len(signals) == 0 {
		explanation = fmt.Sprintf("Risk score %d/100 (%s): no elevated risk signals triggered.", score, level)
	} else {
		parts := make([]string, 0, len(signals))
		for _, s := range signals {
			parts = append(parts, fmt.Sprintf("%s (+%d)", s.Label, s.Weight))
		}
		explanation = fmt.Sprintf("Risk score %d/100 (%s) driven by: %s.", score, level, strings.Join(parts, "; "))
	}

	return models.RiskAssessment{
		Score:       score,
		Level:       level,
		Decision:    decision,
		Signals:     signals,
		Explanation: explanation,
	}
}
