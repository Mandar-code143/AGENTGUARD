// Copyright 2026 AgentGuard Contributors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"path/filepath"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/agentguard/models"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/storage"
)

func TestAuditChainAndCheckpointVerification(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, storage.Config{SQLitePath: filepath.Join(t.TempDir(), "audit.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := storage.SeedDemoData(ctx, store, "TestPass#2026"); err != nil {
		t.Fatal(err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(store, Config{
		SigningKeyHexOrBase64: hex.EncodeToString(priv),
		CheckpointInterval:    2,
	})
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 4; i++ {
		_, err := svc.Record(ctx, models.AuditEvent{
			OrgID:           storage.DemoOrgID,
			UserID:          storage.UserOperatorID,
			AgentID:         storage.AgentSupportID,
			SessionID:       "sess-1",
			TaskID:          "task-1",
			Tool:            models.ToolFileManager,
			Action:          models.OpRead,
			Resource:        "public-project-doc.md",
			PolicyVersion:   1,
			RiskScore:       0,
			Decision:        models.DecisionAllow,
			DecisionReason:  "ok",
			ExecutionStatus: "EXECUTED",
			RedactedSummary: "{}",
			PayloadHash:     "abc",
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	report, err := svc.VerifyOrgChain(ctx, storage.DemoOrgID)
	if err != nil {
		t.Fatal(err)
	}
	if !report.ChainVerified || report.TamperingDetected || report.CheckpointsVerified == 0 || report.SignatureStatus != "VERIFIED" {
		t.Fatalf("expected verified chain with checkpoints, got %+v", report)
	}

	// Copy and tamper with a middle event in memory.
	events, _ := store.ListAuditEvents(ctx, storage.DemoOrgID, 100, true)
	cps, _ := store.ListAuditCheckpoints(ctx, storage.DemoOrgID)
	tampered := append([]models.AuditEvent(nil), events...)
	tampered[1].Decision = models.DecisionDeny
	bad := VerifyEventsAndCheckpoints(storage.DemoOrgID, tampered, cps, pub, "configured_env")
	if !bad.TamperingDetected || bad.ChainVerified || bad.FailureSeq != tampered[1].Seq {
		t.Fatalf("expected tampering detected at seq %d, got %+v", tampered[1].Seq, bad)
	}
}
