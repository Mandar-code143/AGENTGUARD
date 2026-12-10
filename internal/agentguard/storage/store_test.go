// Copyright 2026 AgentGuard Contributors
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/agentguard/models"
)

func TestConcurrentAuditChainAndResetPreservesAudit(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, Config{SQLitePath: filepath.Join(t.TempDir(), "store.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := SeedDemoData(ctx, s, "Pass#2026"); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, aErr := s.AppendAuditEvent(ctx, models.AuditEvent{
				EventID:         "evt-conc-" + string(rune('a'+idx)),
				Timestamp:       time.Now().UTC(),
				OrgID:           DemoOrgID,
				UserID:          UserOperatorID,
				AgentID:         AgentSupportID,
				SessionID:       "sess-c",
				TaskID:          "task-c",
				Tool:            models.ToolFileManager,
				Action:          models.OpRead,
				Resource:        "public-project-doc.md",
				PolicyVersion:   1,
				Decision:        models.DecisionAllow,
				DecisionReason:  "concurrent test",
				ExecutionStatus: "EXECUTED",
				RedactedSummary: "{}",
				PayloadHash:     "hash",
			})
			if aErr != nil {
				t.Errorf("AppendAuditEvent: %v", aErr)
			}
		}(i)
	}
	wg.Wait()

	events, err := s.ListAuditEvents(ctx, DemoOrgID, 100, true)
	if err != nil || len(events) != 12 {
		t.Fatalf("expected 12 audit events, got %d err=%v", len(events), err)
	}
	for i := 1; i < len(events); i++ {
		if events[i].PrevAuditHash != events[i-1].CurrentHash {
			t.Fatalf("broken hash link at index %d: %s != %s", i, events[i].PrevAuditHash, events[i-1].CurrentHash)
		}
	}

	// Reset demo data must preserve audit history.
	if err := ResetDemoData(ctx, s, "Pass#2026"); err != nil {
		t.Fatal(err)
	}
	after, err := s.ListAuditEvents(ctx, DemoOrgID, 100, true)
	if err != nil || len(after) != 12 {
		t.Fatalf("expected audit history preserved across ResetDemoData, got %d err=%v", len(after), err)
	}
}
