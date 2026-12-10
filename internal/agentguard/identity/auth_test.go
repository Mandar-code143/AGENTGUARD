// Copyright 2026 AgentGuard Contributors
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/agentguard/models"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/storage"
)

func TestAuthenticationAndCapabilities(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, storage.Config{SQLitePath: filepath.Join(t.TempDir(), "id.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := storage.SeedDemoData(ctx, store, "StrongPass#2026"); err != nil {
		t.Fatal(err)
	}

	svc, err := NewService(store, Config{
		SessionSecret:  "unit-test-secret",
		DemoMode:       true,
		DemoAccessCode: "CODE123",
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, _, _, err := svc.AuthenticatePassword(ctx, "operator@acme-demo.internal", "wrong"); err == nil {
		t.Fatal("expected wrong password to fail")
	}
	if _, _, _, err := svc.AuthenticateDemoCode(ctx, "BADCODE", "operator@acme-demo.internal"); err == nil {
		t.Fatal("expected wrong demo access code to fail")
	}

	authCtx, tok, csrf, err := svc.AuthenticateDemoCode(ctx, "CODE123", "operator@acme-demo.internal")
	if err != nil {
		t.Fatalf("AuthenticateDemoCode: %v", err)
	}
	if authCtx.Role != models.RoleAgentOperator {
		t.Fatalf("expected AGENT_OPERATOR, got %s", authCtx.Role)
	}
	if HasCapability(authCtx.Role, CapManagePolicies) || HasCapability(authCtx.Role, CapDecideApproval) {
		t.Fatal("AGENT_OPERATOR must not hold policy management or approval capabilities")
	}
	verified, verifiedCSRF, err := svc.VerifySession(ctx, tok)
	if err != nil || verified.UserID != authCtx.UserID || verifiedCSRF != csrf {
		t.Fatalf("VerifySession mismatch: %+v err=%v", verified, err)
	}
}
