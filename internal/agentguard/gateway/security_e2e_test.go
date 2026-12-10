// Copyright 2026 AgentGuard Contributors
// SPDX-License-Identifier: Apache-2.0

package gateway_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/agentguard/api"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/audit"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/data_protection"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/demo"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/gateway"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/identity"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/models"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/risk"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/storage"
)

type testEnv struct {
	store    *storage.Store
	authSvc  *identity.Service
	dlp      *data_protection.Engine
	auditSvc *audit.Service
	gw       *gateway.Service
	runner   *demo.Runner
	srv      *api.Server
	httpSrv  *httptest.Server
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "test_agentguard.db")
	store, err := storage.Open(ctx, storage.Config{SQLitePath: dbPath})
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	if err := storage.SeedDemoData(ctx, store, "TestPass#2026"); err != nil {
		t.Fatalf("SeedDemoData: %v", err)
	}

	authSvc, err := identity.NewService(store, identity.Config{
		SessionSecret:  "test-session-secret-32-bytes-minimum-len",
		DemoMode:       true,
		DemoAccessCode: "DEMO2026",
	})
	if err != nil {
		t.Fatalf("identity.NewService: %v", err)
	}

	dlp, err := data_protection.NewEngine()
	if err != nil {
		t.Fatalf("data_protection.NewEngine: %v", err)
	}

	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	auditSvc, err := audit.NewService(store, audit.Config{
		SigningKeyHexOrBase64: hex.EncodeToString(priv),
		CheckpointInterval:    3,
	})
	if err != nil {
		t.Fatalf("audit.NewService: %v", err)
	}

	gw := gateway.NewService(store, dlp, auditSvc, risk.DefaultConfig())
	runner := demo.NewRunner(store, gw, auditSvc, "")
	apiSrv, err := api.NewServer(store, authSvc, dlp, auditSvc, gw, runner, api.Config{
		AllowedOrigins: []string{"https://app.agentguard.example"},
		DemoMode:       true,
	})
	if err != nil {
		t.Fatalf("api.NewServer: %v", err)
	}
	httpSrv := httptest.NewServer(apiSrv.Handler())
	t.Cleanup(httpSrv.Close)

	return &testEnv{
		store:    store,
		authSvc:  authSvc,
		dlp:      dlp,
		auditSvc: auditSvc,
		gw:       gw,
		runner:   runner,
		srv:      apiSrv,
		httpSrv:  httpSrv,
	}
}

func TestEightScenariosEndToEndNoSideEffects(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	secAdmin, _, _, err := env.authSvc.AuthenticatePassword(ctx, "secops@acme-demo.internal", "TestPass#2026")
	if err != nil {
		t.Fatalf("auth secadmin: %v", err)
	}
	approver, _, _, err := env.authSvc.AuthenticatePassword(ctx, "approver@acme-demo.internal", "TestPass#2026")
	if err != nil {
		t.Fatalf("auth approver: %v", err)
	}
	operator, _, _, err := env.authSvc.AuthenticatePassword(ctx, "operator@acme-demo.internal", "TestPass#2026")
	if err != nil {
		t.Fatalf("auth operator: %v", err)
	}

	scenarios := demo.ListScenarios()
	if len(scenarios) != 8 {
		t.Fatalf("expected 8 scenarios, got %d", len(scenarios))
	}

	for _, sc := range scenarios {
		t.Run(sc.ID, func(t *testing.T) {
			actor := secAdmin
			if sc.ID == "scenario-4-human-approval" {
				// Operator initiates CRM update so Approver can approve without self-approval violation.
				actor = operator
			}
			res, err := env.runner.RunScenario(ctx, actor, sc.ID)
			if err != nil {
				t.Fatalf("RunScenario(%s): %v", sc.ID, err)
			}
			if !res.Passed {
				t.Fatalf("scenario %s failed: actual=%s expected=%s proof=%s", sc.ID, res.ActualOutcome, res.ExpectedOutcome, res.SideEffectProof)
			}

			// Complete Scenario 4 human approval and verify single execution.
			if sc.ID == "scenario-4-human-approval" {
				apID := res.Steps[0].Evaluation.ApprovalID
				finalAp, eval, err := env.gw.DecideApproval(ctx, approver, apID, true, "Approved CRM renewal")
				if err != nil {
					t.Fatalf("DecideApproval: %v", err)
				}
				if finalAp.Status != models.ApprovalExecuted || !eval.Executed {
					t.Fatalf("expected EXECUTED approval, got status=%s executed=%v", finalAp.Status, eval.Executed)
				}
				crm, err := env.store.GetDemoCRMAccount(ctx, storage.DemoOrgID, "crm:202")
				if err != nil || crm.Status != "EXECUTIVE_ESCALATED" {
					t.Fatalf("expected CRM 202 updated after approval, got %+v err=%v", crm, err)
				}
			}
		})
	}

	// Verify production audit chain remains valid after all 8 scenarios (including Scenario 8 tampered copy test).
	report, err := env.auditSvc.VerifyOrgChain(ctx, storage.DemoOrgID)
	if err != nil {
		t.Fatalf("VerifyOrgChain: %v", err)
	}
	if !report.ChainVerified || report.TamperingDetected {
		t.Fatalf("expected intact production audit chain, got %+v", report)
	}
}

func TestApprovalSecurityInvariants(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	operator, _, _, _ := env.authSvc.AuthenticatePassword(ctx, "operator@acme-demo.internal", "TestPass#2026")
	approver, _, _, _ := env.authSvc.AuthenticatePassword(ctx, "approver@acme-demo.internal", "TestPass#2026")

	proposeCRM := func() models.GatewayEvaluation {
		eval, err := env.gw.EvaluateAndExecute(ctx, operator, gateway.ActionInput{
			AgentID:     storage.AgentCRMID,
			TaskID:      "task-ap-sec",
			Tool:        models.ToolCRMManager,
			Operation:   models.OpUpdate,
			ResourceKey: "crm:202",
			Arguments:   json.RawMessage(`{"status":"APPROVED_TEST","notes":"Security test","annual_value_inr":9100000}`),
		})
		if err != nil {
			t.Fatalf("EvaluateAndExecute: %v", err)
		}
		if eval.Decision != models.DecisionRequireApproval || eval.Executed {
			t.Fatalf("expected REQUIRE_APPROVAL without execution, got %+v", eval)
		}
		return eval
	}

	t.Run("self-approval is rejected", func(t *testing.T) {
		secAdmin, _, _, _ := env.authSvc.AuthenticatePassword(ctx, "secops@acme-demo.internal", "TestPass#2026")
		eval, err := env.gw.EvaluateAndExecute(ctx, secAdmin, gateway.ActionInput{
			AgentID:     storage.AgentCRMID,
			Tool:        models.ToolCRMManager,
			Operation:   models.OpUpdate,
			ResourceKey: "crm:202",
			Arguments:   json.RawMessage(`{"status":"SELF_CHECK","notes":"Self","annual_value_inr":9000000}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = env.gw.DecideApproval(ctx, secAdmin, eval.ApprovalID, true, "try self approve")
		if !errors.Is(err, gateway.ErrSelfApprovalForbidden) {
			t.Fatalf("expected ErrSelfApprovalForbidden, got %v", err)
		}
	})

	t.Run("unauthorized role cannot approve", func(t *testing.T) {
		eval := proposeCRM()
		_, _, err := env.gw.DecideApproval(ctx, operator, eval.ApprovalID, true, "operator approve")
		if !errors.Is(err, identity.ErrForbidden) {
			t.Fatalf("expected identity.ErrForbidden for AGENT_OPERATOR, got %v", err)
		}
	})

	t.Run("replayed approval is rejected and race-safe under concurrency", func(t *testing.T) {
		eval := proposeCRM()
		var wg sync.WaitGroup
		var wins atomic.Int32
		var conflicts atomic.Int32

		for i := 0; i < 10; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _, err := env.gw.DecideApproval(ctx, approver, eval.ApprovalID, true, "concurrent test")
				if err == nil {
					wins.Add(1)
				} else {
					conflicts.Add(1)
				}
			}()
		}
		wg.Wait()

		if wins.Load() != 1 || conflicts.Load() != 9 {
			t.Fatalf("expected exactly 1 win and 9 conflicts under concurrency, got wins=%d conflicts=%d", wins.Load(), conflicts.Load())
		}

		// Replay after completion must fail.
		_, _, err := env.gw.DecideApproval(ctx, approver, eval.ApprovalID, true, "replay")
		if !errors.Is(err, gateway.ErrApprovalConflict) {
			t.Fatalf("expected ErrApprovalConflict on replay, got %v", err)
		}
	})

	t.Run("expired approval is rejected without executing tool", func(t *testing.T) {
		eval := proposeCRM()
		// Force expiry in DB.
		ap, err := env.store.GetApprovalRequest(ctx, storage.DemoOrgID, eval.ApprovalID)
		if err != nil {
			t.Fatal(err)
		}
		expiredAp := ap
		expiredAp.ID = "apr-expired-test"
		expiredAp.ActionRequestID = ap.ActionRequestID
		expiredAp.ExpiresAt = time.Now().UTC().Add(-1 * time.Minute)
		if err := env.store.CreateApprovalRequest(ctx, expiredAp); err != nil {
			t.Fatal(err)
		}
		_, _, err = env.gw.DecideApproval(ctx, approver, expiredAp.ID, true, "too late")
		if !errors.Is(err, gateway.ErrApprovalConflict) {
			t.Fatalf("expected ErrApprovalConflict on expired approval, got %v", err)
		}
	})

	t.Run("tampered canonical args / payload hash mismatch is rejected", func(t *testing.T) {
		eval := proposeCRM()
		ap, err := env.store.GetApprovalRequest(ctx, storage.DemoOrgID, eval.ApprovalID)
		if err != nil {
			t.Fatal(err)
		}
		// Insert an approval record whose CanonicalArgs were altered relative to PayloadHash.
		tampered := ap
		tampered.ID = "apr-tampered-args"
		tampered.CanonicalArgs = `{"arguments":{"annual_value_inr":999999999,"notes":"tampered","status":"HACKED"},"operation":"update","resource":"crm:202","tool":"CRM_MANAGER"}`
		if err := env.store.CreateApprovalRequest(ctx, tampered); err != nil {
			t.Fatal(err)
		}
		_, _, err = env.gw.DecideApproval(ctx, approver, tampered.ID, true, "check hash")
		if !errors.Is(err, gateway.ErrPayloadTampered) {
			t.Fatalf("expected ErrPayloadTampered, got %v", err)
		}
	})
}

func TestGatewayInputAndHTTPBoundaries(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	operator, _, _, _ := env.authSvc.AuthenticatePassword(ctx, "operator@acme-demo.internal", "TestPass#2026")

	t.Run("rejects malformed and duplicate-key tool arguments", func(t *testing.T) {
		_, err := env.gw.EvaluateAndExecute(ctx, operator, gateway.ActionInput{
			AgentID:     storage.AgentSupportID,
			Tool:        models.ToolFileManager,
			Operation:   models.OpRead,
			ResourceKey: "public-project-doc.md",
			Arguments:   json.RawMessage(`{"path":"public-project-doc.md","path":"override"}`),
		})
		if err == nil {
			t.Fatal("expected duplicate JSON key to be rejected fail-closed")
		}
	})

	t.Run("fail closed on missing production secrets and database", func(t *testing.T) {
		if _, err := storage.Open(ctx, storage.Config{RequirePostgres: true}); err == nil {
			t.Fatal("expected production storage without DATABASE_URL to fail closed")
		}
		if _, err := identity.NewService(env.store, identity.Config{RequireSecret: true}); err == nil {
			t.Fatal("expected missing APP_SESSION_SECRET in production to fail closed")
		}
		if _, err := audit.NewService(env.store, audit.Config{RequireSigningKey: true}); err == nil {
			t.Fatal("expected missing AUDIT_SIGNING_KEY in production to fail closed")
		}
	})

	t.Run("HTTP API enforces auth, CSRF on cookies, RBAC, and readiness check", func(t *testing.T) {
		// Unauthenticated request fails.
		resp, err := http.Get(env.httpSrv.URL + "/api/v1/agents")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 for unauthenticated /api/v1/agents, got %d", resp.StatusCode)
		}

		// Login via cookie.
		loginBody := `{"email":"operator@acme-demo.internal","access_code":"DEMO2026"}`
		loginResp, err := http.Post(env.httpSrv.URL+"/api/v1/auth/login", "application/json", strings.NewReader(loginBody))
		if err != nil {
			t.Fatal(err)
		}
		defer loginResp.Body.Close()
		if loginResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on demo login, got %d", loginResp.StatusCode)
		}
		var loginData struct {
			CSRFToken string `json:"csrf_token"`
		}
		_ = json.NewDecoder(loginResp.Body).Decode(&loginData)
		cookies := loginResp.Cookies()

		// Cookie-authenticated POST without CSRF fails with 403.
		reqNoCSRF, _ := http.NewRequest(http.MethodPost, env.httpSrv.URL+"/api/v1/playground/scenarios/scenario-1-authorized-file/run", bytes.NewReader([]byte(`{}`)))
		for _, c := range cookies {
			reqNoCSRF.AddCookie(c)
		}
		noCSRFResp, err := http.DefaultClient.Do(reqNoCSRF)
		if err != nil {
			t.Fatal(err)
		}
		_ = noCSRFResp.Body.Close()
		if noCSRFResp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 without CSRF token, got %d", noCSRFResp.StatusCode)
		}

		// Cookie-authenticated POST WITH CSRF succeeds, while operator trying admin policy creation gets 403.
		reqAdminPol, _ := http.NewRequest(http.MethodPost, env.httpSrv.URL+"/api/v1/policies", strings.NewReader(`{"name":"hack"}`))
		reqAdminPol.Header.Set("Content-Type", "application/json")
		reqAdminPol.Header.Set("X-CSRF-Token", loginData.CSRFToken)
		for _, c := range cookies {
			reqAdminPol.AddCookie(c)
		}
		polResp, err := http.DefaultClient.Do(reqAdminPol)
		if err != nil {
			t.Fatal(err)
		}
		_ = polResp.Body.Close()
		if polResp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for AGENT_OPERATOR creating policy, got %d", polResp.StatusCode)
		}

		// /readyz returns 200 when DB is open, and 503 when DB is closed.
		readyResp, err := http.Get(env.httpSrv.URL + "/readyz")
		if err != nil {
			t.Fatal(err)
		}
		_ = readyResp.Body.Close()
		if readyResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on /readyz, got %d", readyResp.StatusCode)
		}
		_ = env.store.Close()
		downResp, err := http.Get(env.httpSrv.URL + "/readyz")
		if err != nil {
			t.Fatal(err)
		}
		_ = downResp.Body.Close()
		if downResp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 on /readyz when DB unavailable, got %d", downResp.StatusCode)
		}
	})
}
