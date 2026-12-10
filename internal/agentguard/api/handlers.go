// Copyright 2026 AgentGuard Contributors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/luckyPipewrench/pipelock/internal/agentguard/demo"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/gateway"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/identity"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/models"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/storage"
)

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"service": "agentguard",
		"time":    time.Now().UTC(),
	})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	dbErr := s.store.Ping(ctx)
	ready := dbErr == nil && s.dlp != nil && s.auditSvc != nil && s.gw != nil
	status := http.StatusOK
	if !ready {
		status = http.StatusServiceUnavailable
	}
	resp := map[string]any{
		"ready":      ready,
		"storage":    dbErr == nil,
		"dialect":    s.store.Dialect(),
		"dlp":        s.dlp != nil,
		"audit":      s.auditSvc != nil,
		"signerMode": s.auditSvc.SignerMode(),
	}
	if dbErr != nil {
		resp["storage_error"] = "database unreachable"
	}
	writeJSON(w, status, resp)
}

func (s *Server) handleAuthConfig(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"demo_mode":          s.cfg.DemoMode,
		"demo_code_required": s.cfg.DemoMode && s.authSvc.DemoCodeRequired(),
		"llm_configured":     s.runner.LLMConfigured(),
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email      string `json:"email"`
		Password   string `json:"password"`
		AccessCode string `json:"access_code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	var authCtx models.AuthContext
	var token, csrf string
	var err error

	if strings.TrimSpace(req.Password) != "" {
		authCtx, token, csrf, err = s.authSvc.AuthenticatePassword(r.Context(), req.Email, req.Password)
	} else if s.cfg.DemoMode {
		authCtx, token, csrf, err = s.authSvc.AuthenticateDemoCode(r.Context(), req.AccessCode, req.Email)
	} else {
		err = identity.ErrInvalidCredentials
	}
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	isHTTPS := s.cfg.SecureCookies || r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPS,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   12 * 3600,
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"user":           authCtx,
		"token":          token,
		"csrf_token":     csrf,
		"demo_mode":      s.cfg.DemoMode,
		"llm_configured": s.runner.LLMConfigured(),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	isHTTPS := s.cfg.SecureCookies || r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPS,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	org, _ := s.store.GetOrganisation(r.Context(), authCtx.OrgID)
	writeJSON(w, http.StatusOK, map[string]any{
		"user":           authCtx,
		"organisation":   org,
		"csrf_token":     csrfFromContext(r.Context()),
		"demo_mode":      s.cfg.DemoMode,
		"llm_configured": s.runner.LLMConfigured(),
		"signer_mode":    s.auditSvc.SignerMode(),
		"public_key_hex": s.auditSvc.PublicKeyHex(),
	})
}

func (s *Server) handleDashboardSummary(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	sum, err := s.store.GetDashboardSummary(r.Context(), authCtx.OrgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load dashboard summary")
		return
	}
	recentEvents, _ := s.store.ListAuditEvents(r.Context(), authCtx.OrgID, 12, false)
	recentAlerts, _ := s.store.ListSecurityAlerts(r.Context(), authCtx.OrgID, 8)
	writeJSON(w, http.StatusOK, map[string]any{
		"summary":       sum,
		"recent_events": recentEvents,
		"recent_alerts": recentAlerts,
	})
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	users, err := s.store.ListUsers(r.Context(), authCtx.OrgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list users")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) handleListResources(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	res, err := s.store.ListResources(r.Context(), authCtx.OrgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list resources")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"resources": res})
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	agents, err := s.store.ListAgents(r.Context(), authCtx.OrgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list agents")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": agents})
}

func (s *Server) handleCreateAgent(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	var req struct {
		Name             string   `json:"name"`
		Description      string   `json:"description"`
		OwnerUserID      string   `json:"owner_user_id"`
		AssignedPolicies []string `json:"assigned_policies"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "agent name is required")
		return
	}
	ownerID := strings.TrimSpace(req.OwnerUserID)
	if ownerID == "" {
		ownerID = authCtx.UserID
	}
	if _, err := s.store.GetUserByID(r.Context(), authCtx.OrgID, ownerID); err != nil {
		writeError(w, http.StatusBadRequest, "owner_user_id not found in organisation")
		return
	}
	if req.AssignedPolicies == nil {
		req.AssignedPolicies = []string{}
	}
	a := models.Agent{
		ID:               "agt-" + uuid.NewString()[:8],
		OrgID:            authCtx.OrgID,
		Name:             strings.TrimSpace(req.Name),
		Description:      strings.TrimSpace(req.Description),
		OwnerUserID:      ownerID,
		Status:           models.AgentActive,
		AssignedPolicies: req.AssignedPolicies,
		CreatedAt:        time.Now().UTC(),
	}
	if err := s.store.CreateAgent(r.Context(), a); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to register agent")
		return
	}
	s.gw.RecordGovernanceEvent(r.Context(), authCtx, a.ID, a.Name, models.OpCreate, "agent:"+a.ID, "Registered AI agent "+a.Name)
	created, _ := s.store.GetAgent(r.Context(), authCtx.OrgID, a.ID)
	writeJSON(w, http.StatusCreated, map[string]any{"agent": created})
}

func (s *Server) handleGetAgent(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	id := r.PathValue("id")
	a, err := s.store.GetAgent(r.Context(), authCtx.OrgID, id)
	if errors.Is(err, storage.ErrNotFound) {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to fetch agent")
		return
	}
	perms, _ := s.store.ListAgentPermissions(r.Context(), authCtx.OrgID, id)
	events, _ := s.store.ListAuditEvents(r.Context(), authCtx.OrgID, 100, false)
	var recent []models.AuditEvent
	for _, ev := range events {
		if ev.AgentID == id {
			recent = append(recent, ev)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"agent":       a,
		"permissions": perms,
		"activity":    recent,
	})
}

func (s *Server) handleUpdateAgent(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	id := r.PathValue("id")
	var req struct {
		Name             string   `json:"name"`
		Description      string   `json:"description"`
		OwnerUserID      string   `json:"owner_user_id"`
		AssignedPolicies []string `json:"assigned_policies"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	existing, err := s.store.GetAgent(r.Context(), authCtx.OrgID, id)
	if errors.Is(err, storage.ErrNotFound) {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to look up agent")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = existing.Name
	}
	desc := strings.TrimSpace(req.Description)
	if desc == "" {
		desc = existing.Description
	}
	owner := strings.TrimSpace(req.OwnerUserID)
	if owner == "" {
		owner = existing.OwnerUserID
	}
	policies := req.AssignedPolicies
	if policies == nil {
		policies = existing.AssignedPolicies
	}
	if err := s.store.UpdateAgent(r.Context(), authCtx.OrgID, id, name, desc, owner, policies); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update agent")
		return
	}
	updated, _ := s.store.GetAgent(r.Context(), authCtx.OrgID, id)
	writeJSON(w, http.StatusOK, map[string]any{"agent": updated})
}

func (s *Server) handleSuspendAgent(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	id := r.PathValue("id")
	a, err := s.store.GetAgent(r.Context(), authCtx.OrgID, id)
	if errors.Is(err, storage.ErrNotFound) {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}
	if err := s.store.SetAgentStatus(r.Context(), authCtx.OrgID, id, models.AgentSuspended); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to suspend agent")
		return
	}
	_ = s.store.RevokePendingApprovalsForAgent(r.Context(), authCtx.OrgID, id, "Revoked on agent suspension by "+authCtx.Email)
	s.gw.RecordGovernanceEvent(r.Context(), authCtx, a.ID, a.Name, "suspend", "agent:"+a.ID, "Agent suspended by "+authCtx.Email)
	updated, _ := s.store.GetAgent(r.Context(), authCtx.OrgID, id)
	writeJSON(w, http.StatusOK, map[string]any{"agent": updated})
}

func (s *Server) handleActivateAgent(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	id := r.PathValue("id")
	a, err := s.store.GetAgent(r.Context(), authCtx.OrgID, id)
	if errors.Is(err, storage.ErrNotFound) {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}
	if err := s.store.SetAgentStatus(r.Context(), authCtx.OrgID, id, models.AgentActive); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to activate agent")
		return
	}
	s.gw.RecordGovernanceEvent(r.Context(), authCtx, a.ID, a.Name, models.OpUpdate, "agent:"+a.ID, "Agent reactivated by "+authCtx.Email)
	updated, _ := s.store.GetAgent(r.Context(), authCtx.OrgID, id)
	writeJSON(w, http.StatusOK, map[string]any{"agent": updated})
}

func (s *Server) handleAddPermission(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	agentID := r.PathValue("id")
	if _, err := s.store.GetAgent(r.Context(), authCtx.OrgID, agentID); err != nil {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}
	var req struct {
		Tool        models.ToolName     `json:"tool"`
		Operation   models.Operation    `json:"operation"`
		ResourceKey string              `json:"resource_key"`
		Effect      models.PolicyEffect `json:"effect"`
		TTLMinutes  int                 `json:"ttl_minutes"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !req.Tool.Valid() || !req.Operation.Valid() || strings.TrimSpace(req.ResourceKey) == "" {
		writeError(w, http.StatusBadRequest, "valid tool, operation, and resource_key are required")
		return
	}
	if req.Effect == "" {
		req.Effect = models.EffectAllow
	}
	var exp *time.Time
	if req.TTLMinutes > 0 {
		t := time.Now().UTC().Add(time.Duration(req.TTLMinutes) * time.Minute)
		exp = &t
	}
	perm := models.AgentPermission{
		ID:          "perm-" + uuid.NewString()[:8],
		OrgID:       authCtx.OrgID,
		AgentID:     agentID,
		Tool:        req.Tool,
		Operation:   req.Operation,
		ResourceKey: strings.TrimSpace(req.ResourceKey),
		Effect:      req.Effect,
		ExpiresAt:   exp,
		CreatedAt:   time.Now().UTC(),
	}
	if err := s.store.AddAgentPermission(r.Context(), perm); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create permission")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"permission": perm})
}

func (s *Server) handleDeletePermission(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	permID := r.PathValue("permId")
	if err := s.store.DeleteAgentPermission(r.Context(), authCtx.OrgID, permID); errors.Is(err, storage.ErrNotFound) {
		writeError(w, http.StatusNotFound, "permission not found")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to revoke permission")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (s *Server) handleListPolicies(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	policies, err := s.store.ListPolicies(r.Context(), authCtx.OrgID, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list policies")
		return
	}
	perms, _ := s.store.ListAgentPermissions(r.Context(), authCtx.OrgID, "")
	writeJSON(w, http.StatusOK, map[string]any{
		"policies":          policies,
		"agent_permissions": perms,
	})
}

func (s *Server) handleCreatePolicy(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	var pol models.PolicyRule
	if err := decodeJSON(r, &pol); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(pol.Name) == "" {
		writeError(w, http.StatusBadRequest, "policy name is required")
		return
	}
	if pol.ID == "" {
		pol.ID = "pol-" + uuid.NewString()[:8]
	}
	pol.OrgID = authCtx.OrgID
	pol.Enabled = true
	saved, err := s.store.SavePolicy(r.Context(), pol, authCtx.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save policy")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"policy": saved})
}

func (s *Server) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	p, err := s.store.GetPolicy(r.Context(), authCtx.OrgID, r.PathValue("id"))
	if errors.Is(err, storage.ErrNotFound) {
		writeError(w, http.StatusNotFound, "policy not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to fetch policy")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policy": p})
}

func (s *Server) handleUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	id := r.PathValue("id")
	if _, err := s.store.GetPolicy(r.Context(), authCtx.OrgID, id); errors.Is(err, storage.ErrNotFound) {
		writeError(w, http.StatusNotFound, "policy not found")
		return
	}
	var pol models.PolicyRule
	if err := decodeJSON(r, &pol); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pol.ID = id
	pol.OrgID = authCtx.OrgID
	saved, err := s.store.SavePolicy(r.Context(), pol, authCtx.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update policy")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policy": saved})
}

func (s *Server) handleDisablePolicy(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	saved, err := s.store.DisablePolicy(r.Context(), authCtx.OrgID, r.PathValue("id"), authCtx.UserID)
	if errors.Is(err, storage.ErrNotFound) {
		writeError(w, http.StatusNotFound, "policy not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to disable policy")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policy": saved})
}

func (s *Server) handleEvaluateAction(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	var in gateway.ActionInput
	if err := decodeJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.gw.EvaluateOnly(r.Context(), authCtx, in)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleExecuteAction(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	var in gateway.ActionInput
	if err := decodeJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.gw.EvaluateAndExecute(r.Context(), authCtx, in)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	_ = s.store.ExpireStaleApprovals(r.Context(), authCtx.OrgID, time.Now().UTC())
	status := models.ApprovalStatus(strings.TrimSpace(r.URL.Query().Get("status")))
	list, err := s.store.ListApprovalRequests(r.Context(), authCtx.OrgID, status)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list approvals")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"approvals": list})
}

func (s *Server) handleListPendingApprovals(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	_ = s.store.ExpireStaleApprovals(r.Context(), authCtx.OrgID, time.Now().UTC())
	list, err := s.store.ListApprovalRequests(r.Context(), authCtx.OrgID, models.ApprovalPending)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list pending approvals")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"approvals": list})
}

func (s *Server) handleDecideApproval(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	id := r.PathValue("id")
	var req struct {
		Decision string `json:"decision"` // "APPROVE" or "REJECT"
		Note     string `json:"note"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	dec := strings.ToUpper(strings.TrimSpace(req.Decision))
	if dec != "APPROVE" && dec != "REJECT" {
		writeError(w, http.StatusBadRequest, "decision must be APPROVE or REJECT")
		return
	}
	ap, eval, err := s.gw.DecideApproval(r.Context(), authCtx, id, dec == "APPROVE", strings.TrimSpace(req.Note))
	if errors.Is(err, storage.ErrNotFound) {
		writeError(w, http.StatusNotFound, "approval request not found")
		return
	}
	if errors.Is(err, gateway.ErrSelfApprovalForbidden) || errors.Is(err, identity.ErrForbidden) {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	if errors.Is(err, gateway.ErrApprovalConflict) || errors.Is(err, gateway.ErrPayloadTampered) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"approval":   ap,
		"evaluation": eval,
	})
}

func (s *Server) handleListActivity(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	events, err := s.store.ListAuditEvents(r.Context(), authCtx.OrgID, 250, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load activity")
		return
	}
	qAgent := strings.TrimSpace(r.URL.Query().Get("agent_id"))
	qDecision := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("decision")))
	qTool := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("tool")))
	qSearch := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))

	var filtered []models.AuditEvent
	for _, ev := range events {
		if qAgent != "" && ev.AgentID != qAgent {
			continue
		}
		if qDecision != "" && string(ev.Decision) != qDecision {
			continue
		}
		if qTool != "" && string(ev.Tool) != qTool {
			continue
		}
		if qSearch != "" {
			hay := strings.ToLower(ev.AgentName + " " + ev.Resource + " " + ev.DecisionReason + " " + string(ev.Tool) + " " + ev.UserEmail)
			if !strings.Contains(hay, qSearch) {
				continue
			}
		}
		filtered = append(filtered, ev)
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": filtered})
}

func (s *Server) handleListAlerts(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	alerts, err := s.store.ListSecurityAlerts(r.Context(), authCtx.OrgID, 150)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list security alerts")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"alerts": alerts})
}

func (s *Server) handleMonitoringSummary(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	sum, err := s.store.GetDashboardSummary(r.Context(), authCtx.OrgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load monitoring summary")
		return
	}
	writeJSON(w, http.StatusOK, sum)
}

func (s *Server) handleEventStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	authCtx := authFromContext(r.Context())
	subID := "sse-" + uuid.NewString()
	ch := s.gw.Subscribe(subID)
	defer s.gw.Unsubscribe(subID)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	_, _ = fmt.Fprintf(w, "event: connected\ndata: {\"status\":\"connected\"}\n\n")
	flusher.Flush()

	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			_, _ = fmt.Fprintf(w, ": heartbeat\n\n")
			flusher.Flush()
		case ev, open := <-ch:
			if !open {
				return
			}
			if ev.OrgID != authCtx.OrgID {
				continue
			}
			b, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, string(b))
			flusher.Flush()
		}
	}
}

func (s *Server) handleListAuditEvents(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	events, err := s.store.ListAuditEvents(r.Context(), authCtx.OrgID, 500, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list audit events")
		return
	}
	checkpoints, _ := s.store.ListAuditCheckpoints(r.Context(), authCtx.OrgID)
	writeJSON(w, http.StatusOK, map[string]any{
		"events":         events,
		"checkpoints":    checkpoints,
		"signer_mode":    s.auditSvc.SignerMode(),
		"public_key_hex": s.auditSvc.PublicKeyHex(),
	})
}

func (s *Server) handleVerifyAudit(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	report, err := s.auditSvc.VerifyOrgChain(r.Context(), authCtx.OrgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "audit verification failed")
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleExportAudit(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	events, err := s.store.ListAuditEvents(r.Context(), authCtx.OrgID, 5000, true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to export audit events")
		return
	}
	checkpoints, _ := s.store.ListAuditCheckpoints(r.Context(), authCtx.OrgID)
	report, _ := s.auditSvc.VerifyOrgChain(r.Context(), authCtx.OrgID)

	w.Header().Set("Content-Disposition", `attachment; filename="agentguard-audit-export.json"`)
	writeJSON(w, http.StatusOK, map[string]any{
		"exported_at":    time.Now().UTC(),
		"org_id":         authCtx.OrgID,
		"verification":   report,
		"public_key_hex": s.auditSvc.PublicKeyHex(),
		"checkpoints":    checkpoints,
		"events":         events,
	})
}

func (s *Server) handleListScenarios(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"scenarios":      demo.ListScenarios(),
		"llm_configured": s.runner.LLMConfigured(),
	})
}

func (s *Server) handleRunScenario(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	id := r.PathValue("id")
	res, err := s.runner.RunScenario(r.Context(), authCtx, id)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleRunPrompt(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	var req struct {
		AgentID string `json:"agent_id"`
		Prompt  string `json:"prompt"`
		UseLLM  bool   `json:"use_llm"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	prop, eval, err := s.runner.RunCustomPrompt(r.Context(), authCtx, req.AgentID, req.Prompt, req.UseLLM)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"proposal":   prop,
		"evaluation": eval,
	})
}

func (s *Server) handleGetDemoState(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	files, _ := s.store.ListDemoFiles(r.Context(), authCtx.OrgID)
	outbox, _ := s.store.ListDemoOutboxEmails(r.Context(), authCtx.OrgID)
	crm, _ := s.store.GetDemoCRMAccount(r.Context(), authCtx.OrgID, "crm:202")
	writeJSON(w, http.StatusOK, map[string]any{
		"files":   files,
		"outbox":  outbox,
		"crm_202": crm,
	})
}

func (s *Server) handleResetDemo(w http.ResponseWriter, r *http.Request) {
	authCtx := authFromContext(r.Context())
	if err := storage.ResetDemoData(r.Context(), s.store, ""); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to reset demo data")
		return
	}
	s.dlp.ClearSessionProvenance(authCtx.OrgID)
	s.gw.RecordGovernanceEvent(r.Context(), authCtx, "system", "AGENTGUARD", models.OpUpdate, "demo:state", "Demo environment synthetic state reset by "+authCtx.Email+" (audit history preserved)")
	writeJSON(w, http.StatusOK, map[string]string{"status": "reset_complete"})
}
