// Copyright 2026 AgentGuard Contributors
// SPDX-License-Identifier: Apache-2.0

// Package api exposes AGENTGUARD's versioned REST API, SSE stream, health/readiness
// probes, security middleware, and embedded React administrator dashboard.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/luckyPipewrench/pipelock/internal/agentguard/audit"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/data_protection"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/demo"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/gateway"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/identity"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/models"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/storage"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/webassets"
)

const (
	sessionCookieName = "agentguard_session"
	csrfHeaderName    = "X-CSRF-Token"
	maxJSONBodyBytes  = 256 * 1024 // 256 KiB
)

type ctxKey int

const (
	ctxAuthKey ctxKey = iota
	ctxCSRFKey
	ctxCookieAuthKey
)

// Config configures the HTTP API server.
type Config struct {
	AllowedOrigins []string
	DemoMode       bool
	SecureCookies  bool
	RatePerSecond  float64
	RateBurst      int
}

// Server serves the AGENTGUARD API and embedded SPA.
type Server struct {
	store    *storage.Store
	authSvc  *identity.Service
	dlp      *data_protection.Engine
	auditSvc *audit.Service
	gw       *gateway.Service
	runner   *demo.Runner
	cfg      Config
	spaFS    fs.FS
	mux      *http.ServeMux

	limiterMu sync.Mutex
	limiters  map[string]*rate.Limiter
}

// NewServer builds the HTTP handler tree with all security middleware.
func NewServer(
	store *storage.Store,
	authSvc *identity.Service,
	dlp *data_protection.Engine,
	auditSvc *audit.Service,
	gw *gateway.Service,
	runner *demo.Runner,
	cfg Config,
) (*Server, error) {
	if cfg.RatePerSecond <= 0 {
		cfg.RatePerSecond = 25
	}
	if cfg.RateBurst <= 0 {
		cfg.RateBurst = 60
	}
	spa, err := webassets.Dist()
	if err != nil {
		return nil, fmt.Errorf("load embedded web assets: %w", err)
	}
	s := &Server{
		store:    store,
		authSvc:  authSvc,
		dlp:      dlp,
		auditSvc: auditSvc,
		gw:       gw,
		runner:   runner,
		cfg:      cfg,
		spaFS:    spa,
		mux:      http.NewServeMux(),
		limiters: make(map[string]*rate.Limiter),
	}
	s.registerRoutes()
	return s, nil
}

// Handler returns the root http.Handler wrapped with security headers, CORS, and rate limiting.
func (s *Server) Handler() http.Handler {
	return s.securityHeadersMiddleware(s.corsMiddleware(s.rateLimitMiddleware(s.mux)))
}

func (s *Server) registerRoutes() {
	// Public health/readiness endpoints.
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /readyz", s.handleReadyz)

	// Authentication.
	s.mux.HandleFunc("GET /api/v1/auth/config", s.handleAuthConfig)
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	s.mux.Handle("GET /api/v1/auth/me", s.requireAuth("", s.handleMe))

	// Dashboard.
	s.mux.Handle("GET /api/v1/dashboard/summary", s.requireAuth(identity.CapViewDashboard, s.handleDashboardSummary))
	s.mux.Handle("GET /api/v1/users", s.requireAuth(identity.CapViewDashboard, s.handleListUsers))
	s.mux.Handle("GET /api/v1/resources", s.requireAuth(identity.CapViewDashboard, s.handleListResources))

	// Agents.
	s.mux.Handle("GET /api/v1/agents", s.requireAuth(identity.CapViewDashboard, s.handleListAgents))
	s.mux.Handle("POST /api/v1/agents", s.requireAuth(identity.CapManageAgents, s.handleCreateAgent))
	s.mux.Handle("GET /api/v1/agents/{id}", s.requireAuth(identity.CapViewDashboard, s.handleGetAgent))
	s.mux.Handle("PATCH /api/v1/agents/{id}", s.requireAuth(identity.CapManageAgents, s.handleUpdateAgent))
	s.mux.Handle("POST /api/v1/agents/{id}/suspend", s.requireAuth(identity.CapManageAgents, s.handleSuspendAgent))
	s.mux.Handle("POST /api/v1/agents/{id}/activate", s.requireAuth(identity.CapManageAgents, s.handleActivateAgent))
	s.mux.Handle("POST /api/v1/agents/{id}/permissions", s.requireAuth(identity.CapManagePolicies, s.handleAddPermission))
	s.mux.Handle("DELETE /api/v1/agents/{id}/permissions/{permId}", s.requireAuth(identity.CapManagePolicies, s.handleDeletePermission))

	// Policies.
	s.mux.Handle("GET /api/v1/policies", s.requireAuth(identity.CapViewDashboard, s.handleListPolicies))
	s.mux.Handle("POST /api/v1/policies", s.requireAuth(identity.CapManagePolicies, s.handleCreatePolicy))
	s.mux.Handle("GET /api/v1/policies/{id}", s.requireAuth(identity.CapViewDashboard, s.handleGetPolicy))
	s.mux.Handle("PUT /api/v1/policies/{id}", s.requireAuth(identity.CapManagePolicies, s.handleUpdatePolicy))
	s.mux.Handle("POST /api/v1/policies/{id}/disable", s.requireAuth(identity.CapManagePolicies, s.handleDisablePolicy))

	// Action Gateway.
	s.mux.Handle("POST /api/v1/actions/evaluate", s.requireAuth(identity.CapEvaluateAction, s.handleEvaluateAction))
	s.mux.Handle("POST /api/v1/actions/execute", s.requireAuth(identity.CapEvaluateAction, s.handleExecuteAction))

	// Approvals.
	s.mux.Handle("GET /api/v1/approvals", s.requireAuth(identity.CapViewDashboard, s.handleListApprovals))
	s.mux.Handle("GET /api/v1/approvals/pending", s.requireAuth(identity.CapViewDashboard, s.handleListPendingApprovals))
	s.mux.Handle("POST /api/v1/approvals/{id}/decision", s.requireAuth(identity.CapDecideApproval, s.handleDecideApproval))

	// Monitoring & SSE Stream.
	s.mux.Handle("GET /api/v1/activity", s.requireAuth(identity.CapViewAudit, s.handleListActivity))
	s.mux.Handle("GET /api/v1/security/alerts", s.requireAuth(identity.CapViewAudit, s.handleListAlerts))
	s.mux.Handle("GET /api/v1/monitoring/summary", s.requireAuth(identity.CapViewDashboard, s.handleMonitoringSummary))
	s.mux.Handle("GET /api/v1/events/stream", s.requireAuth(identity.CapViewAudit, s.handleEventStream))

	// Audit & Verification.
	s.mux.Handle("GET /api/v1/audit/events", s.requireAuth(identity.CapViewAudit, s.handleListAuditEvents))
	s.mux.Handle("POST /api/v1/audit/verify", s.requireAuth(identity.CapVerifyAudit, s.handleVerifyAudit))
	s.mux.Handle("GET /api/v1/audit/export", s.requireAuth(identity.CapViewAudit, s.handleExportAudit))

	// Security Playground & Synthetic Demo State.
	s.mux.Handle("GET /api/v1/playground/scenarios", s.requireAuth(identity.CapViewDashboard, s.handleListScenarios))
	s.mux.Handle("POST /api/v1/playground/scenarios/{id}/run", s.requireAuth(identity.CapRunPlayground, s.handleRunScenario))
	s.mux.Handle("POST /api/v1/playground/prompt", s.requireAuth(identity.CapRunPlayground, s.handleRunPrompt))
	s.mux.Handle("GET /api/v1/demo/state", s.requireAuth(identity.CapViewDashboard, s.handleGetDemoState))
	s.mux.Handle("POST /api/v1/demo/reset", s.requireAuth(identity.CapResetDemo, s.handleResetDemo))

	// Embedded React SPA fallback.
	s.mux.HandleFunc("/", s.handleSPA)
}

func (s *Server) requireAuth(cap identity.Capability, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := ""
		usedCookie := false
		if authz := r.Header.Get("Authorization"); strings.HasPrefix(authz, "Bearer ") {
			token = strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
		} else if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
			token = c.Value
			usedCookie = true
		}

		if token == "" {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}

		authCtx, csrfToken, err := s.authSvc.VerifySession(r.Context(), token)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "invalid or expired session")
			return
		}

		// CSRF check for cookie-authenticated state-changing requests.
		if usedCookie && isMutatingMethod(r.Method) {
			supplied := r.Header.Get(csrfHeaderName)
			if supplied == "" || subtle.ConstantTimeCompare([]byte(supplied), []byte(csrfToken)) != 1 {
				writeError(w, http.StatusForbidden, "CSRF validation failed")
				return
			}
		}

		if cap != "" && !identity.HasCapability(authCtx.Role, cap) {
			writeError(w, http.StatusForbidden, "insufficient role permissions")
			return
		}

		ctx := context.WithValue(r.Context(), ctxAuthKey, authCtx)
		ctx = context.WithValue(ctx, ctxCSRFKey, csrfToken)
		ctx = context.WithValue(ctx, ctxCookieAuthKey, usedCookie)
		next(w, r.WithContext(ctx))
	})
}

func authFromContext(ctx context.Context) models.AuthContext {
	v, _ := ctx.Value(ctxAuthKey).(models.AuthContext)
	return v
}

func csrfFromContext(ctx context.Context) string {
	v, _ := ctx.Value(ctxCSRFKey).(string)
	return v
}

func isMutatingMethod(m string) bool {
	return m == http.MethodPost || m == http.MethodPut || m == http.MethodPatch || m == http.MethodDelete
}

func (s *Server) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && s.isOriginAllowed(origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-CSRF-Token")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			w.Header().Set("Vary", "Origin")
		}
		if r.Method == http.MethodOptions {
			if origin != "" && !s.isOriginAllowed(origin) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) isOriginAllowed(origin string) bool {
	if len(s.cfg.AllowedOrigins) == 0 {
		return false
	}
	for _, allowed := range s.cfg.AllowedOrigins {
		if strings.EqualFold(strings.TrimSpace(allowed), strings.TrimSpace(origin)) {
			return true
		}
	}
	return false
}

func (s *Server) rateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			next.ServeHTTP(w, r)
			return
		}
		ip := clientIP(r)
		lim := s.getLimiter(ip)
		if !lim.Allow() {
			writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) getLimiter(ip string) *rate.Limiter {
	s.limiterMu.Lock()
	defer s.limiterMu.Unlock()
	if l, ok := s.limiters[ip]; ok {
		return l
	}
	if len(s.limiters) > 4096 {
		s.limiters = make(map[string]*rate.Limiter)
	}
	l := rate.NewLimiter(rate.Limit(s.cfg.RatePerSecond), s.cfg.RateBurst)
	s.limiters[ip] = l
	return l
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeError(w, http.StatusNotFound, "API endpoint not found")
		return
	}
	clean := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if clean == "" {
		clean = "index.html"
	}
	f, err := s.spaFS.Open(clean)
	if err != nil {
		// SPA client-side route fallback to index.html.
		clean = "index.html"
		f, err = s.spaFS.Open(clean)
		if err != nil {
			http.NotFound(w, r)
			return
		}
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || stat.IsDir() {
		f2, err2 := s.spaFS.Open("index.html")
		if err2 != nil {
			http.NotFound(w, r)
			return
		}
		defer f2.Close()
		rs, ok := f2.(io.ReadSeeker)
		if !ok {
			http.NotFound(w, r)
			return
		}
		http.ServeContent(w, r, "index.html", time.Time{}, rs)
		return
	}
	rs, ok := f.(io.ReadSeeker)
	if !ok {
		http.NotFound(w, r)
		return
	}
	http.ServeContent(w, r, clean, stat.ModTime(), rs)
}

func decodeJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return errors.New("request body is required")
	}
	limited := io.LimitReader(r.Body, maxJSONBodyBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return errors.New("failed to read request body")
	}
	if len(raw) > maxJSONBodyBytes {
		return errors.New("request body exceeds 256 KiB limit")
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON payload: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{
		"error":  msg,
		"status": status,
	})
}
