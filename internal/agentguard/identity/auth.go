// Copyright 2026 AgentGuard Contributors
// SPDX-License-Identifier: Apache-2.0

// Package identity provides server-side authentication, HMAC-SHA256 signed
// session tokens, CSRF verification, and RBAC capability checks for AGENTGUARD.
package identity

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/luckyPipewrench/pipelock/internal/agentguard/models"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/storage"
)

var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrUnauthorized       = errors.New("authentication required")
	ErrForbidden          = errors.New("insufficient role permissions")
	ErrInvalidSession     = errors.New("invalid or expired session")
	ErrMissingSecret      = errors.New("APP_SESSION_SECRET is required in production mode")
)

// Capability enumerates server-side RBAC actions.
type Capability string

const (
	CapViewDashboard  Capability = "dashboard:view"
	CapManageAgents   Capability = "agents:manage"
	CapManagePolicies Capability = "policies:manage"
	CapEvaluateAction Capability = "actions:evaluate"
	CapDecideApproval Capability = "approvals:decide"
	CapViewAudit      Capability = "audit:view"
	CapVerifyAudit    Capability = "audit:verify"
	CapRunPlayground  Capability = "playground:run"
	CapResetDemo      Capability = "demo:reset"
)

var roleCapabilities = map[models.Role]map[Capability]bool{
	models.RoleOrgAdmin: {
		CapViewDashboard: true, CapManageAgents: true, CapManagePolicies: true,
		CapEvaluateAction: true, CapDecideApproval: true, CapViewAudit: true,
		CapVerifyAudit: true, CapRunPlayground: true, CapResetDemo: true,
	},
	models.RoleSecurityAdmin: {
		CapViewDashboard: true, CapManageAgents: true, CapManagePolicies: true,
		CapEvaluateAction: true, CapDecideApproval: true, CapViewAudit: true,
		CapVerifyAudit: true, CapRunPlayground: true, CapResetDemo: true,
	},
	models.RoleApprover: {
		CapViewDashboard: true, CapDecideApproval: true, CapViewAudit: true,
		CapVerifyAudit: true, CapRunPlayground: true,
	},
	models.RoleAgentOperator: {
		CapViewDashboard: true, CapEvaluateAction: true, CapViewAudit: true,
		CapRunPlayground: true,
	},
	models.RoleAuditor: {
		CapViewDashboard: true, CapViewAudit: true, CapVerifyAudit: true,
	},
}

// HasCapability reports whether role grants cap.
func HasCapability(role models.Role, cap Capability) bool {
	caps, ok := roleCapabilities[role]
	if !ok {
		return false
	}
	return caps[cap]
}

// SessionPayload is signed into the session token.
type SessionPayload struct {
	UserID    string      `json:"uid"`
	OrgID     string      `json:"oid"`
	Role      models.Role `json:"role"`
	SessionID string      `json:"sid"`
	CSRFToken string      `json:"csrf"`
	ExpiresAt int64       `json:"exp"`
}

// Service manages password authentication and session token signing/verification.
type Service struct {
	store          *storage.Store
	secret         []byte
	demoMode       bool
	demoAccessCode string
	sessionTTL     time.Duration
}

// Config configures the identity service.
type Config struct {
	SessionSecret  string
	RequireSecret  bool
	DemoMode       bool
	DemoAccessCode string
	SessionTTL     time.Duration
}

// NewService validates config and initializes the identity service.
func NewService(store *storage.Store, cfg Config) (*Service, error) {
	sec := strings.TrimSpace(cfg.SessionSecret)
	if sec == "" {
		if cfg.RequireSecret {
			return nil, ErrMissingSecret
		}
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return nil, fmt.Errorf("generate dev session secret: %w", err)
		}
		sec = hex.EncodeToString(buf)
	}
	ttl := cfg.SessionTTL
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	return &Service{
		store:          store,
		secret:         []byte(sec),
		demoMode:       cfg.DemoMode,
		demoAccessCode: strings.TrimSpace(cfg.DemoAccessCode),
		sessionTTL:     ttl,
	}, nil
}

// DemoCodeRequired reports whether DEMO_ACCESS_CODE is configured on the server.
func (s *Service) DemoCodeRequired() bool {
	return s.demoAccessCode != ""
}

// AuthenticatePassword verifies email + password against the stored bcrypt hash.
func (s *Service) AuthenticatePassword(ctx context.Context, email, password string) (models.AuthContext, string, string, error) {
	u, err := s.store.GetUserByEmail(ctx, strings.TrimSpace(email))
	if err != nil || !u.Active {
		return models.AuthContext{}, "", "", ErrInvalidCredentials
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)); err != nil {
		return models.AuthContext{}, "", "", ErrInvalidCredentials
	}
	return s.issueSession(u)
}

// AuthenticateDemoCode authenticates a demonstrator using DEMO_ACCESS_CODE (when DEMO_MODE is enabled)
// and binds them to an existing seeded user in the database.
func (s *Service) AuthenticateDemoCode(ctx context.Context, accessCode, email string) (models.AuthContext, string, string, error) {
	if !s.demoMode {
		return models.AuthContext{}, "", "", errors.New("demo login is disabled")
	}
	if s.demoAccessCode != "" {
		if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(accessCode)), []byte(s.demoAccessCode)) != 1 {
			return models.AuthContext{}, "", "", ErrInvalidCredentials
		}
	}
	targetEmail := strings.TrimSpace(email)
	if targetEmail == "" {
		targetEmail = "secops@acme-demo.internal"
	}
	u, err := s.store.GetUserByEmail(ctx, targetEmail)
	if err != nil || !u.Active {
		return models.AuthContext{}, "", "", ErrInvalidCredentials
	}
	return s.issueSession(u)
}

func (s *Service) issueSession(u models.User) (models.AuthContext, string, string, error) {
	sidBytes := make([]byte, 16)
	csrfBytes := make([]byte, 16)
	if _, err := rand.Read(sidBytes); err != nil {
		return models.AuthContext{}, "", "", err
	}
	if _, err := rand.Read(csrfBytes); err != nil {
		return models.AuthContext{}, "", "", err
	}
	sid := hex.EncodeToString(sidBytes)
	csrf := hex.EncodeToString(csrfBytes)
	exp := time.Now().UTC().Add(s.sessionTTL).Unix()

	payload := SessionPayload{
		UserID:    u.ID,
		OrgID:     u.OrgID,
		Role:      u.Role,
		SessionID: sid,
		CSRFToken: csrf,
		ExpiresAt: exp,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return models.AuthContext{}, "", "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	sig := s.sign(encoded)
	token := encoded + "." + sig

	authCtx := models.AuthContext{
		UserID:      u.ID,
		OrgID:       u.OrgID,
		Email:       u.Email,
		DisplayName: u.DisplayName,
		Role:        u.Role,
		SessionID:   sid,
	}
	return authCtx, token, csrf, nil
}

// VerifySession validates the signed session token and reloads the user from storage
// so deactivated accounts or changed roles take effect immediately.
func (s *Service) VerifySession(ctx context.Context, token string) (models.AuthContext, string, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 2 {
		return models.AuthContext{}, "", ErrInvalidSession
	}
	expectedSig := s.sign(parts[0])
	if subtle.ConstantTimeCompare([]byte(parts[1]), []byte(expectedSig)) != 1 {
		return models.AuthContext{}, "", ErrInvalidSession
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return models.AuthContext{}, "", ErrInvalidSession
	}
	var payload SessionPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return models.AuthContext{}, "", ErrInvalidSession
	}
	if time.Now().UTC().Unix() > payload.ExpiresAt {
		return models.AuthContext{}, "", ErrInvalidSession
	}
	u, err := s.store.GetUserByID(ctx, payload.OrgID, payload.UserID)
	if err != nil || !u.Active {
		return models.AuthContext{}, "", ErrInvalidSession
	}
	return models.AuthContext{
		UserID:      u.ID,
		OrgID:       u.OrgID,
		Email:       u.Email,
		DisplayName: u.DisplayName,
		Role:        u.Role,
		SessionID:   payload.SessionID,
	}, payload.CSRFToken, nil
}

func (s *Service) sign(data string) string {
	mac := hmac.New(sha256.New, s.secret)
	_, _ = mac.Write([]byte(data))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
