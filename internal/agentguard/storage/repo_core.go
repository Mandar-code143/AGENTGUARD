// Copyright 2026 AgentGuard Contributors
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/agentguard/models"
)

var (
	ErrNotFound = errors.New("record not found")
	ErrConflict = errors.New("record conflict or already processed")
)

// CreateOrganisation inserts an organisation idempotently or returns an error.
func (s *Store) CreateOrganisation(ctx context.Context, org models.Organisation) error {
	_, err := s.db.ExecContext(ctx, s.rebind(`
		INSERT INTO organisations (id, name, slug, created_at)
		VALUES (?, ?, ?, ?)
	`), org.ID, org.Name, org.Slug, formatTime(org.CreatedAt))
	return err
}

// GetOrganisation retrieves an organisation by ID.
func (s *Store) GetOrganisation(ctx context.Context, orgID string) (models.Organisation, error) {
	var org models.Organisation
	var ts timeScanner
	err := s.db.QueryRowContext(ctx, s.rebind(`
		SELECT id, name, slug, created_at FROM organisations WHERE id = ?
	`), orgID).Scan(&org.ID, &org.Name, &org.Slug, &ts)
	if errors.Is(err, sql.ErrNoRows) {
		return org, ErrNotFound
	}
	if err != nil {
		return org, err
	}
	org.CreatedAt = ts.Time()
	return org, nil
}

// ListOrganisations returns all organisations ordered by creation time.
func (s *Store) ListOrganisations(ctx context.Context) ([]models.Organisation, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, slug, created_at FROM organisations ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.Organisation
	for rows.Next() {
		var org models.Organisation
		var ts timeScanner
		if err := rows.Scan(&org.ID, &org.Name, &org.Slug, &ts); err != nil {
			return nil, err
		}
		org.CreatedAt = ts.Time()
		out = append(out, org)
	}
	return out, rows.Err()
}

// CreateUser inserts a user.
func (s *Store) CreateUser(ctx context.Context, u models.User) error {
	_, err := s.db.ExecContext(ctx, s.rebind(`
		INSERT INTO users (id, org_id, email, display_name, role, password_hash, active, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`), u.ID, u.OrgID, u.Email, u.DisplayName, string(u.Role), u.PasswordHash, u.Active, formatTime(u.CreatedAt))
	return err
}

// GetUserByEmail looks up a user by email address.
func (s *Store) GetUserByEmail(ctx context.Context, email string) (models.User, error) {
	var u models.User
	var role string
	var ts timeScanner
	err := s.db.QueryRowContext(ctx, s.rebind(`
		SELECT id, org_id, email, display_name, role, password_hash, active, created_at
		FROM users WHERE LOWER(email) = LOWER(?)
	`), email).Scan(&u.ID, &u.OrgID, &u.Email, &u.DisplayName, &role, &u.PasswordHash, &u.Active, &ts)
	if errors.Is(err, sql.ErrNoRows) {
		return u, ErrNotFound
	}
	if err != nil {
		return u, err
	}
	u.Role = models.Role(role)
	u.CreatedAt = ts.Time()
	return u, nil
}

// GetUserByID looks up a user within an organisation.
func (s *Store) GetUserByID(ctx context.Context, orgID, userID string) (models.User, error) {
	var u models.User
	var role string
	var ts timeScanner
	err := s.db.QueryRowContext(ctx, s.rebind(`
		SELECT id, org_id, email, display_name, role, password_hash, active, created_at
		FROM users WHERE org_id = ? AND id = ?
	`), orgID, userID).Scan(&u.ID, &u.OrgID, &u.Email, &u.DisplayName, &role, &u.PasswordHash, &u.Active, &ts)
	if errors.Is(err, sql.ErrNoRows) {
		return u, ErrNotFound
	}
	if err != nil {
		return u, err
	}
	u.Role = models.Role(role)
	u.CreatedAt = ts.Time()
	return u, nil
}

// ListUsers lists users within a single organisation (tenant isolated).
func (s *Store) ListUsers(ctx context.Context, orgID string) ([]models.User, error) {
	rows, err := s.db.QueryContext(ctx, s.rebind(`
		SELECT id, org_id, email, display_name, role, active, created_at
		FROM users WHERE org_id = ? ORDER BY created_at ASC
	`), orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.User
	for rows.Next() {
		var u models.User
		var role string
		var ts timeScanner
		if err := rows.Scan(&u.ID, &u.OrgID, &u.Email, &u.DisplayName, &role, &u.Active, &ts); err != nil {
			return nil, err
		}
		u.Role = models.Role(role)
		u.CreatedAt = ts.Time()
		out = append(out, u)
	}
	return out, rows.Err()
}

// CreateAgent registers an AI agent.
func (s *Store) CreateAgent(ctx context.Context, a models.Agent) error {
	polJSON, err := json.Marshal(a.AssignedPolicies)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, s.rebind(`
		INSERT INTO agents (id, org_id, name, description, owner_user_id, status, assigned_policies_json, created_at, last_activity_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`), a.ID, a.OrgID, a.Name, a.Description, a.OwnerUserID, string(a.Status), string(polJSON), formatTime(a.CreatedAt), formatNullableTime(a.LastActivityAt))
	return err
}

// UpdateAgent updates an agent's metadata and assigned policies.
func (s *Store) UpdateAgent(ctx context.Context, orgID, agentID, name, description, ownerUserID string, policies []string) error {
	polJSON, err := json.Marshal(policies)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, s.rebind(`
		UPDATE agents
		SET name = ?, description = ?, owner_user_id = ?, assigned_policies_json = ?
		WHERE org_id = ? AND id = ?
	`), name, description, ownerUserID, string(polJSON), orgID, agentID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetAgentStatus sets an agent's status to ACTIVE or SUSPENDED.
func (s *Store) SetAgentStatus(ctx context.Context, orgID, agentID string, status models.AgentStatus) error {
	res, err := s.db.ExecContext(ctx, s.rebind(`
		UPDATE agents SET status = ? WHERE org_id = ? AND id = ?
	`), string(status), orgID, agentID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// TouchAgentActivity updates last_activity_at for an agent.
func (s *Store) TouchAgentActivity(ctx context.Context, orgID, agentID string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, s.rebind(`
		UPDATE agents SET last_activity_at = ? WHERE org_id = ? AND id = ?
	`), formatTime(at), orgID, agentID)
	return err
}

// GetAgent fetches a single agent with owner display name (tenant isolated).
func (s *Store) GetAgent(ctx context.Context, orgID, agentID string) (models.Agent, error) {
	var a models.Agent
	var status, polJSON string
	var createdTS, lastTS timeScanner
	err := s.db.QueryRowContext(ctx, s.rebind(`
		SELECT a.id, a.org_id, a.name, a.description, a.owner_user_id, COALESCE(u.display_name, ''), a.status, a.assigned_policies_json, a.created_at, a.last_activity_at
		FROM agents a
		LEFT JOIN users u ON u.id = a.owner_user_id
		WHERE a.org_id = ? AND a.id = ?
	`), orgID, agentID).Scan(&a.ID, &a.OrgID, &a.Name, &a.Description, &a.OwnerUserID, &a.OwnerName, &status, &polJSON, &createdTS, &lastTS)
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	}
	if err != nil {
		return a, err
	}
	a.Status = models.AgentStatus(status)
	_ = json.Unmarshal([]byte(polJSON), &a.AssignedPolicies)
	if a.AssignedPolicies == nil {
		a.AssignedPolicies = []string{}
	}
	a.CreatedAt = createdTS.Time()
	a.LastActivityAt = lastTS.Ptr()
	return a, nil
}

// ListAgents returns all agents in an organisation.
func (s *Store) ListAgents(ctx context.Context, orgID string) ([]models.Agent, error) {
	rows, err := s.db.QueryContext(ctx, s.rebind(`
		SELECT a.id, a.org_id, a.name, a.description, a.owner_user_id, COALESCE(u.display_name, ''), a.status, a.assigned_policies_json, a.created_at, a.last_activity_at
		FROM agents a
		LEFT JOIN users u ON u.id = a.owner_user_id
		WHERE a.org_id = ?
		ORDER BY a.created_at ASC
	`), orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.Agent
	for rows.Next() {
		var a models.Agent
		var status, polJSON string
		var createdTS, lastTS timeScanner
		if err := rows.Scan(&a.ID, &a.OrgID, &a.Name, &a.Description, &a.OwnerUserID, &a.OwnerName, &status, &polJSON, &createdTS, &lastTS); err != nil {
			return nil, err
		}
		a.Status = models.AgentStatus(status)
		_ = json.Unmarshal([]byte(polJSON), &a.AssignedPolicies)
		if a.AssignedPolicies == nil {
			a.AssignedPolicies = []string{}
		}
		a.CreatedAt = createdTS.Time()
		a.LastActivityAt = lastTS.Ptr()
		out = append(out, a)
	}
	return out, rows.Err()
}

// UpsertTool registers or updates a protected tool definition.
func (s *Store) UpsertTool(ctx context.Context, id, orgID string, name models.ToolName, description string, enabled bool) error {
	_, err := s.db.ExecContext(ctx, s.rebind(`
		INSERT INTO tools (id, org_id, name, description, enabled)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (org_id, name) DO UPDATE SET description = excluded.description, enabled = excluded.enabled
	`), id, orgID, string(name), description, enabled)
	return err
}

// UpsertResource registers or updates a governed resource.
func (s *Store) UpsertResource(ctx context.Context, r models.Resource) error {
	_, err := s.db.ExecContext(ctx, s.rebind(`
		INSERT INTO resources (id, org_id, tool, resource_key, display_name, classification, owner_user_id, department, trusted)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (org_id, tool, resource_key) DO UPDATE SET
			display_name = excluded.display_name,
			classification = excluded.classification,
			owner_user_id = excluded.owner_user_id,
			department = excluded.department,
			trusted = excluded.trusted
	`), r.ID, r.OrgID, string(r.Tool), r.ResourceKey, r.DisplayName, string(r.Classification), r.OwnerUserID, r.Department, r.Trusted)
	return err
}

// GetResource fetches a governed resource within an organisation.
func (s *Store) GetResource(ctx context.Context, orgID string, tool models.ToolName, resourceKey string) (models.Resource, error) {
	var r models.Resource
	var t, cls string
	err := s.db.QueryRowContext(ctx, s.rebind(`
		SELECT id, org_id, tool, resource_key, display_name, classification, owner_user_id, department, trusted
		FROM resources WHERE org_id = ? AND tool = ? AND resource_key = ?
	`), orgID, string(tool), resourceKey).Scan(&r.ID, &r.OrgID, &t, &r.ResourceKey, &r.DisplayName, &cls, &r.OwnerUserID, &r.Department, &r.Trusted)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	if err != nil {
		return r, err
	}
	r.Tool = models.ToolName(t)
	r.Classification = models.Classification(cls)
	return r, nil
}

// ListResources returns all governed resources in an organisation.
func (s *Store) ListResources(ctx context.Context, orgID string) ([]models.Resource, error) {
	rows, err := s.db.QueryContext(ctx, s.rebind(`
		SELECT id, org_id, tool, resource_key, display_name, classification, owner_user_id, department, trusted
		FROM resources WHERE org_id = ? ORDER BY tool ASC, resource_key ASC
	`), orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.Resource
	for rows.Next() {
		var r models.Resource
		var t, cls string
		if err := rows.Scan(&r.ID, &r.OrgID, &t, &r.ResourceKey, &r.DisplayName, &cls, &r.OwnerUserID, &r.Department, &r.Trusted); err != nil {
			return nil, err
		}
		r.Tool = models.ToolName(t)
		r.Classification = models.Classification(cls)
		out = append(out, r)
	}
	return out, rows.Err()
}

// SavePolicy creates or updates a policy rule and appends an immutable policy_versions entry.
func (s *Store) SavePolicy(ctx context.Context, p models.PolicyRule, changedBy string) (models.PolicyRule, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return p, err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC()
	var existingVer int
	err = tx.QueryRowContext(ctx, s.rebind(`SELECT version FROM policies WHERE org_id = ? AND id = ?`), p.OrgID, p.ID).Scan(&existingVer)
	if errors.Is(err, sql.ErrNoRows) {
		if p.Version <= 0 {
			p.Version = 1
		}
		p.CreatedAt = now
		p.UpdatedAt = now
		specBytes, mErr := json.Marshal(p)
		if mErr != nil {
			return p, mErr
		}
		if _, err := tx.ExecContext(ctx, s.rebind(`
			INSERT INTO policies (id, org_id, name, description, version, enabled, priority, spec_json, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`), p.ID, p.OrgID, p.Name, p.Description, p.Version, p.Enabled, p.Priority, string(specBytes), formatTime(p.CreatedAt), formatTime(p.UpdatedAt)); err != nil {
			return p, err
		}
	} else if err != nil {
		return p, err
	} else {
		p.Version = existingVer + 1
		p.UpdatedAt = now
		specBytes, mErr := json.Marshal(p)
		if mErr != nil {
			return p, mErr
		}
		if _, err := tx.ExecContext(ctx, s.rebind(`
			UPDATE policies SET name = ?, description = ?, version = ?, enabled = ?, priority = ?, spec_json = ?, updated_at = ?
			WHERE org_id = ? AND id = ?
		`), p.Name, p.Description, p.Version, p.Enabled, p.Priority, string(specBytes), formatTime(p.UpdatedAt), p.OrgID, p.ID); err != nil {
			return p, err
		}
	}

	specBytes, err := json.Marshal(p)
	if err != nil {
		return p, err
	}
	verID := fmt.Sprintf("%s-v%d", p.ID, p.Version)
	if _, err := tx.ExecContext(ctx, s.rebind(`
		INSERT INTO policy_versions (id, policy_id, org_id, version, spec_json, changed_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`), verID, p.ID, p.OrgID, p.Version, string(specBytes), changedBy, formatTime(now)); err != nil {
		return p, err
	}

	if err := tx.Commit(); err != nil {
		return p, err
	}
	return p, nil
}

// DisablePolicy disables a policy rule and records a new policy version.
func (s *Store) DisablePolicy(ctx context.Context, orgID, policyID, changedBy string) (models.PolicyRule, error) {
	p, err := s.GetPolicy(ctx, orgID, policyID)
	if err != nil {
		return p, err
	}
	p.Enabled = false
	return s.SavePolicy(ctx, p, changedBy)
}

// GetPolicy fetches a single policy rule.
func (s *Store) GetPolicy(ctx context.Context, orgID, policyID string) (models.PolicyRule, error) {
	var p models.PolicyRule
	var specJSON string
	var createdTS, updatedTS timeScanner
	err := s.db.QueryRowContext(ctx, s.rebind(`
		SELECT spec_json, version, enabled, created_at, updated_at
		FROM policies WHERE org_id = ? AND id = ?
	`), orgID, policyID).Scan(&specJSON, &p.Version, &p.Enabled, &createdTS, &updatedTS)
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal([]byte(specJSON), &p); err != nil {
		return p, err
	}
	p.CreatedAt = createdTS.Time()
	p.UpdatedAt = updatedTS.Time()
	return p, nil
}

// ListPolicies returns policies in an organisation ordered by priority desc.
func (s *Store) ListPolicies(ctx context.Context, orgID string, onlyEnabled bool) ([]models.PolicyRule, error) {
	query := `SELECT spec_json, version, enabled, created_at, updated_at FROM policies WHERE org_id = ?`
	if onlyEnabled {
		query += ` AND enabled = TRUE`
		if s.dialect == DialectSQLite {
			query = `SELECT spec_json, version, enabled, created_at, updated_at FROM policies WHERE org_id = ? AND enabled = 1`
		}
	}
	query += ` ORDER BY priority DESC, name ASC`
	rows, err := s.db.QueryContext(ctx, s.rebind(query), orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.PolicyRule
	for rows.Next() {
		var p models.PolicyRule
		var specJSON string
		var createdTS, updatedTS timeScanner
		if err := rows.Scan(&specJSON, &p.Version, &p.Enabled, &createdTS, &updatedTS); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(specJSON), &p); err != nil {
			return nil, err
		}
		p.CreatedAt = createdTS.Time()
		p.UpdatedAt = updatedTS.Time()
		out = append(out, p)
	}
	return out, rows.Err()
}

// AddAgentPermission grants or denies a specific agent permission.
func (s *Store) AddAgentPermission(ctx context.Context, perm models.AgentPermission) error {
	_, err := s.db.ExecContext(ctx, s.rebind(`
		INSERT INTO agent_permissions (id, org_id, agent_id, tool, operation, resource_key, effect, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`), perm.ID, perm.OrgID, perm.AgentID, string(perm.Tool), string(perm.Operation), perm.ResourceKey, string(perm.Effect), formatNullableTime(perm.ExpiresAt), formatTime(perm.CreatedAt))
	return err
}

// DeleteAgentPermission revokes an agent permission by ID.
func (s *Store) DeleteAgentPermission(ctx context.Context, orgID, permID string) error {
	res, err := s.db.ExecContext(ctx, s.rebind(`DELETE FROM agent_permissions WHERE org_id = ? AND id = ?`), orgID, permID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ListAgentPermissions lists permissions for an agent (or all agents if agentID is empty).
func (s *Store) ListAgentPermissions(ctx context.Context, orgID, agentID string) ([]models.AgentPermission, error) {
	query := `SELECT id, org_id, agent_id, tool, operation, resource_key, effect, expires_at, created_at FROM agent_permissions WHERE org_id = ?`
	args := []any{orgID}
	if agentID != "" {
		query += ` AND agent_id = ?`
		args = append(args, agentID)
	}
	query += ` ORDER BY created_at ASC`
	rows, err := s.db.QueryContext(ctx, s.rebind(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.AgentPermission
	for rows.Next() {
		var p models.AgentPermission
		var tool, op, eff string
		var expTS, creTS timeScanner
		if err := rows.Scan(&p.ID, &p.OrgID, &p.AgentID, &tool, &op, &p.ResourceKey, &eff, &expTS, &creTS); err != nil {
			return nil, err
		}
		p.Tool = models.ToolName(tool)
		p.Operation = models.Operation(op)
		p.Effect = models.PolicyEffect(eff)
		p.ExpiresAt = expTS.Ptr()
		p.CreatedAt = creTS.Time()
		out = append(out, p)
	}
	return out, rows.Err()
}

// UpsertAgentSession creates or updates an active agent session.
func (s *Store) UpsertAgentSession(ctx context.Context, sess models.AgentSession) error {
	_, err := s.db.ExecContext(ctx, s.rebind(`
		INSERT INTO agent_sessions (id, org_id, agent_id, user_id, task_id, taint_label, created_at, last_seen_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET taint_label = excluded.taint_label, last_seen_at = excluded.last_seen_at
	`), sess.ID, sess.OrgID, sess.AgentID, sess.UserID, sess.TaskID, sess.TaintLabel, formatTime(sess.CreatedAt), formatTime(sess.LastSeenAt))
	return err
}

// RevokePendingApprovalsForAgent expires/cancels any pending approvals when an agent is suspended.
func (s *Store) RevokePendingApprovalsForAgent(ctx context.Context, orgID, agentID, reason string) error {
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx, s.rebind(`
		UPDATE approval_requests
		SET status = ?, decision_note = ?, decided_at = ?
		WHERE org_id = ? AND agent_id = ? AND status IN (?, ?)
	`), string(models.ApprovalRejected), reason, formatTime(now), orgID, agentID, string(models.ApprovalPending), string(models.ApprovalApproved))
	return err
}
