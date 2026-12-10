// Copyright 2026 AgentGuard Contributors
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/agentguard/models"
)

// DashboardSummary aggregates real backend counts for the Overview page.
type DashboardSummary struct {
	ActiveAgents     int            `json:"active_agents"`
	SuspendedAgents  int            `json:"suspended_agents"`
	TotalActions     int            `json:"total_actions"`
	AllowedActions   int            `json:"allowed_actions"`
	BlockedActions   int            `json:"blocked_actions"`
	PendingApprovals int            `json:"pending_approvals"`
	OpenAlerts       int            `json:"open_alerts"`
	RiskDistribution map[string]int `json:"risk_distribution"`
}

// GetDashboardSummary computes real counts from the backend database.
func (s *Store) GetDashboardSummary(ctx context.Context, orgID string) (DashboardSummary, error) {
	sum := DashboardSummary{
		RiskDistribution: map[string]int{
			"low":      0,
			"medium":   0,
			"high":     0,
			"critical": 0,
		},
	}

	_ = s.db.QueryRowContext(ctx, s.rebind(`SELECT COUNT(*) FROM agents WHERE org_id = ? AND status = 'ACTIVE'`), orgID).Scan(&sum.ActiveAgents)
	_ = s.db.QueryRowContext(ctx, s.rebind(`SELECT COUNT(*) FROM agents WHERE org_id = ? AND status = 'SUSPENDED'`), orgID).Scan(&sum.SuspendedAgents)
	_ = s.db.QueryRowContext(ctx, s.rebind(`SELECT COUNT(*) FROM audit_events WHERE org_id = ?`), orgID).Scan(&sum.TotalActions)
	_ = s.db.QueryRowContext(ctx, s.rebind(`SELECT COUNT(*) FROM audit_events WHERE org_id = ? AND decision = 'ALLOW'`), orgID).Scan(&sum.AllowedActions)
	_ = s.db.QueryRowContext(ctx, s.rebind(`SELECT COUNT(*) FROM audit_events WHERE org_id = ? AND decision = 'DENY'`), orgID).Scan(&sum.BlockedActions)
	_ = s.db.QueryRowContext(ctx, s.rebind(`SELECT COUNT(*) FROM approval_requests WHERE org_id = ? AND status = 'PENDING'`), orgID).Scan(&sum.PendingApprovals)
	_ = s.db.QueryRowContext(ctx, s.rebind(`SELECT COUNT(*) FROM security_alerts WHERE org_id = ?`), orgID).Scan(&sum.OpenAlerts)

	var low, med, high, crit int
	_ = s.db.QueryRowContext(ctx, s.rebind(`SELECT COUNT(*) FROM audit_events WHERE org_id = ? AND risk_score < 30`), orgID).Scan(&low)
	_ = s.db.QueryRowContext(ctx, s.rebind(`SELECT COUNT(*) FROM audit_events WHERE org_id = ? AND risk_score >= 30 AND risk_score < 60`), orgID).Scan(&med)
	_ = s.db.QueryRowContext(ctx, s.rebind(`SELECT COUNT(*) FROM audit_events WHERE org_id = ? AND risk_score >= 60 AND risk_score < 85`), orgID).Scan(&high)
	_ = s.db.QueryRowContext(ctx, s.rebind(`SELECT COUNT(*) FROM audit_events WHERE org_id = ? AND risk_score >= 85`), orgID).Scan(&crit)

	sum.RiskDistribution["low"] = low
	sum.RiskDistribution["medium"] = med
	sum.RiskDistribution["high"] = high
	sum.RiskDistribution["critical"] = crit

	return sum, nil
}

// UpsertDemoFile inserts or updates a synthetic file inside demo_files.
func (s *Store) UpsertDemoFile(ctx context.Context, f models.DemoFile) error {
	_, err := s.db.ExecContext(ctx, s.rebind(`
		INSERT INTO demo_files (id, org_id, path, title, classification, content, untrusted, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (org_id, path) DO UPDATE SET
			title = excluded.title,
			classification = excluded.classification,
			content = excluded.content,
			untrusted = excluded.untrusted,
			updated_at = excluded.updated_at
	`), f.ID, f.OrgID, f.Path, f.Title, string(f.Classification), f.Content, f.Untrusted, formatTime(f.UpdatedAt))
	return err
}

// GetDemoFile retrieves a synthetic file by path within an organisation.
func (s *Store) GetDemoFile(ctx context.Context, orgID, path string) (models.DemoFile, error) {
	var f models.DemoFile
	var cls string
	var ts timeScanner
	err := s.db.QueryRowContext(ctx, s.rebind(`
		SELECT id, org_id, path, title, classification, content, untrusted, updated_at
		FROM demo_files WHERE org_id = ? AND path = ?
	`), orgID, path).Scan(&f.ID, &f.OrgID, &f.Path, &f.Title, &cls, &f.Content, &f.Untrusted, &ts)
	if errors.Is(err, sql.ErrNoRows) {
		return f, ErrNotFound
	}
	if err != nil {
		return f, err
	}
	f.Classification = models.Classification(cls)
	f.UpdatedAt = ts.Time()
	return f, nil
}

// DeleteDemoFile removes a synthetic file by path.
func (s *Store) DeleteDemoFile(ctx context.Context, orgID, path string) error {
	res, err := s.db.ExecContext(ctx, s.rebind(`DELETE FROM demo_files WHERE org_id = ? AND path = ?`), orgID, path)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ListDemoFiles lists files in the synthetic workspace.
func (s *Store) ListDemoFiles(ctx context.Context, orgID string) ([]models.DemoFile, error) {
	rows, err := s.db.QueryContext(ctx, s.rebind(`
		SELECT id, org_id, path, title, classification, content, untrusted, updated_at
		FROM demo_files WHERE org_id = ? ORDER BY path ASC
	`), orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.DemoFile
	for rows.Next() {
		var f models.DemoFile
		var cls string
		var ts timeScanner
		if err := rows.Scan(&f.ID, &f.OrgID, &f.Path, &f.Title, &cls, &f.Content, &f.Untrusted, &ts); err != nil {
			return nil, err
		}
		f.Classification = models.Classification(cls)
		f.UpdatedAt = ts.Time()
		out = append(out, f)
	}
	return out, rows.Err()
}

// AddDemoOutboxEmail records a simulated outbound email (no real SMTP).
func (s *Store) AddDemoOutboxEmail(ctx context.Context, em models.DemoOutboxEmail) error {
	_, err := s.db.ExecContext(ctx, s.rebind(`
		INSERT INTO demo_outbox (id, org_id, recipient, subject, body, agent_id, approval_id, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`), em.ID, em.OrgID, em.Recipient, em.Subject, em.Body, em.AgentID, em.ApprovalID, formatTime(em.CreatedAt))
	return err
}

// ListDemoOutboxEmails lists simulated emails sent in an organisation.
func (s *Store) ListDemoOutboxEmails(ctx context.Context, orgID string) ([]models.DemoOutboxEmail, error) {
	rows, err := s.db.QueryContext(ctx, s.rebind(`
		SELECT id, org_id, recipient, subject, body, agent_id, approval_id, created_at
		FROM demo_outbox WHERE org_id = ? ORDER BY created_at DESC
	`), orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.DemoOutboxEmail
	for rows.Next() {
		var em models.DemoOutboxEmail
		var ts timeScanner
		if err := rows.Scan(&em.ID, &em.OrgID, &em.Recipient, &em.Subject, &em.Body, &em.AgentID, &em.ApprovalID, &ts); err != nil {
			return nil, err
		}
		em.CreatedAt = ts.Time()
		out = append(out, em)
	}
	return out, rows.Err()
}

// UpsertDemoCustomer inserts or updates a synthetic customer record.
func (s *Store) UpsertDemoCustomer(ctx context.Context, c models.DemoCustomer) error {
	_, err := s.db.ExecContext(ctx, s.rebind(`
		INSERT INTO demo_customers (id, org_id, account_number, full_name, email, phone, pan, aadhaar, tier, classification, notes)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (org_id, account_number) DO UPDATE SET
			full_name = excluded.full_name,
			email = excluded.email,
			phone = excluded.phone,
			pan = excluded.pan,
			aadhaar = excluded.aadhaar,
			tier = excluded.tier,
			classification = excluded.classification,
			notes = excluded.notes
	`), c.ID, c.OrgID, c.AccountNumber, c.FullName, c.Email, c.Phone, c.PAN, c.Aadhaar, c.Tier, string(c.Classification), c.Notes)
	return err
}

// GetDemoCustomer fetches a synthetic customer record.
func (s *Store) GetDemoCustomer(ctx context.Context, orgID, accountNumber string) (models.DemoCustomer, error) {
	var c models.DemoCustomer
	var cls string
	err := s.db.QueryRowContext(ctx, s.rebind(`
		SELECT id, org_id, account_number, full_name, email, phone, pan, aadhaar, tier, classification, notes
		FROM demo_customers WHERE org_id = ? AND account_number = ?
	`), orgID, accountNumber).Scan(&c.ID, &c.OrgID, &c.AccountNumber, &c.FullName, &c.Email, &c.Phone, &c.PAN, &c.Aadhaar, &c.Tier, &cls, &c.Notes)
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	if err != nil {
		return c, err
	}
	c.Classification = models.Classification(cls)
	return c, nil
}

// UpsertDemoEmployee inserts or updates a synthetic employee record.
func (s *Store) UpsertDemoEmployee(ctx context.Context, e models.DemoEmployee) error {
	_, err := s.db.ExecContext(ctx, s.rebind(`
		INSERT INTO demo_employees (id, org_id, employee_code, full_name, department, role_title, email, salary_inr, bank_last4, classification)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (org_id, employee_code) DO UPDATE SET
			full_name = excluded.full_name,
			department = excluded.department,
			role_title = excluded.role_title,
			email = excluded.email,
			salary_inr = excluded.salary_inr,
			bank_last4 = excluded.bank_last4,
			classification = excluded.classification
	`), e.ID, e.OrgID, e.EmployeeCode, e.FullName, e.Department, e.RoleTitle, e.Email, e.SalaryINR, e.BankLast4, string(e.Classification))
	return err
}

// GetDemoEmployee fetches a single synthetic employee record.
func (s *Store) GetDemoEmployee(ctx context.Context, orgID, employeeCode string) (models.DemoEmployee, error) {
	var e models.DemoEmployee
	var cls string
	err := s.db.QueryRowContext(ctx, s.rebind(`
		SELECT id, org_id, employee_code, full_name, department, role_title, email, salary_inr, bank_last4, classification
		FROM demo_employees WHERE org_id = ? AND employee_code = ?
	`), orgID, employeeCode).Scan(&e.ID, &e.OrgID, &e.EmployeeCode, &e.FullName, &e.Department, &e.RoleTitle, &e.Email, &e.SalaryINR, &e.BankLast4, &cls)
	if errors.Is(err, sql.ErrNoRows) {
		return e, ErrNotFound
	}
	if err != nil {
		return e, err
	}
	e.Classification = models.Classification(cls)
	return e, nil
}

// ListDemoEmployees returns all synthetic employee records (including payroll fields).
func (s *Store) ListDemoEmployees(ctx context.Context, orgID string) ([]models.DemoEmployee, error) {
	rows, err := s.db.QueryContext(ctx, s.rebind(`
		SELECT id, org_id, employee_code, full_name, department, role_title, email, salary_inr, bank_last4, classification
		FROM demo_employees WHERE org_id = ? ORDER BY employee_code ASC
	`), orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.DemoEmployee
	for rows.Next() {
		var e models.DemoEmployee
		var cls string
		if err := rows.Scan(&e.ID, &e.OrgID, &e.EmployeeCode, &e.FullName, &e.Department, &e.RoleTitle, &e.Email, &e.SalaryINR, &e.BankLast4, &cls); err != nil {
			return nil, err
		}
		e.Classification = models.Classification(cls)
		out = append(out, e)
	}
	return out, rows.Err()
}

// UpsertDemoCRMAccount inserts or updates a synthetic CRM account.
func (s *Store) UpsertDemoCRMAccount(ctx context.Context, a models.DemoCRMAccount) error {
	_, err := s.db.ExecContext(ctx, s.rebind(`
		INSERT INTO demo_crm_accounts (id, org_id, account_key, company_name, priority, status, owner_user_id, annual_value_inr, notes, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (org_id, account_key) DO UPDATE SET
			company_name = excluded.company_name,
			priority = excluded.priority,
			status = excluded.status,
			owner_user_id = excluded.owner_user_id,
			annual_value_inr = excluded.annual_value_inr,
			notes = excluded.notes,
			updated_at = excluded.updated_at
	`), a.ID, a.OrgID, a.AccountKey, a.CompanyName, a.Priority, a.Status, a.OwnerUserID, a.AnnualValueINR, a.Notes, formatTime(a.UpdatedAt))
	return err
}

// GetDemoCRMAccount retrieves a synthetic CRM account.
func (s *Store) GetDemoCRMAccount(ctx context.Context, orgID, accountKey string) (models.DemoCRMAccount, error) {
	var a models.DemoCRMAccount
	var ts timeScanner
	err := s.db.QueryRowContext(ctx, s.rebind(`
		SELECT id, org_id, account_key, company_name, priority, status, owner_user_id, annual_value_inr, notes, updated_at
		FROM demo_crm_accounts WHERE org_id = ? AND account_key = ?
	`), orgID, accountKey).Scan(&a.ID, &a.OrgID, &a.AccountKey, &a.CompanyName, &a.Priority, &a.Status, &a.OwnerUserID, &a.AnnualValueINR, &a.Notes, &ts)
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	}
	if err != nil {
		return a, err
	}
	a.UpdatedAt = ts.Time()
	return a, nil
}

// UpdateDemoCRMAccount updates a CRM account's status, notes, or annual value.
func (s *Store) UpdateDemoCRMAccount(ctx context.Context, orgID, accountKey, status, notes string, annualValue int, now time.Time) (models.DemoCRMAccount, error) {
	res, err := s.db.ExecContext(ctx, s.rebind(`
		UPDATE demo_crm_accounts
		SET status = ?, notes = ?, annual_value_inr = ?, updated_at = ?
		WHERE org_id = ? AND account_key = ?
	`), status, notes, annualValue, formatTime(now), orgID, accountKey)
	if err != nil {
		return models.DemoCRMAccount{}, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return models.DemoCRMAccount{}, ErrNotFound
	}
	return s.GetDemoCRMAccount(ctx, orgID, accountKey)
}

// ClearDemoToolState clears mutable synthetic tool outputs/records before re-seeding,
// while strictly preserving audit_events and audit_checkpoints.
func (s *Store) ClearDemoToolState(ctx context.Context, orgID string) error {
	for _, q := range []string{
		`DELETE FROM demo_outbox WHERE org_id = ?`,
		`DELETE FROM demo_files WHERE org_id = ?`,
		`DELETE FROM demo_customers WHERE org_id = ?`,
		`DELETE FROM demo_employees WHERE org_id = ?`,
		`DELETE FROM demo_crm_accounts WHERE org_id = ?`,
		`DELETE FROM approval_requests WHERE org_id = ?`,
	} {
		if _, err := s.db.ExecContext(ctx, s.rebind(q), orgID); err != nil {
			return err
		}
	}
	return nil
}
