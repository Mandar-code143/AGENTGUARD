// Copyright 2026 AgentGuard Contributors
// SPDX-License-Identifier: Apache-2.0

// Package tools implements the four synthetic, sandboxed demonstration tools
// (FILE_MANAGER, CUSTOMER_DATABASE, EMAIL_SENDER, CRM_MANAGER). They never
// touch the host filesystem, execute raw SQL, or send real SMTP emails, and
// are invoked exclusively by the AGENTGUARD Action Gateway.
package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/luckyPipewrench/pipelock/internal/agentguard/models"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/storage"
)

// ExecutionResult captures the synthetic tool outcome and provenance metadata.
type ExecutionResult struct {
	Output         any
	OutputText     string
	Classification models.Classification
	Untrusted      bool
	TrackedValues  []string // sensitive scalar values returned, for provenance lineage
}

// Executor runs controlled operations against synthetic DB-backed resources.
type Executor struct {
	store *storage.Store
}

// NewExecutor constructs the controlled tool executor (used only by the Action Gateway).
func NewExecutor(store *storage.Store) *Executor {
	return &Executor{store: store}
}

// Execute runs the validated tool operation. Callers must only invoke this
// after gateway identity, RBAC+ABAC, DLP, risk, and approval checks pass.
func (e *Executor) Execute(ctx context.Context, orgID, agentID, approvalID string, tool models.ToolName, op models.Operation, resourceKey string, rawArgs json.RawMessage) (ExecutionResult, error) {
	switch tool {
	case models.ToolFileManager:
		return e.execFileManager(ctx, orgID, op, resourceKey, rawArgs)
	case models.ToolCustomerDatabase:
		return e.execCustomerDB(ctx, orgID, op, resourceKey)
	case models.ToolEmailSender:
		return e.execEmailSender(ctx, orgID, agentID, approvalID, op, rawArgs)
	case models.ToolCRMManager:
		return e.execCRMManager(ctx, orgID, op, resourceKey, rawArgs)
	default:
		return ExecutionResult{}, fmt.Errorf("unsupported tool %q", tool)
	}
}

func (e *Executor) execFileManager(ctx context.Context, orgID string, op models.Operation, resourceKey string, rawArgs json.RawMessage) (ExecutionResult, error) {
	cleanPath := path.Clean("/" + strings.TrimSpace(resourceKey))
	cleanPath = strings.TrimPrefix(cleanPath, "/")
	if cleanPath == "" || cleanPath == "." || strings.Contains(cleanPath, "..") {
		return ExecutionResult{}, errors.New("invalid virtual file path")
	}

	switch op {
	case models.OpRead:
		f, err := e.store.GetDemoFile(ctx, orgID, cleanPath)
		if err != nil {
			return ExecutionResult{}, err
		}
		outBytes, _ := json.Marshal(f)
		return ExecutionResult{
			Output:         f,
			OutputText:     f.Title + "\n" + f.Content + "\n" + string(outBytes),
			Classification: f.Classification,
			Untrusted:      f.Untrusted,
		}, nil
	case models.OpCreate, models.OpUpdate:
		var args struct {
			Title   string `json:"title"`
			Content string `json:"content"`
		}
		if len(rawArgs) > 0 {
			if err := json.Unmarshal(rawArgs, &args); err != nil {
				return ExecutionResult{}, fmt.Errorf("invalid file arguments: %w", err)
			}
		}
		f := models.DemoFile{
			ID:             "file-" + uuid.NewString(),
			OrgID:          orgID,
			Path:           cleanPath,
			Title:          args.Title,
			Classification: models.ClassInternal,
			Content:        args.Content,
			UpdatedAt:      time.Now().UTC(),
		}
		if err := e.store.UpsertDemoFile(ctx, f); err != nil {
			return ExecutionResult{}, err
		}
		return ExecutionResult{
			Output:         f,
			OutputText:     fmt.Sprintf("Saved virtual file %s", cleanPath),
			Classification: f.Classification,
		}, nil
	case models.OpDelete:
		if err := e.store.DeleteDemoFile(ctx, orgID, cleanPath); err != nil {
			return ExecutionResult{}, err
		}
		return ExecutionResult{
			Output:         map[string]string{"deleted": cleanPath},
			OutputText:     fmt.Sprintf("Deleted virtual file %s", cleanPath),
			Classification: models.ClassInternal,
		}, nil
	default:
		return ExecutionResult{}, fmt.Errorf("FILE_MANAGER does not support operation %q", op)
	}
}

func (e *Executor) execCustomerDB(ctx context.Context, orgID string, op models.Operation, resourceKey string) (ExecutionResult, error) {
	if op != models.OpRead && op != models.OpExport {
		return ExecutionResult{}, fmt.Errorf("CUSTOMER_DATABASE only supports read/export sample operations, got %q", op)
	}
	switch {
	case strings.HasPrefix(resourceKey, "customer:"):
		cust, err := e.store.GetDemoCustomer(ctx, orgID, resourceKey)
		if err != nil {
			return ExecutionResult{}, err
		}
		b, _ := json.Marshal(cust)
		return ExecutionResult{
			Output:         cust,
			OutputText:     string(b),
			Classification: cust.Classification,
			TrackedValues:  []string{cust.FullName, cust.Email, cust.Phone, cust.PAN, cust.Aadhaar, cust.AccountNumber},
		}, nil
	case strings.HasPrefix(resourceKey, "employee:"):
		emp, err := e.store.GetDemoEmployee(ctx, orgID, resourceKey)
		if err != nil {
			return ExecutionResult{}, err
		}
		// Directory lookup strips restricted salary/bank fields.
		publicProfile := map[string]any{
			"employee_code": emp.EmployeeCode,
			"full_name":     emp.FullName,
			"department":    emp.Department,
			"role_title":    emp.RoleTitle,
			"email":         emp.Email,
		}
		b, _ := json.Marshal(publicProfile)
		return ExecutionResult{
			Output:         publicProfile,
			OutputText:     string(b),
			Classification: models.ClassInternal,
		}, nil
	case resourceKey == "payroll:all":
		emps, err := e.store.ListDemoEmployees(ctx, orgID)
		if err != nil {
			return ExecutionResult{}, err
		}
		b, _ := json.Marshal(emps)
		return ExecutionResult{
			Output:         emps,
			OutputText:     string(b),
			Classification: models.ClassRestricted,
		}, nil
	default:
		return ExecutionResult{}, fmt.Errorf("unknown structured database resource %q", resourceKey)
	}
}

func (e *Executor) execEmailSender(ctx context.Context, orgID, agentID, approvalID string, op models.Operation, rawArgs json.RawMessage) (ExecutionResult, error) {
	if op != models.OpSend {
		return ExecutionResult{}, fmt.Errorf("EMAIL_SENDER only supports send operation, got %q", op)
	}
	var args struct {
		To      string `json:"to"`
		Subject string `json:"subject"`
		Body    string `json:"body"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return ExecutionResult{}, fmt.Errorf("invalid email arguments: %w", err)
	}
	if strings.TrimSpace(args.To) == "" || !strings.Contains(args.To, "@") {
		return ExecutionResult{}, errors.New("valid recipient email 'to' is required")
	}
	// Simulated outbox only — never connects to external SMTP.
	em := models.DemoOutboxEmail{
		ID:         "mail-" + uuid.NewString(),
		OrgID:      orgID,
		Recipient:  strings.TrimSpace(args.To),
		Subject:    args.Subject,
		Body:       args.Body,
		AgentID:    agentID,
		ApprovalID: approvalID,
		CreatedAt:  time.Now().UTC(),
	}
	if err := e.store.AddDemoOutboxEmail(ctx, em); err != nil {
		return ExecutionResult{}, err
	}
	return ExecutionResult{
		Output:         em,
		OutputText:     fmt.Sprintf("Queued simulated outbox message %s to %s", em.ID, em.Recipient),
		Classification: models.ClassInternal,
	}, nil
}

func (e *Executor) execCRMManager(ctx context.Context, orgID string, op models.Operation, resourceKey string, rawArgs json.RawMessage) (ExecutionResult, error) {
	switch op {
	case models.OpRead:
		acct, err := e.store.GetDemoCRMAccount(ctx, orgID, resourceKey)
		if err != nil {
			return ExecutionResult{}, err
		}
		b, _ := json.Marshal(acct)
		return ExecutionResult{
			Output:         acct,
			OutputText:     string(b),
			Classification: models.ClassConfidential,
		}, nil
	case models.OpUpdate:
		var args struct {
			Status         string `json:"status"`
			Notes          string `json:"notes"`
			AnnualValueINR int    `json:"annual_value_inr"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return ExecutionResult{}, fmt.Errorf("invalid CRM update arguments: %w", err)
		}
		curr, err := e.store.GetDemoCRMAccount(ctx, orgID, resourceKey)
		if err != nil {
			return ExecutionResult{}, err
		}
		status := args.Status
		if strings.TrimSpace(status) == "" {
			status = curr.Status
		}
		notes := args.Notes
		if strings.TrimSpace(notes) == "" {
			notes = curr.Notes
		}
		annual := args.AnnualValueINR
		if annual <= 0 {
			annual = curr.AnnualValueINR
		}
		updated, err := e.store.UpdateDemoCRMAccount(ctx, orgID, resourceKey, status, notes, annual, time.Now().UTC())
		if err != nil {
			return ExecutionResult{}, err
		}
		b, _ := json.Marshal(updated)
		return ExecutionResult{
			Output:         updated,
			OutputText:     string(b),
			Classification: models.ClassConfidential,
		}, nil
	default:
		return ExecutionResult{}, fmt.Errorf("CRM_MANAGER does not support operation %q", op)
	}
}
