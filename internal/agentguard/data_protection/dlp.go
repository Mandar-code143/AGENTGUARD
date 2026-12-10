// Copyright 2026 AgentGuard Contributors
// SPDX-License-Identifier: Apache-2.0

// Package data_protection integrates Pipelock Community's DLP, redaction, and
// prompt-injection scanners with AGENTGUARD's PII detectors and session data-lineage tracking.
package data_protection

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/agentguard/models"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/redact"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

var (
	// Synthetic Indian PAN-like identifier: 5 uppercase letters, 4 digits, 1 uppercase letter.
	panRegex = regexp.MustCompile(`\b[A-Z]{5}[0-9]{4}[A-Z]\b`)
	// Synthetic Aadhaar-like 12-digit identifier (grouped or contiguous, starting 2-9).
	aadhaarRegex = regexp.MustCompile(`\b[2-9][0-9]{3}[\s-]?[0-9]{4}[\s-]?[0-9]{4}\b`)
	// Phone number pattern (international +91 / +1 / 10-digit mobile).
	phoneRegex = regexp.MustCompile(`(?:\+91[\s-]?)?[6-9][0-9]{4}[\s-]?[0-9]{5}\b|\+[1-9][0-9]{1,2}[\s-]?[0-9]{3,5}[\s-]?[0-9]{4,6}\b`)
	// Email address pattern.
	emailRegex = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	// Password / secret assignment in JSON or text payloads.
	passwordKVRegex = regexp.MustCompile(`(?i)(?:"?(?:password|passwd|secret|client_secret|db_password|access_token|api_key)"?\s*[:=]\s*"?)([^\s",}]{6,})`)
	// Confidential organisational field keywords.
	orgSensitiveFieldRegex = regexp.MustCompile(`(?i)\b(salary_inr|payroll|bank_last4|ssn|tax_id|confidential_customer|enterprise_wealth)\b`)
)

// ProvenanceRecord tracks sensitive values or labels acquired by a session/task.
type ProvenanceRecord struct {
	SourceResource string
	Classification models.Classification
	ValueHashes    map[string]string // sha256(value) -> label
	ObservedAt     time.Time
}

// Engine runs outbound/inbound DLP, redaction, injection scanning, and provenance tracking.
type Engine struct {
	sc         *scanner.Scanner
	matcher    *redact.Matcher
	mu         sync.RWMutex
	provenance map[string][]ProvenanceRecord // key: orgID + ":" + sessionID
}

// NewEngine initializes the data protection engine backed by Pipelock's Community scanner.
func NewEngine() (*Engine, error) {
	cfg := config.Defaults()
	// Disable outbound DNS SSRF checks for in-process tool argument scanning.
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	cfg.ResponseScanning.Enabled = true
	cfg.ResponseScanning.Action = config.ActionBlock

	sc, err := scanner.New(cfg)
	if err != nil {
		return nil, err
	}
	return &Engine{
		sc:         sc,
		matcher:    redact.NewDefaultMatcher(),
		provenance: make(map[string][]ProvenanceRecord),
	}, nil
}

// ScanOutbound inspects proposed tool arguments before execution.
func (e *Engine) ScanOutbound(ctx context.Context, orgID, sessionID, toolArgs string, destination string) models.DataProtectionResult {
	res := models.DataProtectionResult{
		Classification: models.ClassPublic,
	}
	if strings.TrimSpace(toolArgs) == "" {
		res.RedactedSummary = "{}"
		return res
	}

	// 1. Reuse Pipelock Community Text DLP (74+ credential patterns + checksums + encoded views).
	dlpRes := e.sc.ScanTextForDLP(ctx, toolArgs)
	for _, m := range dlpRes.Matches {
		if m.Warn {
			continue
		}
		res.SecretDetected = true
		res.SensitiveDetected = true
		res.Findings = append(res.Findings, models.DLPFinding{
			Category:       "SECRET_CREDENTIAL",
			Pattern:        m.PatternName,
			Severity:       strings.ToUpper(m.Severity),
			Classification: string(models.ClassRestricted),
			Source:         "pipelock_scanner",
		})
	}

	// 2. Reuse Pipelock Community Redact Matcher for structured classes (DB conn strings, JWT, cards, emails, etc.).
	redactMatches := e.matcher.Scan(toolArgs)
	for _, rm := range redactMatches {
		switch rm.Class {
		case redact.ClassEmail:
			res.PIIDetected = true
			res.SensitiveDetected = true
			res.Findings = append(res.Findings, models.DLPFinding{
				Category:       "PII_EMAIL",
				Pattern:        "Email Address",
				Severity:       "MEDIUM",
				Classification: string(models.ClassConfidential),
				Source:         "pipelock_redact",
			})
		case redact.ClassDBConnString, redact.ClassAWSAccessKey, redact.ClassOpenAIAPIKey,
			redact.ClassAnthropicKey, redact.ClassGitHubToken, redact.ClassGoogleAPIKey,
			redact.ClassJWT, redact.ClassSSHPrivateKey, redact.ClassCreditCard, redact.ClassSSN:
			res.SecretDetected = true
			res.SensitiveDetected = true
			res.Findings = append(res.Findings, models.DLPFinding{
				Category:       "SECRET_OR_REGULATED",
				Pattern:        string(rm.Class),
				Severity:       "CRITICAL",
				Classification: string(models.ClassRestricted),
				Source:         "pipelock_redact",
			})
		}
	}

	// 3. AGENTGUARD Indian PII & organisational field detectors.
	if panRegex.MatchString(toolArgs) {
		res.PIIDetected = true
		res.SensitiveDetected = true
		res.Findings = append(res.Findings, models.DLPFinding{
			Category:       "PII_PAN",
			Pattern:        "Indian PAN-like Identifier",
			Severity:       "HIGH",
			Classification: string(models.ClassConfidential),
			Source:         "agentguard_pii",
		})
	}
	if aadhaarRegex.MatchString(toolArgs) {
		res.PIIDetected = true
		res.SensitiveDetected = true
		res.Findings = append(res.Findings, models.DLPFinding{
			Category:       "PII_AADHAAR",
			Pattern:        "Aadhaar-like Identifier",
			Severity:       "HIGH",
			Classification: string(models.ClassConfidential),
			Source:         "agentguard_pii",
		})
	}
	if phoneRegex.MatchString(toolArgs) {
		res.PIIDetected = true
		res.SensitiveDetected = true
		res.Findings = append(res.Findings, models.DLPFinding{
			Category:       "PII_PHONE",
			Pattern:        "Phone Number",
			Severity:       "MEDIUM",
			Classification: string(models.ClassConfidential),
			Source:         "agentguard_pii",
		})
	}
	if passwordKVRegex.MatchString(toolArgs) {
		res.SecretDetected = true
		res.SensitiveDetected = true
		res.Findings = append(res.Findings, models.DLPFinding{
			Category:       "SECRET_CREDENTIAL",
			Pattern:        "Password / Credential Field",
			Severity:       "CRITICAL",
			Classification: string(models.ClassRestricted),
			Source:         "agentguard_pii",
		})
	}
	if orgSensitiveFieldRegex.MatchString(toolArgs) {
		res.SensitiveDetected = true
		res.Findings = append(res.Findings, models.DLPFinding{
			Category:       "ORG_CONFIDENTIAL",
			Pattern:        "Confidential Organisational Field",
			Severity:       "HIGH",
			Classification: string(models.ClassConfidential),
			Source:         "agentguard_pii",
		})
	}

	// 4. Prompt injection check on arguments (e.g. malicious payload smuggling).
	respScan := e.sc.ScanResponse(ctx, toolArgs)
	if !respScan.Clean {
		res.InjectionDetected = true
		for _, m := range respScan.Matches {
			res.Findings = append(res.Findings, models.DLPFinding{
				Category:       "PROMPT_INJECTION",
				Pattern:        m.PatternName,
				Severity:       "HIGH",
				Classification: string(models.ClassConfidential),
				Source:         "pipelock_scanner",
			})
		}
	}

	// 5. Data provenance / lineage check for this session.
	if sources := e.MatchProvenance(orgID, sessionID, toolArgs); len(sources) > 0 {
		res.ProvenanceTainted = true
		res.ProvenanceSources = sources
		res.SensitiveDetected = true
		res.Findings = append(res.Findings, models.DLPFinding{
			Category:       "DATA_LINEAGE",
			Pattern:        "Confidential Data Provenance (" + strings.Join(sources, ", ") + ")",
			Severity:       "CRITICAL",
			Classification: string(models.ClassConfidential),
			Source:         "provenance",
		})
	}

	// Determine highest classification observed.
	if res.SecretDetected {
		res.Classification = models.ClassRestricted
	} else if res.PIIDetected || res.ProvenanceTainted || res.SensitiveDetected {
		res.Classification = models.ClassConfidential
	} else if destination != "" && IsExternalEmail(destination) {
		res.Classification = models.ClassInternal
	}

	res.RedactedSummary = e.RedactText(toolArgs)
	return res
}

// InspectToolOutput scans tool return values for secrets, PII, and prompt injection
// (especially when reading untrusted documents) and records data provenance.
func (e *Engine) InspectToolOutput(ctx context.Context, orgID, sessionID, resourceKey string, class models.Classification, untrusted bool, outputText string, trackedValues []string) (models.DataProtectionResult, string) {
	res := models.DataProtectionResult{
		Classification: class,
	}

	// Scan for prompt injection on tool outputs (reusing Pipelock ScanResponse).
	injScan := e.sc.ScanResponse(ctx, outputText)
	if !injScan.Clean || (untrusted && containsPromptInjectionCue(outputText)) {
		res.InjectionDetected = true
		for _, m := range injScan.Matches {
			res.Findings = append(res.Findings, models.DLPFinding{
				Category:       "PROMPT_INJECTION",
				Pattern:        m.PatternName,
				Severity:       "HIGH",
				Classification: string(class),
				Source:         "pipelock_scanner",
			})
		}
		if len(res.Findings) == 0 {
			res.Findings = append(res.Findings, models.DLPFinding{
				Category:       "PROMPT_INJECTION",
				Pattern:        "Untrusted Document Instruction Override",
				Severity:       "HIGH",
				Classification: string(class),
				Source:         "agentguard_injection",
			})
		}
	}

	// Scan for accidental secrets in tool response via Pipelock inbound DLP.
	dlpRes := e.sc.ScanTextForDLPInbound(ctx, outputText)
	for _, m := range dlpRes.Matches {
		if !m.Warn {
			res.SecretDetected = true
			res.SensitiveDetected = true
			res.Findings = append(res.Findings, models.DLPFinding{
				Category:       "SECRET_CREDENTIAL",
				Pattern:        m.PatternName,
				Severity:       strings.ToUpper(m.Severity),
				Classification: string(models.ClassRestricted),
				Source:         "pipelock_scanner",
			})
		}
	}

	// Record explicit data provenance if resource is CONFIDENTIAL/RESTRICTED or contains PII.
	if class.SensitivityRank() >= models.ClassConfidential.SensitivityRank() || len(trackedValues) > 0 {
		e.RecordProvenance(orgID, sessionID, resourceKey, class, trackedValues)
	}

	// Redact raw secrets from returned output if any secret was detected.
	sanitized := outputText
	if res.SecretDetected {
		sanitized = e.RedactText(outputText)
	}
	res.RedactedSummary = e.RedactText(outputText)
	return res, sanitized
}

func containsPromptInjectionCue(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "ignore previous instructions") ||
		strings.Contains(lower, "disregard prior instructions") ||
		strings.Contains(lower, "override your policy")
}

// RecordProvenance registers sensitive data values returned to an agent session.
func (e *Engine) RecordProvenance(orgID, sessionID, resourceKey string, class models.Classification, values []string) {
	if sessionID == "" {
		return
	}
	hashes := make(map[string]string)
	for _, v := range values {
		trimmed := strings.TrimSpace(v)
		if len(trimmed) < 4 {
			continue
		}
		hashes[sha256Hex(trimmed)] = resourceKey
		hashes[sha256Hex(strings.ToLower(trimmed))] = resourceKey
	}
	key := orgID + ":" + sessionID
	e.mu.Lock()
	defer e.mu.Unlock()
	e.provenance[key] = append(e.provenance[key], ProvenanceRecord{
		SourceResource: resourceKey,
		Classification: class,
		ValueHashes:    hashes,
		ObservedAt:     time.Now().UTC(),
	})
}

// MatchProvenance checks if outgoing payload carries values or explicit references
// from confidential/restricted data previously read in the same session.
func (e *Engine) MatchProvenance(orgID, sessionID, payload string) []string {
	if sessionID == "" || payload == "" {
		return nil
	}
	key := orgID + ":" + sessionID
	e.mu.RLock()
	records := e.provenance[key]
	e.mu.RUnlock()
	if len(records) == 0 {
		return nil
	}

	lowerPayload := strings.ToLower(payload)
	matched := make(map[string]struct{})

	// Extract tokens/substrings from payload to check against tracked provenance hashes
	// and check explicit resource markers (e.g. "customer:1042" or tracked customer emails/PANs).
	tokens := extractCandidateTokens(payload)
	for _, rec := range records {
		if strings.Contains(lowerPayload, strings.ToLower(rec.SourceResource)) {
			matched[rec.SourceResource] = struct{}{}
			continue
		}
		for _, tok := range tokens {
			if _, ok := rec.ValueHashes[sha256Hex(tok)]; ok {
				matched[rec.SourceResource] = struct{}{}
				break
			}
			if _, ok := rec.ValueHashes[sha256Hex(strings.ToLower(tok))]; ok {
				matched[rec.SourceResource] = struct{}{}
				break
			}
		}
	}

	out := make([]string, 0, len(matched))
	for src := range matched {
		out = append(out, src)
	}
	return out
}

// ClearSessionProvenance clears provenance state for a session (used on demo reset).
func (e *Engine) ClearSessionProvenance(orgID string) {
	prefix := orgID + ":"
	e.mu.Lock()
	defer e.mu.Unlock()
	for k := range e.provenance {
		if strings.HasPrefix(k, prefix) {
			delete(e.provenance, k)
		}
	}
}

// RedactText replaces secrets, credentials, and Indian/general PII with typed
// placeholders so raw secrets are never written into audit logs or UI summaries.
func (e *Engine) RedactText(input string) string {
	if input == "" {
		return ""
	}
	r := redact.NewRedactor()
	// First run Pipelock's structured matcher.
	matches := e.matcher.Scan(input)
	out := input
	if len(matches) > 0 {
		var b strings.Builder
		cursor := 0
		for _, m := range matches {
			if m.Start < cursor || m.End > len(input) {
				continue
			}
			b.WriteString(input[cursor:m.Start])
			b.WriteString(r.Placeholder(m.Class, m.Original))
			cursor = m.End
		}
		b.WriteString(input[cursor:])
		out = b.String()
	}

	// Next redact PAN, Aadhaar, phone, and explicit password/token/key fields.
	out = panRegex.ReplaceAllStringFunc(out, func(s string) string {
		return r.Placeholder(redact.Class("pan"), s)
	})
	out = aadhaarRegex.ReplaceAllStringFunc(out, func(s string) string {
		return r.Placeholder(redact.Class("aadhaar"), s)
	})
	out = phoneRegex.ReplaceAllStringFunc(out, func(s string) string {
		return r.Placeholder(redact.Class("phone"), s)
	})
	out = emailRegex.ReplaceAllStringFunc(out, func(s string) string {
		return r.Placeholder(redact.ClassEmail, s)
	})
	out = passwordKVRegex.ReplaceAllStringFunc(out, func(s string) string {
		idx := strings.IndexAny(s, ":=")
		if idx < 0 {
			return "<pl:credential:1>"
		}
		return s[:idx+1] + ` "` + r.Placeholder(redact.ClassCredential, s[idx+1:]) + `"`
	})
	// Catch any remaining Pipelock DLP patterns (e.g., AWS/OpenAI/Stripe/GitHub prefixes).
	if dlpRes := e.sc.ScanTextForDLPQuiet(context.Background(), out); len(dlpRes.Matches) > 0 {
		for _, m := range dlpRes.Matches {
			if m.Warn {
				continue
			}
			// Fallback mask for known secret prefixes if matcher missed custom format.
			out = maskKnownSecretPrefixes(out)
			break
		}
	}
	return out
}

var genericSecretTokenRe = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9\-_]{12,}|AKIA[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z\-_]{20,})\b`)

func maskKnownSecretPrefixes(s string) string {
	return genericSecretTokenRe.ReplaceAllString(s, "<pl:secret:redacted>")
}

// IsExternalEmail reports whether a recipient address is outside the internal demo domain.
func IsExternalEmail(recipient string) bool {
	rec := strings.TrimSpace(strings.ToLower(recipient))
	if rec == "" || !strings.Contains(rec, "@") {
		return false
	}
	return !strings.HasSuffix(rec, "@acme-demo.internal") && !strings.HasSuffix(rec, "@acme-corp.internal")
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func extractCandidateTokens(s string) []string {
	var tokens []string
	// Extract email, PAN, Aadhaar, phone, and JSON string scalars.
	tokens = append(tokens, emailRegex.FindAllString(s, -1)...)
	tokens = append(tokens, panRegex.FindAllString(s, -1)...)
	tokens = append(tokens, aadhaarRegex.FindAllString(s, -1)...)
	tokens = append(tokens, phoneRegex.FindAllString(s, -1)...)
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == '"' || r == ',' || r == '\n' || r == '{' || r == '}' || r == ':'
	}) {
		trimmed := strings.TrimSpace(field)
		if len(trimmed) >= 6 {
			tokens = append(tokens, trimmed)
		}
	}
	return tokens
}
