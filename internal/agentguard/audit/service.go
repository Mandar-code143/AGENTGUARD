// Copyright 2026 AgentGuard Contributors
// SPDX-License-Identifier: Apache-2.0

// Package audit implements AGENTGUARD's tamper-evident SHA-256 hash chain,
// Ed25519-signed checkpoints, and independent chain integrity verification.
package audit

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/luckyPipewrench/pipelock/internal/agentguard/models"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/storage"
)

var ErrMissingSigningKey = errors.New("AUDIT_SIGNING_KEY is required in production mode")

// Config configures the Ed25519 checkpoint signer.
type Config struct {
	SigningKeyHexOrBase64 string
	RequireSigningKey     bool
	CheckpointInterval    int // emit signed checkpoint every N events (default 5)
}

// Service manages tamper-evident audit recording, checkpoint signing, and verification.
type Service struct {
	store              *storage.Store
	privKey            ed25519.PrivateKey
	pubKey             ed25519.PublicKey
	pubKeyHex          string
	signerMode         string
	checkpointInterval int
}

// NewService initializes the audit service. In production (RequireSigningKey=true),
// missing or invalid AUDIT_SIGNING_KEY fails closed instead of silently fabricating a key.
func NewService(store *storage.Store, cfg Config) (*Service, error) {
	interval := cfg.CheckpointInterval
	if interval <= 0 {
		interval = 5
	}

	rawKey := strings.TrimSpace(cfg.SigningKeyHexOrBase64)
	if rawKey == "" {
		if cfg.RequireSigningKey {
			return nil, ErrMissingSigningKey
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("audit: generate dev ed25519 key: %w", err)
		}
		return &Service{
			store:              store,
			privKey:            priv,
			pubKey:             pub,
			pubKeyHex:          hex.EncodeToString(pub),
			signerMode:         "ephemeral_dev",
			checkpointInterval: interval,
		}, nil
	}

	priv, err := parseEd25519PrivateKey(rawKey)
	if err != nil {
		return nil, fmt.Errorf("audit: parse AUDIT_SIGNING_KEY: %w", err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	return &Service{
		store:              store,
		privKey:            priv,
		pubKey:             pub,
		pubKeyHex:          hex.EncodeToString(pub),
		signerMode:         "configured_env",
		checkpointInterval: interval,
	}, nil
}

func parseEd25519PrivateKey(raw string) (ed25519.PrivateKey, error) {
	if b, err := hex.DecodeString(raw); err == nil {
		switch len(b) {
		case ed25519.SeedSize:
			return ed25519.NewKeyFromSeed(b), nil
		case ed25519.PrivateKeySize:
			return ed25519.PrivateKey(b), nil
		}
	}
	if b, err := base64.StdEncoding.DecodeString(raw); err == nil {
		switch len(b) {
		case ed25519.SeedSize:
			return ed25519.NewKeyFromSeed(b), nil
		case ed25519.PrivateKeySize:
			return ed25519.PrivateKey(b), nil
		}
	}
	return nil, errors.New("must be 32-byte seed or 64-byte private key encoded as hex or base64")
}

// PublicKeyHex returns the active Ed25519 verification key in hex.
func (s *Service) PublicKeyHex() string {
	return s.pubKeyHex
}

// SignerMode reports whether the signing key comes from env ("configured_env") or dev ("ephemeral_dev").
func (s *Service) SignerMode() string {
	return s.signerMode
}

// Record appends an audit event to the org's hash chain and periodically signs a checkpoint.
func (s *Service) Record(ctx context.Context, ev models.AuditEvent) (models.AuditEvent, error) {
	if ev.EventID == "" {
		ev.EventID = "evt-" + uuid.NewString()
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	saved, err := s.store.AppendAuditEvent(ctx, ev)
	if err != nil {
		return saved, err
	}
	if saved.Seq%int64(s.checkpointInterval) == 0 || saved.Seq == 1 {
		_, _ = s.CreateCheckpoint(ctx, saved.OrgID, saved)
	}
	return saved, nil
}

// CreateCheckpoint signs the current chain head with Ed25519 and stores an AuditCheckpoint.
func (s *Service) CreateCheckpoint(ctx context.Context, orgID string, head models.AuditEvent) (models.AuditCheckpoint, error) {
	now := time.Now().UTC()
	msg := checkpointMessage(orgID, head.Seq, head.CurrentHash)
	sig := ed25519.Sign(s.privKey, msg)
	cp := models.AuditCheckpoint{
		ID:           "chk-" + uuid.NewString(),
		OrgID:        orgID,
		FromSeq:      1,
		ToSeq:        head.Seq,
		HeadHash:     head.CurrentHash,
		PublicKeyHex: s.pubKeyHex,
		SignatureHex: hex.EncodeToString(sig),
		SignerMode:   s.signerMode,
		CreatedAt:    now,
	}
	if err := s.store.CreateAuditCheckpoint(ctx, cp); err != nil {
		return cp, err
	}
	return cp, nil
}

func checkpointMessage(orgID string, toSeq int64, headHash string) []byte {
	sum := sha256.Sum256([]byte(fmt.Sprintf("agentguard-checkpoint-v1|%s|%d|%s", orgID, toSeq, headHash)))
	return sum[:]
}

// VerifyOrgChain verifies the stored audit chain and checkpoints for an organisation.
func (s *Service) VerifyOrgChain(ctx context.Context, orgID string) (models.AuditVerificationReport, error) {
	events, err := s.store.ListAuditEvents(ctx, orgID, 10000, true)
	if err != nil {
		return models.AuditVerificationReport{}, err
	}
	checkpoints, err := s.store.ListAuditCheckpoints(ctx, orgID)
	if err != nil {
		return models.AuditVerificationReport{}, err
	}
	return VerifyEventsAndCheckpoints(orgID, events, checkpoints, s.pubKey, s.signerMode), nil
}

// VerifyEventsAndCheckpoints deterministically verifies hash linkage, event digests,
// sequence continuity, and Ed25519 checkpoint signatures on any slice of events.
// Used both for live verification and for Scenario 8 tampered-copy tests.
func VerifyEventsAndCheckpoints(
	orgID string,
	events []models.AuditEvent,
	checkpoints []models.AuditCheckpoint,
	trustedPubKey ed25519.PublicKey,
	signerMode string,
) models.AuditVerificationReport {
	report := models.AuditVerificationReport{
		TotalEvents:          len(events),
		VerifiedAt:           time.Now().UTC(),
		HonestLimitationNote: "Hash chains and application-signed checkpoints detect post-write modifications in storage, but cannot prove events were omitted prior to persistence or protect against a compromised host holding the signing key.",
	}

	if len(events) == 0 {
		report.Status = "INCOMPLETE_EVIDENCE"
		report.MissingOrIncomplete = true
		report.SignatureStatus = "NO_CHECKPOINTS"
		report.FailureReason = "no audit events recorded yet"
		return report
	}

	expectedPrev := models.GenesisAuditHash
	seqIndex := make(map[int64]models.AuditEvent, len(events))
	var prevSeq int64

	for i, ev := range events {
		if i > 0 && ev.Seq <= prevSeq {
			report.Status = "INCOMPLETE_EVIDENCE"
			report.MissingOrIncomplete = true
			report.FailureSeq = ev.Seq
			report.FailureEventID = ev.EventID
			report.FailureReason = fmt.Sprintf("non-monotonic audit sequence at seq %d (previous %d)", ev.Seq, prevSeq)
			return report
		}
		if ev.PrevAuditHash != expectedPrev {
			report.Status = "TAMPERING_DETECTED"
			report.TamperingDetected = true
			report.FailureSeq = ev.Seq
			report.FailureEventID = ev.EventID
			report.FailureReason = fmt.Sprintf("hash-chain link broken at seq %d: expected previous_audit_hash %s, got %s", ev.Seq, expectedPrev, ev.PrevAuditHash)
			return report
		}
		computed, err := models.ComputeAuditEventHash(ev)
		if err != nil || computed != ev.CurrentHash {
			report.Status = "TAMPERING_DETECTED"
			report.TamperingDetected = true
			report.FailureSeq = ev.Seq
			report.FailureEventID = ev.EventID
			report.FailureReason = fmt.Sprintf("event content digest mismatch at seq %d (%s): stored hash %s != computed %s", ev.Seq, ev.EventID, ev.CurrentHash, computed)
			return report
		}
		expectedPrev = ev.CurrentHash
		prevSeq = ev.Seq
		seqIndex[ev.Seq] = ev
		report.LastVerifiedSeq = ev.Seq
		report.LastVerifiedEventID = ev.EventID
	}

	// Verify checkpoints if present.
	if len(checkpoints) == 0 {
		report.Status = "CHAIN_VERIFIED"
		report.ChainVerified = true
		report.SignatureStatus = "NO_CHECKPOINTS"
		return report
	}

	verifiedCPs := 0
	for _, cp := range checkpoints {
		ev, ok := seqIndex[cp.ToSeq]
		if !ok {
			report.Status = "INCOMPLETE_EVIDENCE"
			report.MissingOrIncomplete = true
			report.SignatureStatus = "MISSING_CHECKPOINT_EVENT"
			report.FailureSeq = cp.ToSeq
			report.FailureReason = fmt.Sprintf("checkpoint %s references missing event seq %d", cp.ID, cp.ToSeq)
			return report
		}
		if ev.CurrentHash != cp.HeadHash {
			report.Status = "TAMPERING_DETECTED"
			report.TamperingDetected = true
			report.SignatureStatus = "CHECKPOINT_HASH_MISMATCH"
			report.FailureSeq = cp.ToSeq
			report.FailureEventID = ev.EventID
			report.FailureReason = fmt.Sprintf("checkpoint %s head hash mismatch at seq %d", cp.ID, cp.ToSeq)
			return report
		}
		pubBytes, err := hex.DecodeString(cp.PublicKeyHex)
		if err != nil || len(pubBytes) != ed25519.PublicKeySize {
			report.Status = "TAMPERING_DETECTED"
			report.TamperingDetected = true
			report.SignatureStatus = "SIGNATURE_INVALID"
			report.FailureReason = fmt.Sprintf("checkpoint %s carries malformed public key", cp.ID)
			return report
		}
		sigBytes, err := hex.DecodeString(cp.SignatureHex)
		if err != nil || len(sigBytes) != ed25519.SignatureSize {
			report.Status = "TAMPERING_DETECTED"
			report.TamperingDetected = true
			report.SignatureStatus = "SIGNATURE_INVALID"
			report.FailureReason = fmt.Sprintf("checkpoint %s carries malformed signature", cp.ID)
			return report
		}
		msg := checkpointMessage(orgID, cp.ToSeq, cp.HeadHash)
		if !ed25519.Verify(ed25519.PublicKey(pubBytes), msg, sigBytes) {
			report.Status = "TAMPERING_DETECTED"
			report.TamperingDetected = true
			report.SignatureStatus = "SIGNATURE_INVALID"
			report.FailureSeq = cp.ToSeq
			report.FailureReason = fmt.Sprintf("checkpoint %s Ed25519 signature verification failed", cp.ID)
			return report
		}
		if len(trustedPubKey) == ed25519.PublicKeySize && cp.SignerMode == "configured_env" {
			// When using a configured production key, ensure the checkpoint matches the trusted public key.
			if hex.EncodeToString(trustedPubKey) != cp.PublicKeyHex {
				report.Status = "TAMPERING_DETECTED"
				report.TamperingDetected = true
				report.SignatureStatus = "UNTRUSTED_SIGNER_KEY"
				report.FailureReason = fmt.Sprintf("checkpoint %s signed by untrusted key %s", cp.ID, cp.PublicKeyHex)
				return report
			}
		}
		verifiedCPs++
	}

	report.Status = "CHAIN_VERIFIED"
	report.ChainVerified = true
	report.CheckpointsVerified = verifiedCPs
	if signerMode == "ephemeral_dev" {
		report.SignatureStatus = "EPHEMERAL_DEV_KEY"
	} else {
		report.SignatureStatus = "VERIFIED"
	}
	return report
}
