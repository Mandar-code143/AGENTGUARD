// Copyright 2026 AgentGuard Contributors
// SPDX-License-Identifier: Apache-2.0

// Package main is the Community-only entry point for AGENTGUARD:
// Secure AI Agent Access Control and Activity Monitoring System (TECHNEX-26 R5).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/rs/zerolog"

	"github.com/luckyPipewrench/pipelock/internal/agentguard/api"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/audit"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/data_protection"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/demo"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/gateway"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/identity"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/risk"
	"github.com/luckyPipewrench/pipelock/internal/agentguard/storage"
)

func main() {
	healthcheck := flag.Bool("healthcheck", false, "probe local /healthz endpoint and exit")
	flag.Parse()

	port := strings.TrimSpace(os.Getenv("PORT"))
	if port == "" {
		port = "8080"
	}

	if *healthcheck {
		os.Exit(runHealthcheck(port))
	}

	logLevel, err := zerolog.ParseLevel(strings.ToLower(strings.TrimSpace(os.Getenv("LOG_LEVEL"))))
	if err != nil || logLevel == zerolog.NoLevel {
		logLevel = zerolog.InfoLevel
	}
	logger := zerolog.New(os.Stdout).Level(logLevel).With().Timestamp().Str("service", "agentguard").Logger()

	isProd := strings.EqualFold(strings.TrimSpace(os.Getenv("ENVIRONMENT")), "production")
	demoMode := !strings.EqualFold(strings.TrimSpace(os.Getenv("DEMO_MODE")), "false")
	dbURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if isProd && dbURL != "" && !storage.ValidateDatabaseURLTLS(dbURL) {
		logger.Fatal().Msg("DATABASE_URL must enforce TLS (sslmode=require/verify-ca/verify-full) in production")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	store, err := storage.Open(ctx, storage.Config{
		DatabaseURL:     dbURL,
		SQLitePath:      strings.TrimSpace(os.Getenv("SQLITE_PATH")),
		RequirePostgres: isProd || strings.EqualFold(os.Getenv("REQUIRE_DATABASE_URL"), "true"),
	})
	if err != nil {
		logger.Fatal().Err(err).Msg("failed to initialize database storage")
	}
	defer func() {
		if cErr := store.Close(); cErr != nil {
			logger.Error().Err(cErr).Msg("error closing database pool")
		}
	}()

	if demoMode {
		if err := storage.SeedDemoData(ctx, store, strings.TrimSpace(os.Getenv("DEMO_SEED_PASSWORD"))); err != nil {
			logger.Fatal().Err(err).Msg("failed to seed demonstration workspace")
		}
	}

	authSvc, err := identity.NewService(store, identity.Config{
		SessionSecret:  os.Getenv("APP_SESSION_SECRET"),
		RequireSecret:  isProd,
		DemoMode:       demoMode,
		DemoAccessCode: os.Getenv("DEMO_ACCESS_CODE"),
	})
	if err != nil {
		logger.Fatal().Err(err).Msg("failed to initialize identity service")
	}

	dlpEngine, err := data_protection.NewEngine()
	if err != nil {
		logger.Fatal().Err(err).Msg("failed to initialize DLP & injection engine")
	}

	auditSvc, err := audit.NewService(store, audit.Config{
		SigningKeyHexOrBase64: os.Getenv("AUDIT_SIGNING_KEY"),
		RequireSigningKey:     isProd,
		CheckpointInterval:    5,
	})
	if err != nil {
		logger.Fatal().Err(err).Msg("failed to initialize audit service")
	}

	gw := gateway.NewService(store, dlpEngine, auditSvc, risk.DefaultConfig())
	runner := demo.NewRunner(store, gw, auditSvc, os.Getenv("GEMINI_API_KEY"))

	var allowedOrigins []string
	if rawOrigins := strings.TrimSpace(os.Getenv("ALLOWED_ORIGINS")); rawOrigins != "" {
		for _, o := range strings.Split(rawOrigins, ",") {
			if trimmed := strings.TrimSpace(o); trimmed != "" {
				allowedOrigins = append(allowedOrigins, trimmed)
			}
		}
	}

	apiSrv, err := api.NewServer(store, authSvc, dlpEngine, auditSvc, gw, runner, api.Config{
		AllowedOrigins: allowedOrigins,
		DemoMode:       demoMode,
		SecureCookies:  isProd || strings.EqualFold(os.Getenv("SECURE_COOKIES"), "true"),
	})
	if err != nil {
		logger.Fatal().Err(err).Msg("failed to initialize HTTP API server")
	}

	addr := "0.0.0.0:" + port
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           apiSrv.Handler(),
		ReadTimeout:       15 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info().
			Str("addr", addr).
			Str("dialect", string(store.Dialect())).
			Bool("demo_mode", demoMode).
			Str("signer_mode", auditSvc.SignerMode()).
			Msg("AGENTGUARD server listening")
		if sErr := httpSrv.ListenAndServe(); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			errCh <- sErr
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		logger.Info().Msg("shutdown signal received; draining connections")
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if sErr := httpSrv.Shutdown(shutCtx); sErr != nil {
			logger.Error().Err(sErr).Msg("HTTP server shutdown error")
		}
	case sErr := <-errCh:
		if sErr != nil {
			logger.Fatal().Err(sErr).Msg("HTTP server failed")
		}
	}
}

func runHealthcheck(port string) int {
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%s/healthz", port))
	if err != nil {
		return 1
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
