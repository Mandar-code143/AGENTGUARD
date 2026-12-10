// Copyright 2026 AgentGuard Contributors
// SPDX-License-Identifier: Apache-2.0

// Package storage implements PostgreSQL (Supabase Free) and local SQLite
// persistence for AGENTGUARD with embedded schema migrations and transactional
// approval and audit-chain guarantees.
package storage

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

//go:embed migrations/sqlite/*.sql migrations/postgres/*.sql
var migrationsFS embed.FS

// Dialect identifies the active SQL backend.
type Dialect string

const (
	DialectSQLite   Dialect = "sqlite"
	DialectPostgres Dialect = "postgres"
)

// Config configures database connectivity and safety mode.
type Config struct {
	DatabaseURL     string
	SQLitePath      string
	RequirePostgres bool // true in production so volatile local fallback is refused
	MaxOpenConns    int
	MaxIdleConns    int
	ConnMaxLifetime time.Duration
}

// Store wraps database/sql with dialect-aware query rebinding and audit serialization.
type Store struct {
	db      *sql.DB
	dialect Dialect
	auditMu sync.Mutex
}

// Open validates configuration, connects to PostgreSQL or local SQLite, configures
// connection pooling, verifies connectivity, and runs schema migrations.
func Open(ctx context.Context, cfg Config) (*Store, error) {
	dbURL := strings.TrimSpace(cfg.DatabaseURL)
	if cfg.RequirePostgres && dbURL == "" {
		return nil, errors.New("storage: DATABASE_URL is required in production mode (refusing volatile fallback)")
	}

	var db *sql.DB
	var dialect Dialect
	var err error

	if dbURL != "" {
		if !strings.HasPrefix(dbURL, "postgres://") && !strings.HasPrefix(dbURL, "postgresql://") {
			return nil, fmt.Errorf("storage: unsupported DATABASE_URL scheme (expected postgres:// or postgresql://)")
		}
		connCfg, parseErr := pgx.ParseConfig(dbURL)
		if parseErr != nil {
			return nil, fmt.Errorf("storage: parse DATABASE_URL: %w", parseErr)
		}
		// Simple protocol ensures compatibility with PgBouncer / Supabase Transaction Pooler.
		connCfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
		db = stdlib.OpenDB(*connCfg)
		dialect = DialectPostgres

		maxOpen := cfg.MaxOpenConns
		if maxOpen <= 0 {
			maxOpen = 10
		}
		maxIdle := cfg.MaxIdleConns
		if maxIdle <= 0 {
			maxIdle = 5
		}
		life := cfg.ConnMaxLifetime
		if life <= 0 {
			life = 30 * time.Minute
		}
		db.SetMaxOpenConns(maxOpen)
		db.SetMaxIdleConns(maxIdle)
		db.SetConnMaxLifetime(life)
	} else {
		path := strings.TrimSpace(cfg.SQLitePath)
		if path == "" {
			path = "file:agentguard_dev.db?_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=journal_mode(WAL)"
		} else if !strings.Contains(path, "?") && path != ":memory:" {
			path = path + "?_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=journal_mode(WAL)"
		}
		db, err = sql.Open("sqlite", path)
		if err != nil {
			return nil, fmt.Errorf("storage: open sqlite: %w", err)
		}
		// Single writer connection prevents SQLITE_BUSY under concurrent tests.
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
		dialect = DialectSQLite
	}

	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("storage: ping %s: %w", dialect, err)
	}

	if dialect == DialectSQLite {
		if _, err := db.ExecContext(ctx, `PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;`); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("storage: configure sqlite pragmas: %w", err)
		}
	}

	s := &Store{db: db, dialect: dialect}
	if err := s.Migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// ValidateDatabaseURLTLS checks whether a production Postgres DSN requests TLS.
func ValidateDatabaseURLTLS(dbURL string) bool {
	u, err := url.Parse(dbURL)
	if err != nil {
		return false
	}
	q := u.Query()
	mode := strings.ToLower(q.Get("sslmode"))
	return mode == "" || mode == "require" || mode == "verify-ca" || mode == "verify-full"
}

// Dialect returns the active backend dialect.
func (s *Store) Dialect() Dialect { return s.dialect }

// Ping verifies database reachability.
func (s *Store) Ping(ctx context.Context) error {
	if s == nil || s.db == nil {
		return errors.New("storage not initialized")
	}
	return s.db.PingContext(ctx)
}

// Close closes the underlying database pool cleanly.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Migrate applies embedded schema migrations idempotently.
func (s *Store) Migrate(ctx context.Context) error {
	dir := "migrations/sqlite"
	if s.dialect == DialectPostgres {
		dir = "migrations/postgres"
	}
	raw, err := migrationsFS.ReadFile(dir + "/001_init.sql")
	if err != nil {
		return fmt.Errorf("storage: read migration: %w", err)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("storage: begin migration tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, string(raw)); err != nil {
		return fmt.Errorf("storage: apply migration 001: %w", err)
	}

	var count int
	if err := tx.QueryRowContext(ctx, s.rebind(`SELECT COUNT(*) FROM schema_migrations WHERE version = ?`), 1).Scan(&count); err != nil {
		return fmt.Errorf("storage: check schema_migrations: %w", err)
	}
	if count == 0 {
		if _, err := tx.ExecContext(ctx, s.rebind(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`), 1, formatTime(time.Now().UTC())); err != nil {
			return fmt.Errorf("storage: record migration 001: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("storage: commit migration: %w", err)
	}
	return nil
}

// rebind converts `?` placeholders to `$1, $2, ...` for PostgreSQL.
func (s *Store) rebind(query string) string {
	if s.dialect != DialectPostgres {
		return query
	}
	var b strings.Builder
	b.Grow(len(query) + 16)
	arg := 1
	inSingleQuote := false
	for i := 0; i < len(query); i++ {
		ch := query[i]
		if ch == '\'' {
			inSingleQuote = !inSingleQuote
			b.WriteByte(ch)
			continue
		}
		if ch == '?' && !inSingleQuote {
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(arg))
			arg++
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

func formatNullableTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return formatTime(*t)
}

// scanTime scans either a native time.Time (Postgres) or RFC3339Nano TEXT (SQLite).
func scanTime(v any) (time.Time, error) {
	switch tv := v.(type) {
	case time.Time:
		return tv.UTC(), nil
	case string:
		if tv == "" {
			return time.Time{}, nil
		}
		t, err := time.Parse(time.RFC3339Nano, tv)
		if err != nil {
			return time.Time{}, err
		}
		return t.UTC(), nil
	case []byte:
		return scanTime(string(tv))
	case nil:
		return time.Time{}, nil
	default:
		return time.Time{}, fmt.Errorf("unsupported time scan type %T", v)
	}
}

// timeScanner simplifies scanning timestamps across SQLite (TEXT) and Postgres (TIMESTAMPTZ).
type timeScanner struct {
	raw any
}

func (ts *timeScanner) Scan(src any) error {
	ts.raw = src
	return nil
}

func (ts *timeScanner) Time() time.Time {
	t, _ := scanTime(ts.raw)
	return t
}

func (ts *timeScanner) Ptr() *time.Time {
	if ts.raw == nil {
		return nil
	}
	t, err := scanTime(ts.raw)
	if err != nil || t.IsZero() {
		return nil
	}
	return &t
}
