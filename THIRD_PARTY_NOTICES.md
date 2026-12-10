# Third-Party Notices & Upstream Attribution

## Upstream Foundation: Pipelock Community
AGENTGUARD is adapted from and builds upon the open-source Community core of **Pipelock** (`https://github.com/luckyPipewrench/pipelock`), Copyright 2026 Joshua Waldrep and Pipelock contributors, licensed under the **Apache License, Version 2.0** (`LICENSE`, `NOTICE`).

### Retained Upstream Community Packages Used by AGENTGUARD
- `internal/scanner` — URL/Text DLP scanning, checksum validators, and prompt-injection wording scanner (Apache-2.0)
- `internal/redact` — Typed placeholder redactor and structured sensitive-class matcher (Apache-2.0)
- `internal/jcs` — RFC 8785 JSON Canonicalization Scheme implementation (Apache-2.0)
- `internal/config` — Action constants and default scanner configuration (Apache-2.0)
- `internal/signing`, `internal/receipt`, `internal/recorder`, `internal/proxy`, `internal/mcp` — Retained intact in the upstream Community workspace (Apache-2.0)

### Excluded Proprietary / ELv2 Components
Per `NOTICE` and `enterprise/LICENSE`, all files under `enterprise/` and any files carrying `//go:build enterprise` are licensed under the **Elastic License 2.0 (ELv2)**. AGENTGUARD **does not** import, copy, build, or ship any `enterprise/` packages or `enterprise` build tags.

## Key Open-Source Dependencies
### Go (`go.mod`)
- `github.com/jackc/pgx/v5` — PostgreSQL driver (MIT)
- `modernc.org/sqlite` — Pure-Go SQLite driver (BSD-3-Clause)
- `golang.org/x/crypto`, `golang.org/x/time`, `golang.org/x/net`, `golang.org/x/text` — Go extended libraries (BSD-3-Clause)
- `github.com/google/uuid` — UUID generation (BSD-3-Clause)
- `github.com/rs/zerolog` — Structured JSON logging (MIT)
- `github.com/spf13/cobra` — CLI framework (Apache-2.0)
- `github.com/prometheus/client_golang` — Metrics (Apache-2.0)

### Frontend (`web/package.json`)
- `react`, `react-dom` — UI library (MIT)
- `lucide-react` — Icon set (ISC)
- `recharts` — Charting library (MIT)
- `tailwindcss` — Utility CSS framework (MIT)
- `vite`, `typescript` — Build tooling (MIT / Apache-2.0)
