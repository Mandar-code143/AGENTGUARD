# Copyright 2026 AgentGuard Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Community-only multi-stage Docker build for AGENTGUARD.
# Explicitly omits the proprietary `enterprise` build tag.

# Stage 1: Build React + TypeScript + Vite administrator dashboard
FROM node:22-alpine AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run lint && npm run build

# Stage 2: Build Community-only AGENTGUARD Go binary (no -tags enterprise)
FROM golang:1.27-alpine AS go-builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web-builder /src/internal/agentguard/webassets/dist ./internal/agentguard/webassets/dist
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w" -o /out/agentguard ./cmd/agentguard

# Stage 3: Minimal non-root runtime image
FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata && \
    addgroup -g 65532 -S agentguard && \
    adduser -u 65532 -S agentguard -G agentguard
COPY --from=go-builder /out/agentguard /usr/local/bin/agentguard
USER 65532:65532

ENV PORT=8080
EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/agentguard", "--healthcheck"]

ENTRYPOINT ["/usr/local/bin/agentguard"]
