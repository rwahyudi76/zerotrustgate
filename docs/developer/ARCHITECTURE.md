# ZeroTrustGate — Architecture Guide

> For developers contributing to or maintaining ZeroTrustGate.

---

## Repository Layout

```
zerotrustgate/
├── apps/
│   ├── gateway/                  # Go 1.22 — core security gateway
│   │   ├── cmd/server/           # Entrypoint: main.go
│   │   ├── internal/             # Private packages (not importable externally)
│   │   │   ├── audit/            # Security event logging (DB + Redis pub/sub)
│   │   │   ├── health/           # Health check handler
│   │   │   ├── honeypot/         # Trap engine (tarpit, auto-ban, canary tokens)
│   │   │   ├── jwt/              # JWT fingerprinting + theft detection
│   │   │   ├── mtls/             # mTLS TLS config + cert fingerprinting
│   │   │   ├── policy/           # RBAC/ABAC + OPA integration
│   │   │   ├── ratelimit/        # Adaptive rate limiting (Redis sliding window)
│   │   │   ├── reputation/       # IP scoring (AbuseIPDB + local + pgvector)
│   │   │   └── signing/          # HMAC-SHA256 request signing + nonce
│   │   ├── migrations/
│   │   │   └── 001_init.sql      # Full 17-table schema
│   │   └── pkg/                  # Shared packages (config, logger, metrics)
│   │       ├── config/           # Environment-based config
│   │       ├── logger/           # Structured zap logger
│   │       └── metrics/          # Prometheus instrumentation
│   └── web/                      # Next.js 14 management dashboard
│       └── src/app/
│           ├── poc/page.tsx      # Design system POC (canonical style reference)
│           ├── dashboard/        # Threat dashboard
│           ├── events/           # Security event feed
│           └── settings/         # Workspace configuration
├── infra/docker/                 # Container configuration
├── docs/
│   ├── developer/ARCHITECTURE.md # This file
│   └── user/GETTING_STARTED.md  # End-user guide
├── scripts/                      # Cert generation, DB seeding
├── docker-compose.yml            # Local development infrastructure
├── .gitlab-ci.yml                # CI/CD pipeline
└── Makefile                      # Developer commands
```

---

## The Eight-Layer Pipeline

Every API request passes through all 8 layers sequentially. The first failure terminates the request with an appropriate error. Layers are designed to be fast (< 5ms total overhead).

```
Request
   │
   ▼
┌─────────────────────────────────────────┐
│  Layer 1: mTLS                          │  TLS 1.3 minimum
│  - Validates client certificate         │  Cert revocation check
│  - Extracts cert fingerprint            │  CRL + OCSP stapling
└──────────────────────┬──────────────────┘
                       │ PASS
                       ▼
┌─────────────────────────────────────────┐
│  Layer 2: IP Reputation                 │  < 1ms (Redis cache)
│  - AbuseIPDB score lookup               │  or < 5ms (API call)
│  - Datacenter / ASN detection           │  Score 0-100
│  - Blocks IPs scoring > threshold       │  Default threshold: 70
└──────────────────────┬──────────────────┘
                       │ PASS
                       ▼
┌─────────────────────────────────────────┐
│  Layer 3: Geo + VPN/Tor/Proxy           │  MaxMind GeoLite2
│  - Country allow/block lists            │  Dan.me.uk Tor list
│  - VPN / Tor exit node detection        │  IP-API.com ASN check
│  - JA3 TLS fingerprint analysis         │
└──────────────────────┬──────────────────┘
                       │ PASS
                       ▼
┌─────────────────────────────────────────┐
│  Layer 4: JWT Fingerprinting            │  HMAC-SHA256
│  - Validates RS256 signed token         │  Binding: IP + UA + cert
│  - Checks token fingerprint (HMAC)      │  Instant revoke on mismatch
│  - Detects stolen tokens                │  → family revocation
└──────────────────────┬──────────────────┘
                       │ PASS
                       ▼
┌─────────────────────────────────────────┐
│  Layer 5: Request Signing               │  HMAC-SHA256
│  - Validates X-Request-Signature        │  Canonical: METHOD+PATH+TS+NONCE+BODY_HASH
│  - Checks timestamp window (±5 min)     │  Nonce stored in Redis (SETNX)
│  - Prevents replay via nonce            │  Atomic replay detection
└──────────────────────┬──────────────────┘
                       │ PASS
                       ▼
┌─────────────────────────────────────────┐
│  Layer 6: Honeypot                      │  Runs BEFORE auth
│  - Matches path against trap list       │  17 default trap paths
│  - Tarpit: 30s delay + fake response    │  Wastes attacker resources
│  - Auto-bans IP (Redis + DB)            │  24h default ban
│  - Canary tokens for breach detection  │  1x1 pixel tracking image
└──────────────────────┬──────────────────┘
                       │ PASS
                       ▼
┌─────────────────────────────────────────┐
│  Layer 7: Policy Engine                 │  RBAC + ABAC
│  - Evaluates workspace RBAC policies    │  OPA integration optional
│  - Attribute-based access control       │  Dynamic policy reload
│  - Resource-level permissions           │
└──────────────────────┬──────────────────┘
                       │ PASS
                       ▼
┌─────────────────────────────────────────┐
│  Layer 8: Rate Limiting                 │  Redis sliding window
│  - Per-IP: 100 req/min default          │  Returns X-RateLimit-* headers
│  - Per-token: 60 req/min               │  Retry-After on 429
│  - Per-workspace: 10,000 req/min        │
└──────────────────────┬──────────────────┘
                       │ PASS
                       ▼
                  Downstream Service
```

---

## Key Design Decisions

### Why mTLS?

Standard TLS verifies the server. mTLS also verifies the client. Every service calling the gateway must present a valid certificate signed by the workspace's local CA. This means:

- Stolen API keys alone are insufficient without the matching certificate
- Certificate revocation (CRL + OCSP) provides instant access termination
- Cert fingerprint is included in the JWT fingerprint HMAC → cert theft triggers token revocation

### JWT Fingerprinting

The standard JWT spec doesn't bind a token to the client that originally authenticated. We solve this with HMAC-SHA256 fingerprinting:

```
fingerprint = HMAC-SHA256(secret, SHA256(ip) | SHA256(ua) | cert_fingerprint)
```

This fingerprint is stored in `jwt_fingerprints` table at token issuance. On every request, we recompute it and compare. A mismatch means either:
1. The token was stolen and is being used from a different context
2. The client's certificate changed unexpectedly

On mismatch: token is immediately revoked (Redis + DB), a CRITICAL security event is logged, and the attacker's IP is flagged.

**Mobile allowance**: IP changes within the same `/24` subnet are permitted to accommodate mobile users switching between cell towers without re-authenticating.

### Honeypot Tarpit vs. Instant Ban

- **Tarpit** (default): 30s delay before 200 OK with fake JSON. Wastes attacker's parallel connection threads without revealing the trap.
- **Instant Ban**: Immediate 404 for scanners that don't benefit from delay.
- **Canary tokens**: Embedded URLs in sensitive documents. When accessed externally, fires a CRITICAL alert (indicates data exfiltration).

### Redis Key Patterns

| Key | Purpose | TTL |
|---|---|---|
| `ztg:banned_ip:{ip}` | IP ban (honeypot/manual) | Configurable (default 24h) |
| `ztg:revoked_jti:{jti}` | JWT revocation (fast path) | 24h |
| `ztg:iprep:{ip}` | IP reputation cache | 1h |
| `ztg:nonce:{nonce}` | Request signing nonce | 10 min |
| `ztg:rl:ip:{ip}:{minute}` | IP rate limit counter | 2 min |
| `ztg:rl:token:{jti}:{minute}` | Token rate limit counter | 2 min |
| `ztg:rl:ws:{wsId}:{minute}` | Workspace rate limit counter | 2 min |

### Database Schema Summary

| Table | Purpose |
|---|---|
| `users` | User accounts (TOTP, WebAuthn, language, timezone) |
| `workspaces` | Tenant configuration (mTLS required, geo rules, thresholds) |
| `ca_certificates` | Root + intermediate CAs per workspace |
| `client_certificates` | Issued client certs with revocation state |
| `jwt_fingerprints` | Token binding records (IP hash, UA hash, cert FP) |
| `refresh_tokens` | Rotation family tracking (theft detection) |
| `ip_reputation` | Scored IP records with Tor/VPN/datacenter flags |
| `ip_behavior_embeddings` | pgvector(768) behavioral fingerprints |
| `threat_indicators` | IOCs: IPs, domains, CIDR ranges, UA strings |
| `security_events` | Immutable audit log with metadata JSONB |
| `honeypot_traps` | Configured traps per workspace |
| `honeypot_hits` | Hits with headers JSONB (forensic evidence) |
| `canary_tokens` | Embedded tracking tokens |
| `policies` | RBAC/ABAC rules (principals/resources/conditions JSONB) |
| `signing_keys` | HMAC keys per workspace |
| `nonces` | Persistent nonce storage (Redis is primary, DB is backup) |
| `webauthn_credentials` | FIDO2/Passkey credential records |

---

## Adding a New Security Layer

1. Create `internal/{layername}/` package with a `Service` struct and `Middleware()` method
2. Add configuration fields to `pkg/config/config.go`
3. Add the middleware to `cmd/server/main.go` in the correct pipeline position
4. Add corresponding API routes to the management router
5. Write unit tests using miniredis/pgxmock where applicable
6. Add a `Trello card` in the appropriate phase list

---

## Environment Variables

See `.env.example` for the full list. Required variables that have no default:

- `DATABASE_URL` — PostgreSQL connection string
- `JWT_FINGERPRINT_SECRET` — 32-byte random secret for HMAC fingerprinting
- `ENCRYPTION_KEY` — 64-char hex (AES-256-GCM) for encrypting CA private keys
- `TLS_CERT_FILE`, `TLS_KEY_FILE`, `TLS_CA_CERT_FILE` — Server certificates

---

## Local Development Setup

```bash
# 1. Install tools
brew install go node docker

# 2. Start infrastructure
make infra

# 3. Generate development certificates
make certs

# 4. Copy and edit environment
cp .env.example .env
# Edit .env: set DATABASE_URL, JWT_FINGERPRINT_SECRET, ENCRYPTION_KEY

# 5. Apply database schema
make migrate

# 6. Start gateway (requires air for hot-reload)
go install github.com/air-verse/air@latest
make dev-gateway

# 7. Start web dashboard (separate terminal)
cd apps/web && npm install
make dev-web

# 8. Access
# Gateway:   https://localhost:8443
# Dashboard: http://localhost:3001
# POC page:  http://localhost:3001/poc
# Grafana:   http://localhost:3101 (admin/ztg_dev)
```

---

## Running Tests

```bash
# All tests
make test

# Gateway only (with race detector)
make test-gateway

# Web only
make test-web

# Individual package
cd apps/gateway && go test -v ./internal/honeypot/...
cd apps/gateway && go test -v ./internal/signing/...
cd apps/gateway && go test -v ./internal/ratelimit/...
```

---

## Security Architecture Notes

- **No secret in code** — all secrets via environment variables or HSM
- **Fail closed** — any middleware error results in request denial, not pass-through
- **Async audit logging** — security events never block the request path (goroutine)
- **Defense in depth** — removing one layer does not compromise the system
- **Distroless production image** — final Docker image has no shell, no package manager
- **FIPS mode** — TLS cipher suites are restricted to FIPS 140-2 approved algorithms
