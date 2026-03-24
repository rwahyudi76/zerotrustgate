-- ============================================================
-- ZeroTrustGate — Initial Schema
-- ============================================================

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- ── Users & Workspaces ───────────────────────────────────────
CREATE TABLE users (
    id            TEXT PRIMARY KEY DEFAULT uuid_generate_v4()::text,
    email         TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    name          TEXT,
    is_active     BOOLEAN NOT NULL DEFAULT true,
    totp_secret   TEXT,                   -- encrypted TOTP secret for 2FA
    totp_enabled  BOOLEAN NOT NULL DEFAULT false,
    timezone      TEXT NOT NULL DEFAULT 'UTC',
    language      TEXT NOT NULL DEFAULT 'en',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE workspaces (
    id          TEXT PRIMARY KEY DEFAULT uuid_generate_v4()::text,
    name        TEXT NOT NULL,
    slug        TEXT NOT NULL UNIQUE,
    owner_id    TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    plan        TEXT NOT NULL DEFAULT 'free',
    -- Per-workspace security layer toggles
    mtls_required         BOOLEAN NOT NULL DEFAULT true,
    signing_required      BOOLEAN NOT NULL DEFAULT true,
    ip_rep_threshold      INTEGER NOT NULL DEFAULT 70,   -- block if score > this
    geo_allowed_countries TEXT[],                        -- NULL = allow all
    geo_blocked_countries TEXT[] NOT NULL DEFAULT '{}',
    block_tor             BOOLEAN NOT NULL DEFAULT true,
    block_vpn             BOOLEAN NOT NULL DEFAULT false,
    block_proxy           BOOLEAN NOT NULL DEFAULT false,
    block_datacenter      BOOLEAN NOT NULL DEFAULT false,
    honeypot_enabled      BOOLEAN NOT NULL DEFAULT true,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE workspace_members (
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role         TEXT NOT NULL DEFAULT 'member', -- owner | admin | member | readonly
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (workspace_id, user_id)
);

-- ── Certificates (mTLS PKI) ──────────────────────────────────
CREATE TABLE ca_certificates (
    id              TEXT PRIMARY KEY DEFAULT uuid_generate_v4()::text,
    workspace_id    TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    type            TEXT NOT NULL, -- root | intermediate
    subject_cn      TEXT NOT NULL,
    fingerprint_sha256 TEXT NOT NULL UNIQUE,
    cert_pem        TEXT NOT NULL,
    -- private key stored separately, encrypted
    expires_at      TIMESTAMPTZ NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE client_certificates (
    id                 TEXT PRIMARY KEY DEFAULT uuid_generate_v4()::text,
    workspace_id       TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    issued_to_name     TEXT NOT NULL,
    subject_cn         TEXT NOT NULL,
    fingerprint_sha256 TEXT NOT NULL UNIQUE,
    cert_pem           TEXT NOT NULL,
    serial_number      TEXT NOT NULL,
    is_revoked         BOOLEAN NOT NULL DEFAULT false,
    revoked_at         TIMESTAMPTZ,
    revocation_reason  TEXT,  -- unspecified|keyCompromise|caCompromise|affiliationChanged|superseded|cessationOfOperation
    expires_at         TIMESTAMPTZ NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_certs_workspace ON client_certificates(workspace_id);
CREATE INDEX idx_certs_fingerprint ON client_certificates(fingerprint_sha256);
CREATE INDEX idx_certs_revoked ON client_certificates(is_revoked) WHERE is_revoked = false;

-- ── JWT Fingerprints ─────────────────────────────────────────
CREATE TABLE jwt_fingerprints (
    jti              TEXT PRIMARY KEY,
    workspace_id     TEXT NOT NULL,
    user_id          TEXT,
    ip_hash          TEXT NOT NULL,        -- SHA-256(IP)
    ua_hash          TEXT NOT NULL,        -- SHA-256(User-Agent)
    cert_fingerprint TEXT,                 -- client cert fingerprint (if mTLS)
    fingerprint      TEXT NOT NULL,        -- HMAC(secret, ip_hash||ua_hash||cert_fp)
    is_revoked       BOOLEAN NOT NULL DEFAULT false,
    revoke_reason    TEXT,
    expires_at       TIMESTAMPTZ NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_jwt_fingerprints_jti ON jwt_fingerprints(jti);
CREATE INDEX idx_jwt_fingerprints_revoked ON jwt_fingerprints(is_revoked) WHERE is_revoked = false;

-- Refresh token families (for rotation with theft detection)
CREATE TABLE refresh_tokens (
    id         TEXT PRIMARY KEY DEFAULT uuid_generate_v4()::text,
    family_id  TEXT NOT NULL,      -- all tokens in same rotation chain
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    parent_id  TEXT REFERENCES refresh_tokens(id),
    cert_fingerprint TEXT,
    is_used    BOOLEAN NOT NULL DEFAULT false,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ── IP Reputation ────────────────────────────────────────────
CREATE TABLE ip_reputation (
    ip              INET PRIMARY KEY,
    score           INTEGER NOT NULL DEFAULT 0 CHECK (score BETWEEN 0 AND 100),
    abuse_count     INTEGER NOT NULL DEFAULT 0,
    is_tor          BOOLEAN NOT NULL DEFAULT false,
    is_vpn          BOOLEAN NOT NULL DEFAULT false,
    is_proxy        BOOLEAN NOT NULL DEFAULT false,
    is_datacenter   BOOLEAN NOT NULL DEFAULT false,
    country         CHAR(2),
    city            TEXT,
    asn             INTEGER,
    asn_name        TEXT,
    isp             TEXT,
    sources         JSONB NOT NULL DEFAULT '{}',  -- {abuseipdb: score, local: score}
    last_seen       TIMESTAMPTZ,
    last_checked    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE ip_behavior_embeddings (
    ip              INET PRIMARY KEY,
    workspace_id    TEXT NOT NULL,
    embedding       vector(768),           -- behavioral fingerprint
    feature_vector  JSONB NOT NULL DEFAULT '{}',
    request_count   INTEGER NOT NULL DEFAULT 0,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_ip_behavior_embedding ON ip_behavior_embeddings
    USING ivfflat (embedding vector_cosine_ops) WITH (lists = 100);

-- ── Threat Indicators ────────────────────────────────────────
CREATE TABLE threat_indicators (
    id          TEXT PRIMARY KEY DEFAULT uuid_generate_v4()::text,
    type        TEXT NOT NULL,      -- ip | asn | ja3 | ua | domain | cidr
    value       TEXT NOT NULL,
    confidence  INTEGER NOT NULL DEFAULT 50 CHECK (confidence BETWEEN 0 AND 100),
    source      TEXT NOT NULL,      -- abuseipdb | emerging_threats | spamhaus | local
    description TEXT,
    expires_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (type, value)
);

CREATE INDEX idx_threat_type_value ON threat_indicators(type, value);
CREATE INDEX idx_threat_expires ON threat_indicators(expires_at)
    WHERE expires_at IS NOT NULL;

-- ── Security Events (Audit Log) ──────────────────────────────
CREATE TABLE security_events (
    id           TEXT PRIMARY KEY DEFAULT uuid_generate_v4()::text,
    workspace_id TEXT,
    request_id   TEXT NOT NULL,
    event_type   TEXT NOT NULL,    -- mtls_rejected|ip_blocked|jwt_stolen|geo_blocked|honeypot_hit|signing_failed|policy_denied|rate_limited
    severity     TEXT NOT NULL,    -- info|low|medium|high|critical
    layer        TEXT NOT NULL,    -- mtls|ip_reputation|geo|jwt|signing|honeypot|policy|rate_limit
    decision     TEXT NOT NULL,    -- ALLOW|BLOCK|ALERT|CHALLENGE
    ip           INET,
    country      CHAR(2),
    user_agent   TEXT,
    cert_fp      TEXT,
    jti          TEXT,
    path         TEXT,
    method       TEXT,
    reason       TEXT NOT NULL,
    metadata     JSONB NOT NULL DEFAULT '{}',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_events_workspace_created ON security_events(workspace_id, created_at DESC);
CREATE INDEX idx_events_ip ON security_events(ip, created_at DESC);
CREATE INDEX idx_events_severity ON security_events(severity, created_at DESC);
CREATE INDEX idx_events_type ON security_events(event_type, created_at DESC);
-- Full text search
CREATE INDEX idx_events_reason_fts ON security_events USING gin(to_tsvector('english', reason));

-- ── Honeypot ─────────────────────────────────────────────────
CREATE TABLE honeypot_traps (
    id              TEXT PRIMARY KEY DEFAULT uuid_generate_v4()::text,
    workspace_id    TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    path_pattern    TEXT NOT NULL,     -- glob or regex
    trap_type       TEXT NOT NULL DEFAULT 'tarpit',  -- tarpit|fake_response|canary|instant_ban
    fake_response   JSONB,             -- response to return (convincing fake)
    delay_ms        INTEGER NOT NULL DEFAULT 30000,  -- tarpit delay
    auto_ban_hours  INTEGER NOT NULL DEFAULT 24,
    is_active       BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE honeypot_hits (
    id          TEXT PRIMARY KEY DEFAULT uuid_generate_v4()::text,
    trap_id     TEXT NOT NULL REFERENCES honeypot_traps(id),
    workspace_id TEXT NOT NULL,
    ip          INET NOT NULL,
    user_agent  TEXT,
    method      TEXT,
    path        TEXT,
    headers     JSONB,
    body_hash   TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_honeypot_hits_ip ON honeypot_hits(ip, created_at DESC);
CREATE INDEX idx_honeypot_hits_trap ON honeypot_hits(trap_id, created_at DESC);

-- ── Canary Tokens ────────────────────────────────────────────
CREATE TABLE canary_tokens (
    id           TEXT PRIMARY KEY DEFAULT uuid_generate_v4()::text,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    token        TEXT NOT NULL UNIQUE,
    description  TEXT,
    fired_at     TIMESTAMPTZ,
    fired_ip     INET,
    fired_ua     TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ── Policies (RBAC/ABAC) ─────────────────────────────────────
CREATE TABLE policies (
    id           TEXT PRIMARY KEY DEFAULT uuid_generate_v4()::text,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    version      INTEGER NOT NULL DEFAULT 1,
    effect       TEXT NOT NULL, -- ALLOW | DENY
    principals   JSONB NOT NULL DEFAULT '[]',  -- [{type: 'role', value: 'admin'}]
    resources    JSONB NOT NULL DEFAULT '[]',  -- [{path: '/api/users/*', methods: ['GET']}]
    conditions   JSONB NOT NULL DEFAULT '{}',  -- ABAC conditions
    is_active    BOOLEAN NOT NULL DEFAULT true,
    created_by   TEXT REFERENCES users(id),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE policy_versions (
    id          TEXT PRIMARY KEY DEFAULT uuid_generate_v4()::text,
    policy_id   TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    version     INTEGER NOT NULL,
    snapshot    JSONB NOT NULL,  -- full policy snapshot at this version
    changed_by  TEXT REFERENCES users(id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ── Request Signing Keys ─────────────────────────────────────
CREATE TABLE signing_keys (
    id           TEXT PRIMARY KEY DEFAULT uuid_generate_v4()::text,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    key_hash     TEXT NOT NULL UNIQUE,   -- SHA-256 of plaintext key
    key_prefix   TEXT NOT NULL,          -- first 8 chars for display
    is_active    BOOLEAN NOT NULL DEFAULT true,
    rotated_at   TIMESTAMPTZ,            -- set when key is in rotation-overlap period
    overlap_ends TIMESTAMPTZ,            -- when old key stops being valid after rotation
    last_used_at TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Nonce store for replay prevention
CREATE TABLE nonces (
    value      TEXT PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_nonces_expires ON nonces(expires_at);

-- WebAuthn credentials
CREATE TABLE webauthn_credentials (
    id           TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    public_key   BYTEA NOT NULL,
    aaguid       BYTEA,
    sign_count   BIGINT NOT NULL DEFAULT 0,
    transports   TEXT[],
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
