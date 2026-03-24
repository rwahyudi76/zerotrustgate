# ZeroTrustGate — Getting Started

> Zero-Trust API Security Gateway. Every request is untrusted by default.

---

## What is ZeroTrustGate?

ZeroTrustGate is an API security gateway that sits in front of your services. Before any request reaches your API, it must pass through **8 security validation layers**:

1. **Mutual TLS** — your client must present a valid certificate
2. **IP Reputation** — malicious IPs are blocked automatically
3. **Geo-Blocking** — block traffic by country, VPN, Tor, or proxy
4. **JWT Fingerprinting** — detects stolen tokens in real time
5. **Request Signing** — every request must be HMAC-signed (prevents tampering + replay)
6. **Honeypot Traps** — catches automated scanners before they reach your API
7. **Policy Engine** — role-based + attribute-based access control
8. **Rate Limiting** — per-IP, per-token, and per-workspace limits

---

## Quick Start (5 Steps)

### Step 1 — Create a Workspace

A workspace represents one of your projects or environments.

```bash
curl -X POST https://your-gateway.example.com/api/v1/workspaces \
  -H "Authorization: Bearer <your-admin-jwt>" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "my-production-api",
    "mtls_required": true,
    "signing_required": true,
    "ip_rep_threshold": 70
  }'
```

Response:
```json
{
  "id": "ws_8a2f3b",
  "name": "my-production-api",
  "created_at": "2025-06-14T08:00:00Z"
}
```

---

### Step 2 — Issue a Client Certificate

Your clients must authenticate with a certificate signed by your workspace CA.

**Using the dashboard:**
1. Go to **Certificates (mTLS)** in the sidebar
2. Click **Issue Certificate**
3. Enter a Common Name (e.g., `service-auth`, `mobile-client`)
4. Choose algorithm: `ECDSA P-384` (recommended) or `RSA-4096`
5. Set TTL (e.g., 365 days)
6. Download the generated `.crt` and `.key` files

**Using the API:**
```bash
curl -X POST https://your-gateway.example.com/api/v1/workspaces/ws_8a2f3b/certificates \
  -H "Authorization: Bearer <admin-jwt>" \
  -H "Content-Type: application/json" \
  -d '{
    "common_name": "service-auth",
    "algorithm": "ecdsa-p384",
    "ttl_days": 365
  }'
```

---

### Step 3 — Create a Signing Key

Request signing requires a shared HMAC key between your client and the gateway.

```bash
curl -X POST https://your-gateway.example.com/api/v1/workspaces/ws_8a2f3b/signing-keys \
  -H "Authorization: Bearer <admin-jwt>" \
  -H "Content-Type: application/json" \
  -d '{"name": "primary-key"}'
```

Response:
```json
{
  "id": "sk_prod_01",
  "name": "primary-key",
  "secret": "a3f8c0d1...",   ← Save this. It is shown only once.
  "created_at": "2025-06-14T08:00:00Z"
}
```

---

### Step 4 — Make Your First Request

Every authenticated request needs:
1. **Client certificate** (`--cert`, `--key`)
2. **JWT token** (`Authorization: Bearer`)
3. **Request signature** (`X-Request-Signature`, `X-Nonce`, `X-Timestamp`)

```bash
# Sign the request
BODY='{"query":"users"}'
TIMESTAMP=$(date +%s)
NONCE=$(uuidgen | tr -d '-')
BODY_HASH=$(echo -n "$BODY" | sha256sum | cut -d' ' -f1)
CANONICAL="GET\n/api/v1/data\n$TIMESTAMP\n$NONCE\n$BODY_HASH"
SIGNATURE="sha256=$(echo -n "$CANONICAL" | openssl dgst -sha256 -hmac "$SIGNING_SECRET" | cut -d' ' -f2)"

# Make the request
curl -X GET https://your-gateway.example.com/api/v1/data \
  --cert ./certs/service-auth.crt \
  --key  ./certs/service-auth.key \
  --cacert ./certs/ca.crt \
  -H "Authorization: Bearer $JWT_TOKEN" \
  -H "X-Request-Signature: $SIGNATURE" \
  -H "X-Nonce: $NONCE" \
  -H "X-Timestamp: $TIMESTAMP" \
  -H "Content-Type: application/json" \
  -d "$BODY"
```

Successful response includes security headers:
```
X-RateLimit-Limit: 100
X-RateLimit-Remaining: 99
X-ZTG-Layers: 8
X-ZTG-Latency: 2.4ms
```

---

### Step 5 — Monitor Security Events

Open the dashboard at `https://your-gateway.example.com/dashboard` to see:

- **Threat Dashboard** — real-time blocked requests, attack patterns, honeypot hits
- **Security Events** — full audit log with severity filtering
- **IP Reputation** — scored IPs with Tor/VPN/datacenter flags
- **Honeypot Traps** — which paths are being probed and by whom

---

## Authentication & Tokens

### Getting a JWT

```bash
curl -X POST https://your-gateway.example.com/api/v1/auth/login \
  --cert ./certs/client.crt --key ./certs/client.key \
  -H "Content-Type: application/json" \
  -d '{"email": "admin@example.com", "password": "your-password"}'
```

Response:
```json
{
  "access_token": "eyJhbGciOiJSUzI1NiJ9...",
  "expires_in": 900
}
```

The refresh token is set as an `HttpOnly` cookie automatically.

### Token Fingerprinting

Your JWT is **bound to the context it was issued from**:
- IP address (with `/24` subnet grace for mobile)
- User-Agent string
- Your client certificate fingerprint

If your token is stolen and used from a different context, ZeroTrustGate detects this automatically and:
1. **Immediately revokes the stolen token**
2. Logs a CRITICAL security event
3. Flags the attacker's IP
4. Optionally sends a SIEM alert

---

## Rate Limits

| Limit | Default |
|---|---|
| Per IP | 100 req/min |
| Per JWT/API key | 60 req/min |
| Per workspace (total) | 10,000 req/min |

Rate limit status is returned in response headers:
```
X-RateLimit-Limit: 100
X-RateLimit-Remaining: 87
X-RateLimit-Reset: 1718352000
```

When exceeded, you receive `429 Too Many Requests` with `Retry-After: 60`.

---

## IP Reputation & Geo-Blocking

### Automatic IP Blocking

ZeroTrustGate queries AbuseIPDB for every new IP. IPs scoring above your workspace threshold (default: 70/100) are automatically blocked.

Tor exit nodes are blocked by default. VPN/proxy/datacenter blocking is configurable per workspace.

### Geo-Blocking

In your workspace settings:

```json
{
  "geo_blocked_countries": ["RU", "KP", "IR"],
  "geo_allowed_countries": [],
  "block_tor": true,
  "block_vpn": false,
  "block_datacenter": false
}
```

Empty `geo_allowed_countries` means all countries are allowed (except those in the block list).

### Manual IP Management

```bash
# Block an IP for 48 hours
curl -X POST https://your-gateway.example.com/api/v1/reputation/block \
  -H "Authorization: Bearer $JWT" \
  -d '{"ip": "185.220.101.47", "reason": "manual block", "duration_hours": 48}'

# Unblock an IP
curl -X DELETE https://your-gateway.example.com/api/v1/reputation/block/185.220.101.47 \
  -H "Authorization: Bearer $JWT"
```

---

## Honeypot Configuration

Honeypot traps catch automated scanners probing your gateway for vulnerabilities. Default traps include:

`/.env`, `/.git/config`, `/wp-admin`, `/wp-login.php`, `/phpmyadmin`, `/actuator`, `/phpinfo.php`, and more.

### Custom Traps

```bash
curl -X POST https://your-gateway.example.com/api/v1/honeypot/traps \
  -H "Authorization: Bearer $JWT" \
  -d '{
    "path_pattern": "/api/internal/debug",
    "trap_type": "tarpit",
    "delay_ms": 30000,
    "auto_ban_hours": 48,
    "fake_response": {"status": "ok", "debug": true}
  }'
```

**Trap Types:**
- `tarpit` — Delays response 30s + returns fake data (wastes attacker's threads)
- `instant_ban` — Immediate 404 + auto-ban
- `canary` — Records access silently (used in documents to detect data exfiltration)

---

## Certificate Revocation

If a client certificate is compromised:

```bash
curl -X POST https://your-gateway.example.com/api/v1/certificates/{cert-id}/revoke \
  -H "Authorization: Bearer $JWT" \
  -d '{"reason": "key_compromise"}'
```

Revocation takes effect immediately (OCSP) and within the next CRL distribution (hourly).

---

## SIEM Integration

ZeroTrustGate can forward security events to your existing SIEM:

| Platform | Format |
|---|---|
| Splunk | HEC (HTTP Event Collector) |
| Elasticsearch / Elastic SIEM | JSON over HTTPS |
| Azure Sentinel | Log Analytics API |
| Generic | CEF or LEEF syslog |

Configure in workspace settings under **Integrations → SIEM**.

---

## 2FA / MFA

ZeroTrustGate supports:

- **TOTP** (Google Authenticator, Authy) — 6-digit codes, 30s rotation
- **WebAuthn / Passkeys (FIDO2)** — hardware security keys (YubiKey, etc.)

Enable 2FA in **Profile → Security → Two-Factor Authentication**.

---

## Frequently Asked Questions

**Q: My request keeps failing with "request timestamp outside allowed window"**

Your system clock is likely out of sync. The gateway allows ±5 minutes of drift. Run `ntpdate` or check your NTP configuration.

**Q: I'm getting "nonce already used"**

You're reusing the same `X-Nonce` value. Generate a fresh UUID for each request.

**Q: My token was revoked automatically**

Your JWT was used from a context that doesn't match its fingerprint (different IP subnet, different User-Agent, or different client certificate). This is the theft detection system working correctly. Re-authenticate to get a new token.

**Q: I need to allow requests from dynamic IPs (mobile apps)**

Set `JWT_STRICT_IP_BINDING=false` in your environment. The gateway will allow IP changes within the same `/24` subnet.

**Q: Can I bypass signing for development?**

Set `SIGNING_REQUIRED=false` in your development `.env`. Never disable this in production.
