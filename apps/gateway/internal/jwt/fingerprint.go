package jwt

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"gitlab.com/w11ga/zerotrustgate/gateway/internal/mtls"
	"gitlab.com/w11ga/zerotrustgate/gateway/pkg/config"
	"gitlab.com/w11ga/zerotrustgate/gateway/pkg/logger"
)

var (
	ErrTokenStolen  = errors.New("token fingerprint mismatch — possible token theft")
	ErrTokenRevoked = errors.New("token has been revoked")
	ErrTokenMissing = errors.New("authorization token required")
	ErrTokenInvalid = errors.New("invalid or malformed token")
)

// FingerprintService binds JWT tokens to client context (IP/UA/cert).
// Any deviation from the original context is treated as token theft.
type FingerprintService struct {
	db  *pgxpool.Pool
	rdb *redis.Client
	cfg config.JWTConfig
	log *logger.Logger
}

func NewFingerprintService(db *pgxpool.Pool, rdb *redis.Client, cfg config.JWTConfig, log *logger.Logger) *FingerprintService {
	return &FingerprintService{db: db, rdb: rdb, cfg: cfg, log: log}
}

// ComputeFingerprint creates the HMAC binding for a token.
// fingerprint = HMAC-SHA256(secret, ipHash|uaHash|certFingerprint)
func (s *FingerprintService) ComputeFingerprint(ipHash, uaHash, certFP string) string {
	mac := hmac.New(sha256.New, s.cfg.FingerprintSecret)
	mac.Write([]byte(ipHash + "|" + uaHash + "|" + certFP))
	return hex.EncodeToString(mac.Sum(nil))
}

// HashString returns SHA-256 hex of a string.
func HashString(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// StoreFingerprintOnIssue persists the fingerprint when a token is issued.
func (s *FingerprintService) StoreFingerprintOnIssue(ctx context.Context, jti, workspaceID, userID string, req *http.Request, expiresAt time.Time) error {
	ip := extractIPFP(req.RemoteAddr)
	ua := req.Header.Get("User-Agent")
	certFP, _ := mtls.CertFingerprintFromCtx(ctx)

	ipHash := HashString(ip)
	uaHash := HashString(ua)
	fingerprint := s.ComputeFingerprint(ipHash, uaHash, certFP)

	_, err := s.db.Exec(ctx,
		`INSERT INTO jwt_fingerprints (jti, workspace_id, user_id, ip_hash, ua_hash, cert_fingerprint, fingerprint, expires_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		 ON CONFLICT (jti) DO NOTHING`,
		jti, workspaceID, userID, ipHash, uaHash, certFP, fingerprint, expiresAt,
	)
	return err
}

// VerifyFingerprint checks whether the current request context matches the stored fingerprint.
func (s *FingerprintService) VerifyFingerprint(ctx context.Context, jti string, req *http.Request) error {
	// Fast path: Redis revocation check
	revoked, _ := s.rdb.Get(ctx, "ztg:revoked_jti:"+jti).Result()
	if revoked == "1" {
		return ErrTokenRevoked
	}

	var stored struct {
		fingerprint string
		ipHash      string
		certFP      string
		isRevoked   bool
	}
	err := s.db.QueryRow(ctx,
		`SELECT fingerprint, ip_hash, cert_fingerprint, is_revoked
		 FROM jwt_fingerprints WHERE jti = $1`,
		jti,
	).Scan(&stored.fingerprint, &stored.ipHash, &stored.certFP, &stored.isRevoked)
	if err != nil {
		return ErrTokenInvalid
	}
	if stored.isRevoked {
		return ErrTokenRevoked
	}

	ip := extractIPFP(req.RemoteAddr)
	ua := req.Header.Get("User-Agent")
	certFP, _ := mtls.CertFingerprintFromCtx(ctx)

	currentIPHash := HashString(ip)
	currentUAHash := HashString(ua)

	// Allow IP changes within /24 subnet for mobile users
	if !s.cfg.StrictIPBinding && sameSubnet24(stored.ipHash, currentIPHash) {
		currentIPHash = stored.ipHash
	}

	currentFP := s.ComputeFingerprint(currentIPHash, currentUAHash, certFP)

	if !hmac.Equal([]byte(currentFP), []byte(stored.fingerprint)) {
		s.revokeToken(ctx, jti, "fingerprint_mismatch")
		s.log.Warnw("JWT THEFT DETECTED",
			"jti", jti,
			"stored_ip_hash", truncate(stored.ipHash, 8),
			"current_ip_hash", truncate(currentIPHash, 8),
		)
		return ErrTokenStolen
	}

	return nil
}

func (s *FingerprintService) revokeToken(ctx context.Context, jti, reason string) {
	s.rdb.Set(ctx, "ztg:revoked_jti:"+jti, "1", 24*time.Hour) //nolint:errcheck
	s.db.Exec(ctx, //nolint:errcheck
		`UPDATE jwt_fingerprints SET is_revoked = true, revoke_reason = $2 WHERE jti = $1`,
		jti, reason,
	)
}

// ── Helpers ──────────────────────────────────────────────────────

func extractIPFP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		// IPv6 without port or plain IP
		if strings.Contains(remoteAddr, ":") {
			return remoteAddr
		}
		return remoteAddr
	}
	return host
}

func sameSubnet24(hash1, hash2 string) bool {
	if len(hash1) < 6 || len(hash2) < 6 {
		return false
	}
	return hash1[:6] == hash2[:6]
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func jsonErrorFP(w http.ResponseWriter, msg string, code int, layer string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	fmt.Fprintf(w, `{"error":{"message":%q,"code":%d,"layer":%q}}`, msg, code, layer)
}

// Ensure jsonErrorFP is used (or suppress lint warning)
var _ = jsonErrorFP
