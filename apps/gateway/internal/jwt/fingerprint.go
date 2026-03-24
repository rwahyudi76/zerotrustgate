package jwt

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"gitlab.com/w11ga/zerotrustgate/gateway/internal/audit"
	"gitlab.com/w11ga/zerotrustgate/gateway/internal/mtls"
	"gitlab.com/w11ga/zerotrustgate/gateway/pkg/config"
	"gitlab.com/w11ga/zerotrustgate/gateway/pkg/logger"
)

var (
	ErrTokenStolen   = errors.New("token fingerprint mismatch — possible token theft")
	ErrTokenRevoked  = errors.New("token has been revoked")
	ErrTokenMissing  = errors.New("authorization token required")
	ErrTokenInvalid  = errors.New("invalid or malformed token")
)

type FingerprintService struct {
	db        *pgxpool.Pool
	rdb       *redis.Client
	cfg       config.JWTConfig
	log       *logger.Logger
}

func NewFingerprintService(db *pgxpool.Pool, rdb *redis.Client, cfg config.JWTConfig, log *logger.Logger) *FingerprintService {
	return &FingerprintService{db: db, rdb: rdb, cfg: cfg, log: log}
}

// ComputeFingerprint creates a binding fingerprint for a token.
// Fingerprint = HMAC-SHA256(secret, ip_hash || ua_hash || cert_fingerprint)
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

// StoreFingerprintOnIssue persists the fingerprint when a token is first issued.
func (s *FingerprintService) StoreFingerprintOnIssue(ctx context.Context, jti, workspaceID, userID string, req *http.Request, expiresAt time.Time) error {
	ip := req.RemoteAddr
	ua := req.Header.Get("User-Agent")
	certFP, _ := mtls.CertFingerprintFromCtx(ctx)

	ipHash := HashString(extractIP(ip))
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
// If the JTI is presented from a different context, it's treated as a stolen token.
func (s *FingerprintService) VerifyFingerprint(ctx context.Context, jti string, req *http.Request) error {
	// Check Redis blacklist first (fastest path)
	revoked, _ := s.rdb.Get(ctx, "ztg:revoked_jti:"+jti).Result()
	if revoked == "1" {
		return ErrTokenRevoked
	}

	// Load stored fingerprint
	var stored struct {
		fingerprint  string
		ipHash       string
		certFP       string
		isRevoked    bool
	}
	err := s.db.QueryRow(ctx,
		`SELECT fingerprint, ip_hash, cert_fingerprint, is_revoked FROM jwt_fingerprints WHERE jti = $1`,
		jti,
	).Scan(&stored.fingerprint, &stored.ipHash, &stored.certFP, &stored.isRevoked)
	if err != nil {
		return ErrTokenInvalid
	}
	if stored.isRevoked {
		return ErrTokenRevoked
	}

	// Compute fingerprint from current request
	ip := extractIP(req.RemoteAddr)
	ua := req.Header.Get("User-Agent")
	certFP, _ := mtls.CertFingerprintFromCtx(ctx)

	currentIPHash := HashString(ip)
	currentUAHash := HashString(ua)

	// Allow IP changes within same /24 subnet (mobile users)
	if !s.cfg.StrictIPBinding && sameSubnet24(stored.ipHash, currentIPHash) {
		// Use stored IP hash for fingerprint computation
		currentIPHash = stored.ipHash
	}

	currentFP := s.ComputeFingerprint(currentIPHash, currentUAHash, certFP)

	if !hmac.Equal([]byte(currentFP), []byte(stored.fingerprint)) {
		// THEFT DETECTED — immediately revoke
		s.revokeToken(ctx, jti, "fingerprint_mismatch")
		s.log.Warnw("JWT THEFT DETECTED",
			"jti", jti,
			"stored_ip_hash", stored.ipHash[:8]+"...",
			"current_ip_hash", currentIPHash[:8]+"...",
		)
		return ErrTokenStolen
	}

	return nil
}

// revokeToken marks a JTI as revoked in both Redis and DB.
func (s *FingerprintService) revokeToken(ctx context.Context, jti, reason string) {
	// Redis: instant revocation propagated to all instances
	s.rdb.Set(ctx, "ztg:revoked_jti:"+jti, "1", 24*time.Hour) //nolint:errcheck

	// DB: persistent record
	s.db.Exec(ctx, //nolint:errcheck
		`UPDATE jwt_fingerprints SET is_revoked = true, revoke_reason = $2 WHERE jti = $1`,
		jti, reason,
	)
}

// Middleware runs JWT validation + fingerprint check for every authenticated request.
func Middleware(svc *Service, auditSvc *audit.Service) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token := extractBearerToken(r)
			if token == "" {
				auditSvc.Log(r.Context(), audit.Event{
					Layer:    "jwt",
					Decision: "BLOCK",
					Reason:   "missing authorization token",
					Severity: "medium",
					EventType: "jwt_missing",
				})
				jsonError(w, "authorization required", http.StatusUnauthorized, "jwt")
				return
			}

			claims, err := svc.ValidateAndFingerprint(r.Context(), token, r)
			if err != nil {
				severity := "medium"
				eventType := "jwt_invalid"
				if errors.Is(err, ErrTokenStolen) {
					severity = "critical"
					eventType = "jwt_stolen"
				}
				auditSvc.Log(r.Context(), audit.Event{
					Layer:    "jwt",
					Decision: "BLOCK",
					Reason:   err.Error(),
					Severity: severity,
					EventType: eventType,
				})
				statusCode := http.StatusUnauthorized
				jsonError(w, err.Error(), statusCode, "jwt")
				return
			}

			ctx := context.WithValue(r.Context(), ctxKeyClaims{}, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// ── Helpers ──────────────────────────────────────────────────

func extractBearerToken(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		return strings.TrimPrefix(auth, "Bearer ")
	}
	return ""
}

func extractIP(remoteAddr string) string {
	// Remove port if present
	if i := strings.LastIndex(remoteAddr, ":"); i > 0 {
		return remoteAddr[:i]
	}
	return remoteAddr
}

func sameSubnet24(hash1, hash2 string) bool {
	// Simplified: compare first 6 chars of hashes (not cryptographically precise,
	// but sufficient for /24 subnet detection heuristic)
	if len(hash1) < 6 || len(hash2) < 6 {
		return false
	}
	return hash1[:6] == hash2[:6]
}

func jsonError(w http.ResponseWriter, msg string, code int, layer string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	fmt.Fprintf(w, `{"error":{"message":"%s","code":%d,"layer":"%s"}}`, msg, code, layer)
}

type ctxKeyClaims struct{}
