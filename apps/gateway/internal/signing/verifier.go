package signing

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"gitlab.com/w11ga/zerotrustgate/gateway/internal/audit"
	"gitlab.com/w11ga/zerotrustgate/gateway/pkg/config"
)

var (
	ErrMissingSignature  = errors.New("X-Request-Signature header required")
	ErrMissingNonce      = errors.New("X-Nonce header required")
	ErrMissingTimestamp  = errors.New("X-Timestamp header required")
	ErrTimestampExpired  = errors.New("request timestamp outside allowed window")
	ErrNonceReplayed     = errors.New("nonce already used — possible replay attack")
	ErrSignatureMismatch = errors.New("request signature invalid")
)

// Service validates HMAC-SHA256 request signatures.
// Canonical request: METHOD\nPATH\nTIMESTAMP\nNONCE\nHEX(SHA256(BODY))
type Service struct {
	db  *pgxpool.Pool
	rdb *redis.Client
	cfg config.SigningConfig
}

func NewService(db *pgxpool.Pool, rdb *redis.Client, cfg config.SigningConfig) *Service {
	return &Service{db: db, rdb: rdb, cfg: cfg}
}

// Verify validates signature, timestamp, and nonce for a request.
func (s *Service) Verify(ctx context.Context, r *http.Request, signingKey []byte) error {
	sig := r.Header.Get("X-Request-Signature")
	nonce := r.Header.Get("X-Nonce")
	tsStr := r.Header.Get("X-Timestamp")

	if sig == "" {
		return ErrMissingSignature
	}
	if nonce == "" {
		return ErrMissingNonce
	}
	if tsStr == "" {
		return ErrMissingTimestamp
	}

	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return ErrMissingTimestamp
	}
	if diff := time.Since(time.Unix(ts, 0)).Abs(); diff > s.cfg.TimestampWindow {
		return ErrTimestampExpired
	}

	// Atomic nonce check (Redis SETNX prevents replay)
	set, err := s.rdb.SetNX(ctx, "ztg:nonce:"+nonce, "1", s.cfg.NonceTTL).Result()
	if err != nil {
		return fmt.Errorf("nonce check: %w", err)
	}
	if !set {
		return ErrNonceReplayed
	}

	// Read and restore body
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return fmt.Errorf("read body: %w", err)
	}
	r.Body = io.NopCloser(bytes.NewReader(body))

	bodyHash := sha256.Sum256(body)
	canonical := strings.Join([]string{
		r.Method,
		r.URL.Path,
		tsStr,
		nonce,
		hex.EncodeToString(bodyHash[:]),
	}, "\n")

	mac := hmac.New(sha256.New, signingKey)
	mac.Write([]byte(canonical))
	expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	if !hmac.Equal([]byte(sig), []byte(expected)) {
		return ErrSignatureMismatch
	}
	return nil
}

// Middleware is the package-level function for chi router chains.
// getKey loads the workspace signing key from DB for the current request context.
func Middleware(svc *Service, auditSvc *audit.Service) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !svc.cfg.Required {
				next.ServeHTTP(w, r)
				return
			}

			// Load workspace signing key from DB
			key, err := svc.loadKey(r.Context(), r)
			if err != nil {
				jsonError(w, "signing key not found", http.StatusUnauthorized, "signing")
				return
			}

			if err := svc.Verify(r.Context(), r, key); err != nil {
				code := http.StatusUnauthorized
				severity := "medium"
				eventType := "signing_invalid"

				if errors.Is(err, ErrNonceReplayed) {
					code = http.StatusTooManyRequests
					severity = "high"
					eventType = "signing_replay"
				}

				auditSvc.Log(r.Context(), audit.Event{
					Layer:     "signing",
					Decision:  "BLOCK",
					EventType: eventType,
					Severity:  severity,
					Reason:    err.Error(),
				})
				jsonError(w, err.Error(), code, "signing")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (s *Service) loadKey(ctx context.Context, r *http.Request) ([]byte, error) {
	keyID := r.Header.Get("X-Key-ID")
	if keyID == "" {
		// Use workspace's default active key
		var secret string
		err := s.db.QueryRow(ctx,
			`SELECT secret FROM signing_keys WHERE is_active = true LIMIT 1`,
		).Scan(&secret)
		if err != nil {
			return nil, err
		}
		return []byte(secret), nil
	}
	var secret string
	err := s.db.QueryRow(ctx,
		`SELECT secret FROM signing_keys WHERE id = $1 AND is_active = true`,
		keyID,
	).Scan(&secret)
	if err != nil {
		return nil, err
	}
	return []byte(secret), nil
}

// ── Key Management Handler ────────────────────────────────────────

func NewKeyHandler(svc *Service) *KeyHandler { return &KeyHandler{svc: svc} }

type KeyHandler struct{ svc *Service }

func (h *KeyHandler) List(w http.ResponseWriter, r *http.Request)   { w.WriteHeader(http.StatusNotImplemented) }
func (h *KeyHandler) Create(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotImplemented) }
func (h *KeyHandler) Rotate(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotImplemented) }
func (h *KeyHandler) Revoke(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotImplemented) }

// ── Helpers ──────────────────────────────────────────────────────

func jsonError(w http.ResponseWriter, msg string, code int, layer string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	fmt.Fprintf(w, `{"error":{"message":%q,"code":%d,"layer":%q}}`, msg, code, layer)
}
