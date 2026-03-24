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
//
// Canonical request format (signed):
//
//	METHOD\nPATH\nTIMESTAMP\nNONCE\nHEX(SHA256(BODY))
type Service struct {
	rdb      *redis.Client
	cfg      config.SigningConfig
	auditSvc *audit.Service
}

func NewService(rdb *redis.Client, cfg config.SigningConfig, auditSvc *audit.Service) *Service {
	return &Service{rdb: rdb, cfg: cfg, auditSvc: auditSvc}
}

// Verify validates the HMAC signature, timestamp, and nonce for a request.
// signingKey is the workspace-specific HMAC key loaded from the DB.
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

	// Validate timestamp window
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return ErrMissingTimestamp
	}
	diff := time.Since(time.Unix(ts, 0)).Abs()
	if diff > s.cfg.TimestampWindow {
		return ErrTimestampExpired
	}

	// Validate nonce uniqueness (atomic Redis SETNX)
	nonceKey := "ztg:nonce:" + nonce
	set, err := s.rdb.SetNX(ctx, nonceKey, "1", s.cfg.NonceTTL).Result()
	if err != nil {
		return fmt.Errorf("nonce check failed: %w", err)
	}
	if !set {
		return ErrNonceReplayed
	}

	// Read body (restore for downstream handlers)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return fmt.Errorf("cannot read request body: %w", err)
	}
	r.Body = io.NopCloser(bytes.NewReader(body))

	// Compute body hash
	bodyHash := sha256.Sum256(body)
	bodyHashHex := hex.EncodeToString(bodyHash[:])

	// Build canonical string
	canonical := strings.Join([]string{
		r.Method,
		r.URL.Path,
		tsStr,
		nonce,
		bodyHashHex,
	}, "\n")

	// Compute expected HMAC
	mac := hmac.New(sha256.New, signingKey)
	mac.Write([]byte(canonical))
	expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	if !hmac.Equal([]byte(sig), []byte(expected)) {
		return ErrSignatureMismatch
	}

	return nil
}

// Middleware enforces request signing for all authenticated endpoints.
// It expects a key-loading function to retrieve the workspace signing key.
func (s *Service) Middleware(getKey func(ctx context.Context, r *http.Request) ([]byte, error)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !s.cfg.Required {
				next.ServeHTTP(w, r)
				return
			}

			key, err := getKey(r.Context(), r)
			if err != nil {
				jsonError(w, "signing key not found", http.StatusUnauthorized)
				return
			}

			if err := s.Verify(r.Context(), r, key); err != nil {
				code := http.StatusUnauthorized
				if errors.Is(err, ErrNonceReplayed) {
					code = http.StatusTooManyRequests
					s.auditSvc.Log(r.Context(), audit.Event{
						Layer:     "signing",
						Decision:  "BLOCK",
						EventType: "signing_replay",
						Severity:  "high",
						Reason:    "nonce replay detected — possible replay attack",
					})
				} else {
					s.auditSvc.Log(r.Context(), audit.Event{
						Layer:     "signing",
						Decision:  "BLOCK",
						EventType: "signing_invalid",
						Severity:  "medium",
						Reason:    err.Error(),
					})
				}
				jsonError(w, err.Error(), code)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// Handler returns HTTP handlers for the signing key management API.
func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

type Handler struct{ svc *Service }

func (h *Handler) ListKeys(w http.ResponseWriter, r *http.Request)   { w.WriteHeader(http.StatusNotImplemented) }
func (h *Handler) CreateKey(w http.ResponseWriter, r *http.Request)  { w.WriteHeader(http.StatusNotImplemented) }
func (h *Handler) RotateKey(w http.ResponseWriter, r *http.Request)  { w.WriteHeader(http.StatusNotImplemented) }
func (h *Handler) DeleteKey(w http.ResponseWriter, r *http.Request)  { w.WriteHeader(http.StatusNotImplemented) }

// ── Helpers ──────────────────────────────────────────────────────

func jsonError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	fmt.Fprintf(w, `{"error":{"message":%q,"code":%d,"layer":"signing"}}`, msg, code)
}
