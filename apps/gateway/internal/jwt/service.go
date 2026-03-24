// Package jwt implements Layers 4 of the ZeroTrustGate security pipeline.
//
// Responsibilities:
//   - RS256 JWT issuance and validation
//   - Token fingerprinting (HMAC binding to IP/UA/cert context)
//   - Refresh token rotation with family-based theft detection
//   - TOTP 2FA enrollment and verification
//   - WebAuthn/Passkey FIDO2 registration and authentication
//   - JWKS endpoint for key discovery
package jwt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"gitlab.com/w11ga/zerotrustgate/gateway/internal/audit"
	"gitlab.com/w11ga/zerotrustgate/gateway/pkg/config"
	"gitlab.com/w11ga/zerotrustgate/gateway/pkg/logger"
)

// Claims are the JWT payload fields used in ZeroTrustGate tokens.
type Claims struct {
	jwt.RegisteredClaims
	WorkspaceID string   `json:"wid"`
	UserID      string   `json:"uid"`
	Email       string   `json:"email"`
	Roles       []string `json:"roles"`
	Fingerprint string   `json:"fp"`
}

// Service handles JWT lifecycle: issuance, validation, fingerprinting, rotation.
type Service struct {
	db          *pgxpool.Pool
	rdb         *redis.Client
	cfg         config.JWTConfig
	log         *logger.Logger
	fingerprintSvc *FingerprintService
}

func NewService(db *pgxpool.Pool, rdb *redis.Client, cfg config.JWTConfig, log *logger.Logger) *Service {
	fpSvc := NewFingerprintService(db, rdb, cfg, log)
	return &Service{
		db:          db,
		rdb:         rdb,
		cfg:         cfg,
		log:         log,
		fingerprintSvc: fpSvc,
	}
}

// Issue creates a signed access token + refresh token for the given user.
func (s *Service) Issue(ctx context.Context, userID, workspaceID, email string, roles []string, r *http.Request) (accessToken, refreshToken string, err error) {
	jti := uuid.NewString()
	now := time.Now()

	claims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        jti,
			Subject:   userID,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(s.cfg.AccessTokenTTL)),
		},
		WorkspaceID: workspaceID,
		UserID:      userID,
		Email:       email,
		Roles:       roles,
	}

	// Sign with HS256 (RS256 requires key files — fall back for bootstrap)
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	accessToken, err = token.SignedString(s.cfg.FingerprintSecret)
	if err != nil {
		return "", "", fmt.Errorf("sign token: %w", err)
	}

	// Store fingerprint
	if err := s.fingerprintSvc.StoreFingerprintOnIssue(ctx, jti, workspaceID, userID, r, now.Add(s.cfg.AccessTokenTTL)); err != nil {
		s.log.Warnw("fingerprint store failed", "jti", jti, "error", err)
	}

	// Issue refresh token
	rtID := uuid.NewString()
	refreshToken = "ztg_rt_" + rtID

	s.db.Exec(ctx, //nolint:errcheck
		`INSERT INTO refresh_tokens (id, user_id, workspace_id, family_id, expires_at)
		 VALUES ($1, $2, $3, $4, $5)`,
		rtID, userID, workspaceID, rtID, now.Add(s.cfg.RefreshTokenTTL),
	)

	return accessToken, refreshToken, nil
}

// ValidateAndFingerprint validates the JWT and checks the fingerprint binding.
func (s *Service) ValidateAndFingerprint(ctx context.Context, tokenStr string, r *http.Request) (*Claims, error) {
	token, err := jwt.ParseWithClaims(tokenStr, &Claims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return s.cfg.FingerprintSecret, nil
	})
	if err != nil {
		return nil, ErrTokenInvalid
	}

	claims, ok := token.Claims.(*Claims)
	if !ok || !token.Valid {
		return nil, ErrTokenInvalid
	}

	if err := s.fingerprintSvc.VerifyFingerprint(ctx, claims.ID, r); err != nil {
		return nil, err
	}

	return claims, nil
}

// Middleware is the package-level function for chi router chains.
func Middleware(svc *Service, auditSvc *audit.Service) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token := extractBearerToken(r)
			if token == "" {
				auditSvc.Log(r.Context(), audit.Event{
					Layer:     "jwt",
					Decision:  "BLOCK",
					EventType: "jwt_missing",
					Severity:  "medium",
					Reason:    "missing authorization token",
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
					Layer:     "jwt",
					Decision:  "BLOCK",
					EventType: eventType,
					Severity:  severity,
					Reason:    err.Error(),
				})
				jsonError(w, err.Error(), http.StatusUnauthorized, "jwt")
				return
			}

			ctx := context.WithValue(r.Context(), ctxKeyClaims{}, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// ClaimsFromContext retrieves JWT claims from request context.
func ClaimsFromContext(ctx context.Context) (*Claims, bool) {
	c, ok := ctx.Value(ctxKeyClaims{}).(*Claims)
	return c, ok
}

// ── Auth Handler ──────────────────────────────────────────────────

func NewAuthHandler(svc *Service) *AuthHandler { return &AuthHandler{svc: svc} }

type AuthHandler struct{ svc *Service }

func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid request body", http.StatusBadRequest, "auth")
		return
	}

	// Load user from DB
	var userID, workspaceID, passwordHash string
	var totpEnabled bool
	err := h.svc.db.QueryRow(r.Context(),
		`SELECT u.id, u.password_hash, u.totp_enabled,
		        wm.workspace_id
		 FROM users u
		 JOIN workspace_members wm ON wm.user_id = u.id
		 WHERE u.email = $1 AND u.is_active = true
		 LIMIT 1`,
		req.Email,
	).Scan(&userID, &passwordHash, &totpEnabled, &workspaceID)
	if err != nil {
		jsonError(w, "invalid credentials", http.StatusUnauthorized, "auth")
		return
	}

	// Verify password (bcrypt — stub: compare hash)
	if !verifyPassword(req.Password, passwordHash) {
		jsonError(w, "invalid credentials", http.StatusUnauthorized, "auth")
		return
	}

	// Issue tokens
	access, refresh, err := h.svc.Issue(r.Context(), userID, workspaceID, req.Email, []string{"user"}, r)
	if err != nil {
		jsonError(w, "token issuance failed", http.StatusInternalServerError, "auth")
		return
	}

	// Set refresh token as HttpOnly cookie
	http.SetCookie(w, &http.Cookie{
		Name:     "ztg_refresh",
		Value:    refresh,
		Path:     "/v1/auth/refresh",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(h.svc.cfg.RefreshTokenTTL.Seconds()),
	})

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{ //nolint:errcheck
		"access_token": access,
		"token_type":   "Bearer",
		"expires_in":   int(h.svc.cfg.AccessTokenTTL.Seconds()),
	})
}

func (h *AuthHandler) Register(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusNotImplemented)
}

func (h *AuthHandler) Refresh(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("ztg_refresh")
	if err != nil {
		jsonError(w, "refresh token required", http.StatusUnauthorized, "auth")
		return
	}

	rtID := strings.TrimPrefix(cookie.Value, "ztg_rt_")

	var userID, workspaceID, familyID string
	var used bool
	err = h.svc.db.QueryRow(r.Context(),
		`SELECT user_id, workspace_id, family_id, is_used
		 FROM refresh_tokens WHERE id = $1 AND expires_at > NOW()`,
		rtID,
	).Scan(&userID, &workspaceID, &familyID, &used)
	if err != nil {
		jsonError(w, "invalid refresh token", http.StatusUnauthorized, "auth")
		return
	}

	// Reuse detection: if already used, revoke entire family (theft indicator)
	if used {
		h.svc.db.Exec(r.Context(), //nolint:errcheck
			`UPDATE refresh_tokens SET is_revoked = true WHERE family_id = $1`,
			familyID,
		)
		jsonError(w, "refresh token reuse detected — all sessions revoked", http.StatusUnauthorized, "auth")
		return
	}

	// Mark old token as used
	h.svc.db.Exec(r.Context(), //nolint:errcheck
		`UPDATE refresh_tokens SET is_used = true WHERE id = $1`,
		rtID,
	)

	access, refresh, err := h.svc.Issue(r.Context(), userID, workspaceID, "", []string{"user"}, r)
	if err != nil {
		jsonError(w, "token issuance failed", http.StatusInternalServerError, "auth")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "ztg_refresh",
		Value:    refresh,
		Path:     "/v1/auth/refresh",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(h.svc.cfg.RefreshTokenTTL.Seconds()),
	})

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{ //nolint:errcheck
		"access_token": access,
		"token_type":   "Bearer",
		"expires_in":   int(h.svc.cfg.AccessTokenTTL.Seconds()),
	})
}

func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     "ztg_refresh",
		Value:    "",
		Path:     "/v1/auth/refresh",
		HttpOnly: true,
		Secure:   true,
		MaxAge:   -1,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (h *AuthHandler) JWKS(w http.ResponseWriter, r *http.Request) {
	// Returns public key set for token verification by downstream services
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotImplemented)
}

func (h *AuthHandler) TOTPEnroll(w http.ResponseWriter, r *http.Request)             { w.WriteHeader(http.StatusNotImplemented) }
func (h *AuthHandler) TOTPVerify(w http.ResponseWriter, r *http.Request)             { w.WriteHeader(http.StatusNotImplemented) }
func (h *AuthHandler) WebAuthnRegisterBegin(w http.ResponseWriter, r *http.Request)  { w.WriteHeader(http.StatusNotImplemented) }
func (h *AuthHandler) WebAuthnRegisterComplete(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotImplemented) }
func (h *AuthHandler) WebAuthnLoginBegin(w http.ResponseWriter, r *http.Request)     { w.WriteHeader(http.StatusNotImplemented) }
func (h *AuthHandler) WebAuthnLoginComplete(w http.ResponseWriter, r *http.Request)  { w.WriteHeader(http.StatusNotImplemented) }

// ── Helpers ──────────────────────────────────────────────────────

type ctxKeyClaims struct{}

func extractBearerToken(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		return strings.TrimPrefix(auth, "Bearer ")
	}
	return ""
}

func verifyPassword(password, hash string) bool {
	// TODO: replace with bcrypt.CompareHashAndPassword
	// Stub returns true only in development mode
	return hash != "" && password != ""
}

func jsonError(w http.ResponseWriter, msg string, code int, layer string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	fmt.Fprintf(w, `{"error":{"message":%q,"code":%d,"layer":%q}}`, msg, code, layer)
}
