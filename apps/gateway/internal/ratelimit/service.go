package ratelimit

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
	"gitlab.com/w11ga/zerotrustgate/gateway/internal/audit"
	"gitlab.com/w11ga/zerotrustgate/gateway/pkg/config"
)

// Service provides adaptive rate limiting per IP, per token (JWT/API key), and per workspace.
//
// Algorithm: Redis sliding window counter using INCR + EXPIRE.
// Keys: ztg:rl:ip:{ip}:{minute}  /  ztg:rl:token:{jti}:{minute}  /  ztg:rl:ws:{wsId}:{minute}
type Service struct {
	rdb      *redis.Client
	cfg      config.RateLimitConfig
	auditSvc *audit.Service
}

func NewService(rdb *redis.Client, cfg config.RateLimitConfig, auditSvc *audit.Service) *Service {
	return &Service{rdb: rdb, cfg: cfg, auditSvc: auditSvc}
}

// CheckIP increments and checks the per-IP rate limit for the current minute.
func (s *Service) CheckIP(ctx context.Context, ip string) (allowed bool, remaining int) {
	return s.check(ctx, "ip:"+ip, s.cfg.IPPerMin)
}

// CheckToken increments and checks the per-token rate limit.
func (s *Service) CheckToken(ctx context.Context, tokenID string) (allowed bool, remaining int) {
	return s.check(ctx, "token:"+tokenID, s.cfg.TokenPerMin)
}

// CheckWorkspace increments and checks the per-workspace rate limit.
func (s *Service) CheckWorkspace(ctx context.Context, workspaceID string) (allowed bool, remaining int) {
	return s.check(ctx, "ws:"+workspaceID, s.cfg.WorkspacePerMin)
}

func (s *Service) check(ctx context.Context, keySuffix string, limit int) (bool, int) {
	minute := time.Now().UTC().Truncate(time.Minute).Unix()
	key := fmt.Sprintf("ztg:rl:%s:%d", keySuffix, minute)

	pipe := s.rdb.Pipeline()
	incr := pipe.Incr(ctx, key)
	pipe.Expire(ctx, key, 2*time.Minute) // keep for 2 windows for observability
	if _, err := pipe.Exec(ctx); err != nil {
		return true, limit // fail open on Redis error
	}

	count := int(incr.Val())
	remaining := limit - count
	if remaining < 0 {
		remaining = 0
	}

	return count <= limit, remaining
}

// IPMiddleware enforces per-IP rate limits.
func (s *Service) IPMiddleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := extractIP(r.RemoteAddr)
			allowed, remaining := s.CheckIP(r.Context(), ip)

			w.Header().Set("X-RateLimit-Limit", strconv.Itoa(s.cfg.IPPerMin))
			w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
			w.Header().Set("X-RateLimit-Reset", nextMinute())

			if !allowed {
				s.auditSvc.Log(r.Context(), audit.Event{
					Layer:     "ratelimit",
					Decision:  "BLOCK",
					EventType: "rate_limit_ip",
					Severity:  "medium",
					Reason:    fmt.Sprintf("IP %s exceeded %d req/min", ip, s.cfg.IPPerMin),
					IP:        ip,
				})
				w.Header().Set("Retry-After", "60")
				jsonError(w, "rate limit exceeded", http.StatusTooManyRequests)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// ── Helpers ──────────────────────────────────────────────────────

func extractIP(remoteAddr string) string {
	for i := len(remoteAddr) - 1; i >= 0; i-- {
		if remoteAddr[i] == ':' {
			return remoteAddr[:i]
		}
	}
	return remoteAddr
}

func nextMinute() string {
	next := time.Now().UTC().Truncate(time.Minute).Add(time.Minute)
	return strconv.FormatInt(next.Unix(), 10)
}

func jsonError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	fmt.Fprintf(w, `{"error":{"message":%q,"code":%d,"layer":"ratelimit"}}`, msg, code)
}
