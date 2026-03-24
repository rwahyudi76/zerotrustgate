package honeypot

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"gitlab.com/w11ga/zerotrustgate/gateway/internal/audit"
	"gitlab.com/w11ga/zerotrustgate/gateway/pkg/config"
)

// defaultTraps are honeypot paths that no legitimate client should ever access.
var defaultTraps = []string{
	"/.env",
	"/.env.local",
	"/.git/config",
	"/wp-admin",
	"/wp-login.php",
	"/admin",
	"/admin/config",
	"/api/v1/internal/*",
	"/v1/debug",
	"/actuator",
	"/actuator/*",
	"/console",
	"/phpmyadmin",
	"/phpinfo.php",
	"/.well-known/acme-challenge/test",
	"/server-status",
	"/api/swagger-ui.html",
}

type Service struct {
	db        *pgxpool.Pool
	rdb       *redis.Client
	cfg       config.HoneypotConfig
	auditSvc  *audit.Service
	traps     []Trap
}

type Trap struct {
	ID            string
	WorkspaceID   string
	PathPattern   string
	TrapType      string  // tarpit | fake_response | instant_ban | canary
	FakeResponse  map[string]interface{}
	DelayMS       int
	AutoBanHours  int
}

func NewService(db *pgxpool.Pool, rdb *redis.Client, cfg config.HoneypotConfig, auditSvc *audit.Service) *Service {
	svc := &Service{db: db, rdb: rdb, cfg: cfg, auditSvc: auditSvc}
	svc.loadDefaultTraps()
	return svc
}

func (s *Service) loadDefaultTraps() {
	for _, p := range defaultTraps {
		s.traps = append(s.traps, Trap{
			ID:          uuid.NewString(),
			PathPattern: p,
			TrapType:    "tarpit",
			DelayMS:     30_000,
			AutoBanHours: 24,
			FakeResponse: map[string]interface{}{
				"error": "not found",
			},
		})
	}
}

// TrapMiddleware runs BEFORE authentication — catches automated scanners probing for sensitive paths.
func (s *Service) TrapMiddleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if trap := s.matchTrap(r.URL.Path); trap != nil {
				s.triggerTrap(w, r, trap)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// AuthenticatedTrapMiddleware runs AFTER authentication for workspace-specific traps.
func (s *Service) AuthenticatedTrapMiddleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r)
		})
	}
}

func (s *Service) matchTrap(reqPath string) *Trap {
	for i := range s.traps {
		t := &s.traps[i]
		if matchGlob(t.PathPattern, reqPath) {
			return t
		}
	}
	return nil
}

func (s *Service) triggerTrap(w http.ResponseWriter, r *http.Request, trap *Trap) {
	ip := extractIP(r.RemoteAddr)
	ctx := r.Context()

	// Record the hit
	go s.recordHit(context.Background(), trap, ip, r)

	// Auto-ban the IP
	go s.banIP(context.Background(), ip, time.Duration(trap.AutoBanHours)*time.Hour)

	// Log security event
	s.auditSvc.Log(ctx, audit.Event{
		Layer:     "honeypot",
		Decision:  "BLOCK",
		EventType: "honeypot_hit",
		Severity:  "high",
		Reason:    fmt.Sprintf("accessed honeypot path: %s", r.URL.Path),
	})

	switch trap.TrapType {
	case "instant_ban":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"error":"not found"}`)) //nolint:errcheck

	case "tarpit":
		// Delay response to waste attacker's time (goroutines are cheap, their threads are not)
		select {
		case <-time.After(time.Duration(trap.DelayMS) * time.Millisecond):
		case <-ctx.Done():
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		// Return convincing fake data
		if trap.FakeResponse != nil {
			json.NewEncoder(w).Encode(trap.FakeResponse) //nolint:errcheck
		}

	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (s *Service) banIP(ctx context.Context, ip string, duration time.Duration) {
	s.rdb.Set(ctx, "ztg:banned_ip:"+ip, "honeypot", duration) //nolint:errcheck
}

func (s *Service) recordHit(ctx context.Context, trap *Trap, ip string, r *http.Request) {
	headers := make(map[string]string)
	for k, v := range r.Header {
		if len(v) > 0 {
			headers[k] = v[0]
		}
	}
	headersJSON, _ := json.Marshal(headers)

	s.db.Exec(ctx, //nolint:errcheck
		`INSERT INTO honeypot_hits (id, trap_id, workspace_id, ip, user_agent, method, path, headers)
		 VALUES ($1, $2, $3, $4::inet, $5, $6, $7, $8)`,
		uuid.NewString(), trap.ID, trap.WorkspaceID,
		ip, r.Header.Get("User-Agent"), r.Method, r.URL.Path, headersJSON,
	)
}

// CanaryHandler fires when a canary token is accessed externally.
func (s *Service) CanaryHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := r.PathValue("token")
		ip := extractIP(r.RemoteAddr)

		// Update canary record
		s.db.Exec(r.Context(), //nolint:errcheck
			`UPDATE canary_tokens SET fired_at = NOW(), fired_ip = $2::inet, fired_ua = $3
			 WHERE token = $1 AND fired_at IS NULL`,
			token, ip, r.Header.Get("User-Agent"),
		)

		// CRITICAL security event
		s.auditSvc.Log(r.Context(), audit.Event{
			Layer:     "honeypot",
			Decision:  "ALERT",
			EventType: "canary_fired",
			Severity:  "critical",
			Reason:    fmt.Sprintf("canary token accessed from IP %s — possible data breach", ip),
		})

		// Return a 1x1 pixel tracking image (common canary pattern)
		w.Header().Set("Content-Type", "image/png")
		w.WriteHeader(http.StatusOK)
	}
}

// NewHandler returns the HTTP handlers for honeypot management API.
func NewHandler(svc *Service) *Handler {
	return &Handler{svc: svc}
}

type Handler struct{ svc *Service }

func (h *Handler) ListTraps(w http.ResponseWriter, r *http.Request)  { w.WriteHeader(http.StatusNotImplemented) }
func (h *Handler) CreateTrap(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotImplemented) }
func (h *Handler) DeleteTrap(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotImplemented) }
func (h *Handler) ListHits(w http.ResponseWriter, r *http.Request)   { w.WriteHeader(http.StatusNotImplemented) }
func (h *Handler) Stats(w http.ResponseWriter, r *http.Request)      { w.WriteHeader(http.StatusNotImplemented) }

// ── Helpers ──────────────────────────────────────────────────

func matchGlob(pattern, reqPath string) bool {
	// Exact match
	if pattern == reqPath {
		return true
	}
	// Glob match via path.Match
	matched, err := path.Match(pattern, reqPath)
	if err == nil && matched {
		return true
	}
	// Prefix match with wildcard
	if strings.HasSuffix(pattern, "/*") {
		prefix := strings.TrimSuffix(pattern, "/*")
		return strings.HasPrefix(reqPath, prefix+"/") || reqPath == prefix
	}
	return false
}

func extractIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}
