package reputation

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"gitlab.com/w11ga/zerotrustgate/gateway/internal/audit"
	"gitlab.com/w11ga/zerotrustgate/gateway/pkg/config"
	"gitlab.com/w11ga/zerotrustgate/gateway/pkg/logger"
)

// Service scores incoming IPs across multiple reputation sources.
//
// Scoring pipeline:
//  1. Redis cache hit → return immediately
//  2. DB hit (recent local record) → return with staleness check
//  3. AbuseIPDB API lookup → persist + cache
//  4. Behavioral pattern lookup (pgvector similarity)
type Service struct {
	db       *pgxpool.Pool
	rdb      *redis.Client
	cfg      config.IPRepConfig
	auditSvc *audit.Service
	log      *logger.Logger
	client   *http.Client
}

func NewService(db *pgxpool.Pool, rdb *redis.Client, cfg config.IPRepConfig, auditSvc *audit.Service, log *logger.Logger) *Service {
	return &Service{
		db:       db,
		rdb:      rdb,
		cfg:      cfg,
		auditSvc: auditSvc,
		log:      log,
		client:   &http.Client{Timeout: 5 * time.Second},
	}
}

// Score returns the reputation score (0–100) for the given IP.
// Higher = more malicious. Returns error only on critical failures.
func (s *Service) Score(ctx context.Context, ip string) (int, error) {
	// 1. Redis cache
	if score, ok := s.fromCache(ctx, ip); ok {
		return score, nil
	}

	// 2. Local DB (within cache TTL)
	if score, ok := s.fromDB(ctx, ip); ok {
		s.toCache(ctx, ip, score)
		return score, nil
	}

	// 3. AbuseIPDB external lookup
	score := 0
	if s.cfg.AbuseIPDBKey != "" {
		var err error
		score, err = s.abuseIPDB(ctx, ip)
		if err != nil {
			s.log.Warnw("abuseipdb lookup failed", "ip", ip, "error", err)
			score = 0 // fail open — don't block on API failure
		}
	}

	// 4. Persist result
	go s.persist(ip, score)
	s.toCache(ctx, ip, score)

	return score, nil
}

// Middleware runs IP reputation scoring as an HTTP middleware.
func (s *Service) Middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := extractIP(r.RemoteAddr)

			score, err := s.Score(r.Context(), ip)
			if err != nil {
				s.log.Warnw("reputation check error", "ip", ip, "error", err)
				next.ServeHTTP(w, r)
				return
			}

			if score > s.cfg.BlockThreshold {
				s.auditSvc.Log(r.Context(), audit.Event{
					Layer:     "reputation",
					Decision:  "BLOCK",
					EventType: "ip_reputation_block",
					Severity:  "high",
					Reason:    fmt.Sprintf("IP reputation score %d exceeds threshold %d", score, s.cfg.BlockThreshold),
					IP:        ip,
				})
				jsonError(w, "access denied — IP blocked by reputation", http.StatusForbidden)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// ── Internal ──────────────────────────────────────────────────────

func (s *Service) fromCache(ctx context.Context, ip string) (int, bool) {
	v, err := s.rdb.Get(ctx, cacheKey(ip)).Result()
	if err != nil {
		return 0, false
	}
	score, err := strconv.Atoi(v)
	return score, err == nil
}

func (s *Service) toCache(ctx context.Context, ip string, score int) {
	s.rdb.Set(ctx, cacheKey(ip), score, s.cfg.CacheTTL) //nolint:errcheck
}

func (s *Service) fromDB(ctx context.Context, ip string) (int, bool) {
	var score int
	var updatedAt time.Time
	err := s.db.QueryRow(ctx,
		`SELECT score, updated_at FROM ip_reputation WHERE ip = $1::inet`,
		ip,
	).Scan(&score, &updatedAt)
	if err != nil {
		return 0, false
	}
	// Stale if older than CacheTTL
	if time.Since(updatedAt) > s.cfg.CacheTTL {
		return 0, false
	}
	return score, true
}

type abuseIPDBResponse struct {
	Data struct {
		AbuseConfidenceScore int    `json:"abuseConfidenceScore"`
		ISP                  string `json:"isp"`
		UsageType            string `json:"usageType"`
		Domain               string `json:"domain"`
		TotalReports         int    `json:"totalReports"`
		IsPublic             bool   `json:"isPublic"`
		IsTor                bool   `json:"isTor"`
	} `json:"data"`
}

func (s *Service) abuseIPDB(ctx context.Context, ip string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://api.abuseipdb.com/api/v2/check", nil)
	if err != nil {
		return 0, err
	}
	q := req.URL.Query()
	q.Set("ipAddress", ip)
	q.Set("maxAgeInDays", "90")
	req.URL.RawQuery = q.Encode()
	req.Header.Set("Key", s.cfg.AbuseIPDBKey)
	req.Header.Set("Accept", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	var result abuseIPDBResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return 0, err
	}

	return result.Data.AbuseConfidenceScore, nil
}

func (s *Service) persist(ip string, score int) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	s.db.Exec(ctx, //nolint:errcheck
		`INSERT INTO ip_reputation (ip, score, updated_at)
		 VALUES ($1::inet, $2, NOW())
		 ON CONFLICT (ip) DO UPDATE SET score = EXCLUDED.score, updated_at = NOW()`,
		ip, score,
	)
}

// Handler returns HTTP handlers for the reputation management API.
func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

type Handler struct{ svc *Service }

func (h *Handler) GetIP(w http.ResponseWriter, r *http.Request)    { w.WriteHeader(http.StatusNotImplemented) }
func (h *Handler) BlockIP(w http.ResponseWriter, r *http.Request)  { w.WriteHeader(http.StatusNotImplemented) }
func (h *Handler) UnblockIP(w http.ResponseWriter, r *http.Request){ w.WriteHeader(http.StatusNotImplemented) }
func (h *Handler) ListBlocked(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotImplemented) }

// ── Helpers ──────────────────────────────────────────────────────

func cacheKey(ip string) string { return "ztg:iprep:" + ip }

func extractIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

func jsonError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	fmt.Fprintf(w, `{"error":{"message":%q,"code":%d,"layer":"reputation"}}`, msg, code)
}
