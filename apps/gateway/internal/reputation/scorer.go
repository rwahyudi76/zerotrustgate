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
type Service struct {
	db     *pgxpool.Pool
	rdb    *redis.Client
	cfg    config.IPRepConfig
	log    *logger.Logger
	client *http.Client
}

func NewService(db *pgxpool.Pool, rdb *redis.Client, cfg config.IPRepConfig, log *logger.Logger) *Service {
	return &Service{
		db:     db,
		rdb:    rdb,
		cfg:    cfg,
		log:    log,
		client: &http.Client{Timeout: 5 * time.Second},
	}
}

// Score returns the reputation score (0–100) for the given IP.
func (s *Service) Score(ctx context.Context, ip string) int {
	if score, ok := s.fromCache(ctx, ip); ok {
		return score
	}
	if score, ok := s.fromDB(ctx, ip); ok {
		s.toCache(ctx, ip, score)
		return score
	}
	score := 0
	if s.cfg.AbuseIPDBKey != "" {
		if n, err := s.abuseIPDB(ctx, ip); err == nil {
			score = n
		}
	}
	go s.persist(ip, score)
	s.toCache(ctx, ip, score)
	return score
}

// Middleware is a package-level function for use in chi router chains.
func Middleware(svc *Service, auditSvc *audit.Service) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := extractIP(r.RemoteAddr)
			score := svc.Score(r.Context(), ip)

			if score > svc.cfg.BlockThreshold {
				auditSvc.Log(r.Context(), audit.Event{
					Layer:     "reputation",
					Decision:  "BLOCK",
					EventType: "ip_reputation_block",
					Severity:  "high",
					Reason:    fmt.Sprintf("IP score %d exceeds threshold %d", score, svc.cfg.BlockThreshold),
					IP:        ip,
				})
				jsonError(w, "access denied — IP blocked by reputation", http.StatusForbidden, "reputation")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// CheckHandler returns a handler that returns the reputation score for an IP.
func CheckHandler(svc *Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := r.PathValue("ip")
		if net.ParseIP(ip) == nil {
			http.Error(w, `{"error":"invalid IP"}`, http.StatusBadRequest)
			return
		}
		score := svc.Score(r.Context(), ip)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"ip":%q,"score":%d,"threshold":%d,"blocked":%v}`,
			ip, score, svc.cfg.BlockThreshold, score > svc.cfg.BlockThreshold)
	}
}

// ── Internal ──────────────────────────────────────────────────────

func (s *Service) fromCache(ctx context.Context, ip string) (int, bool) {
	v, err := s.rdb.Get(ctx, cacheKey(ip)).Result()
	if err != nil {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	return n, err == nil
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
	if err != nil || time.Since(updatedAt) > s.cfg.CacheTTL {
		return 0, false
	}
	return score, true
}

type abuseIPDBResponse struct {
	Data struct {
		AbuseConfidenceScore int `json:"abuseConfidenceScore"`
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

// ── Helpers ──────────────────────────────────────────────────────

func cacheKey(ip string) string { return "ztg:iprep:" + ip }

func extractIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

func jsonError(w http.ResponseWriter, msg string, code int, layer string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	fmt.Fprintf(w, `{"error":{"message":%q,"code":%d,"layer":%q}}`, msg, code, layer)
}
