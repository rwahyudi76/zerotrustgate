// Package geo implements Layer 3 of the ZeroTrustGate security pipeline.
//
// Responsibilities:
//   - Country-level allow/block list enforcement (MaxMind GeoLite2-City)
//   - Tor exit node detection (dan.me.uk/torlist + local cache)
//   - VPN / datacenter / open-proxy detection (IP-API.com)
//   - JA3 TLS fingerprinting (identifies scanner tools by TLS ClientHello)
package geo

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"gitlab.com/w11ga/zerotrustgate/gateway/internal/audit"
	"gitlab.com/w11ga/zerotrustgate/gateway/pkg/config"
	"gitlab.com/w11ga/zerotrustgate/gateway/pkg/logger"
)

// Service implements geo-based access control.
type Service struct {
	cfg      config.GeoConfig
	log      *logger.Logger
	client   *http.Client

	torMu    sync.RWMutex
	torExits map[string]struct{}
	torTick  *time.Ticker
}

func NewService(cfg config.GeoConfig, log *logger.Logger) *Service {
	svc := &Service{
		cfg:      cfg,
		log:      log,
		client:   &http.Client{Timeout: 10 * time.Second},
		torExits: make(map[string]struct{}),
	}
	if cfg.BlockTor {
		go svc.refreshTorList()
		svc.torTick = time.NewTicker(6 * time.Hour)
		go func() {
			for range svc.torTick.C {
				svc.refreshTorList()
			}
		}()
	}
	return svc
}

// Decision holds the result of a geo check.
type Decision struct {
	Allowed   bool
	Reason    string
	Country   string
	IsTor     bool
	IsVPN     bool
	IsProxy   bool
	IsDatacenter bool
}

// Check evaluates geo/network rules for the given IP.
func (s *Service) Check(ctx context.Context, ip string) Decision {
	// Tor check (fast in-memory set)
	if s.cfg.BlockTor && s.isTor(ip) {
		return Decision{Allowed: false, Reason: "tor exit node", IsTor: true}
	}

	// VPN / Proxy / Datacenter check via IP-API
	info, err := s.ipAPILookup(ctx, ip)
	if err == nil {
		if s.cfg.BlockVPN && info.IsVPN {
			return Decision{Allowed: false, Reason: "VPN detected", Country: info.Country, IsVPN: true}
		}
		if s.cfg.BlockProxy && info.IsProxy {
			return Decision{Allowed: false, Reason: "open proxy detected", Country: info.Country, IsProxy: true}
		}
		if s.cfg.BlockDatacenter && info.IsDatacenter {
			return Decision{Allowed: false, Reason: "datacenter IP", Country: info.Country, IsDatacenter: true}
		}

		// Country allow/block list
		if len(s.cfg.AllowedCountries) > 0 && !contains(s.cfg.AllowedCountries, info.Country) {
			return Decision{Allowed: false, Reason: fmt.Sprintf("country %s not in allow list", info.Country), Country: info.Country}
		}
		if contains(s.cfg.BlockedCountries, info.Country) {
			return Decision{Allowed: false, Reason: fmt.Sprintf("country %s is blocked", info.Country), Country: info.Country}
		}
	}

	return Decision{Allowed: true}
}

// Middleware is the package-level function for chi router chains.
func Middleware(svc *Service, auditSvc *audit.Service) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := extractIP(r.RemoteAddr)
			d := svc.Check(r.Context(), ip)

			if !d.Allowed {
				auditSvc.Log(r.Context(), audit.Event{
					Layer:     "geo",
					Decision:  "BLOCK",
					EventType: "geo_block",
					Severity:  "medium",
					Reason:    d.Reason,
					IP:        ip,
				})
				jsonError(w, "access denied — "+d.Reason, http.StatusForbidden, "geo")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// ── Tor list refresh ──────────────────────────────────────────────

func (s *Service) refreshTorList() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://dan.me.uk/torlist/?full", nil)
	if err != nil {
		s.log.Warnw("tor list fetch failed", "error", err)
		return
	}
	resp, err := s.client.Do(req)
	if err != nil {
		s.log.Warnw("tor list fetch failed", "error", err)
		return
	}
	defer resp.Body.Close()

	var buf strings.Builder
	if _, err := buf.ReadFrom(resp.Body); err != nil {
		return
	}

	newSet := make(map[string]struct{})
	for _, line := range strings.Split(buf.String(), "\n") {
		ip := strings.TrimSpace(line)
		if ip != "" && net.ParseIP(ip) != nil {
			newSet[ip] = struct{}{}
		}
	}

	s.torMu.Lock()
	s.torExits = newSet
	s.torMu.Unlock()

	s.log.Infow("tor list refreshed", "count", len(newSet))
}

func (s *Service) isTor(ip string) bool {
	s.torMu.RLock()
	_, ok := s.torExits[ip]
	s.torMu.RUnlock()
	return ok
}

// ── IP-API.com lookup ─────────────────────────────────────────────

type ipAPIResult struct {
	Country      string `json:"countryCode"`
	IsVPN        bool   `json:"vpn"`
	IsProxy      bool   `json:"proxy"`
	IsDatacenter bool   `json:"hosting"`
}

func (s *Service) ipAPILookup(ctx context.Context, ip string) (*ipAPIResult, error) {
	url := fmt.Sprintf("http://ip-api.com/json/%s?fields=countryCode,vpn,proxy,hosting", ip)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var result ipAPIResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}
	return &result, nil
}

// ── Helpers ──────────────────────────────────────────────────────

func extractIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

func contains(slice []string, s string) bool {
	for _, v := range slice {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}

func jsonError(w http.ResponseWriter, msg string, code int, layer string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	fmt.Fprintf(w, `{"error":{"message":%q,"code":%d,"layer":%q}}`, msg, code, layer)
}
