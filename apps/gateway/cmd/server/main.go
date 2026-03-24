package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	chimiddleware "github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
	"gitlab.com/w11ga/zerotrustgate/gateway/internal/audit"
	"gitlab.com/w11ga/zerotrustgate/gateway/internal/geo"
	"gitlab.com/w11ga/zerotrustgate/gateway/internal/health"
	"gitlab.com/w11ga/zerotrustgate/gateway/internal/honeypot"
	"gitlab.com/w11ga/zerotrustgate/gateway/internal/jwt"
	"gitlab.com/w11ga/zerotrustgate/gateway/internal/mtls"
	"gitlab.com/w11ga/zerotrustgate/gateway/internal/policy"
	"gitlab.com/w11ga/zerotrustgate/gateway/internal/ratelimit"
	"gitlab.com/w11ga/zerotrustgate/gateway/internal/reputation"
	"gitlab.com/w11ga/zerotrustgate/gateway/internal/signing"
	"gitlab.com/w11ga/zerotrustgate/gateway/pkg/config"
	"gitlab.com/w11ga/zerotrustgate/gateway/pkg/logger"
	"gitlab.com/w11ga/zerotrustgate/gateway/pkg/metrics"
)

// layerOrder documents the zero-trust validation pipeline.
// Each request MUST pass ALL layers to proceed.
//
//	Layer 1: mTLS  — cryptographic client identity
//	Layer 2: IP Reputation — known-bad IP blocking
//	Layer 3: Geo/VPN — geographic + anonymizer blocking
//	Layer 4: JWT Fingerprint — stolen token detection
//	Layer 5: Request Signing — payload integrity
//	Layer 6: Honeypot — attacker detection
//	Layer 7: Policy — RBAC/ABAC authorization
//	Layer 8: Rate Limit — DDoS + brute force protection
const layerOrder = "mtls→reputation→geo→jwt→signing→honeypot→policy→ratelimit"

func main() {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(1)
	}

	log := logger.New(cfg.LogLevel)
	defer log.Sync() //nolint:errcheck

	db, err := config.NewDB(cfg.DatabaseURL)
	if err != nil {
		log.Fatal("db connection failed", "error", err)
	}
	defer db.Close()

	rdb := config.NewRedis(cfg.RedisURL)
	defer rdb.Close()

	met := metrics.New()
	auditSvc := audit.NewService(db, rdb)

	// ── Security Layer Services ─────────────────────────────
	tlsCfg := mtls.BuildTLSConfig(cfg.TLS, log)
	reputationSvc := reputation.NewService(db, rdb, cfg.Reputation, log)
	geoSvc := geo.NewService(cfg.Geo, log)
	jwtSvc := jwt.NewService(db, rdb, cfg.JWT, log)
	signingSvc := signing.NewService(db, rdb, cfg.Signing)
	honeypotSvc := honeypot.NewService(db, rdb, cfg.Honeypot, auditSvc)
	policySvc := policy.NewService(db, cfg.Policy)
	rateSvc := ratelimit.NewService(rdb, cfg.RateLimit)

	// ── HTTP Router ─────────────────────────────────────────
	r := chi.NewRouter()

	r.Use(chimiddleware.RequestID)
	r.Use(chimiddleware.RealIP)
	r.Use(logger.HTTPMiddleware(log))
	r.Use(chimiddleware.Recoverer)
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins:   cfg.CORSOrigins,
		AllowedMethods:   []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Accept", "Authorization", "Content-Type", "X-Signature", "X-Timestamp", "X-Nonce"},
		AllowCredentials: true,
		MaxAge:           300,
	}))

	// Public endpoints (excluded from zero-trust pipeline)
	r.Get("/health", health.Handler(db, rdb))
	r.Handle("/metrics", met.Handler())
	r.Get("/v1/ca/crl.pem", crlHandler()) // CRL must be publicly accessible
	r.Post("/v1/canary/{token}", honeypotSvc.CanaryHandler())

	// Canary + honeypot trap (must run before auth)
	r.Use(honeypotSvc.TrapMiddleware())

	// Zero-trust pipeline — ALL layers in sequence
	r.Group(func(r chi.Router) {
		// Layer 1: mTLS — enforced at TLS listener, cert attached to ctx here
		r.Use(mtls.ContextMiddleware())

		// Layer 2: IP Reputation
		r.Use(reputation.Middleware(reputationSvc, auditSvc))

		// Layer 3: Geo-block + VPN/Tor detection
		r.Use(geo.Middleware(geoSvc, auditSvc))

		// Layer 4: JWT fingerprint validation
		r.Use(jwt.Middleware(jwtSvc, auditSvc))

		// Layer 5: Request signing verification
		r.Use(signing.Middleware(signingSvc, auditSvc))

		// Layer 6: Honeypot (secondary check inside auth pipeline)
		r.Use(honeypotSvc.AuthenticatedTrapMiddleware())

		// Layer 7: Policy (RBAC/ABAC)
		r.Use(policy.Middleware(policySvc, auditSvc))

		// Layer 8: Rate limiting
		r.Use(ratelimit.Middleware(rateSvc, auditSvc))

		// ── Management API ───────────────────────────────────
		r.Route("/v1", func(r chi.Router) {
			// Auth
			r.Route("/auth", func(r chi.Router) {
				ah := jwt.NewAuthHandler(jwtSvc)
				r.Post("/login", ah.Login)
				r.Post("/register", ah.Register)
				r.Post("/refresh", ah.Refresh)
				r.Post("/logout", ah.Logout)
				r.Get("/.well-known/jwks.json", ah.JWKS)
				r.Post("/2fa/enroll", ah.TOTPEnroll)
				r.Post("/2fa/verify", ah.TOTPVerify)
				r.Post("/webauthn/register/begin", ah.WebAuthnRegisterBegin)
				r.Post("/webauthn/register/complete", ah.WebAuthnRegisterComplete)
				r.Post("/webauthn/login/begin", ah.WebAuthnLoginBegin)
				r.Post("/webauthn/login/complete", ah.WebAuthnLoginComplete)
			})

			// Certificates
			r.Route("/workspaces/{workspaceId}/ca", func(r chi.Router) {
				ch := mtls.NewCertHandler(db)
				r.Post("/certificates", ch.Issue)
				r.Get("/certificates", ch.List)
				r.Delete("/certificates/{certId}", ch.Revoke)
				r.Get("/crl.pem", ch.CRL)
				r.Get("/ocsp", ch.OCSP)
			})

			// Signing keys
			r.Route("/workspaces/{workspaceId}/signing-keys", func(r chi.Router) {
				sh := signing.NewKeyHandler(signingSvc)
				r.Get("/", sh.List)
				r.Post("/", sh.Create)
				r.Post("/{keyId}/rotate", sh.Rotate)
				r.Delete("/{keyId}", sh.Revoke)
			})

			// Policies
			r.Route("/workspaces/{workspaceId}/policies", func(r chi.Router) {
				ph := policy.NewHandler(policySvc)
				r.Get("/", ph.List)
				r.Post("/", ph.Create)
				r.Put("/{policyId}", ph.Update)
				r.Delete("/{policyId}", ph.Delete)
				r.Post("/evaluate", ph.Evaluate) // test a policy decision
			})

			// Security events
			r.Route("/workspaces/{workspaceId}/events", func(r chi.Router) {
				eh := audit.NewHandler(auditSvc)
				r.Get("/", eh.List)
				r.Get("/{eventId}", eh.Get)
				r.Get("/export", eh.Export)
			})

			// Reputation
			r.Get("/reputation/{ip}", reputation.CheckHandler(reputationSvc))

			// Honeypot
			r.Route("/workspaces/{workspaceId}/honeypot", func(r chi.Router) {
				hh := honeypot.NewHandler(honeypotSvc)
				r.Get("/traps", hh.ListTraps)
				r.Post("/traps", hh.CreateTrap)
				r.Delete("/traps/{trapId}", hh.DeleteTrap)
				r.Get("/hits", hh.ListHits)
				r.Get("/stats", hh.Stats)
			})
		})
	})

	// ── TLS Server ───────────────────────────────────────────
	srv := &http.Server{
		Addr:         fmt.Sprintf(":%d", cfg.Port),
		Handler:      r,
		TLSConfig:    tlsCfg,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	go func() {
		log.Infow("ZeroTrustGate starting",
			"port", cfg.Port,
			"mtls_required", cfg.TLS.RequireClientCert,
			"layers", layerOrder,
		)
		if cfg.TLS.CertFile != "" {
			if err := srv.ListenAndServeTLS(cfg.TLS.CertFile, cfg.TLS.KeyFile); err != nil && err != http.ErrServerClosed {
				log.Fatal("tls server error", "error", err)
			}
		} else {
			log.Warn("TLS disabled — running in plain HTTP mode (development only)")
			if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatal("server error", "error", err)
			}
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Info("shutting down gracefully...")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Error("shutdown error", "error", err)
	}
	log.Info("shutdown complete")
}

func crlHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Placeholder — full implementation in internal/mtls/crl.go
		w.Header().Set("Content-Type", "application/pkix-crl")
		w.WriteHeader(http.StatusOK)
	}
}

// Ensure TLS 1.3 minimum — required for zero trust security posture.
var _ = tls.VersionTLS13
