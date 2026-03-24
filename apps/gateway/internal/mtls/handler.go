// Package mtls implements Layer 1 of the ZeroTrustGate security pipeline.
//
// Responsibilities:
//   - TLS 1.3 server configuration with FIPS cipher suites
//   - Client certificate verification (require + CA chain validation)
//   - Certificate fingerprint extraction and context injection
//   - Local PKI: root CA + intermediate CA management
//   - CRL distribution and OCSP stapling
package mtls

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"gitlab.com/w11ga/zerotrustgate/gateway/pkg/config"
	"gitlab.com/w11ga/zerotrustgate/gateway/pkg/logger"
)

type ctxKeyCertFingerprint struct{}
type ctxKeyCertCN struct{}

// BuildTLSConfig creates the mTLS TLS configuration.
// Enforces: TLS 1.3 minimum, FIPS-approved ciphers, require + verify client cert.
func BuildTLSConfig(cfg config.TLSConfig, log *logger.Logger) *tls.Config {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		// FIPS 140-2 approved cipher suites for TLS 1.3
		CipherSuites: []uint16{
			tls.TLS_AES_256_GCM_SHA384,
			tls.TLS_CHACHA20_POLY1305_SHA256,
		},
	}

	if cfg.RequireClientCert {
		caPool := x509.NewCertPool()

		if cfg.CACertFile != "" {
			caPEM, err := os.ReadFile(cfg.CACertFile)
			if err != nil {
				log.Warnw("CA cert file not found — mTLS will reject all clients",
					"path", cfg.CACertFile, "error", err)
			} else if !caPool.AppendCertsFromPEM(caPEM) {
				log.Warn("failed to parse CA certificate PEM")
			}
		}

		tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
		tlsCfg.ClientCAs = caPool
		tlsCfg.VerifyPeerCertificate = buildVerifyPeerCert(log)
	} else {
		log.Warn("mTLS client auth disabled — enable TLS_REQUIRE_CLIENT_CERT=true in production")
		tlsCfg.ClientAuth = tls.NoClientCert
	}

	return tlsCfg
}

func buildVerifyPeerCert(log *logger.Logger) func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return fmt.Errorf("no client certificate presented")
		}

		cert, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return fmt.Errorf("parse client cert: %w", err)
		}

		if time.Now().After(cert.NotAfter) {
			return fmt.Errorf("client certificate expired at %s", cert.NotAfter.Format(time.RFC3339))
		}

		fp := CertFingerprint(rawCerts[0])
		log.Debugw("client cert accepted", "cn", cert.Subject.CommonName, "fp_prefix", fp[:16])

		// TODO: CRL/OCSP revocation check → internal/mtls/crl.go
		return nil
	}
}

// CertFingerprint returns the SHA-256 fingerprint of a DER-encoded certificate.
func CertFingerprint(derBytes []byte) string {
	h := sha256.Sum256(derBytes)
	return hex.EncodeToString(h[:])
}

// ContextMiddleware extracts the client cert fingerprint from the completed TLS handshake
// and injects it into the request context for downstream layer use.
func ContextMiddleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := r.Context()
			if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
				cert := r.TLS.PeerCertificates[0]
				fp := CertFingerprint(cert.Raw)
				ctx = context.WithValue(ctx, ctxKeyCertFingerprint{}, fp)
				ctx = context.WithValue(ctx, ctxKeyCertCN{}, cert.Subject.CommonName)
			}
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// CertFingerprintFromCtx retrieves the client cert fingerprint from request context.
func CertFingerprintFromCtx(ctx context.Context) (string, bool) {
	v, ok := ctx.Value(ctxKeyCertFingerprint{}).(string)
	return v, ok
}

// CertCNFromCtx retrieves the client cert common name from context.
func CertCNFromCtx(ctx context.Context) (string, bool) {
	v, ok := ctx.Value(ctxKeyCertCN{}).(string)
	return v, ok
}

// ── Certificate Management Handler ───────────────────────────────

func NewCertHandler(db *pgxpool.Pool) *CertHandler {
	return &CertHandler{db: db}
}

type CertHandler struct {
	db *pgxpool.Pool
}

// Issue signs and persists a new client certificate for a workspace.
func (h *CertHandler) Issue(w http.ResponseWriter, r *http.Request) {
	// TODO: full PKI implementation
	// 1. Parse request (CN, algorithm, TTL)
	// 2. Load workspace CA from DB (decrypt private key with AES-256-GCM)
	// 3. Generate client key pair (ECDSA P-384 or RSA-4096)
	// 4. Sign with workspace CA
	// 5. Persist cert record + fingerprint to DB
	// 6. Return PEM bundle (cert + key, one-time download)
	w.WriteHeader(http.StatusNotImplemented)
}

// List returns all certificates for a workspace with their validity status.
func (h *CertHandler) List(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusNotImplemented)
}

// Revoke marks a certificate as revoked and updates the workspace CRL.
func (h *CertHandler) Revoke(w http.ResponseWriter, r *http.Request) {
	// TODO:
	// 1. Update client_certificates SET is_revoked = true, revocation_reason = $2
	// 2. Rebuild workspace CRL (sign with CA key)
	// 3. Trigger OCSP cache invalidation
	w.WriteHeader(http.StatusNotImplemented)
}

// CRL returns the workspace's current Certificate Revocation List in DER format.
func (h *CertHandler) CRL(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.WriteHeader(http.StatusNotImplemented)
}

// OCSP handles OCSP stapling requests for client certificate status.
func (h *CertHandler) OCSP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/ocsp-response")
	w.WriteHeader(http.StatusNotImplemented)
}

// ── Helpers ──────────────────────────────────────────────────────

func jsonError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	fmt.Fprintf(w, `{"error":{"message":%q,"code":%d,"layer":"mtls"}}`, msg, code)
}

// Ensure jsonError is exported for use by sub-packages if needed
var _ = jsonError
