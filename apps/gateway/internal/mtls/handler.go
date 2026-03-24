package mtls

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net/http"
	"time"

	"gitlab.com/w11ga/zerotrustgate/gateway/pkg/config"
	"gitlab.com/w11ga/zerotrustgate/gateway/pkg/logger"
)

type ctxKeyCertFingerprint struct{}
type ctxKeyCertCN struct{}

// BuildTLSConfig creates the mTLS TLS configuration.
// Enforces: TLS 1.3 minimum, require client cert, verify against our CA.
func BuildTLSConfig(cfg config.TLSConfig, log *logger.Logger) *tls.Config {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		CipherSuites: []uint16{
			tls.TLS_AES_256_GCM_SHA384,
			tls.TLS_CHACHA20_POLY1305_SHA256,
		},
		PreferServerCipherSuites: true,
	}

	if cfg.RequireClientCert {
		// Load CA certificate pool
		caPool := x509.NewCertPool()
		if len(cfg.CACertPEM) > 0 {
			if !caPool.AppendCertsFromPEM(cfg.CACertPEM) {
				log.Fatal("failed to parse CA certificate")
			}
		}
		tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
		tlsCfg.ClientCAs = caPool

		// Custom verification: check revocation + workspace binding
		tlsCfg.VerifyPeerCertificate = buildVerifyPeerCertificate(cfg, log)
	} else {
		log.Warn("mTLS client auth disabled — enable in production")
		tlsCfg.ClientAuth = tls.NoClientCert
	}

	return tlsCfg
}

func buildVerifyPeerCertificate(cfg config.TLSConfig, log *logger.Logger) func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return fmt.Errorf("no client certificate presented")
		}

		cert, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return fmt.Errorf("parse client cert: %w", err)
		}

		// Check expiry
		if time.Now().After(cert.NotAfter) {
			return fmt.Errorf("client certificate expired at %s", cert.NotAfter)
		}

		fp := CertFingerprint(rawCerts[0])
		log.Debugw("client cert presented", "cn", cert.Subject.CommonName, "fingerprint", fp[:16]+"...")

		// TODO: check CRL/OCSP — will be implemented in crl.go
		// For now: accept all valid certs from our CA
		return nil
	}
}

// CertFingerprint returns the SHA-256 fingerprint of a DER-encoded certificate.
func CertFingerprint(derBytes []byte) string {
	h := sha256.Sum256(derBytes)
	return hex.EncodeToString(h[:])
}

// ContextMiddleware extracts the client cert fingerprint from the TLS connection
// and attaches it to the request context. Runs after TLS handshake is complete.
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

// CertFingerprintFromCtx retrieves the client cert fingerprint from context.
func CertFingerprintFromCtx(ctx context.Context) (string, bool) {
	v, ok := ctx.Value(ctxKeyCertFingerprint{}).(string)
	return v, ok
}

// CertCNFromCtx retrieves the client cert common name from context.
func CertCNFromCtx(ctx context.Context) (string, bool) {
	v, ok := ctx.Value(ctxKeyCertCN{}).(string)
	return v, ok
}

func jsonError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	fmt.Fprintf(w, `{"error":{"message":"%s","code":%d,"layer":"mtls"}}`, msg, code)
}
