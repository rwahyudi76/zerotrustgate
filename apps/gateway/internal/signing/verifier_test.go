package signing

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"gitlab.com/w11ga/zerotrustgate/gateway/pkg/config"
)

func setupService(t *testing.T) (*Service, *miniredis.Miniredis) {
	t.Helper()
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	cfg := config.SigningConfig{
		Required:        true,
		TimestampWindow: 5 * time.Minute,
		NonceTTL:        10 * time.Minute,
	}
	svc := NewService(rdb, cfg, &noopAudit{})
	return svc, mr
}

func signRequest(t *testing.T, method, path, body string, key []byte) (sig, nonce, ts string) {
	t.Helper()
	nonce = "test-nonce-" + fmt.Sprintf("%d", time.Now().UnixNano())
	ts = fmt.Sprintf("%d", time.Now().Unix())

	bodyHash := sha256.Sum256([]byte(body))
	bodyHashHex := hex.EncodeToString(bodyHash[:])

	canonical := strings.Join([]string{method, path, ts, nonce, bodyHashHex}, "\n")
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(canonical))
	sig = "sha256=" + hex.EncodeToString(mac.Sum(nil))
	return
}

func TestVerify_ValidSignature(t *testing.T) {
	svc, mr := setupService(t)
	defer mr.Close()

	key := []byte("test-signing-key-32-bytes-long!!")
	body := `{"test":true}`
	sig, nonce, ts := signRequest(t, "POST", "/api/v1/test", body, key)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/test", bytes.NewBufferString(body))
	req.Header.Set("X-Request-Signature", sig)
	req.Header.Set("X-Nonce", nonce)
	req.Header.Set("X-Timestamp", ts)

	if err := svc.Verify(context.Background(), req, key); err != nil {
		t.Errorf("expected valid signature, got error: %v", err)
	}
}

func TestVerify_MissingSignature(t *testing.T) {
	svc, mr := setupService(t)
	defer mr.Close()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/test", nil)
	req.Header.Set("X-Nonce", "some-nonce")
	req.Header.Set("X-Timestamp", fmt.Sprintf("%d", time.Now().Unix()))

	err := svc.Verify(context.Background(), req, []byte("key"))
	if err != ErrMissingSignature {
		t.Errorf("expected ErrMissingSignature, got %v", err)
	}
}

func TestVerify_MissingNonce(t *testing.T) {
	svc, mr := setupService(t)
	defer mr.Close()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/test", nil)
	req.Header.Set("X-Request-Signature", "sha256=abc")
	req.Header.Set("X-Timestamp", fmt.Sprintf("%d", time.Now().Unix()))

	err := svc.Verify(context.Background(), req, []byte("key"))
	if err != ErrMissingNonce {
		t.Errorf("expected ErrMissingNonce, got %v", err)
	}
}

func TestVerify_ExpiredTimestamp(t *testing.T) {
	svc, mr := setupService(t)
	defer mr.Close()

	key := []byte("test-signing-key-32-bytes-long!!")
	oldTS := fmt.Sprintf("%d", time.Now().Add(-10*time.Minute).Unix())
	nonce := "old-nonce"

	canonical := strings.Join([]string{"GET", "/api/v1/test", oldTS, nonce, hex.EncodeToString(sha256.New().Sum(nil))}, "\n")
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(canonical))
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/test", nil)
	req.Header.Set("X-Request-Signature", sig)
	req.Header.Set("X-Nonce", nonce)
	req.Header.Set("X-Timestamp", oldTS)

	err := svc.Verify(context.Background(), req, key)
	if err != ErrTimestampExpired {
		t.Errorf("expected ErrTimestampExpired, got %v", err)
	}
}

func TestVerify_ReplayDetected(t *testing.T) {
	svc, mr := setupService(t)
	defer mr.Close()

	key := []byte("test-signing-key-32-bytes-long!!")
	sig, nonce, ts := signRequest(t, "POST", "/api/v1/test", "", key)

	makeReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/test", nil)
		req.Header.Set("X-Request-Signature", sig)
		req.Header.Set("X-Nonce", nonce)
		req.Header.Set("X-Timestamp", ts)
		return req
	}

	// First request — should succeed
	if err := svc.Verify(context.Background(), makeReq(), key); err != nil {
		t.Fatalf("first request should pass: %v", err)
	}

	// Second request with same nonce — should fail
	err := svc.Verify(context.Background(), makeReq(), key)
	if err != ErrNonceReplayed {
		t.Errorf("expected ErrNonceReplayed on second request, got %v", err)
	}
}

func TestVerify_WrongKey(t *testing.T) {
	svc, mr := setupService(t)
	defer mr.Close()

	correctKey := []byte("correct-key-32-bytes-long!!!!!!!")
	wrongKey := []byte("wrong-key-32-bytes-long!!!!!!!!")

	sig, nonce, ts := signRequest(t, "POST", "/api/v1/test", "body", correctKey)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/test", bytes.NewBufferString("body"))
	req.Header.Set("X-Request-Signature", sig)
	req.Header.Set("X-Nonce", nonce)
	req.Header.Set("X-Timestamp", ts)

	err := svc.Verify(context.Background(), req, wrongKey)
	if err != ErrSignatureMismatch {
		t.Errorf("expected ErrSignatureMismatch, got %v", err)
	}
}

// ── Stubs ────────────────────────────────────────────────────────

type noopAudit struct{}

func (n *noopAudit) Log(_ context.Context, _ interface{}) {}
