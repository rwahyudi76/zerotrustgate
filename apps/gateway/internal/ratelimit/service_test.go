package ratelimit

import (
	"context"
	"testing"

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
	cfg := config.RateLimitConfig{
		IPPerMin:        10,
		TokenPerMin:     5,
		WorkspacePerMin: 100,
	}
	svc := NewService(rdb, cfg, &noopAudit{})
	return svc, mr
}

func TestCheckIP_AllowsUnderLimit(t *testing.T) {
	svc, mr := setupService(t)
	defer mr.Close()

	ctx := context.Background()

	for i := 0; i < 10; i++ {
		allowed, remaining := svc.CheckIP(ctx, "192.168.1.1")
		if !allowed {
			t.Fatalf("request %d should be allowed, got blocked", i+1)
		}
		if remaining < 0 {
			t.Errorf("remaining should not be negative: %d", remaining)
		}
	}
}

func TestCheckIP_BlocksAtLimit(t *testing.T) {
	svc, mr := setupService(t)
	defer mr.Close()

	ctx := context.Background()
	ip := "10.0.0.1"

	// Exhaust the limit
	for i := 0; i < 10; i++ {
		svc.CheckIP(ctx, ip)
	}

	// 11th request should be blocked
	allowed, _ := svc.CheckIP(ctx, ip)
	if allowed {
		t.Error("11th request should be blocked, got allowed")
	}
}

func TestCheckToken_AllowsUnderLimit(t *testing.T) {
	svc, mr := setupService(t)
	defer mr.Close()

	ctx := context.Background()

	for i := 0; i < 5; i++ {
		allowed, _ := svc.CheckToken(ctx, "jti-test-token")
		if !allowed {
			t.Fatalf("token request %d should be allowed", i+1)
		}
	}
}

func TestCheckToken_BlocksOverLimit(t *testing.T) {
	svc, mr := setupService(t)
	defer mr.Close()

	ctx := context.Background()
	tokenID := "jti-exhausted"

	for i := 0; i < 5; i++ {
		svc.CheckToken(ctx, tokenID)
	}

	allowed, _ := svc.CheckToken(ctx, tokenID)
	if allowed {
		t.Error("6th token request should be blocked")
	}
}

func TestCheckIP_Isolation_DifferentIPs(t *testing.T) {
	svc, mr := setupService(t)
	defer mr.Close()

	ctx := context.Background()

	// Exhaust IP1
	for i := 0; i < 10; i++ {
		svc.CheckIP(ctx, "1.1.1.1")
	}
	allowed, _ := svc.CheckIP(ctx, "1.1.1.1")
	if allowed {
		t.Error("IP1 should be blocked after exhausting limit")
	}

	// IP2 should still be allowed
	allowed2, _ := svc.CheckIP(ctx, "2.2.2.2")
	if !allowed2 {
		t.Error("IP2 should not be affected by IP1's rate limit")
	}
}

func TestCheckWorkspace_AllowsUnderLimit(t *testing.T) {
	svc, mr := setupService(t)
	defer mr.Close()

	ctx := context.Background()

	for i := 0; i < 50; i++ {
		allowed, _ := svc.CheckWorkspace(ctx, "ws-test-123")
		if !allowed {
			t.Fatalf("workspace request %d should be allowed", i+1)
		}
	}
}

// ── Stubs ────────────────────────────────────────────────────────

type noopAudit struct{}

func (n *noopAudit) Log(_ interface{}, _ interface{}) {}
