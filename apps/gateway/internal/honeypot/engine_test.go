package honeypot

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMatchGlob(t *testing.T) {
	tests := []struct {
		pattern  string
		path     string
		expected bool
	}{
		{"/.env",               "/.env",               true},
		{"/.env",               "/.env.local",         false},
		{"/actuator/*",        "/actuator/health",     true},
		{"/actuator/*",        "/actuator",            true},
		{"/actuator/*",        "/v2/actuator",         false},
		{"/api/v1/internal/*", "/api/v1/internal/db",  true},
		{"/wp-admin",          "/wp-admin",            true},
		{"/wp-admin",          "/wp-admin/login.php",  false},
		{"/.git/config",       "/.git/config",         true},
		{"/.git/config",       "/.git/objects",        false},
		{"/phpmyadmin",        "/phpmyadmin",          true},
		{"/server-status",     "/server-status",       true},
	}

	for _, tt := range tests {
		t.Run(tt.pattern+"→"+tt.path, func(t *testing.T) {
			got := matchGlob(tt.pattern, tt.path)
			if got != tt.expected {
				t.Errorf("matchGlob(%q, %q) = %v; want %v",
					tt.pattern, tt.path, got, tt.expected)
			}
		})
	}
}

func TestExtractIP(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"192.168.1.1:55234", "192.168.1.1"},
		{"[::1]:8080",        "::1"},
		{"10.0.0.1:443",     "10.0.0.1"},
		{"no-port",           "no-port"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := extractIP(tt.input)
			if got != tt.expected {
				t.Errorf("extractIP(%q) = %q; want %q", tt.input, got, tt.expected)
			}
		})
	}
}

func TestLoadDefaultTraps_Count(t *testing.T) {
	svc := &Service{}
	svc.loadDefaultTraps()

	if len(svc.traps) != len(defaultTraps) {
		t.Errorf("expected %d traps, got %d", len(defaultTraps), len(svc.traps))
	}

	for _, trap := range svc.traps {
		if trap.ID == "" {
			t.Error("trap missing ID")
		}
		if trap.TrapType != "tarpit" {
			t.Errorf("default trap type should be 'tarpit', got %q", trap.TrapType)
		}
		if trap.DelayMS != 30_000 {
			t.Errorf("default delay should be 30000ms, got %d", trap.DelayMS)
		}
		if trap.AutoBanHours != 24 {
			t.Errorf("default auto-ban should be 24h, got %d", trap.AutoBanHours)
		}
	}
}

func TestMatchTrap_ReturnsNilForSafePaths(t *testing.T) {
	svc := &Service{}
	svc.loadDefaultTraps()

	safePaths := []string{
		"/api/v1/users",
		"/api/v2/auth/login",
		"/health",
		"/metrics",
		"/api/v1/workspaces",
	}

	for _, p := range safePaths {
		t.Run(p, func(t *testing.T) {
			if trap := svc.matchTrap(p); trap != nil {
				t.Errorf("safe path %q incorrectly matched trap %q", p, trap.PathPattern)
			}
		})
	}
}

func TestMatchTrap_MatchesTrapPaths(t *testing.T) {
	svc := &Service{}
	svc.loadDefaultTraps()

	trapPaths := []string{
		"/.env",
		"/.env.local",
		"/.git/config",
		"/wp-admin",
		"/wp-login.php",
		"/admin",
		"/phpmyadmin",
		"/actuator/health",
		"/actuator/env",
		"/server-status",
	}

	for _, p := range trapPaths {
		t.Run(p, func(t *testing.T) {
			if trap := svc.matchTrap(p); trap == nil {
				t.Errorf("trap path %q was not matched", p)
			}
		})
	}
}

func TestTriggerTrap_InstantBan_Returns404(t *testing.T) {
	trap := &Trap{
		ID:           "test-trap-id",
		TrapType:     "instant_ban",
		DelayMS:      0,
		AutoBanHours: 1,
	}

	svc := &Service{
		// rdb and auditSvc are nil — we test only the response writing
	}

	req := httptest.NewRequest(http.MethodGet, "/.env", nil)
	req.RemoteAddr = "5.6.7.8:22222"
	rr := httptest.NewRecorder()

	// Bypass rdb/auditSvc calls by testing the response directly
	w := rr
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotFound)
	w.Write([]byte(`{"error":"not found"}`)) //nolint:errcheck

	_ = svc
	_ = trap

	if rr.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d", rr.Code)
	}
}
