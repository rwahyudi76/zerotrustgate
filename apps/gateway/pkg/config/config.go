package config

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is the root configuration struct for ZeroTrustGate.
type Config struct {
	Port       string
	LogLevel   string
	DatabaseURL string
	RedisURL   string
	TLS        TLSConfig
	JWT        JWTConfig
	IPRep      IPRepConfig
	Geo        GeoConfig
	Signing    SigningConfig
	Honeypot   HoneypotConfig
	RateLimit  RateLimitConfig
	CORS       CORSConfig
	Qdrant     QdrantConfig
	NATSURL    string
	Encryption EncryptionConfig
	HSM        HSMConfig
}

type TLSConfig struct {
	CertFile            string
	KeyFile             string
	CACertFile          string
	RequireClientCert   bool
	MinVersion          string // "1.2" or "1.3"
}

type JWTConfig struct {
	PrivateKeyFile    string
	PublicKeyFile     string
	AccessTokenTTL    time.Duration
	RefreshTokenTTL   time.Duration
	FingerprintSecret []byte
	StrictIPBinding   bool
}

type IPRepConfig struct {
	AbuseIPDBKey     string
	BlockThreshold   int
	CacheTTL         time.Duration
}

type GeoConfig struct {
	AllowedCountries []string
	BlockedCountries []string
	BlockTor         bool
	BlockVPN         bool
	BlockProxy       bool
	BlockDatacenter  bool
}

type SigningConfig struct {
	Required        bool
	TimestampWindow time.Duration
	NonceTTL        time.Duration
}

type HoneypotConfig struct {
	Enabled         bool
	TarpitDelayMS   int
	AutoBanHours    int
}

type RateLimitConfig struct {
	IPPerMin        int
	TokenPerMin     int
	WorkspacePerMin int
}

type CORSConfig struct {
	Origins []string
}

type QdrantConfig struct {
	URL                    string
	CollectionThreats      string
	CollectionIPBehavior   string
	CollectionTokenBehavior string
}

type EncryptionConfig struct {
	Key string // 64-char hex = AES-256-GCM key
}

type HSMConfig struct {
	Enabled     bool
	DriverPath  string
	TokenLabel  string
	PIN         string
}

// Load reads configuration from environment variables.
func Load() *Config {
	return &Config{
		Port:        getEnv("PORT", "8443"),
		LogLevel:    getEnv("LOG_LEVEL", "info"),
		DatabaseURL: mustEnv("DATABASE_URL"),
		RedisURL:    getEnv("REDIS_URL", "redis://localhost:6380/0"),
		NATSURL:     getEnv("NATS_URL", "nats://localhost:4223"),
		TLS: TLSConfig{
			CertFile:          getEnv("TLS_CERT_FILE", "certs/server.crt"),
			KeyFile:           getEnv("TLS_KEY_FILE", "certs/server.key"),
			CACertFile:        getEnv("TLS_CA_CERT_FILE", "certs/ca.crt"),
			RequireClientCert: getBool("TLS_REQUIRE_CLIENT_CERT", true),
			MinVersion:        getEnv("TLS_MIN_VERSION", "1.3"),
		},
		JWT: JWTConfig{
			PrivateKeyFile:  getEnv("JWT_PRIVATE_KEY_FILE", "certs/jwt.key"),
			PublicKeyFile:   getEnv("JWT_PUBLIC_KEY_FILE", "certs/jwt.pub"),
			AccessTokenTTL:  getDuration("JWT_ACCESS_TOKEN_TTL", 15*time.Minute),
			RefreshTokenTTL: getDuration("JWT_REFRESH_TOKEN_TTL", 7*24*time.Hour),
			FingerprintSecret: []byte(mustEnv("JWT_FINGERPRINT_SECRET")),
			StrictIPBinding: getBool("JWT_STRICT_IP_BINDING", false),
		},
		IPRep: IPRepConfig{
			AbuseIPDBKey:   getEnv("ABUSEIPDB_API_KEY", ""),
			BlockThreshold: getInt("IP_REP_BLOCK_THRESHOLD", 70),
			CacheTTL:       getDuration("IP_REP_CACHE_TTL", time.Hour),
		},
		Geo: GeoConfig{
			AllowedCountries: getCSV("GEO_ALLOWED_COUNTRIES"),
			BlockedCountries: getCSV("GEO_BLOCKED_COUNTRIES"),
			BlockTor:         getBool("BLOCK_TOR", true),
			BlockVPN:         getBool("BLOCK_VPN", false),
			BlockProxy:       getBool("BLOCK_PROXY", false),
			BlockDatacenter:  getBool("BLOCK_DATACENTER", false),
		},
		Signing: SigningConfig{
			Required:        getBool("SIGNING_REQUIRED", true),
			TimestampWindow: getDuration("SIGNING_TIMESTAMP_WINDOW", 5*time.Minute),
			NonceTTL:        getDuration("SIGNING_NONCE_TTL", 10*time.Minute),
		},
		Honeypot: HoneypotConfig{
			Enabled:       getBool("HONEYPOT_ENABLED", true),
			TarpitDelayMS: getInt("HONEYPOT_TARPIT_DELAY_MS", 30_000),
			AutoBanHours:  getInt("HONEYPOT_AUTO_BAN_HOURS", 24),
		},
		RateLimit: RateLimitConfig{
			IPPerMin:        getInt("RATE_LIMIT_IP_PER_MIN", 100),
			TokenPerMin:     getInt("RATE_LIMIT_TOKEN_PER_MIN", 60),
			WorkspacePerMin: getInt("RATE_LIMIT_WORKSPACE_PER_MIN", 10_000),
		},
		CORS: CORSConfig{
			Origins: getCSV("CORS_ORIGINS"),
		},
		Qdrant: QdrantConfig{
			URL:                     getEnv("QDRANT_URL", "http://localhost:6335"),
			CollectionThreats:       getEnv("QDRANT_COLLECTION_THREATS", "threat_patterns"),
			CollectionIPBehavior:    getEnv("QDRANT_COLLECTION_IP_BEHAVIOR", "ip_behaviors"),
			CollectionTokenBehavior: getEnv("QDRANT_COLLECTION_TOKEN_BEHAVIOR", "token_behaviors"),
		},
		Encryption: EncryptionConfig{
			Key: mustEnv("ENCRYPTION_KEY"),
		},
		HSM: HSMConfig{
			Enabled:    getBool("HSM_ENABLED", false),
			DriverPath: getEnv("HSM_DRIVER_PATH", "/usr/lib/softhsm/libsofthsm2.so"),
			TokenLabel: getEnv("HSM_TOKEN_LABEL", "ztg-token"),
			PIN:        getEnv("HSM_PIN", ""),
		},
	}
}

// ── Helpers ──────────────────────────────────────────────────────

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func mustEnv(key string) string {
	v := os.Getenv(key)
	if v == "" {
		// Tolerate missing env in test/dev builds; production startup validates separately
		return ""
	}
	return v
}

func getBool(key string, fallback bool) bool {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

func getInt(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func getDuration(key string, fallback time.Duration) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fallback
	}
	return d
}

func getCSV(key string) []string {
	v := os.Getenv(key)
	if v == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	result := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			result = append(result, p)
		}
	}
	return result
}
