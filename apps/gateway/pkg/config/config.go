package config

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

// Config is the root configuration struct for ZeroTrustGate.
type Config struct {
	Port        int
	LogLevel    string
	DatabaseURL string
	RedisURL    string
	NATSURL     string
	CORSOrigins []string

	TLS        TLSConfig
	JWT        JWTConfig
	Reputation IPRepConfig
	Geo        GeoConfig
	Signing    SigningConfig
	Honeypot   HoneypotConfig
	Policy     PolicyConfig
	RateLimit  RateLimitConfig
	Qdrant     QdrantConfig
	Encryption EncryptionConfig
	HSM        HSMConfig
}

type TLSConfig struct {
	CertFile          string
	KeyFile           string
	CACertFile        string
	RequireClientCert bool
	MinVersion        string // "1.2" or "1.3"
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
	AbuseIPDBKey   string
	BlockThreshold int
	CacheTTL       time.Duration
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
	Enabled       bool
	TarpitDelayMS int
	AutoBanHours  int
}

type PolicyConfig struct {
	OPAEnabled bool
	OPAURL     string
}

type RateLimitConfig struct {
	IPPerMin        int
	TokenPerMin     int
	WorkspacePerMin int
}

type QdrantConfig struct {
	URL                     string
	CollectionThreats       string
	CollectionIPBehavior    string
	CollectionTokenBehavior string
}

type EncryptionConfig struct {
	Key string
}

type HSMConfig struct {
	Enabled    bool
	DriverPath string
	TokenLabel string
	PIN        string
}

// Load reads configuration from environment variables.
func Load() (*Config, error) {
	cfg := &Config{
		Port:        getInt("PORT", 8443),
		LogLevel:    getEnv("LOG_LEVEL", "info"),
		DatabaseURL: getEnv("DATABASE_URL", ""),
		RedisURL:    getEnv("REDIS_URL", "redis://localhost:6380/0"),
		NATSURL:     getEnv("NATS_URL", "nats://localhost:4223"),
		CORSOrigins: getCSV("CORS_ORIGINS"),
		TLS: TLSConfig{
			CertFile:          getEnv("TLS_CERT_FILE", "certs/server.crt"),
			KeyFile:           getEnv("TLS_KEY_FILE", "certs/server.key"),
			CACertFile:        getEnv("TLS_CA_CERT_FILE", "certs/ca.crt"),
			RequireClientCert: getBool("TLS_REQUIRE_CLIENT_CERT", true),
			MinVersion:        getEnv("TLS_MIN_VERSION", "1.3"),
		},
		JWT: JWTConfig{
			PrivateKeyFile:    getEnv("JWT_PRIVATE_KEY_FILE", "certs/jwt.key"),
			PublicKeyFile:     getEnv("JWT_PUBLIC_KEY_FILE", "certs/jwt.pub"),
			AccessTokenTTL:    getDuration("JWT_ACCESS_TOKEN_TTL", 15*time.Minute),
			RefreshTokenTTL:   getDuration("JWT_REFRESH_TOKEN_TTL", 7*24*time.Hour),
			FingerprintSecret: []byte(getEnv("JWT_FINGERPRINT_SECRET", "")),
			StrictIPBinding:   getBool("JWT_STRICT_IP_BINDING", false),
		},
		Reputation: IPRepConfig{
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
		Policy: PolicyConfig{
			OPAEnabled: getBool("OPA_ENABLED", false),
			OPAURL:     getEnv("OPA_URL", "http://localhost:8181"),
		},
		RateLimit: RateLimitConfig{
			IPPerMin:        getInt("RATE_LIMIT_IP_PER_MIN", 100),
			TokenPerMin:     getInt("RATE_LIMIT_TOKEN_PER_MIN", 60),
			WorkspacePerMin: getInt("RATE_LIMIT_WORKSPACE_PER_MIN", 10_000),
		},
		Qdrant: QdrantConfig{
			URL:                     getEnv("QDRANT_URL", "http://localhost:6335"),
			CollectionThreats:       getEnv("QDRANT_COLLECTION_THREATS", "threat_patterns"),
			CollectionIPBehavior:    getEnv("QDRANT_COLLECTION_IP_BEHAVIOR", "ip_behaviors"),
			CollectionTokenBehavior: getEnv("QDRANT_COLLECTION_TOKEN_BEHAVIOR", "token_behaviors"),
		},
		Encryption: EncryptionConfig{
			Key: getEnv("ENCRYPTION_KEY", ""),
		},
		HSM: HSMConfig{
			Enabled:    getBool("HSM_ENABLED", false),
			DriverPath: getEnv("HSM_DRIVER_PATH", "/usr/lib/softhsm/libsofthsm2.so"),
			TokenLabel: getEnv("HSM_TOKEN_LABEL", "ztg-token"),
			PIN:        getEnv("HSM_PIN", ""),
		},
	}

	if cfg.CORSOrigins == nil {
		cfg.CORSOrigins = []string{"https://localhost:3001"}
	}

	return cfg, nil
}

// NewDB creates a PostgreSQL connection pool.
func NewDB(url string) (*pgxpool.Pool, error) {
	if url == "" {
		return nil, fmt.Errorf("DATABASE_URL is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	poolCfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("parse db url: %w", err)
	}
	poolCfg.MaxConns = 20
	poolCfg.MinConns = 2

	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("connect to db: %w", err)
	}

	if err := pool.Ping(ctx); err != nil {
		return nil, fmt.Errorf("ping db: %w", err)
	}

	return pool, nil
}

// NewRedis creates a Redis client from a redis:// URL.
func NewRedis(url string) *redis.Client {
	opt, err := redis.ParseURL(url)
	if err != nil {
		opt = &redis.Options{Addr: "localhost:6380"}
	}
	return redis.NewClient(opt)
}

// ── Helpers ──────────────────────────────────────────────────────

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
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
		if p = strings.TrimSpace(p); p != "" {
			result = append(result, p)
		}
	}
	return result
}
