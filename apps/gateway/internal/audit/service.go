package audit

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
)

// Event represents a security event to be logged.
type Event struct {
	Layer       string
	Decision    string         // BLOCK | ALLOW | ALERT | WARN
	EventType   string         // jwt_stolen | honeypot_hit | cert_revoked | …
	Severity    string         // critical | high | medium | low | info
	Reason      string
	IP          string
	UserAgent   string
	WorkspaceID string
	UserID      string
	Metadata    map[string]any
}

// Service writes security events to both PostgreSQL (persistent) and
// Redis pub/sub (real-time dashboard streaming).
type Service struct {
	db  *pgxpool.Pool
	rdb *redis.Client
	log *zap.SugaredLogger
}

func NewService(db *pgxpool.Pool, rdb *redis.Client) *Service {
	log, _ := zap.NewProduction()
	return &Service{db: db, rdb: rdb, log: log.Sugar()}
}

// Log persists a security event asynchronously so it never blocks the request path.
func (s *Service) Log(ctx context.Context, ev Event) {
	go s.write(ev)
}

func (s *Service) write(ev Event) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	metadata, _ := json.Marshal(ev.Metadata)
	id := uuid.NewString()

	_, err := s.db.Exec(ctx,
		`INSERT INTO security_events
		 (id, workspace_id, user_id, event_type, severity, layer, decision, reason, ip, user_agent, metadata)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::inet, $10, $11)`,
		id,
		nilIfEmpty(ev.WorkspaceID),
		nilIfEmpty(ev.UserID),
		ev.EventType,
		ev.Severity,
		ev.Layer,
		ev.Decision,
		ev.Reason,
		nilIfEmpty(ev.IP),
		ev.UserAgent,
		metadata,
	)
	if err != nil {
		s.log.Warnw("audit write failed", "error", err, "event_type", ev.EventType)
	}

	// Publish to Redis channel for real-time dashboard streaming
	payload, _ := json.Marshal(map[string]any{
		"id":         id,
		"event_type": ev.EventType,
		"severity":   ev.Severity,
		"layer":      ev.Layer,
		"decision":   ev.Decision,
		"reason":     ev.Reason,
		"ip":         ev.IP,
		"ts":         time.Now().UTC().Format(time.RFC3339),
	})
	s.rdb.Publish(ctx, "ztg:events:security", payload) //nolint:errcheck

	// Mirror to structured log at appropriate severity
	switch ev.Severity {
	case "critical":
		s.log.Errorw("security_event",
			"event_type", ev.EventType, "layer", ev.Layer,
			"decision", ev.Decision, "reason", ev.Reason, "ip", ev.IP,
		)
	case "high":
		s.log.Warnw("security_event",
			"event_type", ev.EventType, "layer", ev.Layer,
			"decision", ev.Decision, "reason", ev.Reason, "ip", ev.IP,
		)
	default:
		s.log.Infow("security_event",
			"event_type", ev.EventType, "layer", ev.Layer, "decision", ev.Decision,
		)
	}
}

// ── HTTP Handler ──────────────────────────────────────────────────

func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

type Handler struct{ svc *Service }

func (h *Handler) List(w http.ResponseWriter, r *http.Request)   { w.WriteHeader(http.StatusNotImplemented) }
func (h *Handler) Get(w http.ResponseWriter, r *http.Request)    { w.WriteHeader(http.StatusNotImplemented) }
func (h *Handler) Export(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotImplemented) }

// ── Helpers ──────────────────────────────────────────────────────

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}
