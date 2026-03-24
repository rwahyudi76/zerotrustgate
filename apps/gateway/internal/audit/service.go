package audit

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"gitlab.com/w11ga/zerotrustgate/gateway/pkg/logger"
)

// Event represents a security event to be logged.
type Event struct {
	Layer     string
	Decision  string         // BLOCK | ALLOW | ALERT | WARN
	EventType string         // jwt_stolen | honeypot_hit | cert_revoked | …
	Severity  string         // critical | high | medium | low | info
	Reason    string
	IP        string
	UserAgent string
	WorkspaceID string
	UserID    string
	Metadata  map[string]any
}

// Service writes security events to both PostgreSQL (persistent) and
// Redis pub/sub (real-time dashboard streaming).
type Service struct {
	db  *pgxpool.Pool
	rdb *redis.Client
	log *logger.Logger
}

func NewService(db *pgxpool.Pool, rdb *redis.Client, log *logger.Logger) *Service {
	return &Service{db: db, rdb: rdb, log: log}
}

// Log persists a security event asynchronously so it never blocks the request path.
func (s *Service) Log(ctx context.Context, ev Event) {
	go s.write(ev)
}

// LogSync is the synchronous version used in tests or where ordering matters.
func (s *Service) LogSync(ctx context.Context, ev Event) error {
	return s.write(ev)
}

func (s *Service) write(ev Event) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	metadata, _ := json.Marshal(ev.Metadata)
	id := uuid.NewString()

	_, err := s.db.Exec(ctx,
		`INSERT INTO security_events
		 (id, workspace_id, user_id, event_type, severity, layer, decision, reason, ip, user_agent, metadata)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::inet, $10, $11)`,
		id,
		nullStr(ev.WorkspaceID),
		nullStr(ev.UserID),
		ev.EventType,
		ev.Severity,
		ev.Layer,
		ev.Decision,
		ev.Reason,
		nullStr(ev.IP),
		ev.UserAgent,
		metadata,
	)
	if err != nil {
		s.log.Warnw("audit write failed", "error", err, "event_type", ev.EventType)
	}

	// Publish to Redis channel for real-time dashboard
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

	// Log at appropriate zap level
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
			"event_type", ev.EventType, "layer", ev.Layer,
			"decision", ev.Decision, "reason", ev.Reason,
		)
	}

	return err
}

// Handler returns HTTP handlers for the events management API.
func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

type Handler struct{ svc *Service }

func (h *Handler) ListEvents(w http.ResponseWriter, r *http.Request) {
	// TODO: implement with pagination, filters (severity, layer, workspace, date range)
	w.WriteHeader(http.StatusNotImplemented)
}

func (h *Handler) GetEvent(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusNotImplemented)
}

func (h *Handler) Stats(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusNotImplemented)
}

// ── Helpers ──────────────────────────────────────────────────────

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}
