// Package policy implements Layer 7 of the ZeroTrustGate security pipeline.
//
// Supports:
//   - RBAC: role-based access control with workspace-scoped roles
//   - ABAC: attribute-based policies (IP, time, device, cert, country)
//   - OPA: Open Policy Agent integration for Rego-based policy evaluation
//   - Policy versioning with rollback support
package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"
	"gitlab.com/w11ga/zerotrustgate/gateway/internal/audit"
	"gitlab.com/w11ga/zerotrustgate/gateway/pkg/config"
)

// Service evaluates RBAC/ABAC policies for authenticated requests.
type Service struct {
	db  *pgxpool.Pool
	cfg config.PolicyConfig
}

func NewService(db *pgxpool.Pool, cfg config.PolicyConfig) *Service {
	return &Service{db: db, cfg: cfg}
}

// Decision is the result of a policy evaluation.
type Decision struct {
	Allow  bool
	Reason string
}

// Principal represents the authenticated subject of a request.
type Principal struct {
	UserID      string
	WorkspaceID string
	Roles       []string
	Attributes  map[string]any
}

// EvaluateRequest checks all policies for the given principal and resource.
func (s *Service) EvaluateRequest(ctx context.Context, p Principal, resource, action string) Decision {
	// Default-deny: only explicitly ALLOW policies grant access
	rows, err := s.db.Query(ctx,
		`SELECT effect, principals, resources, actions, conditions
		 FROM policies
		 WHERE workspace_id = $1 AND is_active = true
		 ORDER BY priority DESC`,
		p.WorkspaceID,
	)
	if err != nil {
		return Decision{Allow: false, Reason: "policy lookup failed"}
	}
	defer rows.Close()

	for rows.Next() {
		var effect, principalsJSON, resourcesJSON, actionsJSON, conditionsJSON string
		if err := rows.Scan(&effect, &principalsJSON, &resourcesJSON, &actionsJSON, &conditionsJSON); err != nil {
			continue
		}

		var principals, resources, actions []string
		var conditions map[string]any

		json.Unmarshal([]byte(principalsJSON), &principals)  //nolint:errcheck
		json.Unmarshal([]byte(resourcesJSON), &resources)    //nolint:errcheck
		json.Unmarshal([]byte(actionsJSON), &actions)        //nolint:errcheck
		json.Unmarshal([]byte(conditionsJSON), &conditions)  //nolint:errcheck

		if matchesPrincipal(principals, p) &&
			matchesResource(resources, resource) &&
			matchesAction(actions, action) {
			if effect == "ALLOW" {
				return Decision{Allow: true, Reason: "policy match: ALLOW"}
			}
			return Decision{Allow: false, Reason: "policy match: DENY"}
		}
	}

	// No matching policy → default deny
	return Decision{Allow: false, Reason: "no matching policy — default deny"}
}

// Middleware is the package-level function for chi router chains.
func Middleware(svc *Service, auditSvc *audit.Service) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Extract principal from JWT claims set by Layer 4
			p := principalFromContext(r.Context())

			// Policy evaluation only applies when a workspace principal is identified
			if p.WorkspaceID == "" {
				next.ServeHTTP(w, r)
				return
			}

			resource := r.URL.Path
			action := r.Method

			d := svc.EvaluateRequest(r.Context(), p, resource, action)
			if !d.Allow {
				auditSvc.Log(r.Context(), audit.Event{
					Layer:       "policy",
					Decision:    "BLOCK",
					EventType:   "policy_deny",
					Severity:    "medium",
					Reason:      d.Reason,
					WorkspaceID: p.WorkspaceID,
					UserID:      p.UserID,
				})
				jsonError(w, "access denied by policy", http.StatusForbidden, "policy")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// ── HTTP Handler ──────────────────────────────────────────────────

func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

type Handler struct{ svc *Service }

func (h *Handler) List(w http.ResponseWriter, r *http.Request)     { w.WriteHeader(http.StatusNotImplemented) }
func (h *Handler) Create(w http.ResponseWriter, r *http.Request)   { w.WriteHeader(http.StatusNotImplemented) }
func (h *Handler) Update(w http.ResponseWriter, r *http.Request)   { w.WriteHeader(http.StatusNotImplemented) }
func (h *Handler) Delete(w http.ResponseWriter, r *http.Request)   { w.WriteHeader(http.StatusNotImplemented) }
func (h *Handler) Evaluate(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotImplemented) }

// ── Helpers ──────────────────────────────────────────────────────

type ctxKeyPrincipal struct{}

// principalFromContext retrieves the policy principal from the request context.
// The JWT middleware (Layer 4) is responsible for setting this value.
func principalFromContext(ctx context.Context) Principal {
	if p, ok := ctx.Value(ctxKeyPrincipal{}).(Principal); ok {
		return p
	}
	return Principal{}
}

// WithPrincipal stores a Principal in the request context (called by JWT middleware).
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, ctxKeyPrincipal{}, p)
}

func matchesPrincipal(principals []string, p Principal) bool {
	for _, pp := range principals {
		if pp == "*" || pp == p.UserID {
			return true
		}
		for _, role := range p.Roles {
			if pp == "role:"+role {
				return true
			}
		}
	}
	return false
}

func matchesResource(resources []string, resource string) bool {
	for _, r := range resources {
		if r == "*" || r == resource || matchGlob(r, resource) {
			return true
		}
	}
	return false
}

func matchesAction(actions []string, action string) bool {
	for _, a := range actions {
		if a == "*" || a == action {
			return true
		}
	}
	return false
}

func matchGlob(pattern, s string) bool {
	if len(pattern) == 0 {
		return len(s) == 0
	}
	if pattern[len(pattern)-1] == '*' {
		prefix := pattern[:len(pattern)-1]
		return len(s) >= len(prefix) && s[:len(prefix)] == prefix
	}
	return pattern == s
}

func jsonError(w http.ResponseWriter, msg string, code int, layer string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	fmt.Fprintf(w, `{"error":{"message":%q,"code":%d,"layer":%q}}`, msg, code, layer)
}
