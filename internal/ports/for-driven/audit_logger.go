package driven

import (
	"context"
	"time"
)

// AuditEvent captures every security-relevant action for the immutable log.
type AuditEvent struct {
	Timestamp time.Time
	TraceID   string
	UserID    string
	Action    string // e.g. "terraform_plan"
	Resource  string // e.g. "workspace/prod"
	Outcome   string // "success" | "failure" | "denied"
	ClientIP  string
	Details   map[string]any // additional structured context
}

// AuditLogger is the secondary port for append-only, tamper-evident audit logging.
// Implementations must never drop events; Log should block until durable.
type AuditLogger interface {
	Log(ctx context.Context, ev AuditEvent) error
}
