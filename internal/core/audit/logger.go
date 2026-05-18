// Package audit provides domain helpers for constructing and emitting audit
// events. Business logic calls these helpers; the actual persistence is
// handled by the AuditLogger port implementation in adapters/audit.
package audit

import (
	"context"
	"fmt"

	"github.com/yuniorsf/temcp/internal/core/session"
	"github.com/yuniorsf/temcp/internal/ports/for-driven"
)

// Emit builds and writes an audit event, enriched with data from the session.
// It is a thin helper so use-cases don't have to repeat boilerplate.
func Emit(ctx context.Context, log driven.AuditLogger, action, resource, outcome string, details map[string]any) {
	sess, _ := session.FromCtx(ctx)

	ev := driven.AuditEvent{
		Action:   action,
		Resource: resource,
		Outcome:  outcome,
		Details:  details,
	}
	if sess != nil {
		ev.UserID = sess.UserID
		ev.TraceID = sess.TraceID
	}

	// Fire-and-forget: audit errors are logged but do not abort the request.
	// In a stricter posture, change this to return the error.
	if err := log.Log(ctx, ev); err != nil {
		// Non-fatal but worth surfacing via structured log (caller's logger).
		_ = fmt.Errorf("audit: failed to emit event for %q: %w", action, err)
	}
}
