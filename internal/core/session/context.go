// Package session defines the per-request security context that flows through
// the core layer via context.Context. It is the single source of truth for
// identity and authorisation within one request.
package session

import (
	"context"
	"errors"

	"github.com/yuniorsf/temcp/internal/ports/for-driven"
)

type ctxKey struct{}

// Session is the validated, immutable security context for one request.
type Session struct {
	UserID   string
	ClientID string
	Scopes   []string
	TraceID  string
}

// FromClaims converts validated port-layer claims into a Session.
func FromClaims(claims *driven.TokenClaims, traceID string) *Session {
	return &Session{
		UserID:   claims.Subject,
		ClientID: claims.ClientID,
		Scopes:   claims.Scopes,
		TraceID:  traceID,
	}
}

// WithSession stores s in ctx.
func WithSession(ctx context.Context, s *Session) context.Context {
	return context.WithValue(ctx, ctxKey{}, s)
}

// FromCtx retrieves the Session from ctx.
// Returns ErrNoSession when the session is absent (unauthenticated request).
func FromCtx(ctx context.Context) (*Session, error) {
	s, ok := ctx.Value(ctxKey{}).(*Session)
	if !ok || s == nil {
		return nil, ErrNoSession
	}
	return s, nil
}

// ErrNoSession is returned when a core use-case is invoked without a session.
var ErrNoSession = errors.New("session: no authenticated session in context")
