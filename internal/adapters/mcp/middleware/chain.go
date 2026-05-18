// Package middleware provides HTTP middleware for the HTTPS transport adapter.
package middleware

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/yuniorsf/temcp/internal/ports/for-driven"
)

// ---- Context keys (unexported types prevent collisions) ----

type traceIDKey struct{}

// TokenCtxKey is the context key under which the raw bearer token is stored.
type TokenCtxKey struct{}

// Chain applies middleware left-to-right (first wraps outermost).
func Chain(h http.Handler, mw ...func(http.Handler) http.Handler) http.Handler {
	for i := len(mw) - 1; i >= 0; i-- {
		h = mw[i](h)
	}
	return h
}

// InjectTraceID assigns a unique trace ID to each request and propagates it
// in both the context and the X-Trace-ID response header.
func InjectTraceID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Trace-ID")
		if id == "" {
			id = uuid.New().String()
		}
		ctx := context.WithValue(r.Context(), traceIDKey{}, id)
		w.Header().Set("X-Trace-ID", id)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// TraceIDFromCtx retrieves the trace ID injected by InjectTraceID.
func TraceIDFromCtx(ctx context.Context) string {
	v, _ := ctx.Value(traceIDKey{}).(string)
	return v
}

// Authenticate validates the Bearer token on every request and stores it in
// the context for downstream use. Rejects with 401 on failure.
func Authenticate(auth driven.AuthValidator, log *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rawToken := r.Header.Get("Authorization")
			// Store raw token so the MCP layer can re-validate it.
			ctx := context.WithValue(r.Context(), TokenCtxKey{}, rawToken)

			if _, err := auth.ValidateToken(ctx, rawToken); err != nil {
				log.Warn("middleware: auth rejected",
					"trace_id", TraceIDFromCtx(ctx), "err", err)
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// AuditHTTP logs every HTTP request outcome to the audit log.
func AuditHTTP(audit driven.AuditLogger, log *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rw := &statusWriter{ResponseWriter: w, code: http.StatusOK}
			next.ServeHTTP(rw, r)

			outcome := "success"
			if rw.code >= 400 {
				outcome = "failure"
			}
			ev := driven.AuditEvent{
				TraceID:  TraceIDFromCtx(r.Context()),
				Action:   r.Method + " " + r.URL.Path,
				Resource: r.URL.Path,
				Outcome:  outcome,
				ClientIP: r.RemoteAddr,
			}
			if err := audit.Log(r.Context(), ev); err != nil {
				log.Error("middleware: audit write failed", "err", err)
			}
		})
	}
}

// RequestTimeout wraps requests with a context deadline.
func RequestTimeout(d time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeout(r.Context(), d)
			defer cancel()
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (s *statusWriter) WriteHeader(code int) {
	s.code = code
	s.ResponseWriter.WriteHeader(code)
}
