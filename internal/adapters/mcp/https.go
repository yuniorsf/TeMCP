package mcp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/yuniorsf/temcp/internal/adapters/mcp/middleware"
	authadapter "github.com/yuniorsf/temcp/internal/adapters/auth"
	"github.com/yuniorsf/temcp/internal/ports/for-driven"
)

// HTTPSConfig holds the parameters for the HTTPS transport.
type HTTPSConfig struct {
	ListenAddr   string
	TLSCertFile  string
	TLSKeyFile   string
	TLSCAFile    string
	ReadTimeout  time.Duration
	WriteTimeout time.Duration
	MetricsAddr  string
}

// HTTPSAdapter runs the MCP server over HTTPS with mTLS.
type HTTPSAdapter struct {
	cfg    HTTPSConfig
	auth   driven.AuthValidator
	audit  driven.AuditLogger
	log    *slog.Logger
	mux    *http.ServeMux
}

// NewHTTPSAdapter creates an HTTPS transport adapter.
func NewHTTPSAdapter(
	cfg HTTPSConfig,
	auth driven.AuthValidator,
	audit driven.AuditLogger,
	log *slog.Logger,
) *HTTPSAdapter {
	a := &HTTPSAdapter{cfg: cfg, auth: auth, audit: audit, log: log, mux: http.NewServeMux()}
	// TODO(security-first): wire the streamable-HTTP or SSE MCP handler here.
	// a.mux.Handle("/mcp", mcpStreamHandler)
	a.mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	return a
}

// Serve starts the HTTPS server and blocks until ctx is cancelled.
func (a *HTTPSAdapter) Serve(ctx context.Context) error {
	tlsCfg, err := authadapter.BuildMTLSConfig(a.cfg.TLSCertFile, a.cfg.TLSKeyFile, a.cfg.TLSCAFile)
	if err != nil {
		return fmt.Errorf("https adapter: %w", err)
	}

	if a.cfg.MetricsAddr != "" {
		go a.serveMetrics()
	}

	chain := middleware.Chain(
		a.mux,
		middleware.InjectTraceID,
		middleware.Authenticate(a.auth, a.log),
		middleware.AuditHTTP(a.audit, a.log),
		middleware.RequestTimeout(a.cfg.WriteTimeout),
	)

	srv := &http.Server{
		Addr:         a.cfg.ListenAddr,
		Handler:      chain,
		TLSConfig:    tlsCfg,
		ReadTimeout:  a.cfg.ReadTimeout,
		WriteTimeout: a.cfg.WriteTimeout,
	}

	errCh := make(chan error, 1)
	go func() {
		a.log.Info("starting HTTPS server", "addr", a.cfg.ListenAddr)
		errCh <- srv.ListenAndServeTLS("", "")
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return srv.Shutdown(shutCtx)
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("https adapter: server: %w", err)
	}
}

func (a *HTTPSAdapter) serveMetrics() {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())
	srv := &http.Server{Addr: a.cfg.MetricsAddr, Handler: mux}
	a.log.Info("starting metrics server", "addr", a.cfg.MetricsAddr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		a.log.Error("metrics server error", "err", err)
	}
}
