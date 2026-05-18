// Command mcp-server is the entry point for TeMCP.
// It wires all adapters to the core via port interfaces (Dependency Inversion)
// and starts the selected transport (stdio or https).
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	mcpadapter "github.com/yuniorsf/temcp/internal/adapters/mcp"
	authadapter "github.com/yuniorsf/temcp/internal/adapters/auth"
	auditadapter "github.com/yuniorsf/temcp/internal/adapters/audit"
	policyadapter "github.com/yuniorsf/temcp/internal/adapters/policy"
	tfadapter "github.com/yuniorsf/temcp/internal/adapters/terraform"
	"github.com/yuniorsf/temcp/internal/config"
	"github.com/yuniorsf/temcp/internal/core/tools"
	"github.com/yuniorsf/temcp/internal/ports/for-driven"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "temcp:", err)
		os.Exit(1)
	}
}

func run() error {
	cfgPath := flag.String("config", "configs/config.yaml", "path to config file")
	insecureLocal := flag.Bool("insecure-local", false,
		"[DANGER] disable auth for stdio mode (local dev only — never use in production)")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	if *insecureLocal {
		log.Warn("⚠ INSECURE LOCAL MODE — auth checks are DISABLED. Never use in production.")
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	// ---- Secondary port adapters (driven) ----

	// Audit logger (append-only, hash-chained JSONL).
	auditLog, err := auditadapter.New(cfg.Audit.FilePath, cfg.Audit.ChecksumFile, log)
	if err != nil {
		return fmt.Errorf("init audit: %w", err)
	}
	defer auditLog.Close()

	// Terraform runner.
	tfBin := cfg.TFExec.BinaryPath
	if tfBin == "" {
		tfBin = "terraform"
	}
	workDir, _ := os.Getwd()
	tfRunner, err := tfadapter.New(tfBin, workDir,
		cfg.TFExec.WorkspaceAllowlist,
		cfg.TFExec.VarFileAllowlist,
		log,
	)
	if err != nil {
		return fmt.Errorf("init terraform executor: %w", err)
	}

	// Policy evaluator (OPA).
	policyEval := policyadapter.New(cfg.Policy.OPABundlePath, log)

	// Auth validator — nil keyFunc until a JWKS URL is configured.
	// TODO(security-first): wire keyfunc.NewDefault(cfg.Auth.JWKSURL) here.
	var authVal driven.AuthValidator
	if !*insecureLocal {
		authVal = authadapter.NewOAuthProvider(
			cfg.Auth.OAuthIssuer,
			cfg.Auth.OAuthAudience,
			nil, // TODO(security-first): real JWKS keyfunc
		)
	}

	// ---- Core (tool dispatcher — primary port) ----
	dispatcher := tools.NewDispatcher(tfRunner, policyEval, auditLog)

	// ---- Primary port adapter (driving) ----
	ctx, cancel := signal.NotifyContext(context.Background(),
		os.Interrupt, syscall.SIGTERM)
	defer cancel()

	switch cfg.Server.Mode {
	case "stdio":
		adapter := mcpadapter.NewStdioAdapter(dispatcher, authVal, auditLog, log, *insecureLocal)
		log.Info("starting MCP server", "transport", "stdio")
		return adapter.Serve(ctx)

	case "https":
		adapter := mcpadapter.NewHTTPSAdapter(
			mcpadapter.HTTPSConfig{
				ListenAddr:   cfg.Server.ListenAddr,
				TLSCertFile:  cfg.Server.TLSCertFile,
				TLSKeyFile:   cfg.Server.TLSKeyFile,
				TLSCAFile:    cfg.Server.TLSCAFile,
				ReadTimeout:  cfg.Server.ReadTimeout,
				WriteTimeout: cfg.Server.WriteTimeout,
				MetricsAddr:  cfg.Metrics.ListenAddr,
			},
			authVal,
			auditLog,
			log,
		)
		log.Info("starting MCP server", "transport", "https", "addr", cfg.Server.ListenAddr)
		return adapter.Serve(ctx)

	default:
		return fmt.Errorf("unknown server.mode %q; use 'stdio' or 'https'", cfg.Server.Mode)
	}
}
