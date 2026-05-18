// Package mcp contains the MCP transport adapters (stdio and HTTPS).
// Each adapter translates the wire format into driving.ToolRequest and
// delegates to the core via the driving.ToolExecutor port.
package mcp

import (
	"context"
	"fmt"
	"log/slog"

	mcpgo "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/yuniorsf/temcp/internal/adapters/mcp/middleware"
	"github.com/yuniorsf/temcp/internal/core/session"
	"github.com/yuniorsf/temcp/internal/ports/for-driven"
	"github.com/yuniorsf/temcp/internal/ports/for-driving"
)

// StdioAdapter runs the MCP server over stdin/stdout.
type StdioAdapter struct {
	mcpSrv   *server.MCPServer
	executor driving.ToolExecutor
	auth     driven.AuthValidator
	audit    driven.AuditLogger
	log      *slog.Logger
	// insecureLocal disables auth; only permitted with --insecure-local flag.
	insecureLocal bool
}

// NewStdioAdapter constructs and registers all tools on the MCP server.
func NewStdioAdapter(
	executor driving.ToolExecutor,
	auth driven.AuthValidator,
	audit driven.AuditLogger,
	log *slog.Logger,
	insecureLocal bool,
) *StdioAdapter {
	a := &StdioAdapter{
		executor:      executor,
		auth:          auth,
		audit:         audit,
		log:           log,
		insecureLocal: insecureLocal,
	}
	a.mcpSrv = server.NewMCPServer(
		"TeMCP – Security-First Terraform MCP Server",
		"0.1.0",
	)
	a.registerTools()
	return a
}

// Serve starts the stdio transport; blocks until ctx is cancelled.
func (a *StdioAdapter) Serve(ctx context.Context) error {
	return server.ServeStdio(a.mcpSrv)
}

func (a *StdioAdapter) registerTools() {
	tools := []struct {
		name string
		tool mcpgo.Tool
	}{
		{
			"terraform_plan",
			mcpgo.NewTool("terraform_plan",
				mcpgo.WithDescription("Run terraform plan. Policy is evaluated; the plan_id is returned for a subsequent apply."),
				mcpgo.WithString("workspace", mcpgo.Required(), mcpgo.Description("Target workspace")),
				mcpgo.WithArray("var_files", mcpgo.Description("Variable file paths (server allowlist applies)")),
			),
		},
		{
			"terraform_apply",
			mcpgo.NewTool("terraform_apply",
				mcpgo.WithDescription("Apply a pre-computed plan. Requires plan_id from terraform_plan."),
				mcpgo.WithString("workspace", mcpgo.Required(), mcpgo.Description("Target workspace")),
				mcpgo.WithString("plan_id", mcpgo.Required(), mcpgo.Description("ID returned by terraform_plan")),
			),
		},
		{
			"terraform_show",
			mcpgo.NewTool("terraform_show",
				mcpgo.WithDescription("Show current workspace state (sensitive values redacted)."),
				mcpgo.WithString("workspace", mcpgo.Required(), mcpgo.Description("Target workspace")),
			),
		},
		{
			"terraform_destroy",
			mcpgo.NewTool("terraform_destroy",
				mcpgo.WithDescription(`Destroy all resources. confirm_phrase must be "CONFIRM_DESTROY_<workspace>".`),
				mcpgo.WithString("workspace", mcpgo.Required(), mcpgo.Description("Target workspace")),
				mcpgo.WithString("confirm_phrase", mcpgo.Required(), mcpgo.Description("Explicit confirmation phrase")),
			),
		},
	}

	for _, t := range tools {
		name := t.name
		a.mcpSrv.AddTool(t.tool, a.wrap(name))
	}
}

// wrap injects auth + session + delegation for each tool handler.
func (a *StdioAdapter) wrap(toolName string) server.ToolHandlerFunc {
	return func(ctx context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
		traceID := middleware.TraceIDFromCtx(ctx)

		if !a.insecureLocal {
			rawToken, _ := ctx.Value(middleware.TokenCtxKey{}).(string)
			claims, err := a.auth.ValidateToken(ctx, rawToken)
			if err != nil {
				a.log.Warn("auth rejected", "tool", toolName, "trace_id", traceID, "err", err)
				return mcpgo.NewToolResultError("Unauthorized: " + err.Error()), nil
			}
			ctx = session.WithSession(ctx, session.FromClaims(claims, traceID))
		} else {
			// Insecure local: inject a synthetic admin session.
			ctx = session.WithSession(ctx, &session.Session{
				UserID:  "local-dev",
				Scopes:  []string{"temcp:destroy"}, // all scopes
				TraceID: traceID,
			})
		}

		params := req.GetArguments()
		result, err := a.executor.Execute(ctx, driving.ToolRequest{
			Name:    toolName,
			Params:  params,
			TraceID: traceID,
		})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", toolName, err)
		}
		if result.IsError {
			return mcpgo.NewToolResultError(fmt.Sprintf("%v", result.Content)), nil
		}

		content := fmt.Sprintf("%v", result.Content)
		return mcpgo.NewToolResultText(content), nil
	}
}
