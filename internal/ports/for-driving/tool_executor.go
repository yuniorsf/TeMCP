// Package driving defines primary port interfaces — the contracts through which
// external drivers (MCP transports, CLI, tests) invoke the application core.
package driving

import "context"

// ToolRequest is the normalised input for any tool invocation, regardless of
// transport. The MCP adapter translates its wire format into this struct.
type ToolRequest struct {
	// Name is the registered tool name (e.g. "terraform_plan").
	Name string
	// Params holds the validated, typed arguments keyed by parameter name.
	Params map[string]any
	// TraceID is forwarded from the transport layer for correlation.
	TraceID string
}

// ToolResult is the normalised output returned to the transport adapter.
type ToolResult struct {
	// Content is the serialisable payload returned to the caller.
	Content any
	// IsError signals that Content describes a failure, not a successful result.
	IsError bool
}

// ToolExecutor is the primary port that the transport adapters use to invoke
// core business logic. A single implementation dispatches to individual tools.
type ToolExecutor interface {
	Execute(ctx context.Context, req ToolRequest) (*ToolResult, error)
}
