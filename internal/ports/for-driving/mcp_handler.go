package driving

import "context"

// MCPRequest is the transport-agnostic representation of an incoming MCP message.
type MCPRequest struct {
	Method  string
	Payload []byte
	TraceID string
	// RawToken carries the bearer token for per-request validation.
	RawToken string
}

// MCPResponse is the transport-agnostic response.
type MCPResponse struct {
	Payload []byte
	IsError bool
}

// MCPHandler is the primary port for the MCP protocol layer.
// Concrete adapters (stdio, HTTPS) translate their wire format into
// MCPRequest and delegate to this handler.
type MCPHandler interface {
	HandleRequest(ctx context.Context, req MCPRequest) (*MCPResponse, error)
}
