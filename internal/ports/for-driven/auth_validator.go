package driven

import "context"

// TokenClaims is the validated, deserialized payload of an access token.
// Only fields that the core layer uses are exposed here; the adapter is free
// to parse additional fields internally.
type TokenClaims struct {
	Subject  string   // user or service identity (non-empty, validated)
	ClientID string
	Scopes   []string // space-separated RFC 6749 scopes, split into a slice
}

// AuthValidator is the secondary port for per-request token validation.
// It is called on every request — there is no session cache.
type AuthValidator interface {
	// ValidateToken verifies the token's signature, expiry, audience, and
	// issuer. Returns TokenClaims on success; a non-nil error otherwise.
	ValidateToken(ctx context.Context, token string) (*TokenClaims, error)
}
