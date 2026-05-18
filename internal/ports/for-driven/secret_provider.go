package driven

import "context"

// SecretProvider is the secondary port for retrieving ephemeral secrets at
// runtime. The value is never written to disk, state, or logs.
// Typical implementations: HashiCorp Vault dynamic secrets, env-var lookup.
type SecretProvider interface {
	// GetEphemeralSecret returns the secret value for the given id.
	// The returned string is only valid for the lifetime of the request context.
	GetEphemeralSecret(ctx context.Context, id string) (string, error)
}
