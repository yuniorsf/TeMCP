// Package ephemeral provides helpers for injecting secrets into Terraform
// at runtime without writing them to disk, state files, or logs.
// Full Vault integration is in Phase 2; this package defines the contract.
package ephemeral

import (
	"context"
	"fmt"
	"os"
	"strings"
)

// EnvProvider implements driven.SecretProvider by reading environment variables.
// Variable names are resolved as TEMCP_SECRET_<UPPER(id)>.
// Use this for local development; use VaultProvider in production.
type EnvProvider struct{}

// GetEphemeralSecret looks up the secret from a TEMCP_SECRET_* env var.
func (e *EnvProvider) GetEphemeralSecret(_ context.Context, id string) (string, error) {
	key := "TEMCP_SECRET_" + strings.ToUpper(strings.ReplaceAll(id, "-", "_"))
	val := os.Getenv(key)
	if val == "" {
		return "", fmt.Errorf("ephemeral: secret %q not found in environment (set %s)", id, key)
	}
	return val, nil
}

// TODO(security-first): implement VaultProvider using the Vault API client.
// It should request a short-TTL dynamic secret, hold it only in memory for
// the duration of the request, and revoke it on context cancellation.
