// Package safecommand provides parameterised input validation for all values
// passed to the Terraform CLI. Every value is checked against an allowlist or
// regex before use — no string concatenation ever reaches exec.Cmd.
package safecommand

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// workspaceRE restricts workspace names to URL-safe identifiers.
var workspaceRE = regexp.MustCompile(`^[a-zA-Z0-9_\-]{1,64}$`)

// varKeyRE restricts variable keys to valid Terraform identifiers.
var varKeyRE = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

// dangerousCharsRE catches shell metacharacters that must never appear in
// variable values passed to the CLI, even via exec arguments.
var dangerousCharsRE = regexp.MustCompile("[$`\\\\!;|&<>]")

// ValidateWorkspace checks ws against the regex and, if allowlist is non-empty,
// against the explicit list of permitted names.
func ValidateWorkspace(ws string, allowlist []string) error {
	if !workspaceRE.MatchString(ws) {
		return fmt.Errorf("safecommand: workspace %q contains invalid characters", ws)
	}
	if len(allowlist) > 0 && !slices.Contains(allowlist, ws) {
		return fmt.Errorf("safecommand: workspace %q is not in the allowlist", ws)
	}
	return nil
}

// ValidateVarFile checks that the given path starts with one of the allowed
// prefixes. If allowlist is empty, any path is accepted (not recommended for prod).
func ValidateVarFile(path string, allowlist []string) error {
	if len(allowlist) == 0 {
		return nil
	}
	for _, prefix := range allowlist {
		if strings.HasPrefix(path, prefix) {
			return nil
		}
	}
	return fmt.Errorf("safecommand: var file %q is not under any allowed prefix", path)
}

// ValidateVarKV validates a single -var key=value pair.
func ValidateVarKV(key, value string) error {
	if !varKeyRE.MatchString(key) {
		return fmt.Errorf("safecommand: var key %q is not a valid identifier", key)
	}
	if dangerousCharsRE.MatchString(value) {
		return fmt.Errorf("safecommand: var value for %q contains disallowed characters", key)
	}
	return nil
}
