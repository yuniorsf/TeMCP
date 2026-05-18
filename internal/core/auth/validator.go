// Package auth contains the domain logic for authorisation (RBAC scope checks).
// It is transport-agnostic and has no dependency on any auth library.
package auth

import (
	"fmt"
	"slices"

	"github.com/yuniorsf/temcp/internal/core/session"
)

// Required scope constants — kept here so core tools import from one place.
const (
	ScopeRead    = "temcp:read"
	ScopePlan    = "temcp:plan"
	ScopeApply   = "temcp:apply"
	ScopeDestroy = "temcp:destroy"
)

// toolRequiredScope maps every registered tool to its minimum required scope.
// Any tool not listed defaults to deny.
var toolRequiredScope = map[string]string{
	"terraform_show":     ScopeRead,
	"terraform_validate": ScopeRead,
	"terraform_plan":     ScopePlan,
	"terraform_apply":    ScopeApply,
	"terraform_destroy":  ScopeDestroy,
}

// scopeHierarchy orders scopes from least to most privileged.
// Holding a higher scope implies all lower ones.
var scopeHierarchy = []string{ScopeRead, ScopePlan, ScopeApply, ScopeDestroy}

// CheckToolAccess verifies that sess holds a scope sufficient for toolName.
// Returns nil on success; a descriptive error that is safe to return to callers.
func CheckToolAccess(sess *session.Session, toolName string) error {
	required, ok := toolRequiredScope[toolName]
	if !ok {
		return fmt.Errorf("auth: tool %q is not registered; access denied", toolName)
	}

	for _, granted := range sess.Scopes {
		if scopeLevel(granted) >= scopeLevel(required) {
			return nil
		}
	}
	return fmt.Errorf("auth: tool %q requires scope %q; token grants %v",
		toolName, required, sess.Scopes)
}

// HasScope reports whether sess holds at least the given scope.
func HasScope(sess *session.Session, scope string) bool {
	return slices.ContainsFunc(sess.Scopes, func(s string) bool {
		return scopeLevel(s) >= scopeLevel(scope)
	})
}

func scopeLevel(scope string) int {
	for i, s := range scopeHierarchy {
		if s == scope {
			return i + 1
		}
	}
	return 0
}
