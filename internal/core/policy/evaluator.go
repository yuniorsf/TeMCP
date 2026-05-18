// Package policy contains domain types and helpers for policy enforcement.
// OPA evaluation itself lives in adapters/policy; this package holds the
// domain contract and result interpretation logic.
package policy

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/yuniorsf/temcp/internal/ports/for-driven"
)

// ErrPolicyViolation is returned when a plan is denied by policy rules.
type ErrPolicyViolation struct {
	Violations []string
}

func (e *ErrPolicyViolation) Error() string {
	return fmt.Sprintf("policy: plan denied — %d violation(s): %v",
		len(e.Violations), e.Violations)
}

// AssertPlanAllowed calls evaluator.EvaluatePlan and converts a denial into
// ErrPolicyViolation so callers can distinguish policy blocks from eval errors.
func AssertPlanAllowed(ctx context.Context, evaluator driven.PolicyEvaluator, planJSON json.RawMessage) error {
	decision, err := evaluator.EvaluatePlan(ctx, planJSON)
	if err != nil {
		return fmt.Errorf("policy: evaluation failed (deny): %w", err)
	}
	if !decision.Allow {
		return &ErrPolicyViolation{Violations: decision.Violations}
	}
	return nil
}
