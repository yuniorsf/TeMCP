package driven

import (
	"context"
	"encoding/json"
)

// PolicyDecision is the result of evaluating a Terraform plan against OPA rules.
type PolicyDecision struct {
	Allow      bool
	Violations []string // human-readable messages; empty when Allow == true
}

// PolicyEvaluator is the secondary port for evaluating Terraform plans against
// configurable Rego policies. Fail-closed: an evaluation error means denial.
type PolicyEvaluator interface {
	EvaluatePlan(ctx context.Context, planJSON json.RawMessage) (*PolicyDecision, error)
}
