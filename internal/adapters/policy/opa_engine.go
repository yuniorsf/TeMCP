// Package policy is the adapter that implements driven.PolicyEvaluator using
// the embedded Open Policy Agent (OPA) engine with Rego policies loaded from
// a local bundle directory. Fail-closed: any eval error → denial.
package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/yuniorsf/temcp/internal/ports/for-driven"
)

// OPAEngine implements driven.PolicyEvaluator.
type OPAEngine struct {
	bundlePath string
	log        *slog.Logger
}

// New creates an OPAEngine that loads .rego files from bundlePath.
func New(bundlePath string, log *slog.Logger) *OPAEngine {
	return &OPAEngine{bundlePath: bundlePath, log: log}
}

// EvaluatePlan implements driven.PolicyEvaluator.
func (e *OPAEngine) EvaluatePlan(ctx context.Context, planJSON json.RawMessage) (*driven.PolicyDecision, error) {
	var input any
	if err := json.Unmarshal(planJSON, &input); err != nil {
		return nil, fmt.Errorf("opa engine: unmarshal plan: %w", err)
	}

	r := rego.New(
		rego.Query(`{"allow": data.terraform.authz.allow, "violations": data.terraform.authz.violations}`),
		rego.LoadBundle(e.bundlePath),
		rego.Input(input),
	)

	rs, err := r.Eval(ctx)
	if err != nil {
		return nil, fmt.Errorf("opa engine: eval: %w", err)
	}
	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return nil, fmt.Errorf("opa engine: empty result (missing terraform.authz rules in bundle?)")
	}

	raw, err := json.Marshal(rs[0].Expressions[0].Value)
	if err != nil {
		return nil, fmt.Errorf("opa engine: marshal result: %w", err)
	}

	var result struct {
		Allow      bool     `json:"allow"`
		Violations []string `json:"violations"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, fmt.Errorf("opa engine: unmarshal decision: %w", err)
	}

	e.log.Info("policy decision", "allow", result.Allow, "violations", result.Violations)

	return &driven.PolicyDecision{
		Allow:      result.Allow,
		Violations: result.Violations,
	}, nil
}
