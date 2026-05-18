// Package tools contains the use-case layer: one file per Terraform operation.
// Each tool depends only on port interfaces (Dependency Inversion Principle)
// and the session/auth/audit domain helpers — never on concrete adapters.
package tools

import (
	"context"
	"encoding/json"
	"fmt"

	coreauth "github.com/yuniorsf/temcp/internal/core/auth"
	coreaudit "github.com/yuniorsf/temcp/internal/core/audit"
	corepolicy "github.com/yuniorsf/temcp/internal/core/policy"
	"github.com/yuniorsf/temcp/internal/core/session"
	"github.com/yuniorsf/temcp/internal/ports/for-driven"
)

// PlanTool executes terraform plan, evaluates policy, and returns the result.
// Satisfies SRP: its only job is orchestrating a plan request.
type PlanTool struct {
	runner driven.TerraformRunner
	policy driven.PolicyEvaluator
	audit  driven.AuditLogger
}

// NewPlanTool constructs PlanTool with its required dependencies injected.
func NewPlanTool(r driven.TerraformRunner, p driven.PolicyEvaluator, a driven.AuditLogger) *PlanTool {
	return &PlanTool{runner: r, policy: p, audit: a}
}

// PlanRequest holds validated inputs; built by the transport adapter.
type PlanRequest struct {
	Workspace string
	VarFiles  []string
	Vars      map[string]string
	Targets   []string
}

// PlanResponse is returned to the transport adapter on success.
type PlanResponse struct {
	PlanID     string          `json:"plan_id"`
	HasChanges bool            `json:"has_changes"`
	PolicyPass bool            `json:"policy_pass"`
	PlanJSON   json.RawMessage `json:"plan_json,omitempty"`
}

// Execute runs the plan use-case: auth → plan → policy → audit.
func (t *PlanTool) Execute(ctx context.Context, req PlanRequest) (*PlanResponse, error) {
	sess, err := session.FromCtx(ctx)
	if err != nil {
		return nil, err
	}
	if err := coreauth.CheckToolAccess(sess, "terraform_plan"); err != nil {
		coreaudit.Emit(ctx, t.audit, "terraform_plan", req.Workspace, "denied", nil)
		return nil, err
	}

	result, err := t.runner.Plan(ctx, driven.PlanOptions{
		Workspace: req.Workspace,
		VarFiles:  req.VarFiles,
		Vars:      req.Vars,
		Targets:   req.Targets,
	})
	if err != nil {
		coreaudit.Emit(ctx, t.audit, "terraform_plan", req.Workspace, "failure",
			map[string]any{"error": err.Error()})
		return nil, fmt.Errorf("terraform_plan: %w", err)
	}

	if err := corepolicy.AssertPlanAllowed(ctx, t.policy, result.PlanJSON); err != nil {
		coreaudit.Emit(ctx, t.audit, "terraform_plan", req.Workspace, "denied",
			map[string]any{"policy_error": err.Error()})
		return nil, err
	}

	coreaudit.Emit(ctx, t.audit, "terraform_plan", req.Workspace, "success", nil)

	return &PlanResponse{
		PlanID:     result.PlanID,
		HasChanges: result.HasChanges,
		PolicyPass: true,
		PlanJSON:   result.PlanJSON,
	}, nil
}
