package tools

import (
	"context"
	"fmt"

	coreauth "github.com/yuniorsf/temcp/internal/core/auth"
	coreaudit "github.com/yuniorsf/temcp/internal/core/audit"
	"github.com/yuniorsf/temcp/internal/core/session"
	"github.com/yuniorsf/temcp/internal/ports/for-driven"
)

// ApplyTool applies a previously computed and policy-checked plan.
// It enforces a strict two-step contract: no PlanID → no apply.
type ApplyTool struct {
	runner driven.TerraformRunner
	audit  driven.AuditLogger
	// pendingPlans is a process-scoped store of approved plans.
	// TODO(security-first): replace with a short-TTL distributed cache
	// when running multiple instances behind a load balancer.
	pendingPlans map[string]*driven.PlanResult
}

// NewApplyTool constructs ApplyTool. pendingPlans must be the same map shared
// with PlanTool so the plan-ID reference resolves.
func NewApplyTool(r driven.TerraformRunner, a driven.AuditLogger, pending map[string]*driven.PlanResult) *ApplyTool {
	return &ApplyTool{runner: r, audit: a, pendingPlans: pending}
}

// ApplyRequest references the plan produced by a prior Execute on PlanTool.
type ApplyRequest struct {
	Workspace string
	PlanID    string
}

// Execute applies the plan identified by PlanID.
func (t *ApplyTool) Execute(ctx context.Context, req ApplyRequest) error {
	sess, err := session.FromCtx(ctx)
	if err != nil {
		return err
	}
	if err := coreauth.CheckToolAccess(sess, "terraform_apply"); err != nil {
		coreaudit.Emit(ctx, t.audit, "terraform_apply", req.Workspace, "denied", nil)
		return err
	}

	plan, ok := t.pendingPlans[req.PlanID]
	if !ok {
		return fmt.Errorf("terraform_apply: plan_id %q not found; run terraform_plan first", req.PlanID)
	}

	if err := t.runner.Apply(ctx, driven.ApplyOptions{
		Workspace: req.Workspace,
		PlanFile:  plan.PlanFile,
	}); err != nil {
		coreaudit.Emit(ctx, t.audit, "terraform_apply", req.Workspace, "failure",
			map[string]any{"error": err.Error()})
		return fmt.Errorf("terraform_apply: %w", err)
	}

	delete(t.pendingPlans, req.PlanID)
	coreaudit.Emit(ctx, t.audit, "terraform_apply", req.Workspace, "success", nil)
	return nil
}
