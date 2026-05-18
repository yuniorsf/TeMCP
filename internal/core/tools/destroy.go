package tools

import (
	"context"
	"fmt"

	coreauth "github.com/yuniorsf/temcp/internal/core/auth"
	coreaudit "github.com/yuniorsf/temcp/internal/core/audit"
	"github.com/yuniorsf/temcp/internal/core/session"
	"github.com/yuniorsf/temcp/internal/ports/for-driven"
)

// DestroyTool destroys all resources in a workspace.
// Requires the caller to supply the explicit confirmation phrase —
// a second factor that prevents accidental or injected destroys.
type DestroyTool struct {
	runner driven.TerraformRunner
	audit  driven.AuditLogger
}

func NewDestroyTool(r driven.TerraformRunner, a driven.AuditLogger) *DestroyTool {
	return &DestroyTool{runner: r, audit: a}
}

// DestroyRequest must include the workspace-specific confirmation phrase.
type DestroyRequest struct {
	Workspace     string
	ConfirmPhrase string // "CONFIRM_DESTROY_<workspace>"
	VarFiles      []string
	Vars          map[string]string
}

// Execute destroys only when the confirmation phrase matches.
func (t *DestroyTool) Execute(ctx context.Context, req DestroyRequest) error {
	sess, err := session.FromCtx(ctx)
	if err != nil {
		return err
	}
	if err := coreauth.CheckToolAccess(sess, "terraform_destroy"); err != nil {
		coreaudit.Emit(ctx, t.audit, "terraform_destroy", req.Workspace, "denied", nil)
		return err
	}

	if err := t.runner.Destroy(ctx, driven.DestroyOptions{
		Workspace:     req.Workspace,
		ConfirmPhrase: req.ConfirmPhrase,
		VarFiles:      req.VarFiles,
		Vars:          req.Vars,
	}); err != nil {
		coreaudit.Emit(ctx, t.audit, "terraform_destroy", req.Workspace, "failure",
			map[string]any{"error": err.Error()})
		return fmt.Errorf("terraform_destroy: %w", err)
	}

	coreaudit.Emit(ctx, t.audit, "terraform_destroy", req.Workspace, "success", nil)
	return nil
}
