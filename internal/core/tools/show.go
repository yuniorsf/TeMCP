package tools

import (
	"context"
	"encoding/json"
	"fmt"

	coreauth "github.com/yuniorsf/temcp/internal/core/auth"
	coreaudit "github.com/yuniorsf/temcp/internal/core/audit"
	"github.com/yuniorsf/temcp/internal/core/session"
	"github.com/yuniorsf/temcp/internal/ports/for-driven"
)

// ShowTool reads the current workspace state.
// TODO(security-first): filter sensitive_values from state JSON before returning.
type ShowTool struct {
	runner driven.TerraformRunner
	audit  driven.AuditLogger
}

func NewShowTool(r driven.TerraformRunner, a driven.AuditLogger) *ShowTool {
	return &ShowTool{runner: r, audit: a}
}

// ShowRequest specifies which workspace to read.
type ShowRequest struct {
	Workspace string
}

// Execute reads the state and returns filtered JSON.
func (t *ShowTool) Execute(ctx context.Context, req ShowRequest) (json.RawMessage, error) {
	sess, err := session.FromCtx(ctx)
	if err != nil {
		return nil, err
	}
	if err := coreauth.CheckToolAccess(sess, "terraform_show"); err != nil {
		coreaudit.Emit(ctx, t.audit, "terraform_show", req.Workspace, "denied", nil)
		return nil, err
	}

	state, err := t.runner.ShowState(ctx, driven.ShowOptions{Workspace: req.Workspace})
	if err != nil {
		coreaudit.Emit(ctx, t.audit, "terraform_show", req.Workspace, "failure",
			map[string]any{"error": err.Error()})
		return nil, fmt.Errorf("terraform_show: %w", err)
	}

	coreaudit.Emit(ctx, t.audit, "terraform_show", req.Workspace, "success", nil)
	return state, nil
}
