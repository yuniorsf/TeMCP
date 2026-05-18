package tools

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/yuniorsf/temcp/internal/ports/for-driven"
	"github.com/yuniorsf/temcp/internal/ports/for-driving"
)

// Dispatcher routes a ToolRequest to the appropriate use-case.
// It implements the driving.ToolExecutor primary port.
type Dispatcher struct {
	plan    *PlanTool
	apply   *ApplyTool
	show    *ShowTool
	destroy *DestroyTool
	// pendingPlans is shared with ApplyTool so approved plan IDs are visible.
	pendingPlans map[string]*driven.PlanResult
}

// NewDispatcher wires all tools and returns a Dispatcher ready for use.
func NewDispatcher(
	runner driven.TerraformRunner,
	policy driven.PolicyEvaluator,
	audit driven.AuditLogger,
) *Dispatcher {
	pending := make(map[string]*driven.PlanResult)
	return &Dispatcher{
		plan:         NewPlanTool(runner, policy, audit),
		apply:        NewApplyTool(runner, audit, pending),
		show:         NewShowTool(runner, audit),
		destroy:      NewDestroyTool(runner, audit),
		pendingPlans: pending,
	}
}

// Execute satisfies driving.ToolExecutor.
func (d *Dispatcher) Execute(ctx context.Context, req driving.ToolRequest) (*driving.ToolResult, error) {
	switch req.Name {
	case "terraform_plan":
		r, err := d.dispatchPlan(ctx, req.Params)
		if err != nil {
			return &driving.ToolResult{Content: err.Error(), IsError: true}, nil
		}
		return &driving.ToolResult{Content: r}, nil

	case "terraform_apply":
		err := d.dispatchApply(ctx, req.Params)
		if err != nil {
			return &driving.ToolResult{Content: err.Error(), IsError: true}, nil
		}
		return &driving.ToolResult{Content: "apply completed successfully"}, nil

	case "terraform_show":
		raw, err := d.dispatchShow(ctx, req.Params)
		if err != nil {
			return &driving.ToolResult{Content: err.Error(), IsError: true}, nil
		}
		return &driving.ToolResult{Content: json.RawMessage(raw)}, nil

	case "terraform_destroy":
		err := d.dispatchDestroy(ctx, req.Params)
		if err != nil {
			return &driving.ToolResult{Content: err.Error(), IsError: true}, nil
		}
		return &driving.ToolResult{Content: "destroy completed"}, nil

	default:
		return &driving.ToolResult{
			Content: fmt.Sprintf("unknown tool %q", req.Name),
			IsError: true,
		}, nil
	}
}

func (d *Dispatcher) dispatchPlan(ctx context.Context, p map[string]any) (*PlanResponse, error) {
	ws, _ := p["workspace"].(string)
	varFiles, _ := p["var_files"].([]string)
	return d.plan.Execute(ctx, PlanRequest{Workspace: ws, VarFiles: varFiles})
}

func (d *Dispatcher) dispatchApply(ctx context.Context, p map[string]any) error {
	ws, _ := p["workspace"].(string)
	id, _ := p["plan_id"].(string)
	return d.apply.Execute(ctx, ApplyRequest{Workspace: ws, PlanID: id})
}

func (d *Dispatcher) dispatchShow(ctx context.Context, p map[string]any) (json.RawMessage, error) {
	ws, _ := p["workspace"].(string)
	return d.show.Execute(ctx, ShowRequest{Workspace: ws})
}

func (d *Dispatcher) dispatchDestroy(ctx context.Context, p map[string]any) error {
	ws, _ := p["workspace"].(string)
	confirm, _ := p["confirm_phrase"].(string)
	return d.destroy.Execute(ctx, DestroyRequest{Workspace: ws, ConfirmPhrase: confirm})
}
