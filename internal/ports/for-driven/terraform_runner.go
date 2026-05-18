// Package driven defines secondary port interfaces — the contracts that the
// core layer requires from external systems (Terraform, auth, policy, etc.).
// Concrete adapters in internal/adapters/ implement these interfaces.
package driven

import (
	"context"
	"encoding/json"
)

// PlanOptions are the validated parameters for a terraform plan operation.
type PlanOptions struct {
	Workspace string
	VarFiles  []string
	Vars      map[string]string
	Targets   []string
	PlanFile  string // destination path; adapter creates a temp file if empty
}

// PlanResult is the structured output of a successful plan.
type PlanResult struct {
	PlanID     string          // opaque handle used to reference this plan in Apply
	PlanFile   string          // path to the binary plan file on the server
	PlanJSON   json.RawMessage // output of `terraform show -json <planfile>`
	HasChanges bool
}

// ApplyOptions reference a pre-computed plan to prevent blind applies.
type ApplyOptions struct {
	Workspace string
	PlanFile  string // required; empty → error (no blind applies)
}

// ShowOptions specifies which workspace state to read.
type ShowOptions struct {
	Workspace string
}

// DestroyOptions require an explicit confirmation phrase (two-step safety).
type DestroyOptions struct {
	Workspace     string
	ConfirmPhrase string // must equal "CONFIRM_DESTROY_<Workspace>"
	VarFiles      []string
	Vars          map[string]string
}

// TerraformRunner is the secondary port for all Terraform CLI operations.
// Implementations must be safe for concurrent use.
type TerraformRunner interface {
	Plan(ctx context.Context, opts PlanOptions) (*PlanResult, error)
	Apply(ctx context.Context, opts ApplyOptions) error
	ShowState(ctx context.Context, opts ShowOptions) (json.RawMessage, error)
	Destroy(ctx context.Context, opts DestroyOptions) error
}
