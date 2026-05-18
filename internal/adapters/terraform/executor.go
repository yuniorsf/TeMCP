// Package terraform is the adapter that implements the driven.TerraformRunner
// port using the official hashicorp/terraform-exec library.
// All arguments are passed as typed options — no string concatenation.
package terraform

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
	tfexeclib "github.com/hashicorp/terraform-exec/tfexec"
	"github.com/yuniorsf/temcp/internal/pkg/safecommand"
	"github.com/yuniorsf/temcp/internal/ports/for-driven"
)

// Executor implements driven.TerraformRunner.
type Executor struct {
	tf                 *tfexeclib.Terraform
	workspaceAllowlist []string
	varFileAllowlist   []string
	log                *slog.Logger
}

// New creates an Executor. workDir is the Terraform working directory.
func New(binaryPath, workDir string, workspaceAllowlist, varFileAllowlist []string, log *slog.Logger) (*Executor, error) {
	if _, err := os.Stat(workDir); err != nil {
		return nil, fmt.Errorf("terraform executor: workdir %q: %w", workDir, err)
	}
	tf, err := tfexeclib.NewTerraform(workDir, binaryPath)
	if err != nil {
		return nil, fmt.Errorf("terraform executor: init: %w", err)
	}
	return &Executor{
		tf:                 tf,
		workspaceAllowlist: workspaceAllowlist,
		varFileAllowlist:   varFileAllowlist,
		log:                log,
	}, nil
}

// Plan implements driven.TerraformRunner.
func (e *Executor) Plan(ctx context.Context, opts driven.PlanOptions) (*driven.PlanResult, error) {
	if err := safecommand.ValidateWorkspace(opts.Workspace, e.workspaceAllowlist); err != nil {
		return nil, err
	}
	for _, vf := range opts.VarFiles {
		if err := safecommand.ValidateVarFile(vf, e.varFileAllowlist); err != nil {
			return nil, err
		}
	}
	for k, v := range opts.Vars {
		if err := safecommand.ValidateVarKV(k, v); err != nil {
			return nil, err
		}
	}

	if err := e.selectWorkspace(ctx, opts.Workspace); err != nil {
		return nil, err
	}

	planFile := opts.PlanFile
	if planFile == "" {
		tmp, err := os.CreateTemp("", "temcp-plan-*.tfplan")
		if err != nil {
			return nil, fmt.Errorf("terraform executor: create plan file: %w", err)
		}
		tmp.Close()
		planFile = tmp.Name()
	}

	planOpts := []tfexeclib.PlanOption{tfexeclib.Out(planFile)}
	for _, vf := range opts.VarFiles {
		planOpts = append(planOpts, tfexeclib.VarFile(vf))
	}
	for k, v := range opts.Vars {
		planOpts = append(planOpts, tfexeclib.Var(k+"="+v))
	}
	for _, t := range opts.Targets {
		planOpts = append(planOpts, tfexeclib.Target(t))
	}

	hasChanges, err := e.tf.Plan(ctx, planOpts...)
	if err != nil {
		return nil, fmt.Errorf("terraform executor: plan: %w", err)
	}

	planJSON, err := e.tf.ShowPlanFileRaw(ctx, planFile)
	if err != nil {
		return nil, fmt.Errorf("terraform executor: show plan json: %w", err)
	}

	return &driven.PlanResult{
		PlanID:     uuid.New().String(),
		PlanFile:   planFile,
		PlanJSON:   json.RawMessage(planJSON),
		HasChanges: hasChanges,
	}, nil
}

// Apply implements driven.TerraformRunner.
func (e *Executor) Apply(ctx context.Context, opts driven.ApplyOptions) error {
	if opts.PlanFile == "" {
		return fmt.Errorf("terraform executor: apply requires a plan file (no blind applies)")
	}
	if _, err := os.Stat(opts.PlanFile); err != nil {
		return fmt.Errorf("terraform executor: plan file not found: %w", err)
	}
	if err := safecommand.ValidateWorkspace(opts.Workspace, e.workspaceAllowlist); err != nil {
		return err
	}
	if err := e.selectWorkspace(ctx, opts.Workspace); err != nil {
		return err
	}
	return e.tf.Apply(ctx, tfexeclib.DirOrPlan(opts.PlanFile))
}

// ShowState implements driven.TerraformRunner.
// Sensitive values are redacted before returning.
func (e *Executor) ShowState(ctx context.Context, opts driven.ShowOptions) (json.RawMessage, error) {
	if err := safecommand.ValidateWorkspace(opts.Workspace, e.workspaceAllowlist); err != nil {
		return nil, err
	}
	if err := e.selectWorkspace(ctx, opts.Workspace); err != nil {
		return nil, err
	}
	state, err := e.tf.Show(ctx)
	if err != nil {
		return nil, fmt.Errorf("terraform executor: show: %w", err)
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return nil, fmt.Errorf("terraform executor: marshal state: %w", err)
	}
	return sanitiseState(raw), nil
}

// Destroy implements driven.TerraformRunner.
func (e *Executor) Destroy(ctx context.Context, opts driven.DestroyOptions) error {
	expected := "CONFIRM_DESTROY_" + opts.Workspace
	if opts.ConfirmPhrase != expected {
		return fmt.Errorf("terraform executor: destroy confirmation phrase invalid; expected %q", expected)
	}
	if err := safecommand.ValidateWorkspace(opts.Workspace, e.workspaceAllowlist); err != nil {
		return err
	}
	if err := e.selectWorkspace(ctx, opts.Workspace); err != nil {
		return err
	}
	var destroyOpts []tfexeclib.DestroyOption
	for _, vf := range opts.VarFiles {
		destroyOpts = append(destroyOpts, tfexeclib.VarFile(vf))
	}
	for k, v := range opts.Vars {
		destroyOpts = append(destroyOpts, tfexeclib.Var(k+"="+v))
	}
	return e.tf.Destroy(ctx, destroyOpts...)
}

func (e *Executor) selectWorkspace(ctx context.Context, ws string) error {
	if ws == "" || ws == "default" {
		return nil
	}
	if err := e.tf.WorkspaceSelect(ctx, ws); err != nil {
		return fmt.Errorf("terraform executor: select workspace %q: %w", ws, err)
	}
	return nil
}

// sanitiseState removes lines that appear to contain secrets before returning
// state to the caller.
// TODO(security-first): use Terraform's sensitive_values markers instead.
func sanitiseState(b []byte) []byte {
	var out bytes.Buffer
	for _, line := range bytes.Split(b, []byte("\n")) {
		lower := strings.ToLower(string(line))
		if strings.ContainsAny(lower, "") ||
			strings.Contains(lower, "password") ||
			strings.Contains(lower, "secret") ||
			strings.Contains(lower, "private_key") {
			// Replace the value part with a redaction marker.
			out.WriteString(redactJSONValue(string(line)))
		} else {
			out.Write(line)
		}
		out.WriteByte('\n')
	}
	return bytes.TrimRight(out.Bytes(), "\n")
}

func redactJSONValue(line string) string {
	// Naive redaction: if we see a sensitive key, blank the value field.
	// A proper implementation walks the JSON AST.
	idx := strings.Index(line, ":")
	if idx == -1 {
		return "[REDACTED]"
	}
	return line[:idx+1] + " \"[REDACTED]\""
}

// WorkDir returns the terraform working directory for external inspection.
func (e *Executor) WorkDir() string {
	return filepath.Dir(e.tf.WorkingDir())
}
