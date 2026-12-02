package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"
	"github.com/cloudwego/eino/compose"

	"parrier/internal/events"
)

// isInterruptError reports whether err is an Eino interrupt that must propagate
// to the checkpointed loop instead of being turned into a plain tool result.
// Swallowing it would turn an approval pause inside a worker tool into a fake
// "worker failed" and lose the resume point.
func isInterruptError(err error) bool {
	if err == nil {
		return false
	}
	if _, ok := compose.ExtractInterruptInfo(err); ok {
		return true
	}
	if _, ok := compose.IsInterruptRerunError(err); ok {
		return true
	}
	return false
}

// pursueFindingArgs is pursue_finding's payload.
type pursueFindingArgs struct {
	FindingID   string `json:"finding_id" jsonschema:"description=Finding id to pursue, e.g. vuln-0003"`
	Instruction string `json:"instruction,omitempty" jsonschema:"description=Extra guidance for the worker pursuing this finding"`
}

// NewPursueFindingTool is the lead-only pursue_finding tool. It is delegation
// only — no exploit logic lives here: it resolves the worker that already
// touched the finding (lifecycle.touched, via OwnerOfFinding) and starts a
// follow-up request on that worker in the background, continuing its own
// history. With no owner it spawns a fresh validate worker within the existing
// spawn limits and starts that one. The result arrives via wait_for_workers.
// Approval gating is unaffected: the worker's calls still go through the same
// invocation path. stateDir is unused here: the registry's OnDone writes history.
func NewPursueFindingTool(lc *lifecycle, reg *WorkerRegistry, emit func(*events.Event), _ string) (tool.InvokableTool, error) {
	return utils.InferTool("pursue_finding",
		"Lead-only. Hand a finding's context to the worker that recorded it (or a fresh validate worker if none owns it) and ask that agent to prove or refute its impact, continuing the worker's own transcript. The worker runs in the background; its result arrives via wait_for_workers. Use on a confirmed medium+ finding whose impact is unproven; the worker is expected to call record_impact(proven|not_exploitable) with evidence.",
		func(ctx context.Context, args *pursueFindingArgs) (string, error) {
			return pursueFinding(ctx, lc, reg, emit, *args)
		})
}

func pursueFinding(ctx context.Context, lc *lifecycle, reg *WorkerRegistry, emit func(*events.Event), args pursueFindingArgs) (string, error) {
	id := strings.TrimSpace(args.FindingID)
	if id == "" {
		return "", fmt.Errorf("finding_id is required")
	}
	f := lc.FindByID(id)
	if f == nil {
		return "", fmt.Errorf("unknown finding %q", id)
	}

	// Resolution order: the worker that touched the finding, then the worker a
	// previous pursuit of it was routed to, then a fresh validate worker. The
	// second step is what makes an interrupted pursuit resume on the same
	// worker rather than spawning another one.
	name, ok := lc.OwnerOfFinding(id)
	prior, hadPursuit := lc.pursuitOf(id)
	if !ok && hadPursuit {
		name, ok = prior.worker, true
	}
	if !ok {
		names, err := reg.Spawn(ctx, []AgentSpec{{
			Role: RoleValidate,
			Task: fmt.Sprintf("Pursue finding %s (%s, severity %s): prove or refute its impact.", f.ID, f.Title, f.Severity),
		}}, "lead", 1)
		if err != nil {
			return "", fmt.Errorf("pursue_finding: spawning a validate worker failed: %w", err)
		}
		name = names[0]
	}
	// A pursuit still open here means an earlier call for this finding has not
	// finished: its worker is still running, or Eino is re-running this call
	// with the same args. That is a resume, not a new pursuit, so
	// pursuit_started is not emitted again. The pursuit is opened before Start
	// so a re-run never sees it closed while its worker is in flight.
	resuming := hadPursuit && prior.open
	lc.setPursuit(id, pursuit{worker: name, open: true})

	var b strings.Builder
	fmt.Fprintf(&b, "Pursue finding %s: %s (severity %s).\n", f.ID, f.Title, f.Severity)
	if f.Evidence != "" {
		fmt.Fprintf(&b, "Existing evidence: %s\n", f.Evidence)
	}
	if len(f.EscalationPath) > 0 {
		fmt.Fprintf(&b, "Escalation path hypothesis: %s\n", strings.Join(f.EscalationPath, " -> "))
	}
	fmt.Fprintf(&b, "Goal: elevate or refute this finding's impact — do not stop at restating the original evidence. "+
		"Record your result with record_impact(finding_id=%q, status=proven|not_exploitable, evidence=...). "+
		"If impact is proven, also update severity/evidence with record_finding as needed.\n", f.ID)
	if instr := strings.TrimSpace(args.Instruction); instr != "" {
		fmt.Fprintf(&b, "Operator instruction: %s\n", instr)
	}

	argsJSON, err := json.Marshal(map[string]string{"request": b.String()})
	if err != nil {
		lc.setPursuit(id, pursuit{worker: name})
		return "", fmt.Errorf("pursue_finding: encoding the worker request failed: %w", err)
	}

	beforeImpact := f.ImpactStatus
	// post runs on the worker goroutine when the run ends. It holds only the
	// pursue-specific finishing work: close the pursuit, report the impact
	// outcome, and return the lead-facing text. The generic status, history and
	// agent_finished work is OnDone's and runs before this.
	post := func(text string, _ error) string {
		lc.setPursuit(id, pursuit{worker: name})
		impact := "none recorded"
		if after := lc.FindByID(id); after != nil {
			if after.ImpactStatus != "" {
				impact = after.ImpactStatus
			}
			// record_impact (called by the worker) already emits
			// finding_status_changed; only the pursue-specific impact_proven
			// signal is added here.
			if after.ImpactStatus != beforeImpact && after.ImpactStatus == "proven" {
				emit(events.NewImpactProven(id, name))
			}
		}
		return fmt.Sprintf("pursuit of %s on worker %s finished (impact: %s):\n%s", id, name, impact, text)
	}

	handled, startErr := reg.Start(name, string(argsJSON), post)
	switch {
	case !handled:
		lc.setPursuit(id, pursuit{worker: name})
		return "", fmt.Errorf("pursue_finding: worker %q is not registered", name)
	case errors.Is(startErr, ErrWorkerBusy):
		// A resumed pursuit keeps its open mark: the run that owns it is still
		// in flight and closes it in post.
		if !resuming {
			lc.setPursuit(id, pursuit{worker: name})
		}
		return fmt.Sprintf("worker %s is busy with another run; call wait_for_workers, then call pursue_finding for %s again if it is still needed.", name, id), nil
	case startErr != nil:
		lc.setPursuit(id, pursuit{worker: name})
		return "", fmt.Errorf("pursue_finding: starting worker %s failed: %w", name, startErr)
	}
	// Emitted only once Start has accepted the run, so a busy worker never
	// produces a pursuit_started for a pursuit that did not start.
	if !resuming {
		emit(events.NewPursuitStarted(id, name))
	}
	return fmt.Sprintf("pursuit of %s started on worker %s in the background; its result arrives via wait_for_workers.", id, name), nil
}
