package agent

import (
	"context"
	"encoding/gob"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
)

// ApprovalRequest is the user-facing payload of an approval interrupt. It is the
// info AND the saved state of a tool.StatefulInterrupt, so it must be
// gob-encodable: the TurnLoop persists it inside the checkpoint while the run
// waits for the operator. JSON tags let the TUI/NDJSON side render it.
type ApprovalRequest struct {
	ID      string  `json:"id"`
	Agent   string  `json:"agent"`
	Tool    string  `json:"tool"`
	Args    string  `json:"args"`
	Risk    string  `json:"risk"`
	Reason  string  `json:"reason,omitempty"`
	CostUSD float64 `json:"cost_usd,omitempty"`
}

// ApprovalDecision is the operator's answer, delivered as ResumeParams data to
// the interrupted tool. It is resume data (passed in memory at resume time), not
// a persisted field, but is gob-registered for symmetry.
type ApprovalDecision struct {
	Approved bool   `json:"approved"`
	Scope    string `json:"scope,omitempty"` // once|session
	Reason   string `json:"reason,omitempty"`
}

func init() {
	// The STATE handed to tool.StatefulInterrupt is gob-encoded into the
	// checkpoint via the runner's serialization struct (InterruptID2State holds
	// it behind an `any`). Gob needs the concrete type registered.
	gob.Register(&ApprovalRequest{})
	gob.Register(&ApprovalDecision{})
}

// decisionStore remembers session-scoped approvals so a second call to an
// already-approved tool within the same run does not re-prompt. It is keyed by
// tool name; "once" decisions are never remembered. Persistence to a JSON file
// is optional (empty path = memory only).
type decisionStore struct {
	mu      sync.Mutex
	session map[string]ApprovalDecision
	path    string
}

func newDecisionStore(path string) *decisionStore {
	d := &decisionStore{session: map[string]ApprovalDecision{}, path: strings.TrimSpace(path)}
	if d.path != "" {
		if data, err := os.ReadFile(d.path); err == nil {
			var m map[string]ApprovalDecision
			if json.Unmarshal(data, &m) == nil && m != nil {
				d.session = m
			}
		}
	}
	return d
}

// remember records a decision when its scope is "session". A denial is recorded
// too, so a session-denied tool is auto-denied without re-prompting.
func (d *decisionStore) remember(toolName string, dec ApprovalDecision) {
	if d == nil || !strings.EqualFold(dec.Scope, "session") {
		return
	}
	d.mu.Lock()
	d.session[toolName] = dec
	snapshot := make(map[string]ApprovalDecision, len(d.session))
	for k, v := range d.session {
		snapshot[k] = v
	}
	path := d.path
	d.mu.Unlock()
	if path != "" {
		if data, err := json.MarshalIndent(snapshot, "", "  "); err == nil {
			_ = os.WriteFile(path, data, 0o644)
		}
	}
}

// lookup returns a remembered session decision for a tool, if any.
func (d *decisionStore) lookup(toolName string) (ApprovalDecision, bool) {
	if d == nil {
		return ApprovalDecision{}, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	dec, ok := d.session[toolName]
	return dec, ok
}

// ApprovalTool wraps an invokable tool with the policy matrix. A call that the
// matrix forbids is refused outright (never interrupted). A call that requires
// approval interrupts the run via tool.StatefulInterrupt and resumes with an
// ApprovalDecision delivered through ResumeParams. Everything else (L0, auto
// mode) delegates straight through.
type ApprovalTool struct {
	next   tool.InvokableTool
	matrix *PolicyMatrix
	agent  string
	store  *decisionStore
}

var _ tool.InvokableTool = (*ApprovalTool)(nil)

// NewApprovalTool wraps next so that its risk class gates execution. The agent
// name is attached to each request for routing in the TUI/decision queue.
func NewApprovalTool(next tool.InvokableTool, matrix *PolicyMatrix, agent string) tool.InvokableTool {
	return &ApprovalTool{next: next, matrix: matrix, agent: agent, store: newDecisionStore("")}
}

// Info delegates to the wrapped tool so the model sees the real tool name and
// schema; the approval gate is invisible to the model.
func (t *ApprovalTool) Info(ctx context.Context) (*schema.ToolInfo, error) {
	return t.next.Info(ctx)
}

func (t *ApprovalTool) toolName(ctx context.Context) string {
	if info, err := t.next.Info(ctx); err == nil && info != nil {
		return info.Name
	}
	return ""
}

// risk is the class this gate enforces for a call.
func (t *ApprovalTool) risk(name, args string) Risk {
	return t.matrix.Classify(name, args)
}

func (t *ApprovalTool) request(name, args string) *ApprovalRequest {
	return &ApprovalRequest{
		ID:    newItemID(),
		Agent: t.agent,
		Tool:  name,
		// The request is gob-persisted in the checkpoint and rendered to the
		// operator; redact identity credentials before either.
		Args: redactToolArgsJSON(name, args),
		Risk: string(t.risk(name, args)),
	}
}

func (t *ApprovalTool) denial(name, reason string) string {
	if strings.TrimSpace(reason) == "" {
		reason = "operator denied the action"
	}
	return fmt.Sprintf("DENIED: operator did not approve %s (%s). Do not retry this call; choose another approach or finish.", name, reason)
}

// InvokableRun implements the approval gate. The resume path is checked first
// because a resumed tool is re-invoked with its original arguments.
func (t *ApprovalTool) InvokableRun(ctx context.Context, args string, opts ...tool.Option) (string, error) {
	name := t.toolName(ctx)
	risk := t.risk(name, args)

	// Forbidden actions are refused without ever interrupting: no operator
	// approval makes a destructive/DoS shape a legitimate pentest action.
	if risk == RiskForbidden {
		return "", fmt.Errorf("refused: %q is classified FORBIDDEN (destructive/DoS) and will not be run", name)
	}

	// Resume path: this tool was part of a prior interruption.
	if wasInterrupted, hasState, prev := tool.GetInterruptState[*ApprovalRequest](ctx); wasInterrupted {
		isTarget, hasData, dec := tool.GetResumeContext[*ApprovalDecision](ctx)
		if !isTarget {
			// A sibling interrupt was resumed, not this one: re-interrupt to
			// preserve our pending state (the "leaf must re-interrupt" rule).
			// Re-use the saved request so its ID stays the one the operator
			// already holds; minting a new one would duplicate the pending entry.
			if hasState && prev != nil {
				return "", tool.StatefulInterrupt(ctx, prev, prev)
			}
			req := t.request(name, args)
			return "", tool.StatefulInterrupt(ctx, req, req)
		}
		if hasData && dec != nil {
			t.store.remember(name, *dec)
			if dec.Approved {
				return t.next.InvokableRun(ctx, args, opts...)
			}
			return t.denial(name, dec.Reason), nil
		}
		// Targeted but no decision data: deny rather than silently proceed.
		return t.denial(name, "no decision provided"), nil
	}

	// First execution.
	if !t.matrix.gatesRisk(risk) {
		return t.next.InvokableRun(ctx, args, opts...)
	}
	// A session-scoped prior decision short-circuits the prompt.
	if dec, ok := t.store.lookup(name); ok {
		if dec.Approved {
			return t.next.InvokableRun(ctx, args, opts...)
		}
		return t.denial(name, dec.Reason), nil
	}
	req := t.request(name, args)
	return "", tool.StatefulInterrupt(ctx, req, req)
}
