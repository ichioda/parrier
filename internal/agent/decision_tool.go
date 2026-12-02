package agent

import (
	"context"
	"encoding/gob"
	"strings"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"
)

// DecisionRequest is the user-facing payload of a request_decision interrupt.
// It is both the info and the saved state of the interrupt, so it is
// gob-encodable; JSON tags render it for the operator.
type DecisionRequest struct {
	ID           string   `json:"id"`
	Agent        string   `json:"agent,omitempty"`
	Question     string   `json:"question"`
	Options      []string `json:"options,omitempty"`
	Default      string   `json:"default,omitempty"`
	DeadlineMS   int64    `json:"deadline_ms,omitempty"`
	EvidenceRefs []string `json:"evidence_refs,omitempty"`
}

func init() {
	gob.Register(&DecisionRequest{})
}

type requestDecisionArgs struct {
	Question     string   `json:"question" jsonschema:"description=The question the operator must answer"`
	Options      []string `json:"options,omitempty" jsonschema:"description=Allowed answers; omit for a free-form answer"`
	Default      string   `json:"default,omitempty" jsonschema:"description=Answer to assume if the operator does not respond"`
	DeadlineMS   int64    `json:"deadline_ms,omitempty" jsonschema:"description=Advisory deadline in unix-millis"`
	EvidenceRefs []string `json:"evidence_refs,omitempty" jsonschema:"description=Exchange/transcript ids backing the question"`
}

// NewDecisionTool builds the generic request_decision tool. Unlike the approval
// gate, it carries no policy: the model calls it to ask the operator an explicit
// question, the run interrupts, and on resume the chosen option (or the default)
// is returned as the tool result text.
func NewDecisionTool(agent string) (tool.InvokableTool, error) {
	run := func(ctx context.Context, in *requestDecisionArgs) (string, error) {
		build := func() *DecisionRequest {
			return &DecisionRequest{
				ID:           newItemID(),
				Agent:        agent,
				Question:     strings.TrimSpace(in.Question),
				Options:      in.Options,
				Default:      in.Default,
				DeadlineMS:   in.DeadlineMS,
				EvidenceRefs: in.EvidenceRefs,
			}
		}
		if wasInterrupted, hasState, prev := tool.GetInterruptState[*DecisionRequest](ctx); wasInterrupted {
			isTarget, hasData, answer := tool.GetResumeContext[string](ctx)
			if !isTarget {
				// Sibling re-run: keep the saved request ID (see approval.go).
				if hasState && prev != nil {
					return "", tool.StatefulInterrupt(ctx, prev, prev)
				}
				req := build()
				return "", tool.StatefulInterrupt(ctx, req, req)
			}
			if hasData && strings.TrimSpace(answer) != "" {
				return answer, nil
			}
			if d := strings.TrimSpace(in.Default); d != "" {
				return d, nil
			}
			return "no decision provided", nil
		}
		req := build()
		return "", tool.StatefulInterrupt(ctx, req, req)
	}
	return utils.InferTool(
		"request_decision",
		"Ask the operator an explicit question and pause until they answer. Use for business/risk calls the engine cannot make (scope, go/no-go, which lead to pursue). Returns the operator's chosen option or answer.",
		run,
	)
}
