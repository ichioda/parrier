package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"
)

// ReviewVerdict is the reviewer's typed, consolidated answer.
type ReviewVerdict struct {
	Verdict    string   `json:"verdict"`
	Summary    string   `json:"summary"`
	Issues     []string `json:"issues,omitempty"`
	Confidence string   `json:"confidence,omitempty"`
}

type reviewState struct {
	mu       sync.Mutex
	finished bool
	verdict  ReviewVerdict
}

func (r *reviewState) Finished() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.finished
}

func (r *reviewState) Complete(v ReviewVerdict) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.verdict = v
	r.finished = true
}

func (r *reviewState) Verdict() ReviewVerdict {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.verdict
}

type submitReviewArgs struct {
	Verdict    string   `json:"verdict" jsonschema:"description=pass | needs_changes"`
	Summary    string   `json:"summary" jsonschema:"description=Consolidated review summary"`
	Issues     []string `json:"issues,omitempty" jsonschema:"description=Concrete issues the lead must address"`
	Confidence string   `json:"confidence,omitempty" jsonschema:"description=low | medium | high"`
}

func newSubmitReviewTool(state *reviewState) (tool.InvokableTool, error) {
	return utils.InferTool("submit_review",
		"Submit the consolidated review verdict. This is the reviewer's terminal action; there is no finish_scan. Use verdict pass or needs_changes and list concrete issues.",
		func(_ context.Context, args *submitReviewArgs) (string, error) {
			verdict := strings.ToLower(strings.TrimSpace(args.Verdict))
			if verdict != "pass" && verdict != "needs_changes" {
				return "", fmt.Errorf("verdict must be pass or needs_changes")
			}
			summary := strings.TrimSpace(args.Summary)
			if summary == "" {
				return "", fmt.Errorf("summary is required")
			}
			state.Complete(ReviewVerdict{Verdict: verdict, Summary: summary, Issues: args.Issues, Confidence: strings.TrimSpace(args.Confidence)})
			return "review submitted: " + verdict, nil
		})
}

// reviewEvidence is the reviewer prompt's findings and coverage as compact
// JSON of the current state only: revision history (update_history,
// previous_evidence) is dropped from the prompt; the stores keep it.
func reviewEvidence(lc *lifecycle) (findings, coverage []byte) {
	fs := lc.Findings()
	for i := range fs {
		fs[i].UpdateHistory = nil
	}
	cs := lc.CoverageEntries()
	for i := range cs {
		cs[i].PreviousEvidence = nil
	}
	findings, _ = json.Marshal(fs)
	coverage, _ = json.Marshal(cs)
	return findings, coverage
}

func marshalJSON(v any) string {
	data, _ := json.Marshal(v)
	return string(data)
}
