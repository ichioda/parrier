package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"

	"parrier/internal/events"
)

// agentFinishArgs is agent_finish's payload: the worker's structured
// completion report.
type agentFinishArgs struct {
	Summary         string                  `json:"summary" jsonschema:"description=What you tested and accomplished, with concrete evidence"`
	Success         *bool                   `json:"success,omitempty" jsonschema:"description=Whether the assigned task succeeded (default true)"`
	Findings        string                  `json:"findings,omitempty" jsonschema:"description=Narrative findings; confirmed issues must also use record_finding"`
	OpenItems       []string                `json:"open_items,omitempty" jsonschema:"description=Unresolved or untested items"`
	Recommendations []string                `json:"final_recommendations,omitempty" jsonschema:"description=Recommended next steps for the lead"`
	Technologies    []TechnologyObservation `json:"technologies,omitempty" jsonschema:"description=Product/version observations with evidence"`
}

// newAgentFinishTool builds agent_finish. lc receives the worker's open_items
// as needs_follow_up coverage rows (risk area = role).
func newAgentFinishTool(state *workerState, name, role string, lc *lifecycle) (tool.InvokableTool, error) {
	return utils.InferTool("agent_finish",
		"Terminate this worker and post a structured completion to the lead. Call it exactly once when the assigned task is done. Confirmed findings must still be filed with record_finding; this is narrative.",
		func(ctx context.Context, args *agentFinishArgs) (string, error) {
			summary := strings.TrimSpace(args.Summary)
			if summary == "" {
				return "", fmt.Errorf("summary is required and must not be empty")
			}
			success := true
			if args.Success != nil {
				success = *args.Success
			}
			c := WorkerCompletion{
				Name: name, Status: events.AgentCompleted, Success: success, Summary: summary,
				Findings: strings.TrimSpace(args.Findings), OpenItems: args.OpenItems,
				Recommendations: args.Recommendations, Technologies: args.Technologies,
			}
			state.Complete(c)
			if lc != nil {
				if err := lc.RecordOpenItems(name, role, args.OpenItems); err != nil {
					return "", fmt.Errorf("worker finished but open items were not recorded: %w", err)
				}
			}
			return fmt.Sprintf("worker %s finished (success=%v)", name, success), nil
		})
}

// Lead-facing completion caps. The full completion stays in agents.json and
// recorded findings stay in the findings store; only the tool text is capped.
const (
	completionTextCap = 2000
	completionListCap = 10
)

func capText(s string) string {
	if len(s) <= completionTextCap {
		return s
	}
	return strings.ToValidUTF8(s[:completionTextCap], "") + fmt.Sprintf("… [+%d chars]", len(s)-completionTextCap)
}

func capList(items []string) []string {
	out := make([]string, 0, min(len(items), completionListCap+1))
	for i, s := range items {
		if i == completionListCap {
			return append(out, fmt.Sprintf("+%d more", len(items)-completionListCap))
		}
		out = append(out, capText(s))
	}
	return out
}

// AgentSpecList unmarshals either a JSON array of AgentSpec or a JSON-encoded
// string containing that array (a common LLM tool-calling quirk for array
// parameters), while keeping the JSON schema as an array of AgentSpec.
type AgentSpecList []AgentSpec

// UnmarshalJSON accepts both `[...]` and `"[...]"`.
func (l *AgentSpecList) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if strings.HasPrefix(trimmed, "\"") {
		var raw string
		if err := json.Unmarshal(data, &raw); err != nil {
			return err
		}
		var specs []AgentSpec
		if err := json.Unmarshal([]byte(raw), &specs); err != nil {
			return fmt.Errorf("agents must be a JSON array of {role, task} objects, not a truncated or malformed string: %w", err)
		}
		*l = specs
		return nil
	}
	var specs []AgentSpec
	if err := json.Unmarshal(data, &specs); err != nil {
		return err
	}
	*l = specs
	return nil
}

// workerSpawnArgs is the spawn_agents payload for the registry path. Spawn
// only registers worker-as-tools; the parent invokes a worker when it decides to.
type workerSpawnArgs struct {
	Agents AgentSpecList `json:"agents" jsonschema:"description=Worker specs (role + task). Batch size is bounded by max concurrent agents."`
}

// NewSpawnAgentsTool registers new workers scoped to one parent. It returns the
// registered names; the workers are invokable tools, not running goroutines.
func NewSpawnAgentsTool(reg *WorkerRegistry, parent string, parentDepth int) (tool.InvokableTool, error) {
	return utils.InferTool("spawn_agents",
		"Register worker agents (recon, exploit, validate, report, cleanup) as callable tools. This only REGISTERS them and does NOT start them: start each by calling it by name (it runs in the background and returns at once), then collect results with wait_for_workers. A single call is capped at max concurrent agents.",
		func(ctx context.Context, args *workerSpawnArgs) (string, error) {
			names, err := reg.Spawn(ctx, args.Agents, parent, parentDepth+1)
			if err != nil {
				return "", err
			}
			return marshalJSON(map[string]any{"registered": names}), nil
		})
}

// NewWaitWorkersTool blocks until at least one background worker finishes, then
// returns every finished worker's result. tick (may be nil) is the run's
// liveness hook, called while blocked.
func NewWaitWorkersTool(reg *WorkerRegistry, tick func()) (tool.InvokableTool, error) {
	return utils.InferTool("wait_for_workers",
		"Block until at least one background worker finishes, then return every finished worker's result. Returns immediately when no worker is running. Call it when you have nothing else useful to do while workers run.",
		func(ctx context.Context, _ *struct{}) (string, error) {
			done, err := reg.WaitCompletions(ctx, tick)
			if err != nil {
				return "", err
			}
			running := reg.InFlight()
			if len(done) == 0 && len(running) == 0 {
				var idle []string
				for _, w := range reg.List() {
					if w.Status == workerIdle {
						idle = append(idle, w.Name)
					}
				}
				if len(idle) > 0 {
					return "no workers running, but these are spawned and NOT started: " + strings.Join(idle, ", ") + ". Spawning only registers a worker; start each by calling it by name, THEN call wait_for_workers.", nil
				}
				return "no workers running", nil
			}
			blocks := make([]string, 0, len(done)+1)
			for _, c := range done {
				blocks = append(blocks, "### "+c.Name+"\n"+c.Text)
			}
			if len(running) > 0 {
				blocks = append(blocks, "still running: "+strings.Join(running, ", "))
			}
			return strings.Join(blocks, "\n\n"), nil
		})
}

// NewListAgentsTool reports every spawned worker and its status.
func NewListAgentsTool(reg *WorkerRegistry) (tool.InvokableTool, error) {
	return utils.InferTool("list_agents",
		"List every spawned worker with role, task, depth, and status.",
		func(ctx context.Context, _ *struct{}) (string, error) {
			return marshalJSON(map[string]any{"agents": reg.List()}), nil
		})
}
