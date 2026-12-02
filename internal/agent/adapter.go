package agent

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/adk/middlewares/patchtoolcalls"
	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/compose"
	"github.com/cloudwego/eino/schema"
)

// BuildConfig is everything the Eino ChatModelAgent needs. Engine-owned
// concerns (policy, budget, events, artifacts) wrap this adapter; they do not
// leak into it.
type BuildConfig struct {
	Name          string
	Description   string
	Instruction   string
	Model         model.BaseModel[*schema.Message]
	Tools         []tool.InvokableTool
	MaxIterations int
	// ReturnDirectly names tools whose result terminates the agent loop
	// immediately (finish_scan for the lead).
	ReturnDirectly map[string]bool
	// ToolInfoProvider returns tools discovered after construction. The agent
	// appends any not-yet-known definition to the model tool list before each
	// model call, so newly spawned workers show up on the live lead without a rebuild.
	ToolInfoProvider func(context.Context) ([]*schema.ToolInfo, error)
	// UnknownToolHandler executes a tool call whose name was added by
	// ToolInfoProvider but is not part of the static tool set. handled=false
	// falls back to the model-visible unknown-tool message.
	UnknownToolHandler func(ctx context.Context, name, argumentsJSON string) (output string, handled bool, err error)
}

// dynamicToolInfos appends late-discovered tool definitions to the state the
// model sees. Eino persists state.ToolInfos across turns, so a refresh is
// visible on the very next model call.
type dynamicToolInfos struct {
	*adk.BaseChatModelAgentMiddleware
	provider func(context.Context) ([]*schema.ToolInfo, error)
	// static names are the tools the agent was built with; they are never
	// removed by a refresh even if the provider stops reporting them.
	static map[string]bool
}

func (d *dynamicToolInfos) BeforeModelRewriteState(ctx context.Context, state *adk.ChatModelAgentState, _ *adk.ModelContext) (context.Context, *adk.ChatModelAgentState, error) {
	if d == nil || d.provider == nil || state == nil {
		return ctx, state, nil
	}
	infos, err := d.provider(ctx)
	if err != nil {
		return ctx, state, nil
	}
	current := make(map[string]*schema.ToolInfo, len(infos))
	for _, info := range infos {
		if info != nil && info.Name != "" {
			current[info.Name] = info
		}
	}
	// Reconcile both directions: newly discovered tools appear, changed
	// definitions are replaced, and tools the provider dropped disappear (the
	// static tool set is never removed).
	kept := make([]*schema.ToolInfo, 0, len(state.ToolInfos)+len(current))
	present := make(map[string]bool, len(kept))
	for _, info := range state.ToolInfos {
		if info == nil {
			continue
		}
		if d.static[info.Name] {
			kept = append(kept, info)
			present[info.Name] = true
			continue
		}
		if fresh, ok := current[info.Name]; ok {
			kept = append(kept, fresh)
			present[info.Name] = true
		}
	}
	added := make([]string, 0, len(current))
	for name := range current {
		if !present[name] {
			added = append(added, name)
		}
	}
	sort.Strings(added)
	for _, name := range added {
		kept = append(kept, current[name])
	}
	state.ToolInfos = kept
	return ctx, state, nil
}

// argNormalizingTool treats empty or whitespace-only arguments as "{}". Models
// send "" for no-parameter tools (review_scan), and eino's decode fails on it
// with "failed to unmarshal arguments in json ... err=EOF".
type argNormalizingTool struct {
	tool.InvokableTool
}

func (t argNormalizingTool) InvokableRun(ctx context.Context, arguments string, opts ...tool.Option) (string, error) {
	if strings.TrimSpace(arguments) == "" {
		arguments = "{}"
	}
	return t.InvokableTool.InvokableRun(ctx, arguments, opts...)
}

// serialLifecycleTools names the tools serialized by the per-agent mutex
// serialTool holds: every lifecycle tool that allocates a durable vuln-NNNN id
// or appends an update_history/artifact row, for the lead and for a worker
// (agent_finish is a worker's own terminal lifecycle action; it goes through
// this same adapter via BuildConfig.Tools, same as the lead's finish_scan).
//
// WHY it exists even though lifecycle.mu already makes each call atomic:
// uniqueness and persistence do not need call ORDER, only mutual exclusion,
// which lifecycle.mu already gives for free. This wrapper is belt-and-braces:
// with tool calls now running in parallel, two lifecycle calls issued in the
// SAME assistant message could otherwise interleave at the Go-scheduler level
// (e.g. two vuln-NNNN allocations or artifact rewrites racing in a way that
// is still individually safe but reorders rows non-deterministically run to
// run). Holding one mutex across each call's entire body keeps a batch of
// lifecycle calls from one message completing in the order the model issued
// them, matching pre-parallel behavior for log/test readability. It is not a
// correctness requirement — do not read its absence as a bug.
var serialLifecycleTools = map[string]bool{
	"record_finding": true, "record_lead": true, "confirm_finding": true,
	"drop_lead": true, "record_impact": true, "record_coverage": true,
	"delete_finding": true, "finish_scan": true, "task_done": true, "agent_finish": true,
}

// serialTool holds mu across its wrapped tool's entire InvokableRun body, so
// two calls to (lifecycle-named) tools sharing the same mu never run
// concurrently even though the surrounding ToolsNode now dispatches every
// call in one assistant message in parallel. See serialLifecycleTools.
type serialTool struct {
	tool.InvokableTool
	mu *sync.Mutex
}

func (t serialTool) InvokableRun(ctx context.Context, arguments string, opts ...tool.Option) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.InvokableTool.InvokableRun(ctx, arguments, opts...)
}

// NewChatAgent constructs the Eino ADK agent. This is the real construction
// path used by headless runs and by adapter tests (with a fake model).
func NewChatAgent(ctx context.Context, cfg BuildConfig) (*adk.ChatModelAgent, error) {
	if cfg.Model == nil {
		return nil, fmt.Errorf("agent: model is required")
	}
	toolsConfig := adk.ToolsConfig{
		ToolsNodeConfig: compose.ToolsNodeConfig{
			Tools: make([]tool.BaseTool, 0, len(cfg.Tools)),
			// Eino's default is parallel: every tool call in one assistant
			// message now actually runs concurrently (verified against a
			// compose.ToolsNode probe). The previous "true" here serialized
			// EVERY tool globally, including worker AgentTool calls, which is
			// what made naming several workers in one message run them one
			// after another instead of together. Lifecycle tools are wrapped
			// below with serialTool for their own ordering; see
			// serialLifecycleTools for why that is a belt-and-braces aid, not
			// a correctness requirement.
			ExecuteSequentially: false,
		},
		// ReturnDirectly is how a terminal tool (finish_scan / agent_finish)
		// stops the ReAct loop immediately. The field existed but was never
		// wired, so the model was called again after the terminal tool and the
		// worker/lead depended on a second response to notice it had finished.
		ReturnDirectly: cfg.ReturnDirectly,
	}
	names := make([]string, 0, len(cfg.Tools))
	static := map[string]bool{}
	// lifecycleMu is ONE instance per NewChatAgent call, i.e. per agent build:
	// the lead, each worker, and the reviewer are built by separate calls, so
	// each gets its own mutex and none contends with another agent's lifecycle
	// calls.
	lifecycleMu := &sync.Mutex{}
	for _, t := range cfg.Tools {
		wrapped := tool.InvokableTool(argNormalizingTool{t})
		if info, err := t.Info(ctx); err == nil && info != nil {
			if serialLifecycleTools[info.Name] {
				wrapped = serialTool{InvokableTool: wrapped, mu: lifecycleMu}
			}
			names = append(names, info.Name)
			static[info.Name] = true
		}
		toolsConfig.Tools = append(toolsConfig.Tools, wrapped)
	}
	// Provider-managed tools (workers) may be added or removed later, so they are
	// not protected as static; the provider re-reports them on every turn.
	if cfg.ToolInfoProvider != nil {
		if initial, err := cfg.ToolInfoProvider(ctx); err == nil {
			for _, info := range initial {
				if info != nil {
					delete(static, info.Name)
				}
			}
		}
	}
	toolsConfig.UnknownToolsHandler = func(ctx context.Context, name, arguments string) (string, error) {
		if cfg.UnknownToolHandler != nil {
			if out, handled, err := cfg.UnknownToolHandler(ctx, name, arguments); handled || err != nil {
				return out, err
			}
		}
		return "ERROR: unknown tool " + name + "; available tools: " + strings.Join(names, ", ") + ". Correct the call or call finish_scan when the report is ready.", nil
	}
	name := cfg.Name
	if name == "" {
		name = "lead"
	}
	// Patch first so every model call sees answered tool calls. ReturnDirectly
	// tools (agent_finish) never get a tool result, and replayed history would
	// otherwise carry a dangling tool_use that providers reject with a 400.
	patch, err := patchtoolcalls.New(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("construct patchtoolcalls middleware: %w", err)
	}
	handlers := []adk.TypedChatModelAgentMiddleware[*schema.Message]{patch}
	if cfg.ToolInfoProvider != nil {
		handlers = append(handlers, &dynamicToolInfos{provider: cfg.ToolInfoProvider, static: static})
	}
	agent, err := adk.NewChatModelAgent(ctx, &adk.ChatModelAgentConfig{
		Name:          name,
		Description:   cfg.Description,
		Instruction:   cfg.Instruction,
		Model:         cfg.Model,
		ToolsConfig:   toolsConfig,
		MaxIterations: cfg.MaxIterations,
		Handlers:      handlers,
	})
	if err != nil {
		return nil, fmt.Errorf("construct Eino ChatModelAgent: %w", err)
	}
	return agent, nil
}

// RunStats is what one agent execution produced.
type RunStats struct {
	Turns     int
	FinalText string
	ToolCalls int
}

// Execute runs the agent to completion and streams its assistant text through
// onText. Errors are surfaced unchanged so the engine can classify seize,
// max-iterations, and provider failures.
func Execute(ctx context.Context, agent *adk.ChatModelAgent, query string, onText func(string)) (RunStats, error) {
	return ExecuteWithHistory(ctx, agent, nil, query, onText)
}

// ExecuteWithHistory seeds a fresh agent with a settled transcript. Eino gets
// one new user turn on top of the restored history; old turns are context, not
// replayed calls.
func ExecuteWithHistory(ctx context.Context, agent *adk.ChatModelAgent, history []*schema.Message, query string, onText func(string)) (RunStats, error) {
	stats := RunStats{}
	runner := adk.NewRunner(ctx, adk.RunnerConfig{Agent: agent})
	var iter *adk.AsyncIterator[*adk.AgentEvent]
	if len(history) > 0 {
		input := make([]*schema.Message, 0, len(history)+1)
		for _, m := range history {
			if m != nil && m.Role != schema.System {
				input = append(input, m)
			}
		}
		input = append(input, schema.UserMessage(query))
		iter = runner.Run(ctx, input)
	} else {
		iter = runner.Query(ctx, query)
	}
	for {
		event, ok := iter.Next()
		if !ok {
			break
		}
		if event == nil {
			continue
		}
		if event.Err != nil {
			return stats, event.Err
		}
		if event.Output == nil || event.Output.MessageOutput == nil {
			continue
		}
		variant := event.Output.MessageOutput
		if variant.Message == nil {
			continue
		}
		if variant.Role == schema.Assistant {
			stats.Turns++
			stats.ToolCalls += len(variant.Message.ToolCalls)
			if text := strings.TrimSpace(variant.Message.Content); text != "" {
				stats.FinalText = text
				if onText != nil {
					onText(text)
				}
			}
		}
	}
	return stats, nil
}
