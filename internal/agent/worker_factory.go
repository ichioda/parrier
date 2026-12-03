package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/cloudwego/eino/adk"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"

	"parrier/internal/config"
	"parrier/internal/events"
	"parrier/internal/llm"
	"parrier/internal/policy"
	"parrier/internal/privacy"
	"parrier/internal/proxy"
	"parrier/internal/report"
	"parrier/internal/sandbox"
	"parrier/internal/tools"
)

// workerFactoryDeps is everything newWorkerFactory needs to build one worker.
// The WorkerRegistry owns naming, limits and lifecycle; this holds only the
// model/tool/gate construction dependencies.
type workerFactoryDeps struct {
	target     string
	targetType string
	settings   config.Settings
	workspace  *tools.Workspace
	proxyPool  *proxy.Pool
	// legacyRegistry is the report-observation registry (agents.json snapshot);
	// it is distinct from the WorkerRegistry that owns the live worker tools.
	legacyRegistry *agentRegistry
	lifecycle      *lifecycle
	meter          *meter
	catalog        *tools.Catalog
	executor       *sandbox.Executor
	checker        *policy.Checker
	shared         *tools.SharedState
	emit           func(*events.Event)
	activity       func()
	ctrl           *events.Controller
	leadModel      model.BaseModel[*schema.Message]
	privacy        *privacy.Vault
	stateDir       string
	policy         *PolicyMatrix
	identities     *tools.IdentityStore
	// llmSessionID is the run's stable OpenCode routing id (runName unless the
	// operator pinned one); workers share the lead's bucket.
	llmSessionID string
	// Android tool gating, computed once by the lead and mirrored for workers
	// (workers execute; the lead is partitioned off execution tools).
	dynamicAndroid  bool
	dynamicPackage  string
	hermesAvailable bool
}

// configuredWorkerModelFor resolves the model ID for a role: an explicit role
// model, then the worker model, then the lead model.
func configuredWorkerModelFor(s config.Settings, role string) string {
	if rm, ok := s.RoleModels[role]; ok && strings.TrimSpace(rm.Model) != "" {
		return rm.Model
	}
	if strings.TrimSpace(s.WorkerModel) != "" {
		return s.WorkerModel
	}
	return s.Model
}

// resolveWorkerModel builds the chat model for a worker role. When no role or
// worker model is configured it reuses the lead model (no second client).
func resolveWorkerModel(ctx context.Context, s config.Settings, leadModel model.BaseModel[*schema.Message], role string, sessionID string) (model.BaseModel[*schema.Message], string, error) {
	modelRef := configuredWorkerModelFor(s, role)
	rm, assigned := s.RoleModels[role]
	if !assigned && strings.TrimSpace(s.WorkerModel) == "" {
		return leadModel, s.Model, nil
	}
	key := s.WorkerAPIKey
	if !s.WorkerAPIKeySet {
		key = s.APIKey
	}
	base := s.WorkerAPIBase
	if base == "" {
		base = s.APIBase
	}
	protocol := s.Protocol
	headers := s.ExtraHeaders
	if assigned {
		if rm.BaseURL != "" {
			base, key, protocol, headers = rm.BaseURL, rm.APIKey, rm.Protocol, nil
		} else {
			if rm.APIKey != "" {
				key = rm.APIKey
			}
			if rm.Protocol != "" {
				protocol = rm.Protocol
			}
		}
	}
	m, _, err := llm.NewChatModel(ctx, llm.Config{
		Model: modelRef, APIKey: key, APIKeySet: key != "",
		APIBase: base, Protocol: protocol, Timeout: s.Timeout,
		ExtraHeaders: headers, ReasoningEffort: s.ReasoningEffort,
		// Same routing bucket as the lead: OpenCode Zen/Go keys routing and
		// prompt caching on this id, and a worker on the same engagement is
		// the same conversation, not a fresh client.
		SessionID: llmSessionID(s.LLMSessionID, sessionID),
		UserAgent: llmUserAgent(),
	})
	if err != nil {
		return nil, "", fmt.Errorf("%s model %q unavailable: %w", role, modelRef, err)
	}
	return m, modelRef, nil
}

// workerExitStatus maps a worker invocation error to a terminal status. Budget,
// turn-cap and cancellation are graceful exits; anything else is a failure.
func workerExitStatus(err error) string {
	switch {
	case err == nil:
		return events.AgentCompleted
	case errors.Is(err, ErrBudgetCap),
		errors.Is(err, ErrAgentTurnLimit),
		errors.Is(err, ErrTextOnlyStop),
		errors.Is(err, adk.ErrExceedMaxIterations),
		errors.Is(err, context.Canceled):
		return events.AgentExited
	default:
		return events.AgentFailed
	}
}

// parseWorkerCompletionStatus returns the Status of a WorkerCompletion JSON the
// worker posted as its tool result (agent_finish), or "" when the output is not
// a completion (e.g. a plain text turn).
func parseWorkerCompletionStatus(out string) string {
	out = strings.TrimSpace(out)
	if !strings.HasPrefix(out, "{") {
		return ""
	}
	var c WorkerCompletion
	if err := json.Unmarshal([]byte(out), &c); err != nil {
		return ""
	}
	return c.Status
}

// workerReportedSuccess reports whether a worker's final output says it
// succeeded. A completion JSON carries agent_finish's success flag; any other
// output (a plain final text) counts as success, since the run ended normally.
func workerReportedSuccess(out string) bool {
	out = strings.TrimSpace(out)
	if !strings.HasPrefix(out, "{") {
		return true
	}
	var c WorkerCompletion
	if err := json.Unmarshal([]byte(out), &c); err != nil {
		return true
	}
	return c.Success
}

// workerToolConfig is the tools.Config for one worker. Android/Hermes gating is
// threaded from the lead so workers (the ones that execute) get frida_*,
// pull_apk, hermes_decompile and setup_android_proxy.
func workerToolConfig(deps workerFactoryDeps, name string) tools.Config {
	return tools.Config{
		Workspace: deps.workspace, Catalog: deps.catalog, Executor: deps.executor,
		Checker: deps.checker, AgentName: name, Shared: deps.shared,
		Sessions: deps.settings.Sessions, ToolMask: deps.settings.ToolMask, TargetType: deps.targetType,
		HTTP:    tools.HTTPConfig{ProxyURL: deps.settings.HTTPProxy, Pool: deps.proxyPool},
		CVE:     tools.CVEConfig{Enabled: deps.settings.CVEEnabled, BaseURL: deps.settings.CVEBaseURL},
		Captcha: tools.CaptchaConfig{},
		Browser: deps.settings.BrowserBinary,
		Caido: tools.CaidoConfig{
			URL: deps.settings.CaidoURL, Token: deps.settings.CaidoToken,
			Check: caidoReplayCheck(deps.checker),
		},
		Search: tools.SearchConfig{
			Provider: deps.settings.SearchProvider, APIKey: deps.settings.SearchAPIKey,
			BaseURL: deps.settings.SearchURL, Timeout: deps.settings.SearchTimeout,
			MaxResults: deps.settings.SearchMaxResults,
		},
		Identities:   deps.identities,
		Frida:        tools.FridaConfig{Enabled: deps.dynamicAndroid, Package: deps.dynamicPackage},
		AndroidProxy: tools.AndroidProxyConfig{Enabled: deps.dynamicAndroid, CaidoURL: deps.settings.CaidoURL},
		Hermes:       tools.HermesConfig{Enabled: deps.hermesAvailable},
	}
}

// newWorkerFactory returns the WorkerFactory the registry calls for each spawn.
// It builds one worker's model → tools → lifecycle → agent_finish → optional
// child spawn → gates → prompt → ChatModelAgent chain, build only;
// WorkerAgent.Run drives execution. reg is a getter so the closure can reach
// the registry that is constructed with this very factory.
func newWorkerFactory(deps workerFactoryDeps, reg func() *WorkerRegistry) WorkerFactory {
	return func(ctx context.Context, spec AgentSpec, name string, depth int) (*WorkerAgent, error) {
		role := string(spec.Role)
		configuredModel := configuredWorkerModelFor(deps.settings, role)
		deps.meter.begin(name, name, configuredModel, time.Now(), role)
		if deps.legacyRegistry != nil {
			deps.legacyRegistry.Add(report.ObservedAgent{
				AgentID: name, AgentName: name, Status: "running", Skills: deps.catalog.Names(),
				Task: spec.Task, IsRoot: false,
			})
		}
		// agent_started for this worker is NOT emitted here: construction
		// (Spawn) only registers the worker as a callable tool, it does not run
		// it. WorkerRegistry.Invoke emits agent_started on the worker's first
		// actual invocation instead, so the TUI/event stream never shows a
		// spawned-but-never-called worker as running.

		rawModel, _, err := resolveWorkerModel(ctx, deps.settings, deps.leadModel, role, deps.llmSessionID)
		if err != nil {
			return nil, err
		}

		rawTools, err := tools.Build(workerToolConfig(deps, name))
		if err != nil {
			return nil, fmt.Errorf("worker tool setup failed: %w", err)
		}
		lcTools, err := LifecycleToolsFor(deps.lifecycle, name, false)
		if err != nil {
			return nil, fmt.Errorf("worker lifecycle tools failed: %w", err)
		}
		rawTools = append(rawTools, lcTools...)
		state := &workerState{}
		finishTool, err := newAgentFinishTool(state, name, role, deps.lifecycle)
		if err != nil {
			return nil, fmt.Errorf("worker finish tool failed: %w", err)
		}
		rawTools = append(rawTools, finishTool)
		stateTool, err := NewSharedStateTool(deps.lifecycle, deps.workspace)
		if err != nil {
			return nil, fmt.Errorf("worker shared_state tool failed: %w", err)
		}
		rawTools = append(rawTools, stateTool)
		// A worker below the depth ceiling may spawn its own children; it is given
		// the registry-backed spawn_agents tool scoped to itself. Nested children
		// become callable tools in the registry; wiring the worker's own dispatch
		// to them is deferred (no acceptance scenario exercises nested invocation).
		if depth < deps.settings.MaxAgentDepth {
			spawnTool, err := NewSpawnAgentsTool(reg(), name, depth)
			if err != nil {
				return nil, fmt.Errorf("worker spawn tools failed: %w", err)
			}
			rawTools = append(rawTools, spawnTool)
		}

		var loop *loopState
		if deps.settings.LoopDetect {
			loop = &loopState{}
		}
		gated := make([]tool.InvokableTool, 0, len(rawTools))
		for _, t := range rawTools {
			t := t
			if deps.privacy != nil {
				t = newPrivacyTool(t, deps.privacy)
			}
			next := softenToolError(t)
			// Workers do the risky work (shell, exploit, replay). Approval must
			// wrap their tools too, or supervised mode would gate only the lead's
			// bookkeeping and let every worker action through unapproved.
			if deps.policy != nil {
				next = NewApprovalTool(next, deps.policy, name)
			}
			gated = append(gated, &gateTool{
				next: next, ctrl: deps.ctrl, agentID: name, meter: deps.meter,
				activity: deps.activity, lifecycle: state, loop: loop,
				onResult: func(toolName, callID string, ok bool, summary string) {
					deps.emit(events.NewToolResult(toolName, callID, ok, summary))
				},
			})
		}
		gate := newGateModel(rawModel, deps.ctrl, func(msg *schema.Message) {
			if r := strings.TrimSpace(msg.ReasoningContent); r != "" {
				deps.emit(events.NewAgentThought(name, r))
			}
			for _, call := range msg.ToolCalls {
				deps.emit(events.NewToolCall(name, call.Function.Name, redactToolCallArgs(call.Function.Name, ParseToolArgs(call.Function.Arguments))))
			}
		})
		gate.privacy = deps.privacy
		gate.SetCompaction(deps.settings.Compaction)
		gate.meter = deps.meter
		gate.agentID = name
		gate.streaming = deps.settings.Stream
		gate.emit = deps.emit
		gate.activity = deps.activity
		gate.lifecycle = state
		gate.loop = loop
		inbox := &steerInbox{}
		gate.SetInbox(inbox)
		if deps.settings.StateBlock {
			gate.SetStateBlock(deps.lifecycle.StateBlock)
		}

		instruction := workerPrompt(deps.target, spec, deps.catalog.Essential()+deps.catalog.Prompt(), deps.lifecycle.objectivePattern, deps.settings.OpsecPosture)
		inner, err := NewChatAgent(ctx, BuildConfig{
			Name: name, Description: "Parrier " + role + " worker",
			Instruction: instruction, Model: gate, Tools: gated,
			MaxIterations:  workerIterations(deps.settings.MaxChildTurns),
			ReturnDirectly: map[string]bool{"agent_finish": true},
		})
		if err != nil {
			return nil, fmt.Errorf("worker construction failed: %w", err)
		}
		return NewWorkerAgent(ctx, name, "Parrier "+role+" worker: "+spec.Task, role, configuredModel, inner, gate, state, inbox), nil
	}
}
