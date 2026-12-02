package agent

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"
	"github.com/cloudwego/eino/schema"

	"parrier/internal/config"
	"parrier/internal/events"
	"parrier/internal/policy"
	"parrier/internal/privacy"
	"parrier/internal/proxy"
	"parrier/internal/report"
	"parrier/internal/sandbox"
	"parrier/internal/tools"
)

// canonicalVulnClasses is the small taxonomy the reviewer prefers when a
// surface's type suggests it (WS6 recall lever: a reviewer that only grades
// what was claimed misses whole classes nobody tried). It is not exhaustive;
// coverage rows may record any free-text vuln_class.
var canonicalVulnClasses = []string{
	"injection", "authz/IDOR", "SSRF", "XSS", "upload", "deserialization",
	"JWT/session", "GraphQL", "race", "business logic", "info leak",
}

// coverageProfileClasses maps an opt-in PARRIER_COVERAGE_PROFILE value to the
// canonicalVulnClasses subset the Finish gate requires a row (or
// not_applicable+evidence) for, per surface. "light" (and unknown/empty) gate
// nothing: the default must stay byte-identical to the ungated behavior.
var coverageProfileClasses = map[string][]string{
	"web-default": {
		"injection", "authz/IDOR", "SSRF", "XSS", "upload", "deserialization",
		"JWT/session", "GraphQL", "race", "business logic", "info leak",
	},
	"api-default": {
		"injection", "authz/IDOR", "SSRF", "JWT/session", "GraphQL", "race",
		"business logic", "info leak",
	},
	"android": {
		"injection", "authz/IDOR", "info leak", "deserialization", "JWT/session",
	},
}

// reviewerInstruction builds the standalone reviewer's system instruction.
// findings and coverage are the compact JSON reviewEvidence produced; the
// coverage rows carry vuln_class/identity/depth when the lead recorded them,
// which is exactly what the gap-finder paragraph asks the model to check
// before raising a gap, so it does not re-flag an already-tested class.
func reviewerInstruction(target string, findings, coverage []byte, skillPrompt string) string {
	return fmt.Sprintf(`You are the Parrier reviewer for %s.
Review the consolidated evidence below. You have read-only tools: read_file, load_skill, cve_search. You do not have finish_scan, network/browser tools, or any tool that can mutate findings, coverage, or external state.
Check for unsupported claims, missing reproduction evidence, contradictory coverage, severity inflation, and unexamined surfaces.

Gap finder: this is a recall lever, not a style check. For every surface in COVERAGE, look at its vuln_class/identity/depth fields (when the lead recorded them) alongside FINDINGS. Prefer these canonical classes when a surface's type suggests them: %s.
- For a surface that plausibly needs one of these classes and has NO coverage row recording that surface+class combination, raise an issue: "surface <surface> — class <class> not tested". Any recorded outcome (reported, no_issue_found, ruled_out, not_applicable, needs_follow_up) counts as tested — only a missing row is a gap. Do NOT raise a gap for a class that already has a coverage row on that surface; check vuln_class on that surface's rows first.
- For an authz-sensitive surface tested as only one identity, raise: "surface <surface> — identity <identity> not compared" (name the identity that is missing, e.g. a second role/tenant). Skip it if the surface already has rows for more than one identity.
- For two findings/surfaces that plausibly chain (e.g. an info leak feeding an authz bypass) and were never attempted together, raise: "chain <A> -> <B> not attempted".
Each gap issue becomes a needs_follow_up coverage row and blocks finish_scan until it is worked or closed with evidence, so only raise a gap you believe is real and worth that cost.

Be specific and concise. Submit exactly one submit_review(verdict=pass|needs_changes, summary, issues).

FINDINGS:
%s

COVERAGE:
%s

Shared notes are in notes.md. %s`, target, strings.Join(canonicalVulnClasses, ", "), findings, coverage, skillPrompt)
}

// reviewerDeps is what the standalone reviewer needs: a read-only pass over
// the recorded findings/coverage, independent of worker spawn/lifecycle state.
type reviewerDeps struct {
	target         string
	settings       config.Settings
	workspace      *tools.Workspace
	proxyPool      *proxy.Pool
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
	// registry is read only to refuse a review while a worker invocation is in
	// flight (the old "cannot review while children active" guard).
	registry *WorkerRegistry
	// llmSessionID keeps the reviewer in the run's OpenCode routing bucket,
	// the same one the lead and workers use.
	llmSessionID string
}

// runReviewEino executes one fresh reviewer with an isolated history and
// read-only tools (read_file, load_skill, cve_search) plus submit_review. It
// has no finish_scan and no checkpoint; submit_review is its terminal action.
func runReviewEino(ctx context.Context, deps reviewerDeps) (ReviewVerdict, error) {
	if deps.registry != nil {
		if active := deps.registry.InFlight(); len(active) > 0 {
			return ReviewVerdict{}, fmt.Errorf("cannot review while %d child agent(s) are active: %s", len(active), strings.Join(active, ", "))
		}
	}
	rawModel, modelRef, err := resolveWorkerModel(ctx, deps.settings, deps.leadModel, "reviewer", deps.llmSessionID)
	if err != nil {
		deps.reviewFailed(err.Error())
		return ReviewVerdict{}, err
	}
	deps.meter.begin("reviewer", "reviewer", modelRef, time.Now(), "reviewer")
	if deps.legacyRegistry != nil {
		deps.legacyRegistry.Add(report.ObservedAgent{
			AgentID: "reviewer", AgentName: "reviewer", Status: "running",
			Skills: deps.catalog.Names(), Task: "consolidated review of findings and coverage",
		})
	}
	deps.emit(events.NewAgentStarted("reviewer", "reviewer", modelRef))

	allTools, err := tools.Build(tools.Config{
		Workspace: deps.workspace, Catalog: deps.catalog, Executor: deps.executor,
		Checker: deps.checker, AgentName: "reviewer", Shared: deps.shared,
		HTTP:    tools.HTTPConfig{ProxyURL: deps.settings.HTTPProxy, Pool: deps.proxyPool},
		CVE:     tools.CVEConfig{Enabled: deps.settings.CVEEnabled, BaseURL: deps.settings.CVEBaseURL},
		Captcha: tools.CaptchaConfig{},
		Browser: deps.settings.BrowserBinary,
	})
	if err != nil {
		deps.reviewFailed(err.Error())
		return ReviewVerdict{}, err
	}
	allowed := map[string]bool{"read_file": true, "load_skill": true, "cve_search": true}
	var rawTools []tool.InvokableTool
	for _, t := range allTools {
		info, err := t.Info(ctx)
		if err != nil {
			continue
		}
		if allowed[info.Name] {
			rawTools = append(rawTools, t)
		}
	}
	state := &reviewState{}
	submit, err := newSubmitReviewTool(state)
	if err != nil {
		deps.reviewFailed(err.Error())
		return ReviewVerdict{}, err
	}
	rawTools = append(rawTools, submit)

	var loop *loopState
	if deps.settings.LoopDetect {
		loop = &loopState{}
	}
	gated := make([]tool.InvokableTool, 0, len(rawTools))
	for _, t := range rawTools {
		t := t
		gated = append(gated, &gateTool{
			next: softenToolError(t), ctrl: deps.ctrl, agentID: "reviewer", meter: deps.meter,
			activity: deps.activity, lifecycle: state, loop: loop,
			onResult: func(toolName, callID string, ok bool, summary string) {
				deps.emit(events.NewToolResult(toolName, callID, ok, summary))
			},
		})
	}
	gate := newGateModel(rawModel, deps.ctrl, func(msg *schema.Message) {
		if r := strings.TrimSpace(msg.ReasoningContent); r != "" {
			deps.emit(events.NewAgentThought("reviewer", r))
		}
		for _, call := range msg.ToolCalls {
			deps.emit(events.NewToolCall("reviewer", call.Function.Name, ParseToolArgs(call.Function.Arguments)))
		}
	})
	gate.privacy = deps.privacy
	gate.SetCompaction(deps.settings.Compaction)
	gate.meter = deps.meter
	gate.agentID = "reviewer"
	gate.streaming = deps.settings.Stream
	gate.emit = deps.emit
	gate.streamMessages = true
	gate.activity = deps.activity
	gate.lifecycle = state
	gate.loop = loop

	findings, coverage := reviewEvidence(deps.lifecycle)
	instruction := reviewerInstruction(deps.target, findings, coverage, deps.catalog.Prompt())
	agent, err := NewChatAgent(ctx, BuildConfig{
		Name: "reviewer", Description: "Parrier consolidated reviewer",
		Instruction: instruction, Model: gate, Tools: gated,
		MaxIterations: workerIterations(deps.settings.MaxChildTurns),
	})
	if err != nil {
		deps.reviewFailed(err.Error())
		return ReviewVerdict{}, err
	}
	_, runErr := Execute(ctx, agent, "Review the findings and coverage; submit one verdict.", func(text string) {
		deps.emit(events.NewAgentMessage("reviewer", text))
	})
	if deps.stateDir != "" {
		if err := writeAgentHistory(deps.stateDir, "reviewer", gate.History()); err != nil {
			deps.emit(events.NewAgentMessage("engine", "reviewer history write failed: "+err.Error()))
		}
	}
	if !state.Finished() {
		detail := "reviewer did not submit a verdict"
		if runErr != nil {
			detail += ": " + runErr.Error()
		}
		deps.reviewFailed(detail)
		return ReviewVerdict{}, fmt.Errorf("%s", detail)
	}
	verdict := state.Verdict()
	if err := deps.lifecycle.RecordReview(verdict); err != nil {
		deps.emit(events.NewAgentMessage("engine", "review verdict not recorded: "+err.Error()))
	}
	deps.emit(events.NewAgentFinished("reviewer", events.AgentCompleted))
	if deps.legacyRegistry != nil {
		deps.legacyRegistry.Status("reviewer", events.AgentCompleted)
	}
	return verdict, nil
}

func (deps reviewerDeps) reviewFailed(detail string) {
	deps.emit(events.NewAgentFinished("reviewer", events.AgentFailed))
	if deps.legacyRegistry != nil {
		deps.legacyRegistry.Status("reviewer", events.AgentFailed)
	}
	deps.emit(events.NewAgentMessage("engine", "reviewer failed: "+detail))
}

// NewReviewScanTool is the lead-facing review_scan tool backed by the standalone
// reviewer. It is refused while a worker invocation is in flight.
func NewReviewScanTool(deps reviewerDeps) (tool.InvokableTool, error) {
	return utils.InferTool("review_scan",
		"Run one consolidated reviewer pass over every recorded finding and coverage row. The reviewer has read-only tools, no finish_scan, and returns a typed verdict (pass|needs_changes) with issues. Refused while workers are active.",
		func(ctx context.Context, _ *struct{}) (string, error) {
			verdict, err := runReviewEino(ctx, deps)
			if err != nil {
				return "", err
			}
			return marshalJSON(verdict), nil
		})
}
