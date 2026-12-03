// Package config resolves Parrier settings from PARRIER_* environment names, with an
// optional JSON env block as a lower-precedence fallback.
//
// Precedence is always environment > JSON file > field default, and a JSON
// value is ignored for a field when any of that field's env aliases is present
// (an explicitly empty env var clears it).
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"parrier/internal/sandbox"
)

// Effort is the run preset echoed in run_started.effort.
type Effort string

const (
	EffortLite     Effort = "lite"
	EffortStandard Effort = "standard"
	EffortHigh     Effort = "high"
)

// EffortPreset is the effort table: lead turns and budget USD. Workers are
// never turn-capped by effort — they are bounded by budget, staleness and
// the lead's backstop.
type EffortPreset struct {
	MaxTurns  int
	BudgetUSD float64
}

// Preset returns the effort preset. Unknown efforts fall back to standard.
func Preset(e Effort) EffortPreset {
	switch e {
	case EffortLite:
		return EffortPreset{MaxTurns: 50, BudgetUSD: 5}
	case EffortHigh:
		// Full engagements run long: deep recon, chained exploitation and
		// reviewer loops add up. The convergence nudges and the budget cap
		// are the real stop conditions; the turn count is a backstop.
		return EffortPreset{MaxTurns: 1000, BudgetUSD: 120}
	default:
		return EffortPreset{MaxTurns: 300, BudgetUSD: 35}
	}
}

// Settings is the resolved runtime configuration for one headless run.
// RoleModel is one agent role's provider connection. Prices are optional;
// zero means unknown and must never inherit another provider's rates.
type RoleModel struct {
	Model           string  `json:"model"`
	APIKey          string  `json:"api_key,omitempty"`
	BaseURL         string  `json:"base_url,omitempty"`
	Protocol        string  `json:"protocol,omitempty"`
	InputMtok       float64 `json:"input_mtok,omitempty"`
	CachedInputMtok float64 `json:"cached_input_mtok,omitempty"`
	OutputMtok      float64 `json:"output_mtok,omitempty"`
}

// RoleModels maps agent role names to their launch-time provider connection.
type RoleModels map[string]RoleModel

type Settings struct {
	Model        string
	APIKey       string
	APIKeySet    bool
	APIBase      string
	Protocol     string // "openai" | "anthropic"; empty auto-detects from the base URL
	ExtraHeaders map[string]string
	// LLMSessionID overrides the stable session id sent to OpenCode Zen/Go as
	// x-opencode-session. Empty means "use the run name", which is already a
	// stable per-conversation id; set this to pin several processes to one
	// routing bucket (resume across hosts, sidecar tools sharing a run).
	LLMSessionID string
	Timeout      time.Duration
	MaxTurns     int
	BudgetUSD    float64
	Effort       Effort
	RunName      string
	OutputDir    string
	// Objective is an optional regex one recorded finding must match before
	// finish_scan may end the run. Empty means no objective gate.
	Objective string
	// ObjectiveStop ends the run as soon as a recorded finding matches
	// Objective, skipping the coverage/review gates. Off by default (the CLI
	// --objective keeps gate-only semantics); the TUI /objective turns it on.
	ObjectiveStop bool
	// StopWhenDone ends the run as soon as the lead calls task_done with a
	// confirmed finding that accomplishes the operator's instruction. Ignored
	// when there is no instruction.
	StopWhenDone bool
	// StaleAfter is the inactivity window before run_status_changed{stale}.
	// StaleCheckInterval is the watchdog tick. Both are configurable so tests
	// and operators can use short windows.
	StaleAfter         time.Duration
	StaleCheckInterval time.Duration
	// HostRunsDir and HostTargetsDir are the runs and target directories as the
	// Docker daemon sees them on the host. parrier.ps1 and parrier.sh set them; the
	// sandbox needs them to mount a run's workspace into a container.
	HostRunsDir    string
	HostTargetsDir string
	SandboxImage   string
	// SandboxImageExplicit records that an operator named the image (env or
	// config file), so automatic per-target image selection never overrides it.
	SandboxImageExplicit bool
	SandboxCPUs          float64
	SandboxMemory        string
	SandboxPIDs          int
	SandboxTimeout       time.Duration
	SandboxNetwork       string
	SandboxCapAdd        []string

	// Worker/expert model route and graph limits.
	WorkerModel     string
	WorkerAPIKey    string
	WorkerAPIKeySet bool
	WorkerAPIBase   string
	// RoleModels overrides the worker route for named agent roles (recon,
	// exploit, validate, report, cleanup, reviewer). Each entry is a complete
	// provider connection; the lead keeps Model/APIBase/APIKey above.
	RoleModels          RoleModels
	MaxTotalAgents      int
	MaxAgentDepth       int
	MaxConcurrentAgents int
	// MaxChildTurns bounds one spawned worker's turns. 0 = unbounded (the
	// default): the run is bounded by the budget cap, the staleness watchdog
	// and the lead's MaxTurns backstop — never by a per-worker counter that
	// kills a mid-investigation worker. Explicit PARRIER_MAX_CHILD_TURNS
	// still sets a real ceiling for operators who want one.
	MaxChildTurns int

	// HTTPProxy is an explicit proxy URL; when empty the standard
	// HTTP(S)_PROXY environment is honored. ProxyPoolPath is the tested pool.
	HTTPProxy     string
	ProxyPoolPath string
	// PrivacyMask enables the LLM privacy gateway: target values are
	// tokenized before any request leaves the process and rehydrated only
	// at tool dispatch (PARRIER_PRIVACY=mask).
	PrivacyMask bool
	// DeviceAddrs are adb TCP endpoints (host:port) discovery connects to
	// first (PARRIER_DEVICE_ADDR, comma-separated). Empty = feature off.
	DeviceAddrs []string
	// OpsecPosture is quiet|balanced|loud: traffic/active-testing intensity,
	// independent of model effort and scan-mode breadth.
	OpsecPosture string
	// ReasoningEffort is the model's thinking effort: "" (auto: the provider
	// default), none, low, medium, high or max. Mapped per wire protocol in
	// internal/llm (PARRIER_REASONING_EFFORT).
	ReasoningEffort string
	// CVE lookup (CIRCL Vulnerability-Lookup).
	CVEEnabled bool
	CVEBaseURL string
	// BrowserBinary is the agent-browser sidecar executable.
	BrowserBinary string
	// Web search provider. DuckDuckGo needs no key and is the default; a
	// configured key selects the Brave Search API unless named explicitly.
	SearchProvider   string
	SearchAPIKey     string
	SearchURL        string
	SearchTimeout    time.Duration
	SearchMaxResults int
	// CaidoURL enables the Caido proxy tools when set.
	CaidoURL   string
	CaidoToken string
	// ProxyRequired gates a dynamic android run on a green proxy pre-flight
	// (reverse + device proxy up, Caido CA installed). Default on: the agent
	// never starts exploring against a half-wired capture path. PARRIER_PROXY_REQUIRED=0
	// restores the old fail-open behavior (explore anyway, setup_android_proxy manual).
	ProxyRequired bool

	// PricingJSON is a JSON object of model-ref -> rates. The individual
	// price fields are global fallback rates (USD per 1M tokens).
	PricingJSON             string
	PriceInputPerMTok       *float64
	PriceCachedInputPerMTok *float64
	PriceOutputPerMTok      *float64
	// Compaction enables deterministic evidence-aware history compaction.
	Compaction bool
	// Stream asks the provider for streamed model replies and shows their text
	// as delta events while it arrives (PARRIER_STREAM, default on). 0 makes one
	// blocking call per reply, as before.
	Stream bool
	// StateBlock injects the deterministic run-state block into model context.
	StateBlock bool
	// LoopDetect enables repeated-tool-call loop detection nudges.
	LoopDetect bool
	// RequireReview gates finish on findings having been reviewed.
	RequireReview bool
	// Sessions enables interactive sandbox sessions (experimental).
	Sessions bool
	// ToolMask hides tools irrelevant to the current phase from the model.
	ToolMask bool
	// LeadPartition drops execution tools (exec_command, browser, probes, recon,
	// sessions, identities, caido replay...) from the lead's toolset so it must
	// delegate tracks to workers instead of running them itself. nil means auto:
	// run.go turns it on for standard/deep effort and off for lite. PARRIER_LEAD_PARTITION
	// (1/true/on, 0/false/off) overrides the auto rule either way.
	LeadPartition *bool
	// Lessons persists/loads cross-run lessons (runs dir lessons.md).
	Lessons bool
	// CoverageProfile is the opt-in class-aware coverage gate: light (default,
	// no gate), web-default, api-default, android. See internal/agent's
	// coverage-profile gate on Finish. PARRIER_COVERAGE_PROFILE.
	CoverageProfile string
	// EventSink is "stdout" (default) or "file". events.ndjson is always
	// written for replay/resume; stdout mode also streams the same NDJSON.
	EventSink string
	// ConfigPath is the JSON file consulted, empty when none.
	ConfigPath string
}

// Env is an environment lookup (os.Getenv in production, a map in tests).
type Env func(string) string

var (
	modelAliases = []string{"PARRIER_MODEL"}
	keyAliases   = []string{"PARRIER_API_KEY", "LLM_API_KEY", "OPENAI_API_KEY"}
	baseAliases  = []string{
		"PARRIER_API_BASE", "LLM_API_BASE", "OPENAI_API_BASE",
		"OPENAI_BASE_URL", "LITELLM_BASE_URL", "OLLAMA_API_BASE",
	}
	timeoutAliases       = []string{"PARRIER_LLM_TIMEOUT", "LLM_TIMEOUT"}
	protocolAliases      = []string{"PARRIER_PROTOCOL"}
	llmSessionAliases    = []string{"PARRIER_LLM_SESSION_ID", "LLM_SESSION_ID"}
	turnsAliases         = []string{"PARRIER_MAX_TURNS"}
	budgetAliases        = []string{"PARRIER_MAX_BUDGET"}
	runNameAliases       = []string{"PARRIER_RUN_NAME"}
	outputAliases        = []string{"PARRIER_RUNS_DIR"}
	headerAliases        = []string{"PARRIER_LLM_EXTRA_HEADERS", "LLM_EXTRA_HEADERS"}
	configAliases        = []string{"PARRIER_CONFIG"}
	objectiveAliases     = []string{"PARRIER_OBJECTIVE"}
	objectiveStopAliases = []string{"PARRIER_OBJECTIVE_STOP"}
	stopWhenDoneAliases  = []string{"PARRIER_STOP_WHEN_DONE"}
	staleAliases         = []string{"PARRIER_STALE_AFTER"}
	staleSecsAliases     = []string{"PARRIER_STALE_AFTER_SECS"}
	staleTickAliases     = []string{"PARRIER_STALE_INTERVAL"}
	pricingAliases       = []string{"PARRIER_PRICING"}
	priceInputAliases    = []string{"PARRIER_PRICE_INPUT_PER_MTOK"}
	priceCachedAliases   = []string{"PARRIER_PRICE_CACHED_INPUT_PER_MTOK"}
	priceOutputAliases   = []string{"PARRIER_PRICE_OUTPUT_PER_MTOK"}

	sandboxAliases         = []string{"PARRIER_SANDBOX"}
	hostRunsAliases        = []string{"PARRIER_HOST_RUNS_DIR"}
	hostTargetsAliases     = []string{"PARRIER_HOST_TARGETS_DIR"}
	sandboxImageAliases    = []string{"PARRIER_SANDBOX_IMAGE"}
	sandboxCPUsAliases     = []string{"PARRIER_SANDBOX_CPUS"}
	sandboxMemoryAliases   = []string{"PARRIER_SANDBOX_MEMORY"}
	sandboxPIDsAliases     = []string{"PARRIER_SANDBOX_PIDS"}
	sandboxTimeoutAliases  = []string{"PARRIER_SANDBOX_TIMEOUT"}
	sandboxNetworkAliases  = []string{"PARRIER_SANDBOX_NETWORK"}
	sandboxCapsAliases     = []string{"PARRIER_SANDBOX_CAP_ADD"}
	workerModelAliases     = []string{"PARRIER_WORKER_MODEL"}
	workerKeyAliases       = []string{"WORKER_LLM_API_KEY", "PARRIER_WORKER_API_KEY"}
	workerBaseAliases      = []string{"WORKER_LLM_API_BASE", "PARRIER_WORKER_API_BASE"}
	roleModelsAliases      = []string{"PARRIER_ROLE_MODELS"}
	maxTotalAgentsAliases  = []string{"PARRIER_MAX_TOTAL_AGENTS"}
	maxDepthAliases        = []string{"PARRIER_MAX_AGENT_DEPTH"}
	maxConcurrentAliases   = []string{"PARRIER_MAX_CONCURRENT_AGENTS"}
	maxChildTurnsAliases   = []string{"PARRIER_MAX_CHILD_TURNS"}
	httpProxyAliases       = []string{"PARRIER_HTTP_PROXY"}
	proxyPoolAliases       = []string{"PARRIER_PROXY_POOL"}
	privacyMaskAliases     = []string{"PARRIER_PRIVACY", "PARRIER_PRIVACY_MASK"}
	deviceAddrAliases      = []string{"PARRIER_DEVICE_ADDR"}
	opsecPostureAliases    = []string{"PARRIER_OPSEC_POSTURE"}
	reasoningEffortAliases = []string{"PARRIER_REASONING_EFFORT"}
	cveEnabledAliases      = []string{"PARRIER_CVE_LOOKUP"}
	cveURLAliases          = []string{"PARRIER_CVE_LOOKUP_URL"}
	browserBinAliases      = []string{"PARRIER_BROWSER_BIN", "AGENT_BROWSER_BIN"}
	searchProviderAliases  = []string{"PARRIER_SEARCH_PROVIDER"}
	searchAPIKeyAliases    = []string{"PARRIER_SEARCH_API_KEY", "BRAVE_API_KEY", "BRAVE_SEARCH_API_KEY"}
	searchURLAliases       = []string{"PARRIER_SEARCH_URL"}
	searchTimeoutAliases   = []string{"PARRIER_SEARCH_TIMEOUT"}
	searchMaxAliases       = []string{"PARRIER_SEARCH_MAX_RESULTS"}
	caidoURLAliases        = []string{"PARRIER_CAIDO_URL"}
	caidoTokenAliases      = []string{"PARRIER_CAIDO_TOKEN", "CAIDO_TOKEN"}
	proxyRequiredAliases   = []string{"PARRIER_PROXY_REQUIRED"}
	eventSinkAliases       = []string{"PARRIER_EVENT_SINK"}
	compactionAliases      = []string{"PARRIER_COMPACTION"}
	streamAliases          = []string{"PARRIER_STREAM"}
	stateBlockAliases      = []string{"PARRIER_STATE_BLOCK"}
	loopDetectAliases      = []string{"PARRIER_LOOP_DETECT"}
	requireReviewAliases   = []string{"PARRIER_REQUIRE_REVIEW"}
	sessionsAliases        = []string{"PARRIER_SESSIONS"}
	toolMaskAliases        = []string{"PARRIER_TOOL_MASK"}
	leadPartitionAliases   = []string{"PARRIER_LEAD_PARTITION"}
	lessonsAliases         = []string{"PARRIER_LESSONS"}
	coverageProfileAliases = []string{"PARRIER_COVERAGE_PROFILE"}
)

// validCoverageProfiles are the opt-in coverage-profile gate values.
var validCoverageProfiles = map[string]bool{
	"light": true, "web-default": true, "api-default": true, "android": true,
}

// DefaultConfigPath is ~/.parrier/config.json.
func DefaultConfigPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".parrier", "config.json")
}

// Load resolves settings from env and the optional JSON config file.
//
// The JSON file is `{"env": {"PARRIER_MODEL": "...", ...}}`; a file named
// explicitly through PARRIER_CONFIG must be
// readable, while the default path may be absent. Malformed JSON is always an
// error: a broken config must fail loud, never silently run with defaults.
func Load(env Env) (Settings, error) {
	if env == nil {
		env = os.Getenv
	}
	path := firstSet(env, configAliases)
	explicit := path != ""
	if path == "" {
		path = DefaultConfigPath()
	}
	fileEnv, err := readEnvBlock(path)
	if err != nil {
		if explicit || !errors.Is(err, os.ErrNotExist) {
			return Settings{}, err
		}
		fileEnv = map[string]string{}
	}

	lookup := func(aliases []string) (string, bool) {
		if value, ok := fromEnv(env, aliases); ok {
			return value, true
		}
		return fromMap(fileEnv, aliases)
	}

	s := Settings{
		Effort: EffortStandard, ConfigPath: path,
		StaleAfter: 300 * time.Second, StaleCheckInterval: 5 * time.Second,
		SandboxImage: sandbox.DefaultImage,
		SandboxCPUs:  2, SandboxMemory: "2g", SandboxPIDs: 512,
		SandboxTimeout: 300 * time.Second, SandboxCapAdd: []string{"NET_RAW", "DAC_OVERRIDE"},
		SandboxNetwork: "parrier-sandbox-egress",
		MaxTotalAgents: 10, MaxAgentDepth: 2, MaxConcurrentAgents: 4, MaxChildTurns: 0,
		CVEEnabled: true, CVEBaseURL: "https://vulnerability.circl.lu",
		BrowserBinary: "agent-browser", EventSink: "stdout", Compaction: true,
		Stream: true, StateBlock: true, LoopDetect: true, RequireReview: true, ProxyRequired: true,
		OpsecPosture:  "balanced",
		SearchTimeout: 20 * time.Second, SearchMaxResults: 5,
		CoverageProfile: "light",
	}
	if v, ok := lookup(modelAliases); ok {
		s.Model = v
	}
	if v, ok := lookup(keyAliases); ok {
		s.APIKey, s.APIKeySet = v, true
	}
	if v, ok := lookup(baseAliases); ok {
		s.APIBase = v
	}
	if v, ok := lookup(protocolAliases); ok {
		s.Protocol = strings.ToLower(strings.TrimSpace(v))
		switch s.Protocol {
		case "", "openai", "anthropic":
		default:
			return Settings{}, fmt.Errorf("invalid protocol %q (want openai or anthropic)", v)
		}
	}
	if v, ok := lookup(timeoutAliases); ok {
		d, err := time.ParseDuration(v)
		if err != nil {
			return Settings{}, fmt.Errorf("invalid LLM timeout %q: %w", v, err)
		}
		s.Timeout = d
	} else {
		s.Timeout = 300 * time.Second
	}
	if v, ok := lookup(turnsAliases); ok {
		if _, err := fmt.Sscanf(v, "%d", &s.MaxTurns); err != nil || s.MaxTurns <= 0 {
			return Settings{}, fmt.Errorf("invalid max turns %q", v)
		}
	}
	if v, ok := lookup(budgetAliases); ok {
		if _, err := fmt.Sscanf(v, "%f", &s.BudgetUSD); err != nil || s.BudgetUSD < 0 {
			return Settings{}, fmt.Errorf("invalid max budget %q", v)
		}
	}
	if v, ok := lookup(runNameAliases); ok {
		s.RunName = v
	}
	if v, ok := lookup(outputAliases); ok {
		s.OutputDir = v
	}
	if v, ok := lookup(headerAliases); ok && v != "" {
		if err := json.Unmarshal([]byte(v), &s.ExtraHeaders); err != nil {
			return Settings{}, fmt.Errorf("extra headers must be a JSON object: %w", err)
		}
	}
	if v, ok := lookup(llmSessionAliases); ok {
		s.LLMSessionID = strings.TrimSpace(v)
	}
	if v, ok := lookup(objectiveAliases); ok {
		s.Objective = v
	}
	if v, ok := lookup(objectiveStopAliases); ok {
		s.ObjectiveStop = !isOff(v)
	}
	if v, ok := lookup(stopWhenDoneAliases); ok {
		s.StopWhenDone = !isOff(v)
	}
	if v, ok := lookup(staleAliases); ok {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return Settings{}, fmt.Errorf("invalid stale-after duration %q", v)
		}
		s.StaleAfter = d
	} else if v, ok := lookup(staleSecsAliases); ok {
		secs, err := strconv.Atoi(v)
		if err != nil || secs <= 0 {
			return Settings{}, fmt.Errorf("invalid stale-after seconds %q", v)
		}
		s.StaleAfter = time.Duration(secs) * time.Second
	}
	if v, ok := lookup(staleTickAliases); ok {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return Settings{}, fmt.Errorf("invalid stale interval %q", v)
		}
		s.StaleCheckInterval = d
	}
	if v, ok := lookup(pricingAliases); ok {
		s.PricingJSON = v
	}
	if s.PriceInputPerMTok, err = optionalRate(lookup, priceInputAliases); err != nil {
		return Settings{}, err
	}
	if s.PriceCachedInputPerMTok, err = optionalRate(lookup, priceCachedAliases); err != nil {
		return Settings{}, err
	}
	if s.PriceOutputPerMTok, err = optionalRate(lookup, priceOutputAliases); err != nil {
		return Settings{}, err
	}

	if v, ok := lookup(sandboxAliases); ok && !strings.EqualFold(strings.TrimSpace(v), "docker") {
		return Settings{}, fmt.Errorf("PARRIER_SANDBOX=%q is not supported: Parrier runs commands only in its Docker sandbox (host execution was removed)", v)
	}
	if v, ok := lookup(hostRunsAliases); ok {
		// Host paths come from a Windows or Unix host, but the engine runs on Linux
		// where filepath.ToSlash leaves backslashes alone: convert them explicitly.
		s.HostRunsDir = strings.ReplaceAll(strings.TrimSpace(v), `\`, "/")
	}
	if v, ok := lookup(hostTargetsAliases); ok {
		s.HostTargetsDir = strings.ReplaceAll(strings.TrimSpace(v), `\`, "/")
	}
	if v, ok := lookup(sandboxImageAliases); ok {
		s.SandboxImage, s.SandboxImageExplicit = v, true
	}
	if v, ok := lookup(sandboxCPUsAliases); ok {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f <= 0 {
			return Settings{}, fmt.Errorf("invalid sandbox CPU limit %q", v)
		}
		s.SandboxCPUs = f
	}
	if v, ok := lookup(sandboxMemoryAliases); ok {
		s.SandboxMemory = v
	}
	if v, ok := lookup(sandboxPIDsAliases); ok {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return Settings{}, fmt.Errorf("invalid sandbox pids limit %q", v)
		}
		s.SandboxPIDs = n
	}
	if v, ok := lookup(sandboxTimeoutAliases); ok {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return Settings{}, fmt.Errorf("invalid sandbox timeout %q", v)
		}
		s.SandboxTimeout = d
	}
	if v, ok := lookup(sandboxNetworkAliases); ok {
		s.SandboxNetwork = v
	}
	if v, ok := lookup(sandboxCapsAliases); ok {
		s.SandboxCapAdd = splitList(v)
	}
	if v, ok := lookup(workerModelAliases); ok {
		s.WorkerModel = v
	}
	if v, ok := lookup(workerKeyAliases); ok {
		s.WorkerAPIKey, s.WorkerAPIKeySet = v, true
	}
	if v, ok := lookup(workerBaseAliases); ok {
		s.WorkerAPIBase = v
	}
	if v, ok := lookup(roleModelsAliases); ok && strings.TrimSpace(v) != "" {
		if err := json.Unmarshal([]byte(v), &s.RoleModels); err != nil {
			return Settings{}, fmt.Errorf("PARRIER_ROLE_MODELS must be a JSON object of role connections: %w", err)
		}
	}
	if v, ok := lookup(maxTotalAgentsAliases); ok {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return Settings{}, fmt.Errorf("invalid max total agents %q", v)
		}
		s.MaxTotalAgents = n
	}
	if v, ok := lookup(maxDepthAliases); ok {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return Settings{}, fmt.Errorf("invalid max agent depth %q", v)
		}
		s.MaxAgentDepth = n
	}
	if v, ok := lookup(maxConcurrentAliases); ok {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return Settings{}, fmt.Errorf("invalid max concurrent agents %q", v)
		}
		s.MaxConcurrentAgents = n
	}
	if v, ok := lookup(maxChildTurnsAliases); ok {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return Settings{}, fmt.Errorf("invalid max child turns %q", v)
		}
		s.MaxChildTurns = n
	}
	if v, ok := lookup(httpProxyAliases); ok {
		s.HTTPProxy = v
	}
	if v, ok := lookup(proxyPoolAliases); ok {
		s.ProxyPoolPath = v
	}
	if v, ok := lookup(privacyMaskAliases); ok {
		s.PrivacyMask = !isOff(v)
	}
	if v, ok := lookup(deviceAddrAliases); ok {
		addrs, err := ParseDeviceAddrs(v)
		if err != nil {
			return Settings{}, err
		}
		s.DeviceAddrs = addrs
	}
	if v, ok := lookup(opsecPostureAliases); ok {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "quiet", "balanced", "loud":
			s.OpsecPosture = strings.ToLower(strings.TrimSpace(v))
		default:
			return Settings{}, fmt.Errorf("invalid OPSEC posture %q (want quiet, balanced or loud)", v)
		}
	}
	if v, ok := lookup(reasoningEffortAliases); ok {
		switch e := strings.ToLower(strings.TrimSpace(v)); e {
		case "", "auto":
			s.ReasoningEffort = ""
		case "none", "low", "medium", "high", "max":
			s.ReasoningEffort = e
		default:
			return Settings{}, fmt.Errorf("invalid reasoning effort %q (want auto, none, low, medium, high or max)", v)
		}
	}
	if v, ok := lookup(cveEnabledAliases); ok {
		s.CVEEnabled = !isOff(v)
	}
	if v, ok := lookup(cveURLAliases); ok {
		s.CVEBaseURL = strings.TrimRight(v, "/")
	}
	if v, ok := lookup(browserBinAliases); ok {
		s.BrowserBinary = v
	}
	if v, ok := lookup(searchProviderAliases); ok {
		s.SearchProvider = strings.ToLower(strings.TrimSpace(v))
	}
	if v, ok := lookup(searchAPIKeyAliases); ok {
		s.SearchAPIKey = v
	}
	if v, ok := lookup(searchURLAliases); ok {
		s.SearchURL = strings.TrimRight(v, "/")
	}
	if v, ok := lookup(searchTimeoutAliases); ok {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return Settings{}, fmt.Errorf("invalid search timeout %q", v)
		}
		s.SearchTimeout = d
	}
	if v, ok := lookup(searchMaxAliases); ok {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 || n > 10 {
			return Settings{}, fmt.Errorf("invalid search max results %q (want 1..10)", v)
		}
		s.SearchMaxResults = n
	}
	// Provider selection: explicit wins, a configured key means Brave, and
	// otherwise the keyless DuckDuckGo HTML endpoint is the default. The URL
	// default follows the resolved provider unless it was set explicitly.
	if s.SearchProvider == "" {
		s.SearchProvider = "duckduckgo"
		if strings.TrimSpace(s.SearchAPIKey) != "" {
			s.SearchProvider = "brave"
		}
	}
	if s.SearchURL == "" {
		s.SearchURL = "https://html.duckduckgo.com/html/"
		if s.SearchProvider == "brave" {
			s.SearchURL = "https://api.search.brave.com/res/v1/web/search"
		}
	}
	if v, ok := lookup(caidoURLAliases); ok {
		s.CaidoURL = strings.TrimRight(v, "/")
	}
	if v, ok := lookup(caidoTokenAliases); ok {
		s.CaidoToken = v
	}
	if v, ok := lookup(proxyRequiredAliases); ok {
		s.ProxyRequired = !isOff(v)
	}
	if v, ok := lookup(compactionAliases); ok {
		s.Compaction = !isOff(v)
	}
	if v, ok := lookup(streamAliases); ok {
		s.Stream = !isOff(v)
	}
	if v, ok := lookup(stateBlockAliases); ok {
		s.StateBlock = !isOff(v)
	}
	if v, ok := lookup(loopDetectAliases); ok {
		s.LoopDetect = !isOff(v)
	}
	if v, ok := lookup(requireReviewAliases); ok {
		s.RequireReview = !isOff(v)
	}
	if v, ok := lookup(sessionsAliases); ok {
		s.Sessions = isOn(v)
	}
	if v, ok := lookup(toolMaskAliases); ok {
		s.ToolMask = isOn(v)
	}
	if v, ok := lookup(leadPartitionAliases); ok {
		on := isOn(v)
		s.LeadPartition = &on
	}
	if v, ok := lookup(lessonsAliases); ok {
		s.Lessons = isOn(v)
	}
	if v, ok := lookup(coverageProfileAliases); ok {
		profile := strings.ToLower(strings.TrimSpace(v))
		if !validCoverageProfiles[profile] {
			return Settings{}, fmt.Errorf("invalid coverage profile %q (want light, web-default, api-default or android)", v)
		}
		s.CoverageProfile = profile
	}
	if v, ok := lookup(eventSinkAliases); ok {
		s.EventSink = strings.ToLower(strings.TrimSpace(v))
	}
	if s.EventSink != "stdout" && s.EventSink != "file" {
		return Settings{}, fmt.Errorf("invalid event sink %q (want stdout or file)", s.EventSink)
	}
	return s, nil
}

// ParseDeviceAddrs validates a comma-separated host:port list (PARRIER_DEVICE_ADDR).
// Schemes, paths and empty hosts or ports are rejected; empty input yields nil.
func ParseDeviceAddrs(raw string) ([]string, error) {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		a := strings.TrimSpace(part)
		if a == "" {
			continue
		}
		host, port, err := net.SplitHostPort(a)
		if err != nil || host == "" || strings.ContainsAny(a, "/@ ") {
			return nil, fmt.Errorf("invalid PARRIER_DEVICE_ADDR entry %q (want host:port, e.g. host.docker.internal:5555; no scheme or path)", a)
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("invalid PARRIER_DEVICE_ADDR entry %q: port %q must be 1-65535", a, port)
		}
		out = append(out, a)
	}
	return out, nil
}

func splitList(raw string) []string {
	var arr []string
	if json.Unmarshal([]byte(raw), &arr) == nil {
		return arr
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func isOn(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "on", "1", "true", "yes", "enabled":
		return true
	default:
		return false
	}
}

func isOff(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "off", "0", "false", "no", "none", "disabled":
		return true
	default:
		return false
	}
}

// optionalRate parses a non-negative USD/1M-token rate. Absent is nil (unknown
// pricing), while an explicit 0 is a known free rate.
func optionalRate(lookup func([]string) (string, bool), aliases []string) (*float64, error) {
	raw, ok := lookup(aliases)
	if !ok {
		return nil, nil
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return nil, fmt.Errorf("invalid price rate %q for %s", raw, aliases[0])
	}
	return &v, nil
}

// ApplyEffort sets the effort preset defaults. Explicit flags override it
// afterwards: flags win over the preset.
func (s *Settings) ApplyEffort(e Effort) {
	if e == "" {
		e = EffortStandard
	}
	s.Effort = e
	preset := Preset(e)
	if s.MaxTurns == 0 {
		s.MaxTurns = preset.MaxTurns
	}
	if s.BudgetUSD == 0 {
		s.BudgetUSD = preset.BudgetUSD
	}
}

// fromEnv returns the first non-empty alias. Empty variables are ignored so
// an unset-looking `PARRIER_MODEL=` falls through to the compatibility aliases.
func fromEnv(env Env, aliases []string) (string, bool) {
	for _, name := range aliases {
		if value := strings.TrimSpace(env(name)); value != "" {
			return value, true
		}
	}
	return "", false
}

func fromMap(fileEnv map[string]string, aliases []string) (string, bool) {
	for _, name := range aliases {
		if value, ok := fileEnv[name]; ok {
			return strings.TrimSpace(value), true
		}
	}
	return "", false
}

func firstSet(env Env, aliases []string) string {
	for _, name := range aliases {
		if v := strings.TrimSpace(env(name)); v != "" {
			return v
		}
	}
	return ""
}

func readEnvBlock(path string) (map[string]string, error) {
	if path == "" {
		return nil, os.ErrNotExist
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Env map[string]any `json:"env"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("cannot parse config file %q: %w", path, err)
	}
	out := make(map[string]string, len(doc.Env))
	for k, v := range doc.Env {
		if str, ok := v.(string); ok {
			out[strings.ToUpper(k)] = str
			continue
		}
		// Nested objects/arrays in the env block (notably PARRIER_PRICING) are
		// accepted as their JSON encoding.
		if encoded, err := json.Marshal(v); err == nil {
			out[strings.ToUpper(k)] = string(encoded)
		}
	}
	return out, nil
}
