package tools

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"

	"parrier/internal/policy"
	"parrier/internal/proxy"
	"parrier/internal/sandbox"
)

// SharedState is per-run mutable tool state shared by every agent in the graph.
type SharedState struct {
	notesMu sync.Mutex
	todoMu  sync.Mutex

	sessMu   sync.Mutex
	sessions *sessionManager

	browserMu sync.Mutex
	browser   *browserSession
}

// browserSess lazily creates the one persistent browser session container for
// the run, so every browser tool call across every agent reuses the same
// agent-browser daemon and page/cookie state. r is the executor's
// SessionRunner view; callers only reach this when that assertion succeeded.
func (s *SharedState) browserSess(r sandbox.SessionRunner, workspaceRoot, binary string) *browserSession {
	s.browserMu.Lock()
	defer s.browserMu.Unlock()
	if s.browser == nil {
		s.browser = newBrowserSession(r, workspaceRoot, binary)
	}
	return s.browser
}

// HTTPConfig is the basic web client configuration. ProxyURL overrides the
// standard HTTP(S)_PROXY environment when set. Pool selects tested proxies by id.
type HTTPConfig struct {
	ProxyURL string
	Pool     *proxy.Pool
}

// CVEConfig configures CIRCL Vulnerability-Lookup.
type CVEConfig struct {
	Enabled bool
	BaseURL string
	Client  *http.Client
}

// Config is the tool-set dependency bundle.
type Config struct {
	Workspace    *Workspace
	Catalog      *Catalog
	Executor     sandbox.Runner
	Checker      *policy.Checker
	AgentName    string
	Shared       *SharedState
	HTTP         HTTPConfig
	CVE          CVEConfig
	Shodan       ShodanConfig
	Captcha      CaptchaConfig
	Caido        CaidoConfig
	Search       SearchConfig
	Browser      string
	Frida        FridaConfig
	AndroidProxy AndroidProxyConfig
	Hermes       HermesConfig
	// Identities enables the identity_add/identity_list/identity_replay/
	// compare_identities tools (authorization/IDOR/BOLA matrix testing). Nil
	// disables them.
	Identities *IdentityStore
	// ArgvRunner lets tests replace the sidecar process boundary. Production
	// uses Executor.
	ArgvRunner ArgvRunner
	// Sessions registers the interactive session_* tools. The Executor must
	// implement SessionRunner (*sandbox.Executor does).
	Sessions bool
	// ToolMask drops tool groups irrelevant to TargetType (report.TargetInfo.Type:
	// android_app, web_application, ip_address). Empty
	// TargetType keeps every tool.
	ToolMask   bool
	TargetType string
	// LeadPartition drops execution tools from the lead's toolset (AgentName ==
	// "lead") so it must delegate tracks to spawned workers instead of running
	// them itself — see maskLead and leadDrop. Independent of ToolMask/TargetType;
	// the two masks compose. Workers (any other AgentName) are never affected.
	LeadPartition bool
}

// Masking drops a group only for target types known not to need it; an
// unrecognized or differently spelled type keeps every tool.
func (c Config) maskAndroid() bool {
	switch strings.ToLower(strings.TrimSpace(c.TargetType)) {
	case "web_application", "ip_address":
		return c.ToolMask
	}
	return false
}

func (c Config) maskHost() bool {
	switch strings.ToLower(strings.TrimSpace(c.TargetType)) {
	case "android_app":
		return c.ToolMask
	}
	return false
}

// maskLead reports whether this Config builds the lead's toolset under
// partitioning. Gated on AgentName so the mask is a no-op for every worker
// call (workers are built with a different AgentName and keep everything),
// and on LeadPartition so callers decide per run/effort whether partitioning
// applies at all.
func (c Config) maskLead() bool {
	return c.AgentName == "lead" && c.LeadPartition
}

// leadDrop is the one-place decision table for lead tool-set partitioning
// (Fix 4: per-agent tool partitioning). It names every tool this package can
// build that is an execution capability — the lead must route these to a
// worker instead of calling them directly. exec_command is the decisive entry:
// it is the universal escape hatch (shell, http client, curl, anything) and
// the observed run that motivated this fix did 100% of its work through it
// while every other "worker" tool sat unused — masking it alone would still
// leave every other execution tool as a bypass, so the whole capability
// surface is dropped together.
//
// The table is total by construction: Build calls leadDrop(name) for every
// tool name it assembled, and an entry absent from this map returns false
// (keep) — a new tool added to Build in the future is kept on the lead until
// someone deliberately adds it here. This is "built everything, then
// filtered," not conditional construction, so there is no risk of the lead's
// and a worker's tool sets silently diverging at construction time.
var leadDrop = map[string]bool{
	// The universal escape hatch.
	"exec_command": true,
	// Direct network/browser execution against the target.
	"browser":              true,
	"http_request":         true,
	"get_fresh_proxy":      true, // feeds http_request; useless to the lead without it
	"proxy_repeat_request": true, // Caido replay = a live request to the target
	// Interactive sandbox sessions (debugger/nc/REPL) are a shell by another
	// name.
	"session_start": true,
	"session_send":  true,
	"session_read":  true,
	"session_list":  true,
	"session_close": true,
	// Recon execution against live surfaces (the lead's "first-pass recon
	// itself" escape hatch this fix removes; see prompt.go leadPartition
	// variant — the recon worker's first task takes over this role).
	"recon_crawl":   true,
	"recon_js":      true,
	"recon_openapi": true,
	"recon_graphql": true,
	// Active probes fire real requests/payloads at the target.
	"probe_sqli":           true,
	"probe_xss":            true,
	"probe_idor":           true,
	"probe_ssrf":           true,
	"probe_upload":         true,
	"probe_jwt":            true,
	"probe_graphql":        true,
	"probe_race":           true,
	"probe_business_logic": true,
	// Wrapped scanners fire payloads/requests at the target. jwt_tool is
	// offline (decode/forge/crack, no traffic) but is a worker capability too,
	// so the lead delegates it with the rest for a single rule.
	"sqlmap":   true,
	"nuclei":   true,
	"jwt_tool": true,
	// Identity matrix replay fires real authenticated requests.
	"identity_add":       true,
	"identity_list":      true,
	"identity_replay":    true,
	"compare_identities": true,
	// Paid external services the lead has no reason to call directly.
	"captcha_balance": true,
	"captcha_solve":   true,
}

// Build returns the tool set for one agent. The executor is the only process
// boundary; file and patch tools stay inside the workspace.
func Build(cfg Config) ([]tool.InvokableTool, error) {
	if cfg.Workspace == nil {
		return nil, fmt.Errorf("tool workspace is required")
	}
	if cfg.Executor == nil {
		return nil, fmt.Errorf("tool executor is required")
	}
	if cfg.AgentName == "" {
		cfg.AgentName = "lead"
	}
	if cfg.Shared == nil {
		cfg.Shared = &SharedState{}
	}
	if cfg.Browser == "" {
		cfg.Browser = "agent-browser"
	}
	if cfg.ArgvRunner == nil {
		cfg.ArgvRunner = cfg.Executor
	}
	if cfg.CVE.BaseURL == "" {
		cfg.CVE.BaseURL = "https://vulnerability.circl.lu"
	}
	if cfg.Shodan.Client == nil {
		cfg.Shodan.Client = &http.Client{Timeout: 20 * time.Second}
	}
	if cfg.Shodan.getenv == nil {
		cfg.Shodan.getenv = os.Getenv
	}
	if cfg.Shodan.lookupAPIKey == nil {
		cfg.Shodan.lookupAPIKey = func() string {
			return strings.TrimSpace(cfg.Shodan.getenv(shodanKeyEnv))
		}
	}
	if cfg.Captcha.Client == nil {
		cfg.Captcha.Client = &http.Client{Timeout: 30 * time.Second}
	}
	if cfg.Captcha.getenv == nil {
		cfg.Captcha.getenv = os.Getenv
	}
	if cfg.CVE.Client == nil {
		cfg.CVE.Client = &http.Client{Timeout: 30 * time.Second}
	}
	if cfg.HTTP.ProxyURL == "" {
		cfg.HTTP.ProxyURL = ""
	}

	tools := make([]tool.InvokableTool, 0, 13)
	execTool, err := utils.InferTool("exec_command", execDescription(cfg.Executor), func(ctx context.Context, in *ExecInput) (string, error) {
		return runExec(ctx, cfg, in)
	})
	if err != nil {
		return nil, err
	}
	readTool, err := utils.InferTool("read_file", "Read a UTF-8 text file inside the scan workspace. Use /workspace/... or a relative path. Returns at most 800 lines / 24KB per call; when cut, the result names the offset to continue from — page deliberately, or grep large files via exec_command.", func(ctx context.Context, in *ReadInput) (string, error) {
		return runRead(cfg.Workspace, in)
	})
	if err != nil {
		return nil, err
	}
	writeTool, err := utils.InferTool("write_file", "Write a UTF-8 text file inside the scan workspace, creating parent directories. Use /workspace/... or a relative path.", func(ctx context.Context, in *WriteInput) (string, error) {
		return runWrite(cfg.Workspace, in)
	})
	if err != nil {
		return nil, err
	}
	patchTool, err := newApplyPatchTool(cfg.Workspace)
	if err != nil {
		return nil, err
	}
	skillTool, err := utils.InferTool("load_skill", "Load one skill's instructions by name (up to 20KB per call; a cut body names the offset for the rest). The system prompt lists available skill names and descriptions; call this only when a skill is relevant.", func(ctx context.Context, in *SkillInput) (string, error) {
		if cfg.Catalog == nil {
			return "", fmt.Errorf("no skill catalog is configured")
		}
		return cfg.Catalog.LoadPage(in.Name, in.Offset)
	})
	if err != nil {
		return nil, err
	}
	searchSkillsTool, err := utils.InferTool("search_skills", "Look up skills by keyword ahead of testing some component, technology, or vulnerability class. Give it search terms (e.g. \"jwt key confusion\", \"nginx ssrf\", \"php memory rce\"): when one skill clearly matches, its instructions are returned inline (labelled \"Loaded skill\") so you usually do not need a separate load_skill; the ranked names below it are alternatives and deeper loads. Prefer this over paging through the whole skill list.", func(ctx context.Context, in *SkillLookupInput) (string, error) {
		if cfg.Catalog == nil {
			return "", fmt.Errorf("no skill catalog is configured")
		}
		return cfg.Catalog.RankSkills(in.Keywords, in.Max), nil
	})
	if err != nil {
		return nil, err
	}
	notesTool, err := newNotesTool(cfg.Workspace, cfg.Shared, cfg.AgentName)
	if err != nil {
		return nil, err
	}
	todoTool, err := newTodoTool(cfg.Workspace, cfg.Shared, cfg.AgentName)
	if err != nil {
		return nil, err
	}
	cveTool, err := newCVETool(cfg.CVE)
	if err != nil {
		return nil, err
	}
	exposureTool, err := newExposureTool(cfg.Shodan)
	if err != nil {
		return nil, err
	}
	shodanLookupTool, err := newShodanLookupTool(cfg.Shodan)
	if err != nil {
		return nil, err
	}
	shodanSearchTool, err := newShodanSearchTool(cfg.Shodan)
	if err != nil {
		return nil, err
	}
	httpTool, err := newHTTPTool(cfg.Workspace, cfg.Checker, cfg.HTTP)
	if err != nil {
		return nil, err
	}
	freshProxyTool, err := newFreshProxyTool(cfg.HTTP)
	if err != nil {
		return nil, err
	}
	// The browser tool gets a persistent per-run session whenever the executor
	// can hold a long-lived container; otherwise it falls back to the old
	// fresh-container-per-call ArgvRunner path (fake/test runners, and any
	// executor that cannot start sessions). Independent of cfg.Sessions: the
	// browser needs this regardless of whether session_* tools are enabled.
	var browserSess *browserSession
	if sr, ok := cfg.Executor.(sandbox.SessionRunner); ok {
		browserSess = cfg.Shared.browserSess(sr, cfg.Workspace.Root, cfg.Browser)
	}
	browserTool, err := newBrowserTool(cfg.ArgvRunner, cfg.Checker, cfg.Browser, browserSess, cfg.AgentName)
	if err != nil {
		return nil, err
	}
	tools = append(tools, execTool, readTool, writeTool, patchTool, skillTool, searchSkillsTool, notesTool, todoTool, cveTool)
	if !cfg.maskHost() {
		tools = append(tools, exposureTool, shodanLookupTool, shodanSearchTool)
	}
	captchaSolveTool, err := newCaptchaSolveTool(cfg.Captcha)
	if err != nil {
		return nil, err
	}
	captchaBalanceTool, err := newCaptchaBalanceTool(cfg.Captcha)
	if err != nil {
		return nil, err
	}
	tools = append(tools, captchaSolveTool, captchaBalanceTool)
	tools = append(tools, httpTool, freshProxyTool, browserTool)
	reconTools, err := newReconTools(cfg.Checker, cfg.HTTP)
	if err != nil {
		return nil, err
	}
	tools = append(tools, reconTools...)
	probeTools, err := newProbeTools(cfg.Checker, cfg.HTTP, cfg.Identities)
	if err != nil {
		return nil, err
	}
	tools = append(tools, probeTools...)
	sqlmapTool, err := newSQLMapTool(cfg.ArgvRunner, cfg.Checker)
	if err != nil {
		return nil, err
	}
	nucleiTool, err := newNucleiTool(cfg.ArgvRunner, cfg.Checker)
	if err != nil {
		return nil, err
	}
	jwtTool, err := newJWTTool(cfg.ArgvRunner, cfg.Checker)
	if err != nil {
		return nil, err
	}
	tools = append(tools, sqlmapTool, nucleiTool, jwtTool)
	if cfg.Sessions {
		sess, err := newSessionTools(cfg)
		if err != nil {
			return nil, err
		}
		tools = append(tools, sess...)
	}
	if cfg.Caido.BoundDir == "" {
		cfg.Caido.BoundDir = cfg.Workspace.Root
	}
	caidoTools, err := newCaidoTools(cfg.Caido)
	if err != nil {
		return nil, err
	}
	tools = append(tools, caidoTools...)
	if cfg.Search.Checker == nil {
		cfg.Search.Checker = cfg.Checker
	}
	if cfg.Search.BoundDir == "" {
		cfg.Search.BoundDir = cfg.Workspace.Root
	}
	searchTool, err := newWebSearchTool(cfg.Search)
	if err != nil {
		return nil, err
	}
	tools = append(tools, searchTool)
	if cfg.Identities != nil {
		idTools, err := newIdentityTools(cfg.Identities, cfg.Checker, cfg.HTTP)
		if err != nil {
			return nil, err
		}
		tools = append(tools, idTools...)
	}
	if !cfg.maskAndroid() { // frida/pull_apk/hermes/android proxy are the last groups
		fridaTools, err := newFridaTools(cfg.Frida)
		if err != nil {
			return nil, err
		}
		tools = append(tools, fridaTools...)
		pullAPKTools, err := newPullAPKTools(cfg.Workspace, cfg.Frida)
		if err != nil {
			return nil, err
		}
		tools = append(tools, pullAPKTools...)
		hermesTools, err := newHermesTools(cfg.Workspace, cfg.Hermes)
		if err != nil {
			return nil, err
		}
		tools = append(tools, hermesTools...)
		apkTools, err := newAPKTools(cfg.Workspace, cfg.Executor, cfg.Hermes)
		if err != nil {
			return nil, err
		}
		tools = append(tools, apkTools...)
		proxyTools, err := newAndroidProxyTools(cfg.AndroidProxy)
		if err != nil {
			return nil, err
		}
		tools = append(tools, proxyTools...)
	}
	return filterLeadTools(cfg, tools), nil
}

// filterLeadTools applies the leadDrop table once, after the full tool set is
// assembled (never conditionally during construction, so the lead's and a
// worker's builds cannot diverge at construction time). A no-op unless
// maskLead() is true.
func filterLeadTools(cfg Config, built []tool.InvokableTool) []tool.InvokableTool {
	if !cfg.maskLead() {
		return built
	}
	kept := make([]tool.InvokableTool, 0, len(built))
	for _, t := range built {
		info, err := t.Info(context.Background())
		if err != nil || !leadDrop[info.Name] {
			kept = append(kept, t)
		}
	}
	return kept
}

// SkillInput is the load_skill argument schema.
type SkillInput struct {
	Name   string `json:"name" jsonschema:"description=Skill name from the available-skills list"`
	Offset int    `json:"offset,omitempty" jsonschema:"description=Byte offset to resume a truncated skill body (default 0)"`
}

// SkillLookupInput is the search_skills argument schema.
type SkillLookupInput struct {
	Keywords string `json:"query" jsonschema:"description=Search terms naming the component, technology, or vulnerability you want skills for"`
	Max      int    `json:"limit,omitempty" jsonschema:"description=How many matches to hand back (8 when omitted)"`
}

func execDescription(executor sandbox.Runner) string {
	image := ""
	if im, ok := executor.(interface{ Image() string }); ok {
		image = im.Image()
	}
	return "Run a shell command in the work directory and return combined stdout/stderr. " +
		"Backend: " + executor.ModeDescription() + ". " +
		"Output is bounded; oversized output is spilled under .tool-output with a pointer. " +
		"Target bans are enforced on URLs/hosts in the command. Paths under /workspace address the work directory." +
		sandboxToolbox(image)
}

// sandboxToolbox names what the sandbox image actually carries, so agents do
// not burn turns probing for binaries. The lists come from inventorying the
// sandbox images in containers/ (Dockerfile.sandbox and
// Dockerfile.lab); an operator-named image gets no list, since its contents
// are unknown. Update this when the base image tag changes.
func sandboxToolbox(image string) string {
	const stock = " Installed: recon nmap naabu subfinder httpx katana gospider wafw00f; " +
		"web ffuf dirsearch arjun interactsh-client mitmproxy (sqlmap, nuclei and jwt_tool have dedicated tools — use those, not the shell); " +
		"static/android (APK, ELF, fetched JS) jadx apktool adb r2 radare2 objdump readelf strings file xxd sqlite3 gitleaks trufflehog retire js-beautify; " +
		"general curl wget jq git python3 node perl ncat nc socat dig whois openssl gdb."
	const lists = " Wordlists: SecLists at /usr/share/seclists (e.g. Discovery/Web-Content/common.txt, Discovery/DNS/subdomains-top1million-5000.txt)."
	const android = " Android lab extras: apksigner zipalign aapt frida objection."
	switch {
	case strings.HasPrefix(image, "parrier-lab:"):
		return stock + lists + android
	case strings.HasPrefix(image, "parrier-sandbox:"):
		return stock + lists
	case image == "" || strings.HasPrefix(image, sandbox.ImageRepo+":"):
		return stock + lists
	}
	return ""
}
