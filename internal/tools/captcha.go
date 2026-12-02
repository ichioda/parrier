package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"
)

// CaptchaConfig configures the captcha tools over the anti-captcha wire
// protocol (createTask/getTaskResult/getBalance) shared by CapMonster Cloud
// and CapSolver.
type CaptchaConfig struct {
	APIKey  string
	BaseURL string
	Client  *http.Client
	getenv  func(string) string
	// pollInterval overrides the 2s getTaskResult cadence in tests.
	pollInterval time.Duration
}

const (
	captchaKeyEnv      = "PARRIER_CAPTCHA_KEY"
	captchaBaseEnv     = "PARRIER_CAPTCHA_BASE_URL"
	captchaDefaultBase = "https://api.capmonster.cloud"
	captchaProviders   = "providers: CapMonster Cloud (api.capmonster.cloud, default) or CapSolver (api.capsolver.com via PARRIER_CAPTCHA_BASE_URL)"
)

func (c CaptchaConfig) apiKey() string {
	if k := strings.TrimSpace(c.APIKey); k != "" {
		return k
	}
	if c.getenv != nil {
		return strings.TrimSpace(c.getenv(captchaKeyEnv))
	}
	return ""
}

func (c CaptchaConfig) baseURL() string {
	if b := strings.TrimRight(strings.TrimSpace(c.BaseURL), "/"); b != "" {
		return b
	}
	if c.getenv != nil {
		if b := strings.TrimRight(strings.TrimSpace(c.getenv(captchaBaseEnv)), "/"); b != "" {
			return b
		}
	}
	return captchaDefaultBase
}

func (c CaptchaConfig) notConfigured() string {
	return cveJSON(map[string]any{
		"success": false,
		"error":   "captcha solving not configured (set " + captchaKeyEnv + "; " + captchaProviders + ")",
	})
}

// CaptchaSolveInput is the captcha_solve schema.
type CaptchaSolveInput struct {
	TaskType   string         `json:"task_type" jsonschema:"description=Task type exactly as the provider documents it, e.g. RecaptchaV2Task, TurnstileTask, HCaptchaTaskProxyless, ImageToTextTask (CapMonster) or AntiTurnstileTaskProxyLess (CapSolver)"`
	WebsiteURL string         `json:"website_url,omitempty" jsonschema:"description=Full URL of the page showing the captcha (task field websiteURL)"`
	WebsiteKey string         `json:"website_key,omitempty" jsonschema:"description=Site key from the captcha widget (task field websiteKey)"`
	BodyB64    string         `json:"body_b64,omitempty" jsonschema:"description=Base64 captcha image, for ImageToTextTask (task field body)"`
	Extra      map[string]any `json:"extra,omitempty" jsonschema:"description=Extra task fields merged verbatim with vendor field names (e.g. userAgent, turnstileSubdomain, recaptchaDataSValue, proxyType); wins on collision"`
	WaitSecs   int            `json:"wait_secs,omitempty" jsonschema:"description=Max seconds to wait for the solution (1-300, default 120)"`
}

func newCaptchaSolveTool(cfg CaptchaConfig) (tool.InvokableTool, error) {
	return utils.InferTool("captcha_solve",
		"Solve a captcha through the configured provider (CapMonster Cloud or CapSolver). Use when a target blocks with a captcha challenge: HTTP 403 with a cf-mitigated header, a Cloudflare/Turnstile interstitial, or a reCAPTCHA/hCaptcha widget found during browser recon. Pick the task_type the provider documents, pass the widget sitekey and page URL, and merge vendor-specific task fields via extra. The call blocks polling until the solution is ready (default up to 120s) and returns the raw solution (gRecaptchaResponse, token, text, or cookies) plus its cost. Apply it in the same browser/request context: set the g-recaptcha-response textarea and submit for reCAPTCHA, the cf-turnstile-response form field for Turnstile; cookie solutions (e.g. cf_clearance) are bound to the User-Agent and IP of the solve task, so pass that exact userAgent via extra and reuse it for subsequent requests. Failures return success=false with the provider errorCode; not configured returns success=false naming "+captchaKeyEnv+".",
		func(ctx context.Context, in *CaptchaSolveInput) (string, error) {
			return captchaSolve(ctx, cfg, in)
		})
}

// CaptchaBalanceInput is the captcha_balance schema.
type CaptchaBalanceInput struct{}

func newCaptchaBalanceTool(cfg CaptchaConfig) (tool.InvokableTool, error) {
	return utils.InferTool("captcha_balance",
		"Check the balance (USD) of the configured captcha provider before spending on captcha_solve. Returns success=false when captcha solving is not configured ("+captchaKeyEnv+").",
		func(ctx context.Context, _ *CaptchaBalanceInput) (string, error) {
			return captchaBalance(ctx, cfg)
		})
}

func captchaSolve(ctx context.Context, cfg CaptchaConfig, in *CaptchaSolveInput) (string, error) {
	if cfg.apiKey() == "" {
		return cfg.notConfigured(), nil
	}
	taskType := strings.TrimSpace(in.TaskType)
	if taskType == "" {
		return "", fmt.Errorf("task_type is required")
	}
	task := map[string]any{"type": taskType}
	if u := strings.TrimSpace(in.WebsiteURL); u != "" {
		task["websiteURL"] = u
	}
	if k := strings.TrimSpace(in.WebsiteKey); k != "" {
		task["websiteKey"] = k
	}
	if b := strings.TrimSpace(in.BodyB64); b != "" {
		task["body"] = b
	}
	for k, v := range in.Extra {
		task[k] = v
	}
	wait := time.Duration(120) * time.Second
	if in.WaitSecs > 0 {
		wait = time.Duration(in.WaitSecs) * time.Second
	}
	if wait < time.Second {
		wait = time.Second
	}
	if wait > 300*time.Second {
		wait = 300 * time.Second
	}

	created, err := captchaCall(ctx, cfg, "createTask", map[string]any{"clientKey": cfg.apiKey(), "task": task})
	if err != nil {
		return cveJSON(map[string]any{"success": false, "error": "captcha createTask network error: " + err.Error()}), nil
	}
	if id, _ := created["errorId"].(float64); id != 0 {
		return cveJSON(map[string]any{"success": false, "error": captchaAPIError("createTask", created)}), nil
	}
	taskID, _ := created["taskId"].(float64)
	if taskID == 0 {
		return cveJSON(map[string]any{"success": false, "error": "captcha createTask returned no taskId"}), nil
	}

	poll := cfg.pollInterval
	if poll <= 0 {
		poll = 2 * time.Second
	}
	deadline := time.Now().Add(wait)
	for {
		select {
		case <-ctx.Done():
			return cveJSON(map[string]any{"success": false, "task_id": int64(taskID), "error": "captcha solve cancelled: " + ctx.Err().Error()}), nil
		case <-time.After(poll):
		}
		if time.Now().After(deadline) {
			break
		}
		result, err := captchaCall(ctx, cfg, "getTaskResult", map[string]any{"clientKey": cfg.apiKey(), "taskId": int64(taskID)})
		if err != nil {
			return cveJSON(map[string]any{"success": false, "task_id": int64(taskID), "error": "captcha getTaskResult network error: " + err.Error()}), nil
		}
		if id, _ := result["errorId"].(float64); id != 0 {
			// CAPTCHA_NOT_READY is the in-flight signal on anti-captcha-style
			// endpoints; CapMonster and CapSolver use status "processing".
			if code, _ := result["errorCode"].(string); code == "CAPTCHA_NOT_READY" {
				continue
			}
			return cveJSON(map[string]any{"success": false, "task_id": int64(taskID), "error": captchaAPIError("getTaskResult", result)}), nil
		}
		if status, _ := result["status"].(string); status == "ready" {
			out := map[string]any{"success": true, "task_id": int64(taskID), "status": "ready"}
			if cost, ok := result["cost"].(float64); ok {
				out["cost"] = cost
			}
			if solution, ok := result["solution"]; ok && solution != nil {
				out["solution"] = solution
			}
			return cveJSON(out), nil
		}
	}
	return cveJSON(map[string]any{"success": false, "task_id": int64(taskID), "error": fmt.Sprintf("captcha not solved within %s (task still processing)", wait)}), nil
}

func captchaBalance(ctx context.Context, cfg CaptchaConfig) (string, error) {
	if cfg.apiKey() == "" {
		return cfg.notConfigured(), nil
	}
	result, err := captchaCall(ctx, cfg, "getBalance", map[string]any{"clientKey": cfg.apiKey()})
	if err != nil {
		return cveJSON(map[string]any{"success": false, "error": "captcha getBalance network error: " + err.Error()}), nil
	}
	if id, _ := result["errorId"].(float64); id != 0 {
		return cveJSON(map[string]any{"success": false, "error": captchaAPIError("getBalance", result)}), nil
	}
	return cveJSON(map[string]any{"success": true, "balance": result["balance"], "base_url": cfg.baseURL()}), nil
}

func captchaAPIError(method string, payload map[string]any) string {
	code, _ := payload["errorCode"].(string)
	desc, _ := payload["errorDescription"].(string)
	msg := fmt.Sprintf("captcha provider rejected %s: %s", method, code)
	if desc != "" {
		msg += " (" + desc + ")"
	}
	return msg
}

// captchaCall posts one JSON method to the provider base URL and returns the
// decoded object, with solution kept raw.
func captchaCall(ctx context.Context, cfg CaptchaConfig, method string, body any) (map[string]any, error) {
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: 30 * time.Second}
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.baseURL()+"/"+method, strings.NewReader(string(payload)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", browserUserAgent)
	resp, err := cfg.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("invalid JSON response")
	}
	return out, nil
}
