package tools

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"

	"parrier/internal/policy"
)

// Package jwttool: the jwt_tool wrapper. It stays OFFLINE by construction —
// decode a captured token, forge a local variant (alg:none, null signature,
// blank password), or run an offline dictionary crack of the HMAC secret.
// There is no request mode: every flag that would make jwt_tool reach a URL
// (-t/-rh/-rc/-M/-pc/-pv) is never emitted and the structured input has no
// field that could carry one, so the tool generates no target traffic. That
// is why the approval policy classifies it L0: sending a forged token at the
// target is a separate, gated step through http_request or the browser tool.

const (
	jwtDefaultTimeout = 120 * time.Second
	jwtMaxTimeout     = 600 * time.Second
	jwtMaxOutputBytes = 6 * 1024
	// jwtDefaultDict is a SecLists list present in parrier-sandbox:local.
	jwtDefaultDict = "/usr/share/seclists/Passwords/Common-Credentials/10-million-password-list-top-100000.txt"
)

// jwtShape matches a three-segment JWT (the third may be empty for an
// unsigned token). It is a structural check, not a validity check.
var jwtShape = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$`)

// jwtExploitChars are the offline -X attack letters this wrapper allows:
// a = alg:none, n = null signature, b = blank password. All forge a token
// locally; none sends a request.
var jwtExploitChars = map[rune]bool{'a': true, 'n': true, 'b': true}

// JWTToolInput is the jwt_tool argument schema.
type JWTToolInput struct {
	Token       string `json:"token" jsonschema:"description=The JWT to analyze: three base64url segments separated by dots"`
	Mode        string `json:"mode,omitempty" jsonschema:"description=decode (default: decode and basic checks), exploit (forge a local variant), or crack (offline dictionary attack on the HMAC secret)"`
	Exploit     string `json:"exploit,omitempty" jsonschema:"description=For mode=exploit: letters from a (alg:none), n (null signature), b (blank password), e.g. \"an\""`
	Dict        string `json:"dict,omitempty" jsonschema:"description=For mode=crack: absolute path to a wordlist under /usr/share/seclists/ or /workspace/ (defaults to a SecLists common-password list)"`
	TimeoutSecs int    `json:"timeout_secs,omitempty" jsonschema:"description=Wall-clock timeout in seconds (default 120, max 600)"`
}

// newJWTTool builds the jwt_tool wrapper. checker is accepted for signature
// consistency with the other sandbox tools; this tool makes no network call,
// so it is used only to keep the inputs free of anything URL-shaped.
func newJWTTool(runner ArgvRunner, checker *policy.Checker) (tool.InvokableTool, error) {
	return utils.InferTool("jwt_tool",
		"Analyze a captured JWT in the sandbox, OFFLINE. mode=decode decodes the header/payload and runs jwt_tool's basic checks; mode=exploit forges a local variant (alg:none, null signature, or blank password) without sending it anywhere; mode=crack runs an offline dictionary attack on the HMAC secret against a SecLists wordlist. It makes no network request — request modes are refused — so sending a forged token at the target is a separate step via http_request or the browser tool.",
		func(ctx context.Context, in *JWTToolInput) (string, error) {
			token := strings.TrimSpace(in.Token)
			if token == "" {
				return "", fmt.Errorf("token is required")
			}
			if strings.Contains(token, "://") || !jwtShape.MatchString(token) {
				return "", fmt.Errorf("token is not a JWT (expected three base64url segments separated by dots)")
			}

			argv := []string{token}
			mode := strings.ToLower(strings.TrimSpace(in.Mode))
			if mode == "" {
				mode = "decode"
			}
			switch mode {
			case "decode":
				// token alone: decode plus jwt_tool's own basic checks.
			case "exploit":
				attacks := strings.ToLower(strings.TrimSpace(in.Exploit))
				if attacks == "" {
					return "", fmt.Errorf("mode=exploit needs exploit letters from a, n, b")
				}
				for _, r := range attacks {
					if !jwtExploitChars[r] {
						return "", fmt.Errorf("unsupported exploit %q; allowed letters are a (alg:none), n (null signature), b (blank password)", string(r))
					}
				}
				argv = append(argv, "-X", attacks)
			case "crack":
				dict := strings.TrimSpace(in.Dict)
				if dict == "" {
					dict = jwtDefaultDict
				}
				if err := validJWTDict(dict); err != nil {
					return "", err
				}
				argv = append(argv, "-C", "-d", dict)
			default:
				return "", fmt.Errorf("unknown mode %q; use decode, exploit, or crack", in.Mode)
			}

			// Defensive: the structured input cannot carry a URL, but a checker
			// is wired through for parity with the other tools — a token that
			// somehow resolves to a banned host is refused rather than decoded.
			if checker != nil {
				if v := checker.CheckTargetString(token); v.Banned && !v.Exempt {
					return "", fmt.Errorf("the token references a restricted host and was not analyzed")
				}
			}

			timeout := jwtDefaultTimeout
			if in.TimeoutSecs > 0 {
				timeout = time.Duration(in.TimeoutSecs) * time.Second
			}
			if timeout > jwtMaxTimeout {
				timeout = jwtMaxTimeout
			}

			res, err := runner.ExecArgv(ctx, "jwt_tool", argv, timeout)
			if err != nil {
				if errors.Is(err, exec.ErrNotFound) || jwtNotInstalled(err.Error()) {
					return "", fmt.Errorf("jwt_tool is not installed or not on PATH in the sandbox image")
				}
				return "", withOutput(err, res.Output)
			}
			if res.ExitCode == 127 && jwtNotInstalled(res.Output) {
				return "", fmt.Errorf("jwt_tool is not installed or not on PATH in the sandbox image")
			}
			out := strings.TrimSpace(res.Output)
			if out == "" {
				return "(no output)", nil
			}
			if len(out) > jwtMaxOutputBytes {
				out = out[:jwtMaxOutputBytes] + "\n…(truncated)"
			}
			lead := "jwt_tool " + mode
			if res.ExitCode != 0 {
				lead += fmt.Sprintf(" (exit %d)", res.ExitCode)
			}
			return lead + ":\n" + out, nil
		})
}

// validJWTDict keeps the crack dictionary offline and inside known roots: a
// SecLists path or a file the agent wrote into the workspace. No URLs, no
// arbitrary host paths like /etc/passwd.
func validJWTDict(dict string) error {
	if strings.Contains(dict, "://") {
		return fmt.Errorf("dict must be a local path, not a URL")
	}
	if strings.HasPrefix(dict, "/usr/share/seclists/") || strings.HasPrefix(dict, "/workspace/") {
		return nil
	}
	return fmt.Errorf("dict must be an absolute path under /usr/share/seclists/ or /workspace/")
}

func jwtNotInstalled(msg string) bool {
	if errors.Is(errors.New(msg), exec.ErrNotFound) {
		return true
	}
	m := strings.ToLower(msg)
	return strings.Contains(m, "not found") || strings.Contains(m, "cannot find") || strings.Contains(m, "executable file not found")
}
