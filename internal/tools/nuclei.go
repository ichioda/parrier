package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"

	"parrier/internal/policy"
)

const (
	nucleiDefaultTimeout = 300
	nucleiMaxTimeout     = 900
	nucleiMaxHits        = 40
	nucleiRawCap         = 6 * 1024
)

var (
	nucleiTokenRe = regexp.MustCompile(`^[a-z0-9_-]+$`)
	nucleiSevs    = []string{"critical", "high", "medium", "low", "info", "unknown"}
)

// NucleiInput is the nuclei tool schema. There is deliberately no free-form
// args field: structured input prevents flag injection and code templates.
type NucleiInput struct {
	URL         string   `json:"url" jsonschema:"description=Target URL, e.g. https://target/"`
	Severity    string   `json:"severity,omitempty" jsonschema:"description=Comma list from info,low,medium,high,critical"`
	Tags        []string `json:"tags,omitempty" jsonschema:"description=Template tags such as cve, exposure, misconfig"`
	TemplateIDs []string `json:"template_ids,omitempty" jsonschema:"description=Specific template ids to run"`
	TimeoutSecs int      `json:"timeout_secs,omitempty" jsonschema:"description=Wall-clock timeout in seconds (default 300, max 900)"`
}

type nucleiHit struct {
	sev, id, at string
}

// nucleiList validates tokens; when sevOnly is set they must be a real severity.
func nucleiList(what string, vals []string, sevOnly bool) ([]string, error) {
	var out []string
	for _, v := range vals {
		v = strings.ToLower(strings.TrimSpace(v))
		if v == "" {
			continue
		}
		if !nucleiTokenRe.MatchString(v) {
			return nil, fmt.Errorf("invalid %s %q", what, v)
		}
		if sevOnly {
			ok := false
			for _, a := range nucleiSevs[:5] {
				ok = ok || a == v
			}
			if !ok {
				return nil, fmt.Errorf("invalid %s %q (use info,low,medium,high,critical)", what, v)
			}
		}
		out = append(out, v)
	}
	return out, nil
}

func newNucleiTool(runner ArgvRunner, checker *policy.Checker) (tool.InvokableTool, error) {
	return utils.InferTool("nuclei",
		"Run nuclei in the sandbox with forced JSONL output and bounded rate/concurrency. Templates are chosen only by severity, tags or template ids (no raw flags, no code-executing templates). Returns a severity-ranked hit list instead of raw output. Target bans apply. Hits are leads to confirm manually, not proven findings.",
		func(ctx context.Context, in *NucleiInput) (string, error) {
			target := strings.TrimSpace(in.URL)
			if target == "" {
				return "", fmt.Errorf("url is required")
			}
			if checker != nil {
				if v := checker.CheckTargetString(target); v.Banned && !v.Exempt {
					return "", fmt.Errorf("the target is restricted and was not scanned")
				}
			}
			sevs, err := nucleiList("severity", strings.Split(in.Severity, ","), true)
			if err != nil {
				return "", err
			}
			tags, err := nucleiList("tag", in.Tags, false)
			if err != nil {
				return "", err
			}
			ids, err := nucleiList("template id", in.TemplateIDs, false)
			if err != nil {
				return "", err
			}
			argv := []string{"-u", target, "-jsonl", "-silent", "-no-color", "-disable-update-check",
				"-rate-limit=50", "-c=25", "-timeout=10", "-retries=1"}
			for _, o := range []struct {
				flag string
				v    []string
			}{{"-severity", sevs}, {"-tags", tags}, {"-id", ids}} {
				if len(o.v) > 0 {
					argv = append(argv, o.flag, strings.Join(o.v, ","))
				}
			}
			secs := in.TimeoutSecs
			if secs <= 0 {
				secs = nucleiDefaultTimeout
			}
			if secs > nucleiMaxTimeout {
				secs = nucleiMaxTimeout
			}
			res, err := runner.ExecArgv(ctx, "nuclei", argv, time.Duration(secs)*time.Second)
			if errors.Is(err, exec.ErrNotFound) || res.ExitCode == 127 ||
				(err != nil && strings.Contains(strings.ToLower(err.Error()), "not found")) ||
				(res.ExitCode != 0 && strings.Contains(strings.ToLower(res.Output), "executable file not found")) {
				return "", fmt.Errorf("nuclei is not installed or not on PATH in the sandbox image")
			}
			if err != nil {
				return "", withOutput(err, res.Output)
			}
			return summarizeNuclei(res.Output), nil
		})
}

func summarizeNuclei(out string) string {
	var hits []nucleiHit
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var r struct {
			TemplateID  string `json:"template-id"`
			TemplateID2 string `json:"templateID"`
			Info        struct {
				Severity string `json:"severity"`
			} `json:"info"`
			MatchedAt string `json:"matched-at"`
			Host      string `json:"host"`
		}
		if json.Unmarshal([]byte(line), &r) != nil {
			continue
		}
		h := nucleiHit{strings.ToLower(r.Info.Severity), r.TemplateID, r.MatchedAt}
		if h.id == "" {
			h.id = r.TemplateID2
		}
		if h.at == "" {
			h.at = r.Host
		}
		if h.sev == "" {
			h.sev = "unknown"
		}
		if h.id != "" {
			hits = append(hits, h)
		}
	}
	if len(hits) == 0 {
		raw := strings.TrimSpace(out)
		if raw == "" {
			return "no nuclei matches"
		}
		if len(raw) > nucleiRawCap {
			raw = raw[:nucleiRawCap] + "\n...(truncated)"
		}
		return raw
	}
	rank := func(s string) int {
		for i, v := range nucleiSevs {
			if v == s {
				return i
			}
		}
		return len(nucleiSevs)
	}
	sort.SliceStable(hits, func(i, j int) bool { return rank(hits[i].sev) < rank(hits[j].sev) })
	counts := map[string]int{}
	for _, h := range hits {
		counts[h.sev]++
	}
	var parts []string
	for _, s := range nucleiSevs {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d hits: %s\n", len(hits), strings.Join(parts, ", "))
	for i, h := range hits {
		if i == nucleiMaxHits {
			fmt.Fprintf(&b, "+%d more\n", len(hits)-nucleiMaxHits)
			break
		}
		fmt.Fprintf(&b, "%s  %s  %s\n", h.sev, h.id, h.at)
	}
	return strings.TrimRight(b.String(), "\n")
}
