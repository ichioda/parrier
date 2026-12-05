package tui

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/charmbracelet/x/ansi"
)

var workspacePrefixRe = regexp.MustCompile(`^(?:cd\s+(?:"/workspace(?:/[^"]*)?"|'/workspace(?:/[^']*)?'|/workspace(?:/[^;&\s]*)?)\s*(?:&&|;)\s*)+`)

// cleanShellCommand drops boilerplate leading `cd /workspace ... &&` or `;`
// prefixes so tool rows highlight the actual command being executed.
func cleanShellCommand(cmd string) string {
	stripped := strings.TrimSpace(workspacePrefixRe.ReplaceAllString(cmd, ""))
	if stripped == "" {
		return cmd
	}
	return stripped
}

// toolPhrase turns a tool call into what a person would say it did: a short
// verb and the one argument it acted on ("run" + the command, "GET" + the URL).
// The raw tool name stays in the expanded detail; the transcript row reads as
// an action, not an API identifier.
func toolPhrase(name string, args map[string]any) (verb, object string) {
	pick := func(keys ...string) string {
		for _, k := range keys {
			if v := argString(args[k]); v != "" {
				return v
			}
		}
		return ""
	}
	switch name {
	case "exec_command":
		return "run", cleanShellCommand(pick("command", "cmd"))
	case "session_start":
		return "open shell", pick("command")
	case "session_send":
		return "send", pick("input", "command")
	case "session_read":
		return "read shell", ""
	case "session_list":
		return "list shells", ""
	case "session_close":
		return "close shell", ""
	case "http_request":
		method := strings.ToUpper(pick("method"))
		if method == "" {
			method = "GET"
		}
		return method, pick("url")
	case "browser":
		if obj := browserArgs(args["args"]); obj != "" {
			return "browse", obj
		}
		if inner, ok := args["args"].(map[string]any); ok {
			return "browse", firstString(inner, "url", "action")
		}
		return "browse", pick("url")
	case "read_file":
		return "read", pick("path")
	case "write_file":
		return "write", pick("path")
	case "apply_patch":
		return "patch files", ""
	case "sqlmap":
		return "run sqlmap", pick("url")
	case "nuclei":
		return "run nuclei", pick("url")
	case "jwt_tool":
		return "analyze JWT", pick("mode")
	case "web_search":
		return "search web", quoted(pick("query"))
	case "cve_search":
		return "search CVEs", strings.TrimSpace(pick("product", "query") + " " + pick("version"))
	case "shodan_search":
		return "search Shodan", quoted(pick("query"))
	case "shodan_lookup":
		return "look up Shodan", pick("ip", "target", "query")
	case "net_exposure":
		return "check exposure", pick("target", "ip")
	case "load_skill":
		return "load skill", pick("name", "skill")
	case "search_skills":
		return "search skills", quoted(pick("query", "terms"))
	case "record_finding":
		return "record finding", pick("title", "id")
	case "record_lead":
		return "record lead", pick("title", "id")
	case "confirm_finding":
		return "confirm finding", pick("id", "finding_id")
	case "record_impact":
		return "record impact", pick("finding_id", "id")
	case "pursue_finding":
		return "pursue finding", pick("finding_id", "id")
	case "validate_finding":
		return "validate finding", pick("finding_id", "id")
	case "chain_propose":
		return "propose chains", ""
	case "delete_finding":
		return "delete finding", pick("id")
	case "record_coverage":
		return "record coverage", pick("area", "surface", "summary")
	case "compare_identities":
		return "compare identities", pick("url")
	case "identity_replay":
		return "replay identity", pick("url")
	case "spawn_agents":
		return "spawn agents", spawnNames(args["agents"])
	case "wait_agents":
		return "wait for agents", ""
	case "wait_for_workers":
		return "wait for workers", ""
	case "agent_finish":
		return "finish", ""
	case "finish_scan":
		return "finish scan", ""
	case "review_scan":
		return "review scan", ""
	case "submit_review":
		return "submit review", ""
	case "todo":
		return "update plan", pick("content", "action")
	case "notes":
		return "note", pick("note")
	case "apk_inspect":
		return "inspect APK", pick("path")
	case "apk_decompile":
		return "decompile APK", pick("path")
	case "hermes_decompile":
		return "decompile", pick("path")
	case "pull_apk":
		return "pull APK", pick("package")
	case "get_fresh_proxy":
		return "rotate proxy", ""
	case "setup_android_proxy":
		return "set device proxy", ""
	case "frida_script":
		obj := strings.TrimSpace(pick("mode") + " " + pick("pattern"))
		if obj == "" {
			obj = pick("target")
		}
		return "frida script", obj
	case "frida_search":
		return "search frida", quoted(pick("query"))
	case "frida_api_doc":
		return "frida doc", pick("name")
	case "frida_get_script":
		return "read frida script", pick("id")
	}
	if rest, ok := strings.CutPrefix(name, "frida_"); ok {
		return "frida " + strings.ReplaceAll(rest, "_", " "), pick("package", "target", "pattern")
	}
	if rest, ok := strings.CutPrefix(name, "proxy_"); ok {
		return "proxy " + strings.ReplaceAll(rest, "_", " "), pick("id", "url", "query")
	}
	if rest, ok := strings.CutPrefix(name, "probe_"); ok {
		return "probe " + strings.ReplaceAll(rest, "_", " "), pick("url", "target", "flow")
	}
	if rest, ok := strings.CutPrefix(name, "recon_"); ok {
		return "recon " + strings.ReplaceAll(rest, "_", " "), pick("url", "target")
	}
	// Unknown (future tools): the name in words, nothing guessed.
	if name == "" {
		return "tool", ""
	}
	return strings.ReplaceAll(name, "_", " "), ""
}

// argString is a scalar argument flattened to one line; maps and lists are
// not summarised here (the expanded view owns them).
func argString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.Join(strings.Fields(x), " ")
	case float64, int, int64, bool:
		return fmt.Sprint(x)
	}
	return ""
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v := argString(m[k]); v != "" {
			return v
		}
	}
	return ""
}

func quoted(s string) string {
	if s == "" {
		return ""
	}
	return `"` + s + `"`
}

// spawnNames lists spawn_agents' names: "recon, exploit".
func spawnNames(v any) string {
	list, ok := v.([]any)
	if !ok {
		return ""
	}
	var names []string
	for _, a := range list {
		if m, ok := a.(map[string]any); ok {
			if n := firstString(m, "name", "role"); n != "" {
				names = append(names, n)
			}
		}
	}
	return strings.Join(names, ", ")
}

// browserArgs joins the first two meaningful browser CLI arguments, skipping any
// explicit or auto-injected `--session <name>` / `--session=<name>` flag.
func browserArgs(v any) string {
	var raw []string
	switch x := v.(type) {
	case []any:
		for _, item := range x {
			if s := argString(item); s != "" {
				raw = append(raw, s)
			}
		}
	case []string:
		for _, item := range x {
			if s := strings.Join(strings.Fields(item), " "); s != "" {
				raw = append(raw, s)
			}
		}
	default:
		return ""
	}
	kept := make([]string, 0, 2)
	for i := 0; i < len(raw) && len(kept) < 2; i++ {
		if raw[i] == "--session" {
			i++
			continue
		}
		if strings.HasPrefix(raw[i], "--session=") {
			continue
		}
		kept = append(kept, raw[i])
	}
	return strings.Join(kept, " ")
}

// toolTitle is the styled phrase for a row: the verb bold in the body color,
// the object dim and masked, cut to fit `room` cells. Empty object = verb alone.
func toolTitle(th theme, name string, args map[string]any, room int) string {
	verb, object := toolPhrase(name, args)
	out := th.body.Bold(true).Render(verb)
	if object = maskSecrets(object); object != "" {
		if left := room - ansi.StringWidth(verb) - 2; left >= 6 {
			out += "  " + th.dim.Render(ansi.Truncate(object, left, "…"))
		}
	}
	return out
}
