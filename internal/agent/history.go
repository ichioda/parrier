package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cloudwego/eino/schema"

	"parrier/internal/report"
)

// agentHistoryFormat is our settled-transcript envelope version. The message
// payload is the Eino provider-neutral schema.Message shape; the lead history
// is seeded into the next process, worker/reviewer histories are audit state.
const agentHistoryFormat = 1

type agentHistoryFile struct {
	Format   int               `json:"format"`
	Messages []*schema.Message `json:"messages"`
}

// AgentHistoryPath is .state/agents/<safe>.history.json.
func AgentHistoryPath(stateDir, name string) string {
	return filepath.Join(stateDir, "agents", safeAgentFile(name)+".history.json")
}

// SaveAgentHistory writes a settled transcript atomically. System messages are
// omitted: the resumed agent gets the current instruction from its new
// ChatModelAgent, so replaying the old system prompt would duplicate it.
func SaveAgentHistory(path string, messages []*schema.Message) error {
	clean := make([]*schema.Message, 0, len(messages))
	for _, m := range messages {
		if m == nil || m.Role == schema.System {
			continue
		}
		clean = append(clean, m)
	}
	clean = trimUnpairedTail(clean)
	payload, err := json.MarshalIndent(agentHistoryFile{Format: agentHistoryFormat, Messages: clean}, "", "  ")
	if err != nil {
		return err
	}
	return report.AtomicWriteText(path, string(payload)+"\n")
}

// LoadAgentHistory reads a settled transcript. Missing means no history; a
// malformed or differently-versioned file is an error, never silently erased.
func LoadAgentHistory(path string) ([]*schema.Message, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var file agentHistoryFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("malformed agent history %s: %w", path, err)
	}
	if file.Format != agentHistoryFormat {
		return nil, fmt.Errorf("agent history %s is format %d, want %d", path, file.Format, agentHistoryFormat)
	}
	out := make([]*schema.Message, 0, len(file.Messages))
	for _, m := range file.Messages {
		if m != nil && m.Role != schema.System {
			out = append(out, m)
		}
	}
	return out, nil
}

// trimUnpairedTail drops a trailing assistant tool-call message whose tool
// results never arrived (budget/seize stopped the turn). Keeping it would make
// the resumed transcript non-canonical.
func trimUnpairedTail(messages []*schema.Message) []*schema.Message {
	for len(messages) > 0 {
		last := messages[len(messages)-1]
		if last.Role != schema.Assistant || len(last.ToolCalls) == 0 {
			break
		}
		ids := make(map[string]bool, len(last.ToolCalls))
		for _, call := range last.ToolCalls {
			ids[call.ID] = true
		}
		messages = messages[:len(messages)-1]
	}
	return messages
}

func writeAgentHistory(stateDir, name string, messages []*schema.Message) error {
	if stateDir == "" {
		return nil
	}
	return SaveAgentHistory(AgentHistoryPath(stateDir, name), messages)
}

func safeAgentFile(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "lead"
	}
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}
