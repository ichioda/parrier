package tui

import (
	"strings"

	tea "charm.land/bubbletea/v2"

	"parrier/internal/llm"
)

// templateSupports reports which wire protocols a preset offers on stageProtocol.
func (p *providersPanel) templateSupports() []llm.Protocol {
	tpl := providerTemplates[p.chosenTemplate]
	if tpl.Protocol == llm.ProtocolOpenAI && anthropicBaseFor(tpl.BaseURL) != "" {
		return []llm.Protocol{llm.ProtocolOpenAI, llm.ProtocolAnthropic}
	}
	return []llm.Protocol{tpl.Protocol}
}

// anthropicBaseFor maps an OpenAI-protocol base onto the same gateway's
// Anthropic Messages root (no trailing /v1 — the SDK appends it).
func anthropicBaseFor(openAIBase string) string {
	b := strings.TrimRight(strings.TrimSpace(openAIBase), "/")
	switch {
	case strings.HasSuffix(b, "api.commandcode.ai/provider/v1"):
		return "https://api.commandcode.ai/provider"
	case strings.HasSuffix(b, "api.moonshot.ai/v1"):
		return "https://api.moonshot.ai/anthropic"
	case strings.HasSuffix(b, "open.bigmodel.cn/api/paas/v4"):
		return "https://open.bigmodel.cn/api/anthropic"
	case strings.HasSuffix(b, "opencode.ai/zen/v1"):
		return "https://opencode.ai/zen"
	case strings.HasSuffix(b, "opencode.ai/zen/go/v1"):
		return "https://opencode.ai/zen/go"
	}
	return ""
}

func (p *providersPanel) handleProtocolKey(key string) tea.Cmd {
	switch key {
	case "esc":
		p.stage, p.cursor = stageTemplate, p.chosenTemplate
	case "up":
		p.cursor = (p.cursor - 1 + len(p.templateSupports())) % len(p.templateSupports())
	case "down":
		p.cursor = (p.cursor + 1) % len(p.templateSupports())
	case "enter":
		p.chosenProtocol = p.templateSupports()[p.cursor]
		p.stage = stageKey
		p.key.SetValue("")
		return p.focus()
	}
	return nil
}
