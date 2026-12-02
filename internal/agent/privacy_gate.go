package agent

import (
	"context"
	"maps"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"

	"parrier/internal/privacy"
)

// The LLM privacy gateway wires one per-run vault into the two boundaries the
// context crosses:
//
//   - model in  (gateModel.prepare): every message content is masked, so the
//     provider never sees target hosts, emails, registered credentials — the
//     system prompt's target line included.
//   - tool dispatch (privacyTool): arguments are rehydrated so the tool acts
//     on real data, and the result is re-masked before it re-enters context.
//
// The model's own output is untouched on purpose: tool-call arguments the
// model writes carry placeholders, and those placeholders are exactly what
// gets rehydrated at dispatch — the model cannot smuggle a real value it was
// never shown.

// privacyTool wraps one InvokableTool at the dispatch boundary.
type privacyTool struct {
	next tool.InvokableTool
	vlt  *privacy.Vault
}

func newPrivacyTool(next tool.InvokableTool, v *privacy.Vault) tool.InvokableTool {
	return &privacyTool{next: next, vlt: v}
}

func (p *privacyTool) Info(ctx context.Context) (*schema.ToolInfo, error) {
	return p.next.Info(ctx)
}

func (p *privacyTool) InvokableRun(ctx context.Context, argumentsInJSON string, opts ...tool.Option) (string, error) {
	out, err := p.next.InvokableRun(ctx, p.vlt.Unmask(argumentsInJSON), opts...)
	if err != nil {
		return out, err // error text may echo real args; mask before it lands in context
	}
	return p.vlt.Mask(out), nil
}

// maskMessages applies the vault to every human-readable content slot of the
// request: system prompt, user messages, assistant history, tool results.
// Placeholders already present are stable (deterministic map), so re-masking
// history is a no-op for tokens and catches values that arrived unmasked.
func maskMessages(in []*schema.Message, v *privacy.Vault) []*schema.Message {
	if v == nil {
		return in
	}
	out := make([]*schema.Message, len(in))
	for i, m := range in {
		if m == nil || m.Content == "" {
			out[i] = m
			continue
		}
		// Copy the whole message so provider state rides along: Extra holds the
		// Anthropic thinking signature and cache breakpoint. Model-issued tool
		// calls carry placeholders already: correct as-is.
		c := *m
		c.Content = v.Mask(m.Content)
		c.Extra = maps.Clone(m.Extra)
		out[i] = &c
	}
	return out
}
