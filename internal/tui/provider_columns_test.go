package tui

import (
	"strings"
	"testing"
)

// One line per profile: active mark, name, model, price. The key, endpoint
// and protocol are connect-time facts and stay off the list.
func TestProviderRowsShowOnlyWhatIsChosen(t *testing.T) {
	profiles := roleTestProfiles()
	profiles = append(profiles,
		providerProfile{ID: "dup-a", Label: "DeepSeek (API Key)", Protocol: "openai", BaseURL: "https://api.deepseek.com/v1", APIKey: "sk-1234567890", DefaultModel: "deepseek-flash"},
		providerProfile{ID: "dup-b", Label: "DeepSeek (API Key)", Protocol: "openai", BaseURL: "https://other.example/v1", APIKey: "sk-1234567890", DefaultModel: ""},
	)
	p := newProvidersPanel(providerStore{}, newTheme(true))
	p.profiles, p.selected = profiles, "dup-a"
	p.setWidth(150)
	text := stripANSI(p.render())
	t.Logf("provider dump=%q", text)
	for _, want := range []string{"● DeepSeek", "deepseek-flash", "no model", "$1 / $2", "no prices", "enter pick model"} {
		if !strings.Contains(text, want) {
			t.Fatalf("provider rows missing %q:\n%s", want, text)
		}
	}
	for _, gone := range []string{"sk-", "endpoint", "api.deepseek.com", "other.example", "cached", "(API Key)"} {
		if strings.Contains(text, gone) {
			t.Fatalf("provider rows still show %q:\n%s", gone, text)
		}
	}
}
