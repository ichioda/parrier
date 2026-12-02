package tui

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"parrier/internal/llm"
)

const testSecret = "sk-supersecretvalue1234"

func storeAt(t *testing.T) providerStore {
	t.Helper()
	return providerStore{path: filepath.Join(t.TempDir(), "providers.json")}
}

func sampleProfile() providerProfile {
	return providerProfile{
		ID:           "deepseek",
		Label:        "DeepSeek",
		Protocol:     "openai",
		BaseURL:      "https://api.deepseek.com/v1",
		APIKey:       testSecret,
		Models:       []string{"deepseek-chat", "deepseek-reasoner"},
		ModelSource:  modelSourceFetched,
		DefaultModel: "deepseek-chat",
	}
}

func TestProviderStoreRoundtrip(t *testing.T) {
	st := storeAt(t)
	in := providerStoreFile{Selected: "deepseek", Profiles: []providerProfile{sampleProfile()}}
	if err := st.save(in); err != nil {
		t.Fatalf("save: %v", err)
	}
	out, err := st.load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Fatalf("roundtrip mismatch:\n in = %#v\nout = %#v", in, out)
	}
	if out.Profiles[0].Prices != nil {
		t.Fatalf("a profile without saved prices must roundtrip as nil, got %#v", out.Profiles[0].Prices)
	}
}

func TestProviderStoreMissingFileIsEmpty(t *testing.T) {
	out, err := storeAt(t).load()
	if err != nil {
		t.Fatalf("missing store must not be an error: %v", err)
	}
	if len(out.Profiles) != 0 || out.Selected != "" {
		t.Fatalf("missing store = %#v, want empty", out)
	}
}

func TestProviderStoreCreatesFile0600(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("windows reports synthetic mode bits; the 0600 request is unverifiable here")
	}
	st := storeAt(t)
	if err := st.save(providerStoreFile{Profiles: []providerProfile{sampleProfile()}}); err != nil {
		t.Fatalf("save: %v", err)
	}
	fi, err := os.Stat(st.path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("perm = %o, want 0600", perm)
	}
	// No temp file may survive a successful write.
	entries, err := os.ReadDir(filepath.Dir(st.path))
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("store dir = %d entries, want just the store", len(entries))
	}
}

func TestProviderStoreCorruptIsTypedError(t *testing.T) {
	st := storeAt(t)
	if err := os.WriteFile(st.path, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	_, err := st.load()
	if err == nil {
		t.Fatal("corrupt store loaded without an error")
	}
	var se *storeError
	if !errors.As(err, &se) {
		t.Fatalf("error %T is not a *storeError: %v", err, err)
	}
	if se.Path() != st.path || !strings.Contains(err.Error(), st.path) {
		t.Fatalf("error does not name the file: %v", err)
	}
	// The panel is where an operator meets it: the message must reach the view.
	p := newProvidersPanel(st, newTheme(true))
	p.setWidth(120)
	// The panel wraps long temp paths, and where the break lands depends on the
	// path length: compare with whitespace normalized so the assertion checks
	// the message, not the line break.
	if flat := strings.Join(strings.Fields(p.render()), " "); !strings.Contains(flat, "invalid JSON") {
		t.Fatalf("panel hides the store error:\n%s", p.render())
	}
}

func TestProviderStoreMigratesBareArray(t *testing.T) {
	st := storeAt(t)
	legacy, err := json.Marshal([]providerProfile{sampleProfile()})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := os.WriteFile(st.path, legacy, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	out, err := st.load()
	if err != nil {
		t.Fatalf("legacy shape must load: %v", err)
	}
	if len(out.Profiles) != 1 || out.Profiles[0].ID != "deepseek" {
		t.Fatalf("migrated = %#v, want the deepseek profile", out.Profiles)
	}
	if out.Selected != "" {
		t.Fatalf("selected = %q, want empty for a legacy file", out.Selected)
	}
}

func TestMaskKey(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", "—"},
		{"sk-abcdefgh1234", "sk-…1234"},
		{"k-abcdefwxyz", "k-a…wxyz"},
		{"short", "…"},           // 5 runes: 3+4 would print it all
		{"1234567", "…"},         // 7 runes: boundary
		{"12345678", "123…5678"}, // 8 runes: first maskable length
	}
	for _, c := range cases {
		if got := maskKey(c.in); got != c.want {
			t.Fatalf("maskKey(%q) = %q, want %q", c.in, got, c.want)
		}
		if strings.Contains(maskKey(c.in), strings.TrimSpace(c.in)) && c.in != "" {
			t.Fatalf("maskKey(%q) leaks the key", c.in)
		}
	}
}

// The template table is the contract with the keymap overlay: exact protocols
// and bases, curated fallbacks only where the docs say so.
func TestProviderTemplatesMatchDocs(t *testing.T) {
	want := []struct {
		name     string
		protocol llm.Protocol
		base     string
	}{
		{"DeepSeek (API Key)", llm.ProtocolOpenAI, "https://api.deepseek.com/v1"},
		{"OpenRouter", llm.ProtocolOpenAI, "https://openrouter.ai/api/v1"},
		{"Kimi (API Key)", llm.ProtocolOpenAI, "https://api.moonshot.ai/v1"},
		{"GLM (API Key)", llm.ProtocolOpenAI, "https://open.bigmodel.cn/api/paas/v4"},
		{"Anthropic (API Key)", llm.ProtocolAnthropic, "https://api.anthropic.com"},
		{"Kimi for Coding", llm.ProtocolAnthropic, "https://api.kimi.ai/coding/"},
		{"GLM Coding Plan", llm.ProtocolAnthropic, "https://open.bigmodel.cn/api/anthropic"},
		{"CommandCode (API Key)", llm.ProtocolOpenAI, "https://api.commandcode.ai/provider/v1"},
		{"OpenCode Zen (API Key)", llm.ProtocolOpenAI, "https://opencode.ai/zen/v1"},
		{"OpenCode Go (Subscription)", llm.ProtocolOpenAI, "https://opencode.ai/zen/go/v1"},
		{"Alibaba DashScope (API Key)", llm.ProtocolOpenAI, "https://dashscope.aliyuncs.com/compatible-mode/v1"},
		{"NVIDIA NIM (API Key)", llm.ProtocolOpenAI, "https://integrate.api.nvidia.com/v1"},
		{"MiniMax (API Key)", llm.ProtocolOpenAI, "https://api.minimax.io/v1"},
	}
	if len(providerTemplates) != len(want) {
		t.Fatalf("templates = %d, want %d", len(providerTemplates), len(want))
	}
	for i, w := range want {
		got := providerTemplates[i]
		if got.Name != w.name || got.Protocol != w.protocol || got.BaseURL != w.base {
			t.Fatalf("template %d = %+v, want %s/%s/%s", i, got, w.name, w.protocol, w.base)
		}
		if got.Protocol == llm.ProtocolAnthropic && strings.HasSuffix(got.BaseURL, "/v1") {
			// llm.anthropicBase strips /v1; storing it would make the engine's
			// normalization load-bearing rather than idempotent.
			t.Fatalf("%s stores an anthropic base with /v1: %s", got.Name, got.BaseURL)
		}
	}
}

func TestCuratedFallbacks(t *testing.T) {
	want := map[string][]string{
		"Anthropic (API Key)":         {"claude-sonnet-4-5", "claude-opus-4-1", "claude-haiku-4-5"},
		"Kimi for Coding":             {"k3.1-pro", "k3.1-pro-highspeed", "k3", "k3-256k", "kimi-for-coding", "kimi-for-coding-highspeed"},
		"GLM Coding Plan":             {"glm-4.6", "glm-4.5-air", "glm-4.5-flash"},
		"OpenCode Zen (API Key)":      {"deepseek-v4-pro", "kimi-k2.6", "glm-5.2", "grok-build-0.1", "deepseek-v4-flash-free"},
		"Alibaba DashScope (API Key)": {"qwen3.8-max", "qwen-plus", "qwen-turbo", "qwen3-coder-plus"},
		"MiniMax (API Key)":           {"MiniMax-M3.1-Flash", "MiniMax-M3"},
	}
	for _, tpl := range providerTemplates {
		exp, ok := want[tpl.Name]
		if !ok {
			if len(tpl.Curated) != 0 {
				t.Fatalf("%s has an unexpected curated list: %#v", tpl.Name, tpl.Curated)
			}
			continue
		}
		if !reflect.DeepEqual(tpl.Curated, exp) {
			t.Fatalf("%s curated = %#v, want %#v", tpl.Name, tpl.Curated, exp)
		}
		delete(want, tpl.Name)
	}
	if len(want) != 0 {
		t.Fatalf("curated presets missing from the table: %#v", want)
	}
}

// keyMsg builds the v2 key message for a keystroke name used by these tests.
func keyMsg(k string) tea.KeyPressMsg {
	switch k {
	case "up":
		return tea.KeyPressMsg{Code: tea.KeyUp}
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown}
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEscape}
	case "ctrl+k":
		return tea.KeyPressMsg{Code: 'k', Mod: tea.ModCtrl}
	case "ctrl+d":
		return tea.KeyPressMsg{Code: 'd', Mod: tea.ModCtrl}
	case "tab":
		return tea.KeyPressMsg{Code: tea.KeyTab}
	case "ctrl+c":
		return tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
	}
	r := []rune(k)[0]
	return tea.KeyPressMsg{Code: r, Text: k}
}

// panelModel is a welcome model wired to a temp store, so no test touches
// ~/.parrier.
func panelModel(t *testing.T) *model {
	t.Helper()
	m := newModel(t.TempDir())
	m.providersPath = filepath.Join(t.TempDir(), "providers.json")
	m.profiles, m.selID = nil, "" // newModel may have read the developer's real store
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
	return m
}

// press sends keystrokes and returns the last command they produced.
func press(m *model, keys ...string) tea.Cmd {
	var last tea.Cmd
	for _, k := range keys {
		if _, cmd := m.Update(keyMsg(k)); cmd != nil {
			last = cmd
		}
	}
	return last
}

// fetchOf digs a modelsFetchedMsg out of a command tree. Spinner ticks are
// timer commands, not results, so they are ignored.
func fetchOf(cmd tea.Cmd) (modelsFetchedMsg, bool) {
	if cmd == nil {
		return modelsFetchedMsg{}, false
	}
	switch msg := cmd().(type) {
	case modelsFetchedMsg:
		return msg, true
	case tea.BatchMsg:
		for _, c := range msg {
			if m, ok := fetchOf(c); ok {
				return m, true
			}
		}
	}
	return modelsFetchedMsg{}, false
}

func TestPanelOpenCloseKeys(t *testing.T) {
	m := panelModel(t)
	if m.panel != nil {
		t.Fatal("panel open before /model")
	}
	m.ta.SetValue("/model")
	m.submit()
	if m.panel == nil {
		t.Fatal("/model did not open the panel")
	}
	if m.ta.Focused() {
		t.Fatal("prompt still focused behind the panel")
	}
	if m.panel.stage != stageProfiles {
		t.Fatalf("stage = %v, want the profile list", m.panel.stage)
	}
	if !strings.Contains(m.View().Content, "providers") || !strings.Contains(m.View().Content, connectRowKey) {
		t.Fatalf("panel view missing its header/connect row:\n%s", m.View().Content)
	}
	press(m, "esc")
	if m.panel != nil {
		t.Fatal("esc did not close the panel")
	}
	if !m.ta.Focused() {
		t.Fatal("the box did not regain focus after the panel")
	}
}

// driveConnect walks the connect flow from the connect row to the key entry of
// one template. The palette is the only way in (principle 3), so it drives it.
func driveConnect(t *testing.T, m *model, downs int) {
	t.Helper()
	m.ta.SetValue("/model")
	m.submit()
	if m.panel == nil {
		t.Fatal("/model did not open the panel")
	}
	press(m, "enter")
	if m.panel.stage != stageTemplate {
		t.Fatalf("stage = %v, want the template picker", m.panel.stage)
	}
	for range downs {
		press(m, "down")
	}
	press(m, "enter")
	if m.panel.stage != stageKey {
		t.Fatalf("stage = %v, want key entry", m.panel.stage)
	}
}

func TestPanelConnectFlowFetchesModels(t *testing.T) {
	m := panelModel(t)
	driveConnect(t, m, 0) // DeepSeek (openai)

	m.panel.fetch = func(context.Context, string, string, llm.Protocol) ([]string, error) {
		return []string{"deepseek-chat", "deepseek-reasoner"}, nil
	}
	// Paste must reach the password field.
	m.Update(tea.PasteMsg{Content: testSecret})
	if m.panel.key.Value() != testSecret {
		t.Fatalf("pasted key = %q", m.panel.key.Value())
	}
	// One enter: no naming step — the profile is named after its template.
	cmd := press(m, "enter")
	msg, ok := fetchOf(cmd)
	if !ok {
		t.Fatalf("enter on the key did not start a fetch (stage %v)", m.panel.stage)
	}
	m.Update(msg)
	if m.panel.stage != stageModels {
		t.Fatalf("stage = %v, want the model picker", m.panel.stage)
	}
	pr, ok := m.panel.profileByID("deepseek-api-key")
	if !ok {
		t.Fatalf("profile not saved: %#v", m.panel.profiles)
	}
	if pr.ModelSource != modelSourceFetched || len(pr.Models) != 2 {
		t.Fatalf("profile = %#v, want a fetched model list", pr)
	}
	if m.panel.key.Value() != "" {
		t.Fatal("the key is still sitting in the input after save")
	}
	// Second model, then Enter sets it as default and closes the panel.
	press(m, "down", "enter")
	if m.panel != nil {
		t.Fatal("panel stayed open after picking a model")
	}
	stored, err := (providerStore{path: m.providersPath}).load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if stored.Selected != pr.ID || stored.Profiles[0].DefaultModel != "deepseek-reasoner" {
		t.Fatalf("store = %#v, want reasoner selected", stored)
	}
	line := m.modelChoice()
	if !strings.Contains(line, "DeepSeek (API Key)") || !strings.Contains(line, "deepseek-reasoner") {
		t.Fatalf("welcome line = %q", line)
	}
}

func TestPanelConnectFlowCuratedFallback(t *testing.T) {
	m := panelModel(t)
	driveConnect(t, m, 4) // Anthropic (API Key)
	m.panel.fetch = func(context.Context, string, string, llm.Protocol) ([]string, error) {
		return nil, errors.New(`model listing https://api.anthropic.com/v1/models: 401 Unauthorized: {"error":"bad key"}`)
	}
	m.panel.key.SetValue("sk-ant-nope")
	cmd := press(m, "enter") // key -> fetch
	msg, ok := fetchOf(cmd)
	if !ok {
		t.Fatalf("no fetch started (stage %v)", m.panel.stage)
	}
	m.Update(msg)
	if m.panel.stage != stageFetchFailed {
		t.Fatalf("stage = %v, want the failure screen", m.panel.stage)
	}
	if !strings.Contains(m.View().Content, "401") || !strings.Contains(m.View().Content, `{"error":"bad key"}`) {
		t.Fatalf("verbatim provider error is not shown:\n%s", m.View().Content)
	}
	if !strings.Contains(m.View().Content, "suggested models") {
		t.Fatalf("no curated offer:\n%s", m.View().Content)
	}
	press(m, "s")
	if m.panel.stage != stageModels {
		t.Fatalf("stage = %v, want the picker over the curated list", m.panel.stage)
	}
	pr, _ := m.panel.profileByID("anthropic-api-key")
	if pr.ModelSource != modelSourceCurated {
		t.Fatalf("model_source = %q, want curated", pr.ModelSource)
	}
	if !reflect.DeepEqual(pr.Models, providerTemplates[4].Curated) {
		t.Fatalf("models = %#v, want the curated list", pr.Models)
	}
	press(m, "enter") // take the highlighted model
	if m.panel != nil {
		t.Fatal("panel stayed open")
	}
	if got := m.modelChoice(); !strings.Contains(got, "claude-sonnet-4-5") {
		t.Fatalf("welcome line = %q", got)
	}
}

func TestPanelRefreshKeepsModelsOnError(t *testing.T) {
	store := providerStore{path: filepath.Join(t.TempDir(), "providers.json")}
	if err := store.save(providerStoreFile{Selected: "deepseek", Profiles: []providerProfile{sampleProfile()}}); err != nil {
		t.Fatalf("save: %v", err)
	}
	p := newProvidersPanel(store, newTheme(true))
	p.fetch = func(context.Context, string, string, llm.Protocol) ([]string, error) {
		return nil, errors.New("model listing: 500 Internal Server Error")
	}
	cmd := p.handleListKey("r")
	if !p.busy {
		t.Fatal("refresh did not mark the panel busy")
	}
	msg, ok := fetchOf(cmd)
	if !ok {
		t.Fatal("refresh did not start a fetch")
	}
	p.update(msg)
	if p.busy {
		t.Fatal("panel still busy after the result")
	}
	if p.stage != stageProfiles {
		t.Fatalf("stage = %v, want to stay on the list", p.stage)
	}
	if len(p.profiles[0].Models) != 2 {
		t.Fatalf("refresh failure dropped the cached models: %#v", p.profiles[0].Models)
	}
	if !strings.Contains(p.render(), "500 Internal Server Error") {
		t.Fatalf("refresh error not shown:\n%s", p.render())
	}
}

func TestPanelDeleteProfile(t *testing.T) {
	store := providerStore{path: filepath.Join(t.TempDir(), "providers.json")}
	if err := store.save(providerStoreFile{Selected: "deepseek", Profiles: []providerProfile{sampleProfile()}}); err != nil {
		t.Fatalf("save: %v", err)
	}
	p := newProvidersPanel(store, newTheme(true))
	p.handleListKey("d")
	if !p.confirmDelete || !strings.Contains(p.render(), "y / n") {
		t.Fatalf("d did not ask for confirmation:\n%s", p.render())
	}
	p.handleListKey("n")
	if p.confirmDelete || len(p.profiles) != 1 {
		t.Fatal("n did not cancel the delete")
	}
	p.handleListKey("d")
	p.handleListKey("y")
	if len(p.profiles) != 0 || p.selected != "" {
		t.Fatalf("delete left %#v selected=%q", p.profiles, p.selected)
	}
	stored, err := store.load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(stored.Profiles) != 0 || stored.Selected != "" {
		t.Fatalf("store = %#v, want it empty", stored)
	}
}

// The wire path, exercised end to end through llm.ListModels against a local
// server: no live provider is contacted by the tests.
func TestPanelRefreshHitsHttptestServer(t *testing.T) {
	var gotPath, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth = r.URL.Path, r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"zeta"},{"id":"alpha"},{"id":"alpha"}]}`))
	}))
	defer srv.Close()

	pr := sampleProfile()
	pr.BaseURL, pr.Models = srv.URL, nil
	store := providerStore{path: filepath.Join(t.TempDir(), "providers.json")}
	if err := store.save(providerStoreFile{Profiles: []providerProfile{pr}}); err != nil {
		t.Fatalf("save: %v", err)
	}
	p := newProvidersPanel(store, newTheme(true))
	msg, ok := fetchOf(p.handleListKey("r"))
	if !ok {
		t.Fatal("no fetch started")
	}
	p.update(msg)
	if gotPath != "/models" {
		t.Fatalf("requested %q, want /models", gotPath)
	}
	if gotAuth != "Bearer "+testSecret {
		t.Fatalf("Authorization = %q", gotAuth)
	}
	got := p.profiles[0].Models
	if !reflect.DeepEqual(got, []string{"alpha", "zeta"}) {
		t.Fatalf("models = %#v, want sorted deduped ids", got)
	}
	if p.profiles[0].ModelSource != modelSourceFetched {
		t.Fatalf("model_source = %q", p.profiles[0].ModelSource)
	}
}

// Every panel stage and the welcome screen must render the key masked.
func TestNoSecretInAnyView(t *testing.T) {
	store := providerStore{path: filepath.Join(t.TempDir(), "providers.json")}
	if err := store.save(providerStoreFile{Selected: "deepseek", Profiles: []providerProfile{sampleProfile()}}); err != nil {
		t.Fatalf("save: %v", err)
	}
	p := newProvidersPanel(store, newTheme(true))
	stages := []panelStage{
		stageProfiles, stageTemplate, stageProtocol, stageKey,
		stageFetching, stageFetchFailed, stageModels, stagePrices,
	}
	for _, stage := range stages {
		p.stage = stage
		// Worst case: the raw key sits in the password input, and the stored
		// profile carries it too.
		p.key.SetValue(testSecret)
		p.fetchErr = "model listing https://api.anthropic.com/v1/models: 401 Unauthorized"
		p.errText = ""
		p.filter.SetValue("")
		out := p.render()
		if strings.Contains(out, testSecret) {
			t.Fatalf("stage %v renders the full key:\n%s", stage, out)
		}
		out = p.renderWithPicker()
		if strings.Contains(out, testSecret) {
			t.Fatalf("stage %v (picker render) leaks the key:\n%s", stage, out)
		}
	}
	p.key.SetValue("")

	m := panelModel(t)
	if err := (providerStore{path: m.providersPath}).save(providerStoreFile{
		Selected: "deepseek", Profiles: []providerProfile{sampleProfile()},
	}); err != nil {
		t.Fatalf("save: %v", err)
	}
	m.profiles, m.selID = []providerProfile{sampleProfile()}, "deepseek"
	openProviders(t, m)
	if strings.Contains(m.View().Content, testSecret) {
		t.Fatalf("panel view leaks the key:\n%s", m.View().Content)
	}
	press(m, "esc")
	welcome := m.View().Content
	if strings.Contains(welcome, testSecret) {
		t.Fatalf("welcome view leaks the key:\n%s", welcome)
	}
	if strings.Contains(welcome, "sk-") {
		t.Fatalf("welcome shows key material; the strip names the model only:\n%s", welcome)
	}
	if !strings.Contains(stripANSI(welcome), m.modelStrip()) {
		t.Fatalf("welcome strip does not name the model:\n%s", welcome)
	}
}

// A line wider than the box gets wrapped by lipgloss, which tears the border
// open. Every stage must stay inside p.width.
func TestPanelLinesFitWidth(t *testing.T) {
	store := providerStore{path: filepath.Join(t.TempDir(), "providers.json")}
	tpl := providerTemplates[6] // longest name + longest base
	profiles := []providerProfile{
		sampleProfile(),
		{
			ID: "glm", Label: tpl.Name, Protocol: string(tpl.Protocol), BaseURL: tpl.BaseURL,
			APIKey: "88888888888888888888888888888888", Models: tpl.Curated,
			ModelSource: modelSourceCurated, DefaultModel: tpl.Curated[0],
		},
	}
	if err := store.save(providerStoreFile{Selected: "glm", Profiles: profiles}); err != nil {
		t.Fatalf("save: %v", err)
	}
	for _, width := range []int{40, 56, 72, 76} {
		p := newProvidersPanel(store, newTheme(true))
		p.setWidth(width)
		p.selected = "glm"
		for _, stage := range []panelStage{stageProfiles, stageTemplate, stageProtocol, stageKey, stageFetchFailed, stageModels, stagePrices} {
			p.stage = stage
			p.priceTarget = "glm"
			p.fetchErr = "model listing https://open.bigmodel.cn/api/anthropic/v1/models: 401 Unauthorized: {" + `"error":"invalid_api_key"` + "}"
			for _, line := range strings.Split(p.render(), "\n") {
				if w := lipgloss.Width(line); w > width {
					t.Fatalf("stage %v at width %d: line is %d cells: %q", stage, width, w, line)
				}
			}
		}
	}
}

// renderWithPicker draws the model picker for the stored profile, so its model
// rows are covered too.
func (p *providersPanel) renderWithPicker() string {
	clone := *p
	clone.stage = stageModels
	clone.selected = "deepseek"
	return clone.render()
}

func TestWelcomeModelLineWithoutSelection(t *testing.T) {
	m := panelModel(t)
	if line := m.modelChoice(); !strings.Contains(line, "no model") {
		t.Fatalf("line = %q, want the honest no-provider state", line)
	}
	pr := sampleProfile()
	pr.DefaultModel = ""
	m.profiles, m.selID = []providerProfile{pr}, pr.ID
	line := m.modelChoice()
	if !strings.Contains(line, "no model") || !strings.Contains(line, pr.Label) {
		t.Fatalf("line = %q", line)
	}
	if strings.Contains(line, "sk-") {
		t.Fatalf("line = %q, the strip must never carry key material", line)
	}
}

// A typed model id wins when the filter matches nothing: the coding-plan
// endpoints that reject /models still leave a usable profile.
func TestPanelModelPickerAcceptsTypedID(t *testing.T) {
	store := providerStore{path: filepath.Join(t.TempDir(), "providers.json")}
	pr := sampleProfile()
	pr.Models = nil
	if err := store.save(providerStoreFile{Selected: pr.ID, Profiles: []providerProfile{pr}}); err != nil {
		t.Fatalf("save: %v", err)
	}
	p := newProvidersPanel(store, newTheme(true))
	p.stage, p.selected = stageModels, pr.ID
	p.focus() // the test enters the stage directly, so focus has to follow
	for _, r := range "kimi-k2-turbo" {
		p.handleKey(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	p.handleKey(tea.KeyPressMsg{Code: tea.KeyEnter})
	if !p.closed {
		t.Fatal("enter did not close the picker")
	}
	got, _ := store.load()
	if got.Selected != pr.ID || got.Profiles[0].DefaultModel != "kimi-k2-turbo" {
		t.Fatalf("store = %#v, want the typed id", got)
	}
}

func TestSlug(t *testing.T) {
	cases := map[string]string{
		"DeepSeek (API Key)": "deepseek-api-key",
		"Kimi for Coding":    "kimi-for-coding",
		"  GLM  ":            "glm",
		"!!":                 "",
	}
	for in, want := range cases {
		if got := slug(in); got != want {
			t.Fatalf("slug(%q) = %q, want %q", in, got, want)
		}
	}
}

// pricesModel is a welcome model whose store holds one profile, so the price
// form can be driven with real keystrokes.
func pricesModel(t *testing.T, pr providerProfile) *model {
	t.Helper()
	m := panelModel(t)
	if err := (providerStore{path: m.providersPath}).save(providerStoreFile{
		Selected: pr.ID, Profiles: []providerProfile{pr},
	}); err != nil {
		t.Fatalf("save: %v", err)
	}
	m.profiles, m.selID = []providerProfile{pr}, pr.ID
	return m
}

// openProviders is the palette door into the provider panel.
func openProviders(t *testing.T, m *model) {
	t.Helper()
	m.ta.SetValue("/model")
	m.submit()
	if m.panel == nil {
		t.Fatal("/model did not open the provider panel")
	}
}

// `p` on a selected profile opens the form pre-filled, and entering valid rates
// persists them; the row then shows them.
func TestPriceFormSavesValidRates(t *testing.T) {
	pr := sampleProfile()
	pr.Prices = &providerPrices{InputMtok: 0.27, CachedInputMtok: 0.07, OutputMtok: 1.1}
	m := pricesModel(t, pr)

	openProviders(t, m)
	press(m, "p")
	p := m.panel
	if p.stage != stagePrices {
		t.Fatalf("stage = %v, want the price form", p.stage)
	}
	want := []string{"0.27", "0.07", "1.1"}
	for i, in := range p.priceInputs() {
		if in.Value() != want[i] {
			t.Fatalf("field %d = %q, want %q (pre-filled from the profile)", i, in.Value(), want[i])
		}
	}

	// Edit the output rate: clear the field, walk focus onto it, type a new
	// one, save. Typing goes through the panel exactly as a keystroke does.
	p.priceInputs()[2].SetValue("")
	press(m, "down", "down")
	for _, k := range []string{"2", ".", "5", "0"} {
		press(m, k)
	}
	if got := p.priceInputs()[2].Value(); got != "2.50" {
		t.Fatalf("output field = %q, want the typed 2.50", got)
	}
	press(m, "enter")
	if p.stage != stageProfiles {
		t.Fatalf("stage = %v, want the list after a save", p.stage)
	}
	got, err := (providerStore{path: m.providersPath}).load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if p := got.Profiles[0].Prices; p == nil || p.OutputMtok != 2.5 || p.InputMtok != 0.27 {
		t.Fatalf("stored prices = %#v, want 0.27/0.07/2.5", p)
	}
	if !strings.Contains(m.View().Content, "$0.27 / $2.5") {
		t.Fatalf("profile row does not show the saved prices:\n%s", m.View().Content)
	}
}

// Invalid input is refused in place, with the offending field focused: nothing
// reaches the store.
func TestPriceFormRejectsInvalidInput(t *testing.T) {
	m := pricesModel(t, sampleProfile())
	openProviders(t, m)
	press(m, "p")
	p := m.panel
	for _, bad := range []string{"abc", "-1", "1.2.3"} {
		p.priceInputs()[0].SetValue(bad)
		press(m, "enter")
		if p.stage != stagePrices {
			t.Fatalf("%q: stage = %v, want the form still open", bad, p.stage)
		}
		if p.priceField != 0 || !strings.Contains(p.errText, "input") {
			t.Fatalf("%q: field = %d err = %q, want the input field flagged", bad, p.priceField, p.errText)
		}
	}
	got, _ := (providerStore{path: m.providersPath}).load()
	if got.Profiles[0].Prices != nil {
		t.Fatalf("rejected input still reached the store: %#v", got.Profiles[0].Prices)
	}

	// esc abandons the form without touching the store.
	p.priceInputs()[0].SetValue("9")
	press(m, "esc")
	if p.stage != stageProfiles {
		t.Fatalf("stage = %v after esc, want the list", p.stage)
	}
	if got, _ := (providerStore{path: m.providersPath}).load(); got.Profiles[0].Prices != nil {
		t.Fatalf("esc wrote prices: %#v", got.Profiles[0].Prices)
	}
}

// One or two rates are saved honestly as "partial" — and that is still unknown
// at launch.
func TestPriceFormPartialIsTreatedAsUnknown(t *testing.T) {
	m := pricesModel(t, sampleProfile())
	m.budget = defaultBudget
	openProviders(t, m)
	press(m, "p")
	p := m.panel
	p.priceInputs()[0].SetValue("0.27")
	press(m, "enter")

	got, _ := (providerStore{path: m.providersPath}).load()
	if prices := got.Profiles[0].Prices; !prices.partial() {
		t.Fatalf("stored prices = %#v, want partial", prices)
	}
	if !strings.Contains(m.View().Content, "incomplete prices") {
		t.Fatalf("row does not flag partial prices:\n%s", m.View().Content)
	}
	if m.capEffective() {
		t.Fatal("partial prices reported a usable cap")
	}
	cfg, err := m.runConfig(TargetResult{Target: "example.com", Mode: ModeWeb}, "")
	if err != nil {
		t.Fatalf("runConfig: %v", err)
	}
	if cfg.Budget != 0 || cfg.Prices != nil {
		t.Fatalf("run config = %#v, want unbudgeted with no price env", cfg)
	}
}

// Clearing all three fields removes the prices entirely.
func TestPriceFormClearAll(t *testing.T) {
	pr := sampleProfile()
	pr.Prices = &providerPrices{InputMtok: 1, CachedInputMtok: 0.5, OutputMtok: 2}
	m := pricesModel(t, pr)
	openProviders(t, m)
	press(m, "p")
	p := m.panel
	for _, in := range p.priceInputs() {
		in.SetValue("")
	}
	press(m, "enter")
	got, _ := (providerStore{path: m.providersPath}).load()
	if got.Profiles[0].Prices != nil {
		t.Fatalf("cleared prices = %#v, want nil", got.Profiles[0].Prices)
	}
	if strings.Contains(m.View().Content, "partial") || strings.Contains(m.View().Content, "0/0/0") {
		t.Fatalf("cleared row still shows a price tag:\n%s", m.View().Content)
	}
}

// The label format the row tag uses, and the completeness rules behind it.
func TestPriceLabelAndCompleteness(t *testing.T) {
	full := &providerPrices{InputMtok: 0.27, CachedInputMtok: 0.07, OutputMtok: 1.1}
	if got, want := full.label(), "0.27/0.07/1.1"; got != want {
		t.Fatalf("label = %q, want %q", got, want)
	}
	if !full.complete() || full.partial() || full.empty() {
		t.Fatalf("complete prices reported complete=%v partial=%v empty=%v", full.complete(), full.partial(), full.empty())
	}
	if (*providerPrices)(nil).complete() {
		t.Fatal("nil prices reported complete")
	}
	half := &providerPrices{InputMtok: 0.27}
	if half.complete() || !half.partial() || half.empty() {
		t.Fatalf("partial prices reported complete=%v partial=%v empty=%v", half.complete(), half.partial(), half.empty())
	}
	if zero := (&providerPrices{}); zero.complete() || zero.partial() || !zero.empty() {
		t.Fatalf("all-zero prices reported complete=%v partial=%v empty=%v", zero.complete(), zero.partial(), zero.empty())
	}
}

// parsePrice accepts decimal rates and blank, rejects anything else.
func TestParsePrice(t *testing.T) {
	ok := map[string]float64{"": 0, "0": 0, "0.27": 0.27, " 1.100 ": 1.1, "15": 15}
	for in, want := range ok {
		got, err := parsePrice(in)
		if err != nil || got != want {
			t.Fatalf("parsePrice(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"abc", "-1", "1.2.3", "NaN", "Inf", "$0.27"} {
		if _, err := parsePrice(bad); err == nil {
			t.Fatalf("parsePrice(%q) accepted garbage", bad)
		}
	}
}

// A dual-protocol template opens the protocol step BEFORE the key: picking
// Anthropic switches the saved base to the Messages root, OpenAI keeps the
// OpenAI one. The template list never splits one provider into two rows.
func TestDualProtocolTemplateStep(t *testing.T) {
	p := newProvidersPanel(providerStore{path: filepath.Join(t.TempDir(), "providers.json")}, newTheme(true))
	// CommandCode is dual-protocol (OpenAI chat + Anthropic Messages).
	idx := -1
	for i, tpl := range providerTemplates {
		if tpl.Name == "CommandCode (API Key)" {
			idx = i
		}
	}
	if idx < 0 {
		t.Fatal("no CommandCode template")
	}
	p.stage, p.cursor = stageTemplate, idx
	p.handleTemplateKey("enter")
	if p.stage != stageProtocol {
		t.Fatalf("stage = %d, want the protocol step", p.stage)
	}
	// Default cursor is OpenAI; down moves the highlight to Anthropic, and
	// enter commits that pick to the key stage.
	p.handleProtocolKey("down")
	p.handleProtocolKey("enter")
	if p.chosenProtocol != llm.ProtocolAnthropic {
		t.Fatalf("chosen = %s", p.chosenProtocol)
	}
	if p.stage != stageKey {
		t.Fatal("protocol pick did not advance to the key")
	}
	// The saved profile must carry the Anthropic base + protocol.
	p.key.SetValue("sk-test")
	p.advanceText() // key -> save
	pr := p.profiles[len(p.profiles)-1]
	if pr.Protocol != string(llm.ProtocolAnthropic) || pr.BaseURL != "https://api.commandcode.ai/provider" {
		t.Fatalf("saved = %s %s", pr.Protocol, pr.BaseURL)
	}
}

// The three new presets traverse the existing connect flow unchanged: no
// special protocol or persistence branch is required.
func TestNewProviderTemplatesConnectFlow(t *testing.T) {
	for _, name := range []string{"Alibaba DashScope (API Key)", "NVIDIA NIM (API Key)", "MiniMax (API Key)"} {
		t.Run(name, func(t *testing.T) {
			idx := -1
			var want providerTemplate
			for i, tpl := range providerTemplates {
				if tpl.Name == name {
					idx, want = i, tpl
				}
			}
			if idx < 0 {
				t.Fatalf("template %q not found", name)
			}
			store := storeAt(t)
			p := newProvidersPanel(store, newTheme(true))
			p.fetch = func(context.Context, string, string, llm.Protocol) ([]string, error) {
				return []string{"test-model"}, nil
			}
			p.stage, p.cursor = stageTemplate, idx
			p.handleTemplateKey("enter")
			if p.stage != stageKey {
				t.Fatalf("stage=%v, want key", p.stage)
			}
			p.key.SetValue(testSecret)
			p.advanceText() // key -> save + fetch
			if p.pendingID == "" {
				t.Fatal("profile was not saved before the fetch")
			}
			p.applyModels(modelsFetchedMsg{profileID: p.pendingID, ids: []string{"test-model"}})
			p.chooseModel("test-model")
			loaded, err := store.load()
			if err != nil || len(loaded.Profiles) != 1 {
				t.Fatalf("load=%+v err=%v", loaded, err)
			}
			got := loaded.Profiles[0]
			if got.BaseURL != want.BaseURL || got.Protocol != string(want.Protocol) || got.DefaultModel != "test-model" {
				t.Fatalf("saved profile=%+v", got)
			}
		})
	}
}
