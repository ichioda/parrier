package tui

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"

	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"parrier/internal/llm"
)

// providerTemplate is one "connect a key" preset. Curated is the fallback list
// shown when the endpoint rejects /models — an honest label, not a claim that
// the ids exist: the coding-plan endpoints' /models behavior is unverified.
type providerTemplate struct {
	Name     string
	Protocol llm.Protocol
	BaseURL  string
	Curated  []string
}

// providerTemplates is the 7 built-in presets from the keymap overlay. Anthropic
// bases carry no /v1: llm.anthropicBase strips it, and the SDK appends
// "v1/messages" itself, so the canonical stored base is the bare host/path.
var providerTemplates = []providerTemplate{
	{
		Name: "DeepSeek (API Key)", Protocol: llm.ProtocolOpenAI,
		BaseURL: "https://api.deepseek.com/v1",
	},
	{
		Name: "OpenRouter", Protocol: llm.ProtocolOpenAI,
		BaseURL: "https://openrouter.ai/api/v1",
	},
	{
		Name: "Kimi (API Key)", Protocol: llm.ProtocolOpenAI,
		BaseURL: "https://api.moonshot.ai/v1",
	},
	{
		Name: "GLM (API Key)", Protocol: llm.ProtocolOpenAI,
		BaseURL: "https://open.bigmodel.cn/api/paas/v4",
	},
	{
		Name: "Anthropic (API Key)", Protocol: llm.ProtocolAnthropic,
		BaseURL: "https://api.anthropic.com",
		Curated: []string{"claude-sonnet-4-5", "claude-opus-4-1", "claude-haiku-4-5"},
	},
	{
		Name: "Kimi for Coding", Protocol: llm.ProtocolAnthropic,
		BaseURL: "https://api.kimi.ai/coding/",
		Curated: []string{"k3.1-pro", "k3.1-pro-highspeed", "k3", "k3-256k", "kimi-for-coding", "kimi-for-coding-highspeed"},
	},
	{
		Name: "GLM Coding Plan", Protocol: llm.ProtocolAnthropic,
		BaseURL: "https://open.bigmodel.cn/api/anthropic",
		Curated: []string{"glm-4.6", "glm-4.5-air", "glm-4.5-flash"},
	},
	{
		Name: "CommandCode (API Key)", Protocol: llm.ProtocolOpenAI,
		BaseURL: "https://api.commandcode.ai/provider/v1",
	},
	{
		Name: "OpenCode Zen (API Key)", Protocol: llm.ProtocolOpenAI,
		BaseURL: "https://opencode.ai/zen/v1",
		Curated: []string{"deepseek-v4-pro", "kimi-k2.6", "glm-5.2", "grok-build-0.1", "deepseek-v4-flash-free"},
	},
	{
		Name: "OpenCode Go (Subscription)", Protocol: llm.ProtocolOpenAI,
		BaseURL: "https://opencode.ai/zen/go/v1",
	},
	{
		Name: "Alibaba DashScope (API Key)", Protocol: llm.ProtocolOpenAI,
		BaseURL: "https://dashscope.aliyuncs.com/compatible-mode/v1",
		Curated: []string{"qwen3.8-max", "qwen-plus", "qwen-turbo", "qwen3-coder-plus"},
	},
	{
		Name: "NVIDIA NIM (API Key)", Protocol: llm.ProtocolOpenAI,
		BaseURL: "https://integrate.api.nvidia.com/v1",
	},
	{
		Name: "MiniMax (API Key)", Protocol: llm.ProtocolOpenAI,
		BaseURL: "https://api.minimax.io/v1",
		Curated: []string{"MiniMax-M3.1-Flash", "MiniMax-M3"},
	},
}

const (
	modelSourceFetched = "fetched"
	modelSourceCurated = "curated"
	connectRowKey      = "+ connect a provider"
)

// maskKey is the only rendering of an API key this package allows: first 3 +
// "…" + last 4. Anything shorter than 8 runes is masked outright — showing
// 3+4 of a 7-char string would print the whole secret.
func maskKey(key string) string {
	r := []rune(strings.TrimSpace(key))
	switch {
	case len(r) == 0:
		return "—"
	case len(r) < 8:
		return "…"
	}
	return string(r[:3]) + "…" + string(r[len(r)-4:])
}

// panelStage is the configurator's state machine.
type panelStage int

const (
	stageProfiles      panelStage = iota // saved profiles + the connect row
	stageTemplate                        // pick one of the 7 presets
	stageProtocol                        // dual-protocol presets: Anthropic vs OpenAI
	stageKey                             // API key entry (password echo)
	stageFetching                        // ListModels in flight after a connect
	stageFetchFailed                     // fetch failed; offer the curated fallback
	stageModels                          // filterable model picker
	stagePrices                          // price form for the selected profile
	stageRoles                           // role -> provider/model assignments
	stageRoleProviders                   // provider pick for one role
)

// priceFieldLabels is the form order; the store fields and the PARRIER_PRICE_*
// keys follow it.
var priceFieldLabels = []string{"input", "cached input", "output"}

// priceLabelW is the label column in the price form; the input width is
// computed against it so a row never tears the box open.
const priceLabelW = 14

// modelsFetchedMsg carries one async ListModels result back to the panel.
type modelsFetchedMsg struct {
	profileID string
	ids       []string
	err       error
}

// providersPanel is the Ctrl+K overlay. It owns the profile list while open and
// hands it back to the welcome model on close.
type providersPanel struct {
	store providerStore
	// fetch is llm.ListModels in production; tests swap it to avoid the wire.
	fetch func(ctx context.Context, baseURL, apiKey string, protocol llm.Protocol) ([]string, error)

	stage          panelStage
	profiles       []providerProfile
	selected       string
	roleModels     map[string]roleModelAssignment
	roleTarget     string // role being assigned; empty = ordinary default-model flow
	roleProvider   string // provider being used for a non-lead role
	posture        string
	privacy        bool           // carried through so a save here never resets it
	eng            engineSettings // carried through so a save here never resets it
	chosenTemplate int
	chosenProtocol llm.Protocol
	errText        string // status note: store/write/provider failures, shown verbatim

	cursor        int
	confirmDelete bool
	// hover is the hit id the pointer is over (set by the model's motion
	// handler); a hovered row underlines, foreground-only (§7).
	hover string

	key      textinput.Model
	filter   textinput.Model
	modelSel int

	// price form: one input per providerPrices field, edited for priceTarget.
	priceInput  textinput.Model
	priceCached textinput.Model
	priceOutput textinput.Model
	priceField  int
	priceTarget string

	pendingID string // profile the in-flight fetch belongs to
	refresh   bool   // fetch came from the list view, not the connect flow
	fetchErr  string
	busy      bool

	spinner spinner.Model
	theme   theme
	width   int
	closed  bool
	goTab   int // the /settings tab to open once this panel closes; -1 none
}

func newProvidersPanel(store providerStore, th theme) *providersPanel {
	p := &providersPanel{
		store:   store,
		fetch:   llm.ListModels,
		spinner: spinner.New(spinner.WithSpinner(spinner.Line)),
		theme:   th,
		width:   64,
		goTab:   -1,
	}
	p.key = textinput.New()
	p.key.Placeholder = "paste your API key"
	p.key.EchoMode = textinput.EchoPassword
	p.key.SetStyles(textinputStyles(th))
	p.filter = textinput.New()
	p.filter.Placeholder = "filter or type a model id"
	p.filter.SetStyles(textinputStyles(th))
	for _, in := range p.priceInputs() {
		in.Placeholder = "USD per MTok"
		in.SetStyles(textinputStyles(th))
	}
	p.setWidth(p.width)

	f, err := store.load()
	if err != nil {
		p.errText = err.Error()
		return p
	}
	p.profiles, p.selected = f.Profiles, f.Selected
	p.roleModels = copyRoleAssignments(f.RoleModels)
	p.posture = f.Posture
	p.privacy = f.Privacy
	p.eng = f.engineSettings
	if p.posture == "" {
		p.posture = "balanced"
	}
	return p
}

// setTheme rebuilds the panel's styles after a background flip.
func (p *providersPanel) setTheme(th theme) {
	p.theme = th
	p.key.SetStyles(textinputStyles(th))
	p.filter.SetStyles(textinputStyles(th))
	for _, in := range p.priceInputs() {
		in.SetStyles(textinputStyles(th))
	}
}

// setWidth resizes the box and keeps the inputs inside it. A row has p.width-6
// cells and the text input spends 2 of them on its prompt.
func (p *providersPanel) setWidth(w int) {
	p.width = w
	inner := max(w-8, 8)
	p.key.SetWidth(inner)
	p.filter.SetWidth(inner)
	// The price rows spend cells on a cursor prefix and a label column, so the
	// inputs are narrower than the full-width ones above.
	priceW := max(w-4-2-priceLabelW-2, 8)
	for _, in := range p.priceInputs() {
		in.SetWidth(priceW)
	}
}

// priceInputs is the form's field order, addressed by pointer so a keystroke
// lands on whichever one is focused.
func (p *providersPanel) priceInputs() []*textinput.Model {
	return []*textinput.Model{&p.priceInput, &p.priceCached, &p.priceOutput}
}

func textinputStyles(th theme) textinput.Styles {
	s := textinput.DefaultStyles(th.dark)
	s.Focused.Prompt = lipgloss.NewStyle()
	s.Blurred.Prompt = lipgloss.NewStyle()
	s.Cursor.Color = th.selected.GetForeground()
	s.Cursor.Shape = tea.CursorBar
	return s
}

// focus returns the blink kick for whichever input the stage uses.
func (p *providersPanel) focus() tea.Cmd {
	p.key.Blur()
	p.filter.Blur()
	for _, in := range p.priceInputs() {
		in.Blur()
	}
	switch p.stage {
	case stageKey:
		return tea.Batch(p.key.Focus(), textinput.Blink)
	case stageModels:
		return tea.Batch(p.filter.Focus(), textinput.Blink)
	case stagePrices:
		return tea.Batch(p.priceInputs()[p.priceField].Focus(), textinput.Blink)
	}
	return nil
}

// profileByID finds a saved profile; ok is false when it is gone.
func (p *providersPanel) profileByID(id string) (providerProfile, bool) {
	for _, pr := range p.profiles {
		if pr.ID == id {
			return pr, true
		}
	}
	return providerProfile{}, false
}

func (p *providersPanel) setProfile(pr providerProfile) {
	for i := range p.profiles {
		if p.profiles[i].ID == pr.ID {
			p.profiles[i] = pr
			return
		}
	}
	p.profiles = append(p.profiles, pr)
}

// persist writes the current list. A failure is surfaced, never swallowed:
// the operator has to know the key did not land on disk.
func (p *providersPanel) persist() {
	err := p.store.save(providerStoreFile{Selected: p.selected, Profiles: p.profiles, RoleModels: p.roleModels, Posture: p.posture, Privacy: p.privacy, engineSettings: p.eng})
	if err != nil {
		p.errText = err.Error()
		return
	}
	p.errText = ""
}

// fetchModels starts an async model listing for one profile. The spinner tick
// is returned so it only animates while something is actually in flight.
func (p *providersPanel) fetchModels(id string, refresh bool) tea.Cmd {
	pr, ok := p.profileByID(id)
	if !ok {
		return nil
	}
	base, key, proto := pr.BaseURL, pr.APIKey, llm.Protocol(pr.Protocol)
	fetch := p.fetch
	if fetch == nil {
		fetch = llm.ListModels
	}
	p.busy, p.pendingID, p.refresh = true, id, refresh
	if !refresh {
		// A refresh keeps the list on screen: its row shows the spinner.
		p.stage = stageFetching
	}
	return tea.Batch(p.spinner.Tick, func() tea.Msg {
		ids, err := fetch(context.Background(), base, key, proto)
		return modelsFetchedMsg{profileID: id, ids: ids, err: err}
	})
}

// update routes every message while the panel is open.
func (p *providersPanel) update(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case spinner.TickMsg:
		if !p.busy {
			return nil
		}
		var cmd tea.Cmd
		p.spinner, cmd = p.spinner.Update(msg)
		return cmd
	case modelsFetchedMsg:
		return p.applyModels(msg)
	case tea.PasteMsg:
		return p.forwardText(msg)
	case tea.KeyPressMsg:
		return p.handleKey(msg)
	}
	return nil
}

// forwardText hands a message to whichever input the current stage shows.
func (p *providersPanel) forwardText(msg tea.Msg) tea.Cmd {
	var cmd tea.Cmd
	switch p.stage {
	case stageKey:
		p.key, cmd = p.key.Update(msg)
	case stageModels:
		p.filter, cmd = p.filter.Update(msg)
	case stagePrices:
		in := p.priceInputs()[p.priceField]
		*in, cmd = in.Update(msg)
	}
	return cmd
}

func (p *providersPanel) applyModels(msg modelsFetchedMsg) tea.Cmd {
	p.busy = false
	if msg.err != nil {
		if p.refresh {
			// Keep the cached list: a failed refresh is not a reason to
			// forget which models this key used to serve.
			p.refresh, p.pendingID = false, ""
			p.errText = msg.err.Error()
			return nil
		}
		// pendingID stays set: the failed connect flow reads it back when the
		// operator chooses "save anyway with the curated list".
		p.stage = stageFetchFailed
		p.fetchErr = msg.err.Error()
		return nil
	}
	p.pendingID = ""
	pr, ok := p.profileByID(msg.profileID)
	if !ok {
		p.stage = stageProfiles
		return nil
	}
	pr.Models, pr.ModelSource = msg.ids, modelSourceFetched
	if pr.DefaultModel == "" && len(pr.Models) > 0 {
		pr.DefaultModel = pr.Models[0]
	}
	p.setProfile(pr)
	if p.roleTarget == "" || p.roleTarget == "lead" {
		p.selected = pr.ID
	}
	if p.refresh {
		// `r` refreshes the cache in place: stay on the list so the operator
		// can see the count, and keep the current default.
		p.refresh = false
		p.noteRefresh()
		p.persist()
		return nil
	}
	p.stage = stageModels
	p.modelSel = 0
	p.filter.SetValue("")
	p.persist()
	return p.focus()
}

func (p *providersPanel) handleKey(msg tea.KeyPressMsg) tea.Cmd {
	key := msg.Keystroke()
	if p.atTabLevel() {
		switch key {
		case "tab", "right":
			p.gotoTab(p.settingsTab() + 1)
			return nil
		case "shift+tab", "left":
			p.gotoTab(p.settingsTab() - 1)
			return nil
		}
	}

	// The key stage owns its keys apart from the two that navigate.
	switch p.stage {
	case stageKey:
		switch key {
		case "esc":
			p.stage, p.cursor = stageTemplate, p.chosenTemplate
			return p.focus()
		case "enter":
			return p.advanceText()
		}
		return p.forwardText(msg)
	case stageModels:
		return p.handleModelKey(msg, key)
	case stagePrices:
		return p.handlePriceKey(msg, key)
	}

	switch p.stage {
	case stageProfiles:
		return p.handleListKey(key)
	case stageRoles:
		return p.handleRolesKey(key)
	case stageRoleProviders:
		return p.handleRoleProvidersKey(key)
	case stageTemplate:
		return p.handleTemplateKey(key)
	case stageProtocol:
		return p.handleProtocolKey(key)
	case stageFetching:
		return nil
	case stageFetchFailed:
		switch key {
		case "s":
			return p.saveWithCurated()
		case "esc":
			p.stage, p.fetchErr, p.pendingID = stageProfiles, "", ""
			p.cursor = 0
			p.clampCursor()
		}
		return nil
	}
	return nil
}

func (p *providersPanel) handleListKey(key string) tea.Cmd {
	if p.confirmDelete {
		switch key {
		case "y":
			p.confirmDelete = false
			return p.deleteSelected()
		case "n", "esc":
			p.confirmDelete = false
		}
		return nil
	}
	switch key {
	case "esc":
		p.closed = true
	case "up":
		p.moveCursor(-1)
	case "down":
		p.moveCursor(1)
	case "enter":
		if p.cursor >= len(p.profiles) {
			p.stage, p.cursor = stageTemplate, 0
			return nil
		}
		return p.openProfile(p.profiles[p.cursor].ID)
	case "d":
		if p.cursor < len(p.profiles) {
			p.confirmDelete = true
		}
	case "p":
		if p.cursor < len(p.profiles) {
			return p.openPriceForm(p.profiles[p.cursor])
		}
	case "r":
		if p.cursor < len(p.profiles) {
			return p.fetchModels(p.profiles[p.cursor].ID, true)
		}
	}
	return nil
}

// openPriceForm opens the 3-field price editor for one profile, pre-filled from
// what the store already holds.
func (p *providersPanel) openPriceForm(pr providerProfile) tea.Cmd {
	p.priceTarget = pr.ID
	for i, in := range p.priceInputs() {
		in.SetValue(priceFieldValue(priceAt(pr.Prices, i)))
	}
	p.priceField = 0
	p.stage = stagePrices
	p.errText = ""
	return p.focus()
}

func (p *providersPanel) handlePriceKey(msg tea.KeyPressMsg, key string) tea.Cmd {
	switch key {
	case "esc":
		p.stage = stageProfiles
		p.cursor = 0
		p.clampCursor()
		return p.focus()
	case "tab", "down":
		p.priceField = (p.priceField + 1) % len(priceFieldLabels)
		return p.focus()
	case "shift+tab", "up":
		p.priceField = (p.priceField + len(priceFieldLabels) - 1) % len(priceFieldLabels)
		return p.focus()
	case "enter":
		return p.savePrices()
	}
	return p.forwardText(msg)
}

// savePrices validates all three fields, then persists. A blank field clears
// that rate; a fully blank form clears the profile's prices outright.
func (p *providersPanel) savePrices() tea.Cmd {
	pr, ok := p.profileByID(p.priceTarget)
	if !ok {
		p.stage = stageProfiles
		p.cursor = 0
		p.clampCursor()
		p.errText = "profile not found · prices not saved"
		return p.focus()
	}
	var rates [3]float64
	for i, in := range p.priceInputs() {
		v, err := parsePrice(in.Value())
		if err != nil {
			p.priceField = i
			p.errText = priceFieldLabels[i] + ": " + err.Error()
			return p.focus()
		}
		rates[i] = v
	}
	prices := &providerPrices{InputMtok: rates[0], CachedInputMtok: rates[1], OutputMtok: rates[2]}
	if prices.empty() {
		prices = nil // all three cleared: the profile is back to "unknown"
	}
	pr.Prices = prices
	p.setProfile(pr)
	p.stage = stageProfiles
	p.cursor = 0
	p.clampCursor()
	p.persist() // a store failure lands in errText and must not be overwritten
	if p.errText == "" {
		p.errText = "prices saved for " + pr.Label
	}
	return p.focus()
}

// parsePrice turns one form field into a rate: blank clears it, anything that is
// not a finite float ≥ 0 is rejected.
func parsePrice(raw string) (float64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, nil
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, errors.New("use a number ≥ 0, or leave blank to clear")
	}
	return v, nil
}

// priceFieldValue renders a stored rate back into its input: unknown is blank.
func priceFieldValue(v float64) string {
	if v <= 0 {
		return ""
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}

// priceAt reads field i of a price set; nil means nothing is known yet.
func priceAt(p *providerPrices, i int) float64 {
	if p == nil {
		return 0
	}
	switch i {
	case 0:
		return p.InputMtok
	case 1:
		return p.CachedInputMtok
	}
	return p.OutputMtok
}

// openProfile makes the profile the active selection and opens its models. With
// nothing cached it fetches first — the same path `r` uses.
func (p *providersPanel) openProfile(id string) tea.Cmd {
	p.selected = id
	pr, _ := p.profileByID(id)
	if len(pr.Models) == 0 {
		p.persist()
		return p.fetchModels(id, false)
	}
	p.stage = stageModels
	p.modelSel = 0
	p.filter.SetValue("")
	p.errText = ""
	p.persist()
	return p.focus()
}

func (p *providersPanel) deleteSelected() tea.Cmd {
	pr := p.profiles[p.cursor]
	out := p.profiles[:0]
	for _, x := range p.profiles {
		if x.ID != pr.ID {
			out = append(out, x)
		}
	}
	p.profiles = out
	if p.selected == pr.ID {
		p.selected = ""
	}
	p.clampCursor()
	p.persist()
	return nil
}

func (p *providersPanel) moveCursor(delta int) {
	n := len(p.profiles) + 1 // + the connect row
	if n <= 0 {
		return
	}
	p.cursor = (p.cursor + delta + n) % n
}

func (p *providersPanel) clampCursor() {
	n := len(p.profiles) + 1
	if p.cursor >= n {
		p.cursor = n - 1
	}
	if p.cursor < 0 {
		p.cursor = 0
	}
}

func (p *providersPanel) handleTemplateKey(key string) tea.Cmd {
	switch key {
	case "esc":
		p.stage, p.cursor = stageProfiles, 0
	case "up":
		p.cursor = (p.cursor - 1 + len(providerTemplates)) % len(providerTemplates)
	case "down":
		p.cursor = (p.cursor + 1) % len(providerTemplates)
	case "enter":
		tpl := providerTemplates[p.cursor]
		p.chosenTemplate = p.cursor
		p.chosenProtocol = tpl.Protocol
		if protos := p.templateSupports(); len(protos) > 1 {
			p.stage, p.cursor = stageProtocol, 0
			return nil
		}
		p.stage = stageKey
		p.key.SetValue("")
		return p.focus()
	}
	return nil
}

// advanceText saves the key as a profile named after its template and starts
// the key check. There is no naming step: a second key for the same provider
// gets a numbered name, which is all a name has to do here.
func (p *providersPanel) advanceText() tea.Cmd {
	if strings.TrimSpace(p.key.Value()) == "" {
		p.errText = "API key required"
		return nil
	}
	tpl := providerTemplates[p.chosenTemplate]
	label := p.uniqueLabel(tpl.Name)
	baseURL := tpl.BaseURL
	if p.chosenProtocol == llm.ProtocolAnthropic && tpl.Protocol == llm.ProtocolOpenAI {
		if ab := anthropicBaseFor(tpl.BaseURL); ab != "" {
			baseURL = ab
		}
	}
	pr := providerProfile{
		ID:       p.uniqueID(slug(label)),
		Label:    label,
		Protocol: string(p.chosenProtocol),
		BaseURL:  baseURL,
		APIKey:   strings.TrimSpace(p.key.Value()),
	}
	p.setProfile(pr)
	p.key.SetValue("") // the secret lives in the profile now, not in an input
	p.selected = pr.ID
	p.cursor = len(p.profiles) - 1
	p.stage = stageFetching
	p.fetchErr, p.errText = "", ""
	p.persist()
	return p.fetchModels(pr.ID, false)
}

// uniqueLabel numbers a repeated profile name: "DeepSeek (API Key) 2".
func (p *providersPanel) uniqueLabel(base string) string {
	taken := map[string]bool{}
	for _, pr := range p.profiles {
		taken[pr.Label] = true
	}
	label := base
	for n := 2; taken[label]; n++ {
		label = fmt.Sprintf("%s %d", base, n)
	}
	return label
}

func (p *providersPanel) templateIndex() int {
	if p.chosenTemplate >= 0 && p.chosenTemplate < len(providerTemplates) {
		return p.chosenTemplate
	}
	return 0
}

func (p *providersPanel) uniqueID(base string) string {
	if base == "" {
		base = "provider"
	}
	id, n := base, 2
	for {
		if _, ok := p.profileByID(id); !ok {
			return id
		}
		id = fmt.Sprintf("%s-%d", base, n)
		n++
	}
}

// saveWithCurated stores the preset's curated list after a failed fetch and
// moves on to the picker. The profile is already on disk, so this only replaces
// an empty model list.
func (p *providersPanel) saveWithCurated() tea.Cmd {
	pr, ok := p.profileByID(p.pendingOrDefault())
	if !ok && len(p.profiles) > 0 {
		pr = p.profiles[len(p.profiles)-1]
	}
	tpl, found := p.templateFor(pr)
	if !found {
		tpl = providerTemplates[p.templateIndex()]
	}
	pr.Models = append([]string(nil), tpl.Curated...)
	if len(pr.Models) > 0 {
		pr.ModelSource = modelSourceCurated
		if pr.DefaultModel == "" {
			pr.DefaultModel = pr.Models[0]
		}
	}
	p.setProfile(pr)
	p.selected = pr.ID
	p.stage = stageModels
	p.modelSel = 0
	p.filter.SetValue("")
	p.fetchErr = ""
	p.persist()
	return p.focus()
}

func (p *providersPanel) pendingOrDefault() string {
	if p.pendingID != "" {
		return p.pendingID
	}
	if p.cursor >= 0 && p.cursor < len(p.profiles) {
		return p.profiles[p.cursor].ID
	}
	return ""
}

// templateName resolves the preset a connect flow belongs to. After a failed
// fetch the cursor may have moved, so the profile's own base decides.
func (p *providersPanel) templateFor(pr providerProfile) (providerTemplate, bool) {
	for _, tpl := range providerTemplates {
		if tpl.BaseURL == pr.BaseURL {
			return tpl, true
		}
	}
	return providerTemplate{}, false
}

func (p *providersPanel) handleModelKey(msg tea.KeyPressMsg, key string) tea.Cmd {
	models := p.filteredModels()
	switch key {
	case "esc":
		if p.roleTarget != "" {
			p.stage, p.cursor = stageRoleProviders, 0
			return p.focus()
		}
		p.stage = stageProfiles
		p.cursor = 0
		p.clampCursor()
		return p.focus()
	case "up":
		if len(models) > 0 {
			p.modelSel = (p.modelSel - 1 + len(models)) % len(models)
		}
		return nil
	case "down":
		if len(models) > 0 {
			p.modelSel = (p.modelSel + 1) % len(models)
		}
		return nil
	case "enter":
		typed := strings.TrimSpace(p.filter.Value())
		choice := typed
		if len(models) > 0 && (typed == "" || containsFold(models[p.modelSel], typed)) {
			choice = models[p.modelSel]
		}
		return p.chooseModel(choice)
	}
	var cmd tea.Cmd
	cmd = p.forwardText(msg)
	if n := len(p.filteredModels()); p.modelSel >= n {
		p.modelSel = 0
	}
	return cmd
}

func (p *providersPanel) chooseModel(choice string) tea.Cmd {
	if p.roleTarget != "" {
		return p.chooseRoleModel(choice)
	}
	if choice == "" {
		p.errText = "pick a model"
		return nil
	}
	pr, ok := p.profileByID(p.selected)
	if !ok {
		if len(p.profiles) == 0 {
			p.errText = "no provider for this model"
			return nil
		}
		pr = p.profiles[len(p.profiles)-1]
		p.selected = pr.ID
	}
	pr.DefaultModel = choice
	p.setProfile(pr)
	p.stage = stageProfiles
	p.cursor = 0
	p.clampCursor()
	p.persist()
	p.closed = true
	return nil
}

// noteRefresh reports a successful listing without leaving the list view.
func (p *providersPanel) noteRefresh() {
	if pr, ok := p.profileByID(p.selected); ok {
		p.errText = fmt.Sprintf("%d models cached for %s", len(pr.Models), pr.Label)
	}
}

// filteredModels is the profile's model list narrowed by the filter substring.
func (p *providersPanel) filteredModels() []string {
	pr, ok := p.profileByID(p.modelProfileID())
	if !ok {
		return nil
	}
	q := strings.ToLower(strings.TrimSpace(p.filter.Value()))
	if q == "" {
		return pr.Models
	}
	out := make([]string, 0, len(pr.Models))
	for _, m := range pr.Models {
		if containsFold(m, q) {
			out = append(out, m)
		}
	}
	return out
}

func containsFold(s, sub string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(sub))
}

// slug turns a label into a stable id: lowercase alnum, single dashes.
func slug(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			dash = false
		case !dash && b.Len() > 0:
			b.WriteByte('-')
			dash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

// render draws the panel; no branch ever renders an API key, which is what
// keeps the secret out of any screen dump.
func (p *providersPanel) render() string {
	s, _ := p.draw()
	return s
}

// modelWindow is how many model rows the picker shows; a provider like
// OpenRouter lists hundreds, and the panel is an overlay, not a screen.
const modelWindow = 10

// draw renders the panel and records the clickable rows. The box carries a
// rounded border and one cell of padding on each side, so its content starts at
// box cell (2,1) — placeBox only adds the screen offset (see hits.go).
//
// One grammar for every stage: the tab bar, an optional status line, the
// stage's own content, one dim hint line. Nothing is said twice.
func (p *providersPanel) draw() (string, []hitRect) {
	st := p.theme
	inner := p.width - 4
	bar, rule, hits := settingsHeader(st, p.width, p.settingsTab())
	lines := []string{bar, rule}
	add := func(id, text string) {
		lines = append(lines, text)
		if id != "" {
			hits = append(hits, boxRow(id, len(lines)-1, inner))
		}
	}
	if p.errText != "" {
		for _, ln := range strings.Split(wrapLine(p.errText, max(inner, 16)), "\n") {
			lines = append(lines, st.styleWarn.Render(ln))
		}
	}
	lines = append(lines, "")
	hint := ""

	switch p.stage {
	case stageRoles:
		for i, c := range agentRoleContracts {
			label, inherited := p.roleRowLabel(c.ID)
			row := p.row(i == p.cursor, p.hover == hitProvRole+strconv.Itoa(i), padRight(c.ID, 10))
			if inherited && i != p.cursor {
				row += st.dim.Render(label)
			} else {
				row += st.body.Render(label)
			}
			add(hitProvRole+strconv.Itoa(i), row)
		}
		if p.cursor < len(agentRoleContracts) {
			lines = append(lines, "", p.muted(agentRoleContracts[p.cursor].Function))
		}
		hint = "enter assign · i use lead · ←→ tab · esc close"
	case stageRoleProviders:
		lines = append(lines, p.plain(p.roleTarget+" · pick a provider"), "")
		if len(p.profiles) == 0 {
			lines = append(lines, p.muted("no providers yet · connect one first"))
		}
		for i, pr := range p.profiles {
			add(hitProvRoleProvider+strconv.Itoa(i), p.row(i == p.cursor, p.hover == hitProvRoleProvider+strconv.Itoa(i), shortLabel(pr.Label)))
		}
		hint = "enter pick provider · esc back"
	case stageTemplate:
		lines = append(lines, p.plain("connect a provider"), "")
		for i, tpl := range providerTemplates {
			add(hitProvTemplate+strconv.Itoa(i), p.row(i == p.cursor, p.hover == hitProvTemplate+strconv.Itoa(i), shortLabel(tpl.Name)))
		}
		hint = "enter choose · esc back"
	case stageProtocol:
		tpl := providerTemplates[p.chosenTemplate]
		lines = append(lines, p.plain(shortLabel(tpl.Name)+" · choose an API protocol"), "")
		for i, proto := range p.templateSupports() {
			add(hitProvProtocol+strconv.Itoa(i), p.row(i == p.cursor, p.hover == hitProvProtocol+strconv.Itoa(i), protocolLabel(proto)))
		}
		hint = "enter choose · esc back"
	case stageKey:
		tpl := providerTemplates[p.chosenTemplate]
		lines = append(lines, p.plain(shortLabel(tpl.Name)+" · API key"), "", p.key.View(), "",
			p.muted("saved locally (0600) · never shown again"))
		hint = "enter connect · esc back"
	case stageFetching:
		lines = append(lines, p.fetchingLine())
		hint = "checking the key · up to 20s"
	case stageFetchFailed:
		lines = append(lines, st.styleErr.Render(p.plain("the provider rejected the key")))
		for _, ln := range strings.Split(wrapLine(p.fetchErr, max(inner, 16)), "\n") {
			lines = append(lines, p.muted(ln))
		}
		hint = "s save anyway and type a model id · esc back"
		pr, _ := p.profileByID(p.pendingOrDefault())
		if tpl, ok := p.templateFor(pr); ok && len(tpl.Curated) > 0 {
			hint = fmt.Sprintf("s use the %d suggested models · esc back", len(tpl.Curated))
		}
	case stageModels:
		pr, _ := p.profileByID(p.modelProfileID())
		heading := shortLabel(pr.Label) + " · choose a model"
		if p.roleTarget != "" {
			heading = p.roleTarget + " › " + shortLabel(pr.Label) + " · choose a model"
		}
		lines = append(lines, p.plain(heading), p.filter.View(), "")
		models := p.filteredModels()
		if len(models) == 0 {
			lines = append(lines, p.muted("no matches · enter uses your text"))
		}
		top := max(0, min(p.modelSel-modelWindow+1, len(models)-modelWindow))
		for i := top; i < min(top+modelWindow, len(models)); i++ {
			id := models[i]
			mark := "  "
			if id == pr.DefaultModel {
				mark = st.styleOK.Render("✓ ")
			}
			add(hitProvModel+strconv.Itoa(i), p.row(i == p.modelSel, p.hover == hitProvModel+strconv.Itoa(i), id)+" "+mark)
		}
		if more := len(models) - min(top+modelWindow, len(models)); more > 0 {
			lines = append(lines, p.muted(fmt.Sprintf("  ↓ %d more · type to filter", more)))
		}
		hint = "enter choose · esc back"
		if p.roleTarget != "" {
			hint = "enter assign to " + p.roleTarget + " · esc back"
		}
	case stagePrices:
		pr, _ := p.profileByID(p.priceTarget)
		lines = append(lines, p.plain(shortLabel(pr.Label)+" · USD per 1M tokens"), "")
		for i, label := range priceFieldLabels {
			prefix := "  "
			if i == p.priceField {
				prefix = st.selected.Render("› ")
			}
			add(hitProvPrice+strconv.Itoa(i), prefix+padRight(label, priceLabelW)+p.priceInputs()[i].View())
		}
		lines = append(lines, "", p.muted("all three set the budget cap · blank clears"))
		hint = "enter save · ↑↓ field · esc cancel"
	default:
		rows, rowHits := p.listRows(len(lines), inner)
		lines = append(lines, rows...)
		hits = append(hits, rowHits...)
		hint = "enter pick model · p prices · d delete · ←→ tab · esc close"
		if p.cursor >= len(p.profiles) {
			hint = "enter connect · ←→ tab · esc close"
		}
	}
	lines = append(lines, "", st.muted.Render(wrapLine(hint, max(inner, 16))))
	return st.box.Width(p.width).Render(lipgloss.JoinVertical(lipgloss.Left, lines...)), hits
}

// roleRowLabel is what a role runs on: the lead's own provider and model, an
// explicit assignment, or "same as lead" (inherited, drawn dim).
func (p *providersPanel) roleRowLabel(role string) (string, bool) {
	if role == "lead" {
		pr, ok := p.profileByID(p.selected)
		if !ok || pr.DefaultModel == "" {
			return "not set · pick on the providers tab", false
		}
		return shortLabel(pr.Label) + " · " + pr.DefaultModel, false
	}
	a, ok := p.roleModels[role]
	if !ok {
		return "same as lead", true
	}
	pr, found := p.profileByID(a.ProviderID)
	if !found || strings.TrimSpace(a.Model) == "" {
		return "needs assignment", false
	}
	return shortLabel(pr.Label) + " · " + a.Model, false
}

// protocolLabel names a wire protocol the way an operator thinks of it.
func protocolLabel(proto llm.Protocol) string {
	if proto == llm.ProtocolAnthropic {
		return "Anthropic Messages API"
	}
	return "OpenAI-compatible API"
}

// click is the mouse path for a row: the first click moves the cursor, the
// second runs the handler the enter key runs. One click never activates —
// opening a profile starts a model fetch on the wire.
func (p *providersPanel) click(id string) tea.Cmd {
	if n, ok := hitIndex(id, hitSetTab); ok {
		if p.atTabLevel() {
			p.gotoTab(n)
		}
		return nil
	}
	if handled, cmd := p.clickRole(id); handled {
		return cmd
	}
	switch {
	case strings.HasPrefix(id, hitProvRow):
		n, ok := hitIndex(id, hitProvRow)
		if !ok || p.stage != stageProfiles || n > len(p.profiles) {
			return nil
		}
		if p.cursor == n {
			return p.handleListKey("enter")
		}
		p.cursor, p.confirmDelete = n, false
	case strings.HasPrefix(id, hitProvProtocol):
		n, ok := hitIndex(id, hitProvProtocol)
		if !ok || p.stage != stageProtocol || n >= len(p.templateSupports()) {
			return nil
		}
		p.cursor = n
		return p.handleProtocolKey("enter")
	case strings.HasPrefix(id, hitProvTemplate):
		n, ok := hitIndex(id, hitProvTemplate)
		if !ok || p.stage != stageTemplate || n >= len(providerTemplates) {
			return nil
		}
		if p.cursor == n {
			return p.handleTemplateKey("enter")
		}
		p.cursor = n
	case strings.HasPrefix(id, hitProvModel):
		n, ok := hitIndex(id, hitProvModel)
		if !ok || p.stage != stageModels {
			return nil
		}
		models := p.filteredModels()
		if n >= len(models) {
			return nil
		}
		if p.modelSel == n {
			return p.chooseModel(models[n])
		}
		p.modelSel = n
	case strings.HasPrefix(id, hitProvPrice):
		n, ok := hitIndex(id, hitProvPrice)
		if !ok || p.stage != stagePrices || n >= len(priceFieldLabels) {
			return nil
		}
		p.priceField = n
		return p.focus()
	}
	return nil
}

// wheel scrolls the panel's list three rows a notch, wrapping like ↑↓.
func (p *providersPanel) wheel(delta int) {
	switch p.stage {
	case stageProfiles:
		p.cursor, p.confirmDelete = wrapIndex(p.cursor+delta, len(p.profiles)+1), false
	case stageTemplate:
		p.cursor = wrapIndex(p.cursor+delta, len(providerTemplates))
	case stageModels:
		if n := len(p.filteredModels()); n > 0 {
			p.modelSel = wrapIndex(p.modelSel+delta, n)
		}
	case stageRoles:
		p.cursor = wrapIndex(p.cursor+delta, len(agentRoleContracts))
	case stageRoleProviders:
		if len(p.profiles) > 0 {
			p.cursor = wrapIndex(p.cursor+delta, len(p.profiles))
		}
	}
}

// plain truncates a line to the panel's inner width. Everything rendered here
// goes through plain/muted/accent/row, so no stage can tear the box open.
func (p *providersPanel) plain(s string) string {
	return truncate(s, max(p.width-6, 8))
}

func (p *providersPanel) muted(s string) string { return p.theme.muted.Render(p.plain(s)) }

// accent renders "key label" with the key as plain text and the label accented.
func (p *providersPanel) accent(key, label string) string {
	return p.plain(key+" ") + p.theme.selected.Render(p.plain(label))
}

func (p *providersPanel) row(sel, hot bool, text string) string {
	text = truncate(text, max(p.width-6, 8))
	if sel {
		return p.theme.selected.Render("› " + text)
	}
	st := p.theme.base
	if hot {
		st = st.Underline(true) // hover: foreground-only (§7)
	}
	return "  " + st.Render(text)
}

// padRight pads s to w display cells with spaces.
func padRight(s string, w int) string {
	s = truncate(s, w)
	if gap := w - lipgloss.Width(s); gap > 0 {
		s += strings.Repeat(" ", gap)
	}
	return s
}

// listRows draws one line per profile — active mark, name, model, price —
// then the connect row. The key, endpoint and protocol are not shown: they
// were set once at connect time and are never what the operator is choosing.
func (p *providersPanel) listRows(top, innerW int) ([]string, []hitRect) {
	st := p.theme
	out := make([]string, 0, len(p.profiles)+2)
	var hits []hitRect
	if len(p.profiles) == 0 {
		out = append(out, st.dimItalic.Render("  no providers yet"), "")
	}
	nameW := 0
	for _, pr := range p.profiles {
		nameW = max(nameW, lipgloss.Width(shortLabel(pr.Label)))
	}
	nameW = min(nameW, max(innerW/3, 12))
	modelW := min(24, max(innerW-nameW-20, 8))
	for i, pr := range p.profiles {
		id := hitProvRow + strconv.Itoa(i)
		if p.confirmDelete && i == p.cursor {
			out = append(out, st.styleWarn.Render(p.plain(fmt.Sprintf("› delete %s? y / n", shortLabel(pr.Label)))))
			hits = append(hits, boxRow(id, top+len(out)-1, innerW))
			continue
		}
		mark := st.dim.Render("○ ")
		if pr.ID == p.selected {
			mark = st.styleOK.Render("● ")
		}
		name := padRight(shortLabel(pr.Label), nameW)
		model := st.body.Render(padRight(pr.DefaultModel, modelW))
		if pr.DefaultModel == "" {
			model = st.styleWarn.Render(padRight("no model", modelW))
		}
		price := st.dim.Render(p.priceTag(pr))
		if !pr.Prices.complete() {
			price = st.styleWarn.Render(p.priceTag(pr))
		}
		if p.busy && p.pendingID == pr.ID {
			price += " " + p.spinner.View()
		}
		caret, nameSt := "  ", st.base
		if i == p.cursor {
			caret, nameSt = st.selected.Render("› "), st.selected
		} else if p.hover == id {
			nameSt = nameSt.Underline(true) // hover: foreground-only (§7)
		}
		out = append(out, caret+mark+nameSt.Render(name)+"  "+model+"  "+price)
		hits = append(hits, boxRow(id, top+len(out)-1, innerW))
	}
	connHot := p.cursor != len(p.profiles) && p.hover == hitProvRow+strconv.Itoa(len(p.profiles))
	out = append(out, p.row(p.cursor == len(p.profiles), connHot, connectRowKey))
	hits = append(hits, boxRow(hitProvRow+strconv.Itoa(len(p.profiles)), top+len(out)-1, innerW))
	return out, hits
}

// padLeft right-aligns a value inside a fixed-width column.
func padLeft(s string, w int) string {
	s = truncate(s, w)
	if gap := w - lipgloss.Width(s); gap > 0 {
		return strings.Repeat(" ", gap) + s
	}
	return s
}

func endpointHost(raw string) string {
	if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return raw
}

// priceTag is the row's price cell: input / output per 1M tokens, or what is
// missing. Cached input lives in the price form; it never decides a choice.
func (p *providersPanel) priceTag(pr providerProfile) string {
	switch {
	case pr.Prices.complete():
		return "$" + strconv.FormatFloat(pr.Prices.InputMtok, 'f', -1, 64) +
			" / $" + strconv.FormatFloat(pr.Prices.OutputMtok, 'f', -1, 64)
	case pr.Prices.partial():
		return "incomplete prices"
	}
	return "no prices"
}

func (p *providersPanel) fetchingLine() string {
	label := ""
	if pr, ok := p.profileByID(p.pendingID); ok {
		label = shortLabel(pr.Label)
	}
	return p.plain(fmt.Sprintf("%s checking the key with %s…", p.spinner.View(), label))
}

// wrapIndent folds s to width and indents every line, so a provider's raw error
// body stays readable without escaping the panel.
func wrapIndent(s string, width int) []string {
	if width < 8 {
		width = 8
	}
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return []string{"  " + truncate(s, width)}
	}
	var out []string
	line := "  "
	for _, f := range fields {
		if lipgloss.Width(line)+lipgloss.Width(f)+1 > width && strings.TrimSpace(line) != "" {
			out = append(out, line)
			line = "  "
		}
		line += f + " "
	}
	return append(out, strings.TrimRight(line, " "))
}
