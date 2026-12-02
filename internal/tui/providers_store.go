package tui

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// providerPrices are per-million-token prices, edited in the provider panel
// (`p` on a profile) and forwarded as PARRIER_PRICE_* at launch. A zero rate
// means unknown: omitempty cannot tell 0.00 from a blank field, and inventing
// a number would lie to the budget meter.
type providerPrices struct {
	InputMtok       float64 `json:"input_mtok,omitempty"`
	CachedInputMtok float64 `json:"cached_input_mtok,omitempty"`
	OutputMtok      float64 `json:"output_mtok,omitempty"`
}

func (p *providerPrices) empty() bool {
	return p == nil || (p.InputMtok <= 0 && p.CachedInputMtok <= 0 && p.OutputMtok <= 0)
}

// complete reports whether every billable rate is known. The engine refuses a
// budget>0 run on incomplete pricing (config_error), so this is the launch
// gate: anything less runs unbudgeted.
func (p *providerPrices) complete() bool {
	return p != nil && p.InputMtok > 0 && p.CachedInputMtok > 0 && p.OutputMtok > 0
}

// partial is some rates set but not all: shown honestly in the profile row and
// treated as unknown at launch.
func (p *providerPrices) partial() bool { return !p.empty() && !p.complete() }

// label is the profile row tag: input/cached/output, e.g. 0.27/0.07/1.1.
func (p *providerPrices) label() string {
	if p == nil {
		return ""
	}
	mtok := func(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }
	return mtok(p.InputMtok) + "/" + mtok(p.CachedInputMtok) + "/" + mtok(p.OutputMtok)
}

// providerProfile is one saved provider connection. APIKey is the only secret
// in this package: it is masked by maskKey everywhere it is rendered and never
// logged.
type providerProfile struct {
	ID           string          `json:"id"`
	Label        string          `json:"label"`
	Protocol     string          `json:"protocol"` // "openai" | "anthropic"
	BaseURL      string          `json:"base_url"`
	APIKey       string          `json:"api_key"`
	Models       []string        `json:"models,omitempty"`
	ModelSource  string          `json:"model_source,omitempty"` // "fetched" | "curated"
	DefaultModel string          `json:"default_model,omitempty"`
	Prices       *providerPrices `json:"prices,omitempty"`
}

// providerStoreFile is the on-disk shape:
//
//	{"selected": "id", "profiles": [...]}
type providerStoreFile struct {
	Selected   string                         `json:"selected,omitempty"`
	Profiles   []providerProfile              `json:"profiles"`
	RoleModels map[string]roleModelAssignment `json:"role_models,omitempty"`
	Posture    string                         `json:"posture,omitempty"` // quiet | balanced | loud
	// Privacy masks target data from the model provider (PARRIER_PRIVACY=mask).
	Privacy bool `json:"privacy,omitempty"`
	engineSettings
}

// engineSettings are the /settings panel's values, forwarded to the engine as
// env/flags. Empty/zero means "engine default": nothing is sent.
type engineSettings struct {
	TargetAllow  string `json:"target_allow,omitempty"`  // PARRIER_TARGET_ALLOW, comma list
	TargetBans   string `json:"target_bans,omitempty"`   // PARRIER_TARGET_BANS, comma list
	MaxTurns     int    `json:"max_turns,omitempty"`     // --max-turns
	MaxAgents    int    `json:"max_agents,omitempty"`    // PARRIER_MAX_CONCURRENT_AGENTS
	SandboxImage string `json:"sandbox_image,omitempty"` // PARRIER_SANDBOX_IMAGE
	// ReasoningEffort is the model's thinking effort: "" (auto), none, low,
	// medium, high, max — PARRIER_REASONING_EFFORT.
	ReasoningEffort string `json:"reasoning_effort,omitempty"`
}

// providerStore is a fixed path, so tests can point it at a temp dir and the
// real binary always uses ~/.parrier/providers.json.
type providerStore struct {
	path string
}

// storeError is the typed failure the panel shows verbatim. A corrupt store
// must never be silently replaced: the operator would lose every key without
// being told.
type storeError struct {
	path string
	err  error
}

func (e *storeError) Error() string {
	return fmt.Sprintf("provider store %s: %v", e.path, e.err)
}

func (e *storeError) Unwrap() error { return e.err }

// Path reports which file failed.
func (e *storeError) Path() string { return e.path }

// defaultProvidersPath is providers.json NEXT TO THE EXECUTABLE — a release
// folder carries its own config and keys, nothing global. Env wins (that is
// how the test suite stays hermetic), and a legacy ~/.parrier/providers.json
// migrates into the folder on first load so keys survive the switch.
func defaultProvidersPath() string {
	if p := strings.TrimSpace(os.Getenv("PARRIER_PROVIDERS_PATH")); p != "" {
		return p
	}
	if exe, err := os.Executable(); err == nil && strings.TrimSpace(exe) != "" {
		return filepath.Join(filepath.Dir(exe), "providers.json")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".parrier", "providers.json")
}

// legacyHomeProvidersPath is the pre-portable location.
func legacyHomeProvidersPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".parrier", "providers.json")
}

// migrateLegacyStore copies ~/.parrier/providers.json into the portable
// folder's path once, returning the bytes (nil = nothing to adopt).
func migrateLegacyStore(path string) []byte {
	// An explicit PARRIER_PROVIDERS_PATH means full manual control (and is how
	// the test suite stays hermetic): no silent adoption from the home dir.
	if strings.TrimSpace(os.Getenv("PARRIER_PROVIDERS_PATH")) != "" {
		return nil
	}
	legacy := legacyHomeProvidersPath()
	if legacy == "" || legacy == path {
		return nil
	}
	src, err := os.ReadFile(legacy)
	if err != nil || len(src) == 0 {
		return nil
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		return nil
	}
	return src
}

// load reads the store. A missing file is an empty store, not an error; an
// unreadable or undecodable file is a *storeError.
func (s providerStore) load() (providerStoreFile, error) {
	if s.path == "" {
		return providerStoreFile{}, nil
	}
	data, err := os.ReadFile(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		// First run from a portable folder: adopt the legacy ~/.parrier store
		// once, so the operator's keys survive the move. A failure to copy is
		// not fatal — the store just starts empty.
		if data = migrateLegacyStore(s.path); len(data) == 0 {
			return providerStoreFile{}, nil
		}
	} else if err != nil {
		return providerStoreFile{}, &storeError{path: s.path, err: err}
	}
	if strings.TrimSpace(string(data)) == "" {
		return providerStoreFile{}, nil
	}
	var f providerStoreFile
	if err := json.Unmarshal(data, &f); err != nil {
		// Migration: the first draft of this file was a bare profile array.
		var legacy []providerProfile
		if legacyErr := json.Unmarshal(data, &legacy); legacyErr == nil {
			return providerStoreFile{Profiles: legacy}, nil
		}
		return providerStoreFile{}, &storeError{path: s.path, err: fmt.Errorf("invalid JSON: %w", err)}
	}
	// Kimi for Coding left the moonshot platform: coding-plan keys are refused
	// on api.moonshot.ai. Rewrite stored profiles to the current gateway once
	// at load; the next save persists it.
	for i := range f.Profiles {
		if strings.TrimRight(f.Profiles[i].BaseURL, "/") == "https://api.moonshot.ai/anthropic" {
			f.Profiles[i].BaseURL = "https://api.kimi.ai/coding/"
		}
	}
	return f, nil
}

// save writes the store atomically (temp file + rename) so a crash mid-write
// cannot truncate the only copy of the operator's keys. The file is 0600.
func (s providerStore) save(f providerStoreFile) error {
	if s.path == "" {
		return errors.New("provider store: no path")
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return &storeError{path: s.path, err: err}
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return &storeError{path: s.path, err: err}
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".providers-*.json")
	if err != nil {
		return &storeError{path: s.path, err: err}
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return &storeError{path: s.path, err: err}
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return &storeError{path: s.path, err: err}
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return &storeError{path: s.path, err: err}
	}
	if err := tmp.Close(); err != nil {
		return &storeError{path: s.path, err: err}
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return &storeError{path: s.path, err: err}
	}
	return nil
}
