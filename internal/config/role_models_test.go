package config

import "testing"

func TestRoleModelsLoadJSON(t *testing.T) {
	settings, err := Load(func(key string) string {
		if key == "PARRIER_ROLE_MODELS" {
			return `{"recon":{"model":"cheap-x","base_url":"https://cheap.example","protocol":"anthropic","api_key":"secret","input_mtok":0.2,"cached_input_mtok":0.02,"output_mtok":0.4}}`
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	got := settings.RoleModels["recon"]
	if got.Model != "cheap-x" || got.Protocol != "anthropic" || got.APIKey != "secret" || got.OutputMtok != 0.4 {
		t.Fatalf("role models=%+v", settings.RoleModels)
	}
	if _, err := Load(func(key string) string {
		if key == "PARRIER_ROLE_MODELS" {
			return `{"recon":`
		}
		return ""
	}); err == nil {
		t.Fatal("malformed role JSON must fail")
	}
}
