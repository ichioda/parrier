package privacy

import (
	"strings"
	"testing"
)

func TestMaskDeterministicAndReversible(t *testing.T) {
	v := NewVault()
	in := "scan api.example.com and 192.0.2.5 then mail ops@example.com from https://api.example.com:2087/api/"
	m1 := v.Mask(in)
	m2 := v.Mask(in)
	if m1 != m2 {
		t.Fatalf("masking is not deterministic:\n%s\n%s", m1, m2)
	}
	if strings.Contains(m1, "api.example.com") || strings.Contains(m1, "192.0.2.5") || strings.Contains(m1, "ops@example.com") {
		t.Fatalf("real values leaked to the model: %q", m1)
	}
	for _, tok := range []string{"DOMAIN_1", "IP_1", "EMAIL_1"} {
		if !strings.Contains(m1, tok) {
			t.Fatalf("expected %s in %q", tok, m1)
		}
	}
	// Path and port survive: the model still reasons about routes.
	if !strings.Contains(m1, ":2087/api/") {
		t.Fatalf("path shape lost: %q", m1)
	}
	back := v.Unmask(m1)
	for _, want := range []string{"api.example.com", "192.0.2.5", "ops@example.com"} {
		if !strings.Contains(back, want) {
			t.Fatalf("unmask lost %s: %q", want, back)
		}
	}
}

func TestRegisteredValuesWinAndCredentialsAreRegisterOnly(t *testing.T) {
	v := NewVault()
	tok := v.Register("aabbccddeeff0011", string(Cred))
	if tok != "CRED_101" {
		t.Fatalf("first cred token = %q", tok)
	}
	again := v.Register("aabbccddeeff0011", string(Cred))
	if again != tok {
		t.Fatalf("re-register minted a second token: %q vs %q", again, tok)
	}
	out := v.Mask("Authorization: Bearer aabbccddeeff0011")
	if strings.Contains(out, "53bf23") {
		t.Fatalf("registered credential leaked: %q", out)
	}
	if !strings.Contains(out, tok) {
		t.Fatalf("credential token missing: %q", out)
	}
	// Credentials are never pattern-detected: an unregistered hex secret stays
	// real — the operator registers secrets by policy, not by regex.
	if m := v.Mask("deadbeefcafe1234"); m != "deadbeefcafe1234" {
		t.Fatalf("unregistered secret was pattern-masked: %q", m)
	}
}

func TestInventedTokenPassesThroughUnchanged(t *testing.T) {
	v := NewVault()
	v.Mask("host api.example.com") // mints DOMAIN_101 only
	out := v.Unmask("connect to DOMAIN_999 now")
	if out != "connect to DOMAIN_999 now" {
		t.Fatalf("model-invented token must never fabricate a value: %q", out)
	}
}

func TestVersionNumbersAreNotIPs(t *testing.T) {
	v := NewVault()
	out := v.Mask("frida-server 17.10.1 on okhttp 4.12.0")
	if strings.Contains(out, "IP_") {
		t.Fatalf("version fragments masked as IPs: %q", out)
	}
}

func TestAnsiStrippedBeforeDetection(t *testing.T) {
	v := NewVault()
	out := v.Mask("\x1b[32mapi.example.com\x1b[0m ready")
	if strings.Contains(out, "api.example.com") || !strings.Contains(out, "DOMAIN_") {
		t.Fatalf("ANSI-glued value escaped masking: %q", out)
	}
}

func TestConcurrentUse(t *testing.T) {
	v := NewVault()
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			for j := 0; j < 200; j++ {
				m := v.Mask("hit api.example.com and admin@example.com")
				v.Unmask(m)
			}
			done <- struct{}{}
		}()
	}
	for i := 0; i < 8; i++ {
		<-done
	}
	if v.Size() != 2 {
		t.Fatalf("racing masks minted duplicates: vault size %d", v.Size())
	}
}
