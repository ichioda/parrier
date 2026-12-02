package tui

import "testing"

func TestParseSlash(t *testing.T) {
	cases := []struct {
		in   string
		want slashCmd
		ok   bool
	}{
		{in: "/help", want: slashCmd{name: "help"}, ok: true},
		{in: "  /CLEAR  ", want: slashCmd{name: "clear"}, ok: true},
		{in: "/target 10.0.0.1 --mode web", want: slashCmd{name: "target", args: "10.0.0.1 --mode web"}, ok: true},
		{in: "/quit", want: slashCmd{name: "quit"}, ok: true},
		{in: "hello /help", ok: false},
		{in: "/", ok: false},
		{in: "", ok: false},
		{in: "audit the app", ok: false},
	}

	for _, tc := range cases {
		got, ok := parseSlash(tc.in)
		if ok != tc.ok {
			t.Fatalf("parseSlash(%q) ok = %v, want %v", tc.in, ok, tc.ok)
		}
		if ok && got != tc.want {
			t.Fatalf("parseSlash(%q) = %#v, want %#v", tc.in, got, tc.want)
		}
	}
}
