package harness

import "testing"

// TestSignedInChecksReadTheMeasuredWords: the codex and opencode checks match
// what each prints, measured on codex-cli 0.177.0 and opencode 1.18.35.
func TestSignedInChecksReadTheMeasuredWords(t *testing.T) {
	r, errs := Load()
	if len(errs) > 0 {
		t.Fatalf("load: %v", errs)
	}
	for _, c := range []struct {
		id, out string
		want    bool
	}{
		{"codex", "Not logged in\n", false},
		{"codex", "Logged in using ChatGPT\n", true},
		{"codex", "Logged in using an API key - sk-proj-***\n", true},
		{"opencode", "┌  Credentials ~/.local/share/opencode/auth.json\n│\n●  OpenCode api\n│\n└  1 credentials\n", true},
		{"opencode", "┌  Credentials ~/.local/share/opencode/auth.json\n│\n└  0 credentials\n", false},
	} {
		m := r.Lookup(c.id)
		if m == nil {
			t.Fatalf("no manifest %s", c.id)
		}
		got, ok := m.Launch.SignedIn([]byte(c.out))
		if !ok || got != c.want {
			t.Errorf("%s on %q = %v (check %v), want %v", c.id, c.out, got, ok, c.want)
		}
	}
}

// TestVersionKeepsTheNumber: the version is the first number on the first
// line of what each harness printed, measured 11 Dec 2026.
func TestVersionKeepsTheNumber(t *testing.T) {
	var l Launch
	for out, want := range map[string]string{
		"2.1.345 (Claude Code)\n": "2.1.345",
		"codex-cli 0.177.0\n":     "0.177.0",
		"Hermes Agent v1.0.1+240.g5c4ff01 (2026.9.24) · stable\nInstall: x\n": "v1.0.1+240.g5c4ff01",
		"crush version v1.0.0\n":  "v1.0.0",
		"no number here\n1.2.3\n": "",
	} {
		if got := l.Version([]byte(out)); got != want {
			t.Errorf("Version(%q) = %q, want %q", out, got, want)
		}
	}
}
