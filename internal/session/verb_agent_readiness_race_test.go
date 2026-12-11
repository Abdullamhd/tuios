package session

import (
	"os"
	"path/filepath"
	"testing"
)

// TestReadinessSignInChecksDoNotRaceTheList asks agent-readiness about
// claude-code, whose sign-in check runs on a goroutine of its own, and then
// about codex. The loop appends codex's row while claude-code's check is out.
// The check must write its answer without reading the list the loop is
// growing: under -race, a goroutine that reads it is a data race.
func TestReadinessSignInChecksDoNotRaceTheList(t *testing.T) {
	bin := t.TempDir()
	for name, script := range map[string]string{
		"claude": "#!/bin/sh\necho '{\"loggedIn\": true}'\n",
		"codex":  "#!/bin/sh\nexit 0\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	d := &Daemon{ctx: t.Context(), manager: NewManager(), agentMatcher: newAgentMatcher(nil)}
	ans, verr := d.readiness(nil, readinessParams{
		Harnesses: []string{"claude-code", "codex"},
		Env:       map[string]string{"PATH": bin},
	})
	if verr != nil {
		t.Fatalf("agent-readiness: %v", verr)
	}
	got := map[string]AgentReadiness{}
	for _, a := range ans.Agents {
		got[a.Harness] = a
	}
	if a := got["claude-code"]; !a.Installed || a.SignedIn != SignedInYes {
		t.Errorf("claude-code: installed %v, signed in %q, want installed and %q", a.Installed, a.SignedIn, SignedInYes)
	}
	if a, ok := got["codex"]; !ok || !a.Installed {
		t.Errorf("codex is not listed as installed: %+v", ans.Agents)
	}
}

// TestReadinessGivesVersionAndKeyNames: a row carries the harness's version
// from version_args and the key_env names, and codex's sign-in check reads
// its login status words.
func TestReadinessGivesVersionAndKeyNames(t *testing.T) {
	bin := t.TempDir()
	for name, script := range map[string]string{
		"claude":   "#!/bin/sh\ncase \"$1\" in --version) echo '2.1.345 (Claude Code)';; *) echo '{\"loggedIn\": false}';; esac\n",
		"codex":    "#!/bin/sh\ncase \"$1\" in --version) echo 'codex-cli 0.177.0';; *) echo 'Logged in using ChatGPT';; esac\n",
		"opencode": "#!/bin/sh\necho 1.18.35\n",
		"pi":       "#!/bin/sh\necho 1.9.1\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	d := &Daemon{ctx: t.Context(), manager: NewManager(), agentMatcher: newAgentMatcher(nil)}
	ans, verr := d.readiness(nil, readinessParams{Harnesses: []string{"claude-code", "codex", "opencode", "pi"}, Env: map[string]string{"PATH": bin}})
	if verr != nil {
		t.Fatalf("agent-readiness: %v", verr)
	}
	got := map[string]AgentReadiness{}
	for _, a := range ans.Agents {
		got[a.Harness] = a
	}
	if a := got["claude-code"]; a.Version != "2.1.345" || a.SignedIn != SignedInNo || len(a.KeyEnv) != 2 || a.KeyEnv[0] != "ANTHROPIC_API_KEY" {
		t.Errorf("claude-code = %+v", a)
	}
	if a := got["claude-code"]; a.Ask != "flag" || len(a.AskArgs) != 2 {
		t.Errorf("claude-code ask = %q %v, want flag with its args", a.Ask, a.AskArgs)
	}
	if a := got["opencode"]; a.Ask != "env" {
		t.Errorf("opencode ask = %q, want env", a.Ask)
	}
	if a := got["pi"]; a.Ask != "" {
		t.Errorf("pi ask = %q, want none", a.Ask)
	}
	if a := got["codex"]; a.Version != "0.177.0" || a.SignedIn != SignedInYes || len(a.KeyEnv) != 2 {
		t.Errorf("codex = %+v", a)
	}
}
