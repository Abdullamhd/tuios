package harness

import (
	"slices"
	"testing"

	"tuios.dev/harness"
)

// TestAskMapsToEachHarnessOwnWay: permission mode ask gives each harness its
// own way to ask before acting, nothing for one that asks by default, and a
// refusal for one tuios knows no way for.
func TestAskMapsToEachHarnessOwnWay(t *testing.T) {
	r, errs := harness.Load()
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	for id, want := range map[string][]string{
		"claude-code": {"--permission-mode", "manual"},
		"codex":       {"--ask-for-approval", "on-request"},
		"gemini-cli":  {"--approval-mode", "default"},
		"hermes":      nil,
	} {
		got, err := LaunchArgs(r.Lookup(id), LaunchChoice{Permission: harness.AskPermission})
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%s ask = %v, %v; want %v", id, got, err, want)
		}
	}
	if _, err := LaunchArgs(r.Lookup("pi"), LaunchChoice{Permission: harness.AskPermission}); err == nil {
		t.Error("pi, which never asks, took ask")
	}
}
