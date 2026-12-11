package harness

import (
	"slices"
	"testing"

	"tuios.dev/harness"
)

// TestAskMapsToEachHarnessOwnWay: permission mode ask gives each harness its
// own way to ask before every command and edit, and refuses one tuios knows
// no such way for: codex 0.177 offers only on-request (the model decides)
// and never, and hermes asks only for commands it thinks dangerous.
func TestAskMapsToEachHarnessOwnWay(t *testing.T) {
	r, errs := harness.Load()
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	for id, want := range map[string][]string{
		"claude-code": {"--permission-mode", "manual"},
		"gemini-cli":  {"--approval-mode", "default"},
		"opencode":    nil,
	} {
		got, err := LaunchArgs(r.Lookup(id), LaunchChoice{Permission: harness.AskPermission})
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%s ask = %v, %v; want %v", id, got, err, want)
		}
	}
	for _, id := range []string{"pi", "codex", "hermes"} {
		if _, err := LaunchArgs(r.Lookup(id), LaunchChoice{Permission: harness.AskPermission}); err == nil {
			t.Errorf("%s took ask, though tuios knows no way to make it ask before every command and edit", id)
		}
	}
}
