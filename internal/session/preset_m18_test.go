package session

import (
	"path/filepath"
	"testing"

	"github.com/Gaurav-Gosain/tuios/internal/config"
)

// TestAPresetBringsItsOwnEnvAccountAndSecretsOverALink: a preset is this
// machine's own config, so its env reaches the agent for a link caller,
// while the caller's own env stays refused; its secrets still need the
// secrets grant.
func TestAPresetBringsItsOwnEnvAccountAndSecretsOverALink(t *testing.T) {
	dir := t.TempDir()
	store, key := filepath.Join(dir, "state", "secrets.enc"), filepath.Join(dir, "config", "secrets.key")
	oldStore, oldKey := secretStoreFile, secretKeyFile
	secretStoreFile, secretKeyFile = func() string { return store }, func() string { return key }
	t.Cleanup(func() { secretStoreFile, secretKeyFile = oldStore, oldKey })

	d, sp := startTestDaemon(t)
	makeSessionWithWindow(t, d, "work")
	d.SetLinkPolicies(map[string]config.HostConfig{
		"desk":  {Allow: []string{"list", "open", "write"}},
		"vault": {Allow: []string{"list", "open", "write", "secrets"}},
	})
	result(t, callP(dialVerb(t, sp), t, "secret-set", map[string]any{"name": "FOUNDRY_KEY", "value": "abcdefgh"}))
	d.SetAgentPresets(map[string]config.AgentPreset{
		"foundry": {Agent: "sh", Args: []string{"-c", `echo "USE=$CLAUDE_CODE_USE_FOUNDRY RES=$ANTHROPIC_FOUNDRY_RESOURCE"; sleep 30`},
			Env: []string{"CLAUDE_CODE_USE_FOUNDRY=1", "ANTHROPIC_FOUNDRY_RESOURCE=my-res"}},
		"keyed": {Agent: "sh", Args: []string{"-c", `echo "KEYLEN=${#FOUNDRY_KEY}"; sleep 30`}, Secrets: []string{"FOUNDRY_KEY"}},
	})
	desk := d90Link(t, sp, "desk", true)
	local := dialVerb(t, sp)

	got := result(t, callP(desk, t, "start-agent", map[string]any{"session": "work", "preset": "foundry", "no_wait": true}))
	waitPaneHolds(t, local, "work", got["window_id"].(string), "USE=1 RES=my-res")
	mustRefuse(t, callP(desk, t, "start-agent", map[string]any{"session": "work", "preset": "foundry", "no_wait": true, "env": map[string]string{"X": "1"}}), ErrVerbForbidden, "the caller's own env over a link")
	mustRefuse(t, callP(desk, t, "start-agent", map[string]any{"session": "work", "preset": "keyed", "no_wait": true}), ErrVerbForbidden, "preset secrets without the secrets grant")
	got = result(t, callP(d90Link(t, sp, "vault", true), t, "start-agent", map[string]any{"session": "work", "preset": "keyed", "no_wait": true}))
	waitPaneHolds(t, local, "work", got["window_id"].(string), "KEYLEN=8")
}
