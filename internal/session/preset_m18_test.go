package session

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Gaurav-Gosain/tuios/internal/jsonx"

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

// TestACardNamesAPreset: add-task keeps a preset of this machine, refuses an
// unknown one, asks for the secrets grant when the preset hands out secrets,
// and names the harness by its manifest id; dispatch starts the preset.
func TestACardNamesAPreset(t *testing.T) {
	d, sp := startTestDaemon(t)
	sess := makeSessionWithWindow(t, d, "work")
	d.SetLinkPolicies(map[string]config.HostConfig{
		"desk":  {Allow: []string{"list", "open", "write", "task"}},
		"vault": {Allow: []string{"list", "open", "write", "task", "secrets"}},
		"note":  {Allow: []string{"list", "write", "task"}},
	})
	d.SetAgentPresets(map[string]config.AgentPreset{
		"plain": {Agent: "claude", Model: "opus"},
		"keyed": {Agent: "claude", Secrets: []string{"FOUNDRY_KEY"}},
	})
	local := dialVerb(t, sp)
	add := func(c *verbConn, preset string) map[string]any {
		return callP(c, t, "add-task", map[string]any{"session": "work", "title": "Make the rows shorter", "preset": preset, "harness": "claude"})
	}
	row := result(t, add(local, "plain"))
	if row["preset"] != "plain" || row["harness"] != "claude-code" {
		t.Errorf("card = %v, want preset plain and harness claude-code", row)
	}
	mustRefuse(t, add(local, "nope"), ErrVerbInvalidParams, "an unknown preset")
	mustRefuse(t, add(d90Link(t, sp, "desk", true), "keyed"), ErrVerbForbidden, "a secrets preset without the secrets grant")
	result(t, add(d90Link(t, sp, "vault", true), "keyed"))
	mustRefuse(t, add(d90Link(t, sp, "note", true), "plain"), ErrVerbForbidden, "a preset card over a link without open")
	g := GrantRead | GrantWrite | GrantTask
	worker, err := sess.AddDaemonWindowWith(NewWindowOptions{Grants: &g}, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.setApprovalPeer(func(*connState) (bool, string) { return true, worker.ID })
	mustRefuse(t, add(dialVerb(t, sp), "plain"), ErrVerbForbidden, "a preset card from a pane without admin")
	d.setApprovalPeer(nil)

	c := autoCard{sess: sess, id: "t1", preset: "keyed"}
	got := autoStartParams(c, "claude", DispatchPreset{Agent: "claude", Model: "sonnet"})
	if got["preset"] != "keyed" || got["agent"] != nil || got["model"] != nil {
		t.Errorf("card preset start = %v, want only the card's preset", got)
	}
	c.preset = ""
	got = autoStartParams(c, "claude", DispatchPreset{Agent: "claude", Preset: "plain", Model: "sonnet"})
	if got["preset"] != "plain" || got["model"] != "sonnet" {
		t.Errorf("board preset start = %v, want the board's preset and model", got)
	}
	c.harness = "claude-code"
	got = autoStartParams(c, "claude-code", DispatchPreset{Agent: "claude-code", Model: "sonnet"})
	if got["model"] != "sonnet" {
		t.Errorf("same harness start = %v, want the board's model kept", got)
	}
	c.harness = "codex"
	got = autoStartParams(c, "codex", DispatchPreset{Agent: "claude", Preset: "plain", Model: "sonnet"})
	if got["preset"] != nil || got["model"] != nil || got["agent"] != "codex" {
		t.Errorf("other harness start = %v, want codex without the board's preset", got)
	}
}

// TestARestoredAgentPaneGetsItsAccountAndSecretsAgain: start-agent keeps the
// account and secret names on the window, never the values, and the restored
// pane's shell gets the env again, rebuilt in Go.
func TestARestoredAgentPaneGetsItsAccountAndSecretsAgain(t *testing.T) {
	dir := t.TempDir()
	store, key := filepath.Join(dir, "state", "secrets.enc"), filepath.Join(dir, "config", "secrets.key")
	oldStore, oldKey := secretStoreFile, secretKeyFile
	secretStoreFile, secretKeyFile = func() string { return store }, func() string { return key }
	t.Cleanup(func() { secretStoreFile, secretKeyFile = oldStore, oldKey })
	home, _ := os.UserHomeDir()
	acct := filepath.Join(home, claudeAccountsDir, "work")
	if err := os.MkdirAll(acct, 0o700); err != nil {
		t.Fatal(err)
	}

	d, sp := startTestDaemon(t)
	sess := makeSessionWithWindow(t, d, "keep")
	local := dialVerb(t, sp)
	result(t, callP(local, t, "secret-set", map[string]any{"name": "FOUNDRY_KEY", "value": "abcdefgh"}))
	got := result(t, callP(local, t, "start-agent", map[string]any{"session": "keep", "agent": "sh", "args": []string{"-c", "sleep 30"},
		"no_wait": true, "account": "work", "secrets": []string{"FOUNDRY_KEY"}}))
	id := got["window_id"].(string)
	st := sess.ResurrectionState()
	i, err := findWindowStateIndex(st.Windows, id)
	if err != nil {
		t.Fatal(err)
	}
	if w := st.Windows[i]; w.AgentAccount != "work" || len(w.AgentSecrets) != 1 || w.AgentSecrets[0] != "FOUNDRY_KEY" {
		t.Fatalf("saved window keeps account %q secrets %v", w.AgentAccount, w.AgentSecrets)
	}
	raw, _ := jsonx.Marshal(st)
	if strings.Contains(string(raw), "abcdefgh") {
		t.Fatal("the saved state holds the secret's value")
	}
	if err := d.manager.DeleteSession("keep"); err != nil {
		t.Fatal(err)
	}
	back, err := d.restoreSession(st)
	if err != nil {
		t.Fatal(err)
	}
	bs := back.GetState()
	i, err = findWindowStateIndex(bs.Windows, id)
	if err != nil {
		t.Fatal(err)
	}
	pid := back.GetPTY(bs.Windows[i].PTYID).ShellPID()
	env, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/environ")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"FOUNDRY_KEY=abcdefgh", "CLAUDE_CONFIG_DIR=" + acct} {
		if !strings.Contains("\x00"+string(env)+"\x00", "\x00"+want+"\x00") {
			t.Errorf("the restored shell's env has no %s", want)
		}
	}
	if w := bs.Windows[i]; w.AgentAccount != "work" || len(w.AgentSecrets) != 1 {
		t.Errorf("the restored window keeps account %q secrets %v", w.AgentAccount, w.AgentSecrets)
	}
}
