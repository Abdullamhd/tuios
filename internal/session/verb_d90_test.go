package session

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Gaurav-Gosain/tuios/internal/config"
)

func linkPinnedPeer(t *testing.T, c *verbConn, peer string) map[string]any {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"peer": peer, "pinned": true})
	return c.call(t, `{"id":0,"verb":"link-peer","params":`+string(raw)+`}`)
}

func d90Link(t *testing.T, sp, peer string, pinned bool) *verbConn {
	t.Helper()
	c := dialLink(t, sp)
	if pinned {
		result(t, linkPinnedPeer(t, c, peer))
	} else {
		result(t, linkPeer(t, c, peer))
	}
	return c
}

func TestLinkWhoamiTellsTheDeviceItsGrant(t *testing.T) {
	d, sp := startTestDaemon(t)
	d.SetLinkPolicies(map[string]config.HostConfig{
		"phone": {Allow: []string{"list", "mail"}, FilesRoots: []string{"~/in"}},
		"mute":  {Allow: []string{"mail"}},
	})
	got := result(t, callP(d90Link(t, sp, "phone", true), t, "link-whoami", nil))
	if got["via_link"] != true || got["peer"] != "phone" || got["pinned"] != true {
		t.Fatalf("whoami over a pinned link = %v", got)
	}
	var allow []string
	for _, a := range got["allow"].([]any) {
		allow = append(allow, a.(string))
	}
	if !slices.Equal(allow, []string{"list", "mail"}) || got["allow_source"] != "[hosts.phone]" {
		t.Errorf("allow = %v from %v, want [list mail] from [hosts.phone]", allow, got["allow_source"])
	}
	mustRefuse(t, callP(d90Link(t, sp, "mute", false), t, "link-whoami", nil), ErrVerbForbidden, "whoami without list")
	mustRefuse(t, callP(d90Link(t, sp, "stranger", true), t, "link-whoami", nil), ErrVerbForbidden, "whoami from a pinned peer with no table")
	if local := result(t, callP(dialVerb(t, sp), t, "link-whoami", nil)); local["via_link"] != false || local["peer"] != nil {
		t.Errorf("a local whoami = %v, want via_link false and no peer", local)
	}
}

func TestComputerLoadSaysIfThereIsRoom(t *testing.T) {
	t.Setenv("TUIOS_LOAD1", "0")
	machineLoadCache.Lock()
	machineLoadCache.at = time.Time{}
	machineLoadCache.Unlock()
	d, sp := startTestDaemon(t)
	d.SetLinkPolicies(map[string]config.HostConfig{"phone": {Allow: []string{"list"}}, "mute": {Allow: []string{"mail"}}})
	got := result(t, callP(d90Link(t, sp, "phone", true), t, "computer-load", nil))
	if got["cores"].(float64) < 1 || got["agents"] != float64(0) {
		t.Fatalf("computer-load = %v", got)
	}
	if got["mem_pct"].(float64) < poolMemFull && (got["room"] != true || got["why"] != "") {
		t.Errorf("an idle computer has no room: %v", got)
	}
	_, a, _ := twoWindowSession(t, d, "work")
	local := dialVerb(t, sp)
	setAgentState(t, local, "work", a, string(AgentStateWorking), "", "")
	d.machineCap.Store(1)
	if got := result(t, callP(local, t, "computer-load", nil)); got["room"] != false || got["cap"] != float64(1) || got["agents"] != float64(1) {
		t.Errorf("at the cap of 1 with 1 starting, computer-load = %v", got)
	}
	mustRefuse(t, callP(d90Link(t, sp, "mute", false), t, "computer-load", nil), ErrVerbForbidden, "computer-load without list")
	mustRefuse(t, callP(d90Link(t, sp, "stranger", true), t, "computer-load", nil), ErrVerbForbidden, "computer-load from a pinned peer with no table")
}

// TestUnpairSelfRemovesOnlyTheCallersOwnAccess: a pinned device gives up its
// own table and key lines; every other table and key stays.
func TestUnpairSelfRemovesOnlyTheCallersOwnAccess(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	const cfg = "[hosts.phone]\nallow = [\"list\"]\n\n[hosts.laptop]\nallow = [\"list\", \"write\"]\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	var removedKeys []string
	old := RemoveOwnKeys
	RemoveOwnKeys = func(name string) (int, error) { removedKeys = append(removedKeys, name); return 1, nil }
	t.Cleanup(func() { RemoveOwnKeys = old })
	d, sp := startTestDaemonWith(t, &DaemonConfig{ConfigPath: cfgPath})
	d.SetLinkPolicies(map[string]config.HostConfig{"phone": {Allow: []string{"list"}}, "laptop": {Allow: []string{"list", "write"}}})

	mustRefuse(t, callP(d90Link(t, sp, "laptop", false), t, "unpair-self", nil), ErrVerbForbidden, "unpair-self under a name that is not pinned")
	mustRefuse(t, callP(dialVerb(t, sp), t, "unpair-self", nil), ErrVerbForbidden, "unpair-self from this machine")

	got := result(t, callP(d90Link(t, sp, "phone", true), t, "unpair-self", nil))
	if got["peer"] != "phone" || got["table_removed"] != true {
		t.Fatalf("unpair-self = %v", got)
	}
	if !slices.Equal(removedKeys, []string{"phone"}) {
		t.Errorf("key lines removed for %v, want only phone", removedKeys)
	}
	hosts, err := config.HostsInFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := hosts["phone"]; ok {
		t.Error("[hosts.phone] is still in the config")
	}
	if h, ok := hosts["laptop"]; !ok || !slices.Equal(h.Allow, []string{"list", "write"}) {
		t.Errorf("[hosts.laptop] changed: %+v", hosts["laptop"])
	}
	mustRefuse(t, callP(d90Link(t, sp, "phone", true), t, "link-whoami", nil), ErrVerbForbidden, "a call from the unpaired device")
	result(t, callP(d90Link(t, sp, "laptop", true), t, "link-whoami", nil))
}

// TestRestartAgentStopsTheAgentAndResumesIt: a link with write stops what
// runs in the pane's shell and types the resume command once the prompt is
// back. A link without write, and a pinned stranger, are refused.
func TestRestartAgentStopsTheAgentAndResumesIt(t *testing.T) {
	echoHarness(t)
	d, sp := startTestDaemon(t)
	c := dialVerb(t, sp)
	d.resumeAgents = resumeModeOff
	if _, err := d.restoreSession(savedAgentSession("rs")); err != nil {
		t.Fatalf("restore: %v", err)
	}
	d.SetLinkPolicies(map[string]config.HostConfig{"phone": {Allow: []string{"list", "write"}}, "viewer": {Allow: []string{"list"}}})
	params := map[string]any{"session": "rs", "window": "win-agent"}
	mustRefuse(t, callP(d90Link(t, sp, "viewer", true), t, "restart-agent", params), ErrVerbForbidden, "restart-agent without write")
	mustRefuse(t, callP(d90Link(t, sp, "stranger", true), t, "restart-agent", params), ErrVerbForbidden, "restart-agent from a pinned peer with no table")

	pty, err := d.resolvePTYForTarget(d.manager.GetSession("rs"), "win-agent")
	if err != nil {
		t.Fatal(err)
	}
	if !waitShellPrompt(t.Context(), pty, time.Now().Add(5*time.Second), 200*time.Millisecond) {
		t.Fatal("the restored shell never drew its prompt")
	}
	if _, err := pty.Write([]byte("sleep 30\r")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if pgid, ok := readForegroundPGID(pty.ShellPID()); !ok {
			t.Skip("this platform does not say which process group holds a terminal")
		} else if pgid != pty.ShellPID() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("sleep never took the foreground")
		}
		time.Sleep(20 * time.Millisecond)
	}
	got := result(t, callP(d90Link(t, sp, "phone", true), t, "restart-agent", params))
	if got["stopped"] != true || got["agent_session_id"] != "5f1c-9a3d" {
		t.Fatalf("restart-agent = %v", got)
	}
	waitPaneHolds(t, c, "rs", "win-agent", "resumed-5f1c-9a3d")
}

// TestStartAgentTakesAnAccountOverALink: account names a folder in
// ~/.claude-accounts, and the agent gets it as CLAUDE_CONFIG_DIR. A name that
// leaves the folder, a link out of it, a missing one, and account with
// CLAUDE_CONFIG_DIR in env are refused. A link without open is refused.
func TestStartAgentTakesAnAccountOverALink(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	root := filepath.Join(home, claudeAccountsDir)
	for _, dir := range []string{filepath.Join(root, "a77x86"), filepath.Join(home, "outside")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(home, "outside"), filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	d, sp := startTestDaemon(t)
	makeSessionWithWindow(t, d, "work")
	d.SetLinkPolicies(map[string]config.HostConfig{"desk": {Allow: []string{"list", "open", "write"}}, "viewer": {Allow: []string{"list"}}})
	start := func(c *verbConn, account string, env map[string]any) map[string]any {
		p := map[string]any{"session": "work", "agent": "sh", "args": []string{"-c", "echo CFG=$CLAUDE_CONFIG_DIR; sleep 30"}, "no_wait": true, "account": account}
		if env != nil {
			p["env"] = env
		}
		return callP(c, t, "start-agent", p)
	}
	desk := d90Link(t, sp, "desk", true)
	got := result(t, start(desk, "a77x86", nil))
	real, _ := filepath.EvalSymlinks(filepath.Join(root, "a77x86"))
	local := dialVerb(t, sp)
	for deadline := time.Now().Add(15 * time.Second); !strings.Contains(strings.ReplaceAll(capturePane(t, local, "work", got["window_id"].(string)), "\n", ""), "CFG="+real); {
		if time.Now().After(deadline) {
			t.Fatalf("the agent never printed CFG=%s", real)
		}
		time.Sleep(25 * time.Millisecond)
	}

	for _, bad := range []string{"../outside", "escape", "nobody", ".hidden", "a/b"} {
		mustRefuse(t, start(d90Link(t, sp, "desk", true), bad, nil), ErrVerbInvalidParams, "account "+bad)
	}
	mustRefuse(t, start(dialVerb(t, sp), "a77x86", map[string]any{"CLAUDE_CONFIG_DIR": "/tmp"}), ErrVerbInvalidParams, "account with CLAUDE_CONFIG_DIR in env")
	mustRefuse(t, start(d90Link(t, sp, "viewer", true), "a77x86", nil), ErrVerbForbidden, "start-agent without open")
	mustRefuse(t, start(d90Link(t, sp, "stranger", true), "a77x86", nil), ErrVerbForbidden, "start-agent from a pinned peer with no table")
}

// TestRestartAgentObeysTheAgentsSwitch: with agents.enabled off, restart-agent
// is refused like resume-agent.
func TestRestartAgentObeysTheAgentsSwitch(t *testing.T) {
	d, sp := startTestDaemon(t)
	d.agentsOff.Store(true)
	mustRefuse(t, callP(dialVerb(t, sp), t, "restart-agent", map[string]any{"window": "w"}), ErrVerbAgentsDisabled, "restart-agent with agents off")
}

// TestListAgentsReportsTheAccount: list-agents names the account folder an
// agent runs as, read from its env, over a link with list.
func TestListAgentsReportsTheAccount(t *testing.T) {
	if _, err := os.Stat("/proc/self/environ"); err != nil {
		t.Skip("no /proc here")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.MkdirAll(filepath.Join(home, claudeAccountsDir, "b2"), 0o700); err != nil {
		t.Fatal(err)
	}
	d, sp := startTestDaemon(t)
	makeSessionWithWindow(t, d, "work")
	d.SetLinkPolicies(map[string]config.HostConfig{"desk": {Allow: []string{"list", "open"}}, "mute": {Allow: []string{"mail"}}})
	local := dialVerb(t, sp)
	win := result(t, callP(local, t, "start-agent", map[string]any{"session": "work", "agent": "sleep", "args": []string{"30"}, "no_wait": true, "account": "b2"}))["window_id"]
	plain := result(t, callP(local, t, "start-agent", map[string]any{"session": "work", "agent": "sleep", "args": []string{"31"}, "no_wait": true}))["window_id"]
	rows := result(t, callP(d90Link(t, sp, "desk", true), t, "list-agents", map[string]any{"session": "work", "all": true}))["agents"].([]any)
	seen := 0
	for _, r := range rows {
		row := r.(map[string]any)
		switch row["window_id"] {
		case win:
			seen++
			if row["account"] != "b2" {
				t.Errorf("the agent started as b2 lists account %v", row["account"])
			}
		case plain:
			seen++
			if _, ok := row["account"]; ok {
				t.Errorf("an agent with no account lists %v", row["account"])
			}
		}
	}
	if seen != 2 {
		t.Fatalf("list-agents rows %v miss the two agents", rows)
	}
	mustRefuse(t, callP(d90Link(t, sp, "mute", true), t, "list-agents", map[string]any{"session": "work"}), ErrVerbForbidden, "list-agents without list")
}

// TestALinkCannotSetAnOptionThatRunsAProgram: with write a link sets plain
// options, and never one that runs a program or names a folder (D90 ability 5).
func TestALinkCannotSetAnOptionThatRunsAProgram(t *testing.T) {
	d, sp := startTestDaemon(t)
	makeSessionWithWindow(t, d, "work")
	d.SetLinkPolicies(map[string]config.HostConfig{"desk": {Allow: config.LinkCapabilities}, "viewer": {Allow: []string{"list"}}})
	desk := d90Link(t, sp, "desk", true)
	result(t, callP(desk, t, "get-option", map[string]any{"key": "appearance.sidebar.enabled"}))
	result(t, callP(desk, t, "set-option", map[string]any{"key": "appearance.sidebar.enabled", "value": "false", "no_save": true}))
	refused := []string{"worktree.setup", "screenshot.font_file", "notifications.agent.command", "appearance.link_opener",
		"appearance.preferred_shell", "launcher.gui_command", "daemon.pane_log_dir", "worktree.path"}
	for key := range linkRefusedOptions {
		refused = append(refused, key)
	}
	for _, key := range refused {
		if _, _, ok := resolveOptionPath(key); !ok {
			t.Errorf("%s is not an option; the test is out of date", key)
		}
		mustRefuse(t, callP(desk, t, "set-option", map[string]any{"key": key, "value": "x", "no_save": true}), ErrVerbForbidden, "set-option "+key+" over a link")
	}
	mustRefuse(t, callP(d90Link(t, sp, "viewer", true), t, "set-option", map[string]any{"key": "appearance.sidebar.enabled", "value": "true", "no_save": true}), ErrVerbForbidden, "set-option without write")
	mustRefuse(t, callP(d90Link(t, sp, "stranger", true), t, "get-option", map[string]any{"key": "appearance.sidebar.enabled"}), ErrVerbForbidden, "get-option from a pinned peer with no table")
}

// TestInstallUpdateNeedsItsGrantAndChecksTheBinary is D90 ability 6: a link
// with update installs a checked binary from a files_roots folder; nothing
// else gets through, and the default grant has no update.
func TestInstallUpdateNeedsItsGrantAndChecksTheBinary(t *testing.T) {
	base := t.TempDir()
	in, other, bin := filepath.Join(base, "in"), filepath.Join(base, "other"), filepath.Join(base, "bin")
	for _, dir := range []string{in, other, bin} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	target := filepath.Join(bin, "tuios")
	if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := installTarget
	installTarget = target
	t.Cleanup(func() { installTarget = old })
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	newBin, _ := os.ReadFile(exe)
	put := func(dir, name string, data []byte) (string, string) {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o755); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		return p, hex.EncodeToString(sum[:])
	}
	good, goodSum := put(in, "tuios", newBin)
	outside, outsideSum := put(other, "tuios", newBin)
	text, textSum := put(in, "notes", []byte("#!/bin/sh\necho hi\n"))

	d, sp := startTestDaemon(t)
	d.SetLinkPolicies(map[string]config.HostConfig{
		"desk":  {Allow: []string{"list", "files", "update"}, FilesRoots: []string{in}},
		"files": {Allow: []string{"list", "files"}, FilesRoots: []string{in}},
	})
	call := func(c *verbConn, path, sum string) map[string]any {
		return callP(c, t, "install-update", map[string]any{"path": path, "sha256": sum})
	}
	mustRefuse(t, call(dialLink(t, sp), good, goodSum), ErrVerbForbidden, "install-update with the default grant")
	mustRefuse(t, call(d90Link(t, sp, "files", true), good, goodSum), ErrVerbForbidden, "install-update without update")
	mustRefuse(t, call(d90Link(t, sp, "stranger", true), good, goodSum), ErrVerbForbidden, "install-update from a pinned peer with no table")
	desk := d90Link(t, sp, "desk", true)
	mustRefuse(t, call(desk, outside, outsideSum), ErrVerbForbidden, "a binary outside files_roots")
	mustRefuse(t, call(desk, good, textSum), ErrVerbInvalidParams, "a wrong sha256")
	mustRefuse(t, call(desk, text, textSum), ErrVerbInvalidParams, "a file that is not an executable for here")
	if got, _ := os.ReadFile(target); string(got) != "old" {
		t.Fatal("a refused install changed the binary")
	}
	res := result(t, call(desk, good, goodSum))
	if res["installed"] != target || res["restart_needed"] != true {
		t.Errorf("install-update = %v", res)
	}
	if got, _ := os.ReadFile(target); !bytes.Equal(got, newBin) {
		t.Error("the installed binary is not the one sent")
	}
	installTarget = filepath.Join(bin, "other-name")
	mustRefuse(t, call(desk, good, goodSum), ErrVerbForbidden, "a target not called tuios")
}

// TestTheSecretStoreNeverReturnsAValue is D90 ability 8: a link with secrets
// sets, lists names and deletes; the value is sealed at rest and reaches an
// agent only as env. Without the grant nothing gets through.
func TestTheSecretStoreNeverReturnsAValue(t *testing.T) {
	dir := t.TempDir()
	store, key := filepath.Join(dir, "state", "secrets.enc"), filepath.Join(dir, "config", "secrets.key")
	oldStore, oldKey := secretStoreFile, secretKeyFile
	secretStoreFile, secretKeyFile = func() string { return store }, func() string { return key }
	t.Cleanup(func() { secretStoreFile, secretKeyFile = oldStore, oldKey })
	const value = "v4lue-that-must-not-leak"

	d, sp := startTestDaemon(t)
	makeSessionWithWindow(t, d, "work")
	d.SetLinkPolicies(map[string]config.HostConfig{
		"vault":  {Allow: []string{"list", "open", "secrets"}},
		"opener": {Allow: []string{"list", "open", "write"}},
	})
	vault := d90Link(t, sp, "vault", true)
	set := map[string]any{"name": "API_TOKEN", "value": value}
	mustRefuse(t, callP(dialLink(t, sp), t, "secret-set", set), ErrVerbForbidden, "secret-set with the default grant")
	mustRefuse(t, callP(d90Link(t, sp, "opener", true), t, "secret-set", set), ErrVerbForbidden, "secret-set without secrets")
	mustRefuse(t, callP(d90Link(t, sp, "stranger", true), t, "secret-list", nil), ErrVerbForbidden, "secret-list from a pinned peer with no table")
	for _, bad := range []string{"TUIOS_X_TOKEN", "LD_PRELOAD", "CLAUDE_CONFIG_DIR", "PATH", "GIT_ASKPASS", "NODE_OPTIONS", "_TOKEN", "api_token"} {
		mustRefuse(t, callP(vault, t, "secret-set", map[string]any{"name": bad, "value": "x"}), ErrVerbInvalidParams, "the secret name "+bad)
	}
	result(t, callP(vault, t, "secret-set", set))

	raw, _ := json.Marshal(callP(vault, t, "secret-list", nil))
	if !strings.Contains(string(raw), "API_TOKEN") || strings.Contains(string(raw), value) {
		t.Errorf("secret-list = %s, want the name and never the value", raw)
	}
	for _, f := range []string{store, key} {
		fi, err := os.Stat(f)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v, mode %v; want 0600", f, err, fi)
		}
	}
	if sealed, _ := os.ReadFile(store); bytes.Contains(sealed, []byte(value)) {
		t.Error("the store holds the value in clear")
	}

	start := func(c *verbConn, names []string) map[string]any {
		return callP(c, t, "start-agent", map[string]any{"session": "work", "agent": "sh", "args": []string{"-c", "echo LEN=${#API_TOKEN}; sleep 30"}, "no_wait": true, "secrets": names})
	}
	mustRefuse(t, start(d90Link(t, sp, "opener", true), []string{"API_TOKEN"}), ErrVerbForbidden, "start-agent with secrets without the grant")
	mustRefuse(t, start(vault, []string{"NOPE"}), ErrVerbInvalidParams, "an unknown secret")
	win := result(t, start(vault, []string{"API_TOKEN"}))["window_id"].(string)
	waitPaneHolds(t, dialVerb(t, sp), "work", win, "LEN=24")
	for _, env := range []string{"XDG_STATE_HOME", "XDG_RUNTIME_DIR", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME"} {
		root := os.Getenv(env)
		if root == "" {
			continue
		}
		_ = filepath.WalkDir(root, func(path string, e os.DirEntry, err error) error {
			if err != nil || !e.Type().IsRegular() {
				return nil
			}
			if data, _ := os.ReadFile(path); bytes.Contains(data, []byte(value)) {
				t.Errorf("%s holds the secret's value in clear", path)
			}
			return nil
		})
	}

	if got := result(t, callP(vault, t, "secret-delete", map[string]any{"name": "API_TOKEN"})); got["deleted"] != true {
		t.Errorf("secret-delete = %v", got)
	}
	if got := result(t, callP(vault, t, "secret-list", nil)); got["total"] != float64(0) {
		t.Errorf("after delete, secret-list = %v", got)
	}
}

// TestRestartAgentMovesAnAgentThatIsItsPanesProgram: start-agent runs the
// agent as the pane's own program, so restart opens a new pane on the same
// conversation and ends the old one.
func TestRestartAgentMovesAnAgentThatIsItsPanesProgram(t *testing.T) {
	echoHarness(t)
	d, sp := startTestDaemon(t)
	makeSessionWithWindow(t, d, "work")
	d.resumeAgents = resumeModeOff
	d.SetLinkPolicies(map[string]config.HostConfig{"phone": {Allow: []string{"list", "open", "write"}}, "typer": {Allow: []string{"list", "write"}}})
	local := dialVerb(t, sp)
	old := result(t, callP(local, t, "start-agent", map[string]any{"session": "work", "agent": "sleep", "args": []string{"300"}, "no_wait": true}))["window_id"].(string)
	result(t, callP(local, t, "set-agent-session", map[string]any{"session": "work", "window": old, "harness": "echoer", "agent_session_id": "c0nv-1"}))
	params := map[string]any{"session": "work", "window": old}
	mustRefuse(t, callP(d90Link(t, sp, "typer", true), t, "restart-agent", params), ErrVerbForbidden, "moving an agent to a new pane without open")
	got := result(t, callP(d90Link(t, sp, "phone", true), t, "restart-agent", params))
	win, _ := got["window_id"].(string)
	if got["replaced"] != old || win == "" || win == old || got["stopped"] != true {
		t.Fatalf("restart-agent = %v", got)
	}
	waitPaneHolds(t, local, "work", win, "resumed-c0nv-1")
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := findWindowStateIndex(d.manager.GetSession("work").GetState().Windows, old); err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the old pane is still open")
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestHelloAndWhoamiNameTheDaemonBinaryOnlyHere(t *testing.T) {
	old := installTarget
	installTarget = "/opt/x/tuios"
	t.Cleanup(func() { installTarget = old })
	d, sp := startTestDaemon(t)
	d.SetLinkPolicies(map[string]config.HostConfig{
		"phone": {Allow: []string{"list"}}, "copier": {Allow: []string{"list", "files"}}, "updater": {Allow: []string{"list", "update"}},
	})
	local := dialVerb(t, sp)
	for _, verb := range []string{"hello", "link-whoami"} {
		if got := result(t, callP(local, t, verb, map[string]any{}))["binary"]; got != "/opt/x/tuios" {
			t.Fatalf("local %s binary = %v", verb, got)
		}
		for _, peer := range []string{"copier", "updater"} {
			if got := result(t, callP(d90Link(t, sp, peer, true), t, verb, map[string]any{}))["binary"]; got != "/opt/x/tuios" {
				t.Fatalf("%s %s binary = %v", peer, verb, got)
			}
		}
		if got, ok := result(t, callP(d90Link(t, sp, "phone", true), t, verb, map[string]any{}))["binary"]; ok {
			t.Fatalf("link without files or update: %s gave binary %v", verb, got)
		}
	}
}
