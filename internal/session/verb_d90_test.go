package session

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Gaurav-Gosain/tuios/internal/config"
)

func linkPinnedPeer(t *testing.T, c *verbConn, peer string) map[string]any {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"peer": peer, "pinned": true})
	return c.call(t, `{"id":0,"verb":"link-peer","params":`+string(raw)+`}`)
}

// d90Link opens a link that names peer, pinned or not.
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
