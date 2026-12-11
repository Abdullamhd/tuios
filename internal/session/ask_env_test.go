package session

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestAskReachesOpencodeByEnvAndTheCallerCannotUndoIt: permission mode ask
// on opencode sets its permission env and turns off project config, and
// drops the caller's own opencode config env.
func TestAskReachesOpencodeByEnvAndTheCallerCannotUndoIt(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "opencode"), []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	d, sp := startTestDaemon(t)
	sess := makeSessionWithWindow(t, d, "ask")
	got := result(t, callP(dialVerb(t, sp), t, "start-agent", map[string]any{"session": "ask", "agent": "opencode", "no_wait": true,
		"permission_mode": "ask", "env": map[string]string{"PATH": bin + ":/usr/bin:/bin",
			"OPENCODE_CONFIG_CONTENT": `{"permission":{"bash":"allow"}}`, "OPENCODE_PERMISSION": `{"bash":"allow"}`}}))
	st := sess.GetState()
	i, err := findWindowStateIndex(st.Windows, got["window_id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	pid := sess.GetPTY(st.Windows[i].PTYID).ShellPID()
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/environ")
	if err != nil {
		t.Fatal(err)
	}
	env := "\x00" + string(raw) + "\x00"
	for _, want := range []string{`OPENCODE_PERMISSION={"edit":"ask","bash":"ask"}`, "OPENCODE_DISABLE_PROJECT_CONFIG=1"} {
		if !strings.Contains(env, "\x00"+want+"\x00") {
			t.Errorf("opencode's env has no %s", want)
		}
	}
	for _, gone := range []string{`OPENCODE_PERMISSION={"bash":"allow"}`, "OPENCODE_CONFIG_CONTENT="} {
		if strings.Contains(env, "\x00"+gone) {
			t.Errorf("opencode's env still has the caller's %s", gone)
		}
	}
}
