package session

import (
	"encoding/json"
	"slices"
	"testing"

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
