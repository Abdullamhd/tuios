package session

import (
	"encoding/json"
	"slices"
)

// d90Verbs are the PLAN D90 abilities that a linked computer reaches.
func d90Verbs() map[string]verbEntry {
	return map[string]verbEntry{
		"link-whoami": {
			scope: scopeOpen,
			link:  needList,
			returns: []verbParam{
				{Name: "via_link", Type: "bool"},
				{Name: "peer", Type: "string"},
				{Name: "pinned", Type: "bool"},
				{Name: "allow", Type: "[]string"},
				{Name: "allow_source", Type: "string"},
				{Name: "files_roots", Type: "[]string"},
				{Name: "files_read_roots", Type: "[]string"},
				{Name: "here", Type: "string"},
			},
			handler: (*Daemon).verbLinkWhoami,
		},
	}
}

// verbLinkWhoami tells a link the device name it arrived under and the grant
// this machine gives that name. A local caller gets via_link false.
func (d *Daemon) verbLinkWhoami(cs *connState, _ json.RawMessage) (any, *verbError) {
	out := map[string]any{"type": "link_whoami", "via_link": false, "here": d.hostedPaneHostName()}
	if cs == nil || !cs.viaLink {
		return out, nil
	}
	pol := d.linkPolicy(cs)
	cs.mu.Lock()
	pinned := cs.linkPinned
	cs.mu.Unlock()
	allow := slices.Clone(pol.Allow)
	if allow == nil {
		allow = []string{}
	}
	out["via_link"] = true
	out["peer"] = pol.Peer
	out["pinned"] = pinned
	out["allow"] = allow
	out["allow_source"] = pol.AllowSource
	out["files_roots"] = pol.FilesRoots
	out["files_read_roots"] = pol.FilesReadRoots
	return out, nil
}
