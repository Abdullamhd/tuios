package session

import (
	"encoding/json"
	"slices"
	"strconv"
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
		"computer-load": {
			scope: scopeOpen,
			link:  needList,
			returns: []verbParam{
				{Name: "cores", Type: "int"},
				{Name: "load1", Type: "float"},
				{Name: "load_ok", Type: "bool"},
				{Name: "cpu_pct", Type: "float"},
				{Name: "mem_pct", Type: "float"},
				{Name: "agents", Type: "int"},
				{Name: "agents_working", Type: "int"},
				{Name: "agents_starting", Type: "int"},
				{Name: "cap", Type: "int"},
				{Name: "room", Type: "bool"},
				{Name: "why", Type: "string"},
			},
			handler: (*Daemon).verbComputerLoad,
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

// verbComputerLoad says how busy this computer is and whether it has room for
// one more agent, by the same gates place-agent uses: memory at
// poolMemFull and the agent cap.
func (d *Daemon) verbComputerLoad(_ *connState, _ json.RawMessage) (any, *verbError) {
	l := d.poolLoadNow()
	agents := 0
	for _, s := range d.manager.ListSessions() {
		for _, w := range s.Windows {
			if w.AgentState != "" {
				agents++
			}
		}
	}
	capAt := int(d.machineCap.Load())
	busy := l.Working + l.Starting
	why := ""
	switch {
	case l.MemPct >= poolMemFull:
		why = "memory is " + strconv.Itoa(int(l.MemPct)) + "% used"
	case capAt > 0 && busy >= capAt:
		why = "at its cap of " + strconv.Itoa(capAt) + " agents"
	case l.LoadOK && l.Load1 >= float64(max(l.Cores, 1)):
		why = "every core is busy (load " + strconv.FormatFloat(l.Load1, 'f', 1, 64) + " on " + strconv.Itoa(l.Cores) + " cores)"
	}
	cpu := 0.0
	if l.LoadOK && l.Cores > 0 {
		cpu = min(l.Load1/float64(l.Cores)*100, 100)
	}
	return map[string]any{
		"type": "computer_load", "cores": l.Cores, "load1": l.Load1, "load_ok": l.LoadOK, "cpu_pct": cpu,
		"mem_pct": l.MemPct, "agents": agents, "agents_working": l.Working, "agents_starting": l.Starting,
		"cap": capAt, "room": why == "", "why": why,
	}, nil
}
