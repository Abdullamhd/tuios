package session

import (
	"encoding/json"
	"slices"
	"strconv"
	"time"

	"github.com/Gaurav-Gosain/tuios/internal/config"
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
		"unpair-self": {
			scope: scopeDeny,
			link:  needNothing,
			returns: []verbParam{
				{Name: "peer", Type: "string"},
				{Name: "table_removed", Type: "bool"},
				{Name: "keys_removed", Type: "int"},
			},
			handler: (*Daemon).verbUnpairSelf,
		},
		"restart-agent": {
			scope: scopeDeny,
			link:  needWrite,
			params: []verbParam{
				sessionParam,
				{Name: "window", Type: "string"},
			},
			returns: []verbParam{
				{Name: "window_id", Type: "string"},
				{Name: "harness", Type: "string"},
				{Name: "agent_session_id", Type: "string"},
				{Name: "command", Type: "string"},
				{Name: "stopped", Type: "bool"},
			},
			handler: (*Daemon).verbRestartAgent,
		},
		"install-update": {
			scope: scopeDeny,
			link:  needUpdate,
			params: []verbParam{
				{Name: "path", Type: "string"},
				{Name: "sha256", Type: "string"},
			},
			returns: []verbParam{
				{Name: "installed", Type: "string"},
				{Name: "sha256", Type: "string"},
				{Name: "daemon_version", Type: "string"},
				{Name: "restart_needed", Type: "bool"},
			},
			handler: (*Daemon).verbInstallUpdate,
		},
		"secret-set": {
			scope: scopeDeny,
			link:  needSecrets,
			params: []verbParam{
				{Name: "name", Type: "string"},
				{Name: "value", Type: "string"},
			},
			returns: []verbParam{
				{Name: "name", Type: "string"},
				{Name: "replaced", Type: "bool"},
			},
			handler: (*Daemon).verbSecretSet,
		},
		"secret-list": {
			scope: scopeDeny,
			link:  needSecrets,
			returns: []verbParam{
				{Name: "secrets", Type: "[]object"},
				{Name: "total", Type: "int"},
			},
			handler: (*Daemon).verbSecretList,
		},
		"secret-delete": {
			scope: scopeDeny,
			link:  needSecrets,
			params: []verbParam{
				{Name: "name", Type: "string"},
			},
			returns: []verbParam{
				{Name: "name", Type: "string"},
				{Name: "deleted", Type: "bool"},
			},
			handler: (*Daemon).verbSecretDelete,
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

// RemoveOwnKeys takes the lines tuios added for a device out of authorized_keys
// and says how many. cmd/tuios sets it to hostsetup's remover, which this
// package cannot import.
var RemoveOwnKeys func(name string) (int, error)

// verbUnpairSelf lets a linked device give up its own access here: its
// [hosts.NAME] table and its own authorized_keys lines go, then the link
// closes. Only a pinned name counts, since a name a link merely claims could
// be another device's. A device can never remove another one.
func (d *Daemon) verbUnpairSelf(cs *connState, _ json.RawMessage) (any, *verbError) {
	if cs == nil || !cs.viaLink {
		return nil, newVerbError(ErrVerbForbidden, "unpair-self is for a linked device. On this machine run tuios unpair DEVICE")
	}
	cs.mu.Lock()
	peer, pinned := cs.linkPeer, cs.linkPinned
	cs.mu.Unlock()
	if !pinned || peer == "" || peer == config.LinkPolicyDefaultName {
		return nil, newVerbError(ErrVerbForbidden, "unpair-self needs a link whose name is pinned to its ssh key. Nothing was removed")
	}
	if d.configPath == "" || RemoveOwnKeys == nil {
		return nil, newVerbError(ErrVerbInternal, "this daemon cannot edit its config or keys. Nothing was removed")
	}
	n, err := RemoveOwnKeys(peer)
	if err != nil {
		return nil, newVerbError(ErrVerbInternal, "cannot remove the key: "+err.Error()+". Nothing was removed")
	}
	removed, err := config.RemoveHostFromFile(d.configPath, peer)
	if err != nil {
		return nil, newVerbError(ErrVerbInternal, "the key is removed, but the [hosts."+peer+"] table is not: "+err.Error())
	}
	if t := d.linkPolicies.Load(); t != nil {
		next := map[string]config.HostConfig{}
		for k, v := range *t {
			if k != peer {
				next[k] = v
			}
		}
		d.SetLinkPolicies(next)
	}
	LogBasic("Link %s: device %s unpaired itself (%d key lines, table %v)", cs.clientID, peer, n, removed)
	// ponytail: close a moment after the reply is written; a reply hook if this races.
	time.AfterFunc(500*time.Millisecond, func() { _ = cs.conn.Close() })
	return map[string]any{"type": "unpaired_self", "peer": peer, "table_removed": removed, "keys_removed": n}, nil
}

// verbRestartAgent stops the agent that runs in a pane's shell and starts it
// again on the same conversation: SIGTERM to the foreground process group,
// then the resume command once the shell has its prompt back. A pane whose
// own program is the agent has no shell to type into, so it is refused.
func (d *Daemon) verbRestartAgent(cs *connState, params json.RawMessage) (any, *verbError) {
	var p struct {
		Session string `json:"session"`
		Window  string `json:"window"`
	}
	if verr := decodeParams(params, &p); verr != nil {
		return nil, verr
	}
	if p.Window == "" {
		return nil, invalidParam("window", "window is required: the pane of the agent to restart")
	}
	sess, verr := d.resolveVerbSession(cs, p.Session)
	if verr != nil {
		return nil, verr
	}
	plan, err := d.planResume(sess, p.Window)
	if err == nil && plan.program != nil {
		err = errResumeNothing
	}
	if err != nil {
		return nil, d.resumeError(sess, plan, err)
	}
	pty, err := d.resolvePTYForTarget(sess, plan.window.ID)
	if err != nil {
		return nil, newVerbError(ErrVerbWindowNotFound, err.Error())
	}
	stopped := false
	if !shellHoldsForeground(pty, plan.window) {
		shell := pty.ShellPID()
		pgid, ok := freshForegroundPGID(shell)
		if !ok || pgid <= 0 || pgid == shell {
			return nil, hintedVerbError(ErrVerbNotResumable, "the agent is the pane's own program, so no shell is left to start it again", &VerbHint{
				Verb:   "start-agent",
				Detail: "Nothing was stopped. Close the pane and start the agent again with start-agent, or resume it with resume-agent and conversation.",
			})
		}
		if err := signalGroup(pgid); err != nil {
			return nil, newVerbError(ErrVerbInternal, "cannot stop the agent: "+err.Error())
		}
		stopped = true
	}
	if err := d.typeResumeWhenReady(sess, pty, plan.window.ID); err != nil {
		return nil, d.resumeError(sess, plan, err)
	}
	return map[string]any{
		"type": "agent_restarted", "window_id": plan.window.ID, "harness": plan.harness,
		"agent_session_id": plan.sessionID, "command": plan.command(), "stopped": stopped,
	}, nil
}

// linkRefusedOptions are the options no linked machine may set, whatever its
// grant, though their values come from a closed set: each runs a program,
// resumes one, or opens what arrives from another machine. Every free-text
// option is refused over a link too (linkMaySetOption), so a new option that
// takes a command or a path is refused until someone decides otherwise.
// D90 ability 5; see docs/D90_THREAT_NOTE.md.
var linkRefusedOptions = map[string]bool{
	"agents.askpass":           true,
	optionAgentsEnabled:        true,
	"daemon.resume_agents":     true,
	"daemon.resume_programs":   true,
	"files.remote.open_system": true,
}

// linkMaySetOption is fail closed: a link sets only a bool or a number, or a
// string the option checks against a closed set, a colour, a theme or a glyph
// set, and never one in linkRefusedOptions.
func linkMaySetOption(opt config.Option, path string) bool {
	if linkRefusedOptions[path] {
		return false
	}
	return opt.Type != "string" || len(opt.Accepted) > 0 || opt.Color || opt.Theme || opt.GlyphSet
}
