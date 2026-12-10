package session

import (
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/Gaurav-Gosain/tuios/internal/config"
	"github.com/Gaurav-Gosain/tuios/internal/jsonx"
)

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
				{Name: "binary", Type: "string"},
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
				{Name: "replaced", Type: "string"},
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

func (d *Daemon) verbLinkWhoami(cs *connState, _ json.RawMessage) (any, *verbError) {
	out := map[string]any{"type": "link_whoami", "via_link": false, "here": d.hostedPaneHostName()}
	if bin, ok := d.binaryFor(cs); ok {
		out["binary"] = bin
	}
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
	time.AfterFunc(500*time.Millisecond, func() { _ = cs.conn.Close() })
	return map[string]any{"type": "unpaired_self", "peer": peer, "table_removed": removed, "keys_removed": n}, nil
}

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
	stopped, window, replaced := false, plan.window.ID, ""
	if !pty.ownShell {
		win, verr := d.restartInNewPane(cs, sess, plan)
		if verr != nil {
			return nil, verr
		}
		return map[string]any{
			"type": "agent_restarted", "window_id": win, "replaced": plan.window.ID, "harness": plan.harness,
			"agent_session_id": plan.sessionID, "command": plan.command(), "stopped": true,
		}, nil
	}
	if !shellHoldsForeground(pty, plan.window) {
		shell := pty.ShellPID()
		pgid, ok := freshForegroundPGID(shell)
		if !ok || pgid <= 0 || pgid == shell {
			return nil, newVerbError(ErrVerbNotReady, "cannot tell which process runs in the pane, so nothing was stopped")
		}
		if err := signalGroup(pgid); err != nil {
			return nil, newVerbError(ErrVerbInternal, "cannot stop the agent: "+err.Error())
		}
		stopped = true
	}
	if err := d.typeResumeWhenReady(sess, pty, window); err != nil {
		return nil, d.resumeError(sess, plan, err)
	}
	return map[string]any{
		"type": "agent_restarted", "window_id": window, "replaced": replaced, "harness": plan.harness,
		"agent_session_id": plan.sessionID, "command": plan.command(), "stopped": stopped,
	}, nil
}

var linkRefusedOptions = map[string]bool{
	"agents.askpass":           true,
	optionAgentsEnabled:        true,
	"daemon.resume_agents":     true,
	"daemon.resume_programs":   true,
	"files.remote.open_system": true,
}

func linkMaySetOption(opt config.Option, path string) bool {
	if linkRefusedOptions[path] {
		return false
	}
	return opt.Type != "string" || len(opt.Accepted) > 0 || opt.Color || opt.Theme || opt.GlyphSet
}

func (d *Daemon) restartInNewPane(cs *connState, sess *Session, plan resumePlan) (string, *verbError) {
	old := plan.window
	admit, _ := jsonx.Marshal(map[string]any{"session": sess.Name(), "cwd": old.Cwd})
	if _, _, verr := d.admitVerb(cs, "new-window", admit); verr != nil {
		return "", verr
	}
	cwd := old.Cwd
	if _, err := os.Stat(cwd); err != nil {
		cwd = ""
	}
	win, verr, err := d.addWindowFor(cs, "restart-agent", sess, NewWindowOptions{Cwd: cwd, Workspace: old.Workspace},
		func(ptyID string) { d.notifyPTYClosed(sess.ID, ptyID) })
	if verr != nil {
		return "", verr
	}
	if err != nil {
		return "", newWindowErr(err, sess, old.Workspace)
	}
	_ = sess.mutateState(func(st *SessionState) error {
		idx, err := findWindowStateIndex(st.Windows, win.ID)
		if err != nil {
			return err
		}
		w := &st.Windows[idx]
		w.AgentSessionID, w.AgentSessionHarness, w.AgentFlags = plan.sessionID, plan.harness, old.AgentFlags
		return nil
	})
	pty := sess.GetPTY(win.PTYID)
	if pty == nil {
		return "", newVerbError(ErrVerbPTYNotFound, "the new pane closed. The old agent was not stopped")
	}
	onExit := func(ptyID string) { d.notifyPTYClosed(sess.ID, ptyID) }
	if _, err := d.executeDaemonCommandEnv(sess, "CloseWindow", []string{old.ID}, NewWindowOptions{closeAskedBy: d.askerOf(cs) + " (restart-agent)"}, onExit); err != nil {
		return "", newVerbError(ErrVerbInternal, "the new pane "+win.ID+" is open, but the old pane was not closed: "+err.Error())
	}
	if err := d.typeResumeWhenReady(sess, pty, win.ID); err != nil {
		return "", d.resumeError(sess, resumePlan{window: win, harness: plan.harness, sessionID: plan.sessionID}, err)
	}
	return win.ID, nil
}

func (d *Daemon) binaryFor(cs *connState) (string, bool) {
	if cs != nil && cs.viaLink {
		allow := d.linkPolicy(cs).Allow
		if !slices.Contains(allow, config.LinkAllowFiles) && !slices.Contains(allow, config.LinkAllowUpdate) {
			return "", false
		}
	}
	bin, err := daemonBinary()
	return bin, err == nil
}
