package session

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Gaurav-Gosain/tuios/internal/lazyre"
)

// claudeAccountsDir is the folder that holds one Claude config folder per
// account. start-agent's account names a folder in it, and nothing else.
const claudeAccountsDir = ".claude-accounts"

var accountNamePattern = lazyre.New(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func claudeAccountsRoot() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(filepath.Join(home, claudeAccountsDir))
}

// resolveAccount turns an account name into its config folder, checked: a
// plain name, a folder that exists, and still inside the accounts root after
// every link is followed.
func resolveAccount(name string) (string, error) {
	if !accountNamePattern().MatchString(name) || strings.Contains(name, "..") {
		return "", errors.New("an account is a folder name of letters, digits, dot, dash and underscore, at most 64, not starting with a dot")
	}
	root, err := claudeAccountsRoot()
	if err != nil {
		return "", errors.New("this machine has no ~/" + claudeAccountsDir + " folder")
	}
	dir, err := filepath.EvalSymlinks(filepath.Join(root, name))
	if err != nil {
		return "", errors.New("no account " + name + " in ~/" + claudeAccountsDir)
	}
	if filepath.Dir(dir) != root {
		return "", errors.New("account " + name + " leads out of ~/" + claudeAccountsDir)
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return "", errors.New("account " + name + " is not a folder")
	}
	return dir, nil
}

// accountOfConfigDir is the account name a CLAUDE_CONFIG_DIR value names, or
// "" when it is not a folder directly in the accounts root.
func accountOfConfigDir(dir string) string {
	if dir == "" {
		return ""
	}
	root, err := claudeAccountsRoot()
	if err != nil {
		return ""
	}
	real, err := filepath.EvalSymlinks(filepath.Clean(dir))
	if err != nil || filepath.Dir(real) != root {
		return ""
	}
	return filepath.Base(real)
}

// paneAccount is the account a pane's agent runs as: the CLAUDE_CONFIG_DIR in
// the env of the pane's foreground process, else of its shell, when that
// folder is directly in ~/.claude-accounts. "" when it is not, and where
// /proc does not exist (not Linux).
func (d *Daemon) paneAccount(sess *Session, w WindowState) string {
	pty := sess.GetPTY(w.PTYID)
	if pty == nil {
		return ""
	}
	shell := pty.ShellPID()
	pids := []int{shell}
	if pgid, ok := freshForegroundPGID(shell); ok && pgid > 0 && pgid != shell {
		pids = []int{pgid, shell}
	}
	for _, pid := range pids {
		data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/environ")
		if err != nil {
			continue
		}
		for kv := range strings.SplitSeq(string(data), "\x00") {
			if dir, ok := strings.CutPrefix(kv, "CLAUDE_CONFIG_DIR="); ok {
				return accountOfConfigDir(dir)
			}
		}
	}
	return ""
}
