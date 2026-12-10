package session

import (
	"errors"
	"os"
	"path/filepath"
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
