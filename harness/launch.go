package harness

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Launch is how a new agent of this harness is started with a choice the
// person made: the model, the effort and the permission mode, each as the
// flag the harness takes and the values it accepts. Claude Code's is
//
//	model_flag      = "--model"
//	models          = ["fable", "opus", "sonnet", "haiku"]
//	effort_flag     = "--effort"
//	efforts         = ["low", "medium", "high", "xhigh", "max"]
//	permission_flag = "--permission-mode"
//	permissions     = ["manual", "acceptEdits", "plan", "auto", "dontAsk", "bypassPermissions"]
//	risky_permissions = ["bypassPermissions"]
//
// A harness with no table, or no flag for an option, takes no such choice:
// start-agent refuses it by name rather than guess a flag.
//
// It also says how to ask the harness whether it is signed in, for the New
// agent sheet: SignedInArgs is run on the harness's own program, never on a
// program the manifest names, and its output is read only for the match.
type Launch struct {
	// ModelFlag takes a model name. Models are names to suggest; any other
	// name that is one plain word is passed too, since a harness learns new
	// models faster than a manifest does.
	ModelFlag string   `toml:"model_flag"`
	Models    []string `toml:"models"`
	// EffortFlag takes one of Efforts.
	EffortFlag string   `toml:"effort_flag"`
	Efforts    []string `toml:"efforts"`
	// PermissionFlag takes one of Permissions. RiskyPermissions are the
	// ones that turn approvals off, shown with a warning and never chosen
	// for the person. DefaultPermission is the mode the harness uses with
	// no flag, so a choice of it passes no flag.
	PermissionFlag    string   `toml:"permission_flag"`
	Permissions       []string `toml:"permissions"`
	RiskyPermissions  []string `toml:"risky_permissions"`
	DefaultPermission string   `toml:"default_permission"`
	// SignedInArgs are the arguments that make the harness say whether it
	// is signed in, and SignedInMatch the pattern its output matches when it
	// is. Both or neither.
	SignedInArgs  []string `toml:"signed_in_args"`
	SignedInMatch string   `toml:"signed_in_match"`
	// VersionArgs make the harness print its version; the first version
	// number on its first line is kept.
	VersionArgs []string `toml:"version_args"`
	// KeyEnv are the env names the harness reads an API key from, so a
	// person can see which of them the secret store holds. Names only.
	KeyEnv []string `toml:"key_env"`
	// AskArgs make the harness ask the person before it runs a command or
	// edits a file; AsksByDefault says it does so with no flag. start-agent's
	// permission mode "ask" uses them, and refuses a harness with neither.
	AskArgs       []string `toml:"ask_args"`
	AsksByDefault bool     `toml:"asks_by_default"`
	// AskEnv are NAME=VALUE pairs set on the agent's process to make it ask,
	// for a harness that takes its permissions from env (opencode).
	AskEnv []string `toml:"ask_env"`
	// AskEnvDrop names env the caller may not set when ask is on: config
	// that could undo AskEnv.
	AskEnvDrop []string `toml:"ask_env_drop"`
	// AddDirFlag gives the harness one more directory it may work in, once
	// per directory (Claude Code's --add-dir). A start-agent preset's
	// add_dirs go through it; a harness without one refuses them.
	AddDirFlag string `toml:"add_dir_flag"`
	// Source is where the flags and values came from, in words.
	Source string `toml:"source"`

	signedIn *regexp.Regexp
}

const launchValueMax = 128

// LaunchValueOK reports whether v can follow a launch flag as one argument:
// not empty, not a flag itself, no space or control character, and short.
// The argv is exec'd with no shell, so this is about what the harness reads,
// not about quoting.
func LaunchValueOK(v string) bool {
	if v == "" || len(v) > launchValueMax || v[0] == '-' {
		return false
	}
	return !strings.ContainsFunc(v, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
}

func (l *Launch) normalize() error {
	l.Source = strings.TrimSpace(l.Source)
	for _, f := range []struct{ name, flag string }{{"model_flag", l.ModelFlag}, {"effort_flag", l.EffortFlag}, {"permission_flag", l.PermissionFlag}, {"add_dir_flag", l.AddDirFlag}} {
		if f.flag != "" && (len(f.flag) < 2 || f.flag[0] != '-' || strings.Contains(f.flag, "=") || !safeResumeToken(f.flag)) {
			return errorf("%s %q: a flag is - or -- and then letters, digits and _ . / : + -", f.name, f.flag)
		}
	}
	for _, list := range []struct {
		name, flag string
		values     []string
	}{{"models", l.ModelFlag, l.Models}, {"efforts", l.EffortFlag, l.Efforts}, {"permissions", l.PermissionFlag, l.Permissions}} {
		if len(list.values) > 0 && list.flag == "" {
			return errorf("%s are listed with no flag to pass them", list.name)
		}
		if len(list.values) > 32 {
			return errorf("%s list %d values, limit 32", list.name, len(list.values))
		}
		for _, v := range list.values {
			if !LaunchValueOK(v) {
				return errorf("%s value %q: one word, not starting with -", list.name, v)
			}
		}
	}
	if l.EffortFlag != "" && len(l.Efforts) == 0 {
		return errorf("effort_flag %q lists no efforts", l.EffortFlag)
	}
	if l.PermissionFlag != "" && len(l.Permissions) == 0 {
		return errorf("permission_flag %q lists no permissions", l.PermissionFlag)
	}
	for _, p := range l.RiskyPermissions {
		if !slices.Contains(l.Permissions, p) {
			return errorf("risky_permissions %q is not in permissions", p)
		}
	}
	if l.DefaultPermission != "" && !slices.Contains(l.Permissions, l.DefaultPermission) {
		return errorf("default_permission %q is not in permissions", l.DefaultPermission)
	}
	if slices.Contains(l.RiskyPermissions, l.DefaultPermission) && l.DefaultPermission != "" {
		return errorf("default_permission %q is a risky one", l.DefaultPermission)
	}
	if (len(l.SignedInArgs) == 0) != (l.SignedInMatch == "") {
		return errorf("signed_in_args and signed_in_match go together")
	}
	if len(l.SignedInArgs) > 8 {
		return errorf("signed_in_args has %d arguments, limit 8", len(l.SignedInArgs))
	}
	for _, a := range l.SignedInArgs {
		if !safeResumeToken(a) {
			return errorf("signed_in_args %q: letters, digits and _ . / : = + - only", a)
		}
	}
	if len(l.VersionArgs) > 8 {
		return errorf("version_args has %d arguments, limit 8", len(l.VersionArgs))
	}
	for _, a := range l.VersionArgs {
		if !safeResumeToken(a) {
			return errorf("version_args %q: letters, digits and _ . / : = + - only", a)
		}
	}
	if len(l.AskArgs) > 8 {
		return errorf("ask_args has %d arguments, limit 8", len(l.AskArgs))
	}
	for _, a := range l.AskArgs {
		if !safeResumeToken(a) {
			return errorf("ask_args %q: letters, digits and _ . / : = + - only", a)
		}
	}
	for _, k := range l.AskEnvDrop {
		if !keyEnvName.MatchString(k) {
			return errorf("ask_env_drop %q: an env name in capitals", k)
		}
	}
	for _, kv := range l.AskEnv {
		if k, _, ok := strings.Cut(kv, "="); !ok || !keyEnvName.MatchString(k) {
			return errorf("ask_env %q: NAME=VALUE with an env name in capitals", kv)
		}
	}
	for _, k := range l.KeyEnv {
		if !keyEnvName.MatchString(k) {
			return errorf("key_env %q: an env name in capitals, digits and _", k)
		}
	}
	if l.SignedInMatch != "" {
		re, err := regexp.Compile(l.SignedInMatch)
		if err != nil {
			return errorf("signed_in_match: %w", err)
		}
		l.signedIn = re
	}
	return nil
}

// SignedIn reports whether output, what SignedInArgs printed, says the
// harness is signed in. ok is false when the manifest has no check.
func (l *Launch) SignedIn(output []byte) (signedIn, ok bool) {
	if l.signedIn == nil {
		return false, false
	}
	return l.signedIn.Match(output), true
}

// RiskyPermission reports whether mode turns approvals off.
func (l Launch) RiskyPermission(mode string) bool { return slices.Contains(l.RiskyPermissions, mode) }

var keyEnvName = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

var versionWord = regexp.MustCompile(`v?[0-9]+\.[0-9]+(\.[0-9]+)?[0-9A-Za-z.+-]*`)

// Version picks the version number from what VersionArgs printed: the first
// one on its first line, at most 64 bytes, or "".
func (l *Launch) Version(output []byte) string {
	line, _, _ := strings.Cut(strings.TrimSpace(string(output)), "\n")
	v := versionWord.FindString(line)
	if len(v) > 64 {
		return ""
	}
	return v
}

// AskPermission is the permission mode that means "ask the person before
// running a command or editing a file", for every harness: Launch.AskArgs
// says how each one does it.
const AskPermission = "ask"

// Ask says how the harness can be made to ask before acting: "flag" (its
// AskArgs), "default" (it does with no flag), or "" (tuios knows no way).
func (l Launch) Ask() string {
	switch {
	case len(l.AskArgs) > 0:
		return "flag"
	case len(l.AskEnv) > 0:
		return "env"
	case l.AsksByDefault:
		return "default"
	}
	return ""
}

// WithAskEnv returns env with every name AskEnv sets or AskEnvDrop names
// removed, then AskEnv added last, so the process sees tuios's values.
func (l Launch) WithAskEnv(env []string) []string {
	if len(l.AskEnv) == 0 {
		return env
	}
	drop := slices.Clone(l.AskEnvDrop)
	for _, kv := range l.AskEnv {
		k, _, _ := strings.Cut(kv, "=")
		drop = append(drop, k)
	}
	out := make([]string, 0, len(env)+len(l.AskEnv))
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		if !slices.Contains(drop, k) {
			out = append(out, kv)
		}
	}
	return append(out, l.AskEnv...)
}
