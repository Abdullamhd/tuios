package session

import (
	"crypto/sha256"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/Gaurav-Gosain/tuios/internal/atomicfile"
)

// installTarget is the tuios binary install-update replaces. Tests point it
// at a temporary file; empty is the daemon's own executable.
var installTarget string

// verbInstallUpdate installs a tuios binary that is already on this machine,
// such as one a linked computer sent with tuios cp, over the installed tuios.
// It checks the sha256 the caller gives and that the file is built for this
// system, and never runs it. The running daemon keeps its version: moving it
// is for the person (daemon-upgrade is refused over a link). D90 ability 6.
func (d *Daemon) verbInstallUpdate(cs *connState, params json.RawMessage) (any, *verbError) {
	var p struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
	}
	if verr := decodeParams(params, &p); verr != nil {
		return nil, verr
	}
	if !filepath.IsAbs(p.Path) {
		return nil, invalidParam("path", "path must be the absolute path of a tuios binary on this machine")
	}
	want := strings.ToLower(strings.TrimSpace(p.SHA256))
	if len(want) != 64 {
		return nil, invalidParam("sha256", "sha256 is the 64 hex digits of the binary's SHA-256")
	}
	src := realPath(filepath.Clean(p.Path))
	if cs != nil && cs.viaLink {
		_, roots := d.linkWriteRoots(d.linkPolicy(cs))
		if !slices.ContainsFunc(roots, func(r string) bool { return pathUnder(src, r) }) {
			return nil, hintedVerbError(ErrVerbForbidden, "install-update takes a binary only from a files_roots folder of this machine", &VerbHint{
				Param: "path", Detail: "Nothing was installed. Copy the binary here with tuios cp first: it lands in a files_roots folder.",
			})
		}
	}
	target := installTarget
	if target == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, newVerbError(ErrVerbInternal, "cannot find the installed tuios: "+err.Error())
		}
		target = realPath(exe)
	}
	if b := strings.TrimSuffix(filepath.Base(target), ".exe"); b != "tuios" {
		return nil, newVerbError(ErrVerbForbidden, "the daemon does not run from a binary called tuios ("+filepath.Base(target)+"), so nothing is replaced")
	}
	data, err := readRegular(src, 512<<20)
	if err != nil {
		return nil, invalidParam("path", err.Error())
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != want {
		return nil, invalidParam("sha256", "the file's sha256 is "+got+", not the one given. Nothing was installed")
	}
	if err := checkBinaryForHere(src); err != nil {
		return nil, invalidParam("path", err.Error()+". Nothing was installed")
	}
	if err := atomicfile.Write(target, data, 0o755, true); err != nil {
		return nil, newVerbError(ErrVerbInternal, "cannot install over "+target+": "+err.Error())
	}
	LogBasic("install-update put %s (sha256 %s) at %s", src, want, target)
	return map[string]any{
		"type": "update_installed", "installed": target, "sha256": want,
		"daemon_version": d.version, "restart_needed": true,
	}, nil
}

func readRegular(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New(path + " is not a regular file")
	}
	if fi.Size() > limit {
		return nil, errors.New(path + " is larger than 512 MiB")
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

// checkBinaryForHere reads the executable header: the format and CPU must be
// this machine's.
func checkBinaryForHere(path string) error {
	wrong := errors.New("the file is not a " + runtime.GOOS + "/" + runtime.GOARCH + " executable")
	switch runtime.GOOS {
	case "linux":
		f, err := elf.Open(path)
		if err != nil {
			return wrong
		}
		defer f.Close()
		m := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}
		if want, ok := m[runtime.GOARCH]; !ok || f.Machine != want || f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN {
			return wrong
		}
	case "darwin":
		f, err := macho.Open(path)
		if err != nil {
			return wrong
		}
		defer f.Close()
		m := map[string]macho.Cpu{"amd64": macho.CpuAmd64, "arm64": macho.CpuArm64}
		if want, ok := m[runtime.GOARCH]; !ok || f.Cpu != want || f.Type != macho.TypeExec {
			return wrong
		}
	case "windows":
		f, err := pe.Open(path)
		if err != nil {
			return wrong
		}
		defer f.Close()
		m := map[string]uint16{"amd64": pe.IMAGE_FILE_MACHINE_AMD64, "arm64": pe.IMAGE_FILE_MACHINE_ARM64}
		if want, ok := m[runtime.GOARCH]; !ok || f.Machine != want {
			return wrong
		}
	default:
		return errors.New("install-update does not run on " + runtime.GOOS)
	}
	return nil
}
