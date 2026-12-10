package session

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Gaurav-Gosain/tuios/internal/config"
)

// TestALinkCopyIsHeldToTheRootsOnBothEnds is D90 ability 7: tuios cp moves a
// file with file-read on the machine it comes from and with file writes on the
// one it goes to. The source holds reads to files_read_roots, and the
// destination holds writes to files_roots, so each end keeps its own rule.
func TestALinkCopyIsHeldToTheRootsOnBothEnds(t *testing.T) {
	d, sp := startTestDaemon(t)
	base := t.TempDir()
	readRoot, writeRoot, other := filepath.Join(base, "out"), filepath.Join(base, "in"), filepath.Join(base, "other")
	for _, dir := range []string{readRoot, writeRoot, other} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "f.txt"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	d.SetLinkPolicies(map[string]config.HostConfig{
		"laptop": {Allow: []string{"list", "files"}, FilesReadRoots: []string{readRoot}, FilesRoots: []string{writeRoot}},
		"reader": {Allow: []string{"list"}, FilesReadRoots: []string{readRoot}, FilesRoots: []string{writeRoot}},
	})
	link := d90Link(t, sp, "laptop", true)

	result(t, callP(link, t, "file-read", map[string]any{"path": filepath.Join(readRoot, "f.txt")}))
	mustRefuse(t, callP(link, t, "file-read", map[string]any{"path": filepath.Join(other, "f.txt")}), ErrVerbForbidden, "a read outside files_read_roots")

	result(t, callP(link, t, "file-mkdir", map[string]any{"path": filepath.Join(writeRoot, "new")}))
	mustRefuse(t, callP(link, t, "file-mkdir", map[string]any{"path": filepath.Join(other, "new")}), ErrVerbForbidden, "a write outside files_roots")
	if _, err := os.Stat(filepath.Join(other, "new")); err == nil {
		t.Error("a refused write made the folder anyway")
	}

	reader := d90Link(t, sp, "reader", true)
	mustRefuse(t, callP(reader, t, "file-mkdir", map[string]any{"path": filepath.Join(writeRoot, "new2")}), ErrVerbForbidden, "a write without the files grant")
	mustRefuse(t, callP(d90Link(t, sp, "stranger", true), t, "file-read", map[string]any{"path": filepath.Join(readRoot, "f.txt")}), ErrVerbForbidden, "a read from a pinned peer with no table")
}
