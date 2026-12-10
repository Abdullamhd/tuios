package hostsetup

import (
	"os"
	"path/filepath"
	"testing"
)

// TestRemoveAuthorizedKeysDropsAPairedDevice: unpair removes the key that
// tuios pair added for the device, and no other line.
func TestRemoveAuthorizedKeysDropsAPairedDevice(t *testing.T) {
	p := filepath.Join(t.TempDir(), "authorized_keys")
	in := "ssh-ed25519 AAAAmine me@desk\n" +
		`command="tuios stdio-proxy --as phone",restrict ssh-ed25519 AAAAphone ` + PairTag("phone") + "\n" +
		`command="tuios stdio-proxy --as phone2",restrict ssh-ed25519 AAAAphone2 ` + PairTag("phone2") + "\n"
	if err := os.WriteFile(p, []byte(in), 0o600); err != nil {
		t.Fatal(err)
	}
	n, err := RemoveAuthorizedKeys(p, "phone")
	if err != nil || n != 1 {
		t.Fatalf("removed %d, %v; want 1 line", n, err)
	}
	got, _ := os.ReadFile(p)
	want := "ssh-ed25519 AAAAmine me@desk\n" +
		`command="tuios stdio-proxy --as phone2",restrict ssh-ed25519 AAAAphone2 ` + PairTag("phone2") + "\n"
	if string(got) != want {
		t.Errorf("authorized_keys after unpair:\n%s\nwant:\n%s", got, want)
	}
}
