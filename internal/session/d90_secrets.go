package session

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/adrg/xdg"

	"github.com/Gaurav-Gosain/tuios/internal/atomicfile"
	"github.com/Gaurav-Gosain/tuios/internal/config"
)

// The secret store (D90 ability 8). Values are sealed with AES-256-GCM in
// secrets.enc in the state folder; the key is secrets.key in the config
// folder. Both are 0600. No verb returns a value: one leaves the store only as
// an env variable of an agent start-agent starts with secrets. This keeps the
// values out of a backup or a copy of either folder; a program that runs as
// this user can read both files. See docs/D90_THREAT_NOTE.md.
// ponytail: one file, read and sealed whole on each change; fine for tens of
// secrets, a real KV store if it grows to thousands.
var (
	secretStoreFile = func() string { return filepath.Join(xdg.StateHome, "tuios", "secrets.enc") }
	secretKeyFile   = func() string { return filepath.Join(xdg.ConfigHome, "tuios", "secrets.key") }
	secretMu        sync.Mutex
)

const secretMaxValue = 32 << 10

type secretEntry struct {
	Value string `json:"value"`
	SetAt int64  `json:"set_at"`
}

func secretKey(create bool) ([]byte, error) {
	path := secretKeyFile()
	key, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) && create {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		return key, atomicfile.WritePrivate(path, key, true)
	}
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, errors.New(path + " is not a 32 byte key")
	}
	return key, nil
}

func secretGCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// loadSecrets reads the store. A store that does not exist is empty.
func loadSecrets() (map[string]secretEntry, error) {
	sealed, err := os.ReadFile(secretStoreFile())
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]secretEntry{}, nil
	}
	if err != nil {
		return nil, err
	}
	key, err := secretKey(false)
	if err != nil {
		return nil, errors.New("the secret store has no key it can use: " + err.Error())
	}
	g, err := secretGCM(key)
	if err != nil {
		return nil, err
	}
	if len(sealed) < g.NonceSize() {
		return nil, errors.New("the secret store is damaged")
	}
	plain, err := g.Open(nil, sealed[:g.NonceSize()], sealed[g.NonceSize():], nil)
	if err != nil {
		return nil, errors.New("the secret store does not open with its key")
	}
	out := map[string]secretEntry{}
	return out, json.Unmarshal(plain, &out)
}

func saveSecrets(m map[string]secretEntry) error {
	key, err := secretKey(true)
	if err != nil {
		return err
	}
	g, err := secretGCM(key)
	if err != nil {
		return err
	}
	plain, err := json.Marshal(m)
	if err != nil {
		return err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	path := secretStoreFile()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return atomicfile.WritePrivate(path, g.Seal(nonce, nonce, plain, nil), true)
}

func checkSecretName(name string) *verbError {
	if !envNameRE().MatchString(name) || strings.HasPrefix(name, "TUIOS") || name != strings.ToUpper(name) {
		return invalidParam("name", "a secret name is an env name in capitals, such as API_TOKEN, not starting with TUIOS")
	}
	return nil
}

func secretStoreError(err error) *verbError {
	return newVerbError(ErrVerbInternal, "secret store: "+err.Error())
}

func (d *Daemon) verbSecretSet(_ *connState, params json.RawMessage) (any, *verbError) {
	var p struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	if verr := decodeParams(params, &p); verr != nil {
		return nil, verr
	}
	if verr := checkSecretName(p.Name); verr != nil {
		return nil, verr
	}
	if p.Value == "" || len(p.Value) > secretMaxValue || strings.ContainsRune(p.Value, 0) {
		return nil, invalidParam("value", "a value is 1 byte to 32 KiB, with no NUL byte")
	}
	secretMu.Lock()
	defer secretMu.Unlock()
	m, err := loadSecrets()
	if err != nil {
		return nil, secretStoreError(err)
	}
	_, replaced := m[p.Name]
	m[p.Name] = secretEntry{Value: p.Value, SetAt: time.Now().Unix()}
	if err := saveSecrets(m); err != nil {
		return nil, secretStoreError(err)
	}
	LogBasic("Secret %s set", p.Name)
	return map[string]any{"type": "secret_set", "name": p.Name, "replaced": replaced}, nil
}

func (d *Daemon) verbSecretList(_ *connState, _ json.RawMessage) (any, *verbError) {
	secretMu.Lock()
	m, err := loadSecrets()
	secretMu.Unlock()
	if err != nil {
		return nil, secretStoreError(err)
	}
	names := slices.Sorted(func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	})
	rows := make([]map[string]any, 0, len(names))
	for _, n := range names {
		rows = append(rows, map[string]any{"name": n, "set_at": m[n].SetAt})
	}
	return map[string]any{"type": "secret_list", "secrets": rows, "total": len(rows)}, nil
}

func (d *Daemon) verbSecretDelete(_ *connState, params json.RawMessage) (any, *verbError) {
	var p struct {
		Name string `json:"name"`
	}
	if verr := decodeParams(params, &p); verr != nil {
		return nil, verr
	}
	if verr := checkSecretName(p.Name); verr != nil {
		return nil, verr
	}
	secretMu.Lock()
	defer secretMu.Unlock()
	m, err := loadSecrets()
	if err != nil {
		return nil, secretStoreError(err)
	}
	_, had := m[p.Name]
	if had {
		delete(m, p.Name)
		if err := saveSecrets(m); err != nil {
			return nil, secretStoreError(err)
		}
		LogBasic("Secret %s deleted", p.Name)
	}
	return map[string]any{"type": "secret_deleted", "name": p.Name, "deleted": had}, nil
}

// secretEnv gives NAME=value for each name, for start-agent. A caller over a
// link needs the secrets grant, and a pane needs the admin grant: the agent's
// env is readable by whoever can type into its pane.
func (d *Daemon) secretEnv(cs *connState, names []string) ([]string, *verbError) {
	if len(names) == 0 {
		return nil, nil
	}
	if cs != nil && cs.viaLink {
		if verr := d.checkLinkCaps(cs, "start-agent with secrets", []string{config.LinkAllowSecrets}); verr != nil {
			return nil, verr
		}
	} else if pa := d.paneAuthority(cs); pa != nil && !pa.grants.Has(GrantAdmin) {
		return nil, newVerbError(ErrVerbForbidden, "start-agent with secrets needs the admin grant from a pane")
	}
	secretMu.Lock()
	m, err := loadSecrets()
	secretMu.Unlock()
	if err != nil {
		return nil, secretStoreError(err)
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		e, ok := m[n]
		if !ok {
			return nil, invalidParam("secrets", "no secret "+echoName(n)+". Nothing was started")
		}
		out = append(out, n+"="+e.Value)
	}
	return out, nil
}
