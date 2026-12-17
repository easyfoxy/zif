package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kitsunesan13/zif/internal/e27"
)

var testPassword = []byte("test password")

// makeVault compresses a one-file source with the key written to keyTarget
// and returns the vault path and the key that made it.
func makeVault(t *testing.T, base, keyTarget string) (string, *e27.KeyConfig) {
	t.Helper()
	src := filepath.Join(base, "src")
	if err := os.MkdirAll(src, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("hello"), 0644); err != nil {
		t.Fatal(err)
	}
	vault, keyPath, _, err := compressItem(src, filepath.Join(base, "vaults"), keyTarget, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	key, err := e27.LoadKeyFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	return vault, key
}

// A key made with -k my.txt does not have the vault's name, so a plain
// name lookup in the key folder fails. The key ID must still find it.
func TestKeyFinderMatchesByKeyID(t *testing.T) {
	base := t.TempDir()
	keyDir := filepath.Join(base, "keys")
	vault, key := makeVault(t, base, filepath.Join(keyDir, "my.txt"))

	// an unrelated .txt file and a decoy key must not confuse the search
	if err := os.WriteFile(filepath.Join(keyDir, "notes.txt"), []byte("not a key"), 0644); err != nil {
		t.Fatal(err)
	}
	decoy, err := e27.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, "decoy.zifkey.txt"), []byte(decoy.Text()), 0644); err != nil {
		t.Fatal(err)
	}

	got, err := (&keyFinder{dir: keyDir}).find(vault)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID() != key.ID() {
		t.Fatalf("found key %s, want %s", got.ID(), key.ID())
	}
	// the single-vault path (-k <folder>) uses the same lookup
	if k, err := resolveKey(vault, keyDir); err != nil || k.ID() != key.ID() {
		t.Fatalf("resolveKey = %v, %v", k, err)
	}
}

func TestKeyFinderPrefersSameNameAndReportsProblems(t *testing.T) {
	base := t.TempDir()
	vault, key := makeVault(t, base, "")
	keyDir := filepath.Dir(vault) // compress put <stem>.zifkey.txt next to the vault

	got, err := (&keyFinder{dir: keyDir}).find(vault)
	if err != nil || got.ID() != key.ID() {
		t.Fatalf("same-name key: %v, %v", got, err)
	}

	empty := t.TempDir()
	if _, err := (&keyFinder{dir: empty}).find(vault); err == nil || !strings.Contains(err.Error(), "no key file") ||
		!strings.Contains(err.Error(), key.ID()) {
		t.Fatalf("empty key folder: error = %v, want a message naming the key ID", err)
	}

	// a damaged key with the right name is reported, not silently ignored
	damaged := t.TempDir()
	name := vaultStem(vault) + e27.KeyExt
	if err := os.WriteFile(filepath.Join(damaged, name), []byte("-----BEGIN ZIF KEY-----\nAAAA\n-----END ZIF KEY-----\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := (&keyFinder{dir: damaged}).find(vault); err == nil || !strings.Contains(err.Error(), "corrupted") {
		t.Fatalf("damaged key: error = %v, want key is corrupted", err)
	}
}
