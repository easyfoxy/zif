package e27

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// detStream is a deterministic byte stream (SHA-256 in counter mode). It
// replaces the random source so key generation is reproducible in tests.
type detStream struct {
	ctr uint64
	buf []byte
}

func (d *detStream) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		if len(d.buf) == 0 {
			var in [8]byte
			binary.BigEndian.PutUint64(in[:], d.ctr)
			d.ctr++
			sum := sha256.Sum256(append([]byte("E27-KAT-stream"), in[:]...))
			d.buf = sum[:]
		}
		c := copy(p[n:], d.buf)
		d.buf = d.buf[c:]
		n += c
	}
	return n, nil
}

// detKey returns the same key for the same start counter on every call and
// every machine. It also builds the lazily created engine, so the key is safe
// to share between parallel tests.
func detKey(t *testing.T, start uint64) *KeyConfig {
	t.Helper()
	old := entropy
	entropy = &detStream{ctr: start}
	defer func() { entropy = old }()
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	k.engine()
	return k
}

// TestSelfTest runs the built-in cipher and vault sanity checks
// (the same checks as `zif -t`).
func TestSelfTest(t *testing.T) {
	if err := SelfTest(); err != nil {
		t.Fatal(err)
	}
}

// The values below are known-answer tests (KAT) pinned from this
// implementation. They are regression guards, not independent reference
// vectors: if one fails, the key generation, the permutation, the hash, the
// duplex mode or the KDF changed behaviour. If that change is intended, the
// vault format changed too (bump magic) and the values must be regenerated.
func TestKAT(t *testing.T) {
	k := detKey(t, 0)
	e := k.engine()

	t.Run("key generation", func(t *testing.T) {
		sum := sha256.Sum256(k.payload)
		got := hex.EncodeToString(sum[:])
		want := "c6ab5e8c94d4a4ce8be1ce2be5c340a5d5604742ae9b8d0fe2a7134c37120275"
		if got != want {
			t.Fatalf("key payload SHA-256 = %s, want %s", got, want)
		}
		if k.ID() != "ae58a6bb" {
			t.Fatalf("key ID = %s, want ae58a6bb", k.ID())
		}
	})

	t.Run("permutation", func(t *testing.T) {
		var z pstate
		e.permute(&z)
		want := pstate{0x79ffb4ef5b6b4fcb, 0xf40e98ea1d852670, 0x7d025ee6cb5e35d6, 0x5c667bedeb700b8a,
			0x2336028e1c936127, 0xc5756f336aadd1a9, 0x4857fc116c557bf5, 0x800c0764015cfe36}
		if z != want {
			t.Fatalf("permute(0) = %#x, want %#x", [8]uint64(z), [8]uint64(want))
		}
	})

	t.Run("hash", func(t *testing.T) {
		if got := hex.EncodeToString(e.hash("E27-KAT-hash", []byte("abc"), 32)); got !=
			"0b744f08938fa56a920177a8ad8c3fcbf882d3f79579669b895ba49b6f129427" {
			t.Fatalf("hash(abc) = %s", got)
		}
		if got := hex.EncodeToString(e.hash("E27-KAT-hash", nil, 32)); got !=
			"76bff80d2b20906766a7f27b00ced0ca736a0e0be5d8c9b8a280c85a8264cde2" {
			t.Fatalf("hash(empty) = %s", got)
		}
	})

	t.Run("authenticated encryption", func(t *testing.T) {
		K := pstate{1, 2, 3, 4, 5, 6, 7, 8}
		data := make([]byte, 100)
		for i := range data {
			data[i] = byte(i)
		}
		tag := e.seal(&K, 5, 1, data)
		sum := sha256.Sum256(data)
		if got := hex.EncodeToString(sum[:]); got != "33fca7cbf13a206ea142dd39a40171a7a086b80a26c12b9daf493f401370488a" {
			t.Fatalf("ciphertext SHA-256 = %s", got)
		}
		if got := hex.EncodeToString(tag[:]); got != "bea0ad742a7dde5e778554d902259f32" {
			t.Fatalf("tag = %s", got)
		}
		if !e.open(&K, 5, 1, data, tag[:]) {
			t.Fatal("open rejected a valid tag")
		}
		for i := range data {
			if data[i] != byte(i) {
				t.Fatalf("decrypted byte %d = %d, want %d", i, data[i], byte(i))
			}
		}
	})

	t.Run("key derivation", func(t *testing.T) {
		salt := make([]byte, saltLen)
		for i := range salt {
			salt[i] = byte(i)
		}
		got := e.deriveKey([]byte("KAT password"), salt, 14)
		want := pstate{0x1fa3efbd8de3ab5a, 0x916b4a78ff45dcb8, 0x4720e4aae0a5c420, 0xddc66ae916553b22,
			0xdef62d8ca80e2eb9, 0xba148855b35c5bb9, 0xc288bf5be5954bcb, 0x95df142f36583853}
		if got != want {
			t.Fatalf("deriveKey = %#x, want %#x", [8]uint64(got), [8]uint64(want))
		}
	})
}

func writeVault(t *testing.T, path string, plain, pw []byte, key *KeyConfig) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := NewEncWriter(f, pw, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := enc.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := enc.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestVaultSizes covers the chunk boundaries: empty input, a single byte,
// exactly one chunk, and one byte more than a chunk.
func TestVaultSizes(t *testing.T) {
	key := detKey(t, 0)
	pw := []byte("test password")
	for _, size := range []int{0, 1, chunkSize, chunkSize + 1} {
		size := size
		t.Run(fmt.Sprintf("%d bytes", size), func(t *testing.T) {
			t.Parallel()
			plain := randBytes(size)
			path := filepath.Join(t.TempDir(), "v.zif")
			writeVault(t, path, plain, pw, key)

			v, err := OpenVault(path, pw, key)
			if err != nil {
				t.Fatal(err)
			}
			defer v.Close()
			if v.Size() != int64(size) {
				t.Fatalf("Size() = %d, want %d", v.Size(), size)
			}
			got := make([]byte, size)
			n, err := v.ReadAt(got, 0)
			if n != size || (err != nil && err != io.EOF) {
				t.Fatalf("ReadAt = %d, %v", n, err)
			}
			if !bytes.Equal(got, plain) {
				t.Fatal("decrypted data differs from the original")
			}
		})
	}
}

// TestVaultErrors checks that each kind of failure gives its own message.
func TestVaultErrors(t *testing.T) {
	key := detKey(t, 0)
	otherKey := detKey(t, 1<<20)
	pw := []byte("test password")
	dir := t.TempDir()
	good := filepath.Join(dir, "good.zif")
	writeVault(t, good, []byte("hello"), pw, key)
	raw, err := os.ReadFile(good)
	if err != nil {
		t.Fatal(err)
	}

	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	flipped := append([]byte(nil), raw...)
	flipped[len(flipped)/2] ^= 1

	// Same data with a valid, recomputed SHA-256 trailer: only the cipher's
	// own authentication can catch this one.
	forged := append([]byte(nil), raw...)
	forged[len(forged)-sumLen-1] ^= 1
	fs := sha256.Sum256(forged[:len(forged)-sumLen])
	copy(forged[len(forged)-sumLen:], fs[:])

	cases := []struct {
		name string
		path string
		pw   []byte
		key  *KeyConfig
		want string
	}{
		{"not a vault", write("junk.zif", bytes.Repeat([]byte("x"), 200)), pw, key, "not a zif vault"},
		{"too short", write("tiny.zif", []byte("E27")), pw, key, "too short"},
		{"flipped byte", write("flip.zif", flipped), pw, key, "checksum mismatch"},
		{"truncated", write("cut.zif", raw[:len(raw)-20]), pw, key, "checksum mismatch"},
		{"wrong key file", good, pw, otherKey, "key ID mismatch"},
		{"wrong password", good, []byte("other password"), key, "wrong password"},
		{"forged trailer", write("forged.zif", forged), pw, key, "wrong password"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v, err := OpenVault(c.path, c.pw, c.key)
			if err == nil {
				v.Close()
				t.Fatal("OpenVault succeeded, want an error")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error = %q, want it to contain %q", err, c.want)
			}
		})
	}
}

// TestVaultKeyID checks that the key ID can be read from a vault without the
// password, and that it is the ID of the key that made the vault.
func TestVaultKeyID(t *testing.T) {
	key := detKey(t, 0)
	dir := t.TempDir()
	path := filepath.Join(dir, "v.zif")
	writeVault(t, path, []byte("hello"), []byte("test password"), key)

	id, err := VaultKeyID(path)
	if err != nil {
		t.Fatal(err)
	}
	if id != key.ID() {
		t.Fatalf("VaultKeyID = %s, want %s", id, key.ID())
	}

	junk := filepath.Join(dir, "junk.zif")
	if err := os.WriteFile(junk, bytes.Repeat([]byte("x"), 200), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := VaultKeyID(junk); err == nil || !strings.Contains(err.Error(), "not a zif vault") {
		t.Fatalf("junk file: error = %v, want not a zif vault", err)
	}
}
