// Package app wires the building blocks together into the compress-and-seal
// and open-and-extract workflows used by the command line.
package app

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/Kitsunesan13/zif/internal/archive"
	"github.com/Kitsunesan13/zif/internal/e27"
	"github.com/Kitsunesan13/zif/internal/term"
)

func randomStem() (string, error) {
	b := make([]byte, 8)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func isInside(child, parent string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)))
}

// ErrInterrupted is returned when a compression is cancelled with Ctrl+C.
// All temporary files and the key file of that run have been removed.
var ErrInterrupted = errors.New("interrupted")

// testHookReady, when set by a test, is called once Ctrl+C handling is active.
var testHookReady func()

// cancelWriter makes a long write stop soon after Ctrl+C was pressed.
type cancelWriter struct {
	w    io.Writer
	flag *atomic.Bool
}

func (c cancelWriter) Write(p []byte) (int, error) {
	if c.flag.Load() {
		return 0, ErrInterrupted
	}
	return c.w.Write(p)
}

func compressItem(srcPath, destDir, keyTarget string, password []byte) (vaultPath, keyPath string, summary archive.Summary, err error) {
	absSrc, err := filepath.Abs(srcPath)
	if err != nil {
		return "", "", summary, err
	}
	// A symlink given as the source means "the thing it points to".
	realSrc, err := filepath.EvalSymlinks(absSrc)
	if err != nil {
		return "", "", summary, err
	}
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return "", "", summary, err
	}
	if isInside(absDest, absSrc) || isInside(absDest, realSrc) {
		return "", "", summary, errors.New("destination must not be inside the source")
	}

	stem, err := randomStem()
	if err != nil {
		return "", "", summary, err
	}
	vPath := filepath.Join(absDest, stem+e27.VaultExt)

	var kPath string
	switch {
	case strings.HasSuffix(strings.ToLower(keyTarget), ".txt"):
		kPath, err = filepath.Abs(keyTarget)
	case keyTarget != "":
		var keyDir string
		keyDir, err = filepath.Abs(keyTarget)
		kPath = filepath.Join(keyDir, stem+e27.KeyExt)
	default:
		kPath = filepath.Join(absDest, stem+e27.KeyExt)
	}
	if err != nil {
		return "", "", summary, err
	}
	if isInside(kPath, absSrc) || isInside(kPath, realSrc) {
		return "", "", summary, errors.New("key file must not be inside the source")
	}

	if err := os.MkdirAll(absDest, 0755); err != nil {
		return "", "", summary, err
	}
	if err := os.MkdirAll(filepath.Dir(kPath), 0755); err != nil {
		return "", "", summary, err
	}

	var created []string
	var f *os.File
	defer func() {
		if err != nil {
			if f != nil {
				f.Close()
			}
			for _, p := range created {
				os.Remove(p)
			}
		}
	}()

	// Ctrl+C (or SIGTERM) must not leave a key file or a half-written vault
	// behind: note the request, stop at the next safe point, and let the
	// cleanup above remove everything. A second Ctrl+C quits at once.
	var interrupted atomic.Bool
	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	stopWatch := make(chan struct{})
	go func() {
		select {
		case <-sigs:
			interrupted.Store(true)
			fmt.Fprintln(os.Stderr, "\nInterrupted: cleaning up (press Ctrl+C again to quit at once)...")
			select {
			case <-sigs:
				os.Exit(130)
			case <-stopWatch:
			}
		case <-stopWatch:
		}
	}()
	defer func() {
		signal.Stop(sigs)
		close(stopWatch)
	}()
	if testHookReady != nil {
		testHookReady()
	}

	key, err := e27.GenerateKey()
	if err != nil {
		return "", "", summary, err
	}

	kf, err := os.OpenFile(kPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", "", summary, err
	}
	created = append(created, kPath)
	if _, err = kf.WriteString(key.Text()); err != nil {
		kf.Close()
		return "", "", summary, err
	}
	if err = kf.Close(); err != nil {
		return "", "", summary, err
	}

	if _, statErr := os.Lstat(vPath); statErr == nil {
		return "", "", summary, fmt.Errorf("refusing to overwrite existing file: %s", vPath)
	}
	tmpPath := vPath + ".tmp"
	f, err = os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return "", "", summary, err
	}
	created = append(created, tmpPath)

	enc, err := e27.NewEncWriter(f, password, key)
	if err != nil {
		return "", "", summary, fmt.Errorf("encryption failed: %v", err)
	}
	if interrupted.Load() {
		return "", "", summary, ErrInterrupted
	}
	summary, err = archive.ZipReport(realSrc, cancelWriter{enc, &interrupted})
	if interrupted.Load() {
		return "", "", summary, ErrInterrupted
	}
	if err != nil {
		return "", "", summary, fmt.Errorf("compression failed: %v", err)
	}
	if summary.Files+summary.Dirs == 0 {
		err = errors.New("nothing to compress: the source is not a regular file or a folder")
		return "", "", summary, err
	}
	if err = enc.Close(); err != nil {
		return "", "", summary, fmt.Errorf("encryption failed: %v", err)
	}
	if err = f.Sync(); err != nil {
		return "", "", summary, err
	}
	if err = f.Close(); err != nil {
		return "", "", summary, err
	}
	if interrupted.Load() {
		return "", "", summary, ErrInterrupted
	}
	if err = os.Rename(tmpPath, vPath); err != nil {
		return "", "", summary, err
	}
	return vPath, kPath, summary, nil
}

func decompressSingleFile(archivePath, destDir string, password []byte, key *e27.KeyConfig) error {
	v, err := e27.OpenVault(archivePath, password, key)
	if err != nil {
		return fmt.Errorf("decryption failed: %v", err)
	}
	defer v.Close()
	if err := archive.Unzip(v, v.Size(), destDir); err != nil {
		return fmt.Errorf("extraction failed: %v", err)
	}
	return nil
}

func vaultStem(path string) string {
	return strings.TrimSuffix(filepath.Base(path), e27.VaultExt)
}

// keyFinder locates the key file of a vault inside a key folder.
type keyFinder struct {
	dir    string
	loaded bool
	byID   map[string]*e27.KeyConfig
}

// find returns the key that made the vault at vaultPath. It first tries the
// normal <vault name>.zifkey.txt; if that is missing or belongs to another
// vault it looks for any key file in the folder with the vault's key ID, so
// renamed keys and keys made with -k my.txt are found too.
func (kf *keyFinder) find(vaultPath string) (*e27.KeyConfig, error) {
	id, err := e27.VaultKeyID(vaultPath)
	if err != nil {
		return nil, err
	}
	var sameNameErr error
	named := filepath.Join(kf.dir, vaultStem(vaultPath)+e27.KeyExt)
	if _, statErr := os.Stat(named); statErr == nil {
		k, err := e27.LoadKeyFile(named)
		if err == nil && k.ID() == id {
			return k, nil
		}
		sameNameErr = err // a damaged key file is worth reporting
	}
	if !kf.loaded {
		kf.scan()
	}
	if k, ok := kf.byID[id]; ok {
		return k, nil
	}
	if sameNameErr != nil {
		return nil, sameNameErr
	}
	return nil, fmt.Errorf("no key file in %s matches this vault (key ID %s)", kf.dir, id)
}

func (kf *keyFinder) scan() {
	kf.loaded = true
	kf.byID = make(map[string]*e27.KeyConfig)
	entries, err := os.ReadDir(kf.dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".txt") {
			continue
		}
		if info, err := e.Info(); err != nil || !info.Mode().IsRegular() || info.Size() > 64<<10 {
			continue // a key file is about 10 KB; skip anything else
		}
		if k, err := e27.LoadKeyFile(filepath.Join(kf.dir, e.Name())); err == nil {
			kf.byID[k.ID()] = k
		}
	}
}

func resolveKey(vaultPath, keyArg string) (*e27.KeyConfig, error) {
	if keyArg == "" {
		return pasteKey()
	}
	if st, err := os.Stat(keyArg); err == nil && st.IsDir() {
		return (&keyFinder{dir: keyArg}).find(vaultPath)
	}
	return e27.LoadKeyFile(keyArg)
}

func pasteKey() (*e27.KeyConfig, error) {
	fmt.Fprintln(os.Stderr, "No -k given. Paste the key block (BEGIN ... END), then press Enter:")
	var sb strings.Builder
	for {
		line, err := term.Stdin.ReadString('\n')
		sb.WriteString(line)
		if strings.TrimSpace(line) == e27.KeyEnd || err != nil {
			break
		}
	}
	return e27.ParseKey(sb.String())
}
