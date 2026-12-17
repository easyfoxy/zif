//go:build unix

package app

import (
	"bufio"
	cryptoRand "crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Kitsunesan13/zif/internal/e27"
)

func TestCompressFollowsRootSymlink(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.MkdirAll(real, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(real, "a.txt"), []byte("important"), 0644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skip("cannot create symlink:", err)
	}

	vault, keyPath, sum, err := compressItem(link, filepath.Join(base, "out"), "", testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Files != 1 || len(sum.Skipped) != 0 {
		t.Fatalf("summary = %+v, want the target's single file stored and nothing skipped", sum)
	}
	key, err := e27.LoadKeyFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	restored := filepath.Join(base, "restored")
	if err := decompressSingleFile(vault, restored, testPassword, key); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(restored, "real", "a.txt"))
	if err != nil || string(got) != "important" {
		t.Fatalf("restored file: %q, %v", got, err)
	}
}

func TestCompressReportsSkippedItems(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	src := filepath.Join(base, "src")
	if err := os.MkdirAll(src, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a.txt", filepath.Join(src, "lnk")); err != nil {
		t.Skip("cannot create symlink:", err)
	}
	if err := syscall.Mkfifo(filepath.Join(src, "pipe"), 0600); err != nil {
		t.Skip("cannot create a named pipe:", err)
	}
	_, _, sum, err := compressItem(src, filepath.Join(base, "out"), "", testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Files != 1 || len(sum.Skipped) != 2 {
		t.Fatalf("summary = %+v, want 1 file stored and 2 items skipped", sum)
	}
}

func TestCompressRefusesWhenNothingIsStored(t *testing.T) {
	base := t.TempDir()
	fifo := filepath.Join(base, "pipe")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Skip("cannot create a named pipe:", err)
	}
	out := filepath.Join(base, "out")
	_, _, _, err := compressItem(fifo, out, "", testPassword)
	if err == nil || !strings.Contains(err.Error(), "nothing to compress") {
		t.Fatalf("error = %v, want nothing to compress", err)
	}
	if left, _ := os.ReadDir(out); len(left) != 0 {
		t.Fatalf("files were left behind: %v", left)
	}
}

// TestHelperCompress is not a real test: TestInterruptCleansUp runs it in a
// child process so that a genuine SIGINT can be sent to it.
func TestHelperCompress(t *testing.T) {
	src := os.Getenv("ZIF_HELPER_SRC")
	if src == "" {
		t.Skip("helper for TestInterruptCleansUp")
	}
	testHookReady = func() { fmt.Println("READY") }
	_, _, _, err := compressItem(src, os.Getenv("ZIF_HELPER_DEST"), "", testPassword)
	switch {
	case errors.Is(err, ErrInterrupted):
		os.Exit(130)
	case err != nil:
		fmt.Println("ERROR:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

func TestInterruptCleansUp(t *testing.T) {
	base := t.TempDir()
	src := filepath.Join(base, "src")
	dest := filepath.Join(base, "out")
	if err := os.MkdirAll(src, 0755); err != nil {
		t.Fatal(err)
	}
	big := make([]byte, 40<<20)
	if _, err := io.ReadFull(randReader{}, big); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "big.bin"), big, 0644); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperCompress$")
	cmd.Env = append(os.Environ(), "ZIF_HELPER_SRC="+src, "ZIF_HELPER_DEST="+dest)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(stdout)
	ready := false
	for sc.Scan() {
		if sc.Text() == "READY" {
			ready = true
			break
		}
	}
	if !ready {
		cmd.Wait()
		t.Fatal("the helper process never became ready")
	}
	go io.Copy(io.Discard, stdout)
	time.Sleep(150 * time.Millisecond)
	cmd.Process.Signal(os.Interrupt)

	err = cmd.Wait()
	var ee *exec.ExitError
	switch {
	case err == nil:
		t.Skip("compression finished before the signal arrived")
	case errors.As(err, &ee) && ee.ExitCode() == 130:
	default:
		t.Fatalf("helper exit: %v, want exit code 130 (interrupted)", err)
	}
	left, _ := os.ReadDir(dest)
	if len(left) != 0 {
		var names []string
		for _, e := range left {
			names = append(names, e.Name())
		}
		t.Fatalf("Ctrl+C left files behind: %v", names)
	}
}

// randReader fills buffers with random bytes without importing crypto/rand
// under a second name in the test file above.
type randReader struct{}

func (randReader) Read(p []byte) (int, error) { return cryptoRand.Read(p) }
