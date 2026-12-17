package archive

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// makeZip builds an in-memory zip from the given entries (name -> content).
// Names are written exactly as given, so malicious names can be tested.
func makeZip(t *testing.T, entries ...[2]string) *bytes.Reader {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		w, err := zw.Create(e[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(buf.Bytes())
}

func unzip(r *bytes.Reader, dir string) error { return Unzip(r, r.Size(), dir) }

func TestRoundTrip(t *testing.T) {
	src := filepath.Join(t.TempDir(), "project")
	files := map[string]string{
		"a.txt":        "hello",
		"empty.bin":    "",
		"sub/b.txt":    "nested",
		"sub/deep/c.x": strings.Repeat("z", 100000),
	}
	for name, data := range files {
		p := filepath.Join(src, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}

	var buf bytes.Buffer
	if err := Zip(src, &buf); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	if err := Unzip(bytes.NewReader(buf.Bytes()), int64(buf.Len()), out); err != nil {
		t.Fatal(err)
	}
	for name, want := range files {
		got, err := os.ReadFile(filepath.Join(out, "project", filepath.FromSlash(name)))
		if err != nil || string(got) != want {
			t.Errorf("%s: got %d bytes, err %v; want %d bytes", name, len(got), err, len(want))
		}
	}
}

func TestZipSlipRejected(t *testing.T) {
	for _, name := range []string{"../evil.txt", "a/../../evil.txt", "../../../../tmp/evil.txt"} {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			out := filepath.Join(parent, "out")
			err := unzip(makeZip(t, [2]string{"ok.txt", "fine"}, [2]string{name, "bad"}), out)
			if err == nil || !strings.Contains(err.Error(), "illegal path") {
				t.Fatalf("error = %v, want illegal path", err)
			}
			if _, err := os.Stat(filepath.Join(parent, "evil.txt")); err == nil {
				t.Fatal("file escaped the output folder")
			}
			// Nothing at all may be extracted when any entry is rejected.
			if _, err := os.Stat(filepath.Join(out, "ok.txt")); err == nil {
				t.Fatal("a valid entry was extracted before the bad one was caught")
			}
		})
	}
}

func TestRefusesToOverwrite(t *testing.T) {
	out := t.TempDir()
	if err := unzip(makeZip(t, [2]string{"a.txt", "first"}), out); err != nil {
		t.Fatal(err)
	}
	err := unzip(makeZip(t, [2]string{"b.txt", "new"}, [2]string{"a.txt", "second"}), out)
	if err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("error = %v, want refusing to overwrite", err)
	}
	got, _ := os.ReadFile(filepath.Join(out, "a.txt"))
	if string(got) != "first" {
		t.Fatalf("existing file was changed to %q", got)
	}
	if _, err := os.Stat(filepath.Join(out, "b.txt")); err == nil {
		t.Fatal("other entries were extracted although the archive was refused")
	}
}

func TestDuplicateEntriesRejected(t *testing.T) {
	err := unzip(makeZip(t, [2]string{"a.txt", "1"}, [2]string{"a.txt", "2"}), t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "duplicate entry") {
		t.Fatalf("error = %v, want duplicate entry", err)
	}
}

func TestSymlinkInOutputPathNotFollowed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need extra privileges on Windows")
	}
	base := t.TempDir()
	out, outside := filepath.Join(base, "out"), filepath.Join(base, "outside")
	for _, d := range []string{out, outside} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(out, "dir")); err != nil {
		t.Skip("cannot create symlink:", err)
	}
	err := unzip(makeZip(t, [2]string{"dir/a.txt", "payload"}), out)
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("error = %v, want a symlink refusal", err)
	}
	if left, _ := os.ReadDir(outside); len(left) != 0 {
		t.Fatalf("a file was written through the symlink: %v", left)
	}
}

func TestSymlinkEntryRejected(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	h := &zip.FileHeader{Name: "link"}
	h.SetMode(os.ModeSymlink | 0777)
	w, err := zw.CreateHeader(h)
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("/etc/passwd"))
	zw.Close()

	err = Unzip(bytes.NewReader(buf.Bytes()), int64(buf.Len()), t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "unsupported entry type") {
		t.Fatalf("error = %v, want unsupported entry type", err)
	}
}

func TestNotAZip(t *testing.T) {
	r := bytes.NewReader([]byte("this is not a zip file"))
	if err := Unzip(r, r.Size(), t.TempDir()); err == nil {
		t.Fatal("Unzip accepted data that is not a zip archive")
	}
}

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, data := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}
}

func zipToReader(t *testing.T, src string) (*bytes.Reader, Summary) {
	t.Helper()
	var buf bytes.Buffer
	sum, err := ZipReport(src, &buf)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(buf.Bytes()), sum
}

func TestZipReportListsSkippedSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need extra privileges on Windows")
	}
	src := filepath.Join(t.TempDir(), "proj")
	writeTree(t, src, map[string]string{"a.txt": "hello"})
	link := filepath.Join(src, "lnk")
	if err := os.Symlink("a.txt", link); err != nil {
		t.Skip("cannot create symlink:", err)
	}
	r, sum := zipToReader(t, src)
	if sum.Files != 1 || sum.Dirs != 1 || len(sum.Skipped) != 1 || sum.Skipped[0] != link {
		t.Fatalf("summary = %+v, want 1 file, 1 folder and %s skipped", sum, link)
	}
	out := t.TempDir()
	if err := unzip(r, out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(out, "proj", "lnk")); err == nil {
		t.Fatal("the symlink was stored")
	}
}

func TestZipReportRootSymlinkStoresNothing(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need extra privileges on Windows")
	}
	base := t.TempDir()
	writeTree(t, filepath.Join(base, "real"), map[string]string{"a.txt": "x"})
	link := filepath.Join(base, "link")
	if err := os.Symlink("real", link); err != nil {
		t.Skip("cannot create symlink:", err)
	}
	_, sum := zipToReader(t, link)
	if sum.Files+sum.Dirs != 0 || len(sum.Skipped) != 1 {
		t.Fatalf("summary = %+v: a symlink given as source must store nothing and be reported", sum)
	}
}

func TestUnzipRestoresTimes(t *testing.T) {
	src := filepath.Join(t.TempDir(), "proj")
	writeTree(t, src, map[string]string{"old.txt": "x", "sub/n.txt": "y"})
	fileTime := time.Date(2001, 1, 1, 12, 0, 0, 0, time.UTC)
	dirTime := time.Date(2002, 2, 2, 12, 0, 0, 0, time.UTC)
	if err := os.Chtimes(filepath.Join(src, "old.txt"), fileTime, fileTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(src, "sub", "n.txt"), fileTime, fileTime); err != nil {
		t.Fatal(err)
	}
	// set after the files above, because writing into a folder changes its time
	if err := os.Chtimes(filepath.Join(src, "sub"), dirTime, dirTime); err != nil {
		t.Fatal(err)
	}
	r, _ := zipToReader(t, src)
	out := t.TempDir()
	if err := unzip(r, out); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]time.Time{
		filepath.Join(out, "proj", "old.txt"):      fileTime,
		filepath.Join(out, "proj", "sub", "n.txt"): fileTime,
		filepath.Join(out, "proj", "sub"):          dirTime,
	} {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if !st.ModTime().Equal(want) {
			t.Errorf("%s: modification time %v, want %v", path, st.ModTime(), want)
		}
	}
}

func TestUnzipRestoresFolderPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no Unix permission bits")
	}
	src := filepath.Join(t.TempDir(), "proj")
	writeTree(t, src, map[string]string{"private/f.txt": "secret", "locked/g.txt": "ro"})
	if err := os.Chmod(filepath.Join(src, "private"), 0700); err != nil {
		t.Fatal(err)
	}
	// a read-only folder must still be filled while it is extracted
	if err := os.Chmod(filepath.Join(src, "locked"), 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(filepath.Join(src, "locked"), 0700)
	r, _ := zipToReader(t, src)
	out := t.TempDir()
	if err := unzip(r, out); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(filepath.Join(out, "proj", "locked"), 0700)
	for name, want := range map[string]os.FileMode{"private": 0700, "locked": 0700} {
		// owner access is always kept (|0700), so 0500 comes back as 0700
		st, err := os.Stat(filepath.Join(out, "proj", name))
		if err != nil {
			t.Fatal(err)
		}
		if got := st.Mode().Perm(); got != want {
			t.Errorf("%s: permissions %o, want %o", name, got, want)
		}
	}
	if _, err := os.Stat(filepath.Join(out, "proj", "locked", "g.txt")); err != nil {
		t.Fatalf("file in the read-only folder was not extracted: %v", err)
	}
}

func TestUnzipLeavesExistingFolderAlone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no Unix permission bits")
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	h := &zip.FileHeader{Name: "proj/"}
	h.SetMode(os.ModeDir | 0700)
	if _, err := zw.CreateHeader(h); err != nil {
		t.Fatal(err)
	}
	w, err := zw.Create("proj/a.txt")
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("x"))
	zw.Close()

	out := t.TempDir()
	existing := filepath.Join(out, "proj")
	if err := os.Mkdir(existing, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(existing, 0755); err != nil {
		t.Fatal(err)
	}
	if err := Unzip(bytes.NewReader(buf.Bytes()), int64(buf.Len()), out); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(existing)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0755 {
		t.Fatalf("an existing folder was changed to %o", st.Mode().Perm())
	}
}
