// Package archive builds zip archives and extracts them safely.
package archive

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Summary describes what Zip put into an archive.
type Summary struct {
	Files   int      // regular files stored
	Dirs    int      // folders stored
	Skipped []string // symlinks and special files that were NOT stored
}

// Zip writes source (a file or a folder) into w as a zip archive.
// Use ZipReport to learn which items could not be stored.
func Zip(source string, w io.Writer) error {
	_, err := ZipReport(source, w)
	return err
}

// ZipReport is like Zip but also reports what was stored and what was
// skipped. Only regular files and folders are stored; symlinks and special
// files (pipes, sockets, devices) are skipped and listed in Summary.Skipped.
// A symlink given as source itself is skipped too, so resolve it first.
func ZipReport(source string, w io.Writer) (Summary, error) {
	var sum Summary
	archive := zip.NewWriter(w)

	base := filepath.Dir(source)

	err := filepath.Walk(source, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			sum.Skipped = append(sum.Skipped, path)
			return nil
		}
		rel, err := filepath.Rel(base, path)
		if err != nil {
			return err
		}

		header, err := zip.FileInfoHeader(info)
		if err != nil {
			return err
		}
		header.Name = filepath.ToSlash(rel)
		if info.IsDir() {
			header.Name += "/"
		} else {
			header.Method = zip.Deflate
		}

		zw, err := archive.CreateHeader(header)
		if err != nil {
			return err
		}
		if info.IsDir() {
			sum.Dirs++
			return nil
		}
		sum.Files++
		return copyFileTo(zw, path)
	})
	if err != nil {
		archive.Close()
		return sum, err
	}
	return sum, archive.Close()
}

func copyFileTo(w io.Writer, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(w, f)
	return err
}

func entryPath(target string, f *zip.File) (string, error) {
	m := f.Mode()
	if !m.IsRegular() && !m.IsDir() {
		return "", fmt.Errorf("unsupported entry type in archive: %s", f.Name)
	}
	path := filepath.Join(target, f.Name)
	if path != target && !strings.HasPrefix(path, target+string(os.PathSeparator)) {
		return "", fmt.Errorf("illegal path in archive: %s", f.Name)
	}
	return path, nil
}

func safeMkdirAll(target, dir string, created *[]string) error {
	rel, err := filepath.Rel(target, dir)
	if err != nil {
		return err
	}
	if rel == "." {
		return os.MkdirAll(target, 0755)
	}
	cur := target
	for _, part := range strings.Split(rel, string(os.PathSeparator)) {
		cur = filepath.Join(cur, part)
		st, err := os.Lstat(cur)
		switch {
		case err == nil && st.Mode()&os.ModeSymlink != 0:
			return fmt.Errorf("refusing to follow symlink: %s", cur)
		case err == nil && !st.IsDir():
			return fmt.Errorf("exists and is not a folder: %s", cur)
		case err == nil:
		case os.IsNotExist(err):
			if err := os.Mkdir(cur, 0755); err != nil {
				return err
			}
			*created = append(*created, cur)
		default:
			return err
		}
	}
	return nil
}

// dirMeta is the permission and modification time stored for a folder entry.
type dirMeta struct {
	mode os.FileMode
	mod  time.Time
}

// Unzip extracts the zip archive in ra into targetDir. It never overwrites
// existing files and never follows symlinks. File modification times are
// restored, and so are the permissions and times of the folders it creates
// (applied last, deepest first, so a read-only folder can still be filled).
// Folders that already existed are left untouched.
func Unzip(ra io.ReaderAt, size int64, targetDir string) (err error) {
	target, err := filepath.Abs(targetDir)
	if err != nil {
		return err
	}
	reader, err := zip.NewReader(ra, size)
	if err != nil {
		return err
	}

	seen := make(map[string]bool, len(reader.File))
	for _, f := range reader.File {
		path, err := entryPath(target, f)
		if err != nil {
			return err
		}
		if f.FileInfo().IsDir() {
			continue
		}
		if seen[path] {
			return fmt.Errorf("duplicate entry in archive: %s", f.Name)
		}
		seen[path] = true
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("refusing to overwrite existing file: %s (use an empty output folder)", path)
		} else if !os.IsNotExist(err) {
			return err
		}
	}

	if err := os.MkdirAll(target, 0755); err != nil {
		return err
	}
	var files, dirs []string
	meta := make(map[string]dirMeta)
	defer func() {
		if err != nil {
			for _, p := range files {
				os.Remove(p)
			}
			for i := len(dirs) - 1; i >= 0; i-- {
				os.Remove(dirs[i])
			}
		}
	}()

	for _, f := range reader.File {
		path, err := entryPath(target, f)
		if err != nil {
			return err
		}
		if f.FileInfo().IsDir() {
			if err := safeMkdirAll(target, path, &dirs); err != nil {
				return err
			}
			meta[path] = dirMeta{f.Mode(), f.Modified}
			continue
		}
		if err := safeMkdirAll(target, filepath.Dir(path), &dirs); err != nil {
			return err
		}
		if err := extractFile(f, path); err != nil {
			return err
		}
		files = append(files, path)
	}

	// Best effort: a failure here must not undo a finished extraction.
	for i := len(dirs) - 1; i >= 0; i-- {
		m, ok := meta[dirs[i]]
		if !ok {
			continue
		}
		os.Chmod(dirs[i], m.mode.Perm()|0700)
		if !m.mod.IsZero() {
			os.Chtimes(dirs[i], m.mod, m.mod)
		}
	}
	return nil
}

func extractFile(f *zip.File, path string) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, f.Mode().Perm()|0600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, rc); err != nil {
		out.Close()
		os.Remove(path)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(path)
		return err
	}
	if !f.Modified.IsZero() {
		os.Chtimes(path, f.Modified, f.Modified)
	}
	return nil
}
