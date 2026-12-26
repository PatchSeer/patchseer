package delivery

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var pruneToday = time.Date(2026, 10, 28, 9, 0, 0, 0, time.UTC)

func TestPruneDigestsDeletesOnlyOldDigests(t *testing.T) {
	dir := t.TempDir()
	files := []string{"2026-07-01.md", "2026-07-30.md", "2026-07-31.md", "2026-10-27.md", "notes.md", "2026-07-02.md.bak",
		"2026-07-03.txt", "URGENT.md", "x2026-07-04.md"}
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("# Security digest "+strings.TrimSuffix(f, ".md")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := pruneToday.AddDate(0, 0, -100) // a new name with an old modification time stays: the name decides
	if err := os.Chtimes(filepath.Join(dir, "2026-10-27.md"), old, old); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "2026-06-01.md") // a folder of a digest's name is never entered or removed
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "inner.md"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	deleted, skipped := PruneDigests(dir, pruneToday)
	if deleted != 1 || skipped != "" {
		t.Fatalf("deleted %d, skipped %q", deleted, skipped)
	}
	for _, f := range append(files[1:], "2026-06-01.md", filepath.Join("2026-06-01.md", "inner.md")) {
		if _, err := os.Lstat(filepath.Join(dir, f)); err != nil {
			t.Errorf("%s was removed: %v", f, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "2026-07-01.md")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the 119-day-old digest is still there: %v", err)
	}
}

type fakeInfo struct {
	name string
	mode fs.FileMode
}

func (f fakeInfo) Name() string       { return f.name }
func (f fakeInfo) Size() int64        { return 1 }
func (f fakeInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeInfo) ModTime() time.Time { return pruneToday }
func (f fakeInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeInfo) Sys() any           { return nil }

func TestPruneDigestsNeverThroughALink(t *testing.T) {
	all := func(string) bool { return true } // every file is PatchSeer's
	var removed []string
	remove := func(p string) error { removed = append(removed, p); return nil }
	entries := func(string) ([]fs.DirEntry, error) {
		return []fs.DirEntry{fs.FileInfoToDirEntry(fakeInfo{"2026-07-01.md", 0}), fs.FileInfoToDirEntry(fakeInfo{"2026-07-02.md", 0})}, nil
	}
	linkedDir := func(p string) (fs.FileInfo, error) {
		if p == "D" {
			return fakeInfo{"D", fs.ModeSymlink | fs.ModeDir}, nil
		}
		return fakeInfo{filepath.Base(p), 0}, nil
	}
	if n, skipped := pruneDigests("D", pruneToday, linkedDir, entries, remove, all); n != 0 || len(removed) != 0 || skipped != "digest folder is a link or not a folder: retention skipped" {
		t.Fatalf("a linked folder: %d deleted, %q removed, skipped %q", n, removed, skipped)
	}
	junction := func(p string) (fs.FileInfo, error) {
		if p == "D" {
			return fakeInfo{"D", fs.ModeIrregular | fs.ModeDir}, nil
		}
		return fakeInfo{filepath.Base(p), 0}, nil
	}
	if n, _ := pruneDigests("D", pruneToday, junction, entries, remove, all); n != 0 || len(removed) != 0 {
		t.Fatalf("a junction: %d deleted", n)
	}
	linkedFile := func(p string) (fs.FileInfo, error) {
		switch filepath.Base(p) {
		case "D":
			return fakeInfo{"D", fs.ModeDir}, nil
		case "2026-07-01.md":
			return fakeInfo{"2026-07-01.md", fs.ModeSymlink}, nil
		}
		return fakeInfo{filepath.Base(p), 0}, nil
	}
	if n, skipped := pruneDigests("D", pruneToday, linkedFile, entries, remove, all); n != 1 || skipped != "" || len(removed) != 1 || filepath.Base(removed[0]) != "2026-07-02.md" {
		t.Fatalf("a linked digest file is never removed: %d deleted, %q removed, skipped %q", n, removed, skipped)
	}
	removed = nil
	unlisted := func(string) ([]fs.DirEntry, error) { return nil, errors.New("denied") }
	if n, skipped := pruneDigests("D", pruneToday, linkedFile, unlisted, remove, all); n != 0 || len(removed) != 0 || skipped != "digest folder could not be listed" {
		t.Fatalf("an unlistable folder: %d, skipped %q", n, skipped)
	}
	failing := func(string) error { return errors.New("in use") }
	if n, _ := pruneDigests("D", pruneToday, linkedFile, entries, failing, all); n != 0 {
		t.Fatalf("a removal that failed is not counted: %d", n)
	}
}
