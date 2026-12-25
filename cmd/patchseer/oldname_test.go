package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// oldName is the program's name before PatchSeer (sharing design §3.1), in any spelling.
var oldName = regexp.MustCompile(`(?i)threat[ _-]?forge`)

// oldNameFiles reads the portability guard's file set (every non-test file under root's cmd/ and
// internal/, all build tags, testdata and build output skipped) minus internal/legacy/, the one
// package allowed the old names. It never stops early: the caller's floor decides.
func oldNameFiles(root string) (map[string][]byte, error) {
	files := map[string][]byte{}
	for _, top := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			if d.IsDir() {
				if d.Name() == "testdata" || rel == "internal/legacy" {
					return fs.SkipDir
				}
				return nil
			}
			if strings.HasSuffix(d.Name(), "_test.go") || buildOutput.MatchString(d.Name()) || !d.Type().IsRegular() {
				return nil
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			files[rel] = b
			return nil
		})
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}
	return files, nil
}

// oldNameHits is every old-name match, as "rel:line: text".
func oldNameHits(files map[string][]byte) []string {
	var hits []string
	for _, rel := range sortedKeys(files) {
		for n, line := range strings.Split(string(files[rel]), "\n") {
			if m := oldName.FindString(line); m != "" {
				hits = append(hits, fmt.Sprintf("%s:%d: the old name %q (only internal/legacy may hold it)", rel, n+1, m))
			}
		}
	}
	return hits
}

// Sharing design §3.1: the program is PatchSeer everywhere it shows or stores its name. The old
// name lives only in internal/legacy, which the migration and the fallbacks read. Fails when fewer
// than 50 files were read or sources.json was not among them: a guard that read nothing would pass.
func TestNoOldNameOutsideLegacy(t *testing.T) {
	checkNoOldName(t, repoRoot)
}

func checkNoOldName(t *testing.T, root string) {
	t.Helper()
	files, err := oldNameFiles(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("examined %d files", len(files))
	if _, ok := files[sourcesJSON]; len(files) < 50 || !ok {
		t.Fatalf("examined %d files (want at least 50), sources.json read: %v: the guard would check nothing", len(files), ok)
	}
	for _, h := range oldNameHits(files) {
		t.Error(h)
	}
}
