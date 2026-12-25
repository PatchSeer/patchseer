package inventory

import (
	"io/fs"
	"strings"
	"testing"
)

// Final review I5: a requirements include on a network share is never opened (opening one sends the
// user's credentials); the file it is named in is private instead.
func TestRequirementsIncludeOnAShareIsNeverOpened(t *testing.T) {
	for _, inc := range []string{`\\host\share\base.txt`, "//host/share/base.txt"} {
		var opened []string
		spy := func(p string) ([]byte, error) {
			opened = append(opened, p)
			if strings.HasSuffix(p, "requirements.txt") {
				return []byte("-r " + inc + "\n"), nil
			}
			return nil, fs.ErrNotExist
		}
		if !requirementsIncludesPrivate("C:/proj/requirements.txt", spy) || len(opened) != 1 {
			t.Errorf("%s: private %v, opened %v", inc, requirementsIncludesPrivate("C:/proj/requirements.txt", spy), opened)
		}
	}
}

// A project folder on a network share: its .npmrc is never opened, so what it says is not known and
// every npm package is private (the lockfile and MCP callers otherwise sent a private scope's names).
func TestNpmrcOnAShareMakesEveryNpmPackagePrivate(t *testing.T) {
	for _, dir := range []string{`\\host\share\proj`, "//host/share/proj"} {
		var opened []string
		spy := func(p string) ([]byte, error) { opened = append(opened, p); return nil, fs.ErrNotExist }
		if r := NpmrcUpFrom([]string{dir}, spy); !r.All || len(opened) != 0 {
			t.Errorf("%s: all private %v, opened %v", dir, r.All, opened)
		}
	}
	if NpmrcUpFrom([]string{""}, func(string) ([]byte, error) { return nil, fs.ErrNotExist }).All {
		t.Fatal("an empty folder name (no folder) must not make everything private")
	}
}
