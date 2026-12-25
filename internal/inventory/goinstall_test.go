package inventory

import (
	"context"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// fakeFiles is a ReadFile over a map of paths; every path asked for is recorded.
func fakeFiles(files map[string]string, asked *[]string) func(string) ([]byte, error) {
	return func(p string) ([]byte, error) {
		*asked = append(*asked, p)
		if b, ok := files[p]; ok {
			return []byte(b), nil
		}
		return nil, fs.ErrNotExist
	}
}

// Self-check plan, Task 2 (to-do 2026-12-11): C:\Program Files\Go\VERSION read "go1.27.4" on its first line.
func TestGoInstallReadsVersion(t *testing.T) {
	var asked []string
	pf := `C:\Program Files`
	g := GoInstall{ProgramFiles: pf, LocalAppData: `C:\Users\u\AppData\Local`,
		ReadFile: fakeFiles(map[string]string{filepath.Join(pf, "Go", "VERSION"): "go1.27.4\ntime 2026-11-02T20:36:20Z\n"}, &asked)}
	if g.Name() != "go_install" {
		t.Fatalf("Name() = %q", g.Name())
	}
	res := g.Read(context.Background())
	if res.Err != "" || !res.Present {
		t.Fatalf("Err %q, Present %v", res.Err, res.Present)
	}
	if len(res.Items) != 1 || res.Count != 1 {
		t.Fatalf("items %+v (count %d), want one", res.Items, res.Count)
	}
	it := res.Items[0]
	root := filepath.Join(pf, "Go")
	if it.Kind != KindGoStdlib || it.Name != "stdlib" || it.Ecosystem != "Go" || it.Version != "1.27.4" || !it.Public ||
		it.Extra["where"] != "installed" || it.Extra["root"] != root || it.Extra["reader"] != "go_install" || it.Source != root {
		t.Errorf("item %+v", it)
	}
}

// Review Focus 3: two installs at different versions are two items, so neither hides the other.
func TestGoInstallTwoRoots(t *testing.T) {
	var asked []string
	goroot, pf := `D:\tools\go`, `C:\Program Files`
	g := GoInstall{GOROOT: goroot, ProgramFiles: pf, ReadFile: fakeFiles(map[string]string{
		filepath.Join(goroot, "VERSION"):   "go1.27.5\n",
		filepath.Join(pf, "Go", "VERSION"): "go1.27.4\n",
	}, &asked)}
	res := g.Read(context.Background())
	if res.Err != "" || len(res.Items) != 2 {
		t.Fatalf("Err %q, items %+v; want two", res.Err, res.Items)
	}
	if res.Items[0].Version != "1.27.5" || res.Items[0].Extra["root"] != goroot ||
		res.Items[1].Version != "1.27.4" || res.Items[1].Extra["root"] != filepath.Join(pf, "Go") {
		t.Errorf("items %+v", res.Items)
	}
}

// GOROOT naming the default folder (in another case) is one install, read once.
func TestGoInstallSameRootOnce(t *testing.T) {
	var asked []string
	pf := `C:\Program Files`
	g := GoInstall{GOROOT: `c:\program files\go\`, ProgramFiles: pf, ReadFile: fakeFiles(map[string]string{
		`c:\program files\go\VERSION`: "go1.27.5\n", filepath.Join(pf, "Go", "VERSION"): "go1.27.5\n"}, &asked)}
	res := g.Read(context.Background())
	if len(res.Items) != 1 || len(asked) != 1 {
		t.Fatalf("items %+v, asked %v; want one install read once", res.Items, asked)
	}
}

func TestGoInstallNotPresent(t *testing.T) {
	var asked []string
	g := GoInstall{ProgramFiles: `C:\Program Files`, LocalAppData: `C:\Users\u\AppData\Local`, ReadFile: fakeFiles(nil, &asked)}
	res := g.Read(context.Background())
	if res.Present || res.Err != "" || len(res.Items) != 0 {
		t.Fatalf("Present %v, Err %q, items %v; want not present", res.Present, res.Err, res.Items)
	}
	if len(asked) != 2 {
		t.Errorf("asked %v, want both default folders looked at", asked)
	}
}

// Review Focus 2: a VERSION file that is not a Go release fails with a reason, never ok.
func TestGoInstallBadVersionFails(t *testing.T) {
	var asked []string
	pf := `C:\Program Files`
	g := GoInstall{ProgramFiles: pf, ReadFile: fakeFiles(map[string]string{filepath.Join(pf, "Go", "VERSION"): "hello"}, &asked)}
	res := g.Read(context.Background())
	if !strings.Contains(res.Err, "not understood") {
		t.Fatalf("Err %q, want \"not understood\"", res.Err)
	}
	if strings.Contains(res.Err, pf) {
		t.Errorf("Err %q names a folder: reader errors go into status.json and /doctor rows", res.Err)
	}
}

// Spec §4 Question 57: a GOROOT on a network share is never opened.
func TestGoInstallNeverOpensAShare(t *testing.T) {
	var asked []string
	g := GoInstall{GOROOT: `\\fileserver\tools\go`, ReadFile: fakeFiles(nil, &asked)}
	res := g.Read(context.Background())
	for _, p := range asked {
		if strings.HasPrefix(p, `\\`) {
			t.Fatalf("opened %s on a network share", p)
		}
	}
	if res.Unread != 1 || res.Err == "" {
		t.Errorf("Unread %d, Err %q; want the share counted unread and the reader failed (it read nothing)", res.Unread, res.Err)
	}
}
