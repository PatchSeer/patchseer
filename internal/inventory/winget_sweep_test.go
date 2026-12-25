package inventory

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// stampedFolder makes dir/name holding the named files, then sets the folder's time (after the
// writes: writing a file moves its folder's time).
func stampedFolder(t *testing.T, dir, name string, mtime time.Time, files ...string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(p, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(p, f), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chtimes(p, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	return p
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

// A killed run leaves its threat-forge-winget-* folder behind, and the export in it lists the
// installed software (milestone 1 review minor 7). The sweep removes only what this program
// made: the exact name os.MkdirTemp gives it, a plain folder (never a link), untouched for more
// than 10 minutes, holding nothing but the export.
func TestWingetSweepsOnlyItsOwnStaleFolders(t *testing.T) {
	// The sweep runs an hour from now, so everything made below is old by its real time, and the
	// junction (whose own time cannot be set: Chtimes follows it) is old too.
	now := time.Now().Add(time.Hour)
	old, fresh := now.Add(-11*time.Minute), now.Add(-9*time.Minute)
	temp := t.TempDir()
	stale := stampedFolder(t, temp, "threat-forge-winget-111", old, "winget-export.json")
	staleEmpty := stampedFolder(t, temp, "threat-forge-winget-222", old)
	inUse := stampedFolder(t, temp, "threat-forge-winget-333", fresh, "winget-export.json")
	foreign := stampedFolder(t, temp, "threat-forge-winget-444", old, "winget-export.json", "notes.txt")
	notMkdirTemp := stampedFolder(t, temp, "threat-forge-winget-backup", old, "winget-export.json")
	unrelated := stampedFolder(t, temp, "other-folder", old, "winget-export.json")
	// A junction named like ours, pointing at a folder that holds only an export.
	target := stampedFolder(t, t.TempDir(), "target", old, "winget-export.json")
	link := filepath.Join(temp, "threat-forge-winget-555")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("could not create the junction (%v: %s): the link check would not be exercised", err, out)
	}

	if n := sweepStaleWingetFolders(temp, now); n != 2 {
		t.Errorf("removed %d folders, want 2 (the stale export folder and the stale empty one)", n)
	}
	for _, gone := range []string{stale, staleEmpty} {
		if exists(gone) {
			t.Errorf("%s: a stale folder of ours was left (it lists installed software)", filepath.Base(gone))
		}
	}
	for _, kept := range []string{inUse, notMkdirTemp, unrelated} {
		if !exists(filepath.Join(kept, "winget-export.json")) {
			t.Errorf("%s: removed, but it is not a stale folder of ours", filepath.Base(kept))
		}
	}
	for _, f := range []string{"winget-export.json", "notes.txt"} {
		if !exists(filepath.Join(foreign, f)) {
			t.Errorf("threat-forge-winget-444/%s removed: the folder holds something else, so nothing in it is ours to delete", f)
		}
	}
	if !exists(link) || !exists(filepath.Join(target, "winget-export.json")) {
		t.Error("the sweep followed a junction and deleted it or a file outside the temp folder")
	}
	if n := sweepStaleWingetFolders(filepath.Join(temp, "missing"), now); n != 0 {
		t.Errorf("a temp folder that does not exist: removed %d, want 0", n)
	}
}

// Read sweeps before it exports, and says how many it removed (a count, never a path).
func TestWingetReadSweepsStaleFolders(t *testing.T) {
	base := t.TempDir()
	stale := stampedFolder(t, base, "threat-forge-winget-111", time.Now().Add(-time.Hour), "winget-export.json")
	local := t.TempDir()
	os.MkdirAll(filepath.Join(local, "Microsoft", "WindowsApps"), 0o700)
	os.WriteFile(filepath.Join(local, "Microsoft", "WindowsApps", "winget.exe"), nil, 0o600)
	export := func(ctx context.Context, exe string, args ...string) ([]byte, error) {
		for i, a := range args {
			if a == "--output" {
				return nil, os.WriteFile(args[i+1], fixture(t, "winget-export.json"), 0o600)
			}
		}
		return nil, nil
	}
	r := Winget{Run: export, LocalAppData: local, TempDir: base}.Read(context.Background())
	if r.Err != "" || r.Count != 2 {
		t.Fatalf("got %+v", r)
	}
	if exists(stale) || r.Skipped["stale winget export folder removed"] != 1 {
		t.Fatalf("stale folder left = %v, Skipped = %v", exists(stale), r.Skipped)
	}
}
