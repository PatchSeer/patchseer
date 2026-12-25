package inventory

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Second review I8: a project folder named by ~/.claude.json on a drive that is not present (an
// unplugged disk) was not looked at, so it is counted skipped; a folder simply gone from a drive
// that is present (a deleted project) is not.
func TestMCPProjectOnAMissingDriveIsCountedSkipped(t *testing.T) {
	missing := ""
	for c := 'Z'; c >= 'D'; c-- {
		if _, err := os.Stat(string(c) + `:\`); err != nil {
			missing = string(c) + ":/PLANTED-proj"
			break
		}
	}
	if missing == "" {
		t.Fatal("every drive letter from D to Z exists here: no missing drive to test with")
	}
	home := t.TempDir()
	writeJSON(t, filepath.Join(home, ".claude.json"), map[string]any{"projects": map[string]any{missing: map[string]any{}}})
	if r := (MCPServers{Home: home}).Read(context.Background()); r.Skipped[SkipMCPDriveMissing] != 1 || r.Unread != 1 {
		t.Fatalf("a project on a missing drive: Skipped = %v Unread = %d", r.Skipped, r.Unread)
	}
	gone := filepath.ToSlash(filepath.Join(t.TempDir(), "PLANTED-deleted"))
	writeJSON(t, filepath.Join(home, ".claude.json"), map[string]any{"projects": map[string]any{gone: map[string]any{}}})
	if r := (MCPServers{Home: home}).Read(context.Background()); r.Skipped[SkipMCPDriveMissing] != 0 || r.Skipped[SkipMCPUnreadable] != 0 || r.Unread != 0 {
		t.Fatalf("a deleted project on a present drive: Skipped = %v", r.Skipped)
	}
}
