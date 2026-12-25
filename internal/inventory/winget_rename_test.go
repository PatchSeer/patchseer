package inventory

import (
	"testing"
	"time"
)

// A run killed before the rename leaves a threat-forge-winget-* folder; the renamed program still
// sweeps it, under the same rules as its own patchseer-winget-* folders (spec §2.2).
func TestSweepRemovesLegacyWingetFolders(t *testing.T) {
	now := time.Now().Add(time.Hour)
	old := now.Add(-11 * time.Minute)
	temp := t.TempDir()
	legacyStale := stampedFolder(t, temp, "threat-forge-winget-123", old, "winget-export.json")
	newStale := stampedFolder(t, temp, "patchseer-winget-123", old, "winget-export.json")
	notDigits := stampedFolder(t, temp, "threat-forge-winget-x", old, "winget-export.json")
	secondFile := stampedFolder(t, temp, "threat-forge-winget-456", old, "winget-export.json", "notes.txt")
	if n := sweepStaleWingetFolders(temp, now); n != 2 {
		t.Errorf("removed %d folders, want 2 (the old-named and the new-named stale folder)", n)
	}
	for _, gone := range []string{legacyStale, newStale} {
		if exists(gone) {
			t.Errorf("%s: a stale winget folder was left", gone)
		}
	}
	for _, kept := range []string{notDigits, secondFile} {
		if !exists(kept) {
			t.Errorf("%s: removed, but it is not a stale folder of ours", kept)
		}
	}
}
