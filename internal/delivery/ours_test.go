package delivery

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The digest folder may be one the user already keeps notes in (R10, 2026-12-25): a file is deleted or
// written over only when its own first lines say that PatchSeer wrote it.

const ownPage = "<!doctype html>\n<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src 'none'"

func TestOldDigestsAreStillOurs(t *testing.T) {
	for _, c := range []struct {
		name, head string
		want       bool
	}{
		{"2026-10-30.md", "# Security digest 2026-10-30\n\nChecked 61 of 64 sources", true}, // as written that day
		{"2026-10-30.md", "# Security digest 2026-10-30\r\n", true},                         // saved again by an editor
		{"2026-10-30.md", "# Security digest 2026-10-31\n", false},                          // another day's
		{"2026-10-30.md", "# Security digest 2026-10-301\n", false},
		{"2026-10-30.md", "# Meeting\n# Security digest 2026-10-30\n", false},
		{"2026-10-30.md", "", false},
		{"notes.md", "# Security digest notes\n", false},
		{"URGENT.md", "# Urgent security items\n\nNo open", true},
		{"URGENT.md", "# Urgent: call the bank\n", false},
		{"report.html", ownPage + "; script-src 'sha256-x'\">", true},
		{"report.html", ownPage + "\">\n<title>Threat Forge</title>", true}, // from before the rename
		{"report.html", "<!doctype html>\n<title>Quarterly report</title>", false},
	} {
		if got := Ours(c.name, []byte(c.head)); got != c.want {
			t.Errorf("%s %q: %v", c.name, c.head, got)
		}
	}
}

func TestMayReplace(t *testing.T) {
	dir := t.TempDir()
	at := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if err := MayReplace(filepath.Join(dir, "URGENT.md")); err != nil {
		t.Errorf("nothing there: %v", err)
	}
	if err := MayReplace(at("URGENT.md", urgentHeader)); err != nil {
		t.Errorf("its own: %v", err)
	}
	// What a power cut can leave of its own file holds nothing of the user's.
	for _, empty := range []string{"", "\x00\x00\x00\x00"} {
		if err := MayReplace(at("report.html", empty)); err != nil {
			t.Errorf("empty %q: %v", empty, err)
		}
	}
	if err := MayReplace(at("report.html", "\x00\x00 the user's")); !errors.Is(err, ErrNotOurs) {
		t.Errorf("not empty: %v", err)
	}
	if err := MayReplace(at("report.html", "<h1>mine</h1>")); !errors.Is(err, ErrNotOurs) {
		t.Errorf("the user's: %v", err)
	}
}

func TestForeignUrgentIsNotOverwritten(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "URGENT.md")
	os.WriteFile(p, []byte("# Urgent: call the bank\n"), 0o600)
	if err := WriteUrgent(dir, []byte(urgentHeader)); !errors.Is(err, ErrNotOurs) {
		t.Errorf("written: %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "# Urgent: call the bank\n" {
		t.Errorf("the user's file now holds %q", b)
	}
}

func TestRetentionLeavesForeignNotes(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{"2020-01-01.md": "Dear diary\n", "2020-01-02.md": "# Security digest 2020-01-02\n\nChecked"} {
		os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600)
	}
	if n, skipped := PruneDigests(dir, pruneToday); n != 1 || skipped != "" {
		t.Errorf("deleted %d, skipped %q", n, skipped)
	}
	if _, err := os.Stat(filepath.Join(dir, "2020-01-01.md")); err != nil {
		t.Errorf("the user's note: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "2020-01-02.md")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the old digest: %v", err)
	}
}
