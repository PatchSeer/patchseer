package settings

import (
	"path/filepath"
	"strings"
	"testing"
)

// Installer plan, Task 1 (sharing design §3.5, §3.9): the scheduled window is a setting. An @1 file (the
// migrated install) always meant a visible window; a new install, or no file at all, is hidden.

func resolveFile(t *testing.T, body string) (Resolved, error) {
	t.Helper()
	s, _, err := Load(write(t, body))
	if err != nil {
		return Resolved{}, err
	}
	return s.Resolve(home, dirs())
}

func TestV1FileReadsAsVisible(t *testing.T) {
	r, err := resolveFile(t, `{"schema": "patchseer-settings@1", "phone_bulletins": ["android"]}`)
	if err != nil || r.WindowHidden {
		t.Fatalf("an @1 file: hidden=%v err=%v, want the visible window it always had", r.WindowHidden, err)
	}
}

func TestV2DefaultsToHidden(t *testing.T) {
	r, err := resolveFile(t, `{"schema": "patchseer-settings@2"}`)
	if err != nil || !r.WindowHidden {
		t.Fatalf("an @2 file without the field: hidden=%v err=%v, want hidden", r.WindowHidden, err)
	}
}

func TestNoSettingsFileIsHidden(t *testing.T) {
	s, found, err := Load(filepath.Join(t.TempDir(), "settings.json"))
	if err != nil || found {
		t.Fatalf("found=%v err=%v", found, err)
	}
	r, err := s.Resolve(home, dirs())
	if err != nil || !r.WindowHidden {
		t.Fatalf("no file: hidden=%v err=%v, want hidden (a friend's default)", r.WindowHidden, err)
	}
}

func TestScheduledWindowValues(t *testing.T) {
	for v, hidden := range map[string]bool{"visible": false, "hidden": true} {
		r, err := resolveFile(t, `{"schema": "patchseer-settings@2", "scheduled_window": "`+v+`"}`)
		if err != nil || r.WindowHidden != hidden {
			t.Errorf("%q: hidden=%v err=%v", v, r.WindowHidden, err)
		}
	}
	for _, v := range []string{`"Hidden"`, `""`, `"none"`, `"PLANTED"`} {
		_, err := resolveFile(t, `{"schema": "patchseer-settings@2", "scheduled_window": `+v+`}`)
		want := `scheduled_window: must be "hidden" or "visible"`
		if err == nil || err.Error() != want {
			t.Errorf("%s: err %v, want %q", v, err, want)
		}
	}
	_, err := resolveFile(t, `{"schema": "patchseer-settings@2", "scheduled_window": 1}`)
	if err == nil || err.Error() != "scheduled_window has the wrong type" {
		t.Errorf("a number: err %v", err)
	}
}

// A new field needs the new schema: an @1 file holding it is refused, never read as either window.
func TestV1RefusesTheNewField(t *testing.T) {
	_, _, err := Load(write(t, `{"schema": "patchseer-settings@1", "scheduled_window": "hidden"}`))
	if err == nil || !strings.Contains(err.Error(), `scheduled_window needs schema "patchseer-settings@2"`) {
		t.Fatalf("err %v", err)
	}
}

func TestSchemaConstants(t *testing.T) {
	if Schema != "patchseer-settings@2" || SchemaV1 != "patchseer-settings@1" {
		t.Fatalf("Schema %q, SchemaV1 %q", Schema, SchemaV1)
	}
}
