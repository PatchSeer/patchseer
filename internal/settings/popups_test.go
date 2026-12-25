package settings

import (
	"path/filepath"
	"testing"
)

func TestPopupsDefaultOn(t *testing.T) {
	s, _, err := Load(filepath.Join(t.TempDir(), "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if r, err := s.Resolve(home, dirs()); err != nil || !r.PopupUrgent || !r.PopupWeekly {
		t.Errorf("no file: urgent=%v weekly=%v %v", r.PopupUrgent, r.PopupWeekly, err)
	}
	for _, body := range []string{`{"schema": "patchseer-settings@1"}`, `{"schema": "patchseer-settings@2"}`, `{"schema": "patchseer-settings@2", "popups": {}}`} {
		if r, err := resolveFile(t, body); err != nil || !r.PopupUrgent || !r.PopupWeekly {
			t.Errorf("%s: urgent=%v weekly=%v %v", body, r.PopupUrgent, r.PopupWeekly, err)
		}
	}
}

func TestPopupsCanBeTurnedOff(t *testing.T) {
	for body, want := range map[string][2]bool{
		`{"urgent": false}`: {false, true}, `{"weekly": false}`: {true, false}, `{"urgent": false, "weekly": false}`: {false, false}, `{"urgent": true}`: {true, true},
	} {
		r, err := resolveFile(t, `{"schema": "patchseer-settings@2", "popups": `+body+`}`)
		if err != nil || r.PopupUrgent != want[0] || r.PopupWeekly != want[1] {
			t.Errorf("%s: urgent=%v weekly=%v %v", body, r.PopupUrgent, r.PopupWeekly, err)
		}
	}
}

func TestV1RefusesPopups(t *testing.T) {
	_, err := resolveFile(t, `{"schema": "patchseer-settings@1", "popups": {"urgent": false}}`)
	if want := `popups needs schema "patchseer-settings@2"`; err == nil || err.Error() != want {
		t.Errorf("err %v, want %q", err, want)
	}
}

func TestPopupsRefusesUnknownKeys(t *testing.T) {
	for body, want := range map[string]string{
		`{"urgnet": true}`:                "popups has an unknown field (known: urgent, weekly, new_version)",
		`{"urgent": "PLANTED"}`:           "popups has the wrong type",
		`"PLANTED"`:                       "popups has the wrong type",
		`[true]`:                          "popups has the wrong type",
		`{"urgent": true, "PLANTED": {}}`: "popups has an unknown field (known: urgent, weekly, new_version)",
	} {
		_, err := resolveFile(t, `{"schema": "patchseer-settings@2", "popups": `+body+`}`)
		if err == nil || err.Error() != want {
			t.Errorf("%s: err %v, want %q", body, err, want)
		}
	}
}

// Each kind of pop-up is on until it is turned off by name, and turning one off leaves the others.
func TestNewVersionPopupSetting(t *testing.T) {
	for body, want := range map[string]bool{`{}`: true, `{"new_version": true}`: true, `{"new_version": false}`: false, `{"urgent": false, "weekly": false}`: true} {
		r, err := resolveFile(t, `{"schema": "patchseer-settings@2", "popups": `+body+`}`)
		if err != nil || r.PopupNewVersion != want {
			t.Errorf("%s: %v, %v; want %v", body, r.PopupNewVersion, err, want)
		}
	}
	if r, err := resolveFile(t, `{"schema": "patchseer-settings@2", "popups": {"new_version": false}}`); err != nil || !r.PopupUrgent || !r.PopupWeekly {
		t.Errorf("the others were turned off too: %+v, %v", r, err)
	}
	if r, err := resolveFile(t, `{"schema": "patchseer-settings@1"}`); err != nil || !r.PopupNewVersion {
		t.Errorf("no popups block: %+v, %v", r, err)
	}
	if _, err := resolveFile(t, `{"schema": "patchseer-settings@2", "popups": {"new_version": "no"}}`); err == nil || err.Error() != "popups has the wrong type" {
		t.Errorf("%v", err)
	}
}

// update_check (sharing design §3.9): the daily question whether a newer PatchSeer is out. On unless
// turned off by name; an @1 file cannot hold it, and a mistyped value is refused, never read as on.
func TestUpdateCheckSetting(t *testing.T) {
	for body, want := range map[string]bool{
		`{"schema": "patchseer-settings@1"}`:                        true,
		`{"schema": "patchseer-settings@2"}`:                        true,
		`{"schema": "patchseer-settings@2", "update_check": true}`:  true,
		`{"schema": "patchseer-settings@2", "update_check": false}`: false,
	} {
		if r, err := resolveFile(t, body); err != nil || r.UpdateCheck != want {
			t.Errorf("%s: %v, %v; want %v", body, r.UpdateCheck, err, want)
		}
	}
	if r, err := (Settings{}).Resolve(home, dirs()); err != nil || !r.UpdateCheck {
		t.Errorf("no file: %v, %v", r.UpdateCheck, err)
	}
	for body, want := range map[string]string{
		`{"schema": "patchseer-settings@1", "update_check": false}`:     `update_check needs schema "patchseer-settings@2"`,
		`{"schema": "patchseer-settings@2", "update_check": "PLANTED"}`: "update_check has the wrong type",
		`{"schema": "patchseer-settings@2", "update_check": 0}`:         "update_check has the wrong type",
	} {
		if _, err := resolveFile(t, body); err == nil || err.Error() != want {
			t.Errorf("%s: err %v, want %q", body, err, want)
		}
	}
}
