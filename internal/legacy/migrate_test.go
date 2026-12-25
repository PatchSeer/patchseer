package legacy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The new names Move writes, pinned by value; cmd/patchseer's TestLegacyNewNamesMatchTheProgram
// ties them to paths.Resolve and settings.Schema.
func TestNewNamesAreExact(t *testing.T) {
	if NewFolder != "PatchSeer" || NewSettingsSchema != "patchseer-settings@1" {
		t.Errorf("got %q and %q", NewFolder, NewSettingsSchema)
	}
}

func TestCheckFourStates(t *testing.T) {
	for _, c := range []struct {
		name     string
		old, new bool
		want     Status
	}{
		{"neither", false, false, NothingToMove},
		{"new only", false, true, AlreadyMoved},
		{"old only", true, false, ReadyToMove},
		{"both", true, true, BothExist},
	} {
		t.Run(c.name, func(t *testing.T) {
			lad := t.TempDir()
			if c.old {
				os.Mkdir(filepath.Join(lad, "threat-forge"), 0o700)
			}
			if c.new {
				os.Mkdir(filepath.Join(lad, "PatchSeer"), 0o700)
			}
			got, err := Check(lad)
			if err != nil || got != c.want {
				t.Fatalf("Check = %v, %v; want %v", got, err, c.want)
			}
		})
	}
}

// A file where a folder should be is not a folder to move: Check refuses rather than guessing.
func TestCheckRefusesAFileInPlaceOfTheFolder(t *testing.T) {
	lad := t.TempDir()
	os.WriteFile(filepath.Join(lad, "threat-forge"), []byte("x"), 0o600)
	if _, err := Check(lad); err == nil {
		t.Fatal("a file named like the old folder was accepted")
	}
}

func TestRewriteSchemaKeepsEveryOtherByte(t *testing.T) {
	for _, in := range []string{
		`{"schema":"threat-forge-settings@1","phone_bulletins":["android","samsung"]}`,
		"{\r\n  \"phone_bulletins\" : [ \"android\" ],\r\n  \"schema\"   :\t\"threat-forge-settings@1\" ,\r\n  \"digest_folder\": \"D:\\\\digest\"\r\n}\r\n",
	} {
		out, err := rewriteSchema([]byte(in))
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		want := strings.Replace(in, `"threat-forge-settings@1"`, `"patchseer-settings@1"`, 1)
		if string(out) != want {
			t.Errorf("got\n%s\nwant\n%s", out, want)
		}
		var a, b map[string]any
		json.Unmarshal([]byte(in), &a)
		json.Unmarshal(out, &b)
		a["schema"] = "patchseer-settings@1"
		if !reflect.DeepEqual(a, b) {
			t.Errorf("objects differ: %v vs %v", a, b)
		}
	}
}

func TestRewriteSchemaRefusesWhatItCannotRewriteExactly(t *testing.T) {
	for _, in := range []string{
		`not json`,
		`["schema"]`,
		`{"phone_bulletins":["android"]}`,
		`{"schema":"patchseer-settings@1"}`,
		`{"schema":"threat-forge-settings@1","schema":"threat-forge-settings@1"}`,
		`{"schema":"threat-forge-settings@1"} {}`,
	} {
		if out, err := rewriteSchema([]byte(in)); err == nil {
			t.Errorf("%s: accepted, gave %s", in, out)
		}
	}
}

// oldTree makes a fake old install under lad and returns it as relative path -> bytes.
func oldTree(t *testing.T, lad string, settings string) map[string]string {
	t.Helper()
	files := map[string]string{
		`state\findings.json`:   `{"f":1}`,
		`state\runs.json`:       `{"r":1}`,
		`state\floors.json`:     `{"fl":1}`,
		`practice\state\x.json`: `{"p":1}`,
		`bin\threat-forge.exe`:  "MZ old",
		`bin\keep.txt`:          "not the exe",
	}
	if settings != "" {
		files[`config\settings.json`] = settings
	}
	for rel, body := range files {
		p := filepath.Join(lad, "threat-forge", rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return files
}

func readTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	got := map[string]string{}
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		b, _ := os.ReadFile(p)
		got[rel] = string(b)
		return nil
	})
	return got
}

func TestMoveMovesEverything(t *testing.T) {
	lad := t.TempDir()
	settingsIn := `{"schema":"threat-forge-settings@1","phone_bulletins":["android","samsung"]}`
	want := oldTree(t, lad, settingsIn)
	moved, err := Move(lad, os.Rename)
	if err != nil {
		t.Fatal(err)
	}
	if !moved.SettingsRewritten || !moved.OldExeRemoved {
		t.Errorf("moved = %+v", moved)
	}
	delete(want, `bin\threat-forge.exe`)
	want[`config\settings.json`] = `{"schema":"patchseer-settings@1","phone_bulletins":["android","samsung"]}`
	want[`config\settings.json.bak-threat-forge`] = settingsIn
	if got := readTree(t, filepath.Join(lad, "PatchSeer")); !reflect.DeepEqual(got, want) {
		t.Errorf("new tree\n%v\nwant\n%v", got, want)
	}
	if _, err := os.Lstat(filepath.Join(lad, "threat-forge")); !os.IsNotExist(err) {
		t.Errorf("old folder still there: %v", err)
	}
}

func TestMoveWithoutSettingsOrExe(t *testing.T) {
	lad := t.TempDir()
	os.MkdirAll(filepath.Join(lad, "threat-forge", "state"), 0o700)
	moved, err := Move(lad, os.Rename)
	if err != nil || moved.SettingsRewritten || moved.OldExeRemoved {
		t.Fatalf("moved = %+v, %v", moved, err)
	}
}

func TestMoveRenameFailsChangesNothing(t *testing.T) {
	lad := t.TempDir()
	want := oldTree(t, lad, `{"schema":"threat-forge-settings@1"}`)
	_, err := Move(lad, func(string, string) error { return os.ErrPermission })
	if err == nil {
		t.Fatal("a failed rename was reported as done")
	}
	if got := readTree(t, filepath.Join(lad, "threat-forge")); !reflect.DeepEqual(got, want) {
		t.Errorf("old tree changed: %v", got)
	}
	if _, err := os.Lstat(filepath.Join(lad, "PatchSeer")); !os.IsNotExist(err) {
		t.Errorf("new folder exists: %v", err)
	}
}

func TestMoveRefusesUnrewritableSettingsBeforeMoving(t *testing.T) {
	lad := t.TempDir()
	want := oldTree(t, lad, `{"schema":"patchseer-settings@1"}`)
	renamed := false
	if _, err := Move(lad, func(string, string) error { renamed = true; return nil }); err == nil || renamed {
		t.Fatalf("err %v, renamed %v", err, renamed)
	}
	if got := readTree(t, filepath.Join(lad, "threat-forge")); !reflect.DeepEqual(got, want) {
		t.Errorf("old tree changed: %v", got)
	}
}

func TestMoveRefusesWhenNotReady(t *testing.T) {
	lad := t.TempDir()
	os.Mkdir(filepath.Join(lad, "threat-forge"), 0o700)
	os.Mkdir(filepath.Join(lad, "PatchSeer"), 0o700)
	renamed := false
	if _, err := Move(lad, func(string, string) error { renamed = true; return nil }); err == nil || renamed {
		t.Fatalf("both folders: err %v, renamed %v", err, renamed)
	}
}

// The old exe is removed only when it is a plain file: a folder or link by that name is left.
func TestMoveLeavesAnExeThatIsNotAFile(t *testing.T) {
	lad := t.TempDir()
	os.MkdirAll(filepath.Join(lad, "threat-forge", "bin", "threat-forge.exe", "inner"), 0o700)
	moved, err := Move(lad, os.Rename)
	if err != nil || moved.OldExeRemoved {
		t.Fatalf("moved = %+v, %v", moved, err)
	}
	if _, err := os.Stat(filepath.Join(lad, "PatchSeer", "bin", "threat-forge.exe", "inner")); err != nil {
		t.Errorf("folder named like the exe was touched: %v", err)
	}
}
