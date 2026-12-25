package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/patchseer/patchseer/internal/legacy"
	"github.com/patchseer/patchseer/internal/lock"
	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/settings"
)

// legacy cannot import the project, so it holds its own copy of the two new names Move writes.
func TestLegacyNewNamesMatchTheProgram(t *testing.T) {
	p, err := paths.Resolve(`C:\L`, `C:\H`, false)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(p.Root) != legacy.NewFolder || settings.SchemaV1 != legacy.NewSettingsSchema {
		t.Errorf("paths root %q / settings schema %q differ from legacy's %q / %q",
			p.Root, settings.SchemaV1, legacy.NewFolder, legacy.NewSettingsSchema)
	}
}

// fakeOld writes an old install under lad: state files, practice, the old exe and a second file in
// bin (which must be kept), and settings.json when given.
func fakeOld(t *testing.T, lad, settingsJSON string) {
	t.Helper()
	files := map[string]string{
		`state\findings.json`:   `{"f":1}`,
		`state\runs.json`:       `{"r":1}`,
		`state\floors.json`:     `{"fl":1}`,
		`practice\state\x.json`: `{"p":1}`,
		`bin\threat-forge.exe`:  "MZ old",
		`bin\keep.txt`:          "kept",
	}
	if settingsJSON != "" {
		files[`config\settings.json`] = settingsJSON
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
}

// snapshot is every file under lad (relative path -> bytes), except the run lock, whose holder
// note migrate rewrites exactly as every other typed command does.
func snapshot(t *testing.T, lad string) map[string]string {
	t.Helper()
	got := map[string]string{}
	filepath.WalkDir(lad, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() == "run.lock" {
			return err
		}
		rel, _ := filepath.Rel(lad, p)
		b, _ := os.ReadFile(p)
		got[rel] = string(b)
		return nil
	})
	return got
}

type migrateCase struct {
	input       string
	interactive bool
	taskExists  func(string) (bool, error)
	rename      func(string, string) error
}

func runMigrate(lad string, c migrateCase) (int, string, string) {
	if c.taskExists == nil {
		c.taskExists = func(string) (bool, error) { return false, nil }
	}
	if c.rename == nil {
		c.rename = os.Rename
	}
	var out, errb bytes.Buffer
	code := cmdMigrate(strings.NewReader(c.input), &out, &errb, func() bool { return c.interactive }, lad, c.taskExists, c.rename)
	return code, out.String(), errb.String()
}

func TestMigrateMovesEverything(t *testing.T) {
	lad := t.TempDir()
	fakeOld(t, lad, `{"schema":"threat-forge-settings@1","phone_bulletins":["android"]}`)
	code, out, errs := runMigrate(lad, migrateCase{input: "yes\r\n", interactive: true})
	if code != 0 {
		t.Fatalf("exit %d: %s %s", code, out, errs)
	}
	want := map[string]string{
		`PatchSeer\state\findings.json`:                   `{"f":1}`,
		`PatchSeer\state\runs.json`:                       `{"r":1}`,
		`PatchSeer\state\floors.json`:                     `{"fl":1}`,
		`PatchSeer\practice\state\x.json`:                 `{"p":1}`,
		`PatchSeer\bin\keep.txt`:                          "kept",
		`PatchSeer\config\settings.json`:                  `{"schema":"patchseer-settings@1","phone_bulletins":["android"]}`,
		`PatchSeer\config\settings.json.bak-threat-forge`: `{"schema":"threat-forge-settings@1","phone_bulletins":["android"]}`,
	}
	if got := snapshot(t, lad); !reflect.DeepEqual(got, want) {
		t.Errorf("after migrate\n%v\nwant\n%v", got, want)
	}
	for _, s := range []string{`PatchSeer\bin\patchseer.exe`, `patchseer.exe" run`, `patchseer.exe" schedule`, "Register-ScheduledTask -TaskName PatchSeer"} {
		if !strings.Contains(out, s) {
			t.Errorf("next steps lack %q:\n%s", s, out)
		}
	}
	// The moved settings load under the new schema.
	if _, found, err := settings.Load(filepath.Join(lad, "PatchSeer", "config", "settings.json")); !found || err != nil {
		t.Errorf("moved settings: found %v, %v", found, err)
	}
}

// Review Focus 2: an invalid settings.json is refused before anything moves.
func TestMigrateRefusesInvalidSettingsBeforeMoving(t *testing.T) {
	for _, s := range []string{
		`{"schema":"threat-forge-settings@1","colour":"red"}`,
		`{"schema":"patchseer-settings@1"}`,
		`not json`,
	} {
		lad := t.TempDir()
		fakeOld(t, lad, s)
		before := snapshot(t, lad)
		code, out, errs := runMigrate(lad, migrateCase{input: "yes\n", interactive: true})
		if code != 1 || !strings.Contains(errs, "settings.json") {
			t.Errorf("%s: exit %d: %s %s", s, code, out, errs)
		}
		if got := snapshot(t, lad); !reflect.DeepEqual(got, before) {
			t.Errorf("%s: changed: %v", s, got)
		}
	}
}

// Review Focus 1: a scan that starts between the checks and the rename makes the rename fail.
func TestMigrateRenameFailsChangesNothing(t *testing.T) {
	lad := t.TempDir()
	fakeOld(t, lad, `{"schema":"threat-forge-settings@1"}`)
	before := snapshot(t, lad)
	code, out, errs := runMigrate(lad, migrateCase{input: "yes\n", interactive: true,
		rename: func(string, string) error { return errors.New("in use") }})
	if code != 1 || !strings.Contains(errs, "nothing was changed") {
		t.Errorf("exit %d: %s %s", code, out, errs)
	}
	if got := snapshot(t, lad); !reflect.DeepEqual(got, before) {
		t.Errorf("changed: %v", got)
	}
}

func TestMigrateRefusesWhileOldTaskRegistered(t *testing.T) {
	for name, te := range map[string]func(string) (bool, error){
		"registered":  func(n string) (bool, error) { return n == legacy.TaskName, nil },
		"query fails": func(string) (bool, error) { return false, errors.New("access denied") },
	} {
		lad := t.TempDir()
		fakeOld(t, lad, "")
		before := snapshot(t, lad)
		code, out, errs := runMigrate(lad, migrateCase{input: "yes\n", interactive: true, taskExists: te})
		if code != 1 {
			t.Errorf("%s: exit %d: %s %s", name, code, out, errs)
		}
		if name == "registered" && !strings.Contains(errs, "Unregister-ScheduledTask -TaskName ThreatForge -Confirm:$false") {
			t.Errorf("%s: no command to run: %s", name, errs)
		}
		if got := snapshot(t, lad); !reflect.DeepEqual(got, before) {
			t.Errorf("%s: changed: %v", name, got)
		}
	}
}

func TestMigrateRefusesWhileLocked(t *testing.T) {
	lad := t.TempDir()
	fakeOld(t, lad, "")
	l, err := lock.Acquire(filepath.Join(lad, "threat-forge", "state", "run.lock"), "test scan")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Release()
	before := snapshot(t, lad)
	code, out, errs := runMigrate(lad, migrateCase{input: "yes\n", interactive: true})
	if code != 1 || !strings.Contains(errs, "a scan is running") {
		t.Errorf("exit %d: %s %s", code, out, errs)
	}
	if got := snapshot(t, lad); !reflect.DeepEqual(got, before) {
		t.Errorf("changed: %v", got)
	}
}

func TestMigrateNeedsYes(t *testing.T) {
	for _, in := range []string{"no\n", "", "YES\n", "yes please\n"} {
		lad := t.TempDir()
		fakeOld(t, lad, "")
		before := snapshot(t, lad)
		code, out, errs := runMigrate(lad, migrateCase{input: in, interactive: true})
		if code != 1 {
			t.Errorf("%q: exit %d: %s %s", in, code, out, errs)
		}
		if got := snapshot(t, lad); !reflect.DeepEqual(got, before) {
			t.Errorf("%q: changed: %v", in, got)
		}
	}
	// Not a console (a scheduled task, a pipe): refused before anything is looked at.
	lad := t.TempDir()
	fakeOld(t, lad, "")
	before := snapshot(t, lad)
	asked := false
	code, _, errs := runMigrate(lad, migrateCase{input: "yes\n", interactive: false,
		taskExists: func(string) (bool, error) { asked = true; return false, nil }})
	if code != 2 || asked || !strings.Contains(errs, "console") {
		t.Errorf("non-interactive: exit %d, task asked %v: %s", code, asked, errs)
	}
	if got := snapshot(t, lad); !reflect.DeepEqual(got, before) {
		t.Errorf("non-interactive: changed: %v", got)
	}
}

// Review Focus 3: run twice, or after half a move.
func TestMigrateFourStates(t *testing.T) {
	for _, c := range []struct {
		name     string
		old, new bool
		code     int
		says     string
	}{
		{"nothing", false, false, 0, "nothing to move"},
		{"already", false, true, 0, "already moved"},
		{"both", true, true, 1, "both"},
	} {
		lad := t.TempDir()
		if c.old {
			fakeOld(t, lad, "")
		}
		if c.new {
			os.MkdirAll(filepath.Join(lad, "PatchSeer", "state"), 0o700)
		}
		before := snapshot(t, lad)
		code, out, errs := runMigrate(lad, migrateCase{input: "yes\n", interactive: true})
		if code != c.code || !strings.Contains(strings.ToLower(out+errs), c.says) {
			t.Errorf("%s: exit %d: %s %s", c.name, code, out, errs)
		}
		if got := snapshot(t, lad); !reflect.DeepEqual(got, before) {
			t.Errorf("%s: changed: %v", c.name, got)
		}
	}
	// A second run after a good one says "already moved".
	lad := t.TempDir()
	fakeOld(t, lad, "")
	if code, out, errs := runMigrate(lad, migrateCase{input: "yes\n", interactive: true}); code != 0 {
		t.Fatalf("first run: %d %s %s", code, out, errs)
	}
	if code, out, _ := runMigrate(lad, migrateCase{input: "yes\n", interactive: true}); code != 0 || !strings.Contains(out, "already moved") {
		t.Errorf("second run: %d %s", code, out)
	}
}

func TestMigrateIsInTheUsage(t *testing.T) {
	if !strings.Contains(usage, "patchseer migrate") {
		t.Error("usage does not list migrate")
	}
}
