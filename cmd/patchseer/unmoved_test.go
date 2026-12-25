package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/patchseer/patchseer/internal/delivery"
	"github.com/patchseer/patchseer/internal/legacy"
	"github.com/patchseer/patchseer/internal/lock"
	"github.com/patchseer/patchseer/internal/paths"
)

// Final review Important 1: a command that reads or writes state refuses while an install from
// before the rename has not been moved, so it never starts from empty state (lost acks and
// set-asides, repeated pushes). ack, set-aside and bring-back with only the old folder; run with
// both folders and the new run locks (real and practice) held by the test, so a broken guard ends
// in "skipped", never a scan.
func TestCommandsRefuseBeforeMigrate(t *testing.T) {
	for _, args := range [][]string{{"ack", "deadbeef"}, {"set-aside", "deadbeef"}, {"bring-back", "deadbeef"}} {
		isolatedRun(t)
		lad := os.Getenv("LOCALAPPDATA")
		fakeOld(t, lad, "")
		var out, errb bytes.Buffer
		code := realMain(args, &out, &errb)
		if code != 3 || !strings.Contains(errb.String(), "patchseer migrate") {
			t.Errorf("%v: exit %d: %s %s", args, code, out.String(), errb.String())
		}
		if _, err := os.Lstat(filepath.Join(lad, legacy.NewFolder)); !os.IsNotExist(err) {
			t.Errorf("%v: created the new folder: %v", args, err)
		}
	}
	for _, args := range [][]string{{"run"}, {"run", "--practice"}} {
		isolatedRun(t)
		lad := os.Getenv("LOCALAPPDATA")
		fakeOld(t, lad, "")
		// Both run locks, real and practice: a practice run takes its own.
		var held []*lock.Lock
		for _, practice := range []bool{false, true} {
			p, err := paths.FromEnv(practice)
			if err != nil {
				t.Fatal(err)
			}
			os.MkdirAll(p.State, 0o700)
			l, err := lock.Acquire(filepath.Join(p.State, "run.lock"), "test scan")
			if err != nil {
				t.Fatal(err)
			}
			held = append(held, l)
		}
		var out, errb bytes.Buffer
		code := realMain(args, &out, &errb)
		for _, l := range held {
			l.Release()
		}
		if code != 3 || !strings.Contains(errb.String(), "patchseer migrate") {
			t.Errorf("%v: exit %d: %s %s", args, code, out.String(), errb.String())
		}
	}
}

// Spec §3.10: a run that is not a person at a console (a scheduled task, go test) cannot reach the
// move: realMain's migrate wiring refuses with exit 2 and changes nothing.
func TestMigrateFromRealMainNeedsAConsole(t *testing.T) {
	isolatedRun(t)
	lad := os.Getenv("LOCALAPPDATA")
	fakeOld(t, lad, "")
	before := snapshot(t, lad)
	var out, errb bytes.Buffer
	if code := realMain([]string{"migrate"}, &out, &errb); code != 2 {
		t.Errorf("exit %d: %s %s", code, out.String(), errb.String())
	}
	if code := realMain([]string{"migrate", "now"}, &out, &errb); code != 3 {
		t.Errorf("migrate with an argument: exit %d", code)
	}
	if got := snapshot(t, lad); !reflect.DeepEqual(got, before) {
		t.Errorf("changed: %v", got)
	}
}

// Final review Important 1: "both exist" after a build into the new folder says what to do.
func TestMigrateBothExistExplainsABuild(t *testing.T) {
	lad := t.TempDir()
	fakeOld(t, lad, "")
	os.MkdirAll(filepath.Join(lad, "PatchSeer", "bin"), 0o700)
	_, _, errs := runMigrate(lad, migrateCase{input: "yes\n", interactive: true})
	if !strings.Contains(errs, `bin\patchseer.exe`) || !strings.Contains(errs, "delete") {
		t.Errorf("no guidance: %s", errs)
	}
}

// Final review Important 4: a test that reaches a real scan by mistake can never send a push.
func TestIsolatedRunClearsPushVariables(t *testing.T) {
	t.Setenv(delivery.PushVariable, "https://push.invalid/new")
	t.Setenv(legacy.PushVariable, "https://push.invalid/old")
	isolatedRun(t)
	if a, b := os.Getenv(delivery.PushVariable), os.Getenv(legacy.PushVariable); a != "" || b != "" {
		t.Errorf("push variables still set: %q %q", a, b)
	}
}
