package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/patchseer/patchseer/internal/paths"
)

// Final review, Important 1: an install whose task registration failed has already copied the
// program, and its message says to run install again. A double-click must then offer the install
// again: "installed" is the program file AND the registered task.
func TestDoubleClickAfterAFailedInstallOffersItAgain(t *testing.T) {
	local := t.TempDir()
	exe := filepath.Join(local, "PatchSeer", "bin", "patchseer.exe")
	yes := func(string) (bool, error) { return true, nil }
	no := func(string) (bool, error) { return false, nil }
	broken := func(string) (bool, error) { return false, errors.New("schtasks.exe could not start") }
	if installedWith(local, yes) {
		t.Fatal("no program file, yet installed")
	}
	os.MkdirAll(filepath.Dir(exe), 0o700)
	os.WriteFile(exe, []byte("x"), 0o600)
	if installedWith(local, no) {
		t.Fatal("program file without a task (a failed install) counts as installed: no way to retry by double-click")
	}
	if installedWith(local, broken) {
		t.Fatal("a task that cannot be asked about counts as installed; offering install is the repair")
	}
	var asked string
	if !installedWith(local, func(n string) (bool, error) { asked = n; return true, nil }) || asked != taskName {
		t.Fatalf("program file and task %q: not installed", asked)
	}
}

// Final review, Important 2: schtasks' own words say why it failed, cleaned like all outside text
// (hard rule 6) and kept short.
func TestSchtasksFailureSaysWhy(t *testing.T) {
	out := []byte("ERROR: The task XML is malformed.\r\n(1,2)::\x1b[31mERROR\x1b[0m: incorrect document syntax\r\n" + strings.Repeat("x", 1000))
	err := schtasksError(1, out)
	msg := err.Error()
	if !strings.Contains(msg, "schtasks.exe exited 1") || !strings.Contains(msg, "The task XML is malformed.") {
		t.Fatalf("error %q", msg)
	}
	if strings.ContainsAny(msg, "\x1b\r\n") {
		t.Fatalf("control characters reached the message: %q", msg)
	}
	if len(msg) > 400 {
		t.Fatalf("message is %d bytes", len(msg))
	}
	if got := schtasksError(1, nil).Error(); got != "schtasks.exe exited 1" {
		t.Fatalf("no output: %q", got)
	}
}

// Final review, Important 3: the program folder is not on the PATH, so the removal command shown
// must be the one that works as typed.
func TestInstallSaysHowToUninstall(t *testing.T) {
	f := newFakeInstall(t)
	code, out, _ := f.run("y\n")
	if code != 0 || !strings.Contains(out, paths.ExeCommand+" uninstall") {
		t.Fatalf("exit %d, output %q", code, out)
	}
}

// Final review, re-graded Important (hard rule 2: never through a link): a junction in place of bin
// would make uninstall delete a patchseer.exe that is not PatchSeer's, directly or by the deferred
// self-delete.
func TestUninstallNeverDeletesThroughALinkedBin(t *testing.T) {
	for _, running := range []bool{false, true} {
		f := newFakeUninstall(t)
		outside := t.TempDir()
		os.WriteFile(filepath.Join(outside, "patchseer.exe"), []byte("not PatchSeer's"), 0o600)
		bin := filepath.Dir(f.exe())
		os.RemoveAll(bin)
		if err := junction(bin, outside); err != nil {
			t.Skip("no junction:", err)
		}
		if running {
			f.env.executable = func() (string, error) { return f.exe(), nil }
		}
		code, out, errb := f.run("y\nn\n")
		if code != 0 {
			t.Fatalf("running %v: exit %d, stderr %q", running, code, errb)
		}
		if b, err := os.ReadFile(filepath.Join(outside, "patchseer.exe")); err != nil || string(b) != "not PatchSeer's" {
			t.Fatalf("running %v: the file behind the junction was deleted", running)
		}
		for _, s := range f.steps {
			if strings.HasPrefix(s, "self-delete") {
				t.Fatalf("running %v: the self-delete was given a path through a link: %s", running, s)
			}
		}
		if !strings.Contains(out, "holds a link") {
			t.Fatalf("running %v: output does not say the program was left: %q", running, out)
		}
	}
}
