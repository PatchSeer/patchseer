package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

// fakeUninstall is an installed PatchSeer in a temp dir, with the task, the lock and the deferred
// self-delete faked. steps records the faked effects in order.
type fakeUninstall struct {
	local, appData, home string
	steps                []string
	env                  uninstallEnv
}

func newFakeUninstall(t *testing.T) *fakeUninstall {
	t.Helper()
	dir := t.TempDir()
	f := &fakeUninstall{local: filepath.Join(dir, "Local"), appData: filepath.Join(dir, "Roaming"), home: filepath.Join(dir, "home")}
	files := map[string]string{
		f.exe(): "program",
		filepath.Join(f.root(), "config", "settings.json"):         "{\"schema\": \"patchseer-settings@2\", \"scheduled_window\": \"hidden\"}\n",
		filepath.Join(f.root(), "state", "status.json"):            "{}",
		filepath.Join(f.appData, filepath.FromSlash(startMenuRel)): "[InternetShortcut]\r\n",
		filepath.Join(f.digest(), "2026-12-13.md"):                 "# Security digest 2026-12-13\n",
		filepath.Join(f.digest(), "URGENT.md"):                     "# Urgent security items\n",
		filepath.Join(f.digest(), "report.html"):                   ownPage,
		filepath.Join(f.digest(), "notes.txt"):                     "the user's",
		filepath.Join(f.digest(), "2026-12-13-mine.md"):            "the user's",
	}
	for p, s := range files {
		os.MkdirAll(filepath.Dir(p), 0o700)
		os.WriteFile(p, []byte(s), 0o600)
	}
	os.MkdirAll(filepath.Join(dir, "Downloads"), 0o700)
	f.env = uninstallEnv{
		interactive:  func() bool { return true },
		executable:   func() (string, error) { return filepath.Join(dir, "Downloads", "patchseer.exe"), nil },
		localAppData: f.local,
		appData:      f.appData,
		home:         f.home,
		taskExists:   func(name string) (bool, error) { return name == "PatchSeer", nil },
		deleteTask: func() error {
			f.steps = append(f.steps, "delete task")
			return nil
		},
		removePopups: func() (bool, error) {
			f.steps = append(f.steps, "remove popups")
			return true, nil
		},
		lockFree: func(root string, stderr io.Writer) int { return 0 },
		selfDelete: func(file string, dirs []string) error {
			f.steps = append(f.steps, "self-delete "+file+" then "+strings.Join(dirs, ","))
			return nil
		},
	}
	return f
}

// ownPage is how a page PatchSeer wrote begins.
const ownPage = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'none'">`

const startMenuRel = "Microsoft/Windows/Start Menu/Programs/PatchSeer report.url"

func (f *fakeUninstall) root() string   { return filepath.Join(f.local, "PatchSeer") }
func (f *fakeUninstall) exe() string    { return filepath.Join(f.root(), "bin", "patchseer.exe") }
func (f *fakeUninstall) digest() string { return filepath.Join(f.home, "security-digest") }
func (f *fakeUninstall) shortcut() string {
	return filepath.Join(f.appData, filepath.FromSlash(startMenuRel))
}

func (f *fakeUninstall) run(answers string) (int, string, string) {
	var out, errb bytes.Buffer
	code := cmdUninstall(strings.NewReader(answers), &out, &errb, f.env)
	return code, out.String(), errb.String()
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

func digestNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

// installedIntact: nothing of the install was removed.
func (f *fakeUninstall) installedIntact(t *testing.T) {
	t.Helper()
	for _, p := range []string{f.exe(), f.shortcut(), filepath.Join(f.root(), "state", "status.json"), filepath.Join(f.digest(), "report.html")} {
		if !exists(p) {
			t.Errorf("%s was removed", p)
		}
	}
	if len(f.steps) != 0 {
		t.Errorf("effects ran: %v", f.steps)
	}
}

func TestUninstallRefusesWithoutAConsole(t *testing.T) {
	f := newFakeUninstall(t)
	f.env.interactive = func() bool { return false }
	code, out, errb := f.run("y\ny\n")
	if code != 2 || !strings.Contains(errb, "uninstall must be run in a console window") || strings.Contains(out, "?") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errb)
	}
	f.installedIntact(t)
}

func TestUninstallRefusesWhileAScanRuns(t *testing.T) {
	f := newFakeUninstall(t)
	var asked string
	f.env.lockFree = func(root string, stderr io.Writer) int {
		asked = root
		io.WriteString(stderr, "a scan is running; try again when it has finished. Nothing was changed\n")
		return 1
	}
	code, _, errb := f.run("y\ny\n")
	if code != 1 || !strings.Contains(errb, "a scan is running") || asked != f.root() {
		t.Fatalf("exit %d, stderr %q, lock under %q", code, errb, asked)
	}
	f.installedIntact(t)
}

func TestUninstallAsksFirst(t *testing.T) {
	for _, answer := range []string{"n\n", "\n", ""} {
		f := newFakeUninstall(t)
		code, out, _ := f.run(answer)
		if code != 1 || !strings.Contains(out, "Uninstall PatchSeer for this account? (y/n) ") || !strings.Contains(out, "Nothing changed.") {
			t.Fatalf("answer %q: exit %d, stdout %q", answer, code, out)
		}
		f.installedIntact(t)
	}
}

func TestUninstallRemovesTaskShortcutAndProgram(t *testing.T) {
	f := newFakeUninstall(t)
	code, out, errb := f.run("y\nn\n")
	if code != 0 {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errb)
	}
	if strings.Join(f.steps, "|") != "delete task|remove popups" {
		t.Fatalf("steps %v", f.steps)
	}
	if exists(f.shortcut()) || exists(f.exe()) || exists(filepath.Dir(f.exe())) {
		t.Fatal("the shortcut, the program or bin is still there")
	}
	for _, line := range []string{"Removed the scheduled task PatchSeer.", `Removed "PatchSeer report" from the Start menu.`, `Removed %LOCALAPPDATA%\PatchSeer\bin\patchseer.exe.`, "PatchSeer is uninstalled."} {
		if !strings.Contains(out, line) {
			t.Errorf("output lacks %q:\n%s", line, out)
		}
	}
}

func TestUninstallKeepsDataByDefault(t *testing.T) {
	for _, second := range []string{"\n", "n\n", ""} {
		f := newFakeUninstall(t)
		code, out, _ := f.run("y\n" + second)
		if code != 0 || !strings.Contains(out, "Also delete PatchSeer's saved state and its own files in %USERPROFILE%\\security-digest? (y/N) ") {
			t.Fatalf("second %q: exit %d, stdout %q", second, code, out)
		}
		if !exists(filepath.Join(f.root(), "state", "status.json")) || !exists(filepath.Join(f.root(), "config", "settings.json")) || len(digestNames(t, f.digest())) != 5 {
			t.Fatalf("second %q: data was deleted", second)
		}
		if !strings.Contains(out, "Kept PatchSeer's saved state") {
			t.Fatalf("second %q: stdout %q", second, out)
		}
	}
}

func TestUninstallLeavesTheUsersFiles(t *testing.T) {
	f := newFakeUninstall(t)
	code, out, errb := f.run("y\ny\n")
	if code != 0 {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errb)
	}
	if got := strings.Join(digestNames(t, f.digest()), ","); got != "2026-12-13-mine.md,notes.txt" {
		t.Fatalf("digest folder holds %s", got)
	}
	if exists(f.root()) {
		t.Fatal("%LOCALAPPDATA%\\PatchSeer is still there")
	}
}

// The digest folder may be the user's own notes folder, with notes named like digests (R10): they stay, and are named.
func TestUninstallLeavesForeignNotes(t *testing.T) {
	f := newFakeUninstall(t)
	for _, name := range []string{"2020-01-01.md", "2020-01-02.md", "2020-01-03.md", "2020-01-04.md", "URGENT.md"} {
		os.WriteFile(filepath.Join(f.digest(), name), []byte("the user's"), 0o600)
	}
	code, out, errb := f.run("y\ny\n")
	if code != 0 { // leaving them is right, not a failure
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errb)
	}
	if got := strings.Join(digestNames(t, f.digest()), ","); got != "2020-01-01.md,2020-01-02.md,2020-01-03.md,2020-01-04.md,2026-12-13-mine.md,URGENT.md,notes.txt" {
		t.Errorf("digest folder holds %s", got)
	}
	if want := "Left 5 files there that PatchSeer did not write: 2020-01-01.md, 2020-01-02.md, 2020-01-03.md and 2 more."; !strings.Contains(out, want) || !strings.Contains(out, "Deleted 2 of PatchSeer's own files") {
		t.Errorf("output:\n%s", out)
	}
}

// A link in place of a PatchSeer folder or file is never followed: what it points at is untouched.
func TestUninstallNeverFollowsALink(t *testing.T) {
	f := newFakeUninstall(t)
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "keep.txt"), []byte("not PatchSeer's"), 0o600)
	os.WriteFile(filepath.Join(outside, "page.html"), []byte("not PatchSeer's"), 0o600)
	state := filepath.Join(f.root(), "state")
	os.RemoveAll(state)
	if err := junction(state, outside); err != nil {
		t.Skip("no junction:", err)
	}
	page := filepath.Join(f.digest(), "report.html")
	os.Remove(page)
	if err := os.Symlink(filepath.Join(outside, "page.html"), page); err != nil {
		t.Skip("no symlink permission:", err)
	}
	code, out, errb := f.run("y\ny\n")
	if code != 0 {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errb)
	}
	for _, p := range []string{"keep.txt", "page.html"} {
		if b, err := os.ReadFile(filepath.Join(outside, p)); err != nil || string(b) != "not PatchSeer's" {
			t.Fatalf("%s behind a link was touched: %v", p, err)
		}
	}
	if !strings.Contains(out, "holds a link") {
		t.Fatalf("output does not say a link was left:\n%s", out)
	}
	if exists(f.exe()) || exists(f.shortcut()) {
		t.Fatal("the program or the shortcut was kept because of a link elsewhere")
	}
}

// junction makes a directory junction, the link kind a person or program can make without rights.
func junction(link, target string) error {
	root := os.Getenv("SystemRoot")
	if root == "" {
		return errors.New("no SystemRoot")
	}
	return exec.Command(filepath.Join(root, "System32", "cmd.exe"), "/c", "mklink", "/J", link, target).Run()
}

func TestUninstallOfTheRunningCopyDefersOneFile(t *testing.T) {
	for _, data := range []string{"n", "y"} {
		f := newFakeUninstall(t)
		f.env.executable = func() (string, error) { return f.exe(), nil }
		code, out, errb := f.run("y\n" + data + "\n")
		if code != 0 {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errb)
		}
		bin := filepath.Dir(f.exe())
		want := "self-delete " + f.exe() + " then " + bin
		if data == "y" {
			want += "," + f.root()
		}
		if strings.Join(f.steps, "|") != "delete task|remove popups|"+want {
			t.Fatalf("data %s: steps %v, want %q", data, f.steps, want)
		}
		if !exists(f.exe()) {
			t.Fatal("the running program was deleted in place")
		}
		if entries, _ := os.ReadDir(bin); len(entries) != 1 {
			t.Fatalf("bin holds %d entries", len(entries))
		}
		if data == "y" {
			if entries, _ := os.ReadDir(f.root()); len(entries) != 1 {
				t.Fatalf("data y: PatchSeer's folder holds %d entries, want only bin", len(entries))
			}
		}
		if !strings.Contains(out, "a few seconds after this window closes") {
			t.Fatalf("output %q", out)
		}
	}
}

// A task that cannot be removed stops the uninstall before the program goes: a task left pointing
// at nothing would fail unseen at every slot.
func TestUninstallStopsWhenTheTaskStays(t *testing.T) {
	f := newFakeUninstall(t)
	f.env.deleteTask = func() error { return errors.New("schtasks.exe exited 1") }
	code, out, errb := f.run("y\ny\n")
	if code != 1 || strings.Contains(out, "uninstalled") || !strings.Contains(errb, "could not remove the scheduled task") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errb)
	}
	if !exists(f.exe()) || !exists(f.shortcut()) || !exists(filepath.Join(f.root(), "state", "status.json")) {
		t.Fatal("something was removed although the task stayed")
	}
}

func TestUninstallRemovesThePopupKey(t *testing.T) {
	f := newFakeUninstall(t)
	code, out, _ := f.run("y\nn\n")
	if code != 0 || !slices.Contains(f.steps, "remove popups") || !strings.Contains(out, "Removed PatchSeer's pop-up registration.") {
		t.Errorf("exit %d, steps %v, %q", code, f.steps, out)
	}
	f = newFakeUninstall(t)
	f.env.removePopups = func() (bool, error) { return false, nil }
	if _, out, _ = f.run("y\nn\n"); strings.Contains(out, "pop-up") || !strings.Contains(out, "PatchSeer is uninstalled.") {
		t.Errorf("none there: %q", out)
	}
	f = newFakeUninstall(t)
	f.env.removePopups = func() (bool, error) { return false, errors.New("planted") }
	if _, out, _ = f.run("y\nn\n"); !strings.Contains(out, "pop-up registration was left: planted") || !strings.Contains(out, "except what is said above") {
		t.Errorf("left: %q", out)
	}
}
