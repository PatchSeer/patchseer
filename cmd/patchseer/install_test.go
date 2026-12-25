package main

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/patchseer/patchseer/internal/legacy"
)

// fakeInstall is an install with every outside effect faked and its folders in a temp dir. steps
// records the effects in the order they happened.
type fakeInstall struct {
	local, appData, home, src string
	steps                     []string
	xml                       []byte
	env                       installEnv
}

func newFakeInstall(t *testing.T) *fakeInstall {
	t.Helper()
	dir := t.TempDir()
	f := &fakeInstall{local: filepath.Join(dir, "Local"), appData: filepath.Join(dir, "Roaming"), home: filepath.Join(dir, "home"), src: filepath.Join(dir, "Downloads", "patchseer.exe")}
	for _, d := range []string{f.local, f.appData, f.home, filepath.Dir(f.src)} {
		os.MkdirAll(d, 0o700)
	}
	os.WriteFile(f.src, []byte("program v2"), 0o600)
	f.env = installEnv{
		interactive:  func() bool { return true },
		executable:   func() (string, error) { return f.src, nil },
		localAppData: f.local,
		appData:      f.appData,
		home:         f.home,
		copyFile: func(src, dst string) error {
			f.steps = append(f.steps, "copy")
			b, err := os.ReadFile(src)
			if err != nil {
				return err
			}
			return os.WriteFile(dst, b, 0o600)
		},
		sid: func() (string, error) { return "S-1-5-21-1-2-3-1001", nil },
		registerTask: func(b []byte) error {
			f.steps = append(f.steps, "register")
			f.xml = b
			return nil
		},
		registerPopups: func() error {
			f.steps = append(f.steps, "popups")
			return nil
		},
		lockFree: func(root string, stderr io.Writer) int { return 0 },
		runFirstScan: func(exe string) int {
			f.steps = append(f.steps, "scan "+exe)
			return 0
		},
		openReport: func(path string) error {
			f.steps = append(f.steps, "open "+path)
			return nil
		},
		now: func() time.Time { return time.Date(2026, 12, 13, 10, 0, 0, 0, time.Local) },
	}
	return f
}

func (f *fakeInstall) run(answer string) (int, string, string) {
	var out, errb bytes.Buffer
	code := cmdInstall(strings.NewReader(answer), &out, &errb, f.env)
	return code, out.String(), errb.String()
}

func (f *fakeInstall) exe() string {
	return filepath.Join(f.local, "PatchSeer", "bin", "patchseer.exe")
}
func (f *fakeInstall) settingsPath() string {
	return filepath.Join(f.local, "PatchSeer", "config", "settings.json")
}
func (f *fakeInstall) shortcut() string {
	return filepath.Join(f.appData, "Microsoft", "Windows", "Start Menu", "Programs", "PatchSeer report.url")
}

// nothingChanged: no folder under LOCALAPPDATA or the Start menu, and no effect ran.
func (f *fakeInstall) nothingChanged(t *testing.T) {
	t.Helper()
	if len(f.steps) != 0 {
		t.Errorf("effects ran: %v", f.steps)
	}
	if _, err := os.Lstat(filepath.Join(f.local, "PatchSeer")); err == nil {
		t.Error("the PatchSeer folder was created")
	}
	if _, err := os.Lstat(f.shortcut()); err == nil {
		t.Error("the Start menu file was written")
	}
}

func TestInstallRefusesWithoutAConsole(t *testing.T) {
	f := newFakeInstall(t)
	f.env.interactive = func() bool { return false }
	code, out, errb := f.run("y\n")
	if code != 2 || !strings.Contains(errb, "install must be run in a console window") || strings.Contains(out, "Install PatchSeer") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errb)
	}
	f.nothingChanged(t)
}

func TestInstallRefusesWhileAScanRuns(t *testing.T) {
	f := newFakeInstall(t)
	var asked string
	f.env.lockFree = func(root string, stderr io.Writer) int {
		asked = root
		io.WriteString(stderr, "a scan is running; try again when it has finished. Nothing was changed\n")
		return 1
	}
	code, _, errb := f.run("y\n")
	if code != 1 || !strings.Contains(errb, "a scan is running") {
		t.Fatalf("exit %d, stderr %q", code, errb)
	}
	if asked != filepath.Join(f.local, "PatchSeer") {
		t.Fatalf("lock checked under %q", asked)
	}
	f.nothingChanged(t)
}

func TestInstallAsksFirst(t *testing.T) {
	for _, answer := range []string{"n\n", "\n", "", "yes please\n"} {
		f := newFakeInstall(t)
		code, out, _ := f.run(answer)
		if code != 1 || !strings.Contains(out, "Install PatchSeer for this account? (y/n) ") || !strings.Contains(out, "Nothing changed.") {
			t.Fatalf("answer %q: exit %d, stdout %q", answer, code, out)
		}
		f.nothingChanged(t)
	}
}

func TestInstallCopiesRegistersAndWritesTheShortcut(t *testing.T) {
	f := newFakeInstall(t)
	// Each effect sees the ones before it done and the ones after it not yet.
	reg := f.env.registerTask
	f.env.registerTask = func(b []byte) error {
		if _, err := os.Stat(f.settingsPath()); err != nil {
			t.Error("the task was registered before settings.json was written")
		}
		if _, err := os.Lstat(f.shortcut()); err == nil {
			t.Error("the shortcut was written before the task was registered")
		}
		return reg(b)
	}
	scan := f.env.runFirstScan
	f.env.runFirstScan = func(exe string) int {
		if _, err := os.Stat(f.shortcut()); err != nil {
			t.Error("the first scan ran before the shortcut was written")
		}
		return scan(exe)
	}
	code, out, errb := f.run("y\n")
	if code != 0 {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errb)
	}
	digest := filepath.Join(f.home, "security-digest")
	want := []string{"copy", "register", "popups", "scan " + f.exe(), "open " + filepath.Join(digest, "report.html")}
	if strings.Join(f.steps, "|") != strings.Join(want, "|") {
		t.Fatalf("steps %v, want %v", f.steps, want)
	}
	if b, _ := os.ReadFile(f.exe()); string(b) != "program v2" {
		t.Fatalf("installed program %q", b)
	}
	s, _ := os.ReadFile(f.settingsPath())
	if !strings.Contains(string(s), `"schema": "patchseer-settings@2"`) || !strings.Contains(string(s), `"scheduled_window": "hidden"`) {
		t.Fatalf("settings.json %s", s)
	}
	var d taskDef
	if err := xml.Unmarshal(f.xml, &d); err != nil {
		t.Fatal(err)
	}
	if d.Actions.Exec.Command != headlessHost || !strings.Contains(d.Actions.Exec.Arguments, `"`+f.exe()+`"`) || d.Principals.Principal.UserId != "S-1-5-21-1-2-3-1001" {
		t.Fatalf("registered %+v as %q", d.Actions.Exec, d.Principals.Principal.UserId)
	}
	raw, _ := os.ReadFile(f.shortcut())
	u := fromUTF16(t, raw)
	wantURL := "URL=file:///" + strings.ReplaceAll(filepath.ToSlash(digest), " ", "%20") + "/report.html"
	if !strings.HasPrefix(u, "[InternetShortcut]\r\n") || !strings.Contains(u, wantURL+"\r\n") {
		t.Fatalf("shortcut %q, want a line %q", u, wantURL)
	}
	for _, line := range []string{
		`Copied the program to %LOCALAPPDATA%\PatchSeer\bin\patchseer.exe`,
		`Wrote %LOCALAPPDATA%\PatchSeer\config\settings.json: scheduled scans run with no window`,
		"Registered the scheduled task PatchSeer",
		`Added "PatchSeer report" to the Start menu`,
		"Running the first scan",
		"Opened the report",
		"PatchSeer is installed.",
	} {
		if !strings.Contains(out, line) {
			t.Errorf("output lacks %q:\n%s", line, out)
		}
	}
}

func TestInstallKeepsExistingSettings(t *testing.T) {
	f := newFakeInstall(t)
	os.MkdirAll(filepath.Dir(f.settingsPath()), 0o700)
	old := []byte("{\n  \"schema\": \"patchseer-settings@1\"\n}\n")
	os.WriteFile(f.settingsPath(), old, 0o600)
	code, out, errb := f.run("y\n")
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errb)
	}
	if b, _ := os.ReadFile(f.settingsPath()); !bytes.Equal(b, old) {
		t.Fatalf("settings.json changed: %s", b)
	}
	var d taskDef
	xml.Unmarshal(f.xml, &d)
	if d.Actions.Exec.Command != f.exe() {
		t.Fatalf("an @1 settings file must keep the visible task, got %+v", d.Actions.Exec)
	}
	if !strings.Contains(out, `Kept %LOCALAPPDATA%\PatchSeer\config\settings.json`) {
		t.Fatalf("output %q", out)
	}
}

func TestInstallRefusesInvalidSettings(t *testing.T) {
	f := newFakeInstall(t)
	os.MkdirAll(filepath.Dir(f.settingsPath()), 0o700)
	os.WriteFile(f.settingsPath(), []byte(`{"schema": "patchseer-settings@2", "scheduled_window": "sometimes"}`), 0o600)
	code, _, errb := f.run("y\n")
	if code != 1 || !strings.Contains(errb, "settings.json invalid") || len(f.steps) != 0 {
		t.Fatalf("exit %d, stderr %q, steps %v", code, errb, f.steps)
	}
}

func TestInstallTwiceIsTheSame(t *testing.T) {
	f := newFakeInstall(t)
	if code, _, errb := f.run("y\n"); code != 0 {
		t.Fatalf("first: %q", errb)
	}
	s1, _ := os.ReadFile(f.settingsPath())
	u1, _ := os.ReadFile(f.shortcut())
	x1 := f.xml
	os.WriteFile(f.src, []byte("program v3"), 0o600)
	if code, _, errb := f.run("y\n"); code != 0 {
		t.Fatalf("second: %q", errb)
	}
	s2, _ := os.ReadFile(f.settingsPath())
	u2, _ := os.ReadFile(f.shortcut())
	if !bytes.Equal(s1, s2) || !bytes.Equal(u1, u2) || !bytes.Equal(x1, f.xml) {
		t.Fatal("a second install changed the settings, the shortcut or the task")
	}
	if b, _ := os.ReadFile(f.exe()); string(b) != "program v3" {
		t.Fatalf("the program was not replaced: %q", b)
	}
	entries, _ := os.ReadDir(filepath.Dir(f.exe()))
	if len(entries) != 1 {
		t.Fatalf("bin holds %d entries", len(entries))
	}
}

func TestInstallReportsATaskFailure(t *testing.T) {
	f := newFakeInstall(t)
	f.env.registerTask = func([]byte) error { return errors.New("schtasks.exe exited 1") }
	code, out, errb := f.run("y\n")
	if code != 1 || strings.Contains(out, "installed") || !strings.Contains(errb, "could not register the scheduled task") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errb)
	}
	if _, err := os.Lstat(f.shortcut()); err == nil {
		t.Fatal("the shortcut was written after the task failed")
	}
	for _, s := range f.steps {
		if strings.HasPrefix(s, "scan") || strings.HasPrefix(s, "open") {
			t.Fatalf("%s ran after the task failed", s)
		}
	}
}

func TestInstallFromTheInstalledCopySkipsTheCopy(t *testing.T) {
	f := newFakeInstall(t)
	os.MkdirAll(filepath.Dir(f.exe()), 0o700)
	os.WriteFile(f.exe(), []byte("installed"), 0o600)
	f.env.executable = func() (string, error) { return strings.ToUpper(f.exe()[:1]) + f.exe()[1:], nil }
	code, out, errb := f.run("y\n")
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errb)
	}
	if len(f.steps) == 0 || f.steps[0] == "copy" {
		t.Fatalf("steps %v: the running copy was copied onto itself", f.steps)
	}
	if !strings.Contains(out, "already the installed copy") {
		t.Fatalf("output %q", out)
	}
}

// A PatchSeer folder that is a link is refused: install writes only into folders that are its own.
func TestInstallRefusesALinkedFolder(t *testing.T) {
	f := newFakeInstall(t)
	target := t.TempDir()
	if err := os.Symlink(target, filepath.Join(f.local, "PatchSeer")); err != nil {
		t.Skip("no symlink permission:", err)
	}
	code, _, errb := f.run("y\n")
	if code != 1 || !strings.Contains(errb, "not a plain folder") || len(f.steps) != 0 {
		t.Fatalf("exit %d, stderr %q, steps %v", code, errb, f.steps)
	}
	if entries, _ := os.ReadDir(target); len(entries) != 0 {
		t.Fatal("install wrote through the link")
	}
}

// Before the rename's migrate has run, an install would leave both folders, which migrate refuses.
func TestInstallRefusesBeforeMigrate(t *testing.T) {
	f := newFakeInstall(t)
	os.MkdirAll(filepath.Join(f.local, legacy.Folder), 0o700)
	code, _, errb := f.run("y\n")
	if code != 1 || !strings.Contains(errb, "patchseer migrate") || len(f.steps) != 0 {
		t.Fatalf("exit %d, stderr %q, steps %v", code, errb, f.steps)
	}
}

// The real copy replaces a link at the program's place; the link's target is never written.
func TestCopyProgramReplacesALink(t *testing.T) {
	dir := t.TempDir()
	src, dst, target := filepath.Join(dir, "src.exe"), filepath.Join(dir, "patchseer.exe"), filepath.Join(dir, "elsewhere.txt")
	os.WriteFile(src, []byte("program"), 0o600)
	os.WriteFile(target, []byte("not PatchSeer's"), 0o600)
	if err := os.Symlink(target, dst); err != nil {
		t.Skip("no symlink permission:", err)
	}
	if err := copyProgram(src, dst); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "not PatchSeer's" {
		t.Fatal("the copy wrote through the link")
	}
	if fi, _ := os.Lstat(dst); fi == nil || !fi.Mode().IsRegular() {
		t.Fatal("the program's place is not a plain file")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 3 {
		t.Fatalf("%d entries: a temp file was left", len(entries))
	}
}

// The Start menu file is UTF-16 with a byte order mark, letters outside ASCII as they are and only a
// URL's own special characters encoded (shortcut_windows_test.go asks Windows to read it).
func TestShortcutText(t *testing.T) {
	zoe := "Zo" + string(rune(0xEB))
	got := fromUTF16(t, shortcutText(`C:\Users\`+zoe+` & 100% #1\security-digest\report.html`))
	want := "[InternetShortcut]\r\nURL=file:///C:/Users/" + zoe + "%20&%20100%25%20%231/security-digest/report.html\r\n"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// fromUTF16 is the text of a little-endian UTF-16 file that starts with its byte order mark.
func fromUTF16(t *testing.T, b []byte) string {
	t.Helper()
	if len(b) < 2 || len(b)%2 != 0 || b[0] != 0xFF || b[1] != 0xFE {
		t.Fatalf("not UTF-16 with a byte order mark: %q", b)
	}
	var u []uint16
	for i := 2; i < len(b); i += 2 {
		u = append(u, uint16(b[i])|uint16(b[i+1])<<8)
	}
	return string(utf16.Decode(u))
}

func TestInstallRegistersPopups(t *testing.T) {
	f := newFakeInstall(t)
	code, out, _ := f.run("y\n")
	if i := slices.Index(f.steps, "popups"); code != 0 || i < 0 || slices.Index(f.steps, "register") > i || !strings.Contains(out, "pop-ups") {
		t.Errorf("exit %d, steps %v, %q", code, f.steps, out)
	}
	// Pop-ups that cannot be set up do not cost the install.
	f = newFakeInstall(t)
	f.env.registerPopups = func() error { return errors.New("planted") }
	code, out, _ = f.run("y\n")
	if code != 0 || !strings.Contains(out, "Pop-ups could not be set up: planted") || !strings.Contains(out, "PatchSeer is installed.") {
		t.Errorf("exit %d, %q", code, out)
	}
	f = newFakeInstall(t)
	f.env.registerTask = func([]byte) error { return errors.New("planted") }
	if code, _, _ = f.run("y\n"); code != 1 || slices.Contains(f.steps, "popups") {
		t.Errorf("no task: exit %d, steps %v", code, f.steps)
	}
}

// The install says what this person's settings give, not what a new install would.
func TestInstallSaysWhichPopupsAreOn(t *testing.T) {
	const urgent, weekly, newer = "one when something you have needs action now", "at most one a week when there is something to fix", "one when a newer PatchSeer is out"
	for popups, want := range map[string][]string{
		`{}`:                {urgent, weekly, newer, urgent + "; " + weekly + "; and " + newer + "."},
		`{"weekly": false}`: {urgent, newer, urgent + "; and " + newer + "."},
		`{"urgent": false, "new_version": false}`:                  {weekly, "Set up pop-ups: " + weekly + "."},
		`{"urgent": false, "weekly": false}`:                       {newer, "Set up pop-ups: " + newer + "."},
		`{"urgent": false, "weekly": false, "new_version": false}`: {"turned off in settings.json"},
	} {
		f := newFakeInstall(t)
		os.MkdirAll(filepath.Dir(f.settingsPath()), 0o700)
		os.WriteFile(f.settingsPath(), []byte(`{"schema": "patchseer-settings@2", "scheduled_window": "hidden", "popups": `+popups+`}`), 0o600)
		code, out, errs := f.run("y\n")
		if code != 0 {
			t.Fatalf("%s: exit %d, %q", popups, code, errs)
		}
		for _, line := range want {
			if !strings.Contains(out, line) {
				t.Errorf("%s: %q is not said in %q", popups, line, out)
			}
		}
		for _, line := range []string{urgent, weekly, newer, "turned off in settings.json"} {
			if strings.Contains(out, line) != slices.Contains(want, line) {
				t.Errorf("%s: %q said is %v", popups, line, !slices.Contains(want, line))
			}
		}
	}
}
