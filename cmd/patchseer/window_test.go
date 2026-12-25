package main

import (
	"bytes"
	"encoding/xml"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The installer milestone, Task 2: the task's window. The visible task (the migrated install's, and
// any @1 settings file) must stay byte for byte what it was, so re-registering it changes nothing;
// the hidden task runs the same program through Windows' own console host with no window (call 1,
// chosen by the probe of 2026-12-13).
var windowExe = `C:\Users\Zo` + string(rune(0xEB)) + ` & co\AppData\Local\PatchSeer\bin\patchseer.exe`

func windowDay() time.Time { return time.Date(2026, 11, 2, 15, 30, 0, 0, time.UTC) }

func TestTaskXMLVisibleIsUnchanged(t *testing.T) {
	want, err := os.ReadFile(filepath.Join("testdata", "task-visible.xml"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := taskXML(windowExe, "S-1-5-21-1-2-3-1001", false, windowDay())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))) {
		t.Fatalf("the visible task changed:\n%s", got)
	}
}

func TestTaskXMLHiddenUsesTheChosenMechanism(t *testing.T) {
	sid := "S-1-5-21-1-2-3-1001"
	hb, err := taskXML(windowExe, sid, true, windowDay())
	if err != nil {
		t.Fatal(err)
	}
	vb, _ := taskXML(windowExe, sid, false, windowDay())
	var h, v taskDef
	if err := xml.Unmarshal(hb, &h); err != nil {
		t.Fatal(err)
	}
	xml.Unmarshal(vb, &v)
	e := h.Actions.Exec
	if e.Command != `%SystemRoot%\System32\conhost.exe` {
		t.Errorf("command %q, want the console host from the system folder", e.Command)
	}
	if want := `--headless "` + windowExe + `" run --scheduled`; e.Arguments != want {
		t.Errorf("arguments %q, want %q", e.Arguments, want)
	}
	if e.WorkingDirectory != filepath.Dir(windowExe) {
		t.Errorf("working directory %q", e.WorkingDirectory)
	}
	h.Actions.Exec = v.Actions.Exec
	if !reflect.DeepEqual(h, v) {
		t.Error("the hidden task differs from the visible one in more than its action")
	}
	for i, c := range hb {
		if c >= 0x80 {
			t.Fatalf("byte %d is 0x%X: the definition must be ASCII", i, c)
		}
	}
}

// consoleWindow gives only the three words status.json may hold.
func TestConsoleWindowWords(t *testing.T) {
	switch w := consoleWindow(); w {
	case "visible", "none", "unknown":
	default:
		t.Fatalf("consoleWindow() = %q", w)
	}
}

// writeV1Settings gives the account an @1 settings.json, the migrated install's: its task keeps the
// visible window.
func writeV1Settings(t *testing.T, local string) {
	t.Helper()
	dir := filepath.Join(local, "PatchSeer", "config")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte(`{"schema": "patchseer-settings@1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
}

// `patchseer schedule` follows settings.json: with none (a new install) the task is hidden, and an
// invalid file is refused rather than guessed.
func TestScheduleFollowsTheWindowSetting(t *testing.T) {
	local := scheduleEnv(t)
	exe := filepath.Join(local, "PatchSeer", "bin", "patchseer.exe")
	stat := func(string) (fs.FileInfo, error) { return regularFile{}, nil }
	var out, errb bytes.Buffer
	if code := cmdSchedule(&out, &errb, goodSID, stat, time.Now()); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
	var d taskDef
	if err := xml.Unmarshal(out.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d.Actions.Exec.Command != headlessHost || !strings.Contains(d.Actions.Exec.Arguments, `"`+exe+`"`) {
		t.Fatalf("no settings: exec %+v, want the hidden task for %s", d.Actions.Exec, exe)
	}

	dir := filepath.Join(local, "PatchSeer", "config")
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "settings.json"), []byte(`{"schema": "patchseer-settings@1", "scheduled_window": "hidden"}`), 0o600)
	out.Reset()
	errb.Reset()
	if code := cmdSchedule(&out, &errb, goodSID, stat, time.Now()); code != 3 || out.Len() != 0 || !strings.Contains(errb.String(), "settings.json invalid") {
		t.Fatalf("invalid settings: exit %d, stdout %q, stderr %q", code, out.String(), errb.String())
	}
}

type regularFile struct{ fs.FileInfo }

func (regularFile) Mode() fs.FileMode { return 0 }
