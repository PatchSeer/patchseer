package main

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/report"
)

// Milestone 5, Questions 76 and 77: the task's definition, as Task Scheduler stores it, pinned value
// by value (spec §3.2, §3.2a). A user folder with "&" and a non-ASCII letter must survive the
// console's code page into PowerShell and back.
func TestTaskXMLMatchesTheSpec(t *testing.T) {
	exe := `C:\Users\Zo` + string(rune(0xEB)) + ` & co\AppData\Local\PatchSeer\bin\patchseer.exe`
	b, err := taskXML(exe, "S-1-5-21-1-2-3-1001", false, time.Date(2026, 11, 2, 15, 30, 0, 0, time.Local))
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range b {
		if c >= 0x80 {
			t.Fatalf("byte %d is 0x%X: the definition must be ASCII", i, c)
		}
	}
	s := string(b)
	if !strings.HasPrefix(s, "<Task ") || !strings.Contains(s, "&#235;") || !strings.Contains(s, "&amp;") {
		t.Fatalf("not an ASCII-escaped Task element:\n%s", s)
	}
	for _, never := range []string{"Repetition", "<Author>", "Password", "<?xml"} {
		if strings.Contains(s, never) {
			t.Errorf("the definition holds %q", never)
		}
	}
	var d taskDef
	if err := xml.Unmarshal(b, &d); err != nil {
		t.Fatalf("does not read back: %v\n%s", err, s)
	}
	var starts []string
	for _, tr := range d.Triggers.CalendarTrigger {
		starts = append(starts, tr.StartBoundary)
		if !tr.Enabled || tr.ScheduleByDay.DaysInterval != 1 {
			t.Errorf("trigger %+v: enabled, every day", tr)
		}
	}
	if want := []string{"2026-11-02T01:00:00", "2026-11-02T07:00:00", "2026-11-02T13:00:00", "2026-11-02T19:00:00"}; strings.Join(starts, " ") != strings.Join(want, " ") {
		t.Errorf("start boundaries %q, want %q (local, no zone)", starts, want)
	}
	if pr := d.Principals.Principal; pr.UserId != "S-1-5-21-1-2-3-1001" || pr.LogonType != "InteractiveToken" || pr.RunLevel != "LeastPrivilege" {
		t.Errorf("principal %+v", pr)
	}
	st := d.Settings
	if !st.StartWhenAvailable || st.WakeToRun || st.Hidden || st.Priority != 7 || st.MultipleInstancesPolicy != "IgnoreNew" ||
		st.DisallowStartIfOnBatteries || st.StopIfGoingOnBatteries || st.ExecutionTimeLimit != "PT72H" || !st.Enabled ||
		!st.AllowStartOnDemand || st.RunOnlyIfNetworkAvailable || st.RunOnlyIfIdle {
		t.Errorf("settings %+v", st)
	}
	if ex := d.Actions.Exec; ex.Command != exe || ex.Arguments != "run --scheduled" || ex.WorkingDirectory != filepath.Dir(exe) {
		t.Errorf("exec %+v", ex)
	}
	if d.Version != "1.2" || d.RegistrationInfo.URI != `\PatchSeer` {
		t.Errorf("version %q, URI %q", d.Version, d.RegistrationInfo.URI)
	}
}

func scheduleEnv(t *testing.T) string {
	t.Helper()
	local := t.TempDir()
	t.Setenv("LOCALAPPDATA", local)
	return local
}

func goodSID() (string, error) { return "S-1-5-21-1-2-3-1001", nil }

// The scheduled task's first run failed to launch while registered "Ready" when its program was not
// where it pointed: the definition is printed only for a program that exists.
func TestScheduleRefusesWithoutTheProgram(t *testing.T) {
	scheduleEnv(t)
	folder, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, stat := range map[string]func(string) (fs.FileInfo, error){
		"missing": func(string) (fs.FileInfo, error) { return nil, fs.ErrNotExist },
		"folder":  func(string) (fs.FileInfo, error) { return folder, nil },
	} {
		var out, errb bytes.Buffer
		if code := cmdSchedule(&out, &errb, goodSID, stat, time.Now()); code != 3 || out.Len() != 0 ||
			!strings.Contains(errb.String(), "build the program there first") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, out.String(), errb.String())
		}
	}
}

func TestScheduleRefusesWithoutASID(t *testing.T) {
	local := scheduleEnv(t)
	exe := filepath.Join(local, "prog.exe")
	os.WriteFile(exe, []byte("x"), 0o600)
	file, _ := os.Stat(exe)
	var out, errb bytes.Buffer
	code := cmdSchedule(&out, &errb, func() (string, error) { return "", errors.New("no token") },
		func(string) (fs.FileInfo, error) { return file, nil }, time.Now())
	if code != 3 || out.Len() != 0 || !strings.Contains(errb.String(), "security ID") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), errb.String())
	}
}

func TestSchedulePrintsTheDefinition(t *testing.T) {
	local := scheduleEnv(t)
	writeV1Settings(t, local)
	exe := filepath.Join(local, "prog.exe")
	os.WriteFile(exe, []byte("x"), 0o600)
	file, _ := os.Stat(exe)
	var asked string
	var out, errb bytes.Buffer
	code := cmdSchedule(&out, &errb, goodSID, func(p string) (fs.FileInfo, error) { asked = p; return file, nil }, time.Now())
	var d taskDef
	if err := xml.Unmarshal(out.Bytes(), &d); code != 0 || err != nil {
		t.Fatalf("exit %d, err %v, stderr %q", code, err, errb.String())
	}
	want := filepath.Join(local, "PatchSeer", "bin", "patchseer.exe")
	if d.Actions.Exec.Command != want || asked != want {
		t.Fatalf("command %q, checked %q, want %q", d.Actions.Exec.Command, asked, want)
	}
}

func TestUsageListsSchedule(t *testing.T) {
	var out, errb bytes.Buffer
	realMain(nil, &out, &errb)
	if !strings.Contains(errb.String(), "patchseer schedule") {
		t.Fatalf("usage = %q", errb.String())
	}
}

// The page's "check now" command starts the task this program defines.
func TestRunNowCommandNamesTheTask(t *testing.T) {
	if want := "Start-ScheduledTask -TaskName " + taskName; report.RunNowCommand != want {
		t.Errorf("got %q, want %q", report.RunNowCommand, want)
	}
}
