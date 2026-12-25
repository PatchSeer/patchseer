package main

import (
	"encoding/xml"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"strconv"
	"time"

	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/runner"
)

// taskName is the scheduled task's name, the one a health checker reads back.
const taskName = "PatchSeer"

// headlessHost is Windows' own console host, which runs a console program with no window when given
// --headless. Task Scheduler expands %SystemRoot% when the task starts, so the definition names the
// system folder wherever Windows is installed.
const headlessHost = `%SystemRoot%\System32\conhost.exe`

// taskDef is the scheduled task's definition as Task Scheduler XML (milestone 5, Questions 76 and
// 77). Field names are the element names, in the order of a task Task Scheduler exports.
type taskDef struct {
	XMLName          xml.Name `xml:"http://schemas.microsoft.com/windows/2004/02/mit/task Task"`
	Version          string   `xml:"version,attr"`
	RegistrationInfo struct {
		Description string
		URI         string
	}
	Triggers struct {
		CalendarTrigger []calendarTrigger
	}
	Principals struct {
		Principal struct {
			ID        string `xml:"id,attr"`
			UserId    string
			LogonType string
			RunLevel  string
		}
	}
	Settings struct {
		MultipleInstancesPolicy    string
		DisallowStartIfOnBatteries bool
		StopIfGoingOnBatteries     bool
		AllowHardTerminate         bool
		StartWhenAvailable         bool
		RunOnlyIfNetworkAvailable  bool
		IdleSettings               struct {
			StopOnIdleEnd bool
			RestartOnIdle bool
		}
		AllowStartOnDemand bool
		Enabled            bool
		Hidden             bool
		RunOnlyIfIdle      bool
		WakeToRun          bool
		ExecutionTimeLimit string
		Priority           int
	}
	Actions struct {
		Context string `xml:"Context,attr"`
		Exec    struct {
			Command          string
			Arguments        string
			WorkingDirectory string
		}
	}
}

type calendarTrigger struct {
	StartBoundary string
	Enabled       bool
	ScheduleByDay struct {
		DaysInterval int
	}
}

// taskXML is the definition for the program at exe, run as the account sid. Four daily calendar
// triggers, never one trigger repeating (a repetition that runs out ends a task for good); each
// StartBoundary is day's date at the slot's hour with no zone, which Task Scheduler reads as local
// time and keeps through daylight saving. It starts a missed slot when the computer is next awake,
// never wakes it, runs as the user with an interactive token at least privilege (a visible window,
// not elevated), at priority 7 (below normal), on battery too, and skips a slot that comes while a
// run is going. hidden (settings.json's scheduled_window) runs the program through Windows' own
// console host with no window (installer milestone, call 1, chosen by a probe); not hidden runs the
// program itself, byte for byte the definition from before that setting existed. The run stops itself at 15 minutes; the task's own limit is Task Scheduler's 72
// hours, so a run frozen by sleep lives to say so. No XML declaration: one naming an encoding inside
// a string passed on as another is a parse trap.
func taskXML(exe, sid string, hidden bool, day time.Time) ([]byte, error) {
	var d taskDef
	d.Version = "1.2"
	d.RegistrationInfo.Description = "PatchSeer: one security-news scan at 01:00, 07:00, 13:00 and 19:00 local; catches up once after sleep; never wakes the computer."
	d.RegistrationInfo.URI = `\` + taskName
	for _, h := range runner.SlotHours {
		tr := calendarTrigger{StartBoundary: day.Format("2006-01-02") + fmt.Sprintf("T%02d:00:00", h), Enabled: true}
		tr.ScheduleByDay.DaysInterval = 1
		d.Triggers.CalendarTrigger = append(d.Triggers.CalendarTrigger, tr)
	}
	pr := &d.Principals.Principal
	pr.ID, pr.UserId, pr.LogonType, pr.RunLevel = "Author", sid, "InteractiveToken", "LeastPrivilege"
	s := &d.Settings
	s.MultipleInstancesPolicy = "IgnoreNew"
	s.DisallowStartIfOnBatteries, s.StopIfGoingOnBatteries = false, false
	s.AllowHardTerminate, s.StartWhenAvailable, s.RunOnlyIfNetworkAvailable = true, true, false
	s.IdleSettings.StopOnIdleEnd, s.IdleSettings.RestartOnIdle = false, false
	s.AllowStartOnDemand, s.Enabled, s.Hidden, s.RunOnlyIfIdle, s.WakeToRun = true, true, false, false, false
	s.ExecutionTimeLimit, s.Priority = "PT72H", 7
	d.Actions.Context = "Author"
	d.Actions.Exec.Command, d.Actions.Exec.Arguments, d.Actions.Exec.WorkingDirectory = exe, "run --scheduled", filepath.Dir(exe)
	if hidden {
		d.Actions.Exec.Command, d.Actions.Exec.Arguments = headlessHost, `--headless "`+exe+`" run --scheduled`
	}
	b, err := xml.MarshalIndent(d, "", "  ")
	if err != nil {
		return nil, err
	}
	return asciiXML(b), nil
}

// asciiXML writes every rune above 0x7E as a decimal character reference: the same character to any
// XML reader, inside text and attribute values alike, and nothing the console's code page can mangle
// on its way into PowerShell.
func asciiXML(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for _, r := range string(b) {
		if r > 0x7E {
			out = append(out, "&#"+strconv.Itoa(int(r))+";"...)
			continue
		}
		out = append(out, byte(r))
	}
	return out
}

// cmdSchedule prints the scheduled task's definition for this account and the program's own path
// (spec §3.3), for the user to register with Register-ScheduledTask. It registers, changes and
// writes nothing (hard rule 2). A program that is not at that path is refused: a task pointing at
// nothing is registered "Ready" and fails to launch at its first slot.
func cmdSchedule(stdout, stderr io.Writer, sid func() (string, error), stat func(string) (fs.FileInfo, error), now time.Time) int {
	p, err := paths.FromEnv(false)
	if err != nil {
		fmt.Fprintln(stderr, "could not run:", err)
		return 3
	}
	exe := filepath.Join(p.Root, "bin", "patchseer.exe")
	if fi, err := stat(exe); err != nil || !fi.Mode().IsRegular() {
		fmt.Fprintf(stderr, "the scheduled task runs %s, which does not exist: build the program there first\n", exe)
		return 3
	}
	set, err := loadSettings(p)
	if err != nil {
		fmt.Fprintln(stderr, "settings.json invalid:", err)
		return 3
	}
	id, err := sid()
	if err != nil {
		fmt.Fprintln(stderr, "could not read this account's security ID:", err)
		return 3
	}
	b, err := taskXML(exe, id, set.WindowHidden, now)
	if err != nil {
		fmt.Fprintln(stderr, "could not build the task's definition:", err)
		return 3
	}
	fmt.Fprintf(stdout, "%s\n", b)
	return 0
}
