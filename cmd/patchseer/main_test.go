package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/delivery"
	"github.com/patchseer/patchseer/internal/fetch"
	"github.com/patchseer/patchseer/internal/legacy"
	"github.com/patchseer/patchseer/internal/lock"
	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/runner"
	"github.com/patchseer/patchseer/internal/sources"
)

// Final review, Important 4: the real run peaked at 129 MB against the 150 MB limit (spec §9); a
// soft memory limit makes the collector work harder before that, at the cost of CPU only.
func TestMemoryLimitIsSet(t *testing.T) {
	old := debug.SetMemoryLimit(math.MaxInt64)
	defer debug.SetMemoryLimit(old)
	var out, errb bytes.Buffer
	realMain([]string{"version"}, &out, &errb)
	if got := debug.SetMemoryLimit(-1); got != memoryLimit || memoryLimit != 70<<20 {
		t.Fatalf("memory limit = %d, want %d (70 MB: real runs at 85 peaked up to 149.4 MB, decision log 2026-11-08)", got, 70<<20)
	}
}

// live-check prints one line per source, a summary, and its own peak memory (so the 150 MB limit
// can be measured on the run that includes the daily 25 MB CVE deltaLog). Offline: a fake fetcher.
func TestLiveCheckOutput(t *testing.T) {
	list := []sources.Source{{ID: "therecord", URL: "https://therecord.media/feed", Type: "rss", Role: "headline",
		FetchEveryHours: 6, CadenceDays: 1, MinItems: 99}}
	deps := sources.Deps{
		Get: func(context.Context, fetch.Request) (*fetch.Response, error) {
			return &fetch.Response{Status: 200, Body: []byte(`<rss><channel><item><guid>a</guid></item></channel></rss>`)}, nil
		},
		Now:    time.Now,
		Cached: func(string) ([]byte, bool) { return nil, false },
	}
	var out bytes.Buffer
	liveCheck(context.Background(), &out, list, deps)
	s := out.String()
	for _, want := range []string{"therecord", "unreadable", "live-check: 0 of 1 sources examined; 1 failed", "peak memory"} {
		if !strings.Contains(s, want) {
			t.Fatalf("output lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "spec §") { // portability P29: console text is for the user, not the spec's reader
		t.Fatalf("console output cites the spec:\n%s", s)
	}
}

// isolatedRun points LOCALAPPDATA and the home folder at temp folders, so a test that reaches a
// real scan by mistake writes nothing outside them (2026-12-11: one overwrote the real digest
// folder's URGENT.md and report.html when its lock was held under an old folder name).
func isolatedRun(t *testing.T) {
	t.Helper()
	t.Setenv("LOCALAPPDATA", t.TempDir())
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	t.Setenv(delivery.PushVariable, "") // and no push, ever (final review 2026-12-12)
	t.Setenv(legacy.PushVariable, "")
}

// programRoot is the program's data folder as the program itself resolves it, so a test's
// settings and lock are always where the program looks, whatever the folder is called.
func programRoot(t *testing.T) string {
	t.Helper()
	p, err := paths.FromEnv(false)
	if err != nil {
		t.Fatal(err)
	}
	return p.Root
}

func TestUsageNamesTheSettingsFile(t *testing.T) {
	var out, errb bytes.Buffer
	realMain(nil, &out, &errb)
	if !strings.Contains(errb.String(), `%LOCALAPPDATA%\PatchSeer\config\settings.json`) {
		t.Fatalf("usage = %q", errb.String())
	}
}

// Portability P01/P11: an invalid settings.json stops the run before the lock (exit 3) and names
// the reason, never the value. The test holds the run lock itself, so a broken check ends in
// "skipped" (exit 0) instead of starting a real scan of this machine.
func TestRunWithInvalidSettingsExit3(t *testing.T) {
	isolatedRun(t)
	root := programRoot(t)
	os.MkdirAll(filepath.Join(root, "config"), 0o700)
	os.MkdirAll(filepath.Join(root, "state"), 0o700)
	os.WriteFile(filepath.Join(root, "config", "settings.json"),
		[]byte(`{"schema": "patchseer-settings@1", "digest_folder": "PLANTED\\relative"}`), 0o600)
	lk, err := lock.Acquire(filepath.Join(root, "state", "run.lock"), "held by the test")
	if err != nil {
		t.Fatal(err)
	}
	defer lk.Release()
	var out, errb bytes.Buffer
	code := realMain([]string{"run"}, &out, &errb)
	if code != 3 || !strings.Contains(errb.String(), "settings.json invalid: digest_folder: not an absolute path") ||
		strings.Contains(errb.String(), "PLANTED") {
		t.Fatalf("exit %d, stderr %q, stdout %q", code, errb.String(), out.String())
	}
}

// settings.json naming what sources.json does not hold also exits 3 with fixed text, before the
// practice copy and the lock. The test holds the lock, so a broken check ends "skipped" (exit 0)
// instead of starting a real scan of this machine.
func TestRunWithSettingsNamingUnknownSourcesExit3(t *testing.T) {
	for _, c := range []struct{ body, want string }{
		{`{"schema": "patchseer-settings@1", "always_fetch": ["no-such-source"]}`, "settings.json invalid: always_fetch names an unknown source"},
		{`{"schema": "patchseer-settings@1", "phone_bulletins": ["no-such-phone"]}`, "settings.json invalid: phone_bulletins names an unknown bulletin"},
	} {
		isolatedRun(t)
		root := programRoot(t)
		os.MkdirAll(filepath.Join(root, "config"), 0o700)
		os.MkdirAll(filepath.Join(root, "state"), 0o700)
		os.WriteFile(filepath.Join(root, "config", "settings.json"), []byte(c.body), 0o600)
		lk, err := lock.Acquire(filepath.Join(root, "state", "run.lock"), "held by the test")
		if err != nil {
			t.Fatal(err)
		}
		var out, errb bytes.Buffer
		code := realMain([]string{"run"}, &out, &errb)
		lk.Release()
		if code != 3 || strings.TrimSpace(errb.String()) != c.want {
			t.Fatalf("exit %d, stderr %q, stdout %q, want exit 3 and %q", code, errb.String(), out.String(), c.want)
		}
	}
}

func TestUsageListsLiveCheck(t *testing.T) {
	var out, errb bytes.Buffer
	realMain(nil, &out, &errb)
	if !strings.Contains(errb.String(), "patchseer live-check") {
		t.Fatalf("usage = %q", errb.String())
	}
}

func TestNoArgsIsUsageErrorExit3(t *testing.T) {
	var out, errb bytes.Buffer
	if code := realMain(nil, &out, &errb); code != 3 {
		t.Fatalf("exit code = %d, want 3", code)
	}
	if !strings.Contains(errb.String(), "usage") {
		t.Fatalf("stderr %q should contain usage", errb.String())
	}
}

func TestVersionExit0(t *testing.T) {
	var out, errb bytes.Buffer
	if code := realMain([]string{"version"}, &out, &errb); code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if !strings.HasPrefix(out.String(), "patchseer ") {
		t.Fatalf("stdout = %q", out.String())
	}
}

func TestRunWithoutLocalAppDataExit3(t *testing.T) {
	t.Setenv("LOCALAPPDATA", "")
	var out, errb bytes.Buffer
	if code := realMain([]string{"run"}, &out, &errb); code != 3 {
		t.Fatalf("exit = %d, want 3 (could not run)", code)
	}
	// "unknown command" also exits 3: the reason must be the missing folder, not a missing command.
	if !strings.Contains(errb.String(), "could not run") || !strings.Contains(errb.String(), "LOCALAPPDATA") {
		t.Fatalf("stderr %q should say it could not run because LOCALAPPDATA is unusable", errb.String())
	}
}

// Milestone 5, Question 78: the task runs `run --scheduled`. The flag is defined: an unknown flag
// also exits 3, so the reason must be the missing folder, not the flag.
func TestRunAcceptsScheduled(t *testing.T) {
	t.Setenv("LOCALAPPDATA", "")
	var out, errb bytes.Buffer
	if code := realMain([]string{"run", "--scheduled"}, &out, &errb); code != 3 {
		t.Fatalf("exit = %d, want 3 (could not run)", code)
	}
	if !strings.Contains(errb.String(), "LOCALAPPDATA") || strings.Contains(errb.String(), "not defined") {
		t.Fatalf("stderr %q should name LOCALAPPDATA, not an undefined flag", errb.String())
	}
}

// Milestone 5, Question 78: every build made by hand said "dev"; Go stamps the commit into a binary
// built from a git checkout, so the version comes from there unless -ldflags set one.
func TestBuildVersion(t *testing.T) {
	stamped := func(modified string) *debug.BuildInfo {
		return &debug.BuildInfo{Settings: []debug.BuildSetting{
			{Key: "vcs", Value: "git"}, {Key: "vcs.revision", Value: "0123456789abcdef0123"}, {Key: "vcs.modified", Value: modified}}}
	}
	for _, c := range []struct {
		name string
		set  string
		info *debug.BuildInfo
		ok   bool
		want string
	}{
		{"set by -ldflags", "v1", nil, false, "v1"},
		{"a clean checkout", "dev", stamped("false"), true, "0123456789ab"},
		{"uncommitted changes", "dev", stamped("true"), true, "0123456789ab-dirty"},
		{"no build information", "dev", nil, false, "dev"},
		{"no vcs settings", "dev", &debug.BuildInfo{Settings: []debug.BuildSetting{{Key: "-compiler", Value: "gc"}}}, true, "dev"},
	} {
		if got := buildVersion(c.set, c.info, c.ok); got != c.want {
			t.Errorf("%s: buildVersion = %q, want %q", c.name, got, c.want)
		}
	}
}

// Milestone 5, Question 79: every run's status carries the digest block, so the run's last line
// says why no digest was written when none was.
func TestDigestLine(t *testing.T) {
	waiting := &runner.DigestSummary{LastDate: "2026-10-15", Pending: 3}
	for _, c := range []struct {
		st   runner.Status
		want string
	}{
		{runner.Status{Outcome: "ok"}, ""},
		{runner.Status{Outcome: "ok", Digest: &runner.DigestSummary{Written: true, Date: "2026-10-16", LastDate: "2026-10-16"}}, "digest: written for 2026-10-16"},
		{runner.Status{Outcome: "offline", Digest: waiting}, "digest: not attempted (offline); 3 item(s) waiting for it"},
		{runner.Status{Outcome: "interrupted_by_sleep", Digest: waiting}, "digest: not attempted (interrupted by sleep); 3 item(s) waiting for it"},
		{runner.Status{Outcome: "ok", Digest: waiting}, "digest: not due this run; 3 item(s) waiting for it"},
	} {
		if got := digestLine(c.st); got != c.want {
			t.Errorf("%s %+v: digestLine = %q, want %q", c.st.Outcome, c.st.Digest, got, c.want)
		}
	}
}

func TestUsageListsHistory(t *testing.T) {
	var out, errb bytes.Buffer
	realMain(nil, &out, &errb)
	if !strings.Contains(errb.String(), "patchseer history [--days N]") {
		t.Fatalf("usage = %q", errb.String())
	}
}

func TestUsageListsScheduled(t *testing.T) {
	var out, errb bytes.Buffer
	realMain(nil, &out, &errb)
	if !strings.Contains(errb.String(), "run [--practice] [--scheduled]") {
		t.Fatalf("usage = %q", errb.String())
	}
}

func TestUnknownCommandExit3(t *testing.T) {
	var out, errb bytes.Buffer
	if code := realMain([]string{"bogus"}, &out, &errb); code != 3 {
		t.Fatalf("exit code = %d, want 3", code)
	}
}

// The installer milestone, Task 4: a double-click (a console, no arguments) with nothing installed
// offers the install; with PatchSeer installed it shows the usage and waits for Enter, so the window
// does not vanish; from a script (no console) it is today's usage on stderr and exit 3.
func TestDoubleClickOffersInstall(t *testing.T) {
	for _, c := range []struct{ answer, want string }{{"y\n", "PatchSeer is installed."}, {"n\n", "Nothing changed."}} {
		f := newFakeInstall(t)
		in := strings.NewReader(c.answer)
		var out, errb bytes.Buffer
		ran := false
		install := func(q string) int { ran = true; f.env.question = q; return cmdInstall(in, &out, &errb, f.env) }
		cmdNoArgs(in, &out, &errb, func() bool { return true }, func() string { return offerFor(f, false, "", "v0.1.0") }, install)
		if !ran || !strings.Contains(out.String(), "Install PatchSeer for this account? (y/n) ") || !strings.Contains(out.String(), c.want) {
			t.Fatalf("answer %q: ran %v, stdout %q, stderr %q", c.answer, ran, out.String(), errb.String())
		}
		if !strings.HasSuffix(out.String(), "Press Enter to close.\n") {
			t.Fatalf("answer %q: the window would close at once: %q", c.answer, out.String())
		}
		if strings.Contains(out.String(), "usage:") {
			t.Fatalf("answer %q: usage shown with the install offer", c.answer)
		}
	}
}

func TestDoubleClickWhenInstalledShowsUsage(t *testing.T) {
	var out, errb bytes.Buffer
	code := cmdNoArgs(strings.NewReader("\n"), &out, &errb, func() bool { return true }, func() string { return "" }, func(string) int {
		t.Fatal("install offered on an installed account")
		return 0
	})
	if code != 3 || !strings.Contains(out.String(), usage) || !strings.HasSuffix(out.String(), "Press Enter to close.\n") {
		t.Fatalf("exit %d, stdout %q", code, out.String())
	}
}

func TestNoArgsFromAScriptPrintsUsageOnly(t *testing.T) {
	var out, errb bytes.Buffer
	code := cmdNoArgs(strings.NewReader("y\n"), &out, &errb, func() bool { return false }, func() string { t.Fatal("looked for an install without a console"); return "" }, func(string) int {
		t.Fatal("install offered without a console")
		return 0
	})
	if code != 3 || out.Len() != 0 || errb.String() != usage+"\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), errb.String())
	}
}

// Hard rule 2's amendment: install and uninstall change the machine only when a person runs them in
// a console and answers; never from a scheduled run. A scheduled run never builds their outside
// world at all, and a non-console install or uninstall asks only whether there is a console. Each
// fake fails the test when called.
func TestScheduledRunCannotReachInstallOrUninstall(t *testing.T) {
	local := t.TempDir()
	t.Setenv("LOCALAPPDATA", local)
	t.Setenv("APPDATA", t.TempDir())
	asked := 0
	fail := func(what string) { t.Errorf("%s was called", what) }
	installEnvFor = func() installEnv {
		return installEnv{
			interactive:  func() bool { asked++; return false },
			executable:   func() (string, error) { fail("executable"); return "", errors.New("no") },
			localAppData: local, appData: local, home: local,
			copyFile:       func(string, string) error { fail("copyFile"); return nil },
			sid:            func() (string, error) { fail("sid"); return "", nil },
			registerTask:   func([]byte) error { fail("registerTask"); return nil },
			registerPopups: func() error { fail("registerPopups"); return nil },
			lockFree:       func(string, io.Writer) int { fail("lockFree"); return 0 },
			runFirstScan:   func(string) int { fail("runFirstScan"); return 0 },
			openReport:     func(string) error { fail("openReport"); return nil },
			now:            func() time.Time { fail("now"); return time.Time{} },
		}
	}
	uninstallEnvFor = func() uninstallEnv {
		return uninstallEnv{
			interactive:  func() bool { asked++; return false },
			executable:   func() (string, error) { fail("executable"); return "", errors.New("no") },
			localAppData: local, appData: local, home: local,
			taskExists:   func(string) (bool, error) { fail("taskExists"); return false, nil },
			deleteTask:   func() error { fail("deleteTask"); return nil },
			removePopups: func() (bool, error) { fail("removePopups"); return false, nil },
			lockFree:     func(string, io.Writer) int { fail("lockFree"); return 0 },
			selfDelete:   func(string, []string) error { fail("selfDelete"); return nil },
		}
	}
	t.Cleanup(func() { installEnvFor, uninstallEnvFor = realInstallEnv, realUninstallEnv })

	// A scheduled run, stopped at the run lock (held here) before any scan: everything up to it ran.
	state := filepath.Join(local, "PatchSeer", "state")
	os.MkdirAll(state, 0o700)
	lk, err := lock.Acquire(filepath.Join(state, "run.lock"), "test")
	if err != nil {
		t.Fatal(err)
	}
	defer lk.Release()
	built := installEnvFor
	installEnvFor = func() installEnv { t.Error("a scheduled run built install's world"); return built() }
	builtU := uninstallEnvFor
	uninstallEnvFor = func() uninstallEnv { t.Error("a scheduled run built uninstall's world"); return builtU() }
	var out, errb bytes.Buffer
	if code := realMain([]string{"run", "--scheduled"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "skipped: another run holds the lock") {
		t.Fatalf("the scheduled run did not reach the held lock: exit %d, stdout %q, stderr %q", code, out.String(), errb.String())
	}
	installEnvFor, uninstallEnvFor = built, builtU

	for _, args := range [][]string{{"install"}, {"uninstall"}} {
		asked = 0
		out.Reset()
		errb.Reset()
		if code := realMain(args, &out, &errb); code != 2 || asked != 1 {
			t.Fatalf("%v without a console: exit %d, asked %d, stderr %q", args, code, asked, errb.String())
		}
	}
	for _, args := range [][]string{{"install", "--scheduled"}, {"uninstall", "--scheduled"}} {
		asked = 0
		if code := realMain(args, &out, &errb); code != 3 || asked != 0 {
			t.Fatalf("%v: exit %d, asked %d", args, code, asked)
		}
	}
}
