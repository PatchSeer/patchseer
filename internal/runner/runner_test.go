package runner

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/fetch"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/settings"
	"github.com/patchseer/patchseer/internal/sources"
	"github.com/patchseer/patchseer/internal/state"
)

type fakeReader struct{ r inventory.Result }

func (f fakeReader) Name() string                         { return f.r.Reader }
func (f fakeReader) Read(context.Context) inventory.Result { return f.r }

func prog(n string) inventory.Item {
	return inventory.Item{Kind: inventory.KindProgram, Name: n, Publisher: "P"}
}

func setup(t *testing.T) paths.Paths {
	p, err := paths.Resolve(t.TempDir(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// fixedClock: wall time advances by wallStep per call; the awake clock by awakeStep.
func fixedClock(wallStep, awakeStep time.Duration) Clock {
	w := time.Date(2026, 10, 15, 7, 0, 0, 0, time.UTC)
	var a time.Duration
	return Clock{
		Now:   func() time.Time { t := w; w = w.Add(wallStep); return t },
		Awake: func() (time.Duration, error) { d := a; a += awakeStep; return d, nil },
	}
}

func TestHealthyRunWritesStatusAndFloors(t *testing.T) {
	p := setup(t)
	rd := []inventory.Reader{fakeReader{inventory.Result{Reader: "programs", Present: true, Count: 2, Items: []inventory.Item{prog("A"), prog("B")}}}}
	st, err := Run(context.Background(), p, rd, fixedClock(time.Second, time.Second), "test")
	if err != nil || st.Outcome != "ok" || st.InventoryItems != 2 || st.Schema != StatusSchema {
		t.Fatalf("st=%+v err=%v", st, err)
	}
	var onDisk Status
	if found, _ := state.ReadJSON(filepath.Join(p.State, "status.json"), &onDisk); !found || onDisk.Outcome != "ok" {
		t.Fatalf("status.json not written: %+v", onDisk)
	}
	var fl inventory.Floors
	state.ReadJSON(filepath.Join(p.State, "floors.json"), &fl)
	if fl["programs"].Min != 1 {
		t.Fatalf("floors = %+v", fl)
	}
	if st.Translations.NeedsMapping != 2 {
		t.Fatalf("with no translations.json every program needs mapping: %+v", st.Translations)
	}
	// Go's own peak is measured on every run (2026-11-08): 0 would be a measurement that saw nothing.
	if st.GoPeakMB <= 0 || onDisk.GoPeakMB != st.GoPeakMB {
		t.Fatalf("Go peak = %v, on disk %v; want a measured value in both", st.GoPeakMB, onDisk.GoPeakMB)
	}
	var runs []RunRecord
	state.ReadJSON(filepath.Join(p.State, "runs.json"), &runs)
	if len(runs) != 1 || runs[0].GoPeakMB != st.GoPeakMB {
		t.Fatalf("runs.json = %+v, want one record with Go peak %v", runs, st.GoPeakMB)
	}
	b, err := os.ReadFile(filepath.Join(p.Digest, "report.html"))
	// No source list was given, so no source was examined: the page must not say All clear.
	if err != nil || strings.Contains(string(b), "All clear") || !strings.Contains(string(b), "Scan incomplete: source counts not recorded") || strings.Count(string(b), "<script") != 1 {
		t.Fatalf("report.html err %v:\n%s", err, b)
	}
	if _, err := os.Stat(filepath.Join(p.State, "report.html")); err == nil {
		t.Fatal("report.html must stay out of the state folder")
	}
}

func TestReaderBelowFloorFailsTheRun(t *testing.T) {
	p := setup(t)
	state.WriteJSON(filepath.Join(p.State, "floors.json"), inventory.Floors{"programs": {Min: 88, SetFrom: 176, SetAt: "2026-10-14T07:00:00Z"}})
	rd := []inventory.Reader{fakeReader{inventory.Result{Reader: "programs", Present: true, Count: 3, Items: []inventory.Item{prog("A")}}}}
	st, _ := Run(context.Background(), p, rd, fixedClock(time.Second, time.Second), "test")
	if st.Outcome != "failed" || st.Readers[0].Status != "below_floor" {
		t.Fatalf("st = %+v", st)
	}
	b, _ := os.ReadFile(filepath.Join(p.Digest, "report.html"))
	if strings.Contains(string(b), "All clear") || !strings.Contains(string(b), "Last scan needs a look") {
		t.Fatalf("a failed run must not look clear:\n%s", b)
	}
}

func TestZeroItemsExaminedIsNeverOK(t *testing.T) {
	p := setup(t)
	rd := []inventory.Reader{fakeReader{inventory.Result{Reader: "vscode", Present: false}}}
	st, _ := Run(context.Background(), p, rd, fixedClock(time.Second, time.Second), "test")
	if st.Outcome != "failed" {
		t.Fatalf("a run that examined nothing reported %q", st.Outcome)
	}
}

func TestSleepDuringRunIsInterruptedAndFloorsUntouched(t *testing.T) {
	p := setup(t)
	rd := []inventory.Reader{fakeReader{inventory.Result{Reader: "programs", Present: true, Count: 2, Items: []inventory.Item{prog("A"), prog("B")}}}}
	st, _ := Run(context.Background(), p, rd, fixedClock(10*time.Minute, time.Second), "test")
	if st.Outcome != "interrupted_by_sleep" || st.SleptSeconds < 120 {
		t.Fatalf("st = %+v", st)
	}
	if b, err := os.ReadFile(filepath.Join(p.Digest, "report.html")); err != nil || !strings.Contains(string(b), "interrupted by sleep") {
		t.Fatalf("report.html err %v:\n%s", err, b)
	}
	var fl inventory.Floors
	if found, _ := state.ReadJSON(filepath.Join(p.State, "floors.json"), &fl); found {
		t.Fatal("an interrupted run must not set floors")
	}
}

// winget cannot write under %LOCALAPPDATA%\patchseer (packaged-app folder isolation): its
// export must go to the system temp folder.
func TestDefaultWingetExportsOutsideOurAppData(t *testing.T) {
	p := setup(t)
	for _, r := range DefaultReaders(p, nil) {
		if w, ok := r.(inventory.Winget); ok {
			if w.TempDir != os.TempDir() {
				t.Fatalf("winget TempDir = %q, want the system temp folder %q", w.TempDir, os.TempDir())
			}
			// Question 44: without SystemRoot the reader cannot ask whether App Installer is
			// installed, so a PC without winget fails every run.
			if w.SystemRoot == "" || w.SystemRoot != os.Getenv("SystemRoot") {
				t.Fatalf("winget SystemRoot = %q, want %%SystemRoot%% (%q)", w.SystemRoot, os.Getenv("SystemRoot"))
			}
			return
		}
	}
	t.Fatal("DefaultReaders has no winget reader")
}

// Question 49: the Claude Code reader looks where the desktop app keeps its own builds.
func TestDefaultClaudeCodeReadsTheDesktopApp(t *testing.T) {
	for _, r := range DefaultReaders(setup(t), nil) {
		if c, ok := r.(inventory.ClaudeCodeCLI); ok {
			if c.LocalAppData == "" || c.LocalAppData != os.Getenv("LOCALAPPDATA") {
				t.Fatalf("claude_code LocalAppData = %q, want %%LOCALAPPDATA%%", c.LocalAppData)
			}
			return
		}
	}
	t.Fatal("DefaultReaders has no claude_code reader")
}

// Deviation 8: the MCP reader reads npm's cache for an unversioned npx server's version.
func TestDefaultMCPReadsTheNpxCache(t *testing.T) {
	for _, r := range DefaultReaders(setup(t), nil) {
		if m, ok := r.(inventory.MCPServers); ok {
			if want := inventory.NpmCacheDir(os.Getenv, os.Getenv("LOCALAPPDATA")); m.NpmCache == "" || m.NpmCache != want {
				t.Fatalf("mcp_servers NpmCache = %q, want %q", m.NpmCache, want)
			}
			return
		}
	}
	t.Fatal("DefaultReaders has no mcp_servers reader")
}

type panicReader struct{}

func (panicReader) Name() string                         { return "lockfiles" }
func (panicReader) Read(context.Context) inventory.Result { panic("slice bounds out of range") }

// One broken reader costs that reader, never the run: the others still report and status.json
// is still written, naming the reader that failed (final review, 2026-10-14).
func TestReaderPanicFailsOnlyThatReader(t *testing.T) {
	p := setup(t)
	rd := []inventory.Reader{
		panicReader{},
		fakeReader{inventory.Result{Reader: "programs", Present: true, Count: 2, Items: []inventory.Item{prog("A"), prog("B")}}},
	}
	st, err := Run(context.Background(), p, rd, fixedClock(time.Second, time.Second), "test")
	if err != nil || st.Outcome != "failed" || len(st.Readers) != 2 || st.InventoryItems != 2 {
		t.Fatalf("st=%+v err=%v", st, err)
	}
	if st.Readers[0].Reader != "lockfiles" || st.Readers[0].Status != "failed" || !strings.Contains(st.Readers[0].Detail, "panicked") {
		t.Fatalf("panicking reader = %+v", st.Readers[0])
	}
}

var testSource = sources.Source{ID: "therecord", URL: "https://therecord.media/feed", Type: "rss", Role: "headline",
	Backbone: true, FetchEveryHours: 6, CadenceDays: 1, MinItems: 3}

func envWith(t *testing.T, up bool, get func(context.Context, fetch.Request) (*fetch.Response, error), wallStep time.Duration, now func() time.Time) Env {
	return Env{
		Readers:    []inventory.Reader{fakeReader{inventory.Result{Reader: "programs", Present: true, Count: 2, Items: []inventory.Item{prog("A"), prog("B")}}}},
		Clock:      fixedClock(wallStep, time.Second),
		Sources:    []sources.Source{testSource},
		SourceDeps: sources.Deps{Get: get, Now: now, Cached: func(string) ([]byte, bool) { return nil, false }},
		NetworkUp:  func(context.Context) bool { return up },
	}
}

// Spec §10 planted break: "a run with no network ends offline and counts no source failures".
func TestOfflineRunCountsNoSourceFailure(t *testing.T) {
	p := setup(t)
	get := func(context.Context, fetch.Request) (*fetch.Response, error) {
		t.Fatal("no source may be fetched when the network is down")
		return nil, nil
	}
	st, _ := RunWith(context.Background(), p, envWith(t, false, get, time.Second, time.Now), "test")
	if st.Outcome != "offline" || st.Network != "offline" || st.Sources != nil {
		t.Fatalf("st = %+v", st)
	}
	if _, err := os.Stat(filepath.Join(p.State, "sources", "health.json")); err == nil {
		t.Fatal("an offline run must not write source health")
	}
}

func TestNoSourceExaminedFailsTheRun(t *testing.T) {
	p := setup(t)
	get := func(context.Context, fetch.Request) (*fetch.Response, error) { return nil, errors.New("connection reset") }
	d := envWith(t, true, get, time.Second, time.Now)
	d.SourceDeps.Resolve = func(context.Context, string) ([]net.IP, error) { return nil, errors.New("no") }
	st, _ := RunWith(context.Background(), p, d, "test")
	if st.Outcome != "failed" || st.Sources.Examined != 0 || st.Sources.Due != 1 {
		t.Fatalf("a run that examined no source reported %q: %+v", st.Outcome, st.Sources)
	}
}

// Final review, Important 1: sources the run's time never reached are not "not due". A run whose
// clock ran out before any due source was tried examined nothing, and must say so.
func TestRunThatReachedNoSourceFails(t *testing.T) {
	p := setup(t)
	get := func(context.Context, fetch.Request) (*fetch.Response, error) {
		t.Fatal("the run's time had run out: nothing may be fetched")
		return nil, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	st, _ := RunWith(ctx, p, envWith(t, true, get, time.Second, time.Now), "test")
	if st.Outcome != "failed" || st.Sources == nil || st.Sources.NotAttempted != 1 {
		t.Fatalf("outcome %q, sources %+v", st.Outcome, st.Sources)
	}
}

// Minor 3: Notes never name software (status.json feeds the phone push).
func TestInvalidTranslationsNoteNamesNoSoftware(t *testing.T) {
	p := setup(t)
	os.MkdirAll(p.Config, 0o700)
	os.WriteFile(filepath.Join(p.Config, "translations.json"), []byte(`[{"key":"SecretProductName|x","status":"maybe"}]`), 0o600)
	rd := []inventory.Reader{fakeReader{inventory.Result{Reader: "programs", Present: true, Count: 1, Items: []inventory.Item{prog("A")}}}}
	Run(context.Background(), p, rd, fixedClock(time.Second, time.Second), "test")
	b, _ := os.ReadFile(filepath.Join(p.State, "status.json"))
	if strings.Contains(string(b), "SecretProductName") {
		t.Fatal("a translations error note named software")
	}
}

// Minor 5: an unavailable awake clock is said, not silently "slept 0 s".
func TestAwakeClockFailureIsNoted(t *testing.T) {
	p := setup(t)
	c := fixedClock(time.Second, time.Second)
	c.Awake = func() (time.Duration, error) { return 0, errors.New("unavailable") }
	rd := []inventory.Reader{fakeReader{inventory.Result{Reader: "programs", Present: true, Count: 1, Items: []inventory.Item{prog("A")}}}}
	st, _ := Run(context.Background(), p, rd, c, "test")
	if !strings.Contains(strings.Join(st.Notes, "|"), "sleep not measured") {
		t.Fatalf("notes = %v", st.Notes)
	}
}

// Minor 6: a corrupt floors.json fails the run instead of quietly re-baselining every floor.
func TestCorruptFloorsFailsTheRun(t *testing.T) {
	p := setup(t)
	os.MkdirAll(p.State, 0o700)
	os.WriteFile(filepath.Join(p.State, "floors.json"), []byte(`{"programs": {"min": `), 0o600)
	rd := []inventory.Reader{fakeReader{inventory.Result{Reader: "programs", Present: true, Count: 2, Items: []inventory.Item{prog("A"), prog("B")}}}}
	st, _ := Run(context.Background(), p, rd, fixedClock(time.Second, time.Second), "test")
	if st.Outcome != "failed" {
		t.Fatalf("outcome %q with a corrupt floors.json", st.Outcome)
	}
}

func twoPrograms() []inventory.Reader {
	return []inventory.Reader{fakeReader{inventory.Result{Reader: "programs", Present: true, Count: 2, Items: []inventory.Item{prog("A"), prog("B")}}}}
}

// corruptStateFailsOnce writes body to the named state file and runs twice: the first run fails
// naming exactly code, with note, and still writes status.json; the second re-baselines to ok.
func corruptStateFailsOnce(t *testing.T, name, body, code, note string) {
	t.Helper()
	p := setup(t)
	os.MkdirAll(p.State, 0o700)
	os.WriteFile(filepath.Join(p.State, name), []byte(body), 0o600)
	st, err := Run(context.Background(), p, twoPrograms(), fixedClock(time.Second, time.Second), "test")
	if err != nil || st.Outcome != "failed" || !slices.Equal(st.FailedBecause, []string{code}) || !slices.Contains(st.Notes, note) {
		t.Fatalf("%s holding %q: outcome %q, failed_because %v, notes %v, err %v", name, body, st.Outcome, st.FailedBecause, st.Notes, err)
	}
	var onDisk Status
	if found, _ := state.ReadJSON(filepath.Join(p.State, "status.json"), &onDisk); !found || !slices.Equal(onDisk.FailedBecause, []string{code}) {
		t.Fatalf("%s: status.json not written with its cause: %+v", name, onDisk)
	}
	st, err = Run(context.Background(), p, twoPrograms(), fixedClock(time.Second, time.Second), "test")
	if err != nil || st.Outcome != "ok" || st.FailedBecause != nil {
		t.Fatalf("%s: the next run must re-baseline: outcome %q, failed_because %v, err %v", name, st.Outcome, st.FailedBecause, err)
	}
}

// Minor m1-6b: previous-counts.json and first-seen.json read errors were ignored.
func TestCorruptPreviousCountsFailsTheRun(t *testing.T) {
	corruptStateFailsOnce(t, "previous-counts.json", `{"programs": `, "previous_counts_unreadable",
		"previous-counts.json unreadable; the half-drop check was skipped")
}

func TestCorruptFirstSeenFailsTheRun(t *testing.T) {
	corruptStateFailsOnce(t, "first-seen.json", `{"A|P": `, "first_seen_unreadable",
		"first-seen.json unreadable; unmapped ages reset")
}

// `null` decodes to a nil map: the first-seen write for an unmapped program then panicked (exit 2).
func TestFirstSeenNullDoesNotCrash(t *testing.T) {
	corruptStateFailsOnce(t, "first-seen.json", "null", "first_seen_unreadable",
		"first-seen.json unreadable; unmapped ages reset")
}

func TestPreviousCountsNullFailsTheRun(t *testing.T) {
	corruptStateFailsOnce(t, "previous-counts.json", "null", "previous_counts_unreadable",
		"previous-counts.json unreadable; the half-drop check was skipped")
}

// Minor m1-8 (Go side): a run failed only through a Note named no cause /doctor could show.
func TestNoteOnlyFailureRecordsItsCause(t *testing.T) {
	p := setup(t)
	os.MkdirAll(p.State, 0o700)
	os.WriteFile(filepath.Join(p.State, "floors.json"), []byte(`{"programs": {"min": `), 0o600)
	st, _ := Run(context.Background(), p, twoPrograms(), fixedClock(time.Second, time.Second), "test")
	if st.Outcome != "failed" || !slices.Equal(st.FailedBecause, []string{"floors_unreadable"}) || !slices.Contains(st.Notes, "floors.json unreadable; floors reset") {
		t.Fatalf("corrupt floors: outcome %q, failed_because %v, notes %v", st.Outcome, st.FailedBecause, st.Notes)
	}
	p = setup(t)
	os.MkdirAll(p.Config, 0o700)
	os.WriteFile(filepath.Join(p.Config, "translations.json"), []byte(`[{"key":"A|P","status":"maybe"}]`), 0o600)
	st, _ = Run(context.Background(), p, twoPrograms(), fixedClock(time.Second, time.Second), "test")
	if st.Outcome != "failed" || !slices.Equal(st.FailedBecause, []string{"translations_invalid"}) {
		t.Fatalf("invalid translations: outcome %q, failed_because %v", st.Outcome, st.FailedBecause)
	}
}

// Every way a run fails names one fixed code, once; a run that did not fail names none.
func TestFailedBecauseCodes(t *testing.T) {
	failing := fakeReader{inventory.Result{Reader: "chrome", Present: true, Count: 1, Err: "profile 2 unreadable"}}
	failing2 := fakeReader{inventory.Result{Reader: "edge", Present: true, Count: 1, Err: "profile 1 unreadable"}}
	absent := fakeReader{inventory.Result{Reader: "vscode", Present: false}}
	code := regexp.MustCompile(`^[a-z_]{1,40}$`)
	for _, c := range []struct {
		name    string
		readers []inventory.Reader
		want    []string
	}{
		{"healthy", twoPrograms(), nil},
		{"reader error", append(twoPrograms(), failing), []string{"reader_failed"}},
		{"two failed readers name it once", append(twoPrograms(), failing, failing2), []string{"reader_failed"}},
		{"nothing examined", []inventory.Reader{absent}, []string{"no_item_examined"}},
		{"failed reader and nothing examined", []inventory.Reader{failing, absent}, []string{"reader_failed", "no_item_examined"}},
	} {
		p := setup(t)
		st, _ := Run(context.Background(), p, c.readers, fixedClock(time.Second, time.Second), "test")
		if !slices.Equal(st.FailedBecause, c.want) || (c.want != nil) != (st.Outcome == "failed") {
			t.Fatalf("%s: outcome %q, failed_because %v, want %v", c.name, st.Outcome, st.FailedBecause, c.want)
		}
		for _, k := range st.FailedBecause {
			if !code.MatchString(k) {
				t.Fatalf("%s: cause %q is not a fixed snake_case code", c.name, k)
			}
		}
	}
	p := setup(t)
	get := func(context.Context, fetch.Request) (*fetch.Response, error) { return nil, errors.New("connection reset") }
	d := envWith(t, true, get, time.Second, time.Now)
	d.SourceDeps.Resolve = func(context.Context, string) ([]net.IP, error) { return nil, errors.New("no") }
	st, _ := RunWith(context.Background(), p, d, "test")
	if st.Outcome != "failed" || !slices.Equal(st.FailedBecause, []string{"no_source_examined"}) {
		t.Fatalf("no source examined: outcome %q, failed_because %v", st.Outcome, st.FailedBecause)
	}
}

// An interrupted run names no cause (it is not a failed run) and leaves an unusable state file in
// place, so the next run still fails once and names it.
func TestInterruptedRunKeepsTheCauseForTheNextRun(t *testing.T) {
	p := setup(t)
	os.MkdirAll(p.State, 0o700)
	for _, name := range []string{"floors.json", "first-seen.json"} {
		os.WriteFile(filepath.Join(p.State, name), []byte("null"), 0o600)
	}
	st, _ := Run(context.Background(), p, twoPrograms(), fixedClock(10*time.Minute, time.Second), "test")
	if st.Outcome != "interrupted_by_sleep" || st.FailedBecause != nil {
		t.Fatalf("interrupted run: outcome %q, failed_because %v", st.Outcome, st.FailedBecause)
	}
	for _, name := range []string{"floors.json", "first-seen.json"} {
		if b, _ := os.ReadFile(filepath.Join(p.State, name)); string(b) != "null" {
			t.Fatalf("an interrupted run rewrote the unusable %s: %q", name, b)
		}
	}
	st, _ = Run(context.Background(), p, twoPrograms(), fixedClock(time.Second, time.Second), "test")
	if st.Outcome != "failed" || !slices.Equal(st.FailedBecause, []string{"floors_unreadable", "first_seen_unreadable"}) {
		t.Fatalf("next run: outcome %q, failed_because %v", st.Outcome, st.FailedBecause)
	}
}

// A run in which no reader set a floor writes `{}`, never `null`: now that `null` fails the run,
// writing it would be a false alarm on the next run.
func TestEmptyFloorsAreWrittenAsAnObject(t *testing.T) {
	p := setup(t)
	rd := []inventory.Reader{fakeReader{inventory.Result{Reader: "chrome", Present: true, Count: 1, Err: "profile 2 unreadable"}}}
	Run(context.Background(), p, rd, fixedClock(time.Second, time.Second), "test")
	b, _ := os.ReadFile(filepath.Join(p.State, "floors.json"))
	if strings.TrimSpace(string(b)) != "{}" {
		t.Fatalf("floors.json = %q, want {}", b)
	}
	st, _ := Run(context.Background(), p, twoPrograms(), fixedClock(time.Second, time.Second), "test")
	if st.Outcome != "ok" {
		t.Fatalf("next run: outcome %q, failed_because %v", st.Outcome, st.FailedBecause)
	}
}

// Minor m1-3b (runner part): a Note carried err.Error(), which for an unreadable file is the full
// path (user name, folders). floors.json is made a folder so the read fails with a path error.
func TestNotesNameNoFolder(t *testing.T) {
	p := setup(t)
	if err := os.MkdirAll(filepath.Join(p.State, "floors.json", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	st, _ := Run(context.Background(), p, twoPrograms(), fixedClock(time.Second, time.Second), "test")
	// Precondition: the read really failed, so the check below examined a real floors Note.
	floorsNote := false
	for _, n := range st.Notes {
		floorsNote = floorsNote || strings.HasPrefix(n, "floors.json unreadable")
		if strings.Contains(n, p.State) {
			t.Fatalf("a Note names the state folder: %q", n)
		}
	}
	if !floorsNote || !slices.Contains(st.FailedBecause, "floors_unreadable") {
		t.Fatalf("no floors Note: notes %v, failed_because %v", st.Notes, st.FailedBecause)
	}
	for _, v := range st.Readers {
		if strings.Contains(v.Detail, p.State) {
			t.Fatalf("reader %s detail names the state folder: %q", v.Reader, v.Detail)
		}
	}
}

// Portability P01: the project roots come from settings.json (or its auto-detect), never from a
// folder name written into the program.
func TestDefaultReadersUseTheResolvedRoots(t *testing.T) {
	p := setup(t)
	roots := []string{`D:\a`, `E:\b`}
	lockfiles, mcp := false, false
	for _, r := range DefaultReaders(p, roots) {
		switch v := r.(type) {
		case inventory.Lockfiles:
			lockfiles = slices.Equal(v.Roots, roots)
		case inventory.MCPServers:
			mcp = slices.Equal(v.ProjectRoots, roots)
		}
	}
	if !lockfiles || !mcp {
		t.Fatalf("lockfiles roots used: %v, MCP project roots used: %v", lockfiles, mcp)
	}
}

// Code kept nowhere the defaults look: the code-dependencies watch area says not_configured
// (shown, not a silent PASS), project_roots is 0 and present, and the run is not failed for it.
func TestNoProjectRootsIsNotConfiguredNotFailed(t *testing.T) {
	p := setup(t)
	st, _ := Run(context.Background(), p, twoPrograms(), fixedClock(time.Second, time.Second), "test")
	if st.Outcome != "ok" || st.ProjectRoots != 0 || st.WatchAreas["code_dependencies"] != "not_configured" ||
		!slices.Contains(st.Notes, "no project folder found or configured: code dependencies not checked (project_roots in settings.json)") {
		t.Fatalf("outcome %q, project_roots %d, watch areas %v, notes %v", st.Outcome, st.ProjectRoots, st.WatchAreas, st.Notes)
	}
	var onDisk map[string]any
	state.ReadJSON(filepath.Join(p.State, "status.json"), &onDisk)
	if v, ok := onDisk["project_roots"]; !ok || v != float64(0) {
		t.Fatalf("status.json project_roots = %v (present %v), want 0 written out", v, ok)
	}
}

func TestProjectRootsAreCountedAndMissingOnesNoted(t *testing.T) {
	p := setup(t)
	env := Env{Readers: twoPrograms(), Clock: fixedClock(time.Second, time.Second),
		Settings: settings.Resolved{ProjectRoots: []string{`D:\a`, `D:\b`}, MissingRoots: 1}}
	st, _ := RunWith(context.Background(), p, env, "test")
	if st.Outcome != "ok" || st.ProjectRoots != 2 || st.WatchAreas["code_dependencies"] != "inventory_only" ||
		!slices.Contains(st.Notes, "a configured project root does not exist") || len(st.Notes) != 1 {
		t.Fatalf("outcome %q, project_roots %d, watch areas %v, notes %v", st.Outcome, st.ProjectRoots, st.WatchAreas, st.Notes)
	}
}

// status.json is the program's own output: unreadable resets the streak with a note, never fails
// the run. A missing one (the first run) is no note at all.
func TestUnreadablePreviousStatusResetsTheStreak(t *testing.T) {
	p := setup(t)
	get := func(context.Context, fetch.Request) (*fetch.Response, error) { return nil, errors.New("unused") }
	st, _ := RunWith(context.Background(), p, envWith(t, false, get, time.Second, time.Now), "test")
	if st.OfflineStreak != 1 || slices.Contains(st.Notes, "previous status.json unreadable; offline streak reset") {
		t.Fatalf("first run: streak %d, notes %v", st.OfflineStreak, st.Notes)
	}
	os.WriteFile(filepath.Join(p.State, "status.json"), []byte(`{"offline_streak": `), 0o600)
	st, _ = RunWith(context.Background(), p, envWith(t, false, get, time.Second, time.Now), "test")
	if st.Outcome != "offline" || st.OfflineStreak != 1 || st.FailedBecause != nil ||
		!slices.Contains(st.Notes, "previous status.json unreadable; offline streak reset") {
		t.Fatalf("corrupt previous status: outcome %q, streak %d, failed_because %v, notes %v", st.Outcome, st.OfflineStreak, st.FailedBecause, st.Notes)
	}
}

// Minor 10: a failed reader's partial count is not stored as "previous".
func TestFailedReaderCountNotStoredAsPrevious(t *testing.T) {
	p := setup(t)
	rd := []inventory.Reader{fakeReader{inventory.Result{Reader: "chrome", Present: true, Count: 3, Err: "profile 2 unreadable"}}}
	Run(context.Background(), p, rd, fixedClock(time.Second, time.Second), "test")
	var prev map[string]int
	state.ReadJSON(filepath.Join(p.State, "previous-counts.json"), &prev)
	if _, ok := prev["chrome"]; ok {
		t.Fatalf("previous-counts kept a failed reader's partial count: %v", prev)
	}
}

func TestReadStructFailsOnceOnNullOrGarbage(t *testing.T) {
	type pushState struct{ Pending int }
	for name, body := range map[string]string{"null": "null", "garbage": "{", "missing": ""} {
		p := filepath.Join(t.TempDir(), "push.json")
		if body != "" {
			os.WriteFile(p, []byte(body), 0o600)
		}
		st := Status{}
		run := &failures{st: &st}
		_, sound := readStruct[pushState](run, p, "push_state_unreadable", "push.json unreadable; pending push reset")
		if (name == "missing") != sound || (name != "missing") != slices.Contains(st.FailedBecause, "push_state_unreadable") {
			t.Errorf("%s: sound %v failed %v", name, sound, st.FailedBecause)
		}
	}
}
