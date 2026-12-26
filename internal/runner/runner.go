// Package runner performs one scan, end to end, and writes status.json. Milestone 1: inventory
// only. Milestones 2-4 add sources, matching and delivery between inventory and status.
package runner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"time"

	"github.com/patchseer/patchseer/internal/delivery"
	"github.com/patchseer/patchseer/internal/fetch"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/netgate"
	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/popup"
	"github.com/patchseer/patchseer/internal/records"
	"github.com/patchseer/patchseer/internal/report"
	"github.com/patchseer/patchseer/internal/settings"
	"github.com/patchseer/patchseer/internal/sources"
	"github.com/patchseer/patchseer/internal/state"
	"github.com/patchseer/patchseer/internal/sysinfo"
	"github.com/patchseer/patchseer/internal/textsafe"
	"github.com/patchseer/patchseer/internal/translate"
)

const (
	sleepThreshold = 2 * time.Minute // spec §3.2a
	networkWait    = 3 * time.Minute // spec §3.2a
	networkEvery   = 15 * time.Second
)

type Clock struct {
	Now   func() time.Time
	Awake func() (time.Duration, error)
}

// DefaultReaders are the real readers. roots are the project folders resolved from settings.json
// (or its auto-detect): lockfiles and project .mcp.json files are looked for there only.
func DefaultReaders(p paths.Paths, roots []string) []inventory.Reader {
	local := os.Getenv("LOCALAPPDATA")
	home, _ := os.UserHomeDir()
	launchers := inventory.ReadLauncherConfig(inventory.RealMachine())            // npm, bun, pnpm, pip: Question 20
	goPrivate := inventory.GoPrivate(os.Getenv, inventory.RealMachine().ReadFile) // never a go env file on a share
	// A requirements file may be installed into a registered Python, whose own pip.ini then decides.
	ownPip := inventory.OwnPipPrivate(inventory.PythonRegistryPaths(), nil, os.ReadFile)
	rd := []inventory.Reader{
		inventory.RegistryPrograms{},
		inventory.WindowsBuild{},
		inventory.StoreApps{Run: inventory.RunCommand, SystemRoot: os.Getenv("SystemRoot")},
		inventory.Winget{Run: inventory.RunCommand, LocalAppData: local, TempDir: os.TempDir(), // not p.State: see Winget.TempDir
			SystemRoot: os.Getenv("SystemRoot")}, // asks whether App Installer is installed when winget.exe is missing (Question 44)
		inventory.Lockfiles{Roots: roots, GoPrivate: goPrivate,
			PipPrivateIndex: launchers.Pip || ownPip, UvPrivateIndex: launchers.Uv, Npm: launchers.Npm},
		inventory.ClaudeCodeCLI{AppData: os.Getenv("APPDATA"), Home: home, LocalAppData: local}, // LocalAppData: the desktop app's own builds (Question 49)
		inventory.ClaudePlugins{Home: home},
		inventory.MCPServers{Home: home, ProjectRoots: roots, Launchers: launchers,
			NpmCache: inventory.NpmCacheDir(os.Getenv, local)}, // an unversioned npx server's cached version (deviation 8)
		inventory.VSCode{Home: home},
		// Python environments (Question 35): every path from the environment, pip's and uv's own
		// index configuration deciding what is public.
		inventory.PythonEnvs{Home: home, AppData: os.Getenv("APPDATA"), LocalAppData: local, Roots: roots,
			UvToolDir: os.Getenv("UV_TOOL_DIR"), UvPythonDir: os.Getenv("UV_PYTHON_INSTALL_DIR"), PipxHome: os.Getenv("PIPX_HOME"),
			PipPrivate: launchers.Pip, UvPrivate: launchers.Uv, Registry: inventory.PythonRegistryPaths},
		// Docker Desktop's bundled engine: per user or machine-wide (the one root outside the user's folders)
		inventory.DockerEngine{LocalAppData: local, ProgramFiles: os.Getenv("ProgramFiles")},
		// The scanner's own Go and modules (self-check plan, to-do 2026-12-11)
		inventory.SelfBuild{GoVersion: runtime.Version, BuildInfo: debug.ReadBuildInfo, GoPrivate: goPrivate},
		// The Go installed on this PC: GOROOT, then the machine-wide and per-user default folders
		inventory.GoInstall{GOROOT: os.Getenv("GOROOT"), ProgramFiles: os.Getenv("ProgramFiles"), LocalAppData: local,
			ReadFile: os.ReadFile},
	}
	return append(rd, inventory.BrowserReaders(local)...)
}

// Env is everything a run reads from outside. Sources nil = no source step (milestone 1 tests).
type Env struct {
	Readers    []inventory.Reader
	Clock      Clock
	Sources    []sources.Source
	SourceDeps sources.Deps
	NetworkUp  func(context.Context) bool // nil = assume the network is up
	Settings   settings.Resolved          // the user's choices; zero = no project roots
	Match      *MatchDeps                 // nil = no match step (milestone 1-3a tests)
	// Progress is told each stage as the run reaches it, only with a line of ProgressLines (nil:
	// silent). Milestone 3e, Question 58: a run of several minutes said nothing until it ended.
	Progress func(line string)
	// LaunchedBy is who started the run, for status.json (milestone 5, Question 78): "" = by hand.
	LaunchedBy string
	// Window is whether a scheduled run had a console window: "visible", "none" or "unknown"
	// (installer milestone). "" = not recorded (a run by hand).
	Window string
	// Popup shows one Windows pop-up; PopupCheck says why one could not be shown now ("" = it could),
	// showing nothing. Popup nil = no pop-ups in this run (most tests).
	Popup      func(context.Context, popup.Toast) (popup.Result, error)
	PopupCheck func() popup.Result
	// Release asks GitHub for PatchSeer's own newest release; nil = not in this run (most tests).
	Release records.GetFunc
}

// Who started a run (status.json's launched_by): the scheduled task (`run --scheduled`) or a person.
const LaunchedBySchedule, LaunchedByHand = "schedule", "hand"

// ProgressLines are the only lines Env.Progress is ever given, in run order: fixed words, so no
// software name can reach the console through them.
var ProgressLines = []string{"reading what is installed", "waiting for the network", "fetching sources", "matching", "writing results"}

// The stages, as indexes into ProgressLines.
const (
	stageInventory = iota
	stageNetwork
	stageFetch
	stageMatch
	stageWrite
)

// DefaultEnv wires the real readers, clock, source list, HTTP client and network gate, with the
// resolved settings. Settings naming what the source list lacks are an ErrSettings error.
func DefaultEnv(p paths.Paths, set settings.Resolved) (Env, error) {
	list, err := sources.Load()
	if err != nil {
		return Env{}, err
	}
	if err := checkSettings(list, set); err != nil {
		return Env{}, err
	}
	client := fetch.New()
	store := sources.Store{Dir: filepath.Join(p.State, "sources")}
	probe := networkProbe(client.Get)
	return Env{
		Readers:    DefaultReaders(p, set.ProjectRoots),
		Settings:   set,
		Clock:      Clock{Now: time.Now, Awake: sysinfo.AwakeClock},
		Sources:    list,
		SourceDeps: sources.Deps{Get: client.Get, Resolve: sources.Resolve1111, Now: time.Now, Cached: store.CachedBody},
		NetworkUp: func(ctx context.Context) bool {
			up, _ := netgate.Wait(ctx, probe, networkWait, networkEvery, time.Sleep)
			return up
		},
		Match: &MatchDeps{Post: client.Post, Get: client.Get, Pace: pacer, Getenv: os.Getenv, Loc: time.Local},
		Popup: popup.Show, PopupCheck: popup.Ready,
		Release: client.Get,
	}, nil
}

// pacer waits every between two requests, giving up when the run's context ends.
func pacer(every time.Duration) func(context.Context) error {
	return func(ctx context.Context) error {
		t := time.NewTimer(every)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			return nil
		}
	}
}

// safeRead turns a reader's panic into a named failure of that reader, so one bad input (a
// lockfile shape nobody foresaw) costs one reader instead of the whole run.
func safeRead(ctx context.Context, r inventory.Reader) (res inventory.Result) {
	defer func() {
		if p := recover(); p != nil {
			msg, _ := textsafe.Clean(fmt.Sprint(p))
			res = inventory.Result{Reader: r.Name(), Present: true, Err: "reader panicked: " + msg}
		}
	}()
	return r.Read(ctx)
}

// Run is milestone 1's entry point: inventory only, no sources.
func Run(ctx context.Context, p paths.Paths, readers []inventory.Reader, clock Clock, version string) (Status, error) {
	return RunWith(ctx, p, Env{Readers: readers, Clock: clock}, version)
}

// RunWith is one scan with env. Settings naming what env.Sources lacks are refused (an
// ErrSettings error) before anything is read or written.
func RunWith(ctx context.Context, p paths.Paths, env Env, version string) (Status, error) {
	if env.Sources != nil {
		if err := checkSettings(env.Sources, env.Settings); err != nil {
			return Status{}, err
		}
	}
	readers, clock := env.Readers, env.Clock
	goPeak := startGoPeak(goPeakEvery)
	defer goPeak() // stops the sampler on every return
	start := clock.Now()
	awake0, awakeErr := clock.Awake()
	launchedBy := env.LaunchedBy
	if launchedBy == "" {
		launchedBy = LaunchedByHand
	}
	st := Status{Schema: StatusSchema, Version: version, LaunchedBy: launchedBy, StartedAt: start.UTC().Format(time.RFC3339),
		Practice: p.Practice, WatchAreas: map[string]string{"inventory": "inventory_only"}}
	if env.Window != "" {
		st.Window, st.WindowWanted = env.Window, settings.WindowVisible
		if env.Settings.WindowHidden {
			st.WindowWanted = settings.WindowHidden
		}
	}
	if awakeErr != nil {
		st.Notes = append(st.Notes, "sleep not measured: awake clock unavailable")
	}
	// Code dependencies are read only under the project roots (count only: paths never leave).
	st.ProjectRoots = len(env.Settings.ProjectRoots)
	st.WatchAreas["code_dependencies"] = "inventory_only"
	if st.ProjectRoots == 0 {
		st.WatchAreas["code_dependencies"] = "not_configured"
		st.Notes = append(st.Notes, "no project folder found or configured: code dependencies not checked (project_roots in settings.json)")
	}
	if env.Settings.MissingRoots > 0 {
		st.Notes = append(st.Notes, "a configured project root does not exist")
	}
	// The offline streak continues from the previous status.json, the program's own output: an
	// unreadable one resets the streak with a note and never fails the run.
	var prev struct {
		OfflineStreak int `json:"offline_streak"`
	}
	if _, err := state.ReadJSON(filepath.Join(p.State, "status.json"), &prev); err != nil {
		st.Notes = append(st.Notes, "previous status.json unreadable; offline streak reset")
		prev.OfflineStreak = 0
	}

	run := &failures{st: &st}
	floors, _ := readState[inventory.Floors](run, filepath.Join(p.State, "floors.json"),
		"floors_unreadable", "floors.json unreadable; floors reset")
	previous, _ := readState[map[string]int](run, filepath.Join(p.State, "previous-counts.json"),
		"previous_counts_unreadable", "previous-counts.json unreadable; the half-drop check was skipped")
	firstSeen, firstSeenSound := readState[map[string]string](run, filepath.Join(p.State, "first-seen.json"),
		"first_seen_unreadable", "first-seen.json unreadable; unmapped ages reset")

	progress := func(stage int) {
		if env.Progress != nil {
			env.Progress(ProgressLines[stage])
		}
	}
	var all []inventory.Item
	counts := map[string]int{}
	byReader := map[string][]inventory.Item{} // a gate's readers (milestone 3c): every item each reader returned
	failedReaders := map[string]bool{}        // a gate depending on one is undecided
	newFloors := floors
	progress(stageInventory)
	for _, r := range readers {
		res := safeRead(ctx, r)
		v, nf := inventory.Evaluate(res, newFloors, previous, start)
		newFloors = nf
		st.Readers = append(st.Readers, v)
		byReader[res.Reader] = append(byReader[res.Reader], res.Items...)
		if v.Status == "failed" || v.Status == "below_floor" {
			run.fail("reader_failed", "") // the reader's own verdict carries the detail
			failedReaders[res.Reader] = true
		}
		if v.Status == "ok" || v.Status == "dropped_by_half" || v.Status == "empty" {
			counts[res.Reader] = res.Count
		}
		all = append(all, res.Items...)
	}
	all = inventory.KeepPrivate(all) // it needs every reader's items
	st.InventoryItems = len(all)

	entries, err := translate.LoadMerged(filepath.Join(p.Config, "translations.json"))
	if err != nil {
		run.fail("translations_invalid", "translations.json invalid: run patchseer translations draft and check the file")
	}
	today := start.UTC().Format("2006-01-02")
	for _, d := range translate.Draft(all, entries, today, nil) { // the run stamps first-seen dates only: no vocabulary
		if _, ok := firstSeen[d.Key]; !ok {
			firstSeen[d.Key] = today
		}
	}
	st.Translations = translate.CoverageOf(all, entries, firstSeen, start)

	// Sources (spec §5), after the network gate (§3.2a).
	store := sources.Store{Dir: filepath.Join(p.State, "sources")}
	var outs []sources.Outcome
	var toFetch []sources.Source // the write stage's digest counts what this PC fetched
	var prevHealth map[string]sources.Health
	var matched *matchState           // the match step (milestone 3b): only when the network is up
	var release *records.ReleaseState // what the check for a newer PatchSeer leaves to keep
	if env.Sources != nil {
		st.WatchAreas["sources"] = "fetched_not_matched"
		st.Network = "up"
		if env.NetworkUp != nil {
			progress(stageNetwork)
			if !env.NetworkUp(ctx) {
				st.Network = "offline"
			}
		}
		// Before the sources, which share GitHub's hourly limit for one internet address.
		release = checkRelease(ctx, p, env, version, st.Network == "up", &st, start)
		if st.Network == "up" {
			progress(stageFetch)
			prevHealth, _ = readState[map[string]sources.Health](run, filepath.Join(store.Dir, "health.json"),
				"source_health_unreadable", "sources/health.json unreadable; source health reset")
			// Every source is fetched on every PC, whatever is installed (Question 17): only a
			// phone bulletin the user did not name in settings.json is left out. Collect gets the
			// fetched list, so sources.listed counts what this PC fetches.
			var skipped []string // not ":=", which would shadow toFetch
			toFetch, skipped = sources.FetchList(env.Sources, settingsOn(env.Settings), env.Settings.AlwaysFetch)
			var sum sources.Summary
			outs, sum = sources.Collect(ctx, toFetch, prevHealth, env.SourceDeps)
			sum.NotNeeded = len(skipped) // a count only: a source ID can name a product
			st.Sources = &sum
			if sum.NotAttempted > 0 {
				st.Notes = append(st.Notes, fmt.Sprintf("%d due source(s) not attempted: the run's time ran out", sum.NotAttempted))
			}
			if env.Match != nil {
				progress(stageMatch)
				matched = runMatch(ctx, p, env, &st, run, outs, prevHealth, all, byReader, failedReaders, entries, start)
			}
		}
	}

	end := clock.Now()
	awake1, _ := clock.Awake()
	if awakeErr == nil {
		st.SleptSeconds = sysinfo.Slept(start, end, awake0, awake1).Seconds()
	}
	if st.InventoryItems == 0 {
		run.fail("no_item_examined", "")
	}
	// Hard rule 7: sources were examined, but the matchers compared nothing.
	if matched != nil && st.Sources != nil && st.Sources.Examined > 0 && matched.examined == 0 {
		run.fail("no_advisory_examined", "no advisory was examined: matching compared nothing")
	}
	switch {
	case st.SleptSeconds > sleepThreshold.Seconds():
		st.Outcome = "interrupted_by_sleep" // failures not counted; floors and source health not updated
	case run.failed:
		st.Outcome = "failed"
	case st.Network == "offline":
		st.Outcome = "offline" // no source attempted, none counted as failed (spec §3.2a)
	case st.Sources != nil && st.Sources.Due+st.Sources.NotAttempted > 0 && st.Sources.Examined == 0:
		// NotAttempted: due, but the run's time ran out first. Not "not due": a run that reached no
		// due source examined nothing (final review, 2026-10-16).
		st.Outcome = "failed"
		run.fail("no_source_examined", "no source was examined")
	default:
		st.Outcome = "ok"
	}
	if st.Outcome != "failed" {
		st.FailedBecause = nil // causes are named for a failed run only; an interrupted run is redone
	}
	progress(stageWrite)
	if env.Match != nil { // the push goes before the commit, which records its result
		deliverPush(ctx, p, env, matched, st.Outcome == "interrupted_by_sleep", &st, start)
	}
	switch st.Outcome { // ok and failed reset the streak (the zero value)
	case "offline":
		st.OfflineStreak = prev.OfflineStreak + 1
	case "interrupted_by_sleep":
		st.OfflineStreak = prev.OfflineStreak // redone next run: neither counted nor reset
	}
	if st.Outcome != "interrupted_by_sleep" {
		if release != nil {
			if err := state.WriteJSON(filepath.Join(p.State, "release.json"), release); err != nil {
				st.Notes = append(st.Notes, noteReleaseUnwritten)
			}
		}
		if err := state.WriteJSON(filepath.Join(p.State, "floors.json"), newFloors); err != nil {
			return st, err
		}
		if err := state.WriteJSON(filepath.Join(p.State, "previous-counts.json"), counts); err != nil {
			return st, err
		}
		if outs != nil {
			if err := store.Commit(prevHealth, outs); err != nil {
				return st, err
			}
		}
		if matched != nil { // never offline (the step did not run), never after sleep
			// The digest before the commit, which records what it cleared (milestone 4).
			writeDigest(p, env, matched, &st, run, digestRun{fetched: toFetch, prev: prevHealth, outs: outs}, start)
			if err := matched.commit(); err != nil {
				return st, err
			}
		}
	}
	// Every run carries the digest block (milestone 5, Question 79): one the write stage did not set
	// (offline, interrupted) is read from the state files, so the newest status always says last_date.
	if env.Match != nil && st.Digest == nil {
		if d, ok := digestFromState(p.State); ok {
			st.Digest = d
		} else {
			st.Notes = append(st.Notes, "digest.json or pending.json unreadable: no digest block this run")
		}
	}
	// An interrupted run leaves an unusable first-seen.json in place, like every other state file it
	// does not rewrite, so the next run still fails once and names it.
	if st.Outcome != "interrupted_by_sleep" || firstSeenSound {
		if err := state.WriteJSON(filepath.Join(p.State, "first-seen.json"), firstSeen); err != nil {
			return st, err
		}
	}
	if env.Match != nil { // URGENT.md is rewritten by every run, offline ones included (spec §7.4)
		if err := writeUrgent(p, matched, st.Outcome != "interrupted_by_sleep", start, env.Match.Loc, &st); errors.Is(err, delivery.ErrNotOurs) {
			st.Outcome = "failed" // the run's own record is still written, and says why
			run.fail("urgent_not_written", "URGENT.md not written: "+err.Error())
		} else if err != nil {
			return st, err
		}
	}
	if err := state.WriteJSON(filepath.Join(p.State, "inventory.json"), all); err != nil {
		return st, err
	}
	// A first reading of the working-set peak, for the page's view of this run only.
	if mb, err := peakMemoryMB(); err == nil {
		st.PeakMemoryMB = mb
	}
	st.FinishedAt = clock.Now().UTC().Format(time.RFC3339)
	// The local page, before the peak is recorded: its memory is this run's (review, 2026-12-09).
	// It is given this run's record, which is not in runs.json yet. It never fails the run:
	// status.json is the record, and the page is a view of it.
	loc := time.Local
	if env.Match != nil && env.Match.Loc != nil {
		loc = env.Match.Loc
	}
	pageErr := writeReport(p, st, loc, recordOf(st, outs))
	// The pop-ups after the page, which a click opens. One that was not shown is said on the page, so
	// the page is then written again.
	if deliverPopups(ctx, p, env, &st, start, loc, func() int { return report.FixSoonPrograms(reportInput(p, st, loc, recordOf(st, outs))) }) {
		pageErr = writeReport(p, st, loc, recordOf(st, outs))
	}
	// The recorded peak, read after the page. The working-set peak is the process's lifetime peak,
	// so this reading includes the page; Go's own sampler stops here.
	st.GoPeakMB = goPeak()
	if mb, err := peakMemoryMB(); err == nil {
		st.PeakMemoryMB = mb
	}
	// The run history (milestone 5, Question 80) before the status, so its note reaches status.json;
	// it never fails the run.
	note, err := appendRun(p.State, recordOf(st, outs))
	if note != "" {
		st.Notes = append(st.Notes, note)
	}
	if err != nil {
		st.Notes = append(st.Notes, "runs.json not written: this run is missing from the run history")
	}
	if pageErr != nil {
		note := "report.html not written"
		if errors.Is(pageErr, delivery.ErrNotOurs) {
			note += ": " + pageErr.Error()
		}
		st.Notes = append(st.Notes, note)
	}
	return st, state.WriteJSON(filepath.Join(p.State, "status.json"), st)
}
