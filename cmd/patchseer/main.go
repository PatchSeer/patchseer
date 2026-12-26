// Command patchseer is a security-news scanner for a Windows PC. See docs/specs/2026-10-14-design.md.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"time"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/fetch"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/legacy"
	"github.com/patchseer/patchseer/internal/lock"
	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/popup"
	"github.com/patchseer/patchseer/internal/records"
	"github.com/patchseer/patchseer/internal/runner"
	"github.com/patchseer/patchseer/internal/settings"
	"github.com/patchseer/patchseer/internal/sources"
	"github.com/patchseer/patchseer/internal/state"
	"github.com/patchseer/patchseer/internal/sysinfo"
	"github.com/patchseer/patchseer/internal/textsafe"
	"github.com/patchseer/patchseer/internal/translate"
)

// version is set at build time with -ldflags "-X main.version=..."; otherwise main takes the commit
// Go stamps into a build from a git checkout (buildVersion), and "dev" when there is none.
var version = "dev"

const usage = `usage:
  patchseer run [--practice] [--scheduled]  one scan (practice: copy of state, no push, test folder; scheduled: started by the task)
  patchseer live-check           fetch every source once now; print states; write nothing
  patchseer osv-preview         print what would be sent to OSV; send nothing
  patchseer push-test            send one test push to PATCHSEER_PUSH_URL
  patchseer popup-test           show one test pop-up on this PC
  patchseer ack [--practice] <ID>  acknowledge an urgent item after reading it (asks you to type yes)
  patchseer set-aside [--practice] [--seen CODE] <ID>...  take checked findings off "Fix soon" until something changes (asks you to type yes)
  patchseer bring-back [--practice] <ID>...  put them back
  patchseer translations draft   write config\translations.draft.json for review
  patchseer history [--days N]   one line per day of the run history (default 14 days); changes nothing
  patchseer report [--open] [--practice]  write the local report and print its path
  patchseer schedule           print the scheduled task's definition (XML for Register-ScheduledTask); changes nothing
  patchseer install            install for this account: copy the program, register the scheduled task and its pop-ups, add "PatchSeer report" to the Start menu (asks y/n)
  patchseer uninstall          remove the scheduled task, the pop-up registration, the Start menu entry and the program; your data only after a second yes
  patchseer migrate            once: move the install from before the rename to %LOCALAPPDATA%\PatchSeer (asks you to type yes)
  patchseer version
settings (optional): %LOCALAPPDATA%\PatchSeer\config\settings.json`

func main() {
	info, ok := debug.ReadBuildInfo()
	version = buildVersion(version, info, ok)
	os.Exit(realMain(os.Args[1:], os.Stdout, os.Stderr))
}

// buildVersion is set when -ldflags gave one; else the first 12 characters of the commit Go
// stamped into the build, with -dirty when the checkout had changes or untracked files; else "dev"
// (milestone 5, Question 78: every earlier build said "dev").
func buildVersion(set string, info *debug.BuildInfo, ok bool) string {
	if set != "dev" || !ok || info == nil {
		return set
	}
	var rev, modified string
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			modified = s.Value
		}
	}
	if rev == "" {
		return set
	}
	if len(rev) > 12 {
		rev = rev[:12]
	}
	if modified == "true" {
		rev += "-dirty"
	}
	return rev
}

// memoryLimit is a SOFT limit for Go's garbage collector, under the 200 MB peak of spec §9: near it
// the collector works harder instead of letting garbage double the heap. Real runs peaked at this
// limit plus 10 to 64 MB the collector cannot see (decision log, 2026-11-03 and 2026-11-08): on most
// runs something outside the program reads its image into its working set, 32 MiB of Go's crypto
// scratch space included. At 85 a real run reached 149.4 MB; below 70 the replay gains nothing, as
// live data is the floor. It costs CPU only, on a below-normal-priority task.
const memoryLimit = 70 << 20

// realMain returns the process exit code (spec §8.2): 0 ran and wrote status, 3 could not run.
func realMain(args []string, stdout, stderr io.Writer) int {
	debug.SetMemoryLimit(memoryLimit)
	if len(args) == 0 {
		env := installEnvFor()
		offer := func() string { return installOffer(env, installedHere(), installedVersion, version) }
		install := func(question string) int {
			env.question = question
			return cmdInstall(os.Stdin, stdout, stderr, env)
		}
		return cmdNoArgs(os.Stdin, stdout, stderr, isInteractive, offer, install)
	}
	switch args[0] {
	case "version":
		fmt.Fprintf(stdout, "patchseer %s\n", version)
		return 0
	case "run":
		fs := flag.NewFlagSet("run", flag.ContinueOnError)
		fs.SetOutput(stderr)
		practice := fs.Bool("practice", false, "copy of state, no push, test folder")
		scheduled := fs.Bool("scheduled", false, "started by the scheduled task")
		attempt := fs.Int("attempt", 1, "which attempt this is (a scheduled run that slept through a slot starts the next)")
		if err := fs.Parse(args[1:]); err != nil {
			return 3
		}
		if unmoved(stderr) {
			return 3
		}
		return cmdRun(*practice, *scheduled, max(*attempt, 1), stdout, stderr)
	case "live-check":
		return cmdLiveCheck(stdout, stderr)
	case "osv-preview":
		return cmdOSVPreview(stdout, stderr)
	case "push-test":
		return cmdPushTest(stdout, stderr, os.Getenv, fetch.New().Post)
	case "popup-test":
		if unmoved(stderr) {
			return 3
		}
		p, err := paths.FromEnv(false)
		if err != nil {
			fmt.Fprintln(stderr, "could not run:", err)
			return 3
		}
		set, err := loadSettings(p)
		if err != nil {
			fmt.Fprintln(stderr, "settings.json invalid:", err)
			return 3
		}
		return cmdPopupTest(stdout, stderr, filepath.Join(p.WithDigest(set.DigestFolder).Digest, "report.html"), popup.Show)
	case "ack", "set-aside", "bring-back":
		fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
		fs.SetOutput(stderr)
		practice := fs.Bool("practice", false, "use the practice state")
		seen := ""
		if args[0] == "set-aside" {
			fs.StringVar(&seen, "seen", "", "the code of what the page showed")
		}
		if err := fs.Parse(args[1:]); err != nil {
			return 3
		}
		if unmoved(stderr) {
			return 3
		}
		p, err := paths.FromEnv(*practice)
		if err != nil {
			fmt.Fprintln(stderr, "could not run:", err)
			return 3
		}
		set, err := loadSettings(p)
		if err != nil {
			fmt.Fprintln(stderr, "settings.json invalid:", err)
			return 3
		}
		p = p.WithDigest(set.DigestFolder)
		switch args[0] {
		case "set-aside":
			return cmdSetAside(fs.Args(), seen, os.Stdin, stdout, stderr, isInteractive, p, time.Now)
		case "bring-back":
			return cmdBringBack(fs.Args(), stdout, stderr, p, time.Now)
		}
		return cmdAck(fs.Args(), os.Stdin, stdout, stderr, isInteractive, p, time.Now)
	case "history":
		return cmdHistory(args[1:], stdout, stderr, time.Now())
	case "report":
		return cmdReport(args[1:], stdout, stderr, nil)
	case "schedule":
		return cmdSchedule(stdout, stderr, currentUserSID, os.Stat, time.Now())
	case "install":
		if len(args) != 1 {
			fmt.Fprintln(stderr, usage)
			return 3
		}
		return cmdInstall(os.Stdin, stdout, stderr, installEnvFor())
	case "uninstall":
		if len(args) != 1 {
			fmt.Fprintln(stderr, usage)
			return 3
		}
		return cmdUninstall(os.Stdin, stdout, stderr, uninstallEnvFor())
	case "migrate":
		if len(args) != 1 {
			fmt.Fprintln(stderr, usage)
			return 3
		}
		return cmdMigrate(os.Stdin, stdout, stderr, isInteractive, os.Getenv("LOCALAPPDATA"), taskExists, os.Rename)
	case "translations":
		if len(args) == 2 && args[1] == "draft" {
			return cmdDraft(stdout, stderr)
		}
		fmt.Fprintln(stderr, usage)
		return 3
	default:
		fmt.Fprintf(stderr, "unknown command %q\n%s\n", args[0], usage)
		return 3
	}
}

// installEnvFor and uninstallEnvFor give install's and uninstall's outside world; a test replaces
// them to prove that no other path reaches either (hard rule 2's amendment).
var (
	installEnvFor   = realInstallEnv
	uninstallEnvFor = realUninstallEnv
)

// cmdNoArgs is the program started with no command. From a script (no console) it prints the usage
// and exits 3, as always. In a console, which is how a double-click starts it (sharing design
// §3.5), it asks offer's question (install, or replace what is installed), and shows the usage when
// there is none; either way it then waits for Enter, so a double-clicked window does not close before it
// is read.
func cmdNoArgs(stdin io.Reader, stdout, stderr io.Writer, interactive func() bool, offer func() string, install func(question string) int) int {
	if !interactive() {
		fmt.Fprintln(stderr, usage)
		return 3
	}
	code := 3
	if question := offer(); question == "" {
		fmt.Fprintln(stdout, usage)
	} else {
		code = install(question)
	}
	fmt.Fprintln(stdout, "Press Enter to close.")
	bufio.NewReader(io.LimitReader(stdin, 1024)).ReadString('\n')
	return code
}

// installedHere: this account has PatchSeer installed.
func installedHere() bool { return installedWith(os.Getenv("LOCALAPPDATA"), taskExists) }

// installedWith: the installed program file exists AND the PatchSeer task is registered. A failed
// install (program copied, task not registered) or a task that cannot be asked about is not
// installed, so a double-click offers the install again, which is its repair (final review).
func installedWith(local string, taskExists func(string) (bool, error)) bool {
	if local == "" || !filepath.IsAbs(local) {
		return false
	}
	if _, err := os.Lstat(filepath.Join(local, legacy.NewFolder, "bin", "patchseer.exe")); err != nil {
		return false
	}
	registered, err := taskExists(taskName)
	return err == nil && registered
}

// unmoved reports (true, with a message) when an install from before the rename has not been
// moved yet: a run, ack, set-aside or bring-back would otherwise start from empty state, losing
// acks, set-asides and floors and pushing items already acknowledged.
func unmoved(stderr io.Writer) bool {
	st, err := legacy.Check(os.Getenv("LOCALAPPDATA"))
	if err != nil {
		fmt.Fprintln(stderr, "could not check for an install from before the rename:", err)
		return true
	}
	if st == legacy.ReadyToMove || st == legacy.BothExist {
		fmt.Fprintf(stderr, "the install from before the rename is still in %%LOCALAPPDATA%%\\%s: run patchseer migrate first (commands doc, \"Moving to PatchSeer (once)\")\n", legacy.Folder)
		return true
	}
	return false
}

func cmdRun(practice, scheduled bool, attempt int, stdout, stderr io.Writer) int {
	p, err := paths.FromEnv(practice)
	if err != nil {
		fmt.Fprintln(stderr, "could not run:", err)
		return 3
	}
	set, err := loadSettings(p)
	if err != nil {
		fmt.Fprintln(stderr, "settings.json invalid:", err)
		writeSettingsMistake(p, err, stderr)
		return 3
	}
	p = p.WithDigest(set.DigestFolder)
	// Built before the practice copy and the lock: it also checks that settings.json names only
	// what the source list holds, which is a settings.json error like the ones above.
	env, err := runner.DefaultEnv(p, set)
	if errors.Is(err, runner.ErrSettings) {
		fmt.Fprintln(stderr, err)
		writeSettingsMistake(p, err, stderr)
		return 3
	}
	if err != nil {
		fmt.Fprintln(stderr, "could not run:", err)
		return 3
	}
	if scheduled {
		env.LaunchedBy = runner.LaunchedBySchedule
		env.Window = consoleWindow()
	}
	if practice {
		real, err := paths.FromEnv(false)
		if err == nil {
			err = paths.PreparePractice(real, p)
		}
		if err != nil {
			fmt.Fprintln(stderr, "could not prepare practice state:", err)
			return 3
		}
	}
	for _, d := range []string{p.Config, p.State} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			fmt.Fprintln(stderr, "could not run:", err)
			return 3
		}
	}
	lockPath := filepath.Join(p.State, "run.lock")
	note := fmt.Sprintf("pid %d, started %s", os.Getpid(), time.Now().UTC().Format(time.RFC3339))
	lk, err := lock.Acquire(lockPath, note)
	if errors.Is(err, lock.ErrHeld) {
		holder, _ := textsafe.Clean(lock.Holder(lockPath))
		msg := fmt.Sprintf("%s skipped: another run holds the lock (%s)\n", time.Now().UTC().Format(time.RFC3339), holder)
		if f, ferr := os.OpenFile(filepath.Join(p.State, "skips.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); ferr == nil {
			f.WriteString(msg)
			f.Close()
		}
		fmt.Fprint(stdout, msg)
		return 0
	}
	if err != nil {
		fmt.Fprintln(stderr, "could not run:", err)
		return 3
	}
	released := false
	defer func() {
		if !released {
			lk.Release()
		}
	}()
	// Said before the work starts, and one fixed line per stage (Question 58): a silent run of
	// several minutes was taken for a hung one.
	fmt.Fprintf(stdout, "scanning, started %s; a run usually takes a few minutes, at most 15\n", time.Now().Format("15:04"))
	env.Progress = func(l string) { fmt.Fprintln(stdout, "  "+l) }
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	st, err := runner.RunWith(ctx, p, env, version)
	if err != nil {
		fmt.Fprintln(stderr, "could not write status:", err)
		return 3
	}
	printOutcome(stdout, st)
	// A scheduled run that slept through a slot runs again, as a new process, once this one has
	// let go of the lock (retryArgs, Question 87).
	if args, slot, ok := retryArgs(st, practice, scheduled, attempt, time.Local); ok {
		fmt.Fprint(stdout, retryLine(slot, attempt+1, time.Local))
		lk.Release()
		released = true
		return runAgain(args, stdout, stderr)
	}
	return 0
}

// printOutcome is what a run prints once it has written its status: the outcome, the readers, the
// sources, the findings and the digest line.
func printOutcome(stdout io.Writer, st runner.Status) {
	fmt.Fprintf(stdout, "outcome: %s; %d items from %d readers; translations: %d watched, %d in the news only, %d ignored, %d auto-ignored, %d need mapping; peak memory %.0f MB\n",
		st.Outcome, st.InventoryItems, len(st.Readers), st.Translations.Watched, st.Translations.NewsOnly, st.Translations.Ignored,
		st.Translations.AutoIgnored, st.Translations.NeedsMapping, st.PeakMemoryMB)
	for _, v := range st.Readers {
		d, _ := textsafe.Clean(v.Detail)
		fmt.Fprintf(stdout, "  %-15s %-16s count %-5d floor %-4d %s\n", v.Reader, v.Status, v.Count, v.Floor, d)
	}
	if st.Sources != nil {
		s := st.Sources
		fmt.Fprintf(stdout, "sources: %d examined of %d due (%d listed, %d not due, %d not attempted: time ran out); %d failed; backbone down: %v; quiet %d; gap notes %d\n",
			s.Examined, s.Due, s.Listed, s.NotDue, s.NotAttempted, s.Failed, s.BackboneDown, s.Quiet, s.GapNotes)
	} else if st.Network == "offline" {
		fmt.Fprintln(stdout, "sources: offline (the network never came up within 3 minutes); nothing counted as failed")
	}
	if f, o, r := st.Findings, st.OSV, st.Records; f != nil && o != nil && r != nil {
		fmt.Fprintf(stdout, "findings: %d urgent (%d open), %d affect you, %d possibly; OSV %d of %d answered (%d not checked); KEV records %d of %d (%d pending)\n",
			f.Urgent, st.OpenUrgent, f.AffectsYou, f.Possibly, o.Answered, o.Queries, o.NotChecked, r.KEVStored, r.KEVListed, r.KEVPending)
	}
	if l := digestLine(st); l != "" {
		fmt.Fprintln(stdout, l)
	}
}

// digestLine is the run's digest line: written, or why not and what waits for it ("" when the
// status has no digest block: a state file was unreadable, and a note says so).
func digestLine(st runner.Status) string {
	d := st.Digest
	switch {
	case d == nil:
		return ""
	case d.Written:
		return fmt.Sprintf("digest: written for %s", d.Date)
	case st.Outcome == "offline":
		return fmt.Sprintf("digest: not attempted (offline); %d item(s) waiting for it", d.Pending)
	case st.Outcome == "interrupted_by_sleep":
		return fmt.Sprintf("digest: not attempted (interrupted by sleep); %d item(s) waiting for it", d.Pending)
	default:
		return fmt.Sprintf("digest: not due this run; %d item(s) waiting for it", d.Pending)
	}
}

// loadSettings reads config\settings.json (missing = plain defaults) and resolves it against the
// home folder. Its error is fixed text naming the field, never the value.
func loadSettings(p paths.Paths) (settings.Resolved, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return settings.Resolved{}, errors.New("the home folder is unknown")
	}
	s, _, err := settings.Load(filepath.Join(p.Config, "settings.json"))
	if err != nil {
		return settings.Resolved{}, err
	}
	return s.Resolve(home, settings.IsDir)
}

// cmdLiveCheck fetches every source once, now (spec §10). It writes no state and prints no fetched
// text: IDs, states, protocol, counts, dates and fixed-text details only.
func cmdLiveCheck(stdout, stderr io.Writer) int {
	list, err := sources.Load()
	if err != nil {
		fmt.Fprintln(stderr, "could not run:", err)
		return 3
	}
	client := fetch.New()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	deps := sources.Deps{Get: client.Get, Resolve: sources.Resolve1111, Now: time.Now,
		Cached: func(string) ([]byte, bool) { return nil, false }}
	liveCheck(ctx, stdout, list, deps)
	return 0
}

// liveCheck fetches every source in list once, ignoring due times, and prints the result.
func liveCheck(ctx context.Context, stdout io.Writer, list []sources.Source, deps sources.Deps) {
	outs, sum := sources.Collect(ctx, list, map[string]sources.Health{}, deps)
	for _, o := range outs {
		h := o.Health
		newest := "-"
		if !h.NewestItem.IsZero() {
			newest = h.NewestItem.Format("2006-01-02")
		}
		quiet := ""
		if h.Quiet {
			quiet = " QUIET"
		}
		d, _ := textsafe.Clean(h.Detail)
		fmt.Fprintf(stdout, "  %-26s %-13s %-9s items %-6d newest %-10s%s %s\n", o.Source.ID, h.State, h.Proto, h.Items, newest, quiet, d)
	}
	fmt.Fprintf(stdout, "live-check: %d of %d sources examined; %d failed; backbone failing now: %v (no state written)\n",
		sum.Examined, sum.Due, sum.Failed, sum.BackboneFailedThisRun)
	if mb, err := sysinfo.PeakMemoryMB(); err == nil {
		fmt.Fprintf(stdout, "peak memory %.0f MB (limit %.0f MB)\n", mb, runner.MemoryBoundMB)
	} else {
		fmt.Fprintln(stdout, "peak memory not measured")
	}
}

// cmdDraft writes config\translations.draft.json for the review sitting (spec §6.2). It never
// overwrites translations.json itself.
func cmdDraft(stdout, stderr io.Writer) int {
	p, err := paths.FromEnv(false)
	if err != nil {
		fmt.Fprintln(stderr, "could not run:", err)
		return 3
	}
	var items []inventory.Item
	if found, err := state.ReadJSON(filepath.Join(p.State, "inventory.json"), &items); !found || err != nil {
		fmt.Fprintln(stderr, "no inventory yet: run `patchseer run` first", err)
		return 3
	}
	entries, err := translate.LoadMerged(filepath.Join(p.Config, "translations.json"))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 3
	}
	// The vocabulary for suggestions (spec §6.2, milestone 3d): the KEV list a run cached and the
	// CVE records it stored. Not there yet (no run has fetched them) is an empty contribution, never
	// an error: the draft is still written, without suggestions.
	var kev []advisory.KEVEntry
	kevState := "not cached yet"
	if body, ok := (sources.Store{Dir: filepath.Join(p.State, "sources")}).CachedBody("kev"); ok {
		if parsed, _, err := advisory.ParseKEV(body); err == nil {
			kev, kevState = parsed, "read"
		} else {
			kevState = "unreadable"
		}
	}
	var stored map[string]records.CVEEntry
	if found, err := state.ReadJSON(filepath.Join(p.State, "cve-records.json"), &stored); found && err != nil {
		stored = nil
	}
	recs := make([]advisory.CVERecord, 0, len(stored))
	for _, id := range sortedIDs(stored) {
		recs = append(recs, stored[id].Record)
	}
	vocab := translate.VocabularyFrom(kev, recs)
	fmt.Fprintf(stdout, "vocabulary: %d vendor/product pairs (KEV list: %s; CVE records: %d)\n", len(vocab), kevState, len(recs))
	d := translate.Draft(items, entries, time.Now().UTC().Format("2006-01-02"), vocab)
	out := filepath.Join(p.Config, "translations.draft.json")
	if err := state.WriteJSON(out, d); err != nil {
		fmt.Fprintln(stderr, err)
		return 3
	}
	fmt.Fprintf(stdout, "%d draft entries written to %s\n", len(d), out)
	return 0
}

// sortedIDs is the stored records' IDs in order, so the vocabulary is built the same way each time.
func sortedIDs(m map[string]records.CVEEntry) []string {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
