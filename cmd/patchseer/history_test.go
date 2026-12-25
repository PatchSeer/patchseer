package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/runner"
	"github.com/patchseer/patchseer/internal/state"
)

// Milestone 5, Question 80: one line per local day, then the totals the two weeks are judged by.
func TestFormatHistory(t *testing.T) {
	r := runner.HistoryReport{
		Days: []runner.DayReport{
			{Date: "2026-11-01", Runs: 4, Schedule: 4, Skipped: 1, OK: 2, Failed: 1, Interrupted: 1, Due: true, Digest: true, PeakMB: 212.3},
			{Date: "2026-11-02"},
		},
		Total:       runner.DayReport{Runs: 4, Schedule: 4, Skipped: 1, OK: 2, Failed: 1, Interrupted: 1, PeakMB: 212.3},
		Causes:      map[string]int{"digest_not_written": 1},
		OtherCauses: 1, Unreadable: 1, DaysWithRun: 1, DaysDue: 1, DaysWithDigest: 1,
		OverBound: []runner.OverRun{{Local: "2026-11-01 07:02", PeakMB: 212.3, GoPeakMB: 97.6, LargestBodyMB: 24.06}},
	}
	want := `history: 2 day(s), 2026-11-01 to 2026-11-02 (local time), 4 run(s) (+1 unreadable record(s))
2026-11-01  4 run(s): schedule 4, hand 0, skipped 1; ok 2, failed 1, offline 0, interrupted 1; digest yes; peak 212 MB
2026-11-02  no run; digest no
total: 4 run(s): schedule 4, hand 0, skipped 1; ok 2, failed 1, offline 0, interrupted 1
failed because: digest_not_written 1 (+1 not in code form)
digests: 1 of 2 day(s); due on 1 day(s); missing although due: none
peak memory: max 212 MB; 1 run(s) at or over 200 MB
  over 200 MB: 2026-11-01 07:02 local, 212 MB (Go's own 98 MB; largest body 24.1 MB)
`
	if got := formatHistory(r); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}

	// Final review (M4): runs whose peak was never measured are named on the peak line.
	r.PeakUnmeasured = 2
	if got := formatHistory(r); !strings.Contains(got, "peak memory: max 212 MB; 1 run(s) at or over 200 MB; 2 run(s) without a measured peak\n") {
		t.Fatalf("unmeasured peaks not named:\n%s", got)
	}
	r.PeakUnmeasured = 0

	// Records from before 2026-11-08 carry no Go peak: said, never shown as 0 MB.
	r.OverBound[0].GoPeakMB = 0
	if got := formatHistory(r); !strings.Contains(got, "212 MB (Go's own not recorded; largest body 24.1 MB)") {
		t.Fatalf("a missing Go peak is not named:\n%s", got)
	}
	r.OverBound[0].GoPeakMB = 97.6

	// No failure: no "failed because" line; the missing days are listed.
	r.Total.Failed, r.Days[0].Failed, r.Unreadable, r.OverBound = 0, 0, 0, nil
	r.MissingDigest = []string{"2026-11-02", "2026-11-03"}
	got := formatHistory(r)
	if strings.Contains(got, "failed because") || strings.Contains(got, "unreadable") ||
		!strings.Contains(got, "missing although due: 2026-11-02, 2026-11-03\n") ||
		!strings.Contains(got, "; 0 run(s) at or over 200 MB\n") {
		t.Fatalf("got:\n%s", got)
	}
}

// Hard rule 7: a report over nothing is not a report. No history, or no run in the window, is exit 3.
func TestHistoryNothingExaminedExit3(t *testing.T) {
	local := t.TempDir()
	t.Setenv("LOCALAPPDATA", local)
	t.Setenv("USERPROFILE", t.TempDir())
	st := filepath.Join(programRoot(t), "state")
	os.MkdirAll(st, 0o700)
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.Local)
	run := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := cmdHistory(args, &out, &errb, now)
		return code, out.String(), errb.String()
	}

	if code, out, errs := run(); code != 3 || !strings.Contains(errs, "no run history yet") || out != "" {
		t.Fatalf("no runs.json: exit %d, stdout %q, stderr %q", code, out, errs)
	}
	old := []runner.RunRecord{{StartedAt: now.AddDate(0, 0, -30).UTC().Format(time.RFC3339), Outcome: "ok", LaunchedBy: "schedule"}}
	state.WriteJSON(filepath.Join(st, "runs.json"), old)
	if code, out, errs := run(); code != 3 || !strings.Contains(errs, "no run recorded in the last 14 day(s): nothing was examined") || out != "" {
		t.Fatalf("one run 30 days old: exit %d, stdout %q, stderr %q", code, out, errs)
	}
	for _, days := range []string{"0", "91", "x"} {
		if code, _, _ := run("--days", days); code != 3 {
			t.Fatalf("--days %s: exit %d, want 3", days, code)
		}
	}
	// A record from before the extra counts still prints, and the new lines appear only when a record has them.
	raw := []byte(`[{"started_at":"` + now.Add(-time.Hour).UTC().Format(time.RFC3339) + `","finished_at":"` + now.UTC().Format(time.RFC3339) + `","outcome":"ok","launched_by":"schedule","version":"c502a6245a0d","peak_memory_mb":40,"largest_body_mb":0,"sources_due":23,"sources_examined":22}]`)
	os.WriteFile(filepath.Join(st, "runs.json"), raw, 0o600)
	if code, out, errs := run("--days", "1"); code != 0 || !strings.Contains(out, "ok 1") || strings.Contains(out, "sources not examined") || strings.Contains(out, "findings (") {
		t.Fatalf("old record: exit %d, stdout %q, stderr %q", code, out, errs)
	}
	rich := runner.RunRecord{
		StartedAt: now.Add(-time.Hour).UTC().Format(time.RFC3339), Outcome: "ok", LaunchedBy: "schedule", PeakMemoryMB: 40,
		SourcesNotAttempted: 2,
		Findings:            &runner.RunFindings{Urgent: 1, AffectsYou: 2, Possibly: 3, New: 4, Resolved: 5}, EPSSScoreDate: "2026-10-14T12:00:00Z",
		SourceFailures: []runner.SourceFailure{{ID: "theregister-security", Reason: "unreadable"}, {ID: "protonvpn-win-releases", Reason: "bot_wall"}},
	}
	state.WriteJSON(filepath.Join(st, "runs.json"), []runner.RunRecord{rich})
	code, out, errs := run("--days", "1")
	if code != 0 || !strings.Contains(out, "sources not attempted: 2\n") ||
		!strings.Contains(out, "sources not examined: gated bot_wall 1, theregister-security unreadable 1\n") ||
		!strings.Contains(out, "findings (1 run(s) with counts): urgent 1, affects you 2, possibly 3; new 4, escalated 0, resolved 5\n") ||
		!strings.Contains(out, "epss score date: 2026-10-14T12:00:00Z (1)\n") || strings.Contains(out, "proton") {
		t.Fatalf("rich record: exit %d, stdout %q, stderr %q", code, out, errs)
	}

	// The control: a run in the window is a report, exit 0.
	recent := append(old, runner.RunRecord{StartedAt: now.Add(-time.Hour).UTC().Format(time.RFC3339), Outcome: "ok", LaunchedBy: "schedule"})
	state.WriteJSON(filepath.Join(st, "runs.json"), recent)
	if code, out, errs := run("--days", "2"); code != 0 || !strings.HasPrefix(out, "history: 2 day(s), ") || !strings.Contains(out, ", 1 run(s)\n") {
		t.Fatalf("a run an hour ago: exit %d, stdout %q, stderr %q", code, out, errs)
	}
}
