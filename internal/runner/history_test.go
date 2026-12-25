package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/sources"
	"github.com/patchseer/patchseer/internal/state"
)

func readRuns(t *testing.T, p paths.Paths) []RunRecord {
	t.Helper()
	var runs []RunRecord
	if found, err := state.ReadJSON(filepath.Join(p.State, "runs.json"), &runs); !found || err != nil {
		t.Fatalf("runs.json: found %v, err %v", found, err)
	}
	return runs
}

func statusOnDisk(t *testing.T, p paths.Paths) Status {
	t.Helper()
	var st Status
	if found, err := state.ReadJSON(filepath.Join(p.State, "status.json"), &st); !found || err != nil {
		t.Fatalf("status.json: found %v, err %v", found, err)
	}
	return st
}

func TestRunHistoryKeepsTheLast400(t *testing.T) {
	p := setup(t)
	old := make([]RunRecord, 400)
	for i := range old {
		old[i] = RunRecord{StartedAt: fmt.Sprintf("r%d", i), Outcome: "ok"}
	}
	os.MkdirAll(p.State, 0o700)
	if err := state.WriteJSON(filepath.Join(p.State, "runs.json"), old); err != nil {
		t.Fatal(err)
	}
	rd := []inventory.Reader{fakeReader{inventory.Result{Reader: "programs", Present: true, Count: 1, Items: []inventory.Item{prog("A")}}}}
	st, err := Run(context.Background(), p, rd, fixedClock(time.Second, time.Second), "test")
	if err != nil {
		t.Fatal(err)
	}
	runs := readRuns(t, p)
	if len(runs) != 400 || runs[0].StartedAt != "r1" || runs[399].StartedAt != st.StartedAt {
		t.Fatalf("%d records, first %q, last %q (this run %q)", len(runs), runs[0].StartedAt, runs[len(runs)-1].StartedAt, st.StartedAt)
	}
}

// A record of the run is not part of the run: a history that cannot be read or written is a note
// in status.json, never a failure.
func TestRunHistoryUnreadableRestartsWithANote(t *testing.T) {
	rd := []inventory.Reader{fakeReader{inventory.Result{Reader: "programs", Present: true, Count: 1, Items: []inventory.Item{prog("A")}}}}

	p := setup(t)
	os.MkdirAll(p.State, 0o700)
	os.WriteFile(filepath.Join(p.State, "runs.json"), []byte("{"), 0o600)
	if _, err := Run(context.Background(), p, rd, fixedClock(time.Second, time.Second), "test"); err != nil {
		t.Fatal(err)
	}
	st := statusOnDisk(t, p)
	if st.Outcome != "ok" || len(st.FailedBecause) != 0 || !slices.Contains(st.Notes, "runs.json unreadable; the run history restarts") {
		t.Fatalf("unreadable: outcome %s, failed_because %v, notes %q", st.Outcome, st.FailedBecause, st.Notes)
	}
	if runs := readRuns(t, p); len(runs) != 1 {
		t.Fatalf("unreadable: %d records, want 1 (a fresh history)", len(runs))
	}

	p = setup(t)
	os.MkdirAll(filepath.Join(p.State, "runs.json"), 0o700) // cannot be read or replaced
	if _, err := Run(context.Background(), p, rd, fixedClock(time.Second, time.Second), "test"); err != nil {
		t.Fatal(err)
	}
	st = statusOnDisk(t, p)
	if st.Outcome != "ok" || len(st.FailedBecause) != 0 ||
		!slices.Contains(st.Notes, "runs.json not written: this run is missing from the run history") {
		t.Fatalf("a folder: outcome %s, failed_because %v, notes %q", st.Outcome, st.FailedBecause, st.Notes)
	}
}

// Milestone 5, Question 80: `patchseer history` is the two-week run's instrument. Days are local
// (a 22:30 run belongs to its own evening), a day is due by a run that STARTED at or after 07:00
// and completed (the digest rule), and a cause not in code form is counted, never shown.
func TestSummarize(t *testing.T) {
	loc := time.FixedZone("mst", -7*3600)
	at := func(day, h, m int) string {
		return time.Date(2026, 11, day, h, m, 0, 0, loc).UTC().Format(time.RFC3339)
	}
	rec := func(start, finish, outcome, by string) RunRecord {
		return RunRecord{StartedAt: start, FinishedAt: finish, Outcome: outcome, LaunchedBy: by}
	}
	r1 := rec(at(1, 6, 30), at(1, 6, 33), "ok", "hand")
	r1.PeakMemoryMB = 150 // under the bound since 2026-12-09 (the limit was raised), so not listed
	r2 := rec(at(1, 7, 10), at(1, 7, 14), "ok", "schedule")
	r2.PeakMemoryMB, r2.DigestWritten = 131, "2026-11-01"
	r8 := rec(at(5, 7, 15), at(5, 7, 20), "failed", "schedule")
	r8.FailedBecause, r8.PeakMemoryMB, r8.LargestBodyMB = []string{"digest_not_written", `C:\x`}, 200.0, 24.1
	runs := []RunRecord{
		r1, r2,
		rec(at(1, 13, 0), at(1, 16, 0), "interrupted_by_sleep", "schedule"),
		rec("2026-11-02T05:30:00Z", "2026-11-02T05:33:00Z", "ok", "hand"), // 22:30 local on day 1
		rec(at(3, 7, 5), at(3, 7, 9), "offline", "schedule"),
		rec(at(3, 6, 58), at(3, 7, 5), "ok", "schedule"), // started before 07:00: no digest due
		rec(at(4, 8, 0), at(4, 8, 4), "ok", "schedule"),
		r8,
		rec(time.Date(2026, 10, 25, 7, 0, 0, 0, loc).UTC().Format(time.RFC3339), "", "ok", "schedule"), // outside the window
		rec("x", "", "ok", "schedule"),
	}
	skips := []time.Time{time.Date(2026, 11, 1, 13, 5, 0, 0, loc)}
	hasDigest := func(date string) bool { return date == "2026-11-01" }
	r := Summarize(runs, skips, hasDigest, time.Date(2026, 11, 5, 12, 0, 0, 0, loc), 5, loc)

	want := []DayReport{
		{Date: "2026-11-01", Runs: 4, Schedule: 2, Hand: 2, Skipped: 1, OK: 3, Interrupted: 1, Due: true, Digest: true, PeakMB: 150},
		{Date: "2026-11-02"},
		{Date: "2026-11-03", Runs: 2, Schedule: 2, OK: 1, Offline: 1},
		{Date: "2026-11-04", Runs: 1, Schedule: 1, OK: 1, Due: true},
		{Date: "2026-11-05", Runs: 1, Schedule: 1, Failed: 1, Due: true, PeakMB: 200},
	}
	if !slices.Equal(r.Days, want) {
		t.Errorf("days:\n got %+v\nwant %+v", r.Days, want)
	}
	if wantTotal := (DayReport{Runs: 8, Schedule: 6, Hand: 2, Skipped: 1, OK: 5, Failed: 1, Offline: 1, Interrupted: 1, PeakMB: 200}); r.Total != wantTotal {
		t.Errorf("total %+v, want %+v", r.Total, wantTotal)
	}
	if !slices.Equal(r.MissingDigest, []string{"2026-11-04", "2026-11-05"}) || len(r.Causes) != 1 || r.Causes["digest_not_written"] != 1 ||
		r.OtherCauses != 1 || r.Unreadable != 1 || r.DaysWithRun != 4 || r.DaysDue != 3 || r.DaysWithDigest != 1 {
		t.Errorf("missing %v, causes %v (+%d), unreadable %d, days with a run %d, due %d, with a digest %d",
			r.MissingDigest, r.Causes, r.OtherCauses, r.Unreadable, r.DaysWithRun, r.DaysDue, r.DaysWithDigest)
	}
	if !slices.Equal(r.OverBound, []OverRun{{Local: "2026-11-05 07:15", PeakMB: 200, LargestBodyMB: 24.1}}) {
		t.Errorf("over the bound: %+v", r.OverBound)
	}
}

// Final review (M4, hard rule 7): a run whose peak was never measured (0: the measurement failed) is
// not a run under the bound. It is counted, so criterion 5 cannot read met having measured nothing.
func TestSummarizeCountsUnmeasuredPeaks(t *testing.T) {
	loc := time.FixedZone("mst", -7*3600)
	at := func(h int) string { return time.Date(2026, 11, 5, h, 0, 0, 0, loc).UTC().Format(time.RFC3339) }
	runs := []RunRecord{
		{StartedAt: at(7), Outcome: "ok", PeakMemoryMB: 90},
		{StartedAt: at(13), Outcome: "ok"},      // peak not measured
		{StartedAt: at(19), Outcome: "offline"}, // nor here: every outcome measures its peak
	}
	r := Summarize(runs, nil, func(string) bool { return true }, time.Date(2026, 11, 5, 20, 0, 0, 0, loc), 1, loc)
	if r.PeakUnmeasured != 2 || r.Total.PeakMB != 90 {
		t.Fatalf("unmeasured %d, max %.0f; want 2 and 90", r.PeakUnmeasured, r.Total.PeakMB)
	}
}

// 2026-11-08: each run records Go's own sampled peak beside the working-set peak, so a run
// near the bound shows how much of it was Go's and how much lay outside, and history names it.
func TestRecordAndOverBoundCarryGoPeak(t *testing.T) {
	st := Status{StartedAt: "2026-11-05T14:00:00Z", Outcome: "ok", PeakMemoryMB: 201.2, GoPeakMB: 88.4} // 07:00 local
	rec := recordOf(st, nil)
	if rec.GoPeakMB != 88.4 {
		t.Fatalf("record's Go peak = %v, want 88.4", rec.GoPeakMB)
	}
	loc := time.FixedZone("mst", -7*3600)
	r := Summarize([]RunRecord{rec}, nil, func(string) bool { return true }, time.Date(2026, 11, 5, 20, 0, 0, 0, loc), 1, loc)
	if len(r.OverBound) != 1 || r.OverBound[0].GoPeakMB != 88.4 {
		t.Fatalf("over-bound runs = %+v, want one with Go's peak 88.4", r.OverBound)
	}
}

// skips.log's lines name the lock's holder after the time: only the time is kept.
func TestReadHistorySkips(t *testing.T) {
	p := setup(t)
	os.MkdirAll(p.State, 0o700)
	if _, _, err := ReadHistory(p.State); err != ErrNoHistory {
		t.Fatalf("no runs.json: err %v, want ErrNoHistory", err)
	}
	state.WriteJSON(filepath.Join(p.State, "runs.json"), []RunRecord{{StartedAt: "2026-11-01T14:00:00Z", Outcome: "ok"}})
	os.WriteFile(filepath.Join(p.State, "skips.log"), []byte(
		"2026-11-01T14:00:03Z skipped: another run holds the lock (pid 1, started 2026-11-01T14:00:00Z)\n"+
			"garbage\n"+
			"2026-11-01T20:00:01Z skipped: another run holds the lock (pid 2, started 2026-11-01T20:00:00Z)\n"), 0o600)
	runs, skips, err := ReadHistory(p.State)
	if err != nil || len(runs) != 1 || len(skips) != 2 || !skips[1].Equal(time.Date(2026, 11, 1, 20, 0, 1, 0, time.UTC)) {
		t.Fatalf("runs %d, skips %v, err %v", len(runs), skips, err)
	}
}

// Counts the run already computed, kept on an ok run as well as a failed one. A source whose
// catalog ID can name a product is stored as "gated"; detail text is never copied.
func TestRecordOfKeepsCountsAndSafeSourceFailures(t *testing.T) {
	st := Status{
		StartedAt: "2026-11-05T14:00:00Z", Outcome: "ok",
		Findings: &FindingsSummary{Urgent: 1, AffectsYou: 2, Possibly: 3, New: 4, Escalated: 5, Resolved: 6},
		EPSS:     &EPSSSummary{ScoreDate: "2026-10-14T12:00:00Z"},
		Sources:  &sources.Summary{Due: 22, NotAttempted: 1, Examined: 20, LargestBodyMB: 1.8},
	}
	outs := []sources.Outcome{
		{Source: sources.Source{ID: "theregister-security", WhenInstalled: &sources.Gate{Setting: "always_fetch"}}, Health: sources.Health{State: sources.Unreadable, Detail: "SecretProductName example.com"}},
		{Source: sources.Source{ID: "protonvpn-win-releases", WhenInstalled: &sources.Gate{ProgramNames: []string{"example"}}}, Health: sources.Health{State: sources.BotWall, Detail: "tailscale.example"}},
		{Source: sources.Source{ID: "therecord"}, Health: sources.Health{State: sources.OK}},
		{Source: sources.Source{ID: "Not A Source"}, Health: sources.Health{State: sources.Timeout}},
		// A state outside the code form is stored as "other", never as its text (review, 2026-12-09).
		{Source: sources.Source{ID: "bleepingcomputer"}, Health: sources.Health{State: sources.State("Bot Wall at SecretHost")}},
	}
	rec := recordOf(st, outs)
	if rec.SourcesDue != 23 || rec.SourcesExamined != 20 || rec.SourcesNotAttempted != 1 || rec.LargestBodyMB != 1.8 {
		t.Fatalf("sources %+v", rec)
	}
	if rec.Findings == nil || *rec.Findings != (RunFindings{Urgent: 1, AffectsYou: 2, Possibly: 3, New: 4, Escalated: 5, Resolved: 6}) {
		t.Fatalf("findings %+v", rec.Findings)
	}
	if rec.EPSSScoreDate != "2026-10-14T12:00:00Z" {
		t.Fatalf("epss %q", rec.EPSSScoreDate)
	}
	wantFails := []SourceFailure{
		{ID: "theregister-security", Reason: "unreadable"},
		{ID: "gated", Reason: "bot_wall"},
		{ID: "gated", Reason: "timeout"},
		{ID: "bleepingcomputer", Reason: "other"},
	}
	if !slices.Equal(rec.SourceFailures, wantFails) {
		t.Fatalf("failures %+v", rec.SourceFailures)
	}
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"SecretProductName", "example.com", "protonvpn", "proton", "tailscale", "Not A Source", "SecretHost"} {
		if strings.Contains(string(b), banned) {
			t.Errorf("record contains %q: %s", banned, b)
		}
	}
	st.EPSS.ScoreDate = "yesterday"
	if rec = recordOf(st, nil); rec.EPSSScoreDate != "" {
		t.Fatalf("a score date that is not a timestamp was kept: %q", rec.EPSSScoreDate)
	}
}

// A record written before these fields existed still loads, and history still counts it.
func TestOldRunRecordStillLoads(t *testing.T) {
	const old = `[{"started_at":"2026-11-04T08:00:01Z","finished_at":"2026-11-04T08:01:14Z","outcome":"ok","launched_by":"schedule","version":"c502a6245a0d","peak_memory_mb":153.76953125,"largest_body_mb":0,"sources_due":0,"sources_examined":0}]`
	var runs []RunRecord
	if err := json.Unmarshal([]byte(old), &runs); err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 || runs[0].Outcome != "ok" || runs[0].Version != "c502a6245a0d" || runs[0].LaunchedBy != "schedule" ||
		runs[0].PeakMemoryMB < 153 || runs[0].SourcesDue != 0 || runs[0].Findings != nil || runs[0].SourceFailures != nil || runs[0].EPSSScoreDate != "" {
		t.Fatalf("%+v", runs)
	}
	r := Summarize(runs, nil, func(string) bool { return false }, time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC), 1, time.UTC)
	if r.Total.Runs != 1 || r.Total.OK != 1 || r.FindingRuns != 0 || len(r.SourceFails) != 0 || len(r.EPSSDates) != 0 {
		t.Fatalf("%+v", r)
	}
}

// History shows a public feed's ID and hides a gated one, a string that is not a catalog ID, and a
// reason that is not a code. Finding counts and the EPSS date add up only over records that have them.
func TestSummarizeCountsFailuresFindingsAndEPSS(t *testing.T) {
	loc := time.UTC
	at := time.Date(2026, 11, 5, 8, 0, 0, 0, loc).Format(time.RFC3339)
	rec := RunRecord{
		StartedAt: at, Outcome: "ok", LaunchedBy: "schedule", PeakMemoryMB: 40,
		SourcesNotAttempted: 2,
		Findings:            &RunFindings{Urgent: 1, AffectsYou: 2, Possibly: 3, New: 4, Escalated: 1, Resolved: 5},
		EPSSScoreDate:       "2026-10-14T12:00:00Z",
		SourceFailures: []SourceFailure{
			{ID: "theregister-security", Reason: "unreadable"},
			{ID: "protonvpn-win-releases", Reason: "bot_wall"},
			{ID: "SecretProduct", Reason: "unreadable"},
			{ID: "theregister-security", Reason: "not a code"},
			// In code form but not in the catalog: a local file can hold any name (review, 2026-12-09).
			{ID: "secret-product", Reason: "unreadable"},
		},
	}
	older := RunRecord{StartedAt: time.Date(2026, 11, 5, 2, 0, 0, 0, loc).Format(time.RFC3339), Outcome: "ok", PeakMemoryMB: 40}
	r := Summarize([]RunRecord{older, rec}, nil, func(string) bool { return false }, time.Date(2026, 11, 5, 12, 0, 0, 0, loc), 1, loc)
	wantFails := []SourceFailCount{{ID: "gated", Reason: "bot_wall", Count: 1}, {ID: "theregister-security", Reason: "unreadable", Count: 1}}
	if !slices.Equal(r.SourceFails, wantFails) || r.SourceFailOther != 3 {
		t.Fatalf("fails %+v other %d", r.SourceFails, r.SourceFailOther)
	}
	if r.NotAttempted != 2 {
		t.Fatalf("not attempted %d", r.NotAttempted)
	}
	if r.FindingRuns != 1 || r.FindingSums != *rec.Findings {
		t.Fatalf("findings runs %d sums %+v", r.FindingRuns, r.FindingSums)
	}
	if len(r.EPSSDates) != 1 || r.EPSSDates[0] != (EPSSDateCount{Date: "2026-10-14T12:00:00Z", Runs: 1}) {
		t.Fatalf("epss %+v", r.EPSSDates)
	}
	planted := RunRecord{StartedAt: at, Outcome: "ok", PeakMemoryMB: 40, EPSSScoreDate: "not-a-date"}
	if r = Summarize([]RunRecord{planted}, nil, func(string) bool { return false }, time.Date(2026, 11, 5, 12, 0, 0, 0, loc), 1, loc); len(r.EPSSDates) != 0 {
		t.Fatalf("a non-timestamp was shown: %+v", r.EPSSDates)
	}
}

// A run frozen by sleep swallows the slots it sleeps through (found 2026-12-06; Question 88): its
// finish proves the laptop woke that day, and the passed slot is the one swallowed, so the finish
// day is due. Built from the real runs of 11-26 to 12-04.
func TestSummarizeDueFromInterruptedFinish(t *testing.T) {
	loc := denver(t)
	at := func(month, day, h, m int) string {
		return time.Date(2026, time.Month(month), day, h, m, 0, 0, loc).UTC().Format(time.RFC3339)
	}
	rec := func(start, finish, outcome string) RunRecord {
		return RunRecord{StartedAt: start, FinishedAt: finish, Outcome: outcome, LaunchedBy: "schedule"}
	}
	runs := []RunRecord{
		rec(at(11, 24, 22, 0), at(11, 25, 9, 0), "interrupted_by_sleep"),    // starts before the window: 11-25 due
		rec(at(11, 26, 4, 24), at(11, 27, 20, 8), "interrupted_by_sleep"),   // 11-27 due
		rec(at(11, 28, 6, 58), at(11, 28, 7, 5), "ok"),                      // ok across 07:00: not due by its finish
		rec(at(11, 29, 10, 30), at(11, 29, 11, 27), "interrupted_by_sleep"), // no slot inside (the real 11-22 shape)
		rec(at(11, 30, 4, 17), at(12, 1, 4, 58), "interrupted_by_sleep"),    // finished before 07:00
		rec(at(12, 2, 4, 20), at(12, 2, 10, 44), "interrupted_by_sleep"),    // due, and the digest exists
		rec(at(12, 2, 13, 0), at(12, 2, 13, 4), "ok"),
		rec(at(12, 4, 4, 28), at(12, 4, 8, 44), "interrupted_by_sleep"), // 12-04 due
		rec(at(12, 3, 4, 0), "never", "interrupted_by_sleep"),           // a finish that does not parse: nothing
	}
	has := map[string]bool{"2026-11-28": true, "2026-12-02": true}
	r := Summarize(runs, nil, func(d string) bool { return has[d] }, time.Date(2026, 12, 5, 12, 0, 0, 0, loc), 11, loc)
	want := []string{"2026-11-25", "2026-11-27", "2026-12-04"}
	if !slices.Equal(r.MissingDigest, want) {
		t.Errorf("missing although due = %v; want %v", r.MissingDigest, want)
	}
	if r.DaysDue != 4 { // 11-25, 11-27, 12-02, 12-04
		t.Errorf("days due = %d; want 4", r.DaysDue)
	}
	// Every run still belongs to its start day: 11-27 has no run of its own.
	for _, d := range r.Days {
		if d.Date == "2026-11-27" && d.Runs != 0 {
			t.Errorf("11-27 counts %d run(s); want 0 (the run belongs to 11-26)", d.Runs)
		}
	}
}
