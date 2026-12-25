package runner

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/sources"
	"github.com/patchseer/patchseer/internal/state"
)

// gatedSourceID is what a run record stores for a source whose catalog ID can name a product
// (any source with a when_installed gate). The failure's reason is kept; the ID is not.
const gatedSourceID = "gated"

// sourceIDCode is a catalog ID: lowercase, digits and dashes. Anything else is not stored.
var sourceIDCode = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// SourceFailure is one source that was due and not examined. ID is a catalog ID with no
// when_installed gate, or gatedSourceID. Reason is the source's state code, never its detail.
type SourceFailure struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

// RunFindings is the run's finding counts: tiers, and how many were new, escalated or resolved.
// A nil Findings on a RunRecord means the record was written before these counts existed.
type RunFindings struct {
	Urgent     int `json:"urgent"`
	AffectsYou int `json:"affects_you"`
	Possibly   int `json:"possibly"`
	New        int `json:"new"`
	Escalated  int `json:"escalated"`
	Resolved   int `json:"resolved"`
}

// RunRecord is one run in state\runs.json (milestone 5, Question 80): counts, fixed codes, dates and
// the build only, never a name (spec §2.3), so the two-week judgment of spec §1 has every run.
// SourceFailures is recorded for every outcome, including ok: a run can succeed and still have
// missed a source. FailedBecause stays limited to a failed run.
type RunRecord struct {
	StartedAt           string          `json:"started_at"`
	FinishedAt          string          `json:"finished_at"`
	Outcome             string          `json:"outcome"`
	LaunchedBy          string          `json:"launched_by"`
	Version             string          `json:"version"`
	FailedBecause       []string        `json:"failed_because,omitempty"`
	PeakMemoryMB        float64         `json:"peak_memory_mb"`
	GoPeakMB            float64         `json:"go_peak_mb,omitempty"` // 0 in records from before 2026-11-08
	LargestBodyMB       float64         `json:"largest_body_mb"`
	SourcesDue          int             `json:"sources_due"`
	SourcesExamined     int             `json:"sources_examined"`
	SourcesNotAttempted int             `json:"sources_not_attempted,omitempty"`
	SourceFailures      []SourceFailure `json:"source_failures,omitempty"`
	Findings            *RunFindings    `json:"findings,omitempty"`
	EPSSScoreDate       string          `json:"epss_score_date,omitempty"`
	DigestWritten       string          `json:"digest_written,omitempty"`
}

// The run history's file, and how many runs it keeps: 100 days at four runs a day.
const historyFile, historyKeep = "runs.json", 400

// recordOf is a status's record. Sources due counts those the run's time ran out on, as the
// health checker does: they were due. outs supplies the per-source failures; an examined source
// is not one, and a failure's detail text is never copied.
func recordOf(st Status, outs []sources.Outcome) RunRecord {
	r := RunRecord{StartedAt: st.StartedAt, FinishedAt: st.FinishedAt, Outcome: st.Outcome, LaunchedBy: st.LaunchedBy,
		Version: st.Version, FailedBecause: st.FailedBecause, PeakMemoryMB: st.PeakMemoryMB, GoPeakMB: st.GoPeakMB}
	if s := st.Sources; s != nil {
		r.SourcesDue, r.SourcesExamined, r.SourcesNotAttempted, r.LargestBodyMB = s.Due+s.NotAttempted, s.Examined, s.NotAttempted, s.LargestBodyMB
	}
	r.SourceFailures = sourceFailures(outs)
	if st.Findings != nil {
		f := st.Findings
		r.Findings = &RunFindings{Urgent: f.Urgent, AffectsYou: f.AffectsYou, Possibly: f.Possibly, New: f.New, Escalated: f.Escalated, Resolved: f.Resolved}
	}
	if st.EPSS != nil {
		if _, err := time.Parse(time.RFC3339, st.EPSS.ScoreDate); err == nil {
			r.EPSSScoreDate = st.EPSS.ScoreDate
		}
	}
	if d := st.Digest; d != nil && d.Written {
		r.DigestWritten = d.Date
	}
	return r
}

// sourceFailures lists sources that were fetched and not examined. A gated source is recorded as
// gatedSourceID: its catalog ID can name a product, and this file never does.
func sourceFailures(outs []sources.Outcome) []SourceFailure {
	var out []SourceFailure
	for _, o := range outs {
		if o.Health.State.Examined() {
			continue
		}
		id := o.Source.ID
		if o.Source.NamesProduct() || !sourceIDCode.MatchString(id) {
			id = gatedSourceID
		}
		reason := string(o.Health.State)
		if !causeCode.MatchString(reason) {
			reason = "other"
		}
		out = append(out, SourceFailure{ID: id, Reason: reason})
	}
	return out
}

// appendRun adds rec to runs.json and keeps the last historyKeep. A record of the run is not part of
// the run: an unreadable history restarts with a note, and the caller turns a write error into one.
func appendRun(stateDir string, rec RunRecord) (note string, err error) {
	path := filepath.Join(stateDir, historyFile)
	var runs []RunRecord
	if _, err := state.ReadJSON(path, &runs); err != nil {
		runs, note = nil, "runs.json unreadable; the run history restarts"
	}
	runs = append(runs, rec)
	if len(runs) > historyKeep {
		runs = runs[len(runs)-historyKeep:]
	}
	return note, state.WriteJSON(path, runs)
}

// ErrNoHistory: there is no run history to report on (no run has finished since milestone 5).
var ErrNoHistory = errors.New("no run history yet: runs.json does not exist")

// ReadHistory reads runs.json and the times of skips.log's lines. A skip line's first field is its
// time; the rest names the lock's holder and is never kept. A line that does not start with a time
// is ignored, and a missing skips.log is no skips.
func ReadHistory(stateDir string) (runs []RunRecord, skips []time.Time, err error) {
	found, err := state.ReadJSON(filepath.Join(stateDir, historyFile), &runs)
	if err != nil {
		return nil, nil, err
	}
	if !found {
		return nil, nil, ErrNoHistory
	}
	b, err := os.ReadFile(filepath.Join(stateDir, "skips.log"))
	if errors.Is(err, fs.ErrNotExist) {
		return runs, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if t, err := time.Parse(time.RFC3339, f[0]); err == nil {
			skips = append(skips, t)
		}
	}
	return runs, skips, nil
}

// MemoryBoundMB is spec §1 criterion 5 and §9: every run under 200 MB, so 200 itself is over. It was
// 150 until 2026-12-09 (decision log, 2026-12-09).
const MemoryBoundMB = 200.0

// digestHour is the local hour from which a completed run writes the day's digest (spec §3.2).
const digestHour = 7

// DayReport is one local day of the run history (or the totals). Due: a run that started at or
// after 07:00 local that day completed (ok or failed), or a run interrupted by sleep, with a slot
// passing while it ran, finished at or after 07:00 that day (the laptop woke that day and a slot was
// swallowed), so the day's digest should exist; Digest: the day's file exists.
type DayReport struct {
	Date                                                            string
	Runs, Schedule, Hand, Skipped, OK, Failed, Offline, Interrupted int
	Due, Digest                                                     bool
	PeakMB                                                          float64
}

// OverRun is a run at or over the memory bound: its local start, peak, Go's own peak (0 in records
// from before 2026-11-08) and largest body.
type OverRun struct {
	Local                           string
	PeakMB, GoPeakMB, LargestBodyMB float64
}

// SourceFailCount is how many runs in the window missed one catalog source for one reason.
type SourceFailCount struct {
	ID, Reason string
	Count      int
}

// EPSSDateCount is how many runs in the window carried one EPSS score date.
type EPSSDateCount struct {
	Date string
	Runs int
}

// HistoryReport is what `patchseer history` prints. Causes are counted by code; a cause not in
// code form (the file is local, any program running as the user can write it) is counted in
// OtherCauses and never shown. Unreadable counts records whose start does not parse. PeakUnmeasured
// counts runs in the window whose peak is 0 (its measurement failed): such a run is not a run under
// the bound (hard rule 7). SourceFailOther counts failure entries whose ID or reason is not a code
// this program would write; those texts are never shown. FindingRuns counts records that carry
// finding counts (records from before they existed do not).
type HistoryReport struct {
	Days                                                                          []DayReport
	Total                                                                         DayReport
	Causes                                                                        map[string]int
	OtherCauses, Unreadable, DaysWithRun, DaysDue, DaysWithDigest, PeakUnmeasured int
	MissingDigest                                                                 []string
	OverBound                                                                     []OverRun
	SourceFails                                                                   []SourceFailCount
	SourceFailOther, NotAttempted                                                 int
	FindingRuns                                                                   int
	FindingSums                                                                   RunFindings
	EPSSDates                                                                     []EPSSDateCount
}

var causeCode = regexp.MustCompile(`^[a-z_]{1,40}$`)

// Summarize reports the days local dates ending at today's, in loc. A run belongs to the local
// date it started on, and counts toward that day's digest by its start, as the digest rule does.
func Summarize(runs []RunRecord, skips []time.Time, hasDigest func(date string) bool, today time.Time, days int, loc *time.Location) HistoryReport {
	r := HistoryReport{Causes: map[string]int{}}
	ungated, gatedCatalog := catalogSourceIDs()
	failN := map[failKey]int{}
	epssN := map[string]int{}
	t := today.In(loc)
	index := map[string]int{}
	for i := days - 1; i >= 0; i-- {
		d := time.Date(t.Year(), t.Month(), t.Day()-i, 0, 0, 0, 0, loc).Format("2006-01-02")
		index[d] = len(r.Days)
		r.Days = append(r.Days, DayReport{Date: d})
	}
	type started struct {
		at  time.Time
		rec RunRecord
	}
	var inWindow []started
	for _, rec := range runs {
		at, err := time.Parse(time.RFC3339, rec.StartedAt)
		if err != nil {
			r.Unreadable++
			continue
		}
		if _, ok := index[at.In(loc).Format("2006-01-02")]; ok {
			inWindow = append(inWindow, started{at.In(loc), rec})
		}
	}
	slices.SortStableFunc(inWindow, func(a, b started) int { return a.at.Compare(b.at) })
	for _, s := range inWindow {
		day := &r.Days[index[s.at.Format("2006-01-02")]]
		day.Runs++
		switch s.rec.LaunchedBy {
		case LaunchedBySchedule:
			day.Schedule++
		case LaunchedByHand:
			day.Hand++
		}
		switch s.rec.Outcome {
		case "ok":
			day.OK++
		case "failed":
			day.Failed++
		case "offline":
			day.Offline++
		case "interrupted_by_sleep":
			day.Interrupted++
		}
		due := time.Date(s.at.Year(), s.at.Month(), s.at.Day(), digestHour, 0, 0, 0, loc)
		if !s.at.Before(due) && (s.rec.Outcome == "ok" || s.rec.Outcome == "failed") {
			day.Due = true
		}
		day.PeakMB = max(day.PeakMB, s.rec.PeakMemoryMB)
		if s.rec.PeakMemoryMB <= 0 { // every outcome measures its peak: 0 is a failed measurement
			r.PeakUnmeasured++
		}
		for _, c := range s.rec.FailedBecause {
			if causeCode.MatchString(c) {
				r.Causes[c]++
			} else {
				r.OtherCauses++
			}
		}
		r.NotAttempted += s.rec.SourcesNotAttempted
		if s.rec.Findings != nil {
			r.FindingRuns++
			r.FindingSums.Urgent += s.rec.Findings.Urgent
			r.FindingSums.AffectsYou += s.rec.Findings.AffectsYou
			r.FindingSums.Possibly += s.rec.Findings.Possibly
			r.FindingSums.New += s.rec.Findings.New
			r.FindingSums.Escalated += s.rec.Findings.Escalated
			r.FindingSums.Resolved += s.rec.Findings.Resolved
		}
		if _, err := time.Parse(time.RFC3339, s.rec.EPSSScoreDate); err == nil {
			epssN[s.rec.EPSSScoreDate]++
		}
		for _, f := range s.rec.SourceFailures {
			id := displaySourceID(f.ID, ungated, gatedCatalog)
			if id == "" || !causeCode.MatchString(f.Reason) {
				r.SourceFailOther++
				continue
			}
			failN[failKey{id, f.Reason}]++
		}
		if s.rec.PeakMemoryMB >= MemoryBoundMB {
			r.OverBound = append(r.OverBound, OverRun{Local: s.at.Format("2006-01-02 15:04"), PeakMB: s.rec.PeakMemoryMB, GoPeakMB: s.rec.GoPeakMB, LargestBodyMB: s.rec.LargestBodyMB})
		}
	}
	// A run interrupted by sleep with a slot passing while it ran swallowed that slot (the task skips
	// a slot while a run is going), and its finish proves the laptop woke that day: from 07:00 its
	// finish day is due (Question 88). All runs, not only those started in the window: the freeze
	// can begin before it.
	for _, rec := range runs {
		if rec.Outcome != "interrupted_by_sleep" {
			continue
		}
		start, err1 := time.Parse(time.RFC3339, rec.StartedAt)
		finish, err2 := time.Parse(time.RFC3339, rec.FinishedAt)
		if err1 != nil || err2 != nil {
			continue
		}
		f := finish.In(loc)
		i, ok := index[f.Format("2006-01-02")]
		if !ok || f.Before(time.Date(f.Year(), f.Month(), f.Day(), digestHour, 0, 0, 0, loc)) {
			continue
		}
		if _, swallowed := SlotPassed(start, finish, loc); swallowed {
			r.Days[i].Due = true
		}
	}
	for _, sk := range skips {
		if i, ok := index[sk.In(loc).Format("2006-01-02")]; ok {
			r.Days[i].Skipped++
		}
	}
	for i := range r.Days {
		d := &r.Days[i]
		d.Digest = hasDigest(d.Date)
		r.Total.Runs += d.Runs
		r.Total.Schedule += d.Schedule
		r.Total.Hand += d.Hand
		r.Total.Skipped += d.Skipped
		r.Total.OK += d.OK
		r.Total.Failed += d.Failed
		r.Total.Offline += d.Offline
		r.Total.Interrupted += d.Interrupted
		r.Total.PeakMB = max(r.Total.PeakMB, d.PeakMB)
		if d.Runs > 0 {
			r.DaysWithRun++
		}
		if d.Due {
			r.DaysDue++
		}
		if d.Digest {
			r.DaysWithDigest++
		}
		if d.Due && !d.Digest {
			r.MissingDigest = append(r.MissingDigest, d.Date)
		}
	}
	for k, n := range failN {
		r.SourceFails = append(r.SourceFails, SourceFailCount{ID: k.id, Reason: k.reason, Count: n})
	}
	slices.SortFunc(r.SourceFails, func(a, b SourceFailCount) int {
		if a.ID != b.ID {
			return strings.Compare(a.ID, b.ID)
		}
		return strings.Compare(a.Reason, b.Reason)
	})
	for date, n := range epssN {
		r.EPSSDates = append(r.EPSSDates, EPSSDateCount{Date: date, Runs: n})
	}
	slices.SortFunc(r.EPSSDates, func(a, b EPSSDateCount) int { return strings.Compare(a.Date, b.Date) })
	return r
}

type failKey struct{ id, reason string }

// catalogSourceIDs splits the embedded source list. A source with a when_installed gate can name
// a product in its ID; the others are public feeds fetched on every PC.
func catalogSourceIDs() (ungated, gated map[string]bool) {
	ungated, gated = map[string]bool{}, map[string]bool{}
	list, err := sources.Load()
	if err != nil {
		return ungated, gated
	}
	for _, s := range list {
		if s.NamesProduct() {
			gated[s.ID] = true
		} else {
			ungated[s.ID] = true
		}
	}
	return ungated, gated
}

// displaySourceID is the ID history may show. A gated catalog ID, and any string that is not a
// catalog ID, is not shown as itself: a local file can hold whatever the user wrote into it.
func displaySourceID(id string, ungated, gated map[string]bool) string {
	if id == gatedSourceID {
		return gatedSourceID
	}
	if !sourceIDCode.MatchString(id) {
		return ""
	}
	if gated[id] {
		return gatedSourceID
	}
	if ungated[id] {
		return id
	}
	return ""
}
