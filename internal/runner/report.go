package runner

import (
	"encoding/json"
	"time"

	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/report"
)

// writeReport rewrites report.html from the state just committed and this run's status and run
// record, neither on disk yet: the page is written before the run's peak is recorded, so its memory
// is counted (review, 2026-12-09). A failure is the caller's note: the page is a view, and the
// scan's own record is status.json.
func writeReport(p paths.Paths, st Status, loc *time.Location, rec RunRecord) error {
	_, err := report.Write(p.Digest, reportInput(p, st, loc, rec))
	return err
}

func reportInput(p paths.Paths, st Status, loc *time.Location, rec RunRecord) report.Input {
	in := report.Load(p.State)
	in.LoadConfig(p.Config)
	if b, err := json.Marshal([]RunRecord{rec}); err == nil {
		if runs, err := report.ParseRuns(b); err == nil {
			in.Runs = append(in.Runs, runs...)
		}
	}
	if loc == nil {
		loc = time.Local
	}
	in.Loc = loc
	in.Practice = p.Practice
	if t, err := time.Parse(time.RFC3339, st.FinishedAt); err == nil {
		in.Now = t
	} else {
		in.Now = time.Now()
	}
	in.NextScan = NextSlot(in.Now, loc)
	sc := scanView(st)
	in.Scan = &sc
	in.StatusMissing = false
	in.StatusUnreadable = false
	return in
}

func scanView(st Status) report.Scan {
	sc := report.Scan{
		StartedAt: st.StartedAt, FinishedAt: st.FinishedAt, Outcome: st.Outcome,
		LaunchedBy: st.LaunchedBy, Version: st.Version, FailedBecause: append([]string(nil), st.FailedBecause...),
		PeakMB: st.PeakMemoryMB, GoPeakMB: st.GoPeakMB, Window: st.Window, WindowWanted: st.WindowWanted,
	}
	if st.Sources != nil {
		sc.HasSources = true
		sc.SourcesDue = st.Sources.Due
		sc.SourcesExamined = st.Sources.Examined
		sc.SourcesFailed = st.Sources.Failed
		sc.NotTried = st.Sources.NotAttempted
		sc.SourcesNotDue = st.Sources.NotDue
		sc.NotDueFailing = st.Sources.NotDueFailing
		sc.DecidingKnown, sc.DecidingUnchecked = true, st.Sources.DecidingUnchecked
	}
	if st.Records != nil && st.WatchAreas["programs"] == "not_fully_checked" {
		sc.RecordsListed, sc.RecordsPending = st.Records.KEVListed, st.Records.KEVPending
	}
	if st.Records != nil && st.WatchAreas["windows"] == "not_fully_checked" {
		sc.DocsListed, sc.DocsPending = st.Records.MSRCListed, st.Records.MSRCPending
	}
	sc.ProgramsKnown = true
	sc.ProgramsChecked = st.Translations.Watched
	sc.ProgramsUnchecked = st.Translations.NeedsMapping + st.Translations.NewsOnly
	sc.WindowsChecked, sc.BrowsersChecked = st.WatchAreas["windows"] == "checked", st.WatchAreas["browsers"] == "checked"
	for k, v := range st.WatchAreas {
		if v == "not_fully_checked" {
			sc.Areas = append(sc.Areas, k)
		}
	}
	sc.UnfinishedAreas, sc.NotCheckedHere = st.UnfinishedAreas, st.NotCheckedHere
	if st.Release != nil {
		sc.Release = report.Release(*st.Release)
	}
	if st.Popups != nil {
		sc.PopupUrgent, sc.PopupWeekly, sc.PopupNewVersion = st.Popups.Urgent, st.Popups.Weekly, st.Popups.NewVersion
	}
	for _, r := range st.Readers {
		sc.Readers = append(sc.Readers, report.Reader{Name: r.Reader, Status: r.Status, Detail: r.Detail, Unread: r.Unread})
	}
	return sc
}
