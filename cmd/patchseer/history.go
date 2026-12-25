package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/delivery"
	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/runner"
)

// cmdHistory prints the run history one local day per line (milestone 5, Question 80): the two-week
// run's instrument. It reads the real state only and changes nothing. A report over nothing is not a
// report: no history, or no run in the window, is exit 3. Otherwise exit 0, whatever the report says.
func cmdHistory(args []string, stdout, stderr io.Writer, now time.Time) int {
	fs := flag.NewFlagSet("history", flag.ContinueOnError)
	fs.SetOutput(stderr)
	days := fs.Int("days", 14, "how many local days, ending today (1 to 90)")
	if err := fs.Parse(args); err != nil {
		return 3
	}
	if *days < 1 || *days > 90 {
		fmt.Fprintln(stderr, "--days must be 1 to 90")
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
	p = p.WithDigest(set.DigestFolder)
	runs, skips, err := runner.ReadHistory(p.State)
	if errors.Is(err, runner.ErrNoHistory) {
		fmt.Fprintln(stderr, err)
		return 3
	}
	if err != nil {
		fmt.Fprintln(stderr, "could not read the run history:", err)
		return 3
	}
	hasDigest := func(date string) bool {
		fi, err := os.Lstat(filepath.Join(p.Digest, delivery.DigestName(date)))
		return err == nil && fi.Mode().IsRegular()
	}
	r := runner.Summarize(runs, skips, hasDigest, now, *days, time.Local)
	if r.Total.Runs == 0 {
		fmt.Fprintf(stderr, "no run recorded in the last %d day(s): nothing was examined\n", *days)
		return 3
	}
	fmt.Fprint(stdout, formatHistory(r))
	return 0
}

// formatHistory is the report: dates, numbers and fixed codes only (megabytes whole, the largest
// body to one decimal).
func formatHistory(r runner.HistoryReport) string {
	var b strings.Builder
	unreadable := ""
	if r.Unreadable > 0 {
		unreadable = fmt.Sprintf(" (+%d unreadable record(s))", r.Unreadable)
	}
	first, last := "", ""
	if len(r.Days) > 0 {
		first, last = r.Days[0].Date, r.Days[len(r.Days)-1].Date
	}
	fmt.Fprintf(&b, "history: %d day(s), %s to %s (local time), %d run(s)%s\n", len(r.Days), first, last, r.Total.Runs, unreadable)
	yesNo := map[bool]string{true: "yes", false: "no"}
	for _, d := range r.Days {
		if d.Runs == 0 {
			skipped := ""
			if d.Skipped > 0 { // a skip whose run started the day before
				skipped = fmt.Sprintf(", skipped %d", d.Skipped)
			}
			fmt.Fprintf(&b, "%s  no run%s; digest %s\n", d.Date, skipped, yesNo[d.Digest])
			continue
		}
		fmt.Fprintf(&b, "%s  %s; digest %s; peak %.0f MB\n", d.Date, dayCounts(d), yesNo[d.Digest], d.PeakMB)
	}
	fmt.Fprintf(&b, "total: %s\n", dayCounts(r.Total))
	if r.Total.Failed > 0 {
		var parts []string
		for _, c := range slices.Sorted(maps.Keys(r.Causes)) {
			parts = append(parts, fmt.Sprintf("%s %d", c, r.Causes[c]))
		}
		causes := strings.Join(parts, ", ")
		if r.OtherCauses > 0 {
			if causes != "" {
				causes += " "
			}
			causes += fmt.Sprintf("(+%d not in code form)", r.OtherCauses)
		}
		if causes == "" {
			causes = "none recorded"
		}
		fmt.Fprintf(&b, "failed because: %s\n", causes)
	}
	missing := "none"
	if len(r.MissingDigest) > 0 {
		missing = strings.Join(r.MissingDigest, ", ")
	}
	fmt.Fprintf(&b, "digests: %d of %d day(s); due on %d day(s); missing although due: %s\n", r.DaysWithDigest, len(r.Days), r.DaysDue, missing)
	unmeasured := ""
	if r.PeakUnmeasured > 0 { // never counted as under the bound (hard rule 7)
		unmeasured = fmt.Sprintf("; %d run(s) without a measured peak", r.PeakUnmeasured)
	}
	fmt.Fprintf(&b, "peak memory: max %.0f MB; %d run(s) at or over %.0f MB%s\n", r.Total.PeakMB, len(r.OverBound), runner.MemoryBoundMB, unmeasured)
	for _, o := range r.OverBound {
		goOwn := "not recorded" // records from before 2026-11-08: said, never shown as 0 MB
		if o.GoPeakMB > 0 {
			goOwn = fmt.Sprintf("%.0f MB", o.GoPeakMB)
		}
		fmt.Fprintf(&b, "  over %.0f MB: %s local, %.0f MB (Go's own %s; largest body %.1f MB)\n", runner.MemoryBoundMB, o.Local, o.PeakMB, goOwn, o.LargestBodyMB)
	}
	if r.NotAttempted > 0 {
		fmt.Fprintf(&b, "sources not attempted: %d\n", r.NotAttempted)
	}
	if len(r.SourceFails) > 0 || r.SourceFailOther > 0 {
		var parts []string
		for _, f := range r.SourceFails {
			parts = append(parts, fmt.Sprintf("%s %s %d", f.ID, f.Reason, f.Count))
		}
		missed := strings.Join(parts, ", ")
		if r.SourceFailOther > 0 {
			if missed != "" {
				missed += " "
			}
			missed += fmt.Sprintf("(+%d not in code form)", r.SourceFailOther)
		}
		fmt.Fprintf(&b, "sources not examined: %s\n", missed)
	}
	if r.FindingRuns > 0 {
		s := r.FindingSums
		fmt.Fprintf(&b, "findings (%d run(s) with counts): urgent %d, affects you %d, possibly %d; new %d, escalated %d, resolved %d\n",
			r.FindingRuns, s.Urgent, s.AffectsYou, s.Possibly, s.New, s.Escalated, s.Resolved)
	}
	if len(r.EPSSDates) > 0 {
		var parts []string
		for _, d := range r.EPSSDates {
			parts = append(parts, fmt.Sprintf("%s (%d)", d.Date, d.Runs))
		}
		fmt.Fprintf(&b, "epss score date: %s\n", strings.Join(parts, ", "))
	}
	return b.String()
}

func dayCounts(d runner.DayReport) string {
	return fmt.Sprintf("%d run(s): schedule %d, hand %d, skipped %d; ok %d, failed %d, offline %d, interrupted %d",
		d.Runs, d.Schedule, d.Hand, d.Skipped, d.OK, d.Failed, d.Offline, d.Interrupted)
}
