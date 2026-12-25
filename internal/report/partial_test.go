package report

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/state"
)

// A scan that did not examine every source it was due to examine is not complete, so the banner
// must say so. These tests render the whole page, as the other banner tests do.

func TestSomeSourcesFailedIsNotAllClear(t *testing.T) {
	in := base()
	in.Scan.SourcesExamined = 22
	in.Scan.SourcesFailed = 1
	html := render(t, in)
	mustContain(t, html, "Scan incomplete: 22 of 23 sources checked",
		"This result is not complete, so do not read it as safe.", "1 source failed.",
		`<header class="banner banner-attention"`)
	mustNot(t, html, "All clear", `<header class="banner banner-clear"`)
}

func TestASourceNeverTriedIsNotAllClear(t *testing.T) {
	in := base()
	in.Scan.SourcesDue = 22
	in.Scan.SourcesExamined = 22
	in.Scan.NotTried = 1
	html := render(t, in)
	mustContain(t, html, "Scan incomplete: 22 of 23 sources checked",
		"This result is not complete, so do not read it as safe.", "1 due source was not attempted.",
		`<header class="banner banner-attention"`)
	mustNot(t, html, "All clear", `<header class="banner banner-clear"`)
}

func TestEverySourceExaminedStaysAllClear(t *testing.T) {
	html := render(t, base())
	mustContain(t, html, "All clear", "Nothing to fix now or soon.", `<header class="banner banner-clear"`)
	mustNot(t, html, "Scan incomplete", "not complete")
}

func TestZeroSourcesExaminedIsNotAllClear(t *testing.T) {
	in := base()
	in.Scan.SourcesDue = 0
	in.Scan.SourcesExamined = 0
	html := render(t, in)
	mustContain(t, html, "Scan incomplete: 0 of 0 sources checked",
		"No source was checked, so this result is not complete.", `<header class="banner banner-attention"`)
	mustNot(t, html, "All clear", `<header class="banner banner-clear"`)
}

func TestSourceCountsNotRecordedIsNotAllClear(t *testing.T) {
	in := base()
	in.Scan.HasSources = false
	html := render(t, in)
	mustContain(t, html, "Scan incomplete: source counts not recorded",
		"The scan did not record how many sources it checked", `<header class="banner banner-attention"`)
	mustNot(t, html, "All clear", `<header class="banner banner-clear"`)
}

func TestLoadedStatusWithAFailedSourceIsNotAllClear(t *testing.T) {
	dir := t.TempDir()
	state.WriteJSON(filepath.Join(dir, "status.json"), map[string]any{
		"outcome": "ok", "launched_by": "schedule",
		"started_at": at.Add(-time.Minute).Format(time.RFC3339), "finished_at": at.Format(time.RFC3339),
		"version": "abc", "sources": map[string]int{"due": 4, "examined": 3, "failed": 1},
	})
	in := Load(dir)
	in.Now, in.Loc = at, time.UTC
	html := render(t, in)
	if !strings.Contains(html, "Scan incomplete: 3 of 4 sources checked") || strings.Contains(html, "All clear") {
		t.Fatalf("a status with 3 of 4 sources examined must not render All clear:\n%s", html)
	}

	state.WriteJSON(filepath.Join(dir, "status.json"), map[string]any{
		"outcome": "ok", "launched_by": "schedule",
		"started_at": at.Add(-time.Minute).Format(time.RFC3339), "finished_at": at.Format(time.RFC3339),
		"version": "abc", "sources": map[string]int{"due": 4, "examined": 4},
	})
	in = Load(dir)
	in.Now, in.Loc = at, time.UTC
	html = render(t, in)
	if !strings.Contains(html, "All clear") || strings.Contains(html, "Scan incomplete") {
		t.Fatalf("a status with 4 of 4 sources examined and no findings must render All clear:\n%s", html)
	}
}

// The banner judges every source by its last check, not only the sources due in this run (found
// 2026-12-14 in the installer's live test). The counts are the laptop's own: a scan soon after
// another had 40 sources, none due.
func TestNoSourceDueAndAllHealthyIsAllClear(t *testing.T) {
	in := base()
	in.Scan.SourcesDue, in.Scan.SourcesExamined, in.Scan.SourcesNotDue = 0, 0, 40
	html := render(t, in)
	mustContain(t, html, "All clear", "No sources were due.", `<header class="banner banner-clear"`)
	mustNot(t, html, "Scan incomplete", "not complete")
}

// 15 of 15 due sources examined while another, not due, was still failing since the run before.
func TestASourceStillFailingButNotDueIsNotAllClear(t *testing.T) {
	in := base()
	in.Scan.SourcesDue, in.Scan.SourcesExamined, in.Scan.SourcesNotDue, in.Scan.NotDueFailing = 15, 15, 25, 1
	html := render(t, in)
	mustContain(t, html, "Scan incomplete: 39 of 40 sources checked",
		"This result is not complete, so do not read it as safe.",
		"1 source failed at its last check and was not due again yet.",
		"Scan health: ok. 15 of 15 sources examined. 1 source failed at its last check and was not due again yet.",
		`<header class="banner banner-attention"`)
	mustNot(t, html, "All clear", `<header class="banner banner-clear"`)
}

func TestNoSourceDueAndOneStillFailingIsNotAllClear(t *testing.T) {
	in := base()
	in.Scan.SourcesDue, in.Scan.SourcesExamined, in.Scan.SourcesNotDue, in.Scan.NotDueFailing = 0, 0, 40, 1
	html := render(t, in)
	mustContain(t, html, "Scan incomplete: 39 of 40 sources checked")
	mustNot(t, html, "All clear", "No source was checked")
}

func TestEverySourceFailingIsNotAllClear(t *testing.T) {
	in := base()
	in.Scan.SourcesDue, in.Scan.SourcesExamined, in.Scan.SourcesNotDue, in.Scan.NotDueFailing = 0, 0, 2, 2
	html := render(t, in)
	mustContain(t, html, "Scan incomplete: 0 of 2 sources checked", "No source was checked")
	mustNot(t, html, "All clear")
}

// A new install reads the known-exploited records 400 a scan (Sandbox, 2026-12-14: 400 of 1826).
func TestKnownExploitedRecordsStillToReadIsNotAllClear(t *testing.T) {
	in := base()
	in.Scan.RecordsListed, in.Scan.RecordsPending = 1826, 1426
	html := render(t, in)
	mustContain(t, html, "Scan incomplete: 400 of 1826 known-exploited records read",
		"This result is not complete, so do not read it as safe.", "Each scan reads more of them.",
		`<header class="banner banner-attention"`)
	mustNot(t, html, "All clear", `<header class="banner banner-clear"`)

	// Beside a failed source the title names the source, and the line under it says both.
	in.Scan.SourcesExamined, in.Scan.SourcesFailed = 22, 1
	html = render(t, in)
	mustContain(t, html, "Scan incomplete: 22 of 23 sources checked", "1 source failed.",
		"400 of 1826 known-exploited records read so far.")
}

func loadedStatus(t *testing.T, areas map[string]string, sources, records map[string]int) string {
	t.Helper()
	dir := t.TempDir()
	if err := state.WriteJSON(filepath.Join(dir, "status.json"), map[string]any{
		"outcome": "ok", "launched_by": "schedule",
		"started_at": at.Add(-time.Minute).Format(time.RFC3339), "finished_at": at.Format(time.RFC3339),
		"version": "abc", "sources": sources, "records": records, "watch_areas": areas,
	}); err != nil {
		t.Fatal(err)
	}
	in := Load(dir)
	in.Now, in.Loc = at, time.UTC
	return render(t, in)
}

func TestLoadedStatusJudgesEverySource(t *testing.T) {
	html := loadedStatus(t, nil, map[string]int{"due": 0, "examined": 0, "not_due": 40, "not_due_failing": 0}, nil)
	mustContain(t, html, "All clear")
	html = loadedStatus(t, nil, map[string]int{"due": 15, "examined": 15, "not_due": 25, "not_due_failing": 1}, nil)
	mustContain(t, html, "Scan incomplete: 39 of 40 sources checked")
	mustNot(t, html, "All clear")
	// A status from a build before not_due_failing cannot say how the sources not due were doing.
	html = loadedStatus(t, nil, map[string]int{"due": 15, "examined": 15, "not_due": 25}, nil)
	mustContain(t, html, "Scan incomplete: 25 sources not accounted for", "The next scan will say.")
	mustNot(t, html, "All clear")
}

func TestLoadedStatusCountsRecordsOnlyWhenProgramsNeedThem(t *testing.T) {
	src := map[string]int{"due": 4, "examined": 4, "not_due": 0, "not_due_failing": 0}
	rec := map[string]int{"kev_listed": 1826, "kev_pending": 1426}
	html := loadedStatus(t, map[string]string{"programs": "not_fully_checked"}, src, rec)
	mustContain(t, html, "Scan incomplete: 400 of 1826 known-exploited records read")
	mustNot(t, html, "All clear")
	// No watched program is installed: nothing waits for the records (the Sandbox's own case).
	html = loadedStatus(t, map[string]string{"programs": "not_present"}, src, rec)
	mustContain(t, html, "All clear")
}
