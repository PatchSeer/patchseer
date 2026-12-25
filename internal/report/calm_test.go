package report

import (
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/sources"
)

// A news site that cannot be read hides news, never a flaw in something installed: the page may say
// "All clear" and names the site. A source that decides findings still stops it (2026-12-23).

func TestANewsSiteThatFailedIsSaidQuietly(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(*Input)
		want string
	}{
		{"failed now", func(in *Input) { in.Scan.SourcesExamined, in.Scan.SourcesFailed = 22, 1 }, "1 news source could not be read (The Register: security). It does not decide what needs fixing."},
		{"failed when last checked", func(in *Input) {
			in.Scan.SourcesDue, in.Scan.SourcesExamined, in.Scan.SourcesNotDue, in.Scan.NotDueFailing = 0, 0, 23, 1
		}, "1 news source could not be read (The Register: security). It does not decide what needs fixing."},
		{"no time for it", func(in *Input) { in.Scan.SourcesDue, in.Scan.SourcesExamined, in.Scan.NotTried = 22, 22, 1 }, "1 news source could not be read (The Register: security)."},
		{"several", func(in *Input) {
			in.Scan.SourcesExamined, in.Scan.SourcesFailed = 18, 5
			in.NewsFailing = []string{"A", "B", "C", "D", "E"}
		}, "5 news sources could not be read (A, B, C and 2 more). They do not decide what needs fixing."},
		{"names not known", func(in *Input) {
			in.Scan.SourcesExamined, in.Scan.SourcesFailed, in.NewsFailing = 22, 1, nil
		}, "1 news source could not be read. It does not decide what needs fixing."},
	} {
		in := base()
		in.Scan.DecidingKnown = true
		in.NewsFailing = []string{"The Register: security"}
		c.set(&in)
		html := render(t, in)
		mustContain(t, html, "All clear", c.want, `<header class="banner banner-clear"`)
		mustNot(t, html, "Scan incomplete", "do not read it as safe")
	}
}

func TestASourceThatDecidesStillStopsAllClear(t *testing.T) {
	for name, set := range map[string]func(*Scan){
		"one that decides":          func(sc *Scan) { sc.DecidingUnchecked = 1 },
		"an older status":           func(sc *Scan) { sc.DecidingKnown = false },
		"nothing was checked":       func(sc *Scan) { sc.SourcesExamined, sc.SourcesFailed = 0, 23 },
		"sources not accounted for": func(sc *Scan) { sc.SourcesNotDue, sc.NotDueUnknown = 3, true },
	} {
		in := base()
		in.Scan.SourcesExamined, in.Scan.SourcesFailed, in.Scan.DecidingKnown = 22, 1, true
		set(in.Scan)
		html := render(t, in)
		if t.Run(name, func(t *testing.T) {
			mustContain(t, html, "Scan incomplete: ", `<header class="banner banner-attention"`)
			mustNot(t, html, "All clear", "news source")
		}); t.Failed() {
			return
		}
	}
}

// An area whose check did not finish this time is not all clear, whatever the reason.
func TestAnAreaThatWasNotFinishedIsNotAllClear(t *testing.T) {
	in := base()
	in.Scan.Areas, in.Scan.UnfinishedAreas = []string{"code_dependencies"}, []string{"code_dependencies"}
	html := render(t, in)
	mustContain(t, html, "Scan incomplete: 1 area not fully checked", "This result is not complete, so do not read it as safe.", `<header class="banner banner-attention"`)
	mustNot(t, html, "All clear")
	in.Scan.RecordsListed, in.Scan.RecordsPending = 1826, 1426
	mustContain(t, render(t, in), "Scan incomplete: 400 of 1826 known-exploited records read")
}

// What this PC never lets PatchSeer check would keep the page orange for ever: it is named instead.
func TestWhatCanNeverBeCheckedHereIsNamed(t *testing.T) {
	in := base()
	in.Scan.Areas, in.Scan.NotCheckedHere = []string{"browsers"}, []string{"browser_channel_not_stable", "project_root_missing"}
	html := render(t, in)
	mustContain(t, html, "All clear", "Not checked on this PC: a browser on a Beta or other special channel; a project folder in settings.json that is not there.", `<header class="banner banner-clear"`)
	in.Scan.NotCheckedHere = []string{"PLANTED<b>", "a_newer_code"}
	html = render(t, in)
	mustContain(t, html, "Not checked on this PC: something a newer PatchSeer knows.")
	mustNot(t, html, "PLANTED")
}

func TestLoadNamesTheNewsSourcesThatFailed(t *testing.T) {
	list, err := sources.Load()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	h := map[string]sources.Health{"theregister-security": {LastAttempt: at, State: sources.Unreadable}, "kev": {LastAttempt: at, State: sources.Unreadable},
		"therecord": {LastAttempt: at.Add(-time.Hour), State: sources.NotModified}, "gone": {LastAttempt: at, State: sources.Dead}}
	if err := (sources.Store{Dir: dir + "/sources"}).Commit(h, nil); err != nil {
		t.Fatal(err)
	}
	if in := Load(dir); len(list) == 0 || len(in.NewsFailing) != 1 || in.NewsFailing[0] != "The Register: security" {
		t.Errorf("%q", in.NewsFailing)
	}
	if in := Load(t.TempDir()); in.NewsFailing != nil {
		t.Errorf("with no health file: %q", in.NewsFailing)
	}
}

func TestLoadedStatusSaysWhichSourcesDecide(t *testing.T) {
	src := map[string]int{"due": 4, "examined": 3, "failed": 1, "not_due": 0, "not_due_failing": 0}
	mustContain(t, loadedStatus(t, nil, src, nil), "Scan incomplete: 3 of 4 sources checked") // an older status
	src["deciding_unchecked"] = 0
	mustContain(t, loadedStatus(t, nil, src, nil), "All clear", "1 news source could not be read")
	src["deciding_unchecked"] = 1
	mustContain(t, loadedStatus(t, nil, src, nil), "Scan incomplete: 3 of 4 sources checked")
}
