package runner

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/fetch"
	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/popup"
	"github.com/patchseer/patchseer/internal/records"
	"github.com/patchseer/patchseer/internal/report"
	"github.com/patchseer/patchseer/internal/sources"
	"github.com/patchseer/patchseer/internal/state"
)

// fakeReleases stands in for GitHub: it answers with the version tag, or fails when tag is "".
type fakeReleases struct {
	tag   string
	asked int
	order *[]string
}

func (f *fakeReleases) get(context.Context, fetch.Request) (*fetch.Response, error) {
	f.asked++
	if f.order != nil {
		*f.order = append(*f.order, "release")
	}
	if f.tag == "" {
		return nil, errors.New("planted")
	}
	return &fetch.Response{Status: 200, Body: []byte(`{"tag_name":"` + f.tag + `","draft":false,"prerelease":false}`)}, nil
}

// releaseEnv is a scan with the network up and one news source that fails; nothing real is asked.
func releaseEnv(t *testing.T, tag string) (Env, *fakeReleases) {
	t.Helper()
	env, _ := popupEnv(t)
	env.Match, env.NetworkUp = nil, nil
	f := &fakeReleases{tag: tag}
	env.Release, env.Settings.UpdateCheck = f.get, true
	env.SourceDeps = sources.Deps{Now: func() time.Time { return popupDay },
		Get: func(context.Context, fetch.Request) (*fetch.Response, error) {
			if f.order != nil {
				*f.order = append(*f.order, "source")
			}
			return nil, errors.New("planted")
		},
		Resolve: func(context.Context, string) ([]net.IP, error) { return nil, errors.New("planted") }}
	return env, f
}

func releaseRun(t *testing.T, p paths.Paths, env Env, version string, at time.Time) Status {
	t.Helper()
	env.Clock = clockAt(at)
	st, err := RunWith(context.Background(), p, env, version)
	if err != nil || st.Release == nil {
		t.Fatalf("run: %v, release %v", err, st.Release)
	}
	return st
}

func wantRelease(t *testing.T, what string, st Status, state, latest string, failed int) {
	t.Helper()
	if r := *st.Release; r.State != state || r.Latest != latest || r.FailedRuns != failed {
		t.Errorf("%s: %+v, want %s, %q, %d failed", what, r, state, latest, failed)
	}
}

func TestReleaseStates(t *testing.T) {
	for _, c := range []struct{ running, latest, want string }{
		{"v0.1.0", "v0.2.0", "newer"}, {"v0.2.0", "v0.2.0", "current"}, {"v0.9.0", "v0.10.0", "newer"},
		{"v0.3.0", "v0.2.0", "current"}, // a release taken back: nothing newer is out
	} {
		env, _ := releaseEnv(t, c.latest)
		st := releaseRun(t, setup(t), env, c.running, popupDay)
		wantRelease(t, c.running+" with "+c.latest+" out", st, c.want, c.latest, 0)
		if st.Release.CheckedAt != "2026-10-16T13:00:00Z" {
			t.Errorf("checked at %q", st.Release.CheckedAt)
		}
	}
}

func TestReleaseIsAskedOnceADayBeforeTheSources(t *testing.T) {
	p := setup(t)
	env, f := releaseEnv(t, "v0.2.0")
	var order []string
	f.order = &order
	releaseRun(t, p, env, "v0.1.0", popupDay)
	if len(order) < 2 || order[0] != "release" {
		t.Fatalf("order %v: the check must come before the sources use up GitHub's hourly limit", order)
	}
	for i, want := range []int{1, 1, 1, 2} { // 19:00, 01:00, 07:00, then 13:00 the next day, a second early
		wantRelease(t, "later", releaseRun(t, p, env, "v0.1.0", popupDay.Add(time.Duration(i+1)*6*time.Hour-time.Second)), "newer", "v0.2.0", 0)
		if f.asked != want {
			t.Fatalf("scan %d: asked %d times, want %d", i+2, f.asked, want)
		}
	}
}

func TestReleaseFailureNeverReadsAsUpToDate(t *testing.T) {
	p := setup(t)
	env, f := releaseEnv(t, "")
	wantRelease(t, "never answered", releaseRun(t, p, env, "v0.1.0", popupDay), "failed", "", 1)
	st := releaseRun(t, p, env, "v0.1.0", popupDay.Add(6*time.Hour))
	wantRelease(t, "failed again", st, "failed", "", 2)
	if st.Release.FailingSince != "2026-10-16T13:00:00Z" || st.Release.CheckedAt != "" {
		t.Errorf("%+v", *st.Release)
	}
	f.tag = "v0.1.0"
	wantRelease(t, "answered", releaseRun(t, p, env, "v0.1.0", popupDay.Add(12*time.Hour)), "current", "v0.1.0", 0)
	f.tag = ""
	wantRelease(t, "known current, then failed", releaseRun(t, p, env, "v0.1.0", popupDay.Add(48*time.Hour)), "failed", "v0.1.0", 1)
	f.tag = "v0.2.0"
	wantRelease(t, "a newer one", releaseRun(t, p, env, "v0.1.0", popupDay.Add(54*time.Hour)), "newer", "v0.2.0", 0)
	f.tag = ""
	wantRelease(t, "still known while the check fails", releaseRun(t, p, env, "v0.1.0", popupDay.Add(96*time.Hour)), "newer", "v0.2.0", 1)
}

func TestReleaseNoticeGoesRightAfterTheUpdate(t *testing.T) {
	p := setup(t)
	env, f := releaseEnv(t, "v0.2.0")
	releaseRun(t, p, env, "v0.1.0", popupDay)
	wantRelease(t, "updated", releaseRun(t, p, env, "v0.2.0", popupDay.Add(time.Minute)), "current", "v0.2.0", 0)
	if f.asked != 1 {
		t.Errorf("asked %d times, want 1", f.asked)
	}
}

func TestOwnBuildAsksNothing(t *testing.T) {
	for _, v := range []string{"182d15be03f3", "182d15be03f3-dirty", "dev", ""} {
		p := setup(t)
		env, f := releaseEnv(t, "v0.2.0")
		wantRelease(t, v, releaseRun(t, p, env, v, popupDay), "own_build", "", 0)
		if f.asked != 0 {
			t.Errorf("%q asked GitHub", v)
		}
		if _, err := os.Stat(filepath.Join(p.State, "release.json")); err == nil {
			t.Errorf("%q wrote release.json", v)
		}
	}
}

func TestReleaseOffline(t *testing.T) {
	p := setup(t)
	env, f := releaseEnv(t, "v0.2.0")
	wantRelease(t, "never online", releaseRun(t, p, offline(env), "v0.1.0", popupDay), "not_checked", "", 0)
	env.NetworkUp = nil
	releaseRun(t, p, env, "v0.1.0", popupDay)
	wantRelease(t, "offline later", releaseRun(t, p, offline(env), "v0.1.0", popupDay.Add(48*time.Hour)), "newer", "v0.2.0", 0)
	if f.asked != 1 {
		t.Errorf("asked %d times, want 1: never while offline", f.asked)
	}
}

func TestReleaseCheckIsNotKeptAfterSleep(t *testing.T) {
	p := setup(t)
	env, _ := releaseEnv(t, "v0.2.0")
	env.Clock = clockAt(popupDay)
	awake := env.Clock.Awake
	first := true
	env.Clock.Awake = func() (time.Duration, error) {
		d, err := awake()
		if !first {
			d -= time.Hour // an hour of the run was slept through
		}
		first = false
		return d, err
	}
	st, err := RunWith(context.Background(), p, env, "v0.1.0")
	if err != nil || st.Outcome != "interrupted_by_sleep" {
		t.Fatalf("%v, outcome %s", err, st.Outcome)
	}
	if _, err := os.Stat(filepath.Join(p.State, "release.json")); err == nil {
		t.Error("an interrupted scan wrote release.json")
	}
}

// The check is a courtesy: neither a failed one nor a broken release.json changes how a scan ends.
func TestReleaseCheckNeverFailsTheScan(t *testing.T) {
	without, _ := releaseEnv(t, "")
	without.Release = nil
	base, err := RunWith(context.Background(), setup(t), without, "v0.1.0")
	if err != nil || base.Release != nil {
		t.Fatalf("%v, %+v", err, base.Release)
	}
	for _, content := range []string{"", "{", "null", `{"latest":"<script>","checked_at":"2026-10-16T12:00:00Z"}`, `[]`} {
		p := setup(t)
		if content != "" {
			if err := os.MkdirAll(p.State, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(p.State, "release.json"), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		env, f := releaseEnv(t, "")
		st := releaseRun(t, p, env, "v0.1.0", popupDay)
		if st.Outcome != base.Outcome || !slices.Equal(st.FailedBecause, base.FailedBecause) {
			t.Errorf("release.json %q: %s %v, want %s %v", content, st.Outcome, st.FailedBecause, base.Outcome, base.FailedBecause)
		}
		wantRelease(t, "release.json "+content, st, "failed", "", 1)
		if f.asked != 1 {
			t.Errorf("release.json %q: asked %d times", content, f.asked)
		}
		var kept records.ReleaseState
		if found, err := state.ReadJSON(filepath.Join(p.State, "release.json"), &kept); !found || err != nil || kept.FailedRuns != 1 {
			t.Errorf("release.json %q was not replaced: %v %v %+v", content, found, err, kept)
		}
	}
}

// The page written by the scan itself, and the one `patchseer report` writes later, both say it.
func TestTheScansReportSaysANewerOneIsOut(t *testing.T) {
	p := setup(t)
	env, _ := releaseEnv(t, "v0.2.0")
	releaseRun(t, p, env, "v0.1.0", popupDay)
	const want = "PatchSeer v0.2.0 is out."
	if !strings.Contains(reportText(t, p), want) {
		t.Error("the scan's own report does not say it")
	}
	if b, err := report.Render(report.Load(p.State)); err != nil || !strings.Contains(string(b), want) {
		t.Errorf("a report written later does not say it: %v", err)
	}
}

// Whatever is in release.json, a failing check never comes out as "current", nor does an answer from a
// day that has not come yet.
func TestADamagedReleaseFileNeverReadsAsUpToDate(t *testing.T) {
	plant := func(p paths.Paths, rs records.ReleaseState) {
		if err := state.WriteJSON(filepath.Join(p.State, "release.json"), rs); err != nil {
			t.Fatal(err)
		}
	}
	p := setup(t)
	env, _ := releaseEnv(t, "")
	plant(p, records.ReleaseState{Latest: "v0.1.0", CheckedAt: popupDay.Add(-48 * time.Hour), FailedRuns: -100})
	wantRelease(t, "a negative count", releaseRun(t, p, env, "v0.1.0", popupDay), "failed", "v0.1.0", 1)

	p = setup(t)
	plant(p, records.ReleaseState{Latest: "v0.1.0", CheckedAt: popupDay.Add(-time.Hour), FailingSince: popupDay.Add(-time.Hour)})
	wantRelease(t, "failing, with no count", releaseRun(t, p, offline(env), "v0.1.0", popupDay), "failed", "v0.1.0", 0)

	p = setup(t)
	plant(p, records.ReleaseState{Latest: "v0.1.0", CheckedAt: popupDay.Add(9999 * time.Hour)})
	st := releaseRun(t, p, offline(env), "v0.1.0", popupDay)
	wantRelease(t, "checked in the future", st, "not_checked", "v0.1.0", 0)
	if st.Release.CheckedAt != "" {
		t.Errorf("a future date is passed on: %q", st.Release.CheckedAt)
	}
}

// Turned off, nothing is asked, nothing is kept, and the page says so: silence would read as "up to
// date". What was found before is not shown either, and is there again when it is turned on.
func TestReleaseCheckTurnedOff(t *testing.T) {
	p := setup(t)
	env, f := releaseEnv(t, "v0.2.0")
	releaseRun(t, p, env, "v0.1.0", popupDay)
	file := filepath.Join(p.State, "release.json")
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	pops := &fakePopups{result: popup.Shown}
	env.Popup, env.Settings.PopupNewVersion, env.Settings.UpdateCheck = pops.show, true, false
	for i, version := range []string{"v0.1.0", "v0.1.0", "182d15be03f3"} {
		st := releaseRun(t, p, env, version, popupDay.Add(time.Duration(i+2)*24*time.Hour))
		if *st.Release != (ReleaseStatus{State: "off"}) {
			t.Errorf("%s: %+v", version, *st.Release)
		}
	}
	if after, err := os.ReadFile(file); err != nil || string(after) != string(before) {
		t.Errorf("release.json changed: %v %s", err, after)
	}
	if f.asked != 1 || len(pops.asked) != 0 {
		t.Errorf("asked GitHub %d times, want only the 1 before; pop-ups %v", f.asked, toasts(pops))
	}
	if html := reportText(t, p); !strings.Contains(html, "The check for a newer PatchSeer is turned off in settings.json.") || strings.Contains(html, "v0.2.0") {
		t.Error("the page does not say that it is turned off, or still speaks of v0.2.0")
	}
	env.Settings.UpdateCheck = true
	wantRelease(t, "on again", releaseRun(t, p, env, "v0.1.0", popupDay.Add(10*24*time.Hour)), "newer", "v0.2.0", 0)
}
