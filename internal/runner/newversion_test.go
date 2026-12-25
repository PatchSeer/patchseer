package runner

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/popup"
	"github.com/patchseer/patchseer/internal/records"
	"github.com/patchseer/patchseer/internal/state"
)

// newVersionEnv is an offline scan with pop-ups this test can count; only the new-version kind is on.
func newVersionEnv(t *testing.T) (Env, *fakePopups) {
	t.Helper()
	env, _ := releaseEnv(t, "")
	pops := &fakePopups{result: popup.Shown}
	env.Popup, env.PopupCheck = pops.show, func() popup.Result { return pops.ready }
	env.Match = &MatchDeps{Loc: time.UTC, Getenv: func(string) string { return "" }}
	env.Settings.PopupUrgent, env.Settings.PopupWeekly, env.Settings.PopupNewVersion = false, false, true
	return offline(env), pops
}

// knownRelease plants what earlier checks found; the scans here are offline.
func knownRelease(t *testing.T, p paths.Paths, tag string, failed int) {
	t.Helper()
	rs := records.ReleaseState{Latest: tag, CheckedAt: popupDay.Add(-time.Hour), FailedRuns: failed}
	if err := state.WriteJSON(filepath.Join(p.State, "release.json"), rs); err != nil {
		t.Fatal(err)
	}
}

func toasts(f *fakePopups) (titles []string) {
	for _, a := range f.asked {
		titles = append(titles, a.Title)
	}
	return titles
}

func wantNewVersion(t *testing.T, what string, st Status, code string, f *fakePopups, shown int) {
	t.Helper()
	if st.Popups.NewVersion != code || len(f.asked) != shown {
		t.Errorf("%s: %q after %v, want %q after %d pop-ups", what, st.Popups.NewVersion, toasts(f), code, shown)
	}
}

func TestOnePopupPerNewVersion(t *testing.T) {
	p := setup(t)
	env, f := newVersionEnv(t)
	plantState(t, p, findings.Store{}, DeliveryState{})
	knownRelease(t, p, "v0.2.0", 0)
	wantNewVersion(t, "first", releaseRun(t, p, env, "v0.1.0", popupDay), "shown", f, 1)
	if want := popup.VersionToast("v0.2.0", filepath.Join(p.Digest, "report.html")); f.asked[0] != want {
		t.Errorf("%+v, want %+v", f.asked[0], want)
	}
	for i := range 8 {
		wantNewVersion(t, "again", releaseRun(t, p, env, "v0.1.0", popupDay.Add(time.Duration(i+1)*6*time.Hour)), "idle", f, 1)
	}
	knownRelease(t, p, "v0.3.0", 0)
	wantNewVersion(t, "the next version", releaseRun(t, p, env, "v0.1.0", popupDay.Add(72*time.Hour)), "shown", f, 2)
	knownRelease(t, p, "v0.2.0", 0) // v0.3.0 was taken back
	wantNewVersion(t, "one already told", releaseRun(t, p, env, "v0.1.0", popupDay.Add(96*time.Hour)), "idle", f, 2)
}

func TestNewVersionPopupWaitsForTheDay(t *testing.T) {
	for hour, code := range map[int]string{1: "idle", 6: "idle", 7: "shown", 20: "shown", 21: "idle"} {
		p := setup(t)
		env, f := newVersionEnv(t)
		plantState(t, p, findings.Store{}, DeliveryState{})
		knownRelease(t, p, "v0.2.0", 0)
		at := time.Date(2026, 10, 16, hour, 0, 0, 0, time.UTC)
		if st := releaseRun(t, p, env, "v0.1.0", at); st.Popups.NewVersion != code {
			t.Errorf("%02d:00: %q after %v, want %q", hour, st.Popups.NewVersion, toasts(f), code)
		}
	}
}

func TestNewVersionPopupIsTriedUntilWindowsTakesIt(t *testing.T) {
	p := setup(t)
	env, f := newVersionEnv(t)
	plantState(t, p, findings.Store{}, DeliveryState{})
	knownRelease(t, p, "v0.2.0", 2) // later checks failed: the version is still out
	f.result = popup.Failed
	wantNewVersion(t, "refused", releaseRun(t, p, env, "v0.1.0", popupDay), "failed", f, 1)
	f.result = popup.Shown
	wantNewVersion(t, "taken", releaseRun(t, p, env, "v0.1.0", popupDay.Add(24*time.Hour)), "shown", f, 2)
	wantNewVersion(t, "done", releaseRun(t, p, env, "v0.1.0", popupDay.Add(48*time.Hour)), "idle", f, 2)
}

func TestNoNewVersionPopup(t *testing.T) {
	for name, c := range map[string]struct {
		running, latest string
		failed          int
		change          func(*Env, *paths.Paths)
		code            string
	}{
		"current":            {"v0.2.0", "v0.2.0", 0, nil, "idle"},
		"never answered":     {"v0.1.0", "", 3, nil, "idle"},
		"current, failing":   {"v0.2.0", "v0.2.0", 3, nil, "idle"},
		"own build":          {"182d15be03f3", "v0.2.0", 0, nil, "idle"},
		"turned off":         {"v0.1.0", "v0.2.0", 0, func(e *Env, _ *paths.Paths) { e.Settings.PopupNewVersion = false }, "off"},
		"practice":           {"v0.1.0", "v0.2.0", 0, func(_ *Env, p *paths.Paths) { p.Practice = true }, "practice"},
		"no check this scan": {"v0.1.0", "v0.2.0", 0, func(e *Env, _ *paths.Paths) { e.Release = nil }, "idle"},
	} {
		p := setup(t)
		env, f := newVersionEnv(t)
		plantState(t, p, findings.Store{}, DeliveryState{})
		knownRelease(t, p, c.latest, c.failed)
		if c.change != nil {
			c.change(&env, &p)
		}
		st, err := RunWith(t.Context(), p, env, c.running)
		if err != nil {
			t.Fatal(name, err)
		}
		wantNewVersion(t, name, st, c.code, f, 0)
	}
}

// An urgent item speaks first, and both are shown: neither takes the other's place.
func TestNewVersionPopupComesAfterTheUrgentOne(t *testing.T) {
	p := setup(t)
	env, f := newVersionEnv(t)
	env.Settings.PopupUrgent = true
	plantState(t, p, findings.Store{"a": urgentRecord("A", "u1", popupDay)},
		DeliveryState{Popups: PopupState{FirstScan: popupDay, Owed: map[string]time.Time{"u1": popupDay}}})
	knownRelease(t, p, "v0.2.0", 0)
	st := releaseRun(t, p, env, "v0.1.0", popupDay)
	wantPopups(t, "both", st, "shown", "off", 0)
	wantNewVersion(t, "both", st, "shown", f, 2)
	if got := toasts(f); len(got) != 2 || got[0] != "PatchSeer: A is under active attack" || got[1] != "PatchSeer v0.2.0 is out" {
		t.Errorf("%v", got)
	}
}

// With the other two turned off, Windows is still asked whether this one could be shown.
func TestWindowsIsAskedForTheNewVersionPopupAlone(t *testing.T) {
	p := setup(t)
	env, f := newVersionEnv(t)
	plantState(t, p, findings.Store{}, DeliveryState{})
	knownRelease(t, p, "v0.1.0", 0)
	f.ready = popup.TurnedOff
	wantNewVersion(t, "turned off in Windows", releaseRun(t, p, env, "v0.1.0", popupDay), "turned_off", f, 0)
}

// A version published by mistake and taken back must not silence the ones after it.
func TestATakenBackVersionDoesNotSilenceLaterOnes(t *testing.T) {
	p := setup(t)
	env, f := newVersionEnv(t)
	plantState(t, p, findings.Store{}, DeliveryState{})
	for i, c := range []struct {
		latest, code string
		shown        int
	}{{"v10.0.0", "shown", 1}, {"v0.2.0", "idle", 1}, {"v0.2.0", "idle", 1}, {"v0.3.0", "shown", 2}, {"v0.3.0", "idle", 2}} {
		knownRelease(t, p, c.latest, 0)
		wantNewVersion(t, c.latest, releaseRun(t, p, env, "v0.1.0", popupDay.Add(time.Duration(i)*24*time.Hour)), c.code, f, c.shown)
	}
}
