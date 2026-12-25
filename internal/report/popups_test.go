package report

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/findings"
)

func TestReportSaysWhenAPopupWasNotShown(t *testing.T) {
	const again, off, setup, unchecked, allOff, policy, gaveUp = "A pop-up could not be shown; PatchSeer tries again at the next scan.", "Windows has pop-ups turned off for PatchSeer. To get them: Settings &gt; System &gt; Notifications &gt; PatchSeer.", "Pop-ups need one setup step: run patchseer install.", "could not check whether Windows", "Windows has all notifications turned off.", "does not allow pop-ups", "no longer tried"
	all := []string{again, off, setup, unchecked, allOff, policy, gaveUp}
	for _, c := range []struct{ urgent, weekly, want string }{
		{"failed", "idle", again}, {"pending", "idle", again}, {"shown", "failed", again}, {"turned_off", "idle", off},
		{"idle", "not_registered", setup}, {"unchecked", "unchecked", unchecked}, {"turned_off", "failed", off},
		{"all_turned_off", "idle", allOff}, {"idle", "blocked_by_policy", policy}, {"dropped", "idle", gaveUp},
		{"shown", "shown", ""}, {"idle", "idle", ""}, {"off", "off", ""}, {"practice", "practice", ""}, {"unsupported", "unsupported", ""},
		{"", "", ""}, {"PLANTED<b>", "", ""},
	} {
		in := base()
		in.Scan.PopupUrgent, in.Scan.PopupWeekly = c.urgent, c.weekly
		html := render(t, in)
		for _, line := range all {
			if line == c.want {
				mustContain(t, html, line)
			} else {
				mustNot(t, html, line)
			}
		}
		mustNot(t, html, "PLANTED")
	}
}

// `patchseer report` rebuilds the page from status.json, so the line must survive that too.
func TestPopupCodesAreReadFromTheStatusFile(t *testing.T) {
	var st statusFile
	if err := json.Unmarshal([]byte(`{"outcome": "ok", "popups": {"urgent": "failed", "weekly": "off", "new_version": "turned_off", "owed": 1}}`), &st); err != nil {
		t.Fatal(err)
	}
	if sc := st.scan(); sc.PopupUrgent != "failed" || sc.PopupWeekly != "off" || sc.PopupNewVersion != "turned_off" {
		t.Errorf("%+v", sc)
	}
}

// The weekly pop-up counts what the page shows under "Fix soon" and names a fix for.
func TestFixSoonProgramsCountsWhatThePageShows(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	rec := func(product string, tier findings.Tier, seen time.Time) *findings.Record {
		return &findings.Record{Finding: findings.Finding{Product: product, Tier: tier, Fixed: "2.0"}, FirstSeen: seen, LastSeen: seen}
	}
	aside := rec("C", findings.AffectsYou, now)
	aside.SetAside = &findings.SetAside{At: now.Add(-time.Hour)}
	open := rec("D", findings.Urgent, now)
	open.Urgent = &findings.UrgentItem{ID: "d", OpenedAt: now}
	noFix := rec("F", findings.AffectsYou, now)
	noFix.Fixed = ""
	// Windows is one program, whatever its cards call it.
	w1, w2 := rec("Windows 11 26H1", findings.AffectsYou, now), rec("Windows (windows11, x64)", findings.AffectsYou, now)
	w1.Item, w2.Item = "windows", "windows"
	if n := FixSoonPrograms(Input{Now: now, StoreOK: true, LastMatched: now, Store: findings.Store{"w1": w1, "w2": w2}}); n != 1 {
		t.Errorf("Windows counted %d times", n)
	}
	in := Input{Now: now, StoreOK: true, LastMatched: now, Store: findings.Store{
		"a1": rec("A", findings.AffectsYou, now), "a2": rec("A", findings.AffectsYou, now), "b": rec("B", findings.AffectsYou, now),
		"gone": rec("Old", findings.AffectsYou, now.Add(-24*time.Hour)), "w": rec("E", findings.Possibly, now), "c": aside, "d": open, "f": noFix, "nil": nil}}
	if n := FixSoonPrograms(in); n != 2 {
		t.Errorf("counted %d, want 2 (A and B)", n)
	}
	in.StoreOK = false
	if n := FixSoonPrograms(in); n != 0 {
		t.Errorf("an unreadable list counted %d", n)
	}
}

func TestReportSaysWhenTheNewVersionPopupWasNotShown(t *testing.T) {
	in := base()
	in.Scan.PopupUrgent, in.Scan.PopupWeekly, in.Scan.PopupNewVersion = "off", "idle", "failed"
	mustContain(t, render(t, in), "A pop-up could not be shown; PatchSeer tries again at the next scan.")
}
