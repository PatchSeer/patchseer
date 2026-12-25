package runner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/popup"
	"github.com/patchseer/patchseer/internal/sources"
	"github.com/patchseer/patchseer/internal/state"
)

// fakePopups stands in for Windows: it answers with result and keeps every pop-up it was given.
type fakePopups struct {
	result popup.Result
	ready  popup.Result
	asked  []popup.Toast
	before func()
}

func (f *fakePopups) show(_ context.Context, t popup.Toast) (popup.Result, error) {
	if f.before != nil {
		f.before()
	}
	f.asked = append(f.asked, t)
	if f.result != popup.Shown {
		return f.result, errors.New("planted")
	}
	return f.result, nil
}

// popupEnv is a scan with no network and no captured data: these tests plant the state themselves, so
// they run everywhere, the public copy included.
func popupEnv(t *testing.T) (Env, *fakePopups) {
	t.Helper()
	f := &fakePopups{result: popup.Shown}
	env := offline(Env{Readers: []inventory.Reader{fakeReader{inventory.Result{Reader: "programs", Present: true, Count: 1,
		Items: []inventory.Item{{Kind: inventory.KindProgram, Name: "A", Version: "1.0"}}}}},
		Clock: clockAt(popupDay), Sources: []sources.Source{{ID: "planted"}},
		Match: &MatchDeps{Loc: time.UTC, Getenv: func(string) string { return "" }}, Popup: f.show, PopupCheck: func() popup.Result { return f.ready }})
	env.Settings.PopupUrgent, env.Settings.PopupWeekly = true, true
	return env, f
}

var popupDay = time.Date(2026, 10, 16, 13, 0, 0, 0, time.UTC)

// clockAt is a run clock starting at start; wall and awake time advance together (no sleep).
func clockAt(start time.Time) Clock {
	w := start
	var a time.Duration
	return Clock{
		Now:   func() time.Time { t := w; w = w.Add(time.Second); return t },
		Awake: func() (time.Duration, error) { d := a; a += time.Second; return d, nil },
	}
}

func runAt(t *testing.T, p paths.Paths, env Env, at time.Time) Status {
	t.Helper()
	env.Clock = clockAt(at)
	st, err := RunWith(context.Background(), p, env, "test")
	if err != nil || st.Popups == nil {
		t.Fatalf("run: %v, popups %v", err, st.Popups)
	}
	return st
}

func offline(env Env) Env {
	env.NetworkUp = func(context.Context) bool { return false }
	return env
}

func wantPopups(t *testing.T, what string, st Status, urgent, weekly string, owed int) {
	t.Helper()
	if got := *st.Popups; got.Urgent != urgent || got.Weekly != weekly || got.Owed != owed {
		t.Errorf("%s: %+v, want urgent %s, weekly %s, owed %d", what, got, urgent, weekly, owed)
	}
}

func reportText(t *testing.T, p paths.Paths) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(p.Digest, "report.html"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// plantState writes a findings store and a delivery state by hand, for the scans that fetch nothing.
func plantState(t *testing.T, p paths.Paths, store findings.Store, d DeliveryState) {
	t.Helper()
	for name, v := range map[string]any{"findings.json": store, "delivery.json": d} {
		if err := state.WriteJSON(filepath.Join(p.State, name), v); err != nil {
			t.Fatal(err)
		}
	}
}

func urgentRecord(product, id string, opened time.Time) *findings.Record {
	return &findings.Record{Finding: findings.Finding{Tier: findings.Urgent, Product: product, Item: id, Advisory: "CVE-2026-1000"},
		FirstSeen: opened, LastSeen: opened, Urgent: &findings.UrgentItem{ID: id, OpenedAt: opened}}
}

func TestOpenItemsArePoppedOnce(t *testing.T) {
	p := setup(t)
	env, f := popupEnv(t)
	plantState(t, p, findings.Store{"a": urgentRecord("A", "u1", popupDay)}, DeliveryState{Popups: PopupState{FirstScan: popupDay}})
	for i := range 3 {
		runAt(t, p, offline(env), popupDay.Add(time.Duration(i+1)*6*time.Hour))
	}
	if len(f.asked) != 0 {
		t.Fatalf("an open item nothing owes popped up: %+v", f.asked)
	}
}

func TestItemsOpenedTogetherShareOnePopup(t *testing.T) {
	p := setup(t)
	env, f := popupEnv(t)
	store := findings.Store{"a1": urgentRecord("A", "u1", popupDay), "a2": urgentRecord("A", "u2", popupDay),
		"b": urgentRecord("B", "u3", popupDay), "c": urgentRecord("C", "u4", popupDay)}
	plantState(t, p, store, DeliveryState{Popups: PopupState{Owed: map[string]time.Time{"u1": popupDay, "u2": popupDay, "u3": popupDay, "u4": popupDay}}})
	runAt(t, p, offline(env), popupDay.Add(time.Hour))
	if len(f.asked) != 1 || f.asked[0].Title != "PatchSeer: 3 programs are under active attack" || !strings.Contains(f.asked[0].Body, "A, B and 1 more") {
		t.Fatalf("%+v", f.asked)
	}
}

// Nothing to show, but nothing could be: said before the day it matters.
func TestPopupsThatCouldNotBeShownAreReportedAhead(t *testing.T) {
	p := setup(t)
	env, f := popupEnv(t)
	f.ready = popup.NotRegistered
	st := runAt(t, p, offline(env), popupDay)
	wantPopups(t, "not registered", st, "not_registered", "not_registered", 0)
	if len(f.asked) != 0 || !strings.Contains(reportText(t, p), "run patchseer install") {
		t.Error("not said, or a pop-up was asked for")
	}
}

func TestResolvedOrAckedBeforeShownIsDropped(t *testing.T) {
	p := setup(t)
	env, f := popupEnv(t)
	acked, resolved := urgentRecord("A", "u1", popupDay), urgentRecord("B", "u2", popupDay)
	acked.Urgent.AckedAt, resolved.Urgent.ResolvedAt = popupDay.Add(time.Minute), popupDay.Add(time.Minute)
	plantState(t, p, findings.Store{"a": acked, "b": resolved}, DeliveryState{Popups: PopupState{Owed: map[string]time.Time{"u1": popupDay, "u2": popupDay, "gone": popupDay}}})
	wantPopups(t, "closed", runAt(t, p, offline(env), popupDay.Add(time.Hour)), "idle", "idle", 0)
	if len(f.asked) != 0 {
		t.Errorf("%+v", f.asked)
	}
}

// An acknowledgement that a change ended pops up; one that ran out is only listed again.
func TestAckThatEndedPopsUp(t *testing.T) {
	then := popupDay.Add(-findings.AckFor)
	acked := urgentRecord("A", "", then)
	acked.Reason, acked.Installed, acked.Item, acked.Reader = findings.ReasonExploitedUnknown, "1.0", "a", "programs"
	acked.Urgent.ID = findings.UrgentID(findings.Key(acked.Advisory, "a"))
	for _, c := range []struct {
		name   string
		places findings.Places
		owed   int
	}{{"90 days", nil, 0}, {"a second copy", findings.Places{"1.0": nil, "0.9": nil}, 1}} {
		acked.Urgent.AckedAt = then
		store := findings.Store{findings.Key(acked.Advisory, "a"): {Finding: acked.Finding, FirstSeen: then, LastSeen: then, Urgent: &findings.UrgentItem{ID: acked.Urgent.ID, OpenedAt: then}}}
		if _, err := store.Ack(acked.Urgent.ID, then); err != nil {
			t.Fatal(err)
		}
		f := acked.Finding
		f.Places = c.places
		store.Apply(popupDay, []findings.Finding{f}, func(findings.Record) bool { return false })
		if open, _ := store.Open(popupDay); len(open) != 1 {
			t.Fatalf("%s: open %d", c.name, len(open))
		}
		var s PopupState
		s.owe(store, popupDay)
		if len(s.Owed) != c.owed {
			t.Errorf("%s: %d pop-ups owed, want %d", c.name, len(s.Owed), c.owed)
		}
	}
}

// After 7 days an item is no longer owed, but never without a try in that very scan: the PC may have
// been off since the first one (review, 2026-12-23).
func TestOwedForSevenDaysIsTriedOnceMoreThenDropped(t *testing.T) {
	const gone = "not shown within 7 days"
	owed := DeliveryState{Popups: PopupState{Owed: map[string]time.Time{"u1": popupDay}}}
	store := findings.Store{"a": urgentRecord("A", "u1", popupDay)}
	noted := func(st Status) bool {
		return slices.ContainsFunc(st.Notes, func(n string) bool { return strings.Contains(n, gone) })
	}
	late := popupDay.AddDate(0, 0, 8)
	for _, c := range []struct {
		name    string
		at      time.Time
		result  popup.Result
		urgent  string
		owed    int
		dropped bool
	}{
		{"day 6, failed", popupDay.AddDate(0, 0, 6), popup.Failed, "failed", 1, false},
		{"day 8, shown", late, popup.Shown, "shown", 0, false},
		{"day 8, failed", late, popup.Failed, "dropped", 0, true},
		{"day 8, turned off", late, popup.TurnedOff, "turned_off", 0, true},
	} {
		p := setup(t)
		env, f := popupEnv(t)
		f.result = c.result
		plantState(t, p, store, owed)
		st := runAt(t, p, env, c.at)
		wantPopups(t, c.name, st, c.urgent, "idle", c.owed)
		if len(f.asked) != 1 || noted(st) != c.dropped {
			t.Errorf("%s: asked %d, notes %q", c.name, len(f.asked), st.Notes)
		}
		if c.urgent == "dropped" && !strings.Contains(reportText(t, p), "no longer tried") {
			t.Errorf("%s: the report does not say so", c.name)
		}
		st = runAt(t, p, env, c.at.Add(6*time.Hour))
		if want := 1 + c.owed; len(f.asked) != want {
			t.Errorf("%s: asked %d times by the next scan, want %d", c.name, len(f.asked), want)
		}
	}
}

func fixSoonStore(setAside bool) findings.Store {
	s := findings.Store{}
	for k, product := range map[string]string{"a": "A", "a2": "A", "b": "B"} {
		r := &findings.Record{Finding: findings.Finding{Tier: findings.AffectsYou, Product: product, Advisory: "CVE-2026-2000", Fixed: "2.0"}, FirstSeen: popupDay, LastSeen: popupDay}
		if setAside {
			r.SetAside = &findings.SetAside{At: popupDay}
		}
		s[k] = r
	}
	return s
}

func TestWeeklyOnlyWithFixSoonAndOncePerWeek(t *testing.T) {
	p := setup(t)
	env, f := popupEnv(t)
	env = offline(env)
	plantState(t, p, fixSoonStore(false), DeliveryState{LastMatched: popupDay})
	step := func(at time.Time, want int, weekly string) {
		t.Helper()
		st := runAt(t, p, env, at)
		if len(f.asked) != want || st.Popups.Weekly != weekly {
			t.Fatalf("%s: %d pop-ups, weekly %s; want %d, %s", at.Format("01-02 15:04"), len(f.asked), st.Popups.Weekly, want, weekly)
		}
	}
	day := func(n, hour int) time.Time { return time.Date(2026, 10, 16+n, hour, 0, 0, 0, time.UTC) }
	step(day(0, 13), 0, "idle") // the first scan starts the week
	step(day(6, 13), 0, "idle")
	step(day(8, 1), 0, "idle") // due, but at night
	step(day(8, 21), 0, "idle")
	step(day(8, 7), 1, "shown")
	if f.asked[0].Title != "PatchSeer: 2 programs need attention." {
		t.Errorf("%+v", f.asked[0])
	}
	step(day(14, 13), 1, "idle")
	f.result = popup.Failed
	step(day(15, 7), 2, "failed")
	f.result = popup.Shown
	step(day(15, 13), 3, "shown") // a failed one is tried again

	p2 := setup(t)
	plantState(t, p2, fixSoonStore(true), DeliveryState{LastMatched: popupDay, Popups: PopupState{FirstScan: popupDay}})
	n := len(f.asked)
	if st := runAt(t, p2, env, day(8, 13)); len(f.asked) != n || st.Popups.Weekly != "idle" {
		t.Error("a week in which everything is set aside popped up")
	}
}

// The weekly pop-up speaks of what can be fixed: a flaw with no fix named yet is no reason to nag.
func TestWeeklyLeavesOutWhatHasNoFix(t *testing.T) {
	p := setup(t)
	env, f := popupEnv(t)
	store := fixSoonStore(false)
	for _, r := range store {
		r.Fixed = ""
	}
	plantState(t, p, store, DeliveryState{LastMatched: popupDay, Popups: PopupState{FirstScan: popupDay}})
	wantPopups(t, "no fix", runAt(t, p, env, popupDay.AddDate(0, 0, 8)), "idle", "idle", 0)
	if len(f.asked) != 0 {
		t.Errorf("%+v", f.asked)
	}
}

// Malware is to be removed: the pop-up must never say to update it (review, 2026-12-23).
func TestAMaliciousItemIsNeverToldToUpdate(t *testing.T) {
	p := setup(t)
	env, f := popupEnv(t)
	bad := urgentRecord("Evil Coupon Helper", "u1", popupDay)
	bad.Reason = findings.ReasonMalicious
	owed := func(ids ...string) DeliveryState {
		d := DeliveryState{Popups: PopupState{Owed: map[string]time.Time{}}}
		for _, id := range ids {
			d.Popups.Owed[id] = popupDay
		}
		return d
	}
	plantState(t, p, findings.Store{"a": bad}, owed("u1"))
	runAt(t, p, env, popupDay.Add(time.Hour))
	if len(f.asked) != 1 || f.asked[0].Title != "PatchSeer: Evil Coupon Helper is flagged as malicious" || strings.Contains(f.asked[0].Title+f.asked[0].Body, "pdate") {
		t.Fatalf("%+v", f.asked)
	}
	// The same name flagged twice, once as malicious: that speaks.
	same := urgentRecord("Evil Coupon Helper", "u2", popupDay.Add(-time.Hour))
	plantState(t, p, findings.Store{"a": bad, "b": same}, owed("u1", "u2"))
	runAt(t, p, env, popupDay.Add(2*time.Hour))
	if len(f.asked) != 2 || f.asked[1] != f.asked[0] {
		t.Fatalf("%+v", f.asked)
	}
}

// "Update it now" is wrong for a flaw with no update; one update to install for the same program is enough for it.
func TestNoPatchItemIsNotToldToUpdate(t *testing.T) {
	open := func(recs ...*findings.Record) findings.Store {
		s := findings.Store{}
		for _, r := range recs {
			r.Product, r.Reader = "Windows 11 26H1", "windows"
			s[r.Urgent.ID] = r
		}
		return s
	}
	none, some := urgentRecord("w", "u1", popupDay), urgentRecord("w", "u2", popupDay)
	none.NoPatch = true
	owed := func() *PopupState { return &PopupState{Owed: map[string]time.Time{"u1": popupDay, "u2": popupDay}} }
	if got, _ := owed().owedPrograms(open(none), popupDay, true); len(got) != 1 || !got[0].NoPatch || got[0].Name != "Windows" {
		t.Errorf("no update out: %+v", got)
	}
	if got, _ := owed().owedPrograms(open(none, some), popupDay, true); len(got) != 1 || got[0].NoPatch {
		t.Errorf("one of two has an update: %+v", got)
	}
}

func TestPracticeNeverPopsUp(t *testing.T) {
	p, err := paths.Resolve(t.TempDir(), t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	env, f := popupEnv(t)
	wantPopups(t, "practice", runAt(t, p, env, popupDay), "practice", "practice", 0)
	if len(f.asked) != 0 {
		t.Errorf("%+v", f.asked)
	}
}

func TestInterruptedScanNeverPopsUp(t *testing.T) {
	p := setup(t)
	env, f := popupEnv(t)
	owed := DeliveryState{Popups: PopupState{Owed: map[string]time.Time{"u1": popupDay}}}
	plantState(t, p, findings.Store{"a": urgentRecord("A", "u1", popupDay)}, owed)
	env.Clock = fixedClock(time.Hour, time.Second)
	st, err := RunWith(context.Background(), p, env, "test")
	if err != nil || st.Outcome != "interrupted_by_sleep" || st.Popups == nil {
		t.Fatalf("%v %s", err, st.Outcome)
	}
	wantPopups(t, "interrupted", st, "pending", "idle", 1)
	if len(f.asked) != 0 {
		t.Errorf("%+v", f.asked)
	}
}

// With nothing owed, an interrupted scan still says that a pop-up could not be shown.
func TestInterruptedScanStillSaysWhenPopupsCannotBeShown(t *testing.T) {
	p := setup(t)
	env, f := popupEnv(t)
	f.ready = popup.NotRegistered
	env.Clock = fixedClock(time.Hour, time.Second)
	st, err := RunWith(context.Background(), p, env, "test")
	if err != nil || st.Outcome != "interrupted_by_sleep" || st.Popups == nil {
		t.Fatalf("%v %s", err, st.Outcome)
	}
	wantPopups(t, "interrupted", st, "not_registered", "not_registered", 0)
}

func TestAnUnreadableDeliveryFileIsNotOverwrittenByAPopup(t *testing.T) {
	p := setup(t)
	env, f := popupEnv(t)
	os.MkdirAll(p.State, 0o700)
	path := filepath.Join(p.State, "delivery.json")
	os.WriteFile(path, []byte("{broken"), 0o600)
	wantPopups(t, "unreadable", runAt(t, p, offline(env), popupDay), "failed", "failed", 0)
	if b, _ := os.ReadFile(path); string(b) != "{broken" || len(f.asked) != 0 {
		t.Errorf("delivery.json is now %q, asked %d", b, len(f.asked))
	}
	env.Settings.PopupUrgent = false
	wantPopups(t, "only weekly on", runAt(t, p, env, popupDay.Add(6*time.Hour)), "off", "failed", 0)
	if !strings.Contains(reportText(t, p), "pop-up could not be shown") {
		t.Error("the report does not say so")
	}
}
