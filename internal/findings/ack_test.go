package findings

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

// urgentAt is one urgent finding of "git" at the places given: "version" or "version|file".
func urgentAt(reason, fixed string, places ...string) Finding {
	return Finding{Advisory: "CVE-9", Item: "git", Reader: "programs", Tier: Urgent, Reason: reason,
		Installed: places[0], Fixed: fixed, Places: placesOf(fixed, places...), Inputs: []string{"kev"}}
}

// ackedStore holds f, found and acknowledged on day1 and already in a digest.
func ackedStore(t *testing.T, f Finding) (Store, *Record) {
	t.Helper()
	s := Store{}
	s.Apply(day1, []Finding{f}, never)
	if _, err := s.Ack(id("CVE-9", "git"), day1); err != nil {
		t.Fatal(err)
	}
	s.MarkInDigest()
	return s, s["CVE-9|git"]
}

const hours6 = 6 * time.Hour

func wantStays(t *testing.T, name string, s Store, at time.Time, f Finding) {
	t.Helper()
	c := s.Apply(at, []Finding{f}, never)
	r := s["CVE-9|git"]
	if !r.Acknowledged(at) || r.OpenUrgent(at) || c.Opened != 0 || c.AckEnded != 0 || !r.InDigest {
		t.Errorf("%s: it must stay acknowledged: %+v %+v", name, c, r.Urgent)
	}
}

func wantBack(t *testing.T, name string, s Store, at time.Time, f Finding, why string) {
	t.Helper()
	c := s.Apply(at, []Finding{f}, never)
	r := s["CVE-9|git"]
	from, got := r.Back(at)
	if !r.OpenUrgent(at) || r.Acknowledged(at) || c.Opened != 1 || c.AckEnded != 1 || !r.Urgent.OpenedAt.Equal(at) || r.InDigest {
		t.Errorf("%s: it must open again as news: %+v %+v", name, c, r.Urgent)
	}
	if got != why || !from.Equal(day1) {
		t.Errorf("%s: back because %q, from %v; want %q", name, got, from, why)
	}
}

func TestNewerUncomparableVersionStaysAcked(t *testing.T) { // Review Focus 1
	s, r := ackedStore(t, urgentAt(ReasonExploitedUnknown, "", "2.55.0"))
	wantStays(t, "first update", s, day1.Add(hours6), urgentAt(ReasonExploitedUnknown, "", "2.56.0"))
	wantStays(t, "second update", s, day1.Add(2*hours6), urgentAt(ReasonExploitedUnknown, "", "2.56.1"))
	if !reflect.DeepEqual(r.Urgent.AckPlaces, Places{"2.56.1": nil}) {
		t.Errorf("the next update is compared with this version: %+v", r.Urgent.AckPlaces)
	}
	s, _ = ackedStore(t, urgentAt(ReasonExploitedUnknown, "9.0", "8.8.1"))
	wantStays(t, "updated, the fix as known", s, day1.Add(hours6), urgentAt(ReasonExploitedUnknown, "9.0", "8.8.2"))
	s, _ = ackedStore(t, urgentAt(ReasonExploitedUnknown, "", "1.0|a", "1.0|b"))
	wantStays(t, "the same file, newer", s, day1.Add(hours6), urgentAt(ReasonExploitedUnknown, "", "1.1|a", "1.0|b"))
}

func TestTwoCopiesUpdatedTogetherStayAcked(t *testing.T) {
	s, _ := ackedStore(t, urgentAt(ReasonExploitedUnknown, "", "8.6", "9.5"))
	wantStays(t, "both updated", s, day1.Add(hours6), urgentAt(ReasonExploitedUnknown, "", "10.0", "8.7"))
}

// The version changed while it could not be compared: nobody has seen that one confirmed.
func TestConfirmedOnTheNewVersionReopens(t *testing.T) {
	s, _ := ackedStore(t, urgentAt(ReasonExploitedAffected, "", "1.0"))
	wantStays(t, "updated, not compared", s, day1.Add(hours6), urgentAt(ReasonExploitedUnknown, "", "1.1"))
	wantBack(t, "confirmed again", s, day1.Add(2*hours6), urgentAt(ReasonExploitedAffected, "", "1.1"), EndedWorse)
}

func TestTheSameFixSpelledTwiceIsOneFix(t *testing.T) {
	s, _ := ackedStore(t, urgentAt(ReasonExploitedAffected, "2.50.1", "2.50.0"))
	wantStays(t, "with a v", s, day1.Add(hours6), urgentAt(ReasonExploitedAffected, "v2.50.1", "2.50.0"))
	wantBack(t, "another fix", s, day1.Add(2*hours6), urgentAt(ReasonExploitedAffected, "v2.50.2", "2.50.0"), EndedFix)
}

// Two installs, one finding: what is known of the surer one is what the user reads.
func TestMergedFindingsTheSurerOneSpeaks(t *testing.T) {
	unsure, sure := urgentAt(ReasonExploitedUnknown, "9.0", "26.05"), urgentAt(ReasonExploitedAffected, "", "24.07")
	for _, found := range [][]Finding{{unsure, sure}, {sure, unsure}} {
		s := Store{}
		s.Apply(day1, found, never)
		if r := s["CVE-9|git"]; r.Reason != ReasonExploitedAffected || r.Installed != "24.07" || !reflect.DeepEqual(r.Places, Places{"26.05": {"9.0"}, "24.07": nil}) {
			t.Errorf("%+v", r.Finding)
		}
	}
}

func TestSecondCopyReopens(t *testing.T) { // Review Focus 2
	for _, second := range []string{"2.40.0", "2.57.0"} {
		s, _ := ackedStore(t, urgentAt(ReasonExploitedUnknown, "", "2.56.1"))
		wantBack(t, "second copy "+second, s, day1.Add(hours6), urgentAt(ReasonExploitedUnknown, "", "2.56.1", second), EndedCopy)
	}
	s, _ := ackedStore(t, urgentAt(ReasonExploitedUnknown, "", "2.56.1"))
	wantBack(t, "one updated, one new", s, day1.Add(hours6), urgentAt(ReasonExploitedUnknown, "", "2.57.0", "2.58.0"), EndedCopy)
	s, _ = ackedStore(t, urgentAt(ReasonExploitedUnknown, "", "1.0|a"))
	wantBack(t, "another file", s, day1.Add(hours6), urgentAt(ReasonExploitedUnknown, "", "1.1|b"), EndedCopy)
}

func TestOlderOrOddVersionReopens(t *testing.T) {
	for _, v := range []string{"2.40.0", "nightly"} {
		s, _ := ackedStore(t, urgentAt(ReasonExploitedUnknown, "", "2.56.1"))
		wantBack(t, v, s, day1.Add(hours6), urgentAt(ReasonExploitedUnknown, "", v), EndedCopy)
	}
}

func TestStillAffectedAfterAnUpdateReopens(t *testing.T) {
	s, _ := ackedStore(t, urgentAt(ReasonExploitedAffected, "17.14.48", "17.14.46"))
	wantBack(t, "updated, still affected", s, day1.Add(hours6), urgentAt(ReasonExploitedAffected, "17.14.48", "17.14.47"), EndedCopy)
}

func TestConfirmedReopens(t *testing.T) {
	s, _ := ackedStore(t, urgentAt(ReasonExploitedUnknown, "", "1.0"))
	wantBack(t, "confirmed", s, day1.Add(hours6), urgentAt(ReasonExploitedAffected, "", "1.0"), EndedWorse)
	s, _ = ackedStore(t, urgentAt(ReasonExploitedAffected, "", "1.0"))
	wantBack(t, "malicious", s, day1.Add(hours6), urgentAt(ReasonMalicious, "", "1.0"), EndedWorse)
}

func TestAckFixNamedReopens(t *testing.T) {
	s, _ := ackedStore(t, urgentAt(ReasonExploitedAffected, "", "8.8.1"))
	wantBack(t, "a fix is named", s, day1.Add(hours6), urgentAt(ReasonExploitedAffected, "8.8.9", "8.8.1"), EndedFix)
	s, _ = ackedStore(t, urgentAt(ReasonExploitedAffected, "8.8.9", "8.8.1"))
	wantBack(t, "another fix", s, day1.Add(hours6), urgentAt(ReasonExploitedAffected, "8.9.0", "8.8.1"), EndedFix)
	// A newer version that cannot be compared carries the fixes known for the old one.
	s, _ = ackedStore(t, urgentAt(ReasonExploitedUnknown, "9.0", "8.8.1"))
	wantBack(t, "updated, and another fix", s, day1.Add(hours6), urgentAt(ReasonExploitedUnknown, "9.1", "8.8.2"), EndedFix)
	none := urgentAt(ReasonExploitedAffected, "", "Windows 11 26H2")
	none.NoPatch = true
	s, _ = ackedStore(t, none)
	wantBack(t, "no patch, then one", s, day1.Add(hours6), urgentAt(ReasonExploitedAffected, "28000.2", "28000.1"), EndedFix)
}

func TestNinetyDaysBringItBackQuietly(t *testing.T) {
	found := urgentAt(ReasonExploitedUnknown, "", "2.56.1")
	s, r := ackedStore(t, found)
	end := day1.Add(AckFor)
	if !r.Acknowledged(end.Add(-time.Second)) || r.OpenUrgent(end.Add(-time.Second)) {
		t.Fatal("a second before day 90 it still holds")
	}
	if from, why := r.Back(end.Add(-time.Second)); why != "" || !from.IsZero() {
		t.Errorf("not back yet: %v %q", from, why)
	}
	if from, why := r.Back(end); !r.OpenUrgent(end) || why != EndedTime || !from.Equal(day1) {
		t.Errorf("day 90, no scan yet: open %v, %v %q", r.OpenUrgent(end), from, why)
	}
	c := s.Apply(end, []Finding{found}, never)
	from, why := r.Back(end)
	if c.Opened != 0 || c.AckEnded != 1 || !r.OpenUrgent(end) || !r.Urgent.OpenedAt.Equal(day1) || why != EndedTime || !from.Equal(day1) || r.InDigest {
		t.Fatalf("time alone is no news: %+v %+v", c, r.Urgent)
	}
	if c = s.Apply(end.Add(hours6), []Finding{found}, never); c.AckEnded != 0 || c.Opened != 0 {
		t.Errorf("it ends once: %+v", c)
	}
	if _, err := s.Ack(r.Urgent.ID, end.Add(hours6)); err != nil {
		t.Fatal(err)
	}
	if from, why = r.Back(end.Add(2 * hours6)); !r.Acknowledged(end.Add(2*hours6)) || why != "" || !from.IsZero() || !r.Urgent.BackFrom.IsZero() {
		t.Errorf("acknowledged again: %+v", r.Urgent)
	}
	// A change on day 90 is a change, not the calendar.
	s, _ = ackedStore(t, found)
	wantBack(t, "a second copy on day 90", s, end, urgentAt(ReasonExploitedUnknown, "", "2.56.1", "2.40.0"), EndedCopy)
}

func TestLessInformationKeepsTheAck(t *testing.T) { // Review Focus 4
	s, r := ackedStore(t, urgentAt(ReasonExploitedAffected, "2.0", "1.0|a", "1.0|b"))
	at := day1
	next := func() time.Time { at = at.Add(hours6); return at }
	wantStays(t, "fewer places", s, next(), urgentAt(ReasonExploitedAffected, "2.0", "1.0|a"))
	wantStays(t, "and back", s, next(), urgentAt(ReasonExploitedAffected, "2.0", "1.0|a", "1.0|b"))
	wantStays(t, "no fix known", s, next(), urgentAt(ReasonExploitedAffected, "", "1.0|a", "1.0|b"))
	wantStays(t, "not compared", s, next(), urgentAt(ReasonExploitedUnknown, "", "1.0|a", "1.0|b"))
	wantStays(t, "confirmed as before", s, next(), urgentAt(ReasonExploitedAffected, "2.0", "1.0|a", "1.0|b"))
	if c := s.Apply(next(), nil, never); c.AckEnded != 0 || !r.Acknowledged(at) {
		t.Errorf("a run without the finding: %+v", c)
	}
	lower := urgentAt(ReasonAffected, "2.0", "1.0|a", "1.0|b", "1.0|c")
	lower.Tier = AffectsYou
	if c := s.Apply(next(), []Finding{lower}, never); c.AckEnded != 0 || c.Opened != 0 || r.OpenUrgent(at) || r.Acknowledged(at) {
		t.Errorf("no longer urgent: its own section shows it: %+v", c)
	}
	at = next()
	c := s.Apply(at, []Finding{urgentAt(ReasonExploitedAffected, "2.0", "1.0|a", "1.0|b")}, never)
	if c.AckEnded != 0 || c.Opened != 0 || !r.Acknowledged(at) {
		t.Errorf("urgent again, nothing worse: %+v %+v", c, r.Urgent)
	}
}

// An acknowledgement that ran out on an item that is no longer urgent must not call it urgent, and
// must not keep quiet the day it is.
func TestLowerTierPastNinetyDays(t *testing.T) {
	s, r := ackedStore(t, urgentAt(ReasonExploitedAffected, "2.0", "1.0"))
	lower := urgentAt(ReasonAffected, "2.0", "1.0")
	lower.Tier = AffectsYou
	s.Apply(day1.Add(hours6), []Finding{lower}, never)
	end := day1.Add(AckFor)
	if r.OpenUrgent(end) || r.OpenUrgent(day1.Add(-time.Hour)) {
		t.Error("day 90 before a scan, or a clock set back: not urgent, so not open")
	}
	if c := s.Apply(end, []Finding{lower}, never); c.Opened != 0 || c.AckEnded != 0 || r.OpenUrgent(end) {
		t.Errorf("%+v %+v", c, r.Urgent)
	}
	if c := s.Apply(end.Add(hours6), []Finding{urgentAt(ReasonExploitedAffected, "2.0", "1.0")}, never); c.Opened != 1 || !r.OpenUrgent(end.Add(hours6)) {
		t.Errorf("urgent again is news: %+v %+v", c, r.Urgent)
	}
}

// oldStore is a findings.json from before acknowledgements remembered anything.
func oldStore(t *testing.T) (Store, *Record) {
	t.Helper()
	const old = `{"CVE-9|git":{"advisory":"CVE-9","item":"git","reader":"programs","tier":1,"reason":"exploited_version_unknown",
		"installed":"2.56.1","inputs":["kev"],"first_seen":"2026-10-21T07:00:00Z","last_seen":"2026-10-21T07:00:00Z","in_digest":true,
		"urgent":{"id":"0","opened_at":"2026-10-21T07:00:00Z","acked_at":"2026-10-21T07:00:00Z"}}}`
	var s Store
	if err := json.Unmarshal([]byte(old), &s); err != nil {
		t.Fatal(err)
	}
	return s, s["CVE-9|git"]
}

func TestOldAckLearnsItsPlacesQuietly(t *testing.T) { // Review Focus 3
	s, r := oldStore(t)
	wantStays(t, "the same finding", s, day1.Add(hours6), urgentAt(ReasonExploitedUnknown, "", "2.56.1"))
	if !reflect.DeepEqual(r.Urgent.AckPlaces, Places{"2.56.1": nil}) || r.Urgent.AckReason != ReasonExploitedUnknown || !r.Urgent.AckedAt.Equal(day1) {
		t.Errorf("it learns what the last scan stored, and keeps its date: %+v", r.Urgent)
	}
	s, _ = oldStore(t)
	wantBack(t, "a second copy in the very first run", s, day1.Add(hours6), urgentAt(ReasonExploitedUnknown, "", "2.56.1", "2.40.0"), EndedCopy)
}

func TestAckRemembersWhatItCovered(t *testing.T) {
	_, r := ackedStore(t, urgentAt(ReasonExploitedUnknown, "9.0", "8.8.1", "8.8.0"))
	if want := (Places{"8.8.1": {"9.0"}, "8.8.0": {"9.0"}}); !reflect.DeepEqual(r.Urgent.AckPlaces, want) || r.Urgent.AckReason != ReasonExploitedUnknown {
		t.Errorf("%+v", r.Urgent)
	}
}

func TestFutureAckIsOpen(t *testing.T) {
	found := urgentAt(ReasonExploitedUnknown, "", "2.56.1")
	s, r := ackedStore(t, found)
	r.Urgent.AckedAt = day1.Add(time.Hour)
	if open, acked := s.Open(day1); len(open) != 1 || len(acked) != 0 {
		t.Fatalf("a date nobody chose hides nothing: open %d, acknowledged %d", len(open), len(acked))
	}
	if _, why := r.Back(day1); why != EndedClock {
		t.Errorf("it must say why: %q", why)
	}
	// One scan with the clock set back must not wipe what the user decided.
	if c := s.Apply(day1, []Finding{found}, never); c.Opened != 0 || c.AckEnded != 0 || !r.OpenUrgent(day1) {
		t.Errorf("%+v %+v", c, r.Urgent)
	}
	if !r.Acknowledged(day1.Add(2 * time.Hour)) {
		t.Error("the clock is right again, so the acknowledgement holds again")
	}
}

func TestResolvedThenFoundAgainIsNew(t *testing.T) {
	found := urgentAt(ReasonExploitedUnknown, "", "2.56.1")
	s, r := ackedStore(t, found)
	s.Apply(day1.Add(hours6), nil, always)
	c := s.Apply(day1.Add(2*hours6), []Finding{found}, never)
	if _, why := r.Back(day1.Add(2 * hours6)); c.Opened != 1 || c.AckEnded != 0 || why != "" || !r.OpenUrgent(day1.Add(2*hours6)) {
		t.Fatalf("%+v %+v %q", c, r.Urgent, why)
	}
}
