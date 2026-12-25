package findings

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

// soonStore is a store holding one scan's AffectsYou findings, found on day1.
func soonStore(fs ...Finding) Store {
	s := Store{}
	s.Apply(day1, fs, never)
	return s
}

func soon(adv, item, installed, fixed string, places ...string) Finding {
	return Finding{Advisory: adv, Item: item, Reader: "programs", Tier: AffectsYou, Reason: ReasonAffected,
		Installed: installed, Fixed: fixed, Places: placesOf(fixed, places...)}
}

func placesOf(fixed string, where ...string) Places {
	if len(where) == 0 {
		return nil
	}
	p := Places{}
	for _, w := range where {
		p.Add(w, fixed)
	}
	return p
}

func id(adv, item string) string { return UrgentID(Key(adv, item)) }

// asided is a one-finding store with that finding set aside on day1.
func asided(t *testing.T, f Finding) (Store, *Record) {
	t.Helper()
	s := soonStore(f)
	if _, err := s.SetAside([]string{id(f.Advisory, f.Item)}, "checked", day1); err != nil {
		t.Fatal(err)
	}
	return s, s[Key(f.Advisory, f.Item)]
}

func TestSetAsideAndBringBack(t *testing.T) {
	s := soonStore(soon("CVE-1", "a", "1.0", "2.0", "1.0|x"), soon("CVE-2", "b", "3.0", ""))
	got, err := s.SetAside([]string{id("CVE-1", "a"), id("CVE-2", "b")}, "my reason", day1)
	if err != nil || len(got) != 2 {
		t.Fatalf("%v, %d records", err, len(got))
	}
	a, b := s[Key("CVE-1", "a")], s[Key("CVE-2", "b")]
	if !a.IsSetAside(day1) || !b.IsSetAside(day1) {
		t.Fatal("not set aside")
	}
	if want := (&SetAside{At: day1, Why: "my reason", Places: Places{"1.0|x": {"2.0"}}}); !reflect.DeepEqual(a.SetAside, want) {
		t.Errorf("a: %+v, want %+v", a.SetAside, want)
	}
	if !reflect.DeepEqual(b.SetAside.Places, Places{"3.0": nil}) {
		t.Errorf("b with no places remembers its installed version: %+v", b.SetAside)
	}
	if n := s.CountSetAside(day1, day1); n != 2 {
		t.Errorf("counted %d", n)
	}
	if n := s.CountSetAside(day1, day1.Add(time.Hour)); n != 0 {
		t.Errorf("counted %d not seen since", n)
	}
	if _, err := s.BringBack([]string{id("CVE-1", "a")}, day1); err != nil {
		t.Fatal(err)
	}
	if a.SetAside != nil || !b.IsSetAside(day1) {
		t.Error("only a comes back")
	}
	if _, err := s.BringBack([]string{id("CVE-1", "a")}, day1); err == nil {
		t.Error("bringing back one that is not set aside must be refused")
	}
}

// A flaw with no fix is placed by its Windows release, and the CVE's own document by build: when the
// fix comes, the card says so, not "another version or copy".
func TestNoPatchReturnsBecauseAFixIsNamed(t *testing.T) {
	none := soon("ADV1", "windows", "28000.1", "", "Windows 11 26H1")
	none.NoPatch, none.Aliases = true, []string{"CVE-1"}
	for _, c := range []struct {
		noPatch bool
		want    string
	}{{true, EndedFix}, {false, EndedCopy}} {
		none.NoPatch = c.noPatch
		s, _ := asided(t, none)
		s.Apply(day1.Add(time.Hour), []Finding{soon("CVE-1", "windows", "28000.1", "28000.2")}, never)
		if r := s[Key("CVE-1", "windows")]; r == nil || r.SetAside.Ended != c.want {
			t.Errorf("no patch %v: %+v, want %q", c.noPatch, r, c.want)
		}
	}
}

// You acknowledged a flaw because there was nothing to install. Once there is, that is news: an
// exploited one opens again, and any card goes to the digest again.
func TestAFixAfterNoPatchIsNews(t *testing.T) {
	none := soon("ADV1", "windows", "28000.1", "", "Windows 11 26H1")
	none.NoPatch, none.Aliases, none.Tier, none.Reason = true, []string{"CVE-1"}, Urgent, ReasonExploitedAffected
	s := soonStore(none)
	r := s[Key("ADV1", "windows")]
	r.Urgent.AckedAt, r.InDigest = day1, true
	fixed := none
	fixed.Advisory, fixed.Aliases, fixed.NoPatch, fixed.Fixed = "CVE-1", nil, false, "28000.2"
	later := day1.Add(40 * 24 * time.Hour)
	c := s.Apply(later, []Finding{fixed}, never)
	r = s[Key("CVE-1", "windows")]
	if open, _ := s.Open(later); c.Opened != 1 || len(open) != 1 || !r.Urgent.OpenedAt.Equal(later) || !r.Urgent.AckedAt.IsZero() || r.InDigest {
		t.Fatalf("%+v %+v", c, r)
	}
	r.InDigest = true
	r.Urgent.AckedAt = later
	if c := s.Apply(later.Add(time.Hour), []Finding{fixed}, never); c.Opened != 0 || !r.InDigest {
		t.Errorf("acknowledged again, nothing new: %+v %+v", c, r)
	}
	// Not acknowledged: the item simply stays open, with its date.
	s = soonStore(none)
	if c := s.Apply(later, []Finding{fixed}, never); c.Opened != 0 || !s[Key("CVE-1", "windows")].Urgent.OpenedAt.Equal(day1) {
		t.Errorf("open all along: %+v", c)
	}
}

func TestSetAsideRefusesTheWholeList(t *testing.T) {
	urgent := soon("CVE-3", "c", "1", "2")
	urgent.Tier, urgent.Reason = Urgent, ReasonExploitedAffected
	maybe := soon("CVE-4", "d", "1", "")
	maybe.Tier, maybe.Reason = Possibly, ReasonNotComparable
	s := soonStore(soon("CVE-1", "a", "1", "2"), urgent, maybe)
	good := id("CVE-1", "a")
	for _, bad := range []string{"00000000", id("CVE-3", "c"), id("CVE-4", "d")} {
		got, err := s.SetAside([]string{good, bad}, "", day1)
		if err == nil || len(got) != 0 || !strings.Contains(err.Error(), bad) {
			t.Errorf("%s: %v, %v", bad, got, err)
		}
		if s[Key("CVE-1", "a")].SetAside != nil {
			t.Fatalf("%s: the good one was set aside although the list was refused", bad)
		}
	}
	if _, err := s.SetAside([]string{id("CVE-3", "c")}, "", day1); err == nil || !strings.Contains(err.Error(), "ack") {
		t.Errorf("an urgent item's refusal names ack: %v", err)
	}
	if _, err := s.SetAside(nil, "", day1); err == nil {
		t.Error("an empty list must be refused")
	}
	// Bringing back is all or nothing too.
	if _, err := s.SetAside([]string{good}, "", day1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BringBack([]string{good, "00000000"}, day1); err == nil || s[Key("CVE-1", "a")].SetAside == nil {
		t.Errorf("a refused list brought one back: %v", err)
	}
}

func TestNothingChangedKeepsIt(t *testing.T) {
	f := soon("CVE-1", "a", "1.0", "2.0", "1.0|x")
	s, r := asided(t, f)
	for i := 1; i <= 3; i++ {
		now := day1.Add(time.Duration(i) * 6 * time.Hour)
		if c := s.Apply(now, []Finding{f}, never); c.Returned != 0 || !r.IsSetAside(now) {
			t.Fatalf("scan %d: %+v %+v", i, c, r.SetAside)
		}
	}
}

func TestUrgentEndsIt(t *testing.T) {
	f := soon("CVE-1", "a", "1.0", "2.0")
	s, r := asided(t, f)
	s.MarkInDigest()
	f.Tier, f.Reason = Urgent, ReasonExploitedAffected
	now := day1.Add(6 * time.Hour)
	c := s.Apply(now, []Finding{f}, never)
	if r.IsSetAside(now) || r.SetAside.Ended != EndedUrgent || !r.SetAside.EndedAt.Equal(now) || c.Returned != 1 {
		t.Errorf("%+v %+v", c, r.SetAside)
	}
	if c.Opened != 1 || r.Urgent == nil || r.InDigest {
		t.Errorf("no urgent item: %+v, in digest %v", c, r.InDigest)
	}
	// Back to AffectsYou later: an ended set-aside stays ended.
	f.Tier = AffectsYou
	if c := s.Apply(now.Add(time.Hour), []Finding{f}, never); c.Returned != 0 || r.IsSetAside(now.Add(time.Hour)) {
		t.Errorf("an ended set-aside hid the finding again: %+v", r.SetAside)
	}
}

func TestAnotherCopyEndsIt(t *testing.T) {
	for _, c := range []struct {
		name          string
		before, after Finding
	}{
		{"a second project", soon("CVE-1", "pkg:npm:x", "1.0", "", "1.0|a"), soon("CVE-1", "pkg:npm:x", "1.0", "", "1.0|a", "1.0|b")},
		{"one project swapped for another", soon("CVE-1", "pkg:npm:x", "1.0", "", "1.0|a"), soon("CVE-1", "pkg:npm:x", "1.0", "", "1.0|b")},
		{"another version of a program", soon("CVE-1", "program:p", "3.14.11", ""), soon("CVE-1", "program:p", "3.14.12", "")},
	} {
		s, r := asided(t, c.before)
		s.MarkInDigest()
		now := day1.Add(6 * time.Hour)
		if ch := s.Apply(now, []Finding{c.after}, never); ch.Returned != 1 || r.IsSetAside(now) || r.SetAside.Ended != EndedCopy || r.InDigest {
			t.Errorf("%s: %+v %+v in digest %v", c.name, ch, r.SetAside, r.InDigest)
		}
	}
}

func TestANamedFixEndsIt(t *testing.T) {
	for _, c := range [][2]string{{"", "8.30.2"}, {"3.16.0", "3.14.12"}} {
		s, r := asided(t, soon("CVE-1", "a", "1.0", c[0]))
		now := day1.Add(6 * time.Hour)
		if ch := s.Apply(now, []Finding{soon("CVE-1", "a", "1.0", c[1])}, never); ch.Returned != 1 || r.SetAside.Ended != EndedFix {
			t.Errorf("%q then %q: %+v %+v", c[0], c[1], ch, r.SetAside)
		}
	}
}

func TestNinetyDaysEndIt(t *testing.T) {
	f := soon("CVE-1", "a", "1.0", "2.0")
	s, r := asided(t, f)
	end := day1.Add(90 * 24 * time.Hour)
	if !r.IsSetAside(end.Add(-time.Second)) || r.IsSetAside(end) {
		t.Error("it must end at 90 days, with no scan needed")
	}
	if c := s.Apply(end, []Finding{f}, never); c.Returned != 1 || r.SetAside.Ended != EndedTime {
		t.Errorf("%+v %+v", c, r.SetAside)
	}
}

// A source that failed, or said less this run, is not a change in what was checked.
func TestLessInformationDoesNotEndIt(t *testing.T) {
	full := soon("CVE-1", "pkg:npm:x", "1.0", "2.0", "1.0|a", "1.0|b")
	fewer := soon("CVE-1", "pkg:npm:x", "1.0", "2.0", "1.0|b")
	noFix := soon("CVE-1", "pkg:npm:x", "1.0", "", "1.0|a", "1.0|b")
	maybe := full
	maybe.Tier, maybe.Reason = Possibly, ReasonNotComparable
	for name, f := range map[string][]Finding{"fewer copies": {fewer}, "no fix named": {noFix}, "not found": nil, "only possibly": {maybe}} {
		s, r := asided(t, full)
		now := day1.Add(6 * time.Hour)
		if c := s.Apply(now, f, never); c.Returned != 0 {
			t.Errorf("%s: %+v", name, c)
		}
		now = now.Add(6 * time.Hour)
		if c := s.Apply(now, []Finding{full}, never); c.Returned != 0 || !r.IsSetAside(now) {
			t.Errorf("%s, then found in full again: %+v %+v", name, c, r.SetAside)
		}
	}
	// While it is only "possibly", it is not hidden: it shows in Watching.
	s, r := asided(t, full)
	s.Apply(day1.Add(time.Hour), []Finding{maybe}, never)
	if r.IsSetAside(day1.Add(time.Hour)) {
		t.Error("a possibly finding is never set aside")
	}
}

func TestFutureDateIsNotSetAside(t *testing.T) {
	_, r := asided(t, soon("CVE-1", "a", "1.0", "2.0"))
	r.SetAside.At = day1.Add(time.Hour)
	if r.IsSetAside(day1) {
		t.Error("a date in the future hid a finding")
	}
}

func TestMergedFindingsKeepBothPlaces(t *testing.T) {
	s := soonStore(soon("CVE-1", "program:python", "3.14.11", ""), soon("CVE-1", "program:python", "3.13.9", ""))
	if got := s[Key("CVE-1", "program:python")].Places; !reflect.DeepEqual(got, Places{"3.13.9": nil, "3.14.11": nil}) {
		t.Errorf("two installs: %v", got)
	}
	s = soonStore(soon("CVE-1", "pkg:npm:x", "1.0", "", "1.0|a"), soon("CVE-1", "pkg:npm:x", "2.0", "", "2.0|b"))
	if got := s[Key("CVE-1", "pkg:npm:x")].Places; !reflect.DeepEqual(got, Places{"1.0|a": nil, "2.0|b": nil}) {
		t.Errorf("two copies: %v", got)
	}
	s = soonStore(soon("CVE-1", "a", "1.0", ""), soon("CVE-1", "a", "1.0", ""))
	if got := s[Key("CVE-1", "a")].Places; len(got) != 0 {
		t.Errorf("one install found twice: %v", got)
	}
}

func TestDigestLeavesOutSetAside(t *testing.T) {
	f := soon("CVE-1", "a", "1.0", "2.0")
	s, _ := asided(t, f)
	if a, p := s.ForDigest(day1); len(a)+len(p) != 0 {
		t.Errorf("set aside before its first digest, and listed: %v %v", items(a), items(p))
	}
	f.Fixed = "1.5"
	now := day1.Add(6 * time.Hour)
	s.Apply(now, []Finding{f}, never)
	if a, _ := s.ForDigest(now); len(a) != 1 {
		t.Errorf("it came back and is not listed: %v", items(a))
	}
}

func TestAnOldStoreStillLoads(t *testing.T) {
	var s Store
	if err := json.Unmarshal([]byte(`{"CVE-1|a":{"advisory":"CVE-1","item":"a","tier":2,"reason":"affected","first_seen":"2026-10-21T07:00:00Z","last_seen":"2026-10-21T07:00:00Z"}}`), &s); err != nil {
		t.Fatal(err)
	}
	if r := s["CVE-1|a"]; r == nil || r.SetAside != nil || r.IsSetAside(day1) {
		t.Errorf("%+v", r)
	}
	b, _ := json.Marshal(s)
	if strings.Contains(string(b), "set_aside") || strings.Contains(string(b), "places") {
		t.Errorf("a record that is not set aside writes nothing new: %s", b)
	}
}

// An item still listed under "Fix now" (a run without its sources cannot resolve it) is ack's.
func TestOpenUrgentItemIsNotSetAside(t *testing.T) {
	f := soon("CVE-1", "a", "1.0", "2.0")
	f.Tier, f.Reason = Urgent, ReasonExploitedAffected
	s := soonStore(f)
	f.Tier, f.Reason = AffectsYou, ReasonAffected
	s.Apply(day1.Add(time.Hour), []Finding{f}, never)
	r := s[Key("CVE-1", "a")]
	if r.Tier != AffectsYou || r.Urgent == nil || !r.Urgent.ResolvedAt.IsZero() {
		t.Fatalf("not held open: %+v %+v", r.Tier, r.Urgent)
	}
	if _, err := s.SetAside([]string{id("CVE-1", "a")}, "", day1); err == nil || !strings.Contains(err.Error(), "ack") {
		t.Errorf("%v", err)
	}
}

// Two installs share one finding: a fix named for the second must be seen although the first's is
// the one shown (the final review, I1), and losing one of them names no fix.
func TestAFixForTheSecondInstallEndsIt(t *testing.T) {
	two := func(first, second string) []Finding {
		return []Finding{soon("CVE-1", "program:python", "3.13.9", first), soon("CVE-1", "program:python", "3.14.11", second)}
	}
	set := func() (Store, *Record) {
		s := soonStore(two("3.16.0", "3.16.0")...)
		if _, err := s.SetAside([]string{id("CVE-1", "program:python")}, "", day1); err != nil {
			t.Fatal(err)
		}
		return s, s[Key("CVE-1", "program:python")]
	}
	now := day1.Add(6 * time.Hour)
	s, r := set()
	s.Apply(now, two("3.16.0", "3.14.12"), never)
	if r.SetAside.Ended != EndedFix {
		t.Errorf("a fix for the second install: %+v", r.SetAside)
	}
	s, r = set()
	s.Apply(now, two("3.16.0", "3.16.0")[1:], never)
	if !r.IsSetAside(now) {
		t.Errorf("the first install is gone: %+v", r.SetAside)
	}
	// Swapped in the list, nothing changed.
	s, r = set()
	s.Apply(now, []Finding{two("", "3.16.0")[1], two("3.16.0", "")[0]}, never)
	if !r.IsSetAside(now) {
		t.Errorf("the order changed: %+v", r.SetAside)
	}
}

// A copy with its own fix goes away: the other's fix, checked too, is not news.
func TestFixingOneCopyIsNotAFixNamed(t *testing.T) {
	a, b := soon("CVE-1", "pkg:PyPI:x", "8.4.2", "8.4.3", "8.4.2|a"), soon("CVE-1", "pkg:PyPI:x", "9.1.1", "9.1.2", "9.1.1|b")
	s := soonStore(a, b)
	if _, err := s.SetAside([]string{id("CVE-1", "pkg:PyPI:x")}, "", day1); err != nil {
		t.Fatal(err)
	}
	now := day1.Add(6 * time.Hour)
	if c := s.Apply(now, []Finding{b}, never); c.Returned != 0 {
		t.Errorf("%+v", s[Key("CVE-1", "pkg:PyPI:x")].SetAside)
	}
}

// An install only possibly affected was not what the card said: confirmed later, it is news (I4).
func TestAPossiblyInstallIsNotChecked(t *testing.T) {
	sure, maybe := soon("CVE-1", "program:p", "3.13.9", ""), soon("CVE-1", "program:p", "3.14.11", "")
	maybe.Tier, maybe.Reason = Possibly, ReasonNotComparable
	for name, found := range map[string][]Finding{"sure first": {sure, maybe}, "maybe first": {maybe, sure}} {
		s := soonStore(found...)
		r := s[Key("CVE-1", "program:p")]
		if _, err := s.SetAside([]string{id("CVE-1", "program:p")}, "", day1); err != nil {
			t.Fatal(err)
		}
		now := day1.Add(6 * time.Hour)
		if c := s.Apply(now, found, never); c.Returned != 0 {
			t.Errorf("%s, unchanged: %+v", name, r.SetAside)
		}
		confirmed := maybe
		confirmed.Tier, confirmed.Reason = AffectsYou, ReasonAffected
		if s.Apply(now.Add(time.Hour), []Finding{confirmed}, never); r.SetAside.Ended != EndedCopy {
			t.Errorf("%s, then confirmed: %+v", name, r.SetAside)
		}
	}
}

// A date in the future hides nothing now, and must not begin to when it arrives (M1).
func TestAFutureDateNeverBeginsToHide(t *testing.T) {
	f := soon("CVE-1", "a", "1.0", "2.0")
	s, r := asided(t, f)
	r.SetAside.At = day1.Add(48 * time.Hour)
	s.Apply(day1.Add(6*time.Hour), []Finding{f}, never)
	if r.IsSetAside(day1.Add(72 * time.Hour)) {
		t.Errorf("%+v", r.SetAside)
	}
}

func TestSetAsideAgainKeepsTheReason(t *testing.T) { // M2
	s, r := asided(t, soon("CVE-1", "a", "1.0", "2.0"))
	later := day1.Add(24 * time.Hour)
	if _, err := s.SetAside([]string{id("CVE-1", "a")}, "", later); err != nil || r.SetAside.Why != "checked" || !r.SetAside.At.Equal(later) {
		t.Errorf("%v %+v", err, r.SetAside)
	}
	if s.SetAside([]string{id("CVE-1", "a")}, "a new one", later); r.SetAside.Why != "a new one" {
		t.Errorf("%+v", r.SetAside)
	}
}

// The code changes when what would be set aside changes, and only then.
func TestShownFollowsWhatIsAffected(t *testing.T) {
	base := func() []*Record {
		return []*Record{{Finding: soon("CVE-1", "a", "1.0", "", "1.0|x", "1.0|y")}, {Finding: soon("CVE-2", "b", "1", "2")}}
	}
	want := Shown(base())
	if len(want) != 8 || Shown(base()) != want {
		t.Fatalf("%q", want)
	}
	b, _ := json.Marshal(base())
	var read []*Record
	if err := json.Unmarshal(b, &read); err != nil || Shown(read) != want {
		t.Errorf("%v: the code changed on its way through the file", err)
	}
	for name, change := range map[string]func([]*Record){
		"a copy":  func(r []*Record) { r[0].Places.Add("1.0|z", "") },
		"a fix":   func(r []*Record) { r[1].Fixed = "1.5" },
		"version": func(r []*Record) { r[1].Installed = "1.1" },
		"another": func(r []*Record) { r[1].Advisory = "CVE-3" },
	} {
		recs := base()
		if change(recs); Shown(recs) == want {
			t.Errorf("%s changed and the code did not", name)
		}
	}
}

// A run that could not read a version, or could only say "possibly", learned less.
func TestAnUnknownVersionOrAPossiblyRunEndsNothing(t *testing.T) {
	unknown := soon("CVE-1", "a", "", "")
	maybe := soon("CVE-1", "a", "9.9", "")
	maybe.Tier, maybe.Reason = Possibly, ReasonNotComparable
	for name, f := range map[string]Finding{"unknown version": unknown, "possibly": maybe} {
		s, r := asided(t, soon("CVE-1", "a", "1.0", "2.0"))
		if c := s.Apply(day1.Add(6*time.Hour), []Finding{f}, never); c.Returned != 0 || !r.SetAside.EndedAt.IsZero() {
			t.Errorf("%s: %+v %+v", name, c, r.SetAside)
		}
	}
}

func TestShownIgnoresTheOrderFixesWereFound(t *testing.T) {
	rec := func(fixes ...string) []*Record {
		f := soon("CVE-1", "a", "1.0", "", "1.0|x")
		for _, x := range fixes {
			f.Places.Add("1.0|x", x)
		}
		return []*Record{{Finding: f}}
	}
	if Shown(rec("2.0", "3.0")) != Shown(rec("3.0", "2.0")) {
		t.Error("the same fixes in another order gave another code")
	}
}
