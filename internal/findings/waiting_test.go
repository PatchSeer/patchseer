package findings

import (
	"testing"
	"time"
)

var day2 = day1.Add(24 * time.Hour)

func versions(installed, fixed string) Finding {
	x := f("CVE-2026-1", "program:x|y", AffectsYou)
	x.Installed, x.Fixed = installed, fixed
	return x
}

func TestWaitingSinceIsKept(t *testing.T) {
	s := Store{}
	s.Apply(day1, []Finding{versions("1", "2")}, always)
	r := s[Key("CVE-2026-1", "program:x|y")]
	if !r.WaitingSince.Equal(day1) {
		t.Fatalf("a new finding waits from its first run: %v", r.WaitingSince)
	}
	again := versions("1", "2")
	again.What, again.Links, again.Tier = "Reworded", []string{"https://example.com/a"}, Urgent
	s.Apply(day2, []Finding{again}, always)
	if !r.WaitingSince.Equal(day1) {
		t.Fatalf("same version and same fix keep the date: %v", r.WaitingSince)
	}
}

// An update that was not enough is progress, not a command that does not work.
func TestWaitingSinceRestarts(t *testing.T) {
	for _, c := range []struct{ name, installed, fixed, installed2, fixed2 string }{
		{"another version installed", "1", "2", "1.5", "2"},
		{"another fix named", "1", "2", "1", "3"},
		{"a fix named at last", "1", "", "1", "2"},
	} {
		s := Store{}
		s.Apply(day1, []Finding{versions(c.installed, c.fixed)}, always)
		s.Apply(day2, []Finding{versions(c.installed2, c.fixed2)}, always)
		r := s[Key("CVE-2026-1", "program:x|y")]
		if !r.WaitingSince.Equal(day2) || !r.FirstSeen.Equal(day1) {
			t.Errorf("%s: waiting since %v, first seen %v", c.name, r.WaitingSince, r.FirstSeen)
		}
	}
}

// A record stored before the date existed starts now: its FirstSeen can be older than the
// installed version, and would call a fresh update stuck.
func TestWaitingSinceStartsNowForAnOldRecord(t *testing.T) {
	k := Key("CVE-2026-1", "program:x|y")
	s := Store{k: &Record{Finding: versions("1", "2"), FirstSeen: day1, LastSeen: day1}}
	s.Apply(day2, []Finding{versions("1", "2")}, always)
	if !s[k].WaitingSince.Equal(day2) || !s[k].FirstSeen.Equal(day1) {
		t.Fatalf("waiting since %v, first seen %v", s[k].WaitingSince, s[k].FirstSeen)
	}
}

func TestWaitingSinceSurvivesARekey(t *testing.T) {
	s := Store{}
	old := versions("1", "2")
	old.Advisory, old.Aliases = "GHSA-aaaa-bbbb-cccc", []string{"CVE-2026-1"}
	s.Apply(day1, []Finding{old}, always)
	c := s.Apply(day2, []Finding{versions("1", "2")}, always)
	r := s[Key("CVE-2026-1", "program:x|y")]
	if c.Rekeyed != 1 || r == nil || !r.WaitingSince.Equal(day1) {
		t.Fatalf("%+v %+v", c, r)
	}
}

// One package installed in two versions is one record. When only one version has a fix, the record
// speaks for that one, whichever was read first: "no fix" would hide it.
func TestTheVersionWithAFixSpeaksForThePackage(t *testing.T) {
	place := func(version, fixed string) Finding {
		x := versions(version, fixed)
		x.Do, x.Places = "Do "+version, Places{}
		x.Places.Add(version+`|C:\p`+version, fixed)
		return x
	}
	fixable, not := place("9.1.0", "9.5.0"), place("10.1.0", "")
	for name, order := range map[string][]Finding{"no fix first": {not, fixable}, "fix first": {fixable, not}} {
		s := Store{}
		s.Apply(day1, order, always)
		r := s[Key("CVE-2026-1", "program:x|y")]
		if r.Installed != "9.1.0" || r.Fixed != "9.5.0" || r.Do != "Do 9.1.0" || len(r.Places) != 2 {
			t.Errorf("%s: got %+v", name, r.Finding)
		}
	}
}
