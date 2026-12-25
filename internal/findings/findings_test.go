package findings

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/advisory"
)

func TestScoreCVEsAndOrder(t *testing.T) {
	t0 := time.Date(2026, 10, 22, 7, 0, 0, 0, time.UTC)
	never := func(Record) bool { return false } // the plan's nil would panic: Apply asks it for an absent open item
	s := Store{}
	s.Apply(t0.Add(-2*time.Hour), []Finding{{Advisory: "node-security-wg:2", Item: "c", Reader: "programs", Tier: Urgent, Reason: ReasonMalicious}}, never)
	s.Apply(t0.Add(-time.Hour), []Finding{{Advisory: "GHSA-aaaa-bbbb-cccc", Aliases: []string{"CVE-2024-10979"}, Item: "b", Reader: "programs", Tier: Urgent, Reason: ReasonExploitedAffected, Inputs: []string{"kev"}}}, never)
	s.Apply(t0, []Finding{{Advisory: "CVE-2026-96951", Item: "a", Reader: "windows", Tier: Urgent, Reason: ReasonExploitedAffected, Inputs: []string{"msrc-docs"}}}, never)
	if want := map[string]bool{"CVE-2024-10979": true, "CVE-2026-96951": true}; !reflect.DeepEqual(s.CVEs(), want) {
		t.Fatalf("CVEs %v", s.CVEs())
	}
	s.Score(map[string]advisory.EPSSScore{"CVE-2026-96951": {Score: 0.01512, Percentile: 0.74}, "CVE-2024-10979": {Score: 0.04393, Percentile: 0.91}})
	open, _ := s.Open(t0)
	if len(open) != 3 || open[0].Item != "b" || open[1].Item != "a" || open[2].Item != "c" || open[2].EPSS != nil || *open[0].EPSS != 0.04393 {
		t.Fatalf("highest score first, none last, whatever OpenedAt says: %v %v %v", open[0].Item, open[1].Item, open[2].Item)
	}
	if ke := s.KnownExploited(); len(ke) != 1 || !ke["CVE-2024-10979"] {
		t.Fatalf("known exploited through KEV only: %v", ke)
	}
}

var day1 = time.Date(2026, 10, 21, 7, 0, 0, 0, time.UTC)

func f(adv, item string, tier Tier) Finding {
	return Finding{Advisory: adv, Item: item, Reader: "programs", Tier: tier, Reason: ReasonAffected, Inputs: []string{"kev"}}
}

func always(Record) bool { return true }
func never(Record) bool  { return false }

func TestApplyNewThenSeenAgain(t *testing.T) {
	s := Store{}
	if c := s.Apply(day1, []Finding{f("CVE-2026-1", "program:x|y", AffectsYou)}, always); c.New != 1 || c.Opened != 0 {
		t.Fatalf("%+v", c)
	}
	c := s.Apply(day1.Add(6*time.Hour), []Finding{f("CVE-2026-1", "program:x|y", AffectsYou)}, always)
	r := s[Key("CVE-2026-1", "program:x|y")]
	if c.New != 0 || !r.FirstSeen.Equal(day1) || !r.LastSeen.Equal(day1.Add(6*time.Hour)) || r.InDigest {
		t.Fatalf("%+v %+v", c, r)
	}
}

// Spec §10: a CVE seen as "affects you" on day 1 and added to KEV on day 2 must push.
func TestEscalationIsReportedAgainAndOpensUrgent(t *testing.T) {
	s := Store{}
	s.Apply(day1, []Finding{f("CVE-2026-1", "windows", AffectsYou)}, always)
	s[Key("CVE-2026-1", "windows")].InDigest = true // as milestone 4's digest will
	c := s.Apply(day1.Add(24*time.Hour), []Finding{f("CVE-2026-1", "windows", Urgent)}, always)
	r := s[Key("CVE-2026-1", "windows")]
	if c.Escalated != 1 || c.Opened != 1 || r.InDigest || r.Urgent == nil || r.Urgent.ID != UrgentID(Key("CVE-2026-1", "windows")) {
		t.Fatalf("%+v %+v", c, r)
	}
}

func TestOneRunsDuplicatesMergeToTheHighestTier(t *testing.T) {
	s := Store{}
	c := s.Apply(day1, []Finding{f("CVE-2026-1", "program:c|g", AffectsYou), f("CVE-2026-1", "program:c|g", Urgent)}, always)
	if len(s) != 1 || s[Key("CVE-2026-1", "program:c|g")].Tier != Urgent || c.Opened != 1 || c.New != 1 {
		t.Fatalf("%+v %d records", c, len(s))
	}
	// The most serious tier wins whatever the order (above, the urgent finding came last).
	s.Apply(day1, []Finding{f("CVE-2026-2", "program:c|g", Urgent), f("CVE-2026-2", "program:c|g", AffectsYou)}, always)
	if s[Key("CVE-2026-2", "program:c|g")].Tier != Urgent {
		t.Fatalf("the later, less serious finding replaced the urgent one: %+v", s[Key("CVE-2026-2", "program:c|g")])
	}
}

// Spec §7.4: a failed or partial reader never resolves anything (Review Focus 4).
func TestUrgentResolvesOnlyWhenSoundAndReopens(t *testing.T) {
	s := Store{}
	k := Key("MAL-2026-1", "pkg:npm:evil")
	s.Apply(day1, []Finding{f("MAL-2026-1", "pkg:npm:evil", Urgent)}, always)
	if c := s.Apply(day1.Add(time.Hour), nil, never); c.Resolved != 0 || !s[k].Urgent.ResolvedAt.IsZero() {
		t.Fatalf("resolved although its inputs failed: %+v", c)
	}
	if c := s.Apply(day1.Add(2*time.Hour), nil, always); c.Resolved != 1 || s[k].Urgent.ResolvedAt.IsZero() {
		t.Fatalf("%+v", c)
	}
	if c := s.Apply(day1.Add(3*time.Hour), []Finding{f("MAL-2026-1", "pkg:npm:evil", Urgent)}, always); c.Opened != 1 || !s[k].Urgent.ResolvedAt.IsZero() {
		t.Fatalf("found again must reopen: %+v", c)
	}
}

func TestAckIsListedWhileItHolds(t *testing.T) {
	s := Store{}
	s.Apply(day1, []Finding{f("CVE-2026-1", "windows", Urgent)}, always)
	id := UrgentID(Key("CVE-2026-1", "windows"))
	if _, err := s.Ack("ffffffff", day1); !errors.Is(err, ErrUnknownID) {
		t.Fatalf("unknown id: %v", err)
	}
	if r, err := s.Ack(id, day1); err != nil || r.Urgent.AckedAt.IsZero() {
		t.Fatalf("%v", err)
	}
	if _, err := s.Ack(id, day1); !errors.Is(err, ErrUnknownID) {
		t.Fatal("an acknowledged item cannot be acknowledged again")
	}
	for _, day := range []int{0, 31, 89} { // it was listed for 30 days, then nowhere (2026-12-24)
		if open, acked := s.Open(day1.AddDate(0, 0, day)); len(open) != 0 || len(acked) != 1 {
			t.Errorf("day %d: open %d, acknowledged %d", day, len(open), len(acked))
		}
	}
	if open, acked := s.Open(day1.AddDate(0, 0, 90)); len(open) != 1 || len(acked) != 0 {
		t.Errorf("day 90: open %d, acknowledged %d", len(open), len(acked))
	}
}

func TestPruneKeepsOpenUrgent(t *testing.T) {
	s := Store{}
	s.Apply(day1, []Finding{f("CVE-2026-1", "a", AffectsYou), f("CVE-2026-2", "b", Urgent)}, always)
	s.Prune(day1.Add(181 * 24 * time.Hour))
	if _, ok := s[Key("CVE-2026-1", "a")]; ok || s[Key("CVE-2026-2", "b")] == nil {
		t.Fatalf("%v", s)
	}
}

func TestLateDetailRekeysInsteadOfReopening(t *testing.T) { // 3b minor m6
	t0 := time.Date(2026, 10, 23, 7, 0, 0, 0, time.UTC)
	s := Store{}
	first := Finding{Advisory: "GHSA-aaaa-bbbb-cccc", Item: "pkg:npm:a", Reader: "lockfiles", Tier: Urgent, Reason: ReasonMalicious, Inputs: []string{"osv"}}
	if c := s.Apply(t0, []Finding{first}, func(Record) bool { return true }); c.Opened != 1 {
		t.Fatalf("run 1: %+v", c)
	}
	id := s[Key("GHSA-aaaa-bbbb-cccc", "pkg:npm:a")].Urgent.ID
	later := first
	later.Advisory, later.Aliases = "CVE-2026-1", []string{"GHSA-aaaa-bbbb-cccc"}
	c := s.Apply(t0.Add(time.Hour), []Finding{later}, func(Record) bool { return true })
	if c.New != 0 || c.Opened != 0 || c.Rekeyed != 1 || c.Resolved != 0 || len(s) != 1 {
		t.Fatalf("run 2: %+v store %d", c, len(s))
	}
	rec := s[Key("CVE-2026-1", "pkg:npm:a")]
	if rec == nil || rec.Urgent == nil || rec.Urgent.ID != id || !rec.FirstSeen.Equal(t0) || rec.Advisory != "CVE-2026-1" {
		t.Fatalf("re-keyed record: %+v", rec)
	}
	if _, err := s.Ack(id, t0.Add(2*time.Hour)); err != nil {
		t.Fatalf("ack by the kept ID: %v", err)
	}
	// The control: the same vulnerability on another item is a new finding, even arriving alone
	// under the ID the stored record lists as an alias (only the same item is re-keyed).
	other := first
	other.Item = "pkg:npm:b"
	if c := s.Apply(t0.Add(3*time.Hour), []Finding{other}, func(Record) bool { return true }); c.New != 1 || c.Rekeyed != 0 {
		t.Fatalf("control: %+v", c)
	}
}

func TestUrgentID(t *testing.T) {
	sum := sha256.Sum256([]byte("CVE-2026-1|windows"))
	if got := UrgentID("CVE-2026-1|windows"); got != hex.EncodeToString(sum[:])[:8] {
		t.Fatalf("%s", got)
	}
}

func items(rs []*Record) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Item)
	}
	return out
}

func TestForDigestListsNewAndEscalatedOnce(t *testing.T) { // milestone 4
	half := 0.5
	s := Store{}
	s.Apply(day1, []Finding{f("CVE-2026-1", "r1", AffectsYou), f("CVE-2026-2", "r2", AffectsYou), f("CVE-2026-3", "r3", Possibly),
		f("CVE-2026-4", "r4", AffectsYou), f("CVE-2026-5", "r5", Urgent)}, always)
	s[Key("CVE-2026-2", "r2")].EPSS = &half
	s[Key("CVE-2026-4", "r4")].InDigest = true
	affects, possibly := s.ForDigest(day1)
	if got := items(affects); !reflect.DeepEqual(got, []string{"r2", "r1"}) {
		t.Fatalf("affects %q: not yet in a digest, scored first", got)
	}
	if got := items(possibly); !reflect.DeepEqual(got, []string{"r3"}) {
		t.Fatalf("possibly %q", got)
	}
	s.MarkInDigest()
	if a, p := s.ForDigest(day1); len(a)+len(p) != 0 {
		t.Fatalf("after MarkInDigest: %q %q", items(a), items(p))
	}
	s.Apply(day1.Add(time.Hour), []Finding{f("CVE-2026-3", "r3", AffectsYou)}, always) // escalated: reported again
	if a, _ := s.ForDigest(day1); !reflect.DeepEqual(items(a), []string{"r3"}) {
		t.Fatalf("an escalated record is listed again: %q", items(a))
	}
	s.Apply(day1.Add(2*time.Hour), []Finding{f("CVE-2026-6", "r6", Possibly)}, always)
	if _, p := s.ForDigest(day1); !reflect.DeepEqual(items(p), []string{"r6"}) {
		t.Fatalf("a new record is listed: %q", items(p))
	}
}

// A record that lists single versions only is not urgent, but KEV naming it is still knowledge a run
// without the KEV list must keep: without it the card would drop from "Fix soon" for that run.
func TestKnownExploitedKeepsSingleVersions(t *testing.T) {
	s := Store{
		"a": {Finding: Finding{Advisory: "CVE-2026-0001", Reason: ReasonSingleVersions, Inputs: []string{"cve-bundle", "kev"}}},
		"b": {Finding: Finding{Advisory: "CVE-2026-0002", Reason: ReasonSingleVersions, Inputs: []string{"cve-bundle"}}},
	}
	if ke := s.KnownExploited(); len(ke) != 1 || !ke["CVE-2026-0001"] {
		t.Fatalf("known exploited: %v", ke)
	}
}
