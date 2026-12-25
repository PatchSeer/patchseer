package delivery

import (
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/feeds"
	"github.com/patchseer/patchseer/internal/sources"
	"github.com/patchseer/patchseer/internal/translate"
)

var pendingNow = time.Date(2026, 10, 16, 7, 10, 0, 0, time.UTC)

const chromeKey = "google chrome|google llc"

var pendingEntries = []translate.Entry{{Key: chromeKey, Keywords: []string{"Google Chrome"}, Status: "watched"}}

func outcome(id, role string, state sources.State, items ...feeds.Item) sources.Outcome {
	return sources.Outcome{
		Source: sources.Source{ID: id, Name: "Name " + id, Outlet: "Outlet " + id, Role: role, URL: "https://" + id + ".example/feed"},
		Health: sources.Health{State: state},
		New:    items,
	}
}

func pendingOutcomes() []sources.Outcome {
	day := time.Date(2026, 10, 15, 9, 0, 0, 0, time.UTC)
	return []sources.Outcome{
		outcome("news", "headline", sources.OK,
			feeds.Item{ID: "a", Title: "A story", Link: "https://news.example/a", Published: day, Dated: true},
			feeds.Item{ID: "1", Title: "B story", Published: day, Dated: true}), // no link: the source URL
		outcome("blog", "mention", sources.NotModified,
			feeds.Item{ID: "c", Title: "Google Chrome zero-day exploited", Link: "https://blog.example/c", Published: day, Dated: true}),
		outcome("phone", "notice", sources.OK, feeds.Item{ID: "1", Title: "Google Chrome bulletin", Published: day}),
		outcome("kev", "exact", sources.OK, feeds.Item{ID: "e", Title: "E"}),
		outcome("talks", "talks", sources.Unreadable, feeds.Item{ID: "f", Title: "F"}),
	}
}

func TestPendingAddKeepsNewItemsOnce(t *testing.T) {
	var p Pending
	if n := p.Add(pendingOutcomes(), pendingEntries, pendingNow); n != 4 {
		t.Fatalf("added %d, want 4", n)
	}
	var got []string
	for _, it := range p.Items {
		got = append(got, it.Source+"|"+it.ID)
		if !it.FirstSeen.Equal(pendingNow) {
			t.Errorf("%s first seen %v", it.ID, it.FirstSeen)
		}
	}
	want := []string{"news|a", "news|1", "blog|c", "phone|1"} // B and D share an ID, not a source
	if !slices.Equal(got, want) {
		t.Fatalf("items %q, want %q", got, want)
	}
	if b := p.Items[1]; b.Link != "https://news.example/feed" || b.SourceName != "Name news" || b.Outlet != "Outlet news" || b.Role != "headline" {
		t.Errorf("an item with no link takes the source URL, and keeps its source's name: %+v", b)
	}
	if c := p.Items[2]; !slices.Equal(c.Mentions, []string{chromeKey}) {
		t.Errorf("the mention item names the entry: %q", c.Mentions)
	}
	if d := p.Items[3]; d.Mentions != nil {
		t.Errorf("a notice is not matched: %q", d.Mentions)
	}
	if keys := slices.Sorted(maps.Keys(p.Seen)); !slices.Equal(keys, []string{"blog|c", "news|1", "news|a", "phone|1"}) {
		t.Fatalf("seen %q", keys)
	}
	later := pendingNow.Add(time.Hour)
	if n := p.Add(pendingOutcomes(), pendingEntries, later); n != 0 || len(p.Items) != 4 {
		t.Fatalf("the same items again: added %d, %d held", n, len(p.Items))
	}
	for k, at := range p.Seen {
		if !at.Equal(later) {
			t.Errorf("seen %s not refreshed: %v", k, at)
		}
	}
}

func TestPendingSeenSurvivesTheClear(t *testing.T) { // the plan review's Critical
	var p Pending
	p.Add(pendingOutcomes(), pendingEntries, pendingNow)
	p = Pending{Seen: p.Seen} // what the runner does after a digest is written
	if n := p.Add(pendingOutcomes(), pendingEntries, pendingNow.Add(6*time.Hour)); n != 0 || len(p.Items) != 0 {
		t.Fatalf("an item already listed came back: added %d", n)
	}
	p = Pending{} // control: without Seen, an undated source's items are new again every run
	if n := p.Add(pendingOutcomes(), pendingEntries, pendingNow.Add(12*time.Hour)); n != 4 {
		t.Fatalf("control: added %d, want 4", n)
	}
}

// Final review I1: a source fetched again after a gap clears its note (sources' advanceCursor), so
// the note must wait for the digest here, whatever the source's role.
func TestPendingKeepsGapNotesUntilTheDigest(t *testing.T) {
	gap := func(id string, mod func(*sources.Outcome)) sources.Outcome {
		o := outcome(id, "exact", sources.OK)
		o.Health.GapNote = "may have missed items between A and B"
		if mod != nil {
			mod(&o)
		}
		return o
	}
	var p Pending
	p.Add([]sources.Outcome{
		gap("feed", nil),
		gap("delta", func(o *sources.Outcome) { o.Source.CountOnly = true }),       // its items are never used
		gap("cve", func(o *sources.Outcome) { o.Source.GapFallback = "deltalog" }), // covered by another source
	}, nil, pendingNow)
	if len(p.Gaps) != 1 || p.Gaps[0] != (PendingGap{Source: "feed", Name: "Name feed", Note: "may have missed items between A and B"}) {
		t.Fatalf("gaps %+v", p.Gaps)
	}
	cleared := outcome("feed", "exact", sources.OK) // the next fetch: no gap any more
	p.Add([]sources.Outcome{cleared, gap("feed", nil)}, nil, pendingNow.Add(time.Hour))
	if len(p.Gaps) != 1 {
		t.Fatalf("the note is kept once until the digest: %+v", p.Gaps)
	}
}

func TestPendingTrim(t *testing.T) {
	var p Pending
	old, fresh := pendingNow.AddDate(0, 0, -31), pendingNow.AddDate(0, 0, -1)
	for i := range 10 {
		p.Items = append(p.Items, PendingItem{Source: "s", ID: fmt.Sprint("old", i), FirstSeen: old})
	}
	for i := range 4995 {
		p.Items = append(p.Items, PendingItem{Source: "s", ID: fmt.Sprint(i), FirstSeen: fresh})
	}
	if n := p.Trim(pendingNow); n != 10 || len(p.Items) != 4995 || p.Dropped != 10 {
		t.Fatalf("31-day items: dropped %d, %d left, Dropped %d", n, len(p.Items), p.Dropped)
	}

	p = Pending{}
	for i := range 5003 {
		p.Items = append(p.Items, PendingItem{Source: "s", ID: fmt.Sprint(i), FirstSeen: fresh.Add(time.Duration(i) * time.Second)})
	}
	if n := p.Trim(pendingNow); n != 3 || len(p.Items) != 5000 || p.Dropped != 3 {
		t.Fatalf("over 5,000: dropped %d, %d left, Dropped %d", n, len(p.Items), p.Dropped)
	}
	if p.Items[0].ID != "3" {
		t.Fatalf("the oldest go first: the first left is %q, want the fourth oldest", p.Items[0].ID)
	}

	p = Pending{Seen: map[string]time.Time{"s|61": pendingNow.AddDate(0, 0, -61), "s|59": pendingNow.AddDate(0, 0, -59)}}
	if n := p.Trim(pendingNow); n != 0 || p.Dropped != 0 {
		t.Fatalf("seen entries are memory, not news: dropped %d", n)
	}
	if keys := slices.Sorted(maps.Keys(p.Seen)); !slices.Equal(keys, []string{"s|59"}) {
		t.Fatalf("seen after trim %q, want only the 59-day entry", keys)
	}
}

func TestItemTitle(t *testing.T) {
	cases := []struct {
		it   PendingItem
		want string
	}{
		{PendingItem{Title: "T", ID: "x"}, "T"},
		{PendingItem{ID: "DEF%20CON%2033/"}, "DEF CON 33"},
		{PendingItem{ID: "%zz"}, "%zz"},
		{PendingItem{ID: "plain-name.pdf"}, "plain-name.pdf"},
	}
	for _, c := range cases {
		if got := itemTitle(c.it); got != c.want {
			t.Errorf("itemTitle(%+v) = %q, want %q", c.it, got, c.want)
		}
	}
}
