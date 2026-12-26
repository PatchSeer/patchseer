package translate

import (
	"slices"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/inventory"
)

// A watched entry with no advisory names is only followed in the news: no matcher can check it.
func TestNewsOnlyIsNotWatched(t *testing.T) {
	prog := func(n string) inventory.Item {
		return inventory.Item{Kind: inventory.KindProgram, Name: n, Publisher: "P"}
	}
	its := []inventory.Item{prog("Checked 1.0"), prog("News 2.0"), prog("Ignored"), prog("Unknown 3.1"), prog("Unknown 3.2"), prog("Alpha"),
		{Kind: inventory.KindWindows, Name: "Windows"}}
	entries := []Entry{
		{Key: "checked|p", Status: "watched", AdvisoryNames: []AdvisoryName{{"P", "Checked"}}},
		{Key: "news|p", Status: "watched", Keywords: []string{"News"}, Feeds: []string{"f"}},
		{Key: "ignored|p", Status: "ignored"},
		{Key: "alpha|p", Status: "draft"},
	}
	c := CoverageOf(its, entries, nil, time.Now())
	if c.Watched != 1 || c.NewsOnly != 1 || c.Ignored != 1 || c.NeedsMapping != 2 {
		t.Errorf("coverage = %+v", c)
	}
	got := Unchecked(its, entries)
	if want := []string{"Alpha", "News 2.0", "Unknown 3.1"}; !slices.Equal(got, want) {
		t.Errorf("Unchecked = %q, want %q", got, want)
	}
	if len(got) != c.NewsOnly+c.NeedsMapping {
		t.Errorf("the list has %d names and the counts say %d", len(got), c.NewsOnly+c.NeedsMapping)
	}
}
