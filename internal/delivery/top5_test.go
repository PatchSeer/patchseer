package delivery

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func headlines(rows [][3]string) []PendingItem { // outlet, title, role ("" = headline); published in order
	var items []PendingItem
	for i, r := range rows {
		role := r[2]
		if role == "" {
			role = "headline"
		}
		items = append(items, PendingItem{
			Source: strings.ToLower(r[0]), Outlet: r[0], Role: role, ID: string(rune('a' + i)), Title: r[1],
			Link: "https://" + strings.ToLower(r[0]) + ".example/" + string(rune('a'+i)), Published: pendingNow.Add(time.Duration(i) * time.Minute),
		})
	}
	return items
}

func TestTopStoriesGroupsByCVEAndTitle(t *testing.T) {
	items := headlines([][3]string{
		{"O1", "Microsoft patches zero-day exploited in the wild"},
		{"O2", "Microsoft fixes actively exploited Windows zero-day"},
		{"O3", "CVE-2026-12345: Ivanti flaw under attack"},
		{"O4", "Ivanti confirms exploitation of cve-2026-12345"},
		{"O2", "Ivanti customers urged to patch CVE-2026-12345 now"},
		{"O3", "Ivanti CVE-2026-12345 exploited since September"},
		{"O5", "Okta warns of phishing wave"},
		{"O6", "Attackers target Okta customers in widespread phishing wave hitting several sectors"},
		{"O5", "Chrome update"},
		{"O6", "Chrome update released"},
		{"O7", "Microsoft patches zero-day exploited in the wild", "mention"},
	})
	got := TopStories(items, 5)
	var titles []string
	for _, s := range got {
		titles = append(titles, s.Title)
	}
	want := []string{
		"CVE-2026-12345: Ivanti flaw under attack",
		"Okta warns of phishing wave",
		"Microsoft patches zero-day exploited in the wild",
		"Chrome update released",
		"Chrome update",
	}
	if !slices.Equal(titles, want) {
		t.Fatalf("stories %q\nwant %q", titles, want)
	}
	iv := got[0]
	if !slices.Equal(iv.Outlets, []string{"O2", "O3", "O4"}) || !slices.Equal(iv.CVEs, []string{"CVE-2026-12345"}) || len(iv.Links) != 3 {
		t.Fatalf("Ivanti: one vote per outlet, the CVE upper-cased, one link per outlet: %+v", iv)
	}
	if iv.Links[1] != "https://o3.example/c" {
		t.Errorf("an outlet's link is its earliest item's: %q", iv.Links)
	}
	if iv.Items != 4 || got[4].Items != 1 {
		t.Errorf("item counts: Ivanti %d, the last %d", iv.Items, got[4].Items)
	}
	if !iv.Newest.Equal(items[5].Published) {
		t.Errorf("Newest %v", iv.Newest)
	}
	if len(got[1].Outlets) != 2 || len(got[2].Outlets) != 2 || len(got[3].Outlets) != 1 {
		t.Errorf("outlet counts: %+v", got)
	}
	if two := TopStories(items, 2); len(two) != 2 || two[1].Title != want[1] {
		t.Errorf("TopStories(items, 2) = %+v", two)
	}
}

func TestTitleWords(t *testing.T) {
	if got := titleWords("The Register: Microsoft's zero-day, patched!"); !slices.Equal(got, []string{"day", "microsoft", "patched", "register", "zero"}) {
		t.Errorf("titleWords = %q", got)
	}
	if got := titleWords("CVE-2026-12345: Ivanti flaw under attack"); !slices.Equal(got, []string{"attack", "flaw", "ivanti"}) {
		t.Errorf("CVE IDs belong to cveIDs, not the words: %q", got)
	}
	if got := cveIDs("cve-2026-12345 and CVE-2026-12345, CVE-2025-1111"); !slices.Equal(got, []string{"CVE-2025-1111", "CVE-2026-12345"}) {
		t.Errorf("cveIDs = %q", got)
	}
}
