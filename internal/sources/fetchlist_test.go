package sources

import (
	"slices"
	"testing"
)

// Question 17: which sources are fetched never depends on what is installed, or the requests
// themselves would tell GitHub, the vendors and any DNS observer which products this PC has.
// Every kind of product gate and every gated repo is fetched with nothing installed; only a
// setting gate the user did not choose is left out, and always_fetch forces one.
func TestFetchListIgnoresInventoryGates(t *testing.T) {
	gated := func(id string, g Gate) Source { return Source{ID: id, WhenInstalled: &g} }
	gh := Source{ID: "gh", Type: "github_advisories", Repos: []string{"open/always", "absent/product"},
		RepoWhenInstalled: map[string]Gate{"absent/product": {ProgramNames: []string{"absentproduct"}}}}
	list := []Source{{ID: "plain"},
		gated("by-winget", Gate{WingetIDs: []string{"Absent.Product"}}),
		gated("by-program", Gate{ProgramNames: []string{"absentproduct"}}),
		gated("by-reader", Gate{Readers: []string{"vscode"}}),
		gated("by-package", Gate{Packages: []string{"npm:absentproduct"}}),
		gh,
		gated("alpha-news", Gate{Setting: "phone_bulletins:alpha"}),
		gated("beta-news", Gate{Setting: "phone_bulletins:beta"}),
	}
	for _, c := range []struct {
		name             string
		settings, always map[string]bool
		skipped          []string
	}{
		{"nothing chosen", nil, nil, []string{"alpha-news", "beta-news"}},
		{"one bulletin chosen", map[string]bool{"phone_bulletins:beta": true}, nil, []string{"alpha-news"}},
		{"one forced by always_fetch", nil, map[string]bool{"alpha-news": true}, []string{"beta-news"}},
	} {
		fetch, skipped := FetchList(list, c.settings, c.always)
		if !slices.Equal(skipped, c.skipped) || len(fetch) != len(list)-len(c.skipped) {
			t.Errorf("%s: skipped %v (want %v), %d of %d fetched", c.name, skipped, c.skipped, len(fetch), len(list))
		}
		for _, s := range fetch {
			if s.ID == "gh" && !slices.Equal(s.Repos, gh.Repos) {
				t.Errorf("%s: gh repos %v, want every repo %v", c.name, s.Repos, gh.Repos)
			}
		}
	}
}

// The real list on a PC with nothing installed and no settings: only The Register and the two phone
// bulletins are left out, and gh-advisories asks every one of its repos.
func TestFetchListOnTheRealList(t *testing.T) {
	list, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	fetch, skipped := FetchList(list, nil, nil)
	if !slices.Equal(skipped, []string{"theregister-security", "android-bulletin", "samsung-smr"}) || len(fetch) != len(list)-3 {
		t.Fatalf("skipped %v, %d of %d fetched: want only The Register and the two phone bulletins left out", skipped, len(fetch), len(list))
	}
	repos := -1
	for _, s := range fetch {
		if s.ID == "gh-advisories" {
			repos = len(s.Repos)
		}
	}
	if repos != 12 {
		t.Fatalf("gh-advisories asks %d repos, want all 12", repos)
	}
}
