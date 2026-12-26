package sources

import (
	"bytes"
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/fetch"
)

var ghSource = Source{ID: "gh-advisories", Type: "github_advisories", Role: "exact", Backbone: true,
	URL: "https://api.github.com/repos/{repo}/security-advisories?per_page=100", FetchEveryHours: 6,
	Parse: feedsConfig("", "ghsa_id", "published_at"),
	Repos: []string{"a/one", "b/two", "c/three", "d/four", "e/five", "f/six"}}

// githubFake answers with "[]" and a falling X-RateLimit-Remaining starting at remaining; repos
// listed in missing answer 404; rateLimited makes every call a 403 with Remaining 0.
func githubFake(remaining int, missing map[string]bool, rateLimited bool, asked *[]string) func(context.Context, fetch.Request) (*fetch.Response, error) {
	return func(_ context.Context, r fetch.Request) (*fetch.Response, error) {
		repo := strings.TrimSuffix(strings.TrimPrefix(r.URL, "https://api.github.com/repos/"), "/security-advisories?per_page=100")
		*asked = append(*asked, repo)
		remaining--
		h := http.Header{}
		h.Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
		switch {
		case rateLimited:
			h.Set("X-RateLimit-Remaining", "0")
			return &fetch.Response{Status: 403, Header: h}, nil
		case missing[repo]:
			return &fetch.Response{Status: 404, Header: h}, nil
		}
		return &fetch.Response{Status: 200, Header: h, Body: []byte("[]"), Proto: "HTTP/2.0"}, nil
	}
}

func TestGitHubChecksAllWhenBudgetAllows(t *testing.T) {
	var asked []string
	d := Deps{Get: githubFake(59, nil, false, &asked), Now: func() time.Time { return t0 }}
	o := collectGitHub(context.Background(), ghSource, Health{}, d)
	if o.Health.State != OK || len(asked) != 6 || o.Health.StaleRepos != 0 || !strings.HasPrefix(o.Health.Detail, "checked 6 of 6") {
		t.Fatalf("health = %+v asked %v", o.Health, asked)
	}
}

func TestGitHubStopsAtReserveOldestFirst(t *testing.T) {
	var asked []string
	prev := Health{Repos: map[string]time.Time{
		"a/one": t0.Add(-1 * time.Hour), "b/two": t0.Add(-2 * time.Hour), "c/three": t0.Add(-3 * time.Hour),
		"d/four": t0.Add(-4 * time.Hour), "e/five": t0.Add(-5 * time.Hour), "f/six": t0.Add(-6 * time.Hour)}}
	d := Deps{Get: githubFake(13, nil, false, &asked), Now: func() time.Time { return t0 }}
	o := collectGitHub(context.Background(), ghSource, prev, d)
	if strings.Join(asked, ",") != "f/six,e/five,d/four" {
		t.Fatalf("asked %v: least recently checked first, stopping at the reserve of 10", asked)
	}
	if o.Health.State != OK || !strings.Contains(o.Health.Detail, "budget") || !o.Health.Repos["a/one"].Equal(t0.Add(-time.Hour)) {
		t.Fatalf("health = %+v", o.Health)
	}
}

func TestGitHubRateLimitedAndStale(t *testing.T) {
	var asked []string
	prev := Health{Repos: map[string]time.Time{}}
	for _, r := range ghSource.Repos {
		prev.Repos[r] = t0.Add(-time.Hour)
	}
	prev.Repos["c/three"] = t0.Add(-49 * time.Hour)
	d := Deps{Get: githubFake(59, nil, true, &asked), Now: func() time.Time { return t0 }}
	o := collectGitHub(context.Background(), ghSource, prev, d)
	if o.Health.State != RateLimited || len(asked) != 1 || o.Health.StaleRepos != 1 || o.Health.FailStreak != 1 {
		t.Fatalf("health = %+v asked %v", o.Health, asked)
	}
	if down := BackboneDown([]Source{ghSource}, map[string]Health{"gh-advisories": o.Health}); len(down) != 1 {
		t.Fatal("a repo unchecked for 48 hours must make the GitHub backbone down (spec §5.4)")
	}
}

// Final review, Important 2: a repo the first run never reached (budget reserve) has not been
// "unchecked for 48 hours": no backbone-down, no phone push. It becomes stale 48 h after the
// source was first tried. (A repo that WAS reached and failed is stale at once: see the 404 test.)
func TestGitHubRepoCheckedInTheFutureIsAskedFirst(t *testing.T) { // R6, 2026-12-25
	var asked []string
	prev := Health{Since: t0.Add(-100 * time.Hour), Repos: map[string]time.Time{}}
	for _, r := range ghSource.Repos {
		prev.Repos[r] = t0.Add(-time.Hour)
	}
	prev.Repos["c/three"] = t0.Add(30 * 24 * time.Hour)
	d := Deps{Get: githubFake(59, nil, true, &asked), Now: func() time.Time { return t0 }}
	o := collectGitHub(context.Background(), ghSource, prev, d)
	if len(asked) != 1 || !strings.Contains(asked[0], "c/three") || o.Health.StaleRepos != 1 {
		t.Fatalf("asked %v, health %+v", asked, o.Health)
	}
}

func TestGitHubNeverReachedRepoIsNotStaleUntil48h(t *testing.T) {
	var asked []string
	d := Deps{Get: githubFake(13, nil, false, &asked), Now: func() time.Time { return t0 }}
	o := collectGitHub(context.Background(), ghSource, Health{}, d)
	if o.Health.State != OK || !strings.HasPrefix(o.Health.Detail, "checked 3 of 6") || o.Health.StaleRepos != 0 {
		t.Fatalf("first run, budget for 3: %+v", o.Health)
	}
	if down := BackboneDown([]Source{ghSource}, map[string]Health{"gh-advisories": o.Health}); len(down) != 0 {
		t.Fatalf("never-reached repos made the backbone down on the first run: %v", down)
	}
	later := Deps{Get: githubFake(59, nil, true, &asked), Now: func() time.Time { return t0.Add(49 * time.Hour) }}
	o = collectGitHub(context.Background(), ghSource, o.Health, later)
	if o.Health.StaleRepos != 6 {
		t.Fatalf("49 h later with nothing checked since: stale %d, want 6 (%+v)", o.Health.StaleRepos, o.Health)
	}
}

// Milestone 3c: each repo answered 200 whose body parsed keeps its body for the run (the matcher
// reads the typed list); a 404 and a body that does not parse keep none.
func TestCollectGitHubKeepsRepoBodies(t *testing.T) {
	bodyAB := []byte(`[{"ghsa_id":"GHSA-aaaa-bbbb-cccc","published_at":"2026-10-01T00:00:00Z"}]`)
	answers := map[string]*fetch.Response{
		"a/b": {Status: 200, Body: bodyAB}, "c/d": {Status: 200, Body: []byte(`[]`)},
		"x/y": {Status: 404}, "z/w": {Status: 200, Body: []byte(`not json`)},
	}
	s := ghSource
	s.Repos = []string{"a/b", "c/d", "x/y", "z/w"}
	get := func(_ context.Context, r fetch.Request) (*fetch.Response, error) {
		repo := strings.TrimSuffix(strings.TrimPrefix(r.URL, "https://api.github.com/repos/"), "/security-advisories?per_page=100")
		res := *answers[repo]
		res.Header = http.Header{"X-Ratelimit-Remaining": {"50"}}
		return &res, nil
	}
	outs, _ := Collect(context.Background(), []Source{s}, nil, Deps{Get: get, Now: func() time.Time { return t0 }})
	o := outs[0]
	if len(o.RepoBodies) != 2 || !bytes.Equal(o.RepoBodies["a/b"], bodyAB) || string(o.RepoBodies["c/d"]) != `[]` {
		t.Fatalf("repo bodies %q", o.RepoBodies)
	}
	if o.RepoBodies["x/y"] != nil || o.RepoBodies["z/w"] != nil {
		t.Fatalf("a 404 and an unparseable body keep no body: %q", o.RepoBodies)
	}
}

// Collect must route github_advisories to the rotation, never fetch the "{repo}" template itself.
func TestCollectRoutesGitHubToRotation(t *testing.T) {
	var asked []string
	d := Deps{Get: githubFake(59, nil, false, &asked), Now: func() time.Time { return t0 }}
	outs, sum := Collect(context.Background(), []Source{ghSource}, nil, d)
	if len(asked) != 6 || sum.Examined != 1 || !strings.HasPrefix(outs[0].Health.Detail, "checked 6 of 6") {
		t.Fatalf("asked %v, summary %+v", asked, sum)
	}
}

func TestGitHubWrongRepoNamedOthersChecked(t *testing.T) {
	var asked []string
	d := Deps{Get: githubFake(59, map[string]bool{"b/two": true}, false, &asked), Now: func() time.Time { return t0 }}
	o := collectGitHub(context.Background(), ghSource, Health{}, d)
	if len(asked) != 6 || o.Health.State != OK || !strings.Contains(o.Health.Detail, "b/two: HTTP 404") || o.Health.StaleRepos != 1 {
		t.Fatalf("health = %+v asked %v", o.Health, asked)
	}
}
