package runner

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/feeds"
	"github.com/patchseer/patchseer/internal/fetch"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/settings"
	"github.com/patchseer/patchseer/internal/sources"
	"github.com/patchseer/patchseer/internal/state"
)

// gateNow matches the therecord sample's dates, so every source answered with it is examined.
var gateNow = time.Date(2026, 10, 16, 1, 0, 0, 0, time.UTC)

// Two phone bulletins with made-up names: the known names come from the source list, not the code.
var (
	alphaNews = sources.Source{ID: "alpha-news", URL: "https://alpha.example/feed", Type: "rss", Role: "notice",
		FetchEveryHours: 6, CadenceDays: 1, MinItems: 3, WhenInstalled: &sources.Gate{Setting: "phone_bulletins:alpha"}}
	betaNews = sources.Source{ID: "beta-news", URL: "https://beta.example/feed", Type: "rss", Role: "notice",
		FetchEveryHours: 6, CadenceDays: 1, MinItems: 3, WhenInstalled: &sources.Gate{Setting: "phone_bulletins:beta"}}
)

func programsOf(names ...string) fakeReader {
	r := inventory.Result{Reader: "programs", Present: true, Count: len(names)}
	for _, n := range names {
		r.Items = append(r.Items, prog(n))
	}
	return fakeReader{r}
}

func wingetOf(ids ...string) fakeReader {
	r := inventory.Result{Reader: "winget", Present: true, Count: len(ids)}
	for _, id := range ids {
		r.Items = append(r.Items, inventory.Item{Kind: inventory.KindWingetPackage, Name: id, ID: id, Source: "winget"})
	}
	return fakeReader{r}
}

// noProduct: the programs and winget readers both read fine, and neither holds the absent product.
func noProduct() []inventory.Reader {
	return []inventory.Reader{programsOf("Other App 1.0"), wingetOf("Other.App")}
}

// settings.json may only name what the source list holds. RunWith refuses before it reads or
// writes anything, and DefaultEnv refuses the same before main takes the run lock (exit 3).
func TestSettingsNamingWhatSourcesLackAreRefused(t *testing.T) {
	for _, c := range []struct {
		name string
		set  settings.Resolved
		want string
	}{
		{"always_fetch", settings.Resolved{AlwaysFetch: map[string]bool{"no-such-source": true}}, "settings.json invalid: always_fetch names an unknown source"},
		{"phone bulletin", settings.Resolved{PhoneBulletins: map[string]bool{"gamma": true}}, "settings.json invalid: phone_bulletins names an unknown bulletin"},
	} {
		p := setup(t)
		get := func(context.Context, fetch.Request) (*fetch.Response, error) {
			t.Errorf("%s: nothing may be fetched", c.name)
			return nil, errors.New("refused")
		}
		env := envWith(t, true, get, time.Second, time.Now)
		env.Sources = append(env.Sources, alphaNews)
		env.Settings = c.set
		_, err := RunWith(context.Background(), p, env, "test")
		if !errors.Is(err, ErrSettings) || err.Error() != c.want {
			t.Fatalf("%s: RunWith err %v, want %q", c.name, err, c.want)
		}
		if _, serr := os.Stat(filepath.Join(p.State, "status.json")); serr == nil {
			t.Fatalf("%s: a refused run wrote status.json", c.name)
		}
		if _, err := DefaultEnv(p, c.set); !errors.Is(err, ErrSettings) || err.Error() != c.want {
			t.Fatalf("%s: DefaultEnv err %v, want %q", c.name, err, c.want)
		}
	}
	// The real list knows its own IDs and the two bulletins its gates use.
	set := settings.Resolved{AlwaysFetch: map[string]bool{"kev": true}, PhoneBulletins: map[string]bool{"android": true, "samsung": true}}
	if _, err := DefaultEnv(setup(t), set); err != nil {
		t.Fatalf("DefaultEnv refused a real source ID and the real bulletins: %v", err)
	}
}

// ghSource holds one ungated repo and one gated on the absent product.
var ghSource = sources.Source{ID: "gh-advisories", Type: "github_advisories", Role: "exact", Backbone: true,
	URL: "https://api.github.com/repos/{repo}/security-advisories?per_page=100", FetchEveryHours: 6,
	Parse: feeds.Config{ID: "ghsa_id", Date: "published_at"}, Repos: []string{"open/always", "absent/product"},
	RepoWhenInstalled: map[string]sources.Gate{"absent/product": {ProgramNames: []string{"absentproduct"}}}}

// seedGitHub writes the GitHub rotation as an earlier run left it: started 30 days ago, last run 7
// hours ago (so it is due), open/always checked then, plus repos.
func seedGitHub(t *testing.T, p paths.Paths, now time.Time, repos map[string]time.Time) {
	t.Helper()
	checked := map[string]time.Time{"open/always": now.Add(-7 * time.Hour)}
	for r, at := range repos {
		checked[r] = at
	}
	h := map[string]sources.Health{"gh-advisories": {State: sources.OK, LastAttempt: now.Add(-7 * time.Hour),
		Since: now.Add(-30 * 24 * time.Hour), Repos: checked}}
	if err := state.WriteJSON(filepath.Join(p.State, "sources", "health.json"), h); err != nil {
		t.Fatal(err)
	}
}

// githubRun is one run with only ghSource. Every repo answers "[]" with remaining keyless calls
// left: at 10 (GitHub's reserve) the rotation stops after one checked repo. It returns the repos
// asked, in order, and the GitHub health written.
func githubRun(t *testing.T, p paths.Paths, readers []inventory.Reader, now time.Time, remaining int) (Status, []string, sources.Health) {
	t.Helper()
	var asked []string
	get := func(_ context.Context, r fetch.Request) (*fetch.Response, error) {
		repo := strings.TrimSuffix(strings.TrimPrefix(r.URL, "https://api.github.com/repos/"), "/security-advisories?per_page=100")
		asked = append(asked, repo)
		h := http.Header{}
		h.Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
		return &fetch.Response{Status: 200, Header: h, Body: []byte("[]")}, nil
	}
	env := envWith(t, true, get, time.Second, func() time.Time { return now })
	env.Readers, env.Sources = readers, []sources.Source{ghSource}
	st, err := RunWith(context.Background(), p, env, "test")
	if err != nil {
		t.Fatalf("RunWith: %v", err)
	}
	var health map[string]sources.Health
	if _, err := state.ReadJSON(filepath.Join(p.State, "sources", "health.json"), &health); err != nil {
		t.Fatal(err)
	}
	return st, asked, health["gh-advisories"]
}

// Question 17: every GitHub repo is asked on every PC, its product installed or not, so the
// repos asked never tell GitHub what this PC has. The never-checked gated repo sorts first.
func TestEveryGatedRepoIsAskedWhereTheProductIsAbsent(t *testing.T) {
	p := setup(t)
	seedGitHub(t, p, gateNow, nil)
	st, asked, h := githubRun(t, p, noProduct(), gateNow, 50)
	if !slices.Equal(asked, []string{"absent/product", "open/always"}) {
		t.Fatalf("asked %v, want every repo", asked)
	}
	if st.Outcome != "ok" || st.Sources == nil || st.Sources.NotNeeded != 0 || len(st.Sources.BackboneDown) != 0 || h.StaleRepos != 0 {
		t.Fatalf("outcome %q, sources %+v, stale repos %d", st.Outcome, st.Sources, h.StaleRepos)
	}
}

// Minor m1-9 (runner part): an explicitly empty reader stores its count, 0, like an ok one.
func TestEmptyReaderStoresItsCount(t *testing.T) {
	p := setup(t)
	rd := append(twoPrograms(), fakeReader{inventory.Result{Reader: "vscode", Present: true, Empty: true}})
	st, _ := Run(context.Background(), p, rd, fixedClock(time.Second, time.Second), "test")
	if st.Outcome != "ok" || len(st.Readers) != 2 || st.Readers[1].Status != "empty" {
		t.Fatalf("precondition: outcome %q, readers %+v", st.Outcome, st.Readers)
	}
	var prev map[string]int
	if _, err := state.ReadJSON(filepath.Join(p.State, "previous-counts.json"), &prev); err != nil {
		t.Fatal(err)
	}
	if c, ok := prev["vscode"]; !ok || c != 0 {
		t.Fatalf("previous-counts.json = %v, want vscode stored as 0", prev)
	}
}

// Portability P14/P16: the real readers get the Go and pip privacy rules from the environment
// and the files the go command and pip read, not only from the GOPRIVATE variable.
func TestDefaultReadersReadGoAndPipPrivacy(t *testing.T) {
	appData := t.TempDir()
	for _, k := range []string{"GOPRIVATE", "GONOPROXY", "GONOSUMDB", "GOSUMDB", "GOENV",
		"PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_FIND_LINKS", "PIP_TRUSTED_HOST", "PIP_CONFIG_FILE"} {
		t.Setenv(k, "")
	}
	t.Setenv("APPDATA", appData)
	t.Setenv("USERPROFILE", t.TempDir())
	t.Setenv("PROGRAMDATA", t.TempDir())
	lockfiles := func() inventory.Lockfiles {
		for _, r := range DefaultReaders(setup(t), nil) {
			if l, ok := r.(inventory.Lockfiles); ok {
				return l
			}
		}
		t.Fatal("DefaultReaders has no lockfiles reader")
		return inventory.Lockfiles{}
	}
	pyenvs := func() inventory.PythonEnvs {
		for _, r := range DefaultReaders(setup(t), nil) {
			if p, ok := r.(inventory.PythonEnvs); ok {
				return p
			}
		}
		t.Fatal("DefaultReaders has no python_envs reader")
		return inventory.PythonEnvs{}
	}
	if l := lockfiles(); l.GoPrivate != "" || l.PipPrivateIndex {
		t.Fatalf("nothing configured: GoPrivate %q, PipPrivateIndex %v", l.GoPrivate, l.PipPrivateIndex)
	}
	if p := pyenvs(); p.PipPrivate {
		t.Fatal("nothing configured: python_envs PipPrivate")
	}
	// What `go env -w GOPRIVATE=...` and a pip.ini write.
	os.MkdirAll(filepath.Join(appData, "go"), 0o700)
	os.WriteFile(filepath.Join(appData, "go", "env"), []byte("GOPRIVATE=git.corp.example/*\n"), 0o600)
	os.MkdirAll(filepath.Join(appData, "pip"), 0o700)
	os.WriteFile(filepath.Join(appData, "pip", "pip.ini"), []byte("[global]\nextra-index-url = https://pkgs.corp.example/simple\n"), 0o600)
	if l := lockfiles(); l.GoPrivate != "git.corp.example/*" || !l.PipPrivateIndex {
		t.Fatalf("configured in files: GoPrivate %q, PipPrivateIndex %v", l.GoPrivate, l.PipPrivateIndex)
	}
	if p := pyenvs(); !p.PipPrivate { // pip's own pip.ini governs every environment pip installs into
		t.Fatal("configured in files: python_envs PipPrivate is false")
	}
}
