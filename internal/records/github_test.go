package records

import (
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/advisory"
)

var t0 = time.Date(2026, 10, 22, 7, 0, 0, 0, time.UTC)

func TestMergeGHSAEmptyListIsSoundAndErrorBodyIsNot(t *testing.T) { // Review Focus 1
	have := map[string]RepoAdvisories{"c/d": {FetchedAt: t0.Add(-10 * time.Hour), Advisories: []advisory.GHSA{{ID: "GHSA-aaaa-bbbb-cccc"}}}}
	got, st := MergeGHSA(have, map[string][]byte{"a/b": []byte(`[]`), "c/d": []byte(`{"message":"API rate limit exceeded"}`)}, []string{"a/b", "c/d"}, t0)
	if st.Updated != 1 || st.Failed != 1 || st.Stored != 2 || st.Stale != 0 {
		t.Fatalf("%+v", st)
	}
	if a := got["a/b"]; !a.FetchedAt.Equal(t0) || len(a.Advisories) != 0 {
		t.Fatalf("[] is a sound empty list: %+v", a)
	}
	if c := got["c/d"]; !c.FetchedAt.Equal(t0.Add(-10*time.Hour)) || len(c.Advisories) != 1 {
		t.Fatalf("a failed parse keeps the stored copy: %+v", c)
	}
}

// Final review I2: a list whose every entry was refused (a changed ID format) or that names no
// vulnerability at all (a renamed field) is a shape change, never a sound empty list.
func TestMergeGHSAAllBadIsNotAnEmptyList(t *testing.T) {
	old := RepoAdvisories{FetchedAt: t0.Add(-10 * time.Hour), Advisories: []advisory.GHSA{{ID: "GHSA-aaaa-bbbb-cccc"}}}
	have := map[string]RepoAdvisories{"a/b": old, "c/d": old}
	got, st := MergeGHSA(have, map[string][]byte{
		"a/b": []byte(`[{"ghsa_id":"GHSA-NEW-FORMAT-1"},{"ghsa_id":"GHSA-NEW-FORMAT-2"}]`),
		"c/d": []byte(`[{"ghsa_id":"GHSA-aaaa-bbbb-cccc","vulnerabilities":[]},{"ghsa_id":"GHSA-dddd-eeee-ffff"}]`),
	}, []string{"a/b", "c/d"}, t0)
	if st.Failed != 2 || st.Updated != 0 || !got["a/b"].FetchedAt.Equal(old.FetchedAt) || !got["c/d"].FetchedAt.Equal(old.FetchedAt) {
		t.Fatalf("%+v %+v", st, got)
	}
	// The control: a list with one refused entry beside a sound one is read.
	if _, st := MergeGHSA(nil, map[string][]byte{"a/b": []byte(`[{"ghsa_id":"x"},{"ghsa_id":"GHSA-aaaa-bbbb-cccc","vulnerabilities":[{"package":{"name":"p"},"vulnerable_version_range":"< 1"}]}]`)}, []string{"a/b"}, t0); st.Updated != 1 {
		t.Fatalf("control: %+v", st)
	}
}

func TestMergeGHSADropsReposNotListedAndCountsStale(t *testing.T) {
	have := map[string]RepoAdvisories{"old/one": {FetchedAt: t0.Add(-49 * time.Hour)}, "gone/repo": {FetchedAt: t0}}
	got, st := MergeGHSA(have, nil, []string{"old/one", "never/reached"}, t0)
	if _, kept := got["gone/repo"]; kept || st.Stored != 1 || st.Stale != 2 || st.Repos != 2 {
		t.Fatalf("%v %+v", got, st)
	}
	if _, st := MergeGHSA(map[string]RepoAdvisories{"a/b": {FetchedAt: t0.Add(-47 * time.Hour)}}, nil, []string{"a/b"}, t0); st.Stale != 0 {
		t.Fatalf("47 h is not stale: %+v", st)
	}
	if _, st := MergeGHSA(map[string]RepoAdvisories{"a/b": {FetchedAt: t0.Add(30 * 24 * time.Hour)}, "c/d": {FetchedAt: t0}}, nil, []string{"a/b", "c/d"}, t0); st.Stale != 1 {
		t.Fatalf("a list fetched in the future is stale, one fetched now is not: %+v", st)
	}
}
