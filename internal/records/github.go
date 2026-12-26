package records

import (
	"time"

	"github.com/patchseer/patchseer/internal/advisory"
)

// RepoStaleAfter is how long a repo's stored advisory list stays current (spec §5.4: 48 h).
const RepoStaleAfter = 48 * time.Hour

// RepoAdvisories is one GitHub repo's advisory list as last read, and when.
type RepoAdvisories struct {
	FetchedAt  time.Time       `json:"fetched_at"`
	Advisories []advisory.GHSA `json:"advisories"`
}

// GitHubStat counts a merge: the repos asked for, those updated this run (an empty list
// included), those whose body failed to parse, the lists stored, and the repos with no stored list
// or one older than RepoStaleAfter.
type GitHubStat struct {
	Repos, Updated, Failed, Stored, Stale int
}

// MergeGHSA folds this run's repo bodies into the stored lists, the way MSRC documents are kept: a
// repo whose body parses is stored at now (a "[]" answer is a sound, empty list); one whose body
// fails to parse keeps its stored copy and counts a failure; one not reached this run keeps its
// stored copy. Only repos in repos are kept.
func MergeGHSA(have map[string]RepoAdvisories, bodies map[string][]byte, repos []string, now time.Time) (map[string]RepoAdvisories, GitHubStat) {
	out := map[string]RepoAdvisories{}
	st := GitHubStat{Repos: len(repos)}
	for _, r := range repos {
		if old, ok := have[r]; ok {
			out[r] = old
		}
		body, ok := bodies[r]
		if !ok {
			continue
		}
		list, bad, err := advisory.ParseGHSA(body)
		if err != nil || (bad > 0 && len(list) == 0) || !namesAVulnerability(list) {
			st.Failed++ // every entry refused, or none naming a vulnerability: a changed format (final review I2)
			continue
		}
		out[r] = RepoAdvisories{FetchedAt: now, Advisories: list}
		st.Updated++
	}
	for _, r := range repos {
		if a, ok := out[r]; !ok || !a.Fresh(now) {
			st.Stale++
		}
	}
	st.Stored = len(out)
	return out, st
}

// Fresh: fetched within RepoStaleAfter. A time later than now was saved by a wrong clock, and is not.
func (a RepoAdvisories) Fresh(now time.Time) bool {
	age := now.Sub(a.FetchedAt)
	return age >= 0 && age <= RepoStaleAfter
}

// namesAVulnerability: an empty list, or one advisory with at least one vulnerability.
func namesAVulnerability(list []advisory.GHSA) bool {
	if len(list) == 0 {
		return true
	}
	for _, a := range list {
		if len(a.Vulns) > 0 {
			return true
		}
	}
	return false
}
