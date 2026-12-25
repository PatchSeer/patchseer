package records

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"time"

	"github.com/patchseer/patchseer/internal/fetch"
	"github.com/patchseer/patchseer/internal/version"
)

// ReleaseURL answers with PatchSeer's own newest release (sharing design §3.5, spec §2.3). The request
// is the same from every PC and does not say which version is running.
const ReleaseURL = "https://api.github.com/repos/patchseer/patchseer/releases/latest"

// ReleasesPage is where a person downloads PatchSeer.
const ReleasesPage = "https://github.com/patchseer/patchseer/releases"

// releaseEvery is once a day, an hour short, so a scan that starts a second earlier than yesterday's
// does not put the check off to the next slot. releaseTimeout keeps a silent server from using up the
// time the sources need.
const (
	releaseEvery   = 23 * time.Hour
	releaseTimeout = 30 * time.Second
)

// ReleaseState is state\release.json. FailingSince is the first failed check since the last answer.
type ReleaseState struct {
	Latest       string    `json:"latest,omitempty"`
	CheckedAt    time.Time `json:"checked_at,omitzero"`
	FailedRuns   int       `json:"failed_runs"`
	FailingSince time.Time `json:"failing_since,omitzero"`
}

// Due says whether to ask now: a day after the last answer (so at every scan while checks fail), and when
// the stored state cannot be this program's (a date in the future, a version of another form).
func (s ReleaseState) Due(now time.Time) bool {
	_, ok := ReleaseNumber(s.Latest)
	return !ok || s.CheckedAt.After(now) || now.Sub(s.CheckedAt) >= releaseEvery
}

// The form scripts/release gives every version.
var releaseForm = regexp.MustCompile(`^v((?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2})$`)

// ReleaseNumber is the number of a release's version ("v1.2.3" gives "1.2.3"). Anything else, a build
// made from a commit included, is refused.
func ReleaseNumber(v string) (string, bool) {
	m := releaseForm.FindStringSubmatch(v)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// CompareReleases compares two release versions; ok is false when either is not one.
func CompareReleases(a, b string) (cmp int, ok bool) {
	na, okA := ReleaseNumber(a)
	nb, okB := ReleaseNumber(b)
	if !okA || !okB {
		return 0, false
	}
	return version.Dotted(na, nb)
}

// ReleasePage is the page of one release: our own address and the version, never a link GitHub sent.
func ReleasePage(v string) (string, bool) {
	if _, ok := ReleaseNumber(v); !ok {
		return "", false
	}
	return ReleasesPage + "/tag/" + v, true
}

// FetchRelease asks for the newest release and keeps only its version: GitHub's title, text and links
// are never used. Anything but a published release with a version of our form counts a failed check and
// leaves what was known, with an error of fixed text.
func FetchRelease(ctx context.Context, get GetFunc, st ReleaseState, now time.Time) (ReleaseState, error) {
	ctx, cancel := context.WithTimeout(ctx, releaseTimeout)
	defer cancel()
	fail := func(err error) (ReleaseState, error) {
		if st.FailedRuns++; st.FailingSince.IsZero() || st.FailingSince.After(now) {
			st.FailingSince = now
		}
		return st, err
	}
	res, err := get(ctx, fetch.Request{URL: ReleaseURL})
	if err != nil {
		return fail(errors.New("release check: request failed"))
	}
	if res.Status != http.StatusOK {
		return fail(fmt.Errorf("release check: HTTP %d", res.Status))
	}
	var a struct {
		Tag        string `json:"tag_name"`
		Draft      *bool  `json:"draft"`
		Prerelease *bool  `json:"prerelease"`
	}
	if json.Unmarshal(res.Body, &a) != nil || a.Draft == nil || a.Prerelease == nil {
		return fail(errors.New("release check: not a release"))
	}
	if _, ok := ReleaseNumber(a.Tag); !ok || *a.Draft || *a.Prerelease {
		return fail(errors.New("release check: not a published version"))
	}
	return ReleaseState{Latest: a.Tag, CheckedAt: now}, nil
}
