package runner

import (
	"context"
	"path/filepath"
	"time"

	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/records"
	"github.com/patchseer/patchseer/internal/state"
)

// ReleaseStatus is status.json's release block: is a newer PatchSeer out? State is a fixed code: newer,
// current (at CheckedAt), failed (the last check did), own_build (made from a commit: nothing to
// compare, nothing asked), off (turned off in settings.json: nothing asked) or not_checked (never online yet). A newer version once seen stays "newer"
// while later checks fail.
type ReleaseStatus struct {
	State        string `json:"state"`
	Latest       string `json:"latest,omitempty"`
	CheckedAt    string `json:"checked_at,omitempty"`
	FailedRuns   int    `json:"failed_runs"`
	FailingSince string `json:"failing_since,omitempty"`
}

const (
	noteReleaseUnread    = "release.json unreadable; the check for a newer PatchSeer starts over"
	noteReleaseUnwritten = "release.json not written: the check for a newer PatchSeer is repeated next scan"
)

// checkRelease sets st.Release and asks GitHub when the check is due and online. It gives the state to
// keep, nil when nothing new is to be kept. Whatever happens here never fails the scan.
func checkRelease(ctx context.Context, p paths.Paths, env Env, running string, online bool, st *Status, now time.Time) *records.ReleaseState {
	if env.Release == nil {
		return nil
	}
	if !env.Settings.UpdateCheck {
		st.Release = &ReleaseStatus{State: "off"}
		return nil
	}
	if _, ok := records.ReleaseNumber(running); !ok {
		st.Release = &ReleaseStatus{State: "own_build"}
		return nil
	}
	var rs records.ReleaseState
	if _, err := state.ReadJSON(filepath.Join(p.State, "release.json"), &rs); err != nil {
		st.Notes = append(st.Notes, noteReleaseUnread)
		rs = records.ReleaseState{}
	}
	if _, ok := records.ReleaseNumber(rs.Latest); !ok { // a version this program never stored
		rs.Latest, rs.CheckedAt = "", time.Time{}
	}
	if rs.CheckedAt.After(now) { // the clock was moved back, or the file is damaged: no answer to rely on
		rs.CheckedAt = time.Time{}
	}
	rs.FailedRuns = max(rs.FailedRuns, 0)
	var keep *records.ReleaseState
	if online && rs.Due(now) {
		rs, _ = records.FetchRelease(ctx, env.Release, rs, now) // a failure is in rs, and status.json says so
		keep = &rs
	}
	st.Release = releaseStatus(rs, running)
	return keep
}

func releaseStatus(rs records.ReleaseState, running string) *ReleaseStatus {
	r := &ReleaseStatus{Latest: rs.Latest, FailedRuns: rs.FailedRuns, CheckedAt: utc(rs.CheckedAt), FailingSince: utc(rs.FailingSince)}
	cmp, known := records.CompareReleases(rs.Latest, running)
	switch {
	case known && cmp > 0:
		r.State = "newer"
	case rs.FailedRuns > 0 || !rs.FailingSince.IsZero():
		r.State = "failed"
	case known && !rs.CheckedAt.IsZero():
		r.State = "current"
	default:
		r.State = "not_checked"
	}
	return r
}

// utc is t as status.json writes a time; a zero time is left out.
func utc(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
