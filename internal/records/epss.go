package records

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/patchseer/patchseer/internal/fetch"
	"github.com/patchseer/patchseer/internal/state"
)

// EPSSURL is the whole EPSS file, one a day, the same for everyone (spec §5.2): it orders
// findings within a tier and never decides one.
const EPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

// EPSSState is what the run keeps about the EPSS file between runs (in state\match.json).
// ScoreDate and Rows are filled by the runner once the file is read.
type EPSSState struct {
	ETag         string    `json:"etag,omitempty"`
	LastModified string    `json:"last_modified,omitempty"`
	FetchedAt    time.Time `json:"fetched_at,omitzero"`
	ScoreDate    string    `json:"score_date,omitempty"`
	Rows         int       `json:"rows"`
	FailedRuns   int       `json:"failed_runs"`
}

// FetchEPSS asks for the EPSS file and keeps it at path (a fixed name, overwritten, never
// deleted). Validators are sent only when the file is there, since a 304 needs it. A 200 that is
// gzip is written and returned; a 304 returns the file. Anything else counts a failed run, leaves
// the file as it was and returns its bytes when there are any (stale but usable), with an error of
// fixed text. A success never resets FailedRuns: the runner does, once the file passes its row
// check (3c minor M3: a file that is always short would otherwise restart its streak every day).
func FetchEPSS(ctx context.Context, get GetFunc, path string, st EPSSState, now time.Time) (EPSSState, []byte, error) {
	have, _ := os.ReadFile(path)
	req := fetch.Request{URL: EPSSURL}
	if have != nil {
		req.ETag, req.LastModified = st.ETag, st.LastModified
	}
	fail := func(err error) (EPSSState, []byte, error) {
		st.FailedRuns++
		return st, have, err
	}
	res, err := get(ctx, req)
	if err != nil {
		return fail(errors.New("epss: request failed"))
	}
	switch {
	case res.Status == http.StatusNotModified && have != nil:
		st.FetchedAt = now
		return st, have, nil
	case res.Status != http.StatusOK:
		return fail(fmt.Errorf("epss: HTTP %d", res.Status))
	case !bytes.HasPrefix(res.Body, []byte{0x1f, 0x8b}):
		return fail(errors.New("epss: not gzip"))
	}
	if err := state.WriteFile(path, res.Body); err != nil {
		return fail(errors.New("epss: could not be saved"))
	}
	st.ETag, st.LastModified, st.FetchedAt = res.ETag, res.LastModified, now
	return st, res.Body, nil
}
