package records

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"time"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/fetch"
)

// cveBase is the CVE List's raw files: the same host as the cve-delta source, no API quota (probe
// finding 11).
const cveBase = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/"

var cveParts = regexp.MustCompile(`^CVE-(\d{4})-(\d{4,})$`)

// CVERecordURL is a record's path in the CVE List: cves/<year>/<number without its last three
// digits>xxx/<id>.json ("0xxx" for numbers below 1000: CVE-2026-0322 is in 0xxx).
func CVERecordURL(id string) (string, error) {
	m := cveParts.FindStringSubmatch(id)
	if m == nil {
		return "", errors.New("records: not a CVE ID")
	}
	n := m[2]
	group := n[:len(n)-3]
	if group == "" {
		group = "0"
	}
	return cveBase + m[1] + "/" + group + "xxx/" + id + ".json", nil
}

// CVEEntry is a stored CVE record. NoRecord: the CVE List had none (404) when last asked. Failures
// counts the answers in a row that arrived and were wrong (milestone 3e, Question 54): an entry with
// no record keeps FetchedAt as the time it was last asked.
type CVEEntry struct {
	Record    advisory.CVERecord `json:"record"`
	FetchedAt time.Time          `json:"fetched_at"`
	NoRecord  bool               `json:"no_record,omitempty"`
	Failures  int                `json:"failures,omitempty"`
}

// recordMaxFailures is how many wrong answers a CVE without a record gets before it is given up.
const recordMaxFailures = 4

// Waiting: no record yet, the CVE List did not say it has none, and fewer than four wrong answers.
func (e CVEEntry) Waiting() bool {
	return e.Record.ID == "" && !e.NoRecord && e.Failures < recordMaxFailures
}

// GivenUp: no record after four or more wrong answers. Its KEV entry is matched by its names, as a
// record-less entry is, and it is asked for again a week after the last ask.
func (e CVEEntry) GivenUp() bool {
	return e.Record.ID == "" && !e.NoRecord && e.Failures >= recordMaxFailures
}

// BackfillStat counts one run's backfill. Pending: KEV entries still without a stored entry, or
// still waited for; GivenUp: listed entries given up.
type BackfillStat struct {
	Listed, Stored, Fetched, NotFound, Failed, Pending, GivenUp int
	RateLimited                                                 bool
}

const (
	refreshAfter     = 30 * 24 * time.Hour // vendors revise ranges
	refreshNoRecords = 7 * 24 * time.Hour  // a 404, and a given-up record
)

// Backfill fetches the CVE record of every KEV entry over a few runs (Question 6): first the
// entries with no stored record, newest dateAdded first then by ID, so a new entry's record
// arrives in the run that lists it; then stored records over 30 days old (no-record entries over 7
// days), oldest fetch first. At most budget requests, paced; a 429 stops it for the run. The order
// depends only on the KEV list and the store: never on what is installed. The result holds only
// CVEs the KEV list names.
func Backfill(ctx context.Context, kev []advisory.KEVEntry, have map[string]CVEEntry, get GetFunc, now time.Time,
	budget int, pace func(context.Context) error) (map[string]CVEEntry, BackfillStat) {
	listed := map[string]advisory.KEVEntry{}
	for _, e := range kev {
		if _, dup := listed[e.CVE]; !dup {
			listed[e.CVE] = e
		}
	}
	out := map[string]CVEEntry{}
	for id, e := range have {
		if _, ok := listed[id]; ok {
			out[id] = e
		}
	}
	var missing []advisory.KEVEntry // not stored, or still waited for
	for _, e := range listed {
		if stored, ok := out[e.CVE]; !ok || stored.Waiting() {
			missing = append(missing, e)
		}
	}
	sort.Slice(missing, func(i, j int) bool {
		if missing[i].DateAdded != missing[j].DateAdded {
			return missing[i].DateAdded > missing[j].DateAdded
		}
		return missing[i].CVE < missing[j].CVE
	})
	var stale []string
	for id, e := range out {
		age := now.Sub(e.FetchedAt)
		switch {
		case e.Waiting(): // already in missing
		case age < 0: // saved by a wrong clock
			stale = append(stale, id)
		case e.NoRecord || e.GivenUp():
			if age > refreshNoRecords {
				stale = append(stale, id)
			}
		case age > refreshAfter:
			stale = append(stale, id)
		}
	}
	sort.Slice(stale, func(i, j int) bool {
		a, b := out[stale[i]].FetchedAt, out[stale[j]].FetchedAt
		if !a.Equal(b) {
			return a.Before(b)
		}
		return stale[i] < stale[j]
	})
	work := make([]string, 0, len(missing)+len(stale))
	for _, e := range missing {
		work = append(work, e.CVE)
	}
	work = append(work, stale...)

	st := BackfillStat{Listed: len(listed)}
	// wrong counts an answer that arrived and was wrong; a request error never does, so an outage
	// gives nothing up. A stored record keeps its record and its fetch time.
	wrong := func(id string) {
		e := out[id]
		e.Failures++
		if e.Record.ID == "" && !e.NoRecord {
			e.FetchedAt = now
		}
		out[id] = e
		st.Failed++
	}
	requests, errorsInARow := 0, 0
	for _, id := range work {
		if requests >= budget || ctx.Err() != nil || errorsInARow >= maxErrorsInARow {
			break
		}
		if requests > 0 && pace(ctx) != nil {
			break
		}
		u, err := CVERecordURL(id)
		if err != nil {
			st.Failed++
			continue
		}
		requests++
		res, err := get(ctx, fetch.Request{URL: u})
		if err != nil {
			st.Failed++
			errorsInARow++
			continue
		}
		errorsInARow = 0
		if rateLimited(res) {
			st.RateLimited = true
			break
		}
		switch res.Status {
		case http.StatusOK:
			rec, err := advisory.ParseCVERecord(res.Body)
			if err != nil || rec.ID != id { // a record for another CVE is never stored under this one
				wrong(id)
				continue
			}
			out[id] = CVEEntry{Record: rec, FetchedAt: now}
			st.Fetched++
		case http.StatusNotFound:
			out[id] = CVEEntry{FetchedAt: now, NoRecord: true}
			st.NotFound++
		default:
			wrong(id)
		}
	}
	st.Stored = len(out)
	for id := range listed {
		switch e, ok := out[id]; {
		case !ok || e.Waiting():
			st.Pending++
		case e.GivenUp():
			st.GivenUp++
		}
	}
	return out, st
}
