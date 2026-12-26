package records

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/feeds"
	"github.com/patchseer/patchseer/internal/fetch"
)

// msrcBase is where changes.csv's relative paths live: a derived URL stays on the source's host
// (spec §5.4), and only a path of the form YYYY/msrc_<lower-case id>.json is ever asked for.
const msrcBase = "https://msrc.microsoft.com/csaf/advisories/"

var msrcPath = regexp.MustCompile(`^[0-9]{4}/msrc_[a-z0-9-]+\.json$`)

// msrcCVEPath is a document path whose name is a CVE ID (an ADV document's is not).
var msrcCVEPath = regexp.MustCompile(`^[0-9]{4}/msrc_(cve-[0-9]{4}-[0-9]{4,})\.json$`)

// MSRCPathCVE is the CVE ID a document path names ("2025/msrc_cve-2025-21333.json" gives
// "CVE-2025-21333"), "" for any other form: an ADV document, a refused path.
func MSRCPathCVE(path string) string {
	m := msrcCVEPath.FindStringSubmatch(path)
	if m == nil {
		return ""
	}
	return strings.ToUpper(m[1])
}

const (
	msrcWindow = 90 * 24 * time.Hour  // a first run backfills 90 days of changes over a few runs
	msrcKeep   = 365 * 24 * time.Hour // PruneMSRC drops older documents
	// MSRCMaxFailures: a document failing this often at one change is left until it changes again
	MSRCMaxFailures = 4
	// msrcParser is the parser's version, stored on each document read: a partly read document stored
	// by an older parser is fetched once more (2: Windows-named apps are told apart from editions; 3: an edition with no fix is told apart from one not understood).
	msrcParser = 3
)

// MSRCEntry is a stored MSRC document's parsed facts, at the change changes.csv listed for it.
type MSRCEntry struct {
	Changed   time.Time        `json:"changed"`
	Doc       advisory.MSRCDoc `json:"doc"`
	FetchedAt time.Time        `json:"fetched_at"`
	Failures  int              `json:"failures,omitempty"`
	// Empty: the document names no CVE (advisory.ErrNoCVE): fetched at this change, nothing to
	// match (3b minor m7). MSRCQueue asks again only when it changes.
	Empty bool `json:"empty,omitempty"`
	// Parser is the msrcParser that read the document (absent: 1, before it was recorded).
	Parser int `json:"parser,omitempty"`
}

// MSRCQueue lists the documents to fetch: every row of changes.csv changed in the last 90 days that
// the store lacks, holds at an older change, or failed fewer than 4 times at this change; newest
// change first, then by path. A path that is not YYYY/msrc_<id>.json is refused and counted. The
// queue depends only on changes.csv and the store, never on what is installed (Question 6). A row
// older than 90 days is queued too, by the same rules, when need names its CVE: the document an
// open Windows item came from, so the read rule never holds that item for ever (3b second review
// M3: a lost store refills only 90 days). It is the same host and path form, inside the budget.
func MSRCQueue(rows []feeds.Item, have map[string]MSRCEntry, now time.Time, need map[string]bool) (queue []string, refused int) {
	// reparse: read partly by an older parser, so fetched once more, whatever its age, first in line
	// (2026-10-28: Windows-named apps read as editions the parser could not understand).
	reparse := func(path string) bool {
		e, ok := have[path]
		return ok && !e.Empty && e.Parser < msrcParser && e.Doc.Unparsed > 0
	}
	latest := map[string]time.Time{}
	for _, r := range rows {
		if !msrcPath.MatchString(r.ID) {
			refused++
			continue
		}
		if cve := MSRCPathCVE(r.ID); now.Sub(r.Published) > msrcWindow && (cve == "" || !need[cve]) && !reparse(r.ID) {
			continue
		}
		if t, ok := latest[r.ID]; !ok || r.Published.After(t) {
			latest[r.ID] = r.Published
		}
	}
	for path, changed := range latest {
		if e, ok := have[path]; ok && !e.Changed.Before(changed) {
			// Given up on until it changes again (a re-read too), or stored at this change by this parser.
			if e.Failures >= MSRCMaxFailures || (e.Failures == 0 && !reparse(path)) {
				continue
			}
		}
		queue = append(queue, path)
	}
	sort.Slice(queue, func(i, j int) bool {
		if ri, rj := reparse(queue[i]), reparse(queue[j]); ri != rj {
			return ri
		}
		a, b := latest[queue[i]], latest[queue[j]]
		if !a.Equal(b) {
			return a.After(b)
		}
		return queue[i] < queue[j]
	})
	return queue, refused
}

// MSRCStat counts one run's MSRC fetches. Pending: queued documents not asked for this run.
type MSRCStat struct {
	Queued, Fetched, Failed, Pending int
	RateLimited                      bool
	Empty                            int // fetched documents that name no CVE (counted in Fetched too)
}

// FetchMSRC asks for the queued documents in order, at most budget, paced; a 429 stops it for the
// run, and so do 3 server errors or network failures in a row. A success stores the document's parsed facts at its change. A failure (another non-200, a
// document that does not parse) counts against that path at its change, and KEEPS whatever was
// stored before: a revision that fails to arrive never erases the facts already known.
func FetchMSRC(ctx context.Context, queue []string, changed map[string]time.Time, have map[string]MSRCEntry, get GetFunc,
	now time.Time, budget int, pace func(context.Context) error) (map[string]MSRCEntry, MSRCStat) {
	out := make(map[string]MSRCEntry, len(have))
	for k, v := range have {
		out[k] = v
	}
	st := MSRCStat{Queued: len(queue)}
	fail := func(path string) {
		e := out[path]
		if !e.Changed.Equal(changed[path]) {
			e.Failures = 0
		}
		e.Changed = changed[path]
		e.Failures++
		out[path] = e
		st.Failed++
	}
	asked, errorsInARow := 0, 0
	for _, path := range queue {
		if asked >= budget || ctx.Err() != nil || errorsInARow >= maxErrorsInARow {
			break
		}
		if !msrcPath.MatchString(path) { // MSRCQueue refuses these; never asked for
			continue
		}
		if asked > 0 && pace(ctx) != nil {
			break
		}
		asked++
		res, err := get(ctx, fetch.Request{URL: msrcBase + path})
		if err != nil {
			errorsInARow++
			fail(path)
			continue
		}
		if res.Status < 500 {
			errorsInARow = 0
		}
		if rateLimited(res) {
			asked-- // not answered: still pending
			st.RateLimited = true
			break
		}
		if res.Status != http.StatusOK {
			if res.Status >= 500 { // the server's fault, not the document's: an outage must not use up every document's tries
				errorsInARow++
			}
			fail(path)
			continue
		}
		doc, err := advisory.ParseMSRC(res.Body)
		if errors.Is(err, advisory.ErrNoCVE) { // read, and nothing to match: never a failure (3b minor m7)
			out[path] = MSRCEntry{Changed: changed[path], FetchedAt: now, Empty: true, Parser: msrcParser}
			st.Fetched++
			st.Empty++
			continue
		}
		if err != nil {
			fail(path)
			continue
		}
		out[path] = MSRCEntry{Changed: changed[path], Doc: doc, FetchedAt: now, Parser: msrcParser}
		st.Fetched++
	}
	st.Pending = len(queue) - asked
	return out, st
}

// PruneMSRC drops documents whose last change is over a year old, except one keep names by its CVE
// (an open Windows item came from it: 3b second review M3).
func PruneMSRC(have map[string]MSRCEntry, now time.Time, keep map[string]bool) {
	for path, e := range have {
		if now.Sub(e.Changed) > msrcKeep && !keep[e.Doc.CVE] && !keep[MSRCPathCVE(path)] {
			delete(have, path)
		}
	}
}
