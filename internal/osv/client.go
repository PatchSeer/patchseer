package osv

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/fetch"
)

// OSV's API (probe finding 12, its docs read 2026-10-20): 1,000 queries per batch; a result carries
// next_page_token when one query has over 1,000 vulnerabilities or the batch over 3,000.
const (
	BatchURL  = "https://api.osv.dev/v1/querybatch"
	VulnURL   = "https://api.osv.dev/v1/vulns/"
	BatchSize = 1000
	maxPages  = 100 // a query still holding a page token after this many follow-ups is NOT CHECKED
	cacheKeep = 30 * 24 * time.Hour
)

// Deps are the requests Check makes: Post is fetch.Client.Post, Get fetch.Client.Get, Pace waits
// before every request after the first.
type Deps struct {
	Post func(ctx context.Context, url, contentType string, body []byte) (*fetch.Response, error)
	Get  func(context.Context, fetch.Request) (*fetch.Response, error)
	Pace func(context.Context) error
}

// Cached is a vulnerability detail kept between runs, re-used while OSV reports the same modified.
type Cached struct {
	Vuln     advisory.OSVVuln `json:"vuln"`
	LastUsed time.Time        `json:"last_used"`
}

// Result is what OSV answered. Vulns[q] present and empty: answered, nothing found. NotChecked:
// queries OSV did not answer (spec §6.1: those packages are NOT CHECKED, never "nothing found").
type Result struct {
	Vulns                          map[Query][]string
	NotChecked                     map[Query]bool
	Details                        map[string]advisory.OSVVuln
	DetailsMissing, Sent, Answered int
	RateLimited                    bool
}

type pkgJSON struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

// queryJSON's field order gives the exact bytes sent: the package, then the version (none for an
// MCP server run without one), then a page token only on a follow-up.
type queryJSON struct {
	Package   pkgJSON `json:"package"`
	Version   string  `json:"version,omitempty"`
	PageToken string  `json:"page_token,omitempty"`
}

var vulnID = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,100}$`)

// Check asks OSV about exactly the plan's queries (Task 4's Build is the only thing that decides
// them): in batches of 1,000, following page tokens to the end; then the detail of every distinct
// vulnerability, from the cache when OSV reports it unchanged. An unanswered batch makes every one
// of its queries NOT CHECKED; a failed page follow-up makes that query NOT CHECKED.
func Check(ctx context.Context, plan Plan, cache map[string]Cached, d Deps, now time.Time, detailBudget int) (Result, map[string]Cached) {
	r := Result{Vulns: map[Query][]string{}, NotChecked: map[Query]bool{}, Details: map[string]advisory.OSVVuln{}}
	requests := 0
	request := func() bool { // pace before every request after the first; false when the run must stop
		requests++
		return requests == 1 || d.Pace(ctx) == nil
	}
	modified := map[string]string{}
	var ids []string // distinct, in the order OSV named them
	for start := 0; start < len(plan.Queries); start += BatchSize {
		batch := plan.Queries[start:min(start+BatchSize, len(plan.Queries))]
		r.Sent += len(batch)
		qs := make([]queryJSON, len(batch))
		for i, q := range batch {
			qs[i] = queryJSON{Package: pkgJSON{Name: q.Name, Ecosystem: q.Ecosystem}, Version: q.Version}
		}
		var results []advisory.OSVResult
		err := errors.New("not asked")
		if request() {
			results, err = post(ctx, d, qs)
		}
		if err != nil {
			for _, q := range batch {
				r.NotChecked[q] = true
			}
			continue
		}
		for i, q := range batch {
			found := []string{}
			res := results[i]
			for page := 0; ; page++ {
				for _, v := range res.Vulns {
					found = append(found, v.ID)
					if _, seen := modified[v.ID]; !seen {
						ids = append(ids, v.ID)
					}
					modified[v.ID] = v.Modified
				}
				if res.NextPageToken == "" {
					break
				}
				if page >= maxPages || !request() {
					r.NotChecked[q] = true
					break
				}
				next := qs[i]
				next.PageToken = res.NextPageToken
				more, err := post(ctx, d, []queryJSON{next})
				if err != nil {
					r.NotChecked[q] = true
					break
				}
				res = more[0]
			}
			if r.NotChecked[q] {
				continue
			}
			r.Vulns[q] = found
			r.Answered++
		}
	}

	out := map[string]Cached{}
	for id, c := range cache {
		out[id] = c
	}
	fetched := 0
	for _, id := range ids {
		c, inCache := out[id]
		if inCache && c.Vuln.Modified == modified[id] {
			r.Details[id] = c.Vuln
			out[id] = Cached{Vuln: c.Vuln, LastUsed: now}
			continue
		}
		v, ok := advisory.OSVVuln{}, false
		if vulnID.MatchString(id) && !r.RateLimited && fetched < detailBudget && ctx.Err() == nil && request() {
			fetched++
			v, ok = detail(ctx, d, id, &r)
		}
		switch {
		case ok:
			r.Details[id] = v
			out[id] = Cached{Vuln: v, LastUsed: now}
		case inCache: // changed, and not fetched again: the older copy keeps its finding's key, counted
			r.Details[id] = c.Vuln
			out[id] = Cached{Vuln: c.Vuln, LastUsed: now}
			r.DetailsMissing++
		default:
			r.DetailsMissing++
		}
	}
	for id, c := range out {
		if now.Sub(c.LastUsed) > cacheKeep {
			delete(out, id)
		}
	}
	return r, out
}

func post(ctx context.Context, d Deps, qs []queryJSON) ([]advisory.OSVResult, error) {
	body, err := json.Marshal(struct {
		Queries []queryJSON `json:"queries"`
	}{qs})
	if err != nil {
		return nil, err
	}
	res, err := d.Post(ctx, BatchURL, "application/json", body)
	if err != nil {
		return nil, err
	}
	if res.Status != http.StatusOK {
		return nil, errors.New("osv: the batch was not answered")
	}
	return advisory.ParseOSVBatch(res.Body, len(qs))
}

// detail fetches one vulnerability; a 429 stops further detail requests for the run.
func detail(ctx context.Context, d Deps, id string, r *Result) (advisory.OSVVuln, bool) {
	res, err := d.Get(ctx, fetch.Request{URL: VulnURL + url.PathEscape(id)})
	if err != nil {
		return advisory.OSVVuln{}, false
	}
	if res.Status == http.StatusTooManyRequests {
		r.RateLimited = true
		return advisory.OSVVuln{}, false
	}
	if res.Status != http.StatusOK {
		return advisory.OSVVuln{}, false
	}
	v, err := advisory.ParseOSVVuln(res.Body)
	if err != nil || v.ID != id {
		return advisory.OSVVuln{}, false
	}
	return v, true
}

// Summary goes into status.json: counts only.
type Summary struct {
	Queries        int `json:"queries"`
	Answered       int `json:"answered"`
	NotChecked     int `json:"not_checked"`
	NotSentPrivate int `json:"not_sent_private"`
	NotCheckable   int `json:"not_checkable"`
	DetailsMissing int `json:"details_missing"`
}

// Summarize counts a plan and its result. NotCheckable sums the three non-private reasons an item
// was not sent.
func Summarize(plan Plan, r Result) Summary {
	return Summary{
		Queries: len(plan.Queries), Answered: r.Answered, NotChecked: len(r.NotChecked),
		NotSentPrivate: plan.NotSent[NotSentPrivate],
		NotCheckable:   plan.NotSent[NotSentNoVersion] + plan.NotSent[NotSentNotRegistry] + plan.NotSent[NotSentNotChecked],
		DetailsMissing: r.DetailsMissing,
	}
}
