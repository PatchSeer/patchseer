package sources

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/feeds"
	"github.com/patchseer/patchseer/internal/fetch"
)

const (
	githubReserve    = 10             // keyless calls left for others sharing the same exit IP
	githubStaleAfter = 48 * time.Hour // spec §5.4
)

// collectGitHub checks the named repos' advisories in rotation within GitHub's keyless budget.
func collectGitHub(ctx context.Context, s Source, h Health, d Deps) Outcome {
	now := d.Now()
	h.LastAttempt = now
	if h.Since.IsZero() {
		h.Since = now
	}
	failedNow := map[string]bool{} // reached this run and refused (404, unparseable): a wrong repo
	checkedAt := map[string]time.Time{}
	for r, t := range h.Repos {
		if !t.After(now) { // a time still to come was saved by a wrong clock: as if never checked
			checkedAt[r] = t
		}
	}
	h.Repos = checkedAt
	order := append([]string(nil), s.Repos...)
	sort.SliceStable(order, func(i, j int) bool { return checkedAt[order[i]].Before(checkedAt[order[j]]) })
	o := Outcome{Source: s}
	checked := 0
	var notes []string
	lastFail := OK
	for _, repo := range order {
		res, err := d.Get(ctx, fetch.Request{URL: strings.ReplaceAll(s.URL, "{repo}", repo)})
		if err != nil {
			st, detail := classifyFetchError(ctx, hostOf(s.URL), err, d.Resolve)
			lastFail = st
			notes = append(notes, detail)
			break // the network or GitHub itself is failing: the other repos would fail the same way
		}
		h.Proto = res.Proto
		st, detail := classifyResponse(res)
		if st == RateLimited {
			lastFail = st
			notes = append(notes, "stopped: "+detail)
			break
		}
		if st != OK {
			lastFail = st
			notes = append(notes, repo+": "+detail)
			failedNow[repo] = true
			continue
		}
		items, perr := feeds.Parse(s.Type, res.Body, s.Parse, now)
		if perr != nil {
			lastFail = Unreadable
			notes = append(notes, repo+": could not parse")
			failedNow[repo] = true
			continue
		}
		checkedAt[repo] = now
		checked++
		o.Items = append(o.Items, items...)
		if o.RepoBodies == nil {
			o.RepoBodies = map[string][]byte{}
		}
		o.RepoBodies[repo] = res.Body
		if rem, err := strconv.Atoi(res.Header.Get("X-RateLimit-Remaining")); err == nil && rem <= githubReserve {
			notes = append(notes, "stopped: keyless GitHub budget nearly used")
			break
		}
	}
	h.StaleRepos = 0
	for _, repo := range s.Repos {
		last := checkedAt[repo]
		if last.IsZero() && !failedNow[repo] {
			last = h.Since // never reached yet: measured from when the rotation started
		}
		if now.Sub(last) > githubStaleAfter {
			h.StaleRepos++
		}
	}
	detail := fmt.Sprintf("checked %d of %d repos", checked, len(s.Repos))
	if h.StaleRepos > 0 {
		detail += fmt.Sprintf("; %d unchecked for over 48 h", h.StaleRepos)
	}
	if len(notes) > 0 {
		detail += "; " + strings.Join(notes, "; ")
	}
	if checked == 0 {
		if lastFail == OK {
			lastFail = Unreachable
		}
		o.Health = failed(h, lastFail, detail)
		return o
	}
	o.New = o.Items // milestone 3 deduplicates by advisory ID
	o.Health = succeeded(h, OK, detail, len(o.Items), now)
	return o
}
