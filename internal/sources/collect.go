package sources

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/feeds"
	"github.com/patchseer/patchseer/internal/fetch"
)

const (
	failRunsForDown = 4                // spec §5.3 and §5.5
	cursorOverlap   = 6 * time.Hour    // spec §5.4
	dueSlack        = 30 * time.Minute // a run a little early still fetches
)

// Deps is everything the collector reaches outside itself, so tests can replace it.
type Deps struct {
	Get     func(context.Context, fetch.Request) (*fetch.Response, error)
	Resolve func(context.Context, string) ([]net.IP, error) // 1.1.1.1, cause naming only
	Now     func() time.Time
	Cached  func(id string) ([]byte, bool)
}

// Outcome is one source's result this run. Items is everything parsed; New is what milestone 3
// matches (snapshot sources: everything; incremental sources: past the cursor).
type Outcome struct {
	Source Source
	Health Health
	Items  []feeds.Item
	New    []feeds.Item
	Body   []byte // a snapshot source answered 200: the body to cache
	// BodyBytes is the decompressed size of the body parsed this run (0 for a 304 of a source that
	// is not a snapshot).
	BodyBytes int
	// RepoBodies (github_advisories only): each repo answered 200 this run whose body parsed, the
	// body as received, for the matcher's typed list (records.MergeGHSA).
	RepoBodies map[string][]byte
}

// Summary goes into status.json: counts and source IDs only (spec §7.3).
type Summary struct {
	Listed                int            `json:"listed"`
	Due                   int            `json:"due"`
	NotDue                int            `json:"not_due"`
	NotDueFailing         int            `json:"not_due_failing"` // of NotDue: failed when last checked
	NotAttempted          int            `json:"not_attempted"`   // due, but the run's time ran out
	Examined              int            `json:"examined"`
	Failed                int            `json:"failed"`
	ByState               map[string]int `json:"by_state"`
	BackboneDown          []string       `json:"backbone_down"`
	BackboneFailedThisRun []string       `json:"backbone_failed_this_run"`
	NonBackboneFailing    int            `json:"non_backbone_failing"`
	Quiet                 int            `json:"quiet"`
	// DecidingUnchecked counts the sources that decide findings (Source.Decides) whose last check
	// failed, or was due and not made.
	DecidingUnchecked int `json:"deciding_unchecked"`
	GapNotes          int `json:"gap_notes"`
	// NotNeeded counts the sources the user's settings left out of this run's fetch (a phone
	// bulletin not named in settings.json; set by the runner from FetchList). A count only, never
	// the IDs: a source ID can name a product.
	NotNeeded int `json:"not_needed"`
	// LargestBodyMB is the largest decompressed body parsed this run, in MB with one decimal: a
	// big-day peak memory explains itself beside it (Question 31).
	LargestBodyMB float64 `json:"largest_body_mb"`
}

// Due: never tried, tried long enough ago, or tried "later than now". A clock that was wrong once saves such
// a time, and it must not stop the source until that date comes.
func Due(s Source, h Health, now time.Time) bool {
	return h.LastAttempt.IsZero() || h.LastAttempt.After(now) || now.Sub(h.LastAttempt) >= time.Duration(s.FetchEveryHours)*time.Hour-dueSlack
}

// Collect fetches every due source in list order, one at a time. It does not save anything: the
// runner commits the outcomes only when the run was neither offline nor interrupted by sleep
// (spec §3.2a), so those runs count no failure.
func Collect(ctx context.Context, list []Source, prev map[string]Health, d Deps) ([]Outcome, Summary) {
	sum := Summary{Listed: len(list), ByState: map[string]int{}, BackboneDown: []string{}, BackboneFailedThisRun: []string{}}
	next := map[string]Health{}
	for id, h := range prev {
		next[id] = h
	}
	var outs []Outcome
	largest := 0 // the largest body parsed this run, in bytes
	unchecked := func(s Source) {
		if s.Decides() {
			sum.DecidingUnchecked++
		}
	}
	for _, s := range list {
		h := prev[s.ID]
		if !Due(s, h, d.Now()) {
			sum.NotDue++
			if !h.State.Examined() {
				sum.NotDueFailing++
				unchecked(s)
			}
			continue
		}
		if ctx.Err() != nil {
			sum.NotAttempted++
			unchecked(s)
			continue
		}
		sum.Due++
		var o Outcome
		if s.Type == "github_advisories" {
			o = collectGitHub(ctx, s, h, d)
		} else {
			o = collectOne(ctx, s, h, d)
		}
		outs = append(outs, o)
		largest = max(largest, o.BodyBytes)
		next[s.ID] = o.Health
		sum.ByState[string(o.Health.State)]++
		if !o.Health.State.Examined() {
			unchecked(s)
		}
		switch {
		case o.Health.State.Examined():
			sum.Examined++
		case s.Backbone:
			sum.Failed++
			sum.BackboneFailedThisRun = append(sum.BackboneFailedThisRun, s.ID)
		default:
			sum.Failed++
			sum.NonBackboneFailing++
		}
		if o.Health.Quiet {
			sum.Quiet++
		}
		if o.Health.GapNote != "" && s.GapFallback == "" && !s.CountOnly { // a count-only source's items are never used
			sum.GapNotes++
		}
	}
	sum.BackboneDown = BackboneDown(list, next)
	sum.LargestBodyMB = math.Round(float64(largest)/1e5) / 10
	return outs, sum
}

// BackboneDown lists backbone sources failing 4 runs in a row, or with GitHub repos unchecked for
// 48 hours (spec §5.3, §5.4).
func BackboneDown(list []Source, health map[string]Health) []string {
	down := []string{}
	for _, s := range list {
		h := health[s.ID]
		if s.Backbone && (h.FailStreak >= failRunsForDown || h.StaleRepos > 0) {
			down = append(down, s.ID)
		}
	}
	return down
}

func collectOne(ctx context.Context, s Source, h Health, d Deps) Outcome {
	now := d.Now()
	h.LastAttempt = now
	o := Outcome{Source: s}
	var cached []byte
	haveCache := false
	if s.Snapshot && d.Cached != nil {
		cached, haveCache = d.Cached(s.ID)
	}
	res, err := d.Get(ctx, conditionalRequest(s, h, haveCache))
	if err == nil && res.Status == http.StatusNotModified && s.Snapshot && !haveCache {
		// A 304 with nothing cached cannot be matched: fetch again without validators (spec §5.4).
		res, err = d.Get(ctx, fetch.Request{URL: s.URL, RedirectHosts: s.RedirectHosts})
	}
	if err != nil {
		st, detail := classifyFetchError(ctx, hostOf(s.URL), err, d.Resolve)
		o.Health = failed(h, st, detail)
		return o
	}
	h.Proto = res.Proto
	st, detail := classifyResponse(res)
	if res.Status == http.StatusNotFound || res.Status == http.StatusGone {
		h.NotFoundStreak++
		if h.NotFoundStreak >= failRunsForDown {
			st, detail = Dead, fmt.Sprintf("HTTP %d for %d runs in a row", res.Status, h.NotFoundStreak)
		}
	} else {
		h.NotFoundStreak = 0
	}
	if st != OK && st != NotModified {
		o.Health = failed(h, st, detail)
		return o
	}
	body := res.Body
	if st == NotModified {
		if !s.Snapshot {
			h.Quiet = isQuiet(s, h, now)
			o.Health = succeeded(h, NotModified, "", h.Items, now)
			return o
		}
		body = cached
	}
	o.BodyBytes = len(body)
	items, perr := feeds.Parse(s.Type, body, s.Parse, now)
	if (perr != nil || len(items) < s.MinItems) && st == OK && challenge(res) {
		// Only a 200 that failed to parse is tested: a feed that parsed fine may well say "captcha".
		o.Health = failed(h, BotWall, "HTTP 200 challenge page: refuses an honest client (never bypassed)")
		return o
	}
	if perr != nil {
		// Fixed text only: a parser's message can quote the body (a root element name, an entity),
		// and Detail reaches health.json and the live-check console (final review, 2026-10-16).
		o.Health = failed(h, Unreadable, "could not parse the body as "+s.Type)
		return o
	}
	if len(items) < s.MinItems {
		o.Health = failed(h, Unreadable, fmt.Sprintf("%d items, fewer than the minimum %d", len(items), s.MinItems))
		return o
	}
	if st == OK {
		h.ETag, h.LastModified = res.ETag, res.LastModified
		if digest := itemsDigest(items); digest != h.ItemsSHA256 {
			h.ItemsSHA256, h.ChangedAt = digest, now
		}
		if s.Snapshot {
			o.Body = body
		}
	}
	o.Items = items
	o.New, h = advanceCursor(s, h, items)
	h.Quiet = isQuiet(s, h, now)
	h.MovedTo = ""
	if res.MovedTo != "" {
		h.MovedTo = cleanText(res.MovedTo)
		st, detail = Moved, "permanent redirect: update the url to the new address"
	}
	o.Health = succeeded(h, st, detail, len(items), now)
	if s.CountOnly { // its health and cursor are computed: no item is held for the rest of the run
		o.Items, o.New = nil, nil
	}
	return o
}

// conditionalRequest builds the request, with validators only when they can be trusted.
func conditionalRequest(s Source, h Health, haveCache bool) fetch.Request {
	r := fetch.Request{URL: s.URL, RedirectHosts: s.RedirectHosts}
	if s.NoConditional || (s.Snapshot && !haveCache) {
		return r
	}
	if sendableHeaderValue(h.ETag) {
		r.ETag = h.ETag
	}
	// A Last-Modified older than the newest item already seen is stale (CIS, 2026-10-15): sending
	// it would let a 304 hide new items. Never send it.
	if lm, err := http.ParseTime(h.LastModified); err == nil && !h.NewestItem.After(lm) {
		r.LastModified = h.LastModified
	}
	return r
}

// sendableHeaderValue: Go refuses to send a header value holding a control byte (other than a tab)
// or DEL, so the request would fail before it leaves, every run. Such a stored validator is dropped.
func sendableHeaderValue(v string) bool {
	for i := 0; i < len(v); i++ {
		if c := v[i]; (c < 0x20 && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}

// itemsDigest hashes the sorted item IDs: the set of items, not the body's bytes, is the news. A
// page that differs on every request (a nonce, a timestamp) with the same items has not changed.
func itemsDigest(items []feeds.Item) string {
	ids := make([]string, len(items))
	for i, it := range items {
		ids[i] = it.ID
	}
	sort.Strings(ids)
	sum := sha256.Sum256([]byte(strings.Join(ids, "\n")))
	return hex.EncodeToString(sum[:])
}

// advanceCursor returns the items milestone 3 should match and moves the cursor.
func advanceCursor(s Source, h Health, items []feeds.Item) ([]feeds.Item, Health) {
	var newest, oldest time.Time
	for _, it := range items {
		if !it.Dated {
			continue
		}
		if it.Published.After(newest) {
			newest = it.Published
		}
		if oldest.IsZero() || it.Published.Before(oldest) {
			oldest = it.Published
		}
	}
	if newest.After(h.NewestItem) {
		h.NewestItem = newest
	}
	if s.Snapshot {
		return items, h // whole lists are matched in full every run (spec §5.1)
	}
	h.GapNote = ""
	if !h.Cursor.IsZero() && !oldest.IsZero() && oldest.After(h.Cursor) {
		h.GapNote = fmt.Sprintf("may have missed items between %s and %s",
			h.Cursor.Format(time.RFC3339), oldest.Format(time.RFC3339))
		if s.GapFallback != "" {
			h.GapNote += "; covered by " + s.GapFallback
		}
	}
	var fresh []feeds.Item
	for _, it := range items {
		if !it.Dated || h.Cursor.IsZero() || it.Published.After(h.Cursor.Add(-cursorOverlap)) {
			fresh = append(fresh, it)
		}
	}
	if newest.After(h.Cursor) {
		h.Cursor = newest
	}
	return fresh, h
}

// isQuiet: no new item for more than 3 x cadence_days (spec §5.5). Undated sources use the last
// time their set of item IDs changed; a source with cadence 0 is never quiet.
func isQuiet(s Source, h Health, now time.Time) bool {
	if s.CadenceDays == 0 {
		return false
	}
	ref := h.NewestItem
	if ref.IsZero() {
		ref = h.ChangedAt
	}
	return !ref.IsZero() && now.Sub(ref) > time.Duration(3*s.CadenceDays)*24*time.Hour
}

func failed(h Health, st State, detail string) Health {
	h.State, h.Detail = st, detail
	h.FailStreak++
	return h
}

func succeeded(h Health, st State, detail string, items int, now time.Time) Health {
	h.State, h.Detail, h.Items = st, detail, items
	h.FailStreak = 0
	h.LastSuccess = now
	return h
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}
