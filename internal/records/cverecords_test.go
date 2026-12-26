package records

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/fetch"
)

var now = time.Date(2026, 10, 21, 7, 0, 0, 0, time.UTC)

func TestCVERecordURL(t *testing.T) {
	for id, want := range map[string]string{
		"CVE-2026-96951":  "2026/96xxx/CVE-2026-96951.json",
		"CVE-2026-110136": "2026/110xxx/CVE-2026-110136.json",
		"CVE-2023-22894":  "2023/22xxx/CVE-2023-22894.json",
		"CVE-2026-0322":   "2026/0xxx/CVE-2026-0322.json",
		"CVE-2026-1234":   "2026/1xxx/CVE-2026-1234.json",
	} {
		if got, err := CVERecordURL(id); err != nil || got != cveBase+want {
			t.Errorf("%s: %q %v", id, got, err)
		}
	}
	for _, bad := range []string{"CVE-26-1", "CVE-2026-12/../x", ""} {
		if _, err := CVERecordURL(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

// fakeRecords answers a record URL with a minimal valid record for that ID, or the status in codes.
type fakeRecords struct {
	asked []string
	codes map[string]int
}

func (f *fakeRecords) get(_ context.Context, r fetch.Request) (*fetch.Response, error) {
	f.asked = append(f.asked, r.URL)
	id := strings.TrimSuffix(r.URL[strings.LastIndex(r.URL, "/")+1:], ".json")
	if c, ok := f.codes[id]; ok {
		return &fetch.Response{Status: c}, nil
	}
	body := fmt.Sprintf(`{"cveMetadata":{"cveId":%q,"state":"PUBLISHED"},"containers":{"cna":{"affected":[]}}}`, id)
	return &fetch.Response{Status: 200, Body: []byte(body)}, nil
}

func noPace(context.Context) error { return nil }

func kev(pairs ...string) []advisory.KEVEntry { // id, dateAdded, id, dateAdded...
	var out []advisory.KEVEntry
	for i := 0; i < len(pairs); i += 2 {
		out = append(out, advisory.KEVEntry{CVE: pairs[i], DateAdded: pairs[i+1]})
	}
	return out
}

func idsAsked(f *fakeRecords) []string {
	var out []string
	for _, u := range f.asked {
		out = append(out, strings.TrimSuffix(u[strings.LastIndex(u, "/")+1:], ".json"))
	}
	return out
}

func TestBackfillOrderBudgetAndPending(t *testing.T) {
	k := kev("CVE-2026-2222", "2026-10-15", "CVE-2026-3333", "2026-10-01", "CVE-2026-1111", "2026-10-15", "CVE-2026-4444", "2026-09-01")
	have := map[string]CVEEntry{"CVE-2026-3333": {Record: advisory.CVERecord{ID: "CVE-2026-3333"}, FetchedAt: now.Add(-24 * time.Hour)}}
	f := &fakeRecords{}
	got, st := Backfill(context.Background(), k, have, f.get, now, 2, noPace)
	if !slices.Equal(idsAsked(f), []string{"CVE-2026-1111", "CVE-2026-2222"}) {
		t.Fatalf("asked %v: newest dateAdded first, then by ID", idsAsked(f))
	}
	if st.Fetched != 2 || st.Pending != 1 || st.Listed != 4 || len(got) != 3 {
		t.Fatalf("stat %+v, stored %d", st, len(got))
	}
}

// A new KEV entry's record arrives in the run that lists it: the newest dateAdded is asked first,
// whatever its ID (in the test above, ID order and date order agree; here they do not).
func TestBackfillNewestKEVEntryFirst(t *testing.T) {
	f := &fakeRecords{}
	Backfill(context.Background(), kev("CVE-2026-1000", "2026-09-01", "CVE-2026-9000", "2026-10-15"), map[string]CVEEntry{}, f.get, now, 1, noPace)
	if !slices.Equal(idsAsked(f), []string{"CVE-2026-9000"}) {
		t.Fatalf("asked %v, want the newest entry first", idsAsked(f))
	}
}

// Question 6: the order is a function of the KEV list and the store only. Shuffling the list (or
// anything else) cannot change what is asked first.
func TestBackfillOrderDependsOnlyOnKEV(t *testing.T) {
	k := kev("CVE-2026-1001", "2026-10-01", "CVE-2026-1002", "2026-10-02", "CVE-2026-1003", "2026-10-03", "CVE-2026-1004", "2026-10-03")
	var first []string
	for i := 0; i < 5; i++ {
		s := slices.Clone(k)
		rand.Shuffle(len(s), func(a, b int) { s[a], s[b] = s[b], s[a] })
		f := &fakeRecords{}
		Backfill(context.Background(), s, map[string]CVEEntry{}, f.get, now, 4, noPace)
		if first == nil {
			first = idsAsked(f)
		} else if !slices.Equal(first, idsAsked(f)) {
			t.Fatalf("order changed with the list's order: %v vs %v", first, idsAsked(f))
		}
	}
}

func TestBackfillRefreshesAndRemembersMissingRecords(t *testing.T) {
	k := kev("CVE-2026-1001", "2026-10-01", "CVE-2026-1002", "2026-10-01", "CVE-2026-1003", "2026-10-01")
	have := map[string]CVEEntry{
		"CVE-2026-1001": {Record: advisory.CVERecord{ID: "CVE-2026-1001"}, FetchedAt: now.Add(-40 * 24 * time.Hour)}, // stale: refreshed
		"CVE-2026-1002": {FetchedAt: now.Add(-3 * 24 * time.Hour), NoRecord: true},                                   // a recent 404: left alone
		"CVE-2020-0001": {FetchedAt: now},                                                                            // no longer in KEV: dropped
	}
	f := &fakeRecords{codes: map[string]int{"CVE-2026-1003": 404}}
	got, st := Backfill(context.Background(), k, have, f.get, now, 10, noPace)
	if !slices.Equal(idsAsked(f), []string{"CVE-2026-1003", "CVE-2026-1001"}) {
		t.Fatalf("asked %v", idsAsked(f))
	}
	if !got["CVE-2026-1003"].NoRecord || st.NotFound != 1 || st.Pending != 0 {
		t.Fatalf("a 404 is stored as no record: %+v %+v", got["CVE-2026-1003"], st)
	}
	if _, kept := got["CVE-2020-0001"]; kept {
		t.Fatal("a record no KEV entry names must be dropped")
	}
	if !got["CVE-2026-1001"].FetchedAt.Equal(now) {
		t.Fatal("the stale record was not refreshed")
	}
}

func TestBackfillStopsAtRateLimitAndCountsFailures(t *testing.T) {
	k := kev("CVE-2026-1003", "2026-10-03", "CVE-2026-1002", "2026-10-02", "CVE-2026-1001", "2026-10-01")
	f := &fakeRecords{codes: map[string]int{"CVE-2026-1003": 500, "CVE-2026-1002": 429}}
	got, st := Backfill(context.Background(), k, map[string]CVEEntry{}, f.get, now, 10, noPace)
	// The 500 is a wrong answer (milestone 3e, Question 54): counted on its entry, no record stored.
	if len(f.asked) != 2 || !st.RateLimited || st.Failed != 1 || st.Pending != 3 || len(got) != 1 || got["CVE-2026-1003"].Failures != 1 {
		t.Fatalf("asked %v stat %+v", f.asked, st)
	}
}

// Build ruling: a network outage must not spend the run's 15 minutes on 400 timeouts; three request
// errors in a row stop the backfill for this run (the rest stays pending, asked next run).
func TestBackfillStopsAfterThreeRequestErrorsInARow(t *testing.T) {
	asked := 0
	down := func(context.Context, fetch.Request) (*fetch.Response, error) {
		asked++
		return nil, errors.New("connection refused")
	}
	k := kev("CVE-2026-1001", "2026-10-01", "CVE-2026-1002", "2026-10-02", "CVE-2026-1003", "2026-10-03", "CVE-2026-1004", "2026-10-04", "CVE-2026-1005", "2026-10-05")
	_, st := Backfill(context.Background(), k, map[string]CVEEntry{}, down, now, 10, noPace)
	if asked != 3 || st.Failed != 3 || st.Pending != 5 {
		t.Fatalf("asked %d stat %+v", asked, st)
	}
}

// Milestone 3e, Task 8 (Question 54, 3b second review M5): a CVE whose answer never parses is given
// up after four wrong answers, so kev-records can be available again; it is asked for again a week
// later. A request error is not an answer: a network outage never gives anything up.
func TestBackfillGivesUpOnARecordThatNeverParses(t *testing.T) {
	asked := map[string]int{}
	get := func(_ context.Context, r fetch.Request) (*fetch.Response, error) {
		id := strings.TrimSuffix(r.URL[strings.LastIndex(r.URL, "/")+1:], ".json")
		asked[id]++
		if id == "CVE-2026-1001" {
			return &fetch.Response{Status: 200, Body: []byte("not json")}, nil
		}
		return &fetch.Response{Status: 200, Body: []byte(fmt.Sprintf(`{"cveMetadata":{"cveId":%q,"state":"PUBLISHED"},"containers":{"cna":{"affected":[]}}}`, id))}, nil
	}
	k := kev("CVE-2026-1001", "2026-10-01", "CVE-2026-1002", "2026-10-02")
	have := map[string]CVEEntry{}
	var st BackfillStat
	for i, want := range []int{1, 1, 1, 0} {
		have, st = Backfill(context.Background(), k, have, get, now.Add(time.Duration(i)*time.Hour), 10, noPace)
		if st.Pending != want {
			t.Fatalf("call %d: pending %d, want %d (%+v)", i+1, st.Pending, want, have["CVE-2026-1001"])
		}
	}
	if a := have["CVE-2026-1001"]; !a.GivenUp() || a.Waiting() || st.GivenUp != 1 || asked["CVE-2026-1001"] != 4 {
		t.Fatalf("after four wrong answers: %+v stat %+v asked %d", a, st, asked["CVE-2026-1001"])
	}
	have, _ = Backfill(context.Background(), k, have, get, now.Add(27*time.Hour), 10, noPace) // a day later
	if asked["CVE-2026-1001"] != 4 {
		t.Fatalf("a given-up record was asked again within a week: %d", asked["CVE-2026-1001"])
	}
	_, _ = Backfill(context.Background(), k, have, get, now.Add(3*time.Hour+8*24*time.Hour), 10, noPace) // a week on
	if asked["CVE-2026-1001"] != 5 {
		t.Fatalf("a given-up record was not asked again after a week: %d", asked["CVE-2026-1001"])
	}
	down := func(context.Context, fetch.Request) (*fetch.Response, error) {
		return nil, errors.New("connection refused")
	}
	have = map[string]CVEEntry{}
	for i := range 5 {
		have, _ = Backfill(context.Background(), kev("CVE-2026-1001", "2026-10-01"), have, down, now.Add(time.Duration(i)*time.Hour), 10, noPace)
	}
	if a := have["CVE-2026-1001"]; !a.Waiting() || a.Failures != 0 {
		t.Fatalf("request errors counted as answers: %+v", a)
	}
}

func TestBackfillRefusesARecordForAnotherCVE(t *testing.T) {
	wrong := func(_ context.Context, r fetch.Request) (*fetch.Response, error) {
		return &fetch.Response{Status: 200, Body: []byte(`{"cveMetadata":{"cveId":"CVE-2026-9999"},"containers":{"cna":{}}}`)}, nil
	}
	got, st := Backfill(context.Background(), kev("CVE-2026-1001", "2026-10-01"), map[string]CVEEntry{}, wrong, now, 10, noPace)
	if e := got["CVE-2026-1001"]; e.Record.ID != "" || e.Failures != 1 || st.Failed != 1 { // counted as a wrong answer (Question 54)
		t.Fatalf("stored %v stat %+v", got, st)
	}
}

// A record fetched "in the future" (the clock was wrong once) is asked for again, like an old one (R6, 2026-12-25).
func TestRecordFromTheFutureIsAskedAgain(t *testing.T) {
	k := kev("CVE-2026-1001", "2026-10-01", "CVE-2026-1002", "2026-10-01", "CVE-2026-1003", "2026-10-01")
	have := map[string]CVEEntry{
		"CVE-2026-1001": {Record: advisory.CVERecord{ID: "CVE-2026-1001"}, FetchedAt: now.Add(30 * 24 * time.Hour)},
		"CVE-2026-1002": {FetchedAt: now.Add(30 * 24 * time.Hour), NoRecord: true},
		"CVE-2026-1003": {Record: advisory.CVERecord{ID: "CVE-2026-1003"}, FetchedAt: now},
	}
	f := &fakeRecords{}
	Backfill(context.Background(), k, have, f.get, now, 10, noPace)
	if !slices.Equal(idsAsked(f), []string{"CVE-2026-1001", "CVE-2026-1002"}) {
		t.Fatalf("asked %v", idsAsked(f))
	}
}
