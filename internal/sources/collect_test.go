package sources

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/feeds"
	"github.com/patchseer/patchseer/internal/fetch"
)

var t0 = time.Date(2026, 10, 16, 1, 0, 0, 0, time.UTC)

func feedsConfig(items, id, date string) feeds.Config { return feeds.Config{Items: items, ID: id, Date: date} }

// fakeGet answers every request with the next scripted response and records what was asked.
type fakeGet struct {
	answers []func() (*fetch.Response, error)
	asked   []fetch.Request
}

func (f *fakeGet) get(_ context.Context, r fetch.Request) (*fetch.Response, error) {
	f.asked = append(f.asked, r)
	if len(f.answers) == 0 {
		return nil, errors.New("unexpected request")
	}
	a := f.answers[0]
	f.answers = f.answers[1:]
	return a()
}

func ok(body []byte, etag, lm string) func() (*fetch.Response, error) {
	return func() (*fetch.Response, error) {
		r := resp(200, nil, "")
		r.Body, r.ETag, r.LastModified, r.Proto = body, etag, lm, "HTTP/2.0"
		return r, nil
	}
}

func status(code int) func() (*fetch.Response, error) {
	return func() (*fetch.Response, error) { return resp(code, nil, ""), nil }
}

func deps(f *fakeGet, cache map[string][]byte) Deps {
	return Deps{
		Get:     f.get,
		Resolve: func(context.Context, string) ([]net.IP, error) { return nil, errors.New("no") },
		Now:     func() time.Time { return t0 },
		Cached:  func(id string) ([]byte, bool) { b, ok := cache[id]; return b, ok },
	}
}

var bleeping = Source{ID: "bleepingcomputer", URL: "https://www.bleepingcomputer.com/feed/", Type: "rss",
	Role: "headline", FetchEveryHours: 6, CadenceDays: 1, MinItems: 5}

// Final review, Important 3: a parser's message can quote the body (a root element name, an
// entity); Detail is fixed text only (plan Task 10), so fetched words never reach health.json or
// the live-check console.
func TestParseFailureDetailIsFixedText(t *testing.T) {
	bodies := [][]byte{
		[]byte(`<?xml version="1.0"?><IGNOREPREVIOUSINSTRUCTIONS/>`),
		[]byte(`<rss><channel><item><title>&IGNOREPREVIOUSINSTRUCTIONS;</title></item></channel></rss>`),
	}
	for _, b := range bodies {
		f := &fakeGet{answers: []func() (*fetch.Response, error){ok(b, "", "")}}
		outs, _ := Collect(context.Background(), []Source{bleeping}, nil, deps(f, nil))
		h := outs[0].Health
		if h.State != Unreadable || strings.Contains(h.Detail, "IGNOREPREVIOUS") {
			t.Fatalf("state %s, detail %q", h.State, h.Detail)
		}
	}
}

func TestDue(t *testing.T) {
	h := Health{LastAttempt: t0.Add(-5*time.Hour - 29*time.Minute)}
	if Due(bleeping, h, t0) {
		t.Fatal("5 h 29 min after the last attempt a 6-hour source is not due")
	}
	h.LastAttempt = t0.Add(-5*time.Hour - 30*time.Minute)
	if !Due(bleeping, h, t0) {
		t.Fatal("5 h 30 min after the last attempt it is due")
	}
	if !Due(bleeping, Health{}, t0) {
		t.Fatal("a never-tried source is due")
	}
	// A time later than now (the clock was wrong once) must not stop the source until that date (R6, 2026-12-25).
	if !Due(bleeping, Health{LastAttempt: t0.Add(30 * 24 * time.Hour)}, t0) || !Due(bleeping, Health{LastAttempt: t0.Add(time.Second)}, t0) {
		t.Fatal("a source last tried in the future is due")
	}
}

func TestDueAtTheSameSecond(t *testing.T) {
	if Due(bleeping, Health{LastAttempt: t0}, t0) {
		t.Fatal("a source tried just now is not due")
	}
}

func TestStaleLastModifiedIsNeverSent(t *testing.T) {
	prev := Health{ETag: `W/"e1"`, LastModified: "Fri, 29 Mar 2024 16:57:41 GMT",
		NewestItem: time.Date(2026, 10, 14, 13, 11, 5, 0, time.UTC)}
	r := conditionalRequest(bleeping, prev, false)
	if r.LastModified != "" || r.ETag != `W/"e1"` {
		t.Fatalf("request = %+v: the 2024 Last-Modified must be dropped, the ETag kept", r)
	}
	prev.LastModified = "Thu, 15 Oct 2026 20:25:04 GMT"
	if r := conditionalRequest(bleeping, prev, false); r.LastModified == "" {
		t.Fatal("a current Last-Modified must be sent")
	}
	nc := bleeping
	nc.NoConditional = true
	if r := conditionalRequest(nc, prev, false); r.ETag != "" || r.LastModified != "" {
		t.Fatalf("no_conditional sends no validators: %+v", r)
	}
}

var kevLike = Source{ID: "kev", URL: "https://www.cisa.gov/kev.json", Type: "json", Role: "exact", Backbone: true,
	Snapshot: true, FetchEveryHours: 6, CadenceDays: 7, MinItems: 10,
	Parse: feedsConfig("vulnerabilities", "cveID", "dateAdded")}

func TestIncremental304IsExaminedWithNothingNew(t *testing.T) {
	f := &fakeGet{answers: []func() (*fetch.Response, error){status(304)}}
	prev := map[string]Health{"bleepingcomputer": {ETag: "abc", Items: 15}}
	outs, sum := Collect(context.Background(), []Source{bleeping}, prev, deps(f, nil))
	if outs[0].Health.State != NotModified || len(outs[0].New) != 0 || sum.Examined != 1 || outs[0].Health.Items != 15 {
		t.Fatalf("outcome = %+v", outs[0].Health)
	}
}

func TestQuiet(t *testing.T) {
	s := bleeping
	h := Health{NewestItem: t0.Add(-4 * 24 * time.Hour)}
	if !isQuiet(s, h, t0) {
		t.Fatal("cadence 1 day, newest item 4 days old: quiet")
	}
	if isQuiet(s, Health{NewestItem: t0.Add(-2 * 24 * time.Hour)}, t0) {
		t.Fatal("2 days old with cadence 1 is not over 3 x cadence")
	}
	if !isQuiet(s, Health{ChangedAt: t0.Add(-4 * 24 * time.Hour)}, t0) {
		t.Fatal("an undated source whose body has not changed for 4 days is quiet")
	}
	s.CadenceDays = 0
	if isQuiet(s, Health{NewestItem: t0.Add(-400 * 24 * time.Hour)}, t0) {
		t.Fatal("cadence 0 = never quiet")
	}
}

// Spec §10 planted break: "backbone down 4 runs".
func TestBackboneDownAfterFourFailedRuns(t *testing.T) {
	health := map[string]Health{}
	now := t0
	for run := 1; run <= 4; run++ {
		f := &fakeGet{answers: []func() (*fetch.Response, error){status(500)}}
		d := deps(f, nil)
		d.Now = func() time.Time { return now }
		outs, sum := Collect(context.Background(), []Source{kevLike}, health, d)
		health["kev"] = outs[0].Health
		down := len(sum.BackboneDown) == 1 && sum.BackboneDown[0] == "kev"
		if (run < 4 && down) || (run == 4 && !down) {
			t.Fatalf("run %d: backbone down = %v (streak %d)", run, sum.BackboneDown, outs[0].Health.FailStreak)
		}
		if sum.BackboneFailedThisRun[0] != "kev" {
			t.Fatalf("run %d: the failure must be named this run", run)
		}
		now = now.Add(6 * time.Hour)
	}
}

func TestDeadAfterFour404s(t *testing.T) {
	health := map[string]Health{}
	now := t0
	var last State
	for run := 1; run <= 4; run++ {
		f := &fakeGet{answers: []func() (*fetch.Response, error){status(404)}}
		d := deps(f, nil)
		d.Now = func() time.Time { return now }
		outs, _ := Collect(context.Background(), []Source{bleeping}, health, d)
		health["bleepingcomputer"] = outs[0].Health
		last = outs[0].Health.State
		if run < 4 && last != HTTPError {
			t.Fatalf("run %d: %s, want http_error", run, last)
		}
		now = now.Add(6 * time.Hour)
	}
	if last != Dead {
		t.Fatalf("after 4 404s: %s, want dead", last)
	}
}

// deltaLog builds a body shaped like the CVE List's deltaLog.json: n elements of 100 "new" entries.
func deltaLog(n int) []byte {
	var b strings.Builder
	b.WriteString("[")
	id := 100000
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"fetchTime":"2026-10-20T10:00:00.000Z","numberOfChanges":100,"new":[`)
		for j := 0; j < 100; j++ {
			if j > 0 {
				b.WriteString(",")
			}
			id++
			fmt.Fprintf(&b, `{"cveId":"CVE-2026-%d","cveOrgLink":"https://www.cve.org/CVERecord?id=CVE-2026-%d","githubLink":"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/%dxxx/CVE-2026-%d.json","dateUpdated":"2026-10-20T10:00:00.000Z"}`, id, id, id/1000, id)
		}
		b.WriteString(`],"updated":[],"error":[]}`)
	}
	b.WriteString("]")
	return []byte(b.String())
}

var deltaLogSource = Source{ID: "cve-deltalog", URL: "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json",
	Type: "json", Role: "exact", Backbone: true, FetchEveryHours: 24, MinItems: 1, CountOnly: true,
	Parse: feedsConfig("[]/new+updated", "cveId", "dateUpdated")}

// Peak memory (spec §9): a count_only source keeps no items after Collect, so 100,000 parsed delta-log
// entries are not held for the rest of the run.
func TestCountOnlySourceKeepsNoItems(t *testing.T) {
	body := deltaLog(1000)
	f := &fakeGet{answers: []func() (*fetch.Response, error){ok(body, "", "")}}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	outs, sum := Collect(context.Background(), []Source{deltaLogSource}, map[string]Health{}, deps(f, nil))
	runtime.GC()
	runtime.ReadMemStats(&after)
	o := outs[0]
	if o.Health.State != OK || o.Health.Items != 100000 || o.Items != nil || o.New != nil {
		t.Fatalf("state %s items %d kept %d/%d", o.Health.State, o.Health.Items, len(o.Items), len(o.New))
	}
	if held := int64(after.HeapAlloc) - int64(before.HeapAlloc); held > 8<<20 {
		t.Fatalf("%d MB still held after Collect", held>>20)
	}
	if sum.LargestBodyMB < float64(len(body))/1e6-0.1 {
		t.Fatalf("largest body %.1f MB, body was %d bytes", sum.LargestBodyMB, len(body))
	}
	runtime.KeepAlive(outs)
}

// Everything else still keeps its items (milestone 4 reads them).
func TestOtherSourcesKeepTheirItems(t *testing.T) {
	s := deltaLogSource
	s.CountOnly = false
	f := &fakeGet{answers: []func() (*fetch.Response, error){ok(deltaLog(1), "", "")}}
	outs, _ := Collect(context.Background(), []Source{s}, map[string]Health{}, deps(f, nil))
	if len(outs[0].Items) != 100 {
		t.Fatalf("kept %d items", len(outs[0].Items))
	}
}

// A source not due this run is judged by its last attempt, so the page never forgets one that is
// still failing (2026-12-14: theregister-security, unreadable at 16:47, not due at 19:00).
func TestSummaryCountsSourcesNotDueThatFailedLast(t *testing.T) {
	list := []Source{bleeping, {ID: "a", FetchEveryHours: 6}, {ID: "b", FetchEveryHours: 6}, {ID: "c", FetchEveryHours: 6}}
	recent := t0.Add(-time.Hour)
	prev := map[string]Health{
		"a":    {LastAttempt: recent, State: Unreadable},
		"b":    {LastAttempt: recent, State: NotModified},
		"c":    {LastAttempt: recent, State: Moved},
		"gone": {LastAttempt: recent, State: Dead}, // no longer in the list: never counted
	}
	f := &fakeGet{answers: []func() (*fetch.Response, error){status(500)}}
	_, sum := Collect(context.Background(), list, prev, deps(f, nil))
	if sum.NotDue != 3 || sum.NotDueFailing != 1 || sum.Failed != 1 {
		t.Fatalf("summary = %+v, want 3 not due, 1 of them failing, 1 failed this run", sum)
	}
}

// Which failures matter to what is found: only those of sources that decide findings.
func TestSummaryCountsTheDecidingSourcesNotChecked(t *testing.T) {
	recent := Health{LastAttempt: t0.Add(-time.Hour), State: Unreadable}
	news, exact := Source{ID: "news", Role: "headline", FetchEveryHours: 6}, Source{ID: "exact", Role: "exact", FetchEveryHours: 6}
	notice := Source{ID: "notice", Role: "notice", FetchEveryHours: 6, Finding: &FeedFinding{KeyPattern: "x"}}
	for _, c := range []struct {
		name string
		list []Source
		prev map[string]Health
		stop bool
		want int
	}{
		{"news failed when last checked", []Source{news}, map[string]Health{"news": recent}, false, 0},
		{"news failed now", []Source{news}, nil, false, 0},
		{"news not tried", []Source{news}, nil, true, 0},
		{"exact failed when last checked", []Source{exact}, map[string]Health{"exact": recent}, false, 1},
		{"exact failed now", []Source{exact}, nil, false, 1},
		{"exact not tried", []Source{exact}, nil, true, 1},
		{"a notice that makes findings", []Source{notice}, map[string]Health{"notice": recent}, false, 1},
		{"exact and well", []Source{exact}, map[string]Health{"exact": {LastAttempt: recent.LastAttempt, State: OK}}, false, 0},
	} {
		ctx, cancel := context.WithCancel(context.Background())
		if c.stop {
			cancel()
		}
		f := &fakeGet{answers: []func() (*fetch.Response, error){status(500)}}
		if _, sum := Collect(ctx, c.list, c.prev, deps(f, nil)); sum.DecidingUnchecked != c.want {
			t.Errorf("%s: %d, want %d (%+v)", c.name, sum.DecidingUnchecked, c.want, sum)
		}
		cancel()
	}
}

// Every source in the list that the matchers use decides; the news lists do not.
func TestWhichSourcesDecide(t *testing.T) {
	list, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, s := range list {
		if s.Decides() {
			n++
		}
		if s.Decides() != (s.Role == "exact") {
			t.Errorf("%s (%s): decides %v", s.ID, s.Role, s.Decides())
		}
	}
	if n == 0 {
		t.Fatal("no source decides")
	}
}
