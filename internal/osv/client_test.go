package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/fetch"
)

var now = time.Date(2026, 10, 21, 7, 0, 0, 0, time.UTC)

type fakeOSV struct {
	bodies [][]byte                               // every POST body, in order
	answer func(n int, body []byte) (int, string) // status and body for POST number n
	gets   []string
	detail func(id string) (int, string)
}

func (f *fakeOSV) deps() Deps {
	return Deps{
		Post: func(_ context.Context, url, ct string, b []byte) (*fetch.Response, error) {
			if url != BatchURL || ct != "application/json" {
				return nil, fmt.Errorf("unexpected POST %s %s", url, ct)
			}
			f.bodies = append(f.bodies, b)
			st, body := f.answer(len(f.bodies)-1, b)
			return &fetch.Response{Status: st, Body: []byte(body)}, nil
		},
		Get: func(_ context.Context, r fetch.Request) (*fetch.Response, error) {
			f.gets = append(f.gets, r.URL)
			st, body := f.detail(strings.TrimPrefix(r.URL, VulnURL))
			return &fetch.Response{Status: st, Body: []byte(body)}, nil
		},
		Pace: func(context.Context) error { return nil },
	}
}

func empties(n int) string {
	return `{"results":[` + strings.TrimSuffix(strings.Repeat("{},", n), ",") + `]}`
}

func planOf(qs ...Query) Plan {
	return Plan{Queries: qs, Items: map[Query][]string{}, NotSent: map[string]int{}}
}

func TestCheckBodyIsExactlyThePlan(t *testing.T) {
	f := &fakeOSV{answer: func(int, []byte) (int, string) { return 200, empties(2) }}
	Check(context.Background(), planOf(Query{"npm", "lodash", "4.17.20"}, Query{"npm", "srv", ""}), nil, f.deps(), now, 10)
	want := `{"queries":[{"package":{"name":"lodash","ecosystem":"npm"},"version":"4.17.20"},{"package":{"name":"srv","ecosystem":"npm"}}]}`
	if len(f.bodies) != 1 || string(f.bodies[0]) != want {
		t.Fatalf("sent %s", f.bodies)
	}
}

func TestCheckBatchesOfAThousand(t *testing.T) {
	var qs []Query
	for i := 0; i < 1500; i++ {
		qs = append(qs, Query{"npm", fmt.Sprintf("p%d", i), "1.0.0"})
	}
	f := &fakeOSV{answer: func(n int, _ []byte) (int, string) { return 200, empties([]int{1000, 500, 0}[min(n, 2)]) }}
	r, _ := Check(context.Background(), planOf(qs...), nil, f.deps(), now, 10)
	if len(f.bodies) != 2 || r.Sent != 1500 || r.Answered != 1500 || len(r.NotChecked) != 0 || len(r.Vulns) != 1500 {
		t.Fatalf("%d posts, sent %d answered %d not checked %d", len(f.bodies), r.Sent, r.Answered, len(r.NotChecked))
	}
}

func TestCheckFailedOrShortBatchIsNotChecked(t *testing.T) {
	for name, answer := range map[string]func(int, []byte) (int, string){
		"HTTP 500":     func(int, []byte) (int, string) { return 500, "" },
		"short answer": func(int, []byte) (int, string) { return 200, empties(2) },
		"garbage":      func(int, []byte) (int, string) { return 200, "<html>" },
	} {
		f := &fakeOSV{answer: answer}
		r, _ := Check(context.Background(), planOf(Query{"npm", "a", "1"}, Query{"npm", "b", "1"}, Query{"npm", "c", "1"}), nil, f.deps(), now, 10)
		if len(r.NotChecked) != 3 || r.Answered != 0 {
			t.Errorf("%s: not checked %d answered %d", name, len(r.NotChecked), r.Answered)
		}
	}
}

func TestCheckFollowsPageTokens(t *testing.T) {
	f := &fakeOSV{
		answer: func(n int, body []byte) (int, string) {
			if n == 0 {
				return 200, `{"results":[{"vulns":[{"id":"GHSA-aaaa-aaaa-aaaa","modified":"m"}],"next_page_token":"t1"},{}]}`
			}
			var req struct{ Queries []map[string]any }
			json.Unmarshal(body, &req)
			if len(req.Queries) != 1 || req.Queries[0]["page_token"] != "t1" {
				return 400, ""
			}
			return 200, `{"results":[{"vulns":[{"id":"GHSA-bbbb-bbbb-bbbb","modified":"m"}]}]}`
		},
		detail: func(string) (int, string) { return 404, `{"code":5,"message":"Vulnerability not found"}` },
	}
	q := Query{"npm", "a", "1"}
	r, _ := Check(context.Background(), planOf(q, Query{"npm", "b", "1"}), nil, f.deps(), now, 10)
	if len(f.bodies) != 2 || strings.Join(r.Vulns[q], ",") != "GHSA-aaaa-aaaa-aaaa,GHSA-bbbb-bbbb-bbbb" || r.DetailsMissing != 2 {
		t.Fatalf("posts %d vulns %v missing %d", len(f.bodies), r.Vulns[q], r.DetailsMissing)
	}
}

// Build ruling: a changed detail that cannot be fetched again is still matched from its older
// cached copy (a finding's advisory key does not change under it), and counted as missing.
func TestCheckFailedDetailUsesTheOlderCopyAndCountsIt(t *testing.T) {
	old := advisory.OSVVuln{ID: "GHSA-cccc-cccc-cccc", Modified: "2000-01-01T00:00:00Z", Aliases: []string{"CVE-2026-1234"}}
	f := &fakeOSV{
		answer: func(int, []byte) (int, string) {
			return 200, `{"results":[{"vulns":[{"id":"GHSA-cccc-cccc-cccc","modified":"2026-10-01T00:00:00Z"}]}]}`
		},
		detail: func(string) (int, string) { return 503, "" },
	}
	r, _ := Check(context.Background(), planOf(Query{"npm", "a", "1"}), map[string]Cached{old.ID: {Vuln: old, LastUsed: now}}, f.deps(), now, 10)
	if r.DetailsMissing != 1 || r.Details[old.ID].Key() != "CVE-2026-1234" {
		t.Fatalf("missing %d detail %+v", r.DetailsMissing, r.Details[old.ID])
	}
}

func TestCheckEmptyPlanSendsNothing(t *testing.T) {
	f := &fakeOSV{answer: func(int, []byte) (int, string) { return 200, empties(0) }}
	if r, _ := Check(context.Background(), planOf(), nil, f.deps(), now, 10); len(f.bodies) != 0 || r.Sent != 0 {
		t.Fatal("an empty plan must not send a request")
	}
}

func TestSummarize(t *testing.T) {
	p := planOf(Query{"npm", "a", "1"}, Query{"npm", "b", "1"})
	p.NotSent = map[string]int{"private": 4, "no version": 1, "not a registry name": 2}
	s := Summarize(p, Result{Answered: 1, NotChecked: map[Query]bool{{"npm", "b", "1"}: true}, DetailsMissing: 3})
	if s != (Summary{Queries: 2, Answered: 1, NotChecked: 1, NotSentPrivate: 4, NotCheckable: 3, DetailsMissing: 3}) {
		t.Fatalf("%+v", s)
	}
}
