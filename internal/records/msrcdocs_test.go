package records

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/feeds"
	"github.com/patchseer/patchseer/internal/fetch"
)

func row(path string, daysAgo int) feeds.Item {
	return feeds.Item{ID: path, Published: now.Add(-time.Duration(daysAgo) * 24 * time.Hour), Dated: true}
}

func TestMSRCQueue(t *testing.T) {
	rows := []feeds.Item{
		row("2026/msrc_cve-2026-1001.json", 10),
		row("2026/msrc_cve-2026-1002.json", 2),
		row("2026/msrc_cve-2026-1003.json", 5), // stored at this change: not queued
		row("2026/msrc_cve-2026-1004.json", 1), // stored at an older change: a revision, queued
		row("2025/msrc_cve-2025-9999.json", 100),
		row("../../evil.json", 1),
		row("2026/msrc_cve-2026-1005.json", 3), // failed 4 times at this change: not queued
	}
	have := map[string]MSRCEntry{
		"2026/msrc_cve-2026-1003.json": {Changed: rows[2].Published},
		"2026/msrc_cve-2026-1004.json": {Changed: rows[3].Published.Add(-48 * time.Hour)},
		"2026/msrc_cve-2026-1005.json": {Changed: rows[6].Published, Failures: 4},
	}
	q, refused := MSRCQueue(rows, have, now, nil)
	want := []string{"2026/msrc_cve-2026-1004.json", "2026/msrc_cve-2026-1002.json", "2026/msrc_cve-2026-1001.json"}
	if !slices.Equal(q, want) || refused != 1 {
		t.Fatalf("queue %v refused %d", q, refused)
	}
}

// 3b minor m7: a CSAF document that names no CVE is stored empty and counted fetched; a body that
// is not CSAF is still a failure.
func TestFetchMSRCStoresADocumentWithoutACVE(t *testing.T) {
	empty, broken := "2026/msrc_adv-2026-0010.json", "2026/msrc_cve-2026-0011.json"
	get := func(_ context.Context, r fetch.Request) (*fetch.Response, error) {
		if r.URL == msrcBase+empty {
			return &fetch.Response{Status: 200, Body: []byte(`{"document":{"tracking":{"version":"1.0"}},"product_tree":{},"vulnerabilities":[]}`)}, nil
		}
		return &fetch.Response{Status: 200, Body: []byte("not json")}, nil
	}
	q := []string{empty, broken}
	got, st := FetchMSRC(context.Background(), q, map[string]time.Time{empty: now, broken: now}, map[string]MSRCEntry{}, get, now, 5, noPace)
	if st.Fetched != 1 || st.Empty != 1 || st.Failed != 1 {
		t.Fatalf("stat %+v", st)
	}
	if e := got[empty]; !e.Empty || e.FetchedAt.IsZero() || e.Failures != 0 || !e.Changed.Equal(now) {
		t.Fatalf("the empty document: %+v", e)
	}
}

func TestMSRCQueueSkipsAnEmptyEntryUntilItChanges(t *testing.T) {
	path := "2026/msrc_adv-2026-0010.json"
	stored := row(path, 2)
	have := map[string]MSRCEntry{path: {Changed: stored.Published, FetchedAt: now, Empty: true}}
	if q, _ := MSRCQueue([]feeds.Item{stored}, have, now, nil); len(q) != 0 {
		t.Fatalf("an empty document at its change is queued again: %v", q)
	}
	if q, _ := MSRCQueue([]feeds.Item{row(path, 1)}, have, now, nil); len(q) != 1 { // a revision
		t.Fatalf("a revision of an empty document is not queued: %v", q)
	}
}

// Build ruling: a revision that fails to fetch must not erase the document already stored (its
// Windows facts keep an open urgent item open; Review Focus 4).
func TestFetchMSRCFailureKeepsTheStoredDocument(t *testing.T) {
	path := "2026/msrc_cve-2026-0002.json"
	old := MSRCEntry{Changed: now.Add(-48 * time.Hour), FetchedAt: now.Add(-48 * time.Hour),
		Doc: advisory.MSRCDoc{CVE: "CVE-2026-0002", Windows: []advisory.WindowsFix{{Family: "windows11", Build: 26100, Revision: 1}}}}
	fail := func(context.Context, fetch.Request) (*fetch.Response, error) {
		return &fetch.Response{Status: 500}, nil
	}
	got, st := FetchMSRC(context.Background(), []string{path}, map[string]time.Time{path: now}, map[string]MSRCEntry{path: old}, fail, now, 5, noPace)
	e := got[path]
	if st.Failed != 1 || e.Failures != 1 || !e.Changed.Equal(now) || len(e.Doc.Windows) != 1 {
		t.Fatalf("entry %+v stat %+v", e, st)
	}
}

func TestPruneMSRC(t *testing.T) {
	have := map[string]MSRCEntry{"a": {Changed: now.Add(-400 * 24 * time.Hour)}, "b": {Changed: now.Add(-30 * 24 * time.Hour)}}
	PruneMSRC(have, now, nil)
	if _, ok := have["a"]; ok || len(have) != 1 {
		t.Fatalf("%v", have)
	}
}

func TestMSRCPathCVE(t *testing.T) { // milestone 3e, Task 4
	for path, want := range map[string]string{
		"2025/msrc_cve-2025-21333.json":  "CVE-2025-21333",
		"2026/msrc_cve-2026-100407.json": "CVE-2026-100407",
		"2026/msrc_adv-2026-0010.json":   "",
		"../../evil.json":                "",
		"2026/msrc_cve-2026-1.json.bak":  "",
		"2026/msrc_cve-x-1.json":         "",
	} {
		if got := MSRCPathCVE(path); got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
}

// 3b second review M3: the document an open Windows item came from is fetched again, whatever its
// age, when the store lacks it (a lost store refills only 90 days).
func TestMSRCQueueFetchesAnOldDocumentAnOpenItemNeeds(t *testing.T) {
	old := row("2025/msrc_cve-2025-21333.json", 200)
	need := map[string]bool{"CVE-2025-21333": true}
	if q, _ := MSRCQueue([]feeds.Item{old}, nil, now, need); !slices.Equal(q, []string{old.ID}) {
		t.Fatalf("needed: queue %v", q)
	}
	if q, _ := MSRCQueue([]feeds.Item{old}, nil, now, nil); len(q) != 0 {
		t.Fatalf("not needed: queue %v", q)
	}
	have := map[string]MSRCEntry{old.ID: {Changed: old.Published}}
	if q, _ := MSRCQueue([]feeds.Item{old}, have, now, need); len(q) != 0 {
		t.Fatalf("stored at this change: queue %v", q)
	}
}

// Found 2026-10-28: a document read partly by an older parser is fetched once more, whatever its age
// (the store keeps parsed facts, so a parser that learned to tell apps from editions changes nothing
// until the document is read again); a document stored by this parser, or read whole, is not.
func TestMSRCQueueReparsesPartlyReadDocumentsOnce(t *testing.T) {
	old := row("2025/msrc_cve-2025-11111.json", 200)
	recent := row("2026/msrc_cve-2026-22222.json", 5)
	partly := MSRCEntry{Changed: old.Published, Doc: advisory.MSRCDoc{CVE: "CVE-2025-11111", Unparsed: 1}}
	have := map[string]MSRCEntry{old.ID: partly, recent.ID: {Changed: recent.Published.Add(-time.Hour)}}
	if q, _ := MSRCQueue([]feeds.Item{recent, old}, have, now, nil); !slices.Equal(q, []string{old.ID, recent.ID}) {
		t.Fatalf("queue %v, want the partly read document first, then the revision", q)
	}
	partly.Parser = 2 // read before an edition with no fix was told apart
	if q, _ := MSRCQueue([]feeds.Item{old}, map[string]MSRCEntry{old.ID: partly}, now, nil); len(q) != 1 {
		t.Fatalf("read partly by parser 2: queue %v", q)
	}
	partly.Parser = msrcParser
	if q, _ := MSRCQueue([]feeds.Item{old}, map[string]MSRCEntry{old.ID: partly}, now, nil); len(q) != 0 {
		t.Fatalf("read by this parser: queue %v", q)
	}
	if q, _ := MSRCQueue([]feeds.Item{old}, map[string]MSRCEntry{old.ID: {Changed: old.Published}}, now, nil); len(q) != 0 {
		t.Fatalf("read whole by an older parser: queue %v", q)
	}
	// The 4-failure cap holds for a re-read too (review of 7c2cd10, I1): a withdrawn or unparseable
	// document must not fail every run and keep msrc-docs unavailable for good.
	partly.Parser, partly.Failures = 0, MSRCMaxFailures
	if q, _ := MSRCQueue([]feeds.Item{old}, map[string]MSRCEntry{old.ID: partly}, now, nil); len(q) != 0 {
		t.Fatalf("a re-read that failed %d times at this change: queue %v", MSRCMaxFailures, q)
	}
	doc := `{"document":{"tracking":{"version":"1"}},"product_tree":{},"vulnerabilities":[{"cve":"CVE-2025-11111","product_status":{"known_affected":[]}}]}`
	get := func(context.Context, fetch.Request) (*fetch.Response, error) { return &fetch.Response{Status: 200, Body: []byte(doc)}, nil }
	got, _ := FetchMSRC(context.Background(), []string{old.ID}, map[string]time.Time{old.ID: old.Published}, nil, get, now, 5, noPace)
	if got[old.ID].Parser != msrcParser {
		t.Fatalf("a fetched document records its parser: %+v", got[old.ID])
	}
}

func TestPruneKeepsADocumentAnOpenItemCameFrom(t *testing.T) { // 3b second review M3
	path := "2025/msrc_cve-2025-21333.json"
	entry := MSRCEntry{Changed: now.Add(-400 * 24 * time.Hour), Doc: advisory.MSRCDoc{CVE: "CVE-2025-21333"}}
	have := map[string]MSRCEntry{path: entry}
	PruneMSRC(have, now, map[string]bool{"CVE-2025-21333": true})
	if _, ok := have[path]; !ok {
		t.Fatal("an open item's document was pruned")
	}
	PruneMSRC(have, now, nil)
	if _, ok := have[path]; ok {
		t.Fatal("a year-old document no open item needs was kept")
	}
}

// Three server errors in a row end the step: an outage must not use up every document's four tries.
// A missing document (404) is that document's own failure, and the others are still asked for.
func TestFetchMSRCStopsAtAnOutage(t *testing.T) {
	queue, changed := []string{}, map[string]time.Time{}
	for _, n := range []string{"1", "2", "3", "4", "5", "6"} {
		p := "2026/msrc_cve-2026-000" + n + ".json"
		queue, changed[p] = append(queue, p), now
	}
	for status, want := range map[int]MSRCStat{500: {Queued: 6, Failed: 3, Pending: 3}, 404: {Queued: 6, Failed: 6}} {
		get := func(context.Context, fetch.Request) (*fetch.Response, error) { return &fetch.Response{Status: status}, nil }
		if _, st := FetchMSRC(context.Background(), queue, changed, nil, get, now, 10, noPace); st != want {
			t.Errorf("HTTP %d: %+v, want %+v", status, st, want)
		}
	}
}
