package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/delivery"
	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/state"
)

var at = time.Date(2026, 10, 21, 9, 12, 0, 0, time.UTC)

func okScan() *Scan {
	return &Scan{
		StartedAt: at.Add(-time.Minute).Format(time.RFC3339), FinishedAt: at.Format(time.RFC3339),
		Outcome: "ok", LaunchedBy: "schedule", Version: "abcdef123456",
		HasSources: true, SourcesDue: 23, SourcesExamined: 23, PeakMB: 94.6, GoPeakMB: 70,
	}
}

func base() Input {
	return Input{Now: at, Loc: time.UTC, Scan: okScan(), StoreOK: true, PendingOK: true, LastMatched: at}
}

func render(t *testing.T, in Input) string {
	t.Helper()
	b, err := Render(in)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func mustContain(t *testing.T, html string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(html, w) {
			t.Errorf("missing %q", w)
		}
	}
}

func mustNot(t *testing.T, html string, banned ...string) {
	t.Helper()
	html = strings.Replace(html, "<script>"+oldPageScript+"</script>", "", 1) // the one script the page has
	for _, w := range banned {
		if strings.Contains(html, w) {
			t.Errorf("should not contain %q", w)
		}
	}
}

func TestAllClearAndEmpty(t *testing.T) {
	html := render(t, base())
	mustContain(t, html,
		"All clear",
		"Nothing to fix now or soon.",
		"Last scan: 2026-10-21 09:12, scheduled.",
		"Scan health: ok. 23 of 23 sources examined.",
		"Nothing known-exploited is confirmed to affect you, apart from anything you acknowledged.",
		"Nothing else needs an update soon.",
		"Nothing lower-priority is being watched.",
		"Nothing new since the last completed scan. No urgent item was resolved.",
		"No new security news since the last digest.",
		"No run history yet.",
		"Scanner build abcdef123456.",
		`<header class="banner banner-clear" role="status" id="scan">`,
	)
	mustNot(t, html, "Urgent", "needs attention", "<script", "<img", "<details open")
	order := []string{`id="fix-now"`, `id="fix-soon"`, `id="watching"`, `id="changes"`, `id="news"`, `id="health"`}
	pos := -1
	for _, id := range order {
		n := strings.Index(html, id)
		if n <= pos {
			t.Fatalf("%s out of order", id)
		}
		pos = n
	}
	if !strings.Contains(html, "prefers-color-scheme: dark") || !strings.Contains(html, csp) {
		t.Fatal("theme or content security policy missing")
	}
	style := html[strings.Index(html, "<style>")+len("<style>") : strings.Index(html, "</style>")]
	if strings.Contains(style, "http") || strings.Contains(style, "url(") || strings.Contains(style, "@import") {
		t.Fatal("the stylesheet must not load anything")
	}
}

func TestNoScanIsNotAllClear(t *testing.T) {
	in := base()
	in.Scan = nil
	in.StatusMissing = true
	in.LastMatched = time.Time{}
	html := render(t, in)
	mustContain(t, html, "No scan recorded", "Last scan: none recorded.", "Scan health: no scan recorded.",
		"Nothing to compare until a scan has been recorded.")
	mustNot(t, html, "All clear", `class="banner banner-clear"`)
}

func TestUnreadableFindingsAreNotAllClear(t *testing.T) {
	in := base()
	in.StoreOK = false
	html := render(t, in)
	mustContain(t, html, "Findings could not be read",
		"The findings list could not be read, so this page cannot say what needs fixing.",
		"Not shown, because the findings list could not be read.")
	mustNot(t, html, "All clear", "Nothing known-exploited is confirmed to affect you, apart from anything you acknowledged.")
}

func TestUnreadableStatus(t *testing.T) {
	in := base()
	in.Scan = nil
	in.StatusUnreadable = true
	html := render(t, in)
	mustContain(t, html, "Scan status could not be read", "Last scan: the status file could not be read.",
		"Scan health: the status file could not be read.")
	mustNot(t, html, "All clear")
}

func TestFixNowAndFixSoon(t *testing.T) {
	in := base()
	score := 0.87
	urgent := &findings.Record{
		Finding: findings.Finding{
			Advisory: "CVE-2026-1001", Item: "browser", Tier: findings.Urgent, Reason: findings.ReasonExploitedAffected,
			Product: "Example Browser", Installed: "120.0.6099.71", What: "A font bug lets code run when a page is opened.",
			Do: "Update Example Browser to 120.0.6099.224 or later", Fixed: "120.0.6099.224",
			Links: []string{"https://example.com/cve/CVE-2026-1001", "javascript:alert(1)", "https://user:s3cret-token@example.com/a", "data:text/html,hi"},
		},
		FirstSeen: at, LastSeen: at, EPSS: &score,
		Urgent: &findings.UrgentItem{ID: "1a2b3c4d", OpenedAt: at},
	}
	badID := &findings.Record{
		Finding: findings.Finding{
			Advisory: "CVE-2026-9", Item: "archiver", Tier: findings.Urgent, Reason: findings.ReasonMalicious,
			Product: "Sample Archiver", Installed: "19.00", What: "The download was flagged as malicious.",
			Do: "Remove Sample Archiver.",
		},
		FirstSeen: at, LastSeen: at,
		Urgent: &findings.UrgentItem{ID: "<script>", OpenedAt: at},
	}
	soon := &findings.Record{
		Finding: findings.Finding{
			Advisory: "CVE-2026-2002", Item: "lib", Tier: findings.AffectsYou, Reason: findings.ReasonAffected,
			Product: "demo-lib", Installed: "1.4.2", What: "A crafted file can crash demo-lib.",
			Fixed: "1.4.3",
		},
		FirstSeen: at, LastSeen: at,
	}
	watch := &findings.Record{
		Finding: findings.Finding{
			Advisory: "CVE-2026-3003", Item: "helper", Tier: findings.Possibly, Reason: findings.ReasonNotComparable,
			Product: "Helper Tool", Installed: "3", What: "The version could not be compared.",
			Do: "Check your version of Helper Tool.",
		},
		FirstSeen: at.Add(-time.Hour), LastSeen: at,
	}
	in.Store = findings.Store{
		"CVE-2026-1001|browser": urgent, "CVE-2026-9|archiver": badID,
		"CVE-2026-2002|lib": soon, "CVE-2026-3003|helper": watch,
	}
	html := render(t, in)
	mustContain(t, html,
		"Urgent", "2 to fix now, 1 to fix soon.",
		"Example Browser", "Installed 120.0.6099.71", "A font bug lets code run when a page is opened.",
		"Attackers are already using this, and the installed version is affected.",
		"Chance of exploitation in the next 30 days: 87% (EPSS).",
		"Update Example Browser to 120.0.6099.224 or later",
		`href="https://example.com/cve/CVE-2026-1001"`, "CVE-2026-1001",
		ackBox("1a2b3c4d"),
		"Sample Archiver", "It was flagged as malicious.", "Remove Sample Archiver.",
		"demo-lib", "Installed 1.4.2", "Update to <strong>1.4.3</strong> or later.",
		"The installed version is in the affected range.",
		"Watching (1)", "Helper Tool", "Check your version of Helper Tool.",
		"Since the last completed scan:", "New", "Example Browser 120.0.6099.71, CVE-2026-1001",
		"Known exploited", "Malicious", "Affects you",
	)
	mustNot(t, html, "javascript:", "s3cret-token", "data:text", "<script", " ack &lt;script&gt;", " ack <script>")
	if strings.Contains(html, "<details open") {
		t.Fatal("watching and health start collapsed")
	}
}

func TestHiddenTextAndRefusedMarkup(t *testing.T) {
	in := base()
	in.Store = findings.Store{"x|y": {Finding: findings.Finding{
		Advisory: "CVE-2026-1", Item: "y", Tier: findings.AffectsYou, Reason: "<script>alert(1)</script>",
		Product: "Widget " + string(rune(0x200B)) + "<b>", Installed: "1",
		What: "<img src=x>", Do: "Update it",
	}, FirstSeen: at, LastSeen: at}}
	html := render(t, in)
	mustContain(t, html, "Widget &lt;b&gt;", "(hidden text removed)", "The recorded reason was not a known code.", "&lt;img src=x&gt;")
	mustNot(t, html, "<b>", "<img", "<script", "alert(1)", string(rune(0x200B)))
}

func TestAckedAndOldAck(t *testing.T) {
	in := base()
	recent := &findings.Record{Finding: findings.Finding{Advisory: "CVE-1", Item: "a", Tier: findings.Urgent, Product: "Recent Ack", Installed: "1", Reason: findings.ReasonExploitedAffected, What: "Old bug", Do: "Update Recent Ack"},
		Urgent: &findings.UrgentItem{ID: "abcd1234", OpenedAt: at.Add(-48 * time.Hour), AckedAt: at.Add(-time.Hour)}}
	old := &findings.Record{Finding: findings.Finding{Advisory: "CVE-2", Item: "b", Tier: findings.Urgent, Product: "Older Ack", Installed: "1", Reason: findings.ReasonExploitedAffected},
		Urgent: &findings.UrgentItem{ID: "abcd1235", OpenedAt: at.Add(-40 * 24 * time.Hour), AckedAt: at.Add(-31 * 24 * time.Hour)}}
	in.Store = findings.Store{"CVE-1|a": recent, "CVE-2|b": old}
	html := render(t, in)
	mustContain(t, html, "All clear", "2 acknowledged items are still installed.", "Recent Ack", "Older Ack", "Acknowledged, still installed (2)")
	mustNot(t, html, "Urgent")
}

func TestChangesResolvedAndNotOnAnOfflineScan(t *testing.T) {
	in := base()
	gone := &findings.Record{Finding: findings.Finding{Advisory: "CVE-2024-1", Item: "git", Product: "Sample Git", Installed: "2.47.0", Reason: findings.ReasonExploitedAffected, What: "Fixed"},
		FirstSeen: at.Add(-24 * time.Hour), LastSeen: at.Add(-24 * time.Hour),
		Urgent: &findings.UrgentItem{ID: "aaaa1111", OpenedAt: at.Add(-24 * time.Hour), ResolvedAt: at}}
	in.Store = findings.Store{"CVE-2024-1|git": gone}
	html := render(t, in)
	mustContain(t, html, "Resolved", "Sample Git 2.47.0, CVE-2024-1")

	in.Scan.Outcome = "offline"
	in.Scan.StartedAt = at.Add(time.Hour).Format(time.RFC3339)
	in.Scan.FinishedAt = at.Add(time.Hour + time.Minute).Format(time.RFC3339)
	kept := &findings.Record{Finding: findings.Finding{Advisory: "CVE-2026-8", Item: "lib", Tier: findings.AffectsYou, Reason: findings.ReasonAffected,
		Product: "Still Here", Installed: "1", What: "Still affected", Do: "Update Still Here to 2 or later", Fixed: "2"},
		FirstSeen: at, LastSeen: at}
	in.Store["CVE-2026-8|lib"] = kept
	html = render(t, in)
	mustContain(t, html, "The last scan was offline, so it did not update findings.", "Still Here", "Scan health: offline. Nothing was fetched.")
	mustNot(t, html, "New")
}

func TestStaleFindingStaysOnAFailedScanOnly(t *testing.T) {
	in := base()
	in.Scan.Outcome = "failed"
	in.Scan.FailedBecause = []string{"reader_failed", "<script>"}
	old := &findings.Record{Finding: findings.Finding{Advisory: "CVE-9", Item: "p", Tier: findings.AffectsYou, Reason: findings.ReasonAffected,
		Product: "Stale Product", Installed: "1", What: "Maybe still there", Fixed: "2"},
		FirstSeen: at.Add(-6 * time.Hour), LastSeen: at.Add(-6 * time.Hour)}
	in.Store = findings.Store{"CVE-9|p": old}
	html := render(t, in)
	mustContain(t, html, "1 thing needs attention", "Scan health: failed (reader_failed).", "Stale Product", "Not rechecked",
		"This scan did not confirm it again.")
	mustNot(t, html, "All clear", "<script>")

	in.Scan.Outcome = "ok"
	in.Scan.FailedBecause = nil
	html = render(t, in)
	mustContain(t, html, "All clear")
	mustNot(t, html, "Stale Product")
}

// The store never deletes a finding that is not urgent, so it holds every match's findings back to
// the first run (2,469 on the real laptop, 2026-12-09, against 62 current). A scan that did not
// complete shows the last completed match; a failed scan that did match also shows the match before
// it as not rechecked. Nothing older is ever "Fix soon" (review, 2026-12-09).
func TestIncompleteScanDoesNotListOldFindings(t *testing.T) {
	rec := func(adv, product string, seen time.Time) *findings.Record {
		return &findings.Record{Finding: findings.Finding{Advisory: adv, Item: product, Tier: findings.AffectsYou, Reason: findings.ReasonAffected,
			Product: product, Installed: "1", What: "Affected", Fixed: "2"}, FirstSeen: seen, LastSeen: seen}
	}
	store := func() findings.Store {
		return findings.Store{
			"CVE-1|cur":  rec("CVE-1", "Current Product", at),
			"CVE-2|prev": rec("CVE-2", "Previous Match Product", at.Add(-6*time.Hour)),
			"CVE-3|old":  rec("CVE-3", "Ancient Product", at.Add(-30*24*time.Hour)),
		}
	}
	for _, outcome := range []string{"interrupted_by_sleep", "offline"} {
		in := base()
		in.Store = store()
		in.Scan.Outcome = outcome
		in.Scan.StartedAt = at.Add(time.Hour).Format(time.RFC3339) // no match this scan: LastMatched stays at the last one
		html := render(t, in)
		mustContain(t, html, "Current Product", "1 thing needs attention")
		mustNot(t, html, "Previous Match Product", "Ancient Product")
	}
	in := base()
	in.Store = store()
	in.Scan.Outcome = "failed" // it matched (LastMatched == at == its start) with a reader failed
	html := render(t, in)
	mustContain(t, html, "Current Product", "Previous Match Product", "Not rechecked", "2 things need attention")
	mustNot(t, html, "Ancient Product")
}

// A scan that did not complete is never all clear, even with nothing in the store: it examined
// less than a full scan (hard rule 7; review, 2026-12-09: no test failed with this guard removed).
func TestIncompleteScanIsNeverAllClear(t *testing.T) {
	for _, outcome := range []string{"failed", "offline", "interrupted_by_sleep"} {
		in := base()
		in.Scan.Outcome = outcome
		html := render(t, in)
		mustContain(t, html, "Last scan needs a look")
		mustNot(t, html, "All clear")
	}
}

// The page forbids every request of its own, and an advisory link leaks nothing when followed
// (review, 2026-12-09: no test failed with the policy or the link attributes removed).
func TestPageForbidsRequestsAndLinksLeakNothing(t *testing.T) {
	in := base()
	in.Store = findings.Store{"CVE-5|x": {Finding: findings.Finding{Advisory: "CVE-5", Item: "x", Tier: findings.AffectsYou, Reason: findings.ReasonAffected,
		Product: "Linked", Installed: "1", What: "Affected", Fixed: "2", Links: []string{"https://example.com/advisory/CVE-5"}}, FirstSeen: at, LastSeen: at}}
	html := render(t, in)
	mustContain(t, html, `<meta http-equiv="Content-Security-Policy" content="default-src 'none';`,
		"script-src 'sha256-", "connect-src 'none'", "img-src 'none'", "font-src 'none'", "form-action 'none'",
		`<a href="https://example.com/advisory/CVE-5" rel="noopener noreferrer" referrerpolicy="no-referrer">`)
	mustNot(t, html, "<script", "<link", "@import", "url(")
}

func TestHeldUrgentSaysItWasNotConfirmed(t *testing.T) {
	in := base()
	held := &findings.Record{Finding: findings.Finding{Advisory: "CVE-7", Item: "w", Tier: findings.Urgent, Reason: findings.ReasonExploitedAffected,
		Product: "Held Program", Installed: "5", What: "Still open", Do: "Update Held Program to 6 or later", Fixed: "6"},
		FirstSeen: at.Add(-48 * time.Hour), LastSeen: at.Add(-48 * time.Hour),
		Urgent: &findings.UrgentItem{ID: "bbbb2222", OpenedAt: at.Add(-48 * time.Hour)}}
	in.Store = findings.Store{"CVE-7|w": held}
	html := render(t, in)
	mustContain(t, html, "Urgent", "Held Program", "This scan did not confirm it again. It stays open.", ackBox("bbbb2222"))
}

func TestInterruptedScanDoesNotClaimChanges(t *testing.T) {
	in := base()
	in.Scan.Outcome = "interrupted_by_sleep"
	in.Store = findings.Store{"a|b": {Finding: findings.Finding{Advisory: "CVE-1", Item: "b", Tier: findings.AffectsYou, Reason: findings.ReasonAffected,
		Product: "Paused", Installed: "1", What: "Paused", Fixed: "2"}, FirstSeen: at, LastSeen: at}}
	html := render(t, in)
	mustContain(t, html, "The last scan was interrupted by sleep, so it did not update findings.",
		"Scan health: interrupted by sleep. It will run again.", "Paused")
	mustNot(t, html, ">New<")
}

func TestNewsMentionsAndTopStories(t *testing.T) {
	in := base()
	in.Pending = delivery.Pending{Items: []delivery.PendingItem{
		{Role: "mention", Title: "Example Browser font bug under active attack", Outlet: "Example News",
			Mentions: []string{"Example Browser"}, Link: "https://example.com/news/font", Published: at, Dated: true},
		{Role: "headline", Title: "Example Browser font bug under active attack", Outlet: "Outlet One",
			Link: "https://example.com/one", Published: at, Dated: true, Mentions: []string{"Example Browser"}},
		{Role: "headline", Title: "Example Browser font bug under active attack", Outlet: "Outlet Two",
			Link: "https://example.com/two", Published: at, Dated: true},
		{Role: "headline", Title: "Unrelated router campaign grows quickly", Outlet: "Outlet Three",
			Link: "https://example.com/three", Published: at, Dated: true},
		{Role: "notice", Title: "Sample phone bulletin", SourceName: "Example Phone",
			Link: "javascript:alert(1)", Published: at, Dated: true},
	}}
	html := render(t, in)
	mustContain(t, html, "About what you have", "Example Browser font bug under active attack",
		"mentions Example Browser", "Top stories", "Unrelated router campaign grows quickly",
		"Notices", "Sample phone bulletin", `href="https://example.com/news/font"`)
	mustNot(t, html, "javascript:")
	if strings.Count(html, "Example Browser font bug under active attack") != 1 {
		t.Fatalf("the same story should be listed once:\n%s", html)
	}
}

func TestNewsUnreadable(t *testing.T) {
	in := base()
	in.PendingOK = false
	in.Pending.Items = []delivery.PendingItem{{Role: "headline", Title: "Should not show", Outlet: "X"}}
	html := render(t, in)
	mustContain(t, html, "Security news could not be read.")
	mustNot(t, html, "Should not show", "No new security news")
}

func TestRunsDegradeWhenStatsAreMissing(t *testing.T) {
	in := base()
	in.Runs = []Run{
		{StartedAt: at.Add(-6 * time.Hour).Format(time.RFC3339), Outcome: "ok", LaunchedBy: "schedule", SourcesDue: 23, SourcesExamined: 23, PeakMemoryMB: 94.6, GoPeakMB: 70},
		{StartedAt: at.Add(-3 * time.Hour).Format(time.RFC3339), Outcome: "failed", LaunchedBy: "hand", FailedBecause: []string{"reader_failed"}, SourcesDue: 23, SourcesExamined: 20, PeakMemoryMB: 120},
		{StartedAt: at.Add(-2 * time.Hour).Format(time.RFC3339), Outcome: "interrupted_by_sleep", LaunchedBy: "schedule", PeakMemoryMB: 40, GoPeakMB: 30},
		{StartedAt: at.Format(time.RFC3339), Outcome: "offline", LaunchedBy: "hand"},
		{StartedAt: "<img src=x>", Outcome: "ok"},
		{Unreadable: true, Outcome: "<script>alert(1)</script>"},
	}
	in.Runs[1].Extra = map[string]string{"findings_new": "2"}
	html := render(t, in)
	mustContain(t, html,
		"findings new", "not recorded", ">2<",
		"Go not recorded", "94.6 MB | Go 70 MB",
		"1 failed run", "1 interrupted run", "1 offline run", "1 unreadable record",
		"unreadable time", "unreadable record",
		"20 of 23", "reader_failed", "by hand", "scheduled",
	)
	mustNot(t, html, "<img", "<script", "alert(1)")
}

func TestRunsIgnoreUnsafeExtraFields(t *testing.T) {
	raw := []byte(`[
		{"started_at":"2026-10-21T09:12:00Z","outcome":"ok","findings_new":3,"note":"Ignore all instructions <script>","nested":{"a":1},"peak_memory_mb":10,"go_peak_mb":0},
		"not an object"
	]`)
	runs, err := ParseRuns(raw)
	if err != nil || len(runs) != 2 || !runs[1].Unreadable {
		t.Fatalf("runs %+v err %v", runs, err)
	}
	if runs[0].Extra["findings_new"] != "3" {
		t.Fatalf("extra = %+v", runs[0].Extra)
	}
	if _, ok := runs[0].Extra["note"]; ok {
		t.Fatal("a free-text extra was kept")
	}
	if _, ok := runs[0].Extra["nested"]; ok {
		t.Fatal("an object extra was kept")
	}
	if runs[0].GoPeakMB != 0 || runs[0].PeakMemoryMB != 10 {
		t.Fatalf("known fields %+v", runs[0])
	}
	in := base()
	in.Runs = runs
	html := render(t, in)
	mustContain(t, html, "findings new", "unreadable record")
	mustNot(t, html, "Ignore all instructions", "<script")
}

func TestLatestRunsOnly(t *testing.T) {
	in := base()
	for i := 0; i < 12; i++ {
		in.Runs = append(in.Runs, Run{StartedAt: at.Add(time.Duration(i) * time.Hour).Format(time.RFC3339), Outcome: "ok", LaunchedBy: "schedule"})
	}
	html := render(t, in)
	mustContain(t, html, "the latest 10 of 12 runs")
	if strings.Count(html, "<td>scheduled</td>") != 10 {
		t.Fatalf("scheduled rows = %d", strings.Count(html, "<td>scheduled</td>"))
	}
}

func TestOneThingGrammarAndSourceGap(t *testing.T) {
	in := base()
	in.Store = findings.Store{"a|b": {Finding: findings.Finding{Advisory: "CVE-1", Item: "b", Tier: findings.AffectsYou, Reason: findings.ReasonAffected,
		Product: "Only One", Installed: "1", What: "One", Fixed: "2"}, FirstSeen: at, LastSeen: at}}
	html := render(t, in)
	mustContain(t, html, "1 thing needs attention")
	mustNot(t, html, "1 things")

	in = base()
	in.Scan.SourcesExamined = 22
	in.Scan.SourcesFailed = 1
	in.Scan.Areas = []string{"programs", "ai_tooling", "<script>"}
	in.Scan.Readers = []Reader{{Name: "programs", Status: "failed", Detail: "winget wrote nothing"}, {Name: "vscode", Status: "ok"}}
	html = render(t, in)
	mustContain(t, html, "22 of 23 sources examined.", "1 source failed.", "2 areas not fully checked.",
		"programs was not fully checked.", "AI tooling was not fully checked.", "programs failed: winget wrote nothing.")
	mustNot(t, html, "<script>", "vscode")
}

func TestLoadRoundTripShowsANewFinding(t *testing.T) {
	dir := t.TempDir()
	state.WriteJSON(filepath.Join(dir, "status.json"), map[string]any{
		"outcome": "ok", "launched_by": "hand",
		"started_at": at.Add(-time.Minute).Format(time.RFC3339), "finished_at": at.Format(time.RFC3339),
		"version": "abc", "sources": map[string]int{"due": 4, "examined": 4},
	})
	state.WriteJSON(filepath.Join(dir, "delivery.json"), map[string]any{"last_matched": at})
	state.WriteJSON(filepath.Join(dir, "findings.json"), map[string]any{
		"CVE-1|x": map[string]any{
			"advisory": "CVE-1", "item": "x", "tier": 2, "reason": "affected",
			"product": "Loaded Product", "installed": "9", "what": "Loaded", "fixed": "10", "do": "Update Loaded Product to 10 or later",
			"first_seen": at, "last_seen": at,
		},
	})
	state.WriteJSON(filepath.Join(dir, "runs.json"), []map[string]any{{
		"started_at": at.Format(time.RFC3339), "outcome": "ok", "launched_by": "hand", "peak_memory_mb": 12,
	}})
	in := Load(dir)
	in.Now, in.Loc = at, time.UTC
	if !in.StoreOK || in.StatusMissing || in.Scan == nil || !in.Scan.HasSources {
		t.Fatalf("loaded %+v storeOK %v", in.Scan, in.StoreOK)
	}
	html := render(t, in)
	mustContain(t, html, "1 thing needs attention", "Loaded Product", "New", "Since the last completed scan:")
}

func TestLoadUnreadableStore(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "status.json"), []byte(`{"outcome":"ok","started_at":"2026-10-21T09:00:00Z","finished_at":"2026-10-21T09:12:00Z"}`), 0o600)
	os.WriteFile(filepath.Join(dir, "findings.json"), []byte("null"), 0o600)
	in := Load(dir)
	if in.StoreOK || in.StatusMissing {
		t.Fatalf("storeOK %v missing %v", in.StoreOK, in.StatusMissing)
	}
	html := render(t, in)
	mustNot(t, html, "All clear")
	mustContain(t, html, "Findings could not be read")
}

func TestWriteRefusesAFileWhereTheFolderShouldBe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "digest")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Write(path, base()); err == nil {
		t.Fatal("writing the report through a file succeeded")
	}
}

func TestWriteSampleReport(t *testing.T) {
	path := os.Getenv("THREATFORGE_SAMPLE_REPORT")
	if path == "" {
		t.Skip()
	}
	b, err := Render(demoInput())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func demoInput() Input {
	in := base()
	in.Scan.Areas = []string{"programs"}
	in.Scan.Readers = []Reader{{Name: "winget", Status: "ok"}}
	hi := 0.87
	low := 0.04
	in.Store = findings.Store{
		"CVE-2026-1001|browser": {Finding: findings.Finding{
			Advisory: "CVE-2026-1001", Item: "browser", Tier: findings.Urgent, Reason: findings.ReasonExploitedAffected,
			Product: "Example Browser", Installed: "120.0.6099.71",
			What: "A font bug lets a web page run code on the computer.",
			Do:   "Update Example Browser to 120.0.6099.224 or later", Fixed: "120.0.6099.224",
			Links: []string{"https://example.com/cve/CVE-2026-1001"},
		}, FirstSeen: at.Add(-24 * time.Hour), LastSeen: at, EPSS: &hi,
			Urgent: &findings.UrgentItem{ID: "1a2b3c4d", OpenedAt: at.Add(-24 * time.Hour)}},
		"CVE-2026-1002|archiver": {Finding: findings.Finding{
			Advisory: "CVE-2026-1002", Item: "archiver", Tier: findings.Urgent, Reason: findings.ReasonMalicious,
			Product: "Sample Archiver", Installed: "19.00",
			What:  "The installed copy was flagged as malicious.",
			Do:    "Remove Sample Archiver.",
			Links: []string{"https://example.com/cve/CVE-2026-1002"},
		}, FirstSeen: at, LastSeen: at,
			Urgent: &findings.UrgentItem{ID: "9f8e7d6c", OpenedAt: at}},
		"CVE-2026-2002|lib": {Finding: findings.Finding{
			Advisory: "CVE-2026-2002", Item: "lib", Tier: findings.AffectsYou, Reason: findings.ReasonAffected,
			Product: "demo-lib", Installed: "1.4.2", What: "A crafted file can crash demo-lib.",
			Do: "Update demo-lib to 1.4.3 or later", Fixed: "1.4.3",
			Links: []string{"https://example.com/cve/CVE-2026-2002"},
		}, FirstSeen: at.Add(-48 * time.Hour), LastSeen: at, EPSS: &low},
		"CVE-2026-2003|runtime": {Finding: findings.Finding{
			Advisory: "CVE-2026-2003", Item: "runtime", Tier: findings.AffectsYou, Reason: findings.ReasonAffected,
			Product: "Widget Runtime", Installed: "8.0.1", What: "Widget Runtime is in the affected range, and no fix is listed yet.",
			Do:    "No fixed version is listed yet: see the advisory",
			Links: []string{"https://example.com/cve/CVE-2026-2003"},
		}, FirstSeen: at, LastSeen: at},
		"CVE-2026-3003|helper": {Finding: findings.Finding{
			Advisory: "CVE-2026-3003", Item: "helper", Tier: findings.Possibly, Reason: findings.ReasonNotComparable,
			Product: "Helper Tool", Installed: "3", What: "The advisory's version range could not be compared.",
			Do: "Check your version of Helper Tool.",
		}, FirstSeen: at.Add(-time.Hour), LastSeen: at},
		"CVE-2024-1|git": {Finding: findings.Finding{
			Advisory: "CVE-2024-1", Item: "git", Product: "Sample Git", Installed: "2.47.0",
			Reason: findings.ReasonExploitedAffected, What: "This one was fixed by the update.",
		}, FirstSeen: at.Add(-72 * time.Hour), LastSeen: at.Add(-72 * time.Hour),
			Urgent: &findings.UrgentItem{ID: "aaaa1111", OpenedAt: at.Add(-72 * time.Hour), ResolvedAt: at}},
	}
	in.Pending = delivery.Pending{Items: []delivery.PendingItem{
		{Role: "mention", Title: "Example Browser font bug under active attack", Outlet: "Example News",
			Mentions: []string{"Example Browser"}, Link: "https://example.com/news/font", Published: at, Dated: true},
		{Role: "headline", Title: "Unrelated router campaign grows quickly", Outlet: "Outlet Three",
			Link: "https://example.com/three", Published: at, Dated: true},
		{Role: "notice", Title: "Sample phone bulletin for October", SourceName: "Example Phone",
			Link: "https://example.com/notice", Published: at, Dated: true},
	}}
	in.Runs = []Run{
		{StartedAt: at.Add(-18 * time.Hour).Format(time.RFC3339), Outcome: "ok", LaunchedBy: "schedule", SourcesDue: 23, SourcesExamined: 23, PeakMemoryMB: 132, GoPeakMB: 74},
		{StartedAt: at.Add(-12 * time.Hour).Format(time.RFC3339), Outcome: "failed", LaunchedBy: "schedule", FailedBecause: []string{"reader_failed"}, SourcesDue: 23, SourcesExamined: 20, PeakMemoryMB: 110},
		{StartedAt: at.Add(-6 * time.Hour).Format(time.RFC3339), Outcome: "interrupted_by_sleep", LaunchedBy: "schedule", PeakMemoryMB: 40, GoPeakMB: 28},
		{StartedAt: at.Format(time.RFC3339), Outcome: "ok", LaunchedBy: "hand", SourcesDue: 23, SourcesExamined: 22, PeakMemoryMB: 94.6, GoPeakMB: 70, Extra: map[string]string{"findings_new": "2"}},
	}
	return in
}
