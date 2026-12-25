package delivery

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/findings"
)

func TestDigestDue(t *testing.T) {
	west, east := time.FixedZone("west", -8*3600), time.FixedZone("east", 10*3600)
	none := func(string) bool { return false }
	todays := func(name string) bool { return name == "2026-10-28.md" }
	cases := []struct {
		name         string
		now          time.Time
		loc          *time.Location
		last         string
		exists       func(string) bool
		date         string
		due, already bool
	}{
		{"06:59 is before seven", time.Date(2026, 10, 28, 6, 59, 0, 0, time.UTC), time.UTC, "", none, "2026-10-28", false, false},
		{"07:00 is due", time.Date(2026, 10, 28, 7, 0, 0, 0, time.UTC), time.UTC, "", none, "2026-10-28", true, false},
		{"today already written", time.Date(2026, 10, 28, 9, 0, 0, 0, time.UTC), time.UTC, "2026-10-28", none, "2026-10-28", false, false},
		{"yesterday's was the last", time.Date(2026, 10, 28, 7, 0, 0, 0, time.UTC), time.UTC, "2026-10-27", none, "2026-10-28", true, false},
		{"the file is there", time.Date(2026, 10, 28, 9, 0, 0, 0, time.UTC), time.UTC, "2026-10-27", todays, "2026-10-28", false, true},
		{"the file is there before seven", time.Date(2026, 10, 28, 6, 59, 0, 0, time.UTC), time.UTC, "", todays, "2026-10-28", false, true},
		{"west: 02:00 local", time.Date(2026, 10, 28, 10, 0, 0, 0, time.UTC), west, "", none, "2026-10-28", false, false},
		{"west: 07:00 local", time.Date(2026, 10, 28, 15, 0, 0, 0, time.UTC), west, "", none, "2026-10-28", true, false},
		{"east: 07:00 local on the 28th", time.Date(2026, 10, 27, 21, 0, 0, 0, time.UTC), east, "", none, "2026-10-28", true, false},
	}
	for _, c := range cases {
		date, due, already := DigestDue(c.now, c.loc, c.last, c.exists)
		if date != c.date || due != c.due || already != c.already {
			t.Errorf("%s: got %s due %v already %v, want %s %v %v", c.name, date, due, already, c.date, c.due, c.already)
		}
	}
	if date, _, _ := DigestDue(time.Date(2026, 10, 28, 7, 0, 0, 0, time.UTC), nil, "", none); date == "" {
		t.Errorf("a nil location is the local zone, not an empty date")
	}
}

func fullDigest() Digest {
	score := 0.25
	open := &findings.Record{Finding: findings.Finding{Advisory: "CVE-2026-1", Item: "windows", Reason: findings.ReasonExploitedAffected,
		Product: "Windows (windows11, x64)", Installed: "26200.9700", What: "Remote code | execution <b>", Do: "Install the update",
		Links: []string{"https://support.microsoft.com/help/1", "javascript:alert(1)"}},
		Urgent: &findings.UrgentItem{ID: "1a2b3c4d", OpenedAt: at}}
	acked := &findings.Record{Finding: findings.Finding{What: "Old one"}, Urgent: &findings.UrgentItem{ID: "99999999", OpenedAt: at, AckedAt: at}}
	affects := &findings.Record{Finding: findings.Finding{Advisory: "CVE-2026-2", Item: "app", Reason: findings.ReasonAffected,
		Product: "App " + string(rune(0x1B)) + "[31m", Installed: "1.0", What: "Heap overflow", Do: "Update to 1.1 or later",
		Links: []string{"https://example.com/a"}}, FirstSeen: at, EPSS: &score}
	possibly := &findings.Record{Finding: findings.Finding{Advisory: "CVE-2026-3", Item: "tool", Reason: findings.ReasonNotComparable,
		Product: "Tool", What: "Path traversal", Do: "Check your version"}, FirstSeen: at}
	return Digest{
		Date: "2026-10-21", Now: at, CoversFrom: at.Add(-24 * time.Hour), Loc: time.UTC,
		Outcome: "failed", FailedBecause: []string{"reader_failed"}, StoreOK: true,
		Sources: DigestSources{Fetched: 40, Examined: 37, HeadlineOutlets: 6, HeadlineOutletsExamined: 4,
			Failing: []SourceNote{{Name: "The Record", State: "unreadable", Detail: "![x](y)"}},
			Gaps:    []SourceNote{{Name: "SANS ISC", Detail: "may have missed <b>items</b>"}}},
		Items: 247, NeedsMapping: 1, NotFullyChecked: []string{"windows"},
		Open: []*findings.Record{open}, Acked: []*findings.Record{acked},
		AffectsYou: []*findings.Record{affects}, Possibly: []*findings.Record{possibly},
		Mentions: []PendingItem{
			{SourceName: "Risky Bulletin", Outlet: "Risky Business", Title: "![x](y) <script>alert(1)</script>", Link: "https://risky.example/1", Published: at, Dated: true, HiddenText: true, Mentions: []string{"git|x"}},
			{SourceName: "Risky Bulletin", Outlet: "Risky Business", Title: "pay" + string(rune(0xE0041)) + "load", Link: "javascript:alert(1)", Published: at, Mentions: []string{"git|x"}},
		},
		Notices: []PendingItem{{SourceName: "Android bulletin", Title: "October bulletin", Link: "https://source.android.com/b", Published: at}},
		Talks:   []Talk{{Title: "A talk", Source: "DEF CON media", Link: "https://media.example/t", Published: at, Files: 3}},
		Stories: []Story{
			{Title: "Ivanti flaw", Outlets: []string{"O2", "O3"}, Links: []string{"https://o2.example/1", "https://o3.example/1"}, CVEs: []string{"CVE-2026-1"}, Newest: at},
			{Title: "Okta phishing", Outlets: []string{"O5"}, Links: []string{"https://o5.example/1"}, Newest: at},
		},
		Coverage: DigestCoverage{OSVNotChecked: 2, OSVNotSentPrivate: 3, SetAside: 2, ResolvedSince: 1, PendingDropped: 4,
			NeedsMappingKeys: []string{"secret app|p"}, Notes: []string{"windows: not fully checked (msrc_unparsed_products)"}},
	}
}

func TestDigestMarkdownSectionsAndSafety(t *testing.T) {
	got := string(DigestMarkdown(fullDigest()))
	for _, want := range []string{
		"# Security digest 2026-10-21\n",
		"\nChecked 37 of 40 sources against 247 things you have (1 need mapping). 1 urgent open, 1 affect you, 1 possibly, 2 mentions.\n",
		"\nNot fully checked: `windows`.\n",
		"\nFAILED: `reader_failed`. See status.json.\n",
		"\nCovers 2026-10-20 09:12 to 2026-10-21 09:12 (local time).\n",
		"\nMay have missed news: SANS ISC: may have missed &lt;b&gt;items&lt;/b&gt;\n",
		"### 1. Remote code \\| execution &lt;b&gt;", "- **Why urgent:** Actively exploited, and your version is affected",
		"### Acknowledged (listed until they come back or are fixed)", "- Old one (ID 99999999), acknowledged 2026-10-21",
		"### 1. Heap overflow", "- **Why:** Your version is affected", "- **What to do:** Update to 1.1 or later", "- **First seen:** 2026-10-21 09:12",
		"- **EPSS:** 0.250", "### 1. Path traversal", "- **Why:** Your version could not be compared: check it",
		"\\!\\[x\\]\\(y\\) &lt;script&gt;", "(hidden text removed) (Risky Business, 2026-10-21) mentions git\\|x <https://risky.example/1>",
		"payload (hidden text removed) (Risky Business, undated) mentions git\\|x\n",
		"- Android bulletin: October bulletin (undated) <https://source.android.com/b>",
		"- A talk (DEF CON media, 3 file(s)) <https://media.example/t>",
		"Ranked from 4 of 6 headline outlets.", "1. Ivanti flaw (2 outlet(s): O2, O3) <https://o2.example/1> <https://o3.example/1> CVE-2026-1",
		"2. Okta phishing (1 outlet(s): O5) <https://o5.example/1>",
		"- 1 program(s) need mapping: secret app\\|p; run patchseer translations draft for suggested entries",
		"- OSV: 2 package(s) NOT CHECKED", "- OSV: 3 not sent (private)", "- 2 finding(s) set aside: see the report page\n",
		"- The Record (`unreadable`): \\!\\[x\\]\\(y\\)", "- 1 urgent item(s) resolved since the last digest",
		"- 4 older item(s) were dropped from the pending list (kept 30 days, at most 5,000)",
		"- windows: not fully checked \\(msrc\\_unparsed\\_products\\)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q", want)
		}
	}
	headers := []string{"\n## Urgent (open)\n", "\n## Affects you (new since the last digest)\n", "\n## Possibly affects you (new since the last digest)\n",
		"\n## Mentioned\n", "\n## Notices\n", "\n## New talks\n", "\n## Top 5 headlines\n", "\n## Coverage notes\n"}
	last := -1
	for _, h := range headers {
		i := strings.Index(got, h)
		if i < 0 || i < last {
			t.Errorf("header %q missing or out of order", h)
		}
		last = i
	}
	for _, bad := range []string{"![", "javascript", string(rune(0x1B)), string(rune(0xE0041)), "<script", "<b>"} {
		if strings.Contains(got, bad) {
			t.Errorf("%q reached the digest", bad)
		}
	}
	if t.Failed() {
		t.Logf("digest:\n%s", got)
	}
}

func TestDigestMarkdownEmptyRunSaysWhy(t *testing.T) {
	got := string(DigestMarkdown(Digest{Date: "2026-10-21", Now: at, Loc: time.UTC, Outcome: "ok"}))
	for _, want := range []string{
		"\nFirst digest: covers everything found so far, to 2026-10-21 09:12 (local time).\n",
		"## Urgent (open)\n\nThe list of urgent items could not be read this run.\n",
		"## Affects you (new since the last digest)\n\nNone new.\n", "## Possibly affects you (new since the last digest)\n\nNone new.\n",
		"## Mentioned\n\nNone.\n", "## Notices\n\nNone new.\n", "## New talks\n\nNone new.\n",
		"## Top 5 headlines\n\nNo headline source was read since the last digest.\n", "## Coverage notes\n\nNone.\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "FAILED") || strings.Contains(got, "Not fully checked") || strings.Contains(got, "Ranked from") {
		t.Errorf("a line that does not apply:\n%s", got)
	}
	ok := string(DigestMarkdown(Digest{Date: "2026-10-21", Now: at, Loc: time.UTC, Outcome: "ok", StoreOK: true,
		Sources: DigestSources{HeadlineOutlets: 6, HeadlineOutletsExamined: 6}}))
	if !strings.Contains(ok, "## Urgent (open)\n\nNone open.\n") || !strings.Contains(ok, "## Top 5 headlines\n\nNone.\n") || strings.Contains(ok, "Ranked from") {
		t.Errorf("a readable store with nothing open, every outlet read and no story:\n%s", ok)
	}
	failed := string(DigestMarkdown(Digest{Date: "2026-10-21", Now: at, Loc: time.UTC, Outcome: "failed", NotFullyChecked: []string{"Bad Area!"}}))
	if !strings.Contains(failed, "FAILED: `unknown`. See status.json.") || !strings.Contains(failed, "Not fully checked: Bad Area\\!.") {
		t.Errorf("a failed run without causes, an area that is not a code:\n%s", failed)
	}
}

func TestWriteDigestNeverOverwrites(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "security-digest")
	if err := WriteDigest(dir, "2026-10-21.md", []byte("a")); err != nil {
		t.Fatal(err)
	}
	if err := WriteDigest(dir, "2026-10-21.md", []byte("b")); !errors.Is(err, ErrDigestExists) {
		t.Fatalf("a second write: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "2026-10-21.md")); string(b) != "a" {
		t.Fatalf("the file was rewritten: %q", b)
	}
	if err := os.Mkdir(filepath.Join(dir, "2026-10-22.md"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteDigest(dir, "2026-10-22.md", []byte("c")); !errors.Is(err, ErrDigestExists) {
		t.Fatalf("a folder of the digest's name: %v", err)
	}
	if DigestName("2026-10-21") != "2026-10-21.md" {
		t.Fatal(DigestName("2026-10-21"))
	}
}

func TestDigestSaysNothingWhenNoneAreSetAside(t *testing.T) {
	d := fullDigest()
	d.Coverage.SetAside = 0
	if got := string(DigestMarkdown(d)); strings.Contains(got, "set aside") {
		t.Errorf("%s", got)
	}
}
