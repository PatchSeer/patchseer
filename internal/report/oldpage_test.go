package report

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/delivery"
	"github.com/patchseer/patchseer/internal/findings"
)

var (
	scriptBlock = regexp.MustCompile(`(?s)<script>(.*?)</script>`)
	policy      = regexp.MustCompile(`<meta http-equiv="Content-Security-Policy" content="([^"]*)">`)
)

// The page holds one script, the policy allows that one by its hash, and nothing else can run
// (Question 2, 2026-12-25). Text that a feed or a program chose is on the page while this is checked.
func TestOnlyTheOneScript(t *testing.T) {
	in := withAcme()
	in.UncheckedPrograms = []string{`</script><script>alert(1)</script>`, `" onload="alert(1)`}
	in.Scan.ProgramsKnown, in.Scan.ProgramsUnchecked = true, 2
	in.Store["CVE-9|acme"].Finding.What = `<script>alert(1)</script>`
	page := render(t, in)
	blocks := scriptBlock.FindAllStringSubmatch(page, -1)
	if len(blocks) != 1 || strings.Count(strings.ToLower(page), "<script") != 1 {
		t.Fatalf("%d scripts on the page", strings.Count(strings.ToLower(page), "<script"))
	}
	sum := sha256.Sum256([]byte(blocks[0][1]))
	p := policy.FindAllStringSubmatch(page, -1)
	if len(p) != 1 {
		t.Fatalf("%d policies on the page", len(p))
	}
	want := "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; font-src 'none'; script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) +
		"'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'"
	if got := html.UnescapeString(p[0][1]); got != want {
		t.Errorf("policy\n got %s\nwant %s", got, want)
	}
	if strings.Index(page, "Content-Security-Policy") > strings.Index(page, "<script") {
		t.Error("the policy comes after the script")
	}
	if m := eventAttr.FindString(page); m != "" {
		t.Errorf("an event attribute: %q", m)
	}
}

// today is the page without its hidden old-page banner, for tests of what the page says today.
func today(t *testing.T, page string) string {
	t.Helper()
	a, rest, found := strings.Cut(page, `<header id="old"`)
	_, b, end := strings.Cut(rest, "</script>")
	if !found || !end {
		t.Fatal("no old-page banner to take out")
	}
	return a + b
}

func TestFinishedTimeIsOnThePage(t *testing.T) {
	in := base()
	in.Scan.FinishedAt = "2026-12-25T14:00:00+01:00"
	mustContain(t, render(t, in), `data-finished="2026-12-25T13:00:00Z"`)
	in.Scan.FinishedAt = "PLANTED" // its age is then counted from when the page was written
	page := render(t, in)
	mustContain(t, page, `data-finished="`+in.Now.UTC().Format(time.RFC3339)+`"`)
	mustNot(t, page, "PLANTED")
}

// Go cannot run the script; the two limits were seen to work in a browser (2026-12-25), at 47 and 49 hours.
func TestOldPageLimits(t *testing.T) {
	mustContain(t, oldPageScript, "age>48*36e5||-age>24*36e5")
}

func TestOldPageTextIsThereAndHidden(t *testing.T) {
	in := base()
	in.Loc = time.FixedZone("x", 3600)
	in.Scan.FinishedAt = "2026-12-25T12:00:00Z"
	page := render(t, in)
	mustContain(t, page, `<header class="banner banner-clear" role="status" id="scan">`,
		`<header id="old" class="banner banner-attention" role="alert" data-finished="2026-12-25T12:00:00Z" hidden>`, "<h1>This page is out of date</h1>",
		"No scan has finished since 25 December 2026, 13:00. Do not read what is below as today's result.",
		"To scan now, paste this into PowerShell:", `<code class="cmd">`+RunNowCommand+`</code>`,
		"If that does not work, download PatchSeer again and double-click it.")
	in.Scan.LaunchedBy = "hand" // no scheduled run on record: nothing to start
	page = render(t, in)
	mustContain(t, page, "This page is out of date", "To scan again, download PatchSeer and double-click it.")
	mustNot(t, page, RunNowCommand)
	in.Scan.LaunchedBy = "schedule"
	in.Practice = true // no command that acts on the real installation
	page = render(t, in)
	mustContain(t, page, "This page is out of date")
	mustNot(t, page, RunNowCommand, "download PatchSeer again")
	for name, in := range map[string]Input{"no scan": {StatusMissing: true, StoreOK: true}, "unreadable": {StatusUnreadable: true, StoreOK: true}} {
		in.Now = at
		if page := render(t, in); strings.Contains(page, `id="old"`) || strings.Contains(page, "<script") {
			t.Errorf("%s: an old-page banner, with no scan to be older than", name)
		}
	}
}

func TestSettingsMistakeKeepsFindings(t *testing.T) {
	in := withAcme()
	in.SettingsProblem = "digest_folder: not an absolute path"
	in.Runs = []Run{{Outcome: "ok", LaunchedBy: "schedule"}}
	in.NextScan = at.Add(time.Hour)
	page := render(t, in)
	mustContain(t, page, "<h1>Scans have stopped</h1>", "banner-attention", "Acme Desktop",
		"There is a mistake in settings.json: digest_folder: not an absolute path. PatchSeer cannot scan until it is corrected.")
	// The other banner would hide this one after two days, and no next scan comes.
	mustNot(t, page, `id="old"`, "after the next scan, at", RunNowCommand)

	in.Store["CVE-8|u"] = &findings.Record{Finding: findings.Finding{Advisory: "CVE-8", Item: "u", Tier: findings.Urgent, Reason: findings.ReasonExploitedAffected,
		Product: "Urgent One", Installed: "1", What: "Bad"}, FirstSeen: at, LastSeen: at, Urgent: &findings.UrgentItem{ID: "cccc3333", OpenedAt: at}}
	mustContain(t, render(t, in), "<h1>Scans have stopped</h1>", "Urgent One")

	for text, want := range map[string]string{
		"is not valid JSON": "settings.json: it is not valid JSON.", "has an unknown field (known: x)": "settings.json: it has an unknown field (known: x).",
		"holds more than one JSON value": "settings.json: it holds more than one JSON value.", "cannot be read: Access is denied.": "settings.json: it cannot be read: Access is denied.",
		"settings.json uses the old schema: run patchseer migrate":    "settings.json: it uses the old schema: run patchseer migrate.",
		"settings.json invalid: always_fetch names an unknown source": "settings.json: always_fetch names an unknown source.",
		"<b>x</b>": "settings.json: &lt;b&gt;x&lt;/b&gt;.",
	} {
		in.SettingsProblem = text
		if page := render(t, in); !strings.Contains(page, "There is a mistake in "+want+" PatchSeer cannot scan") {
			t.Errorf("%q does not read %q", text, want)
		}
	}
}

// A page of the user's own under the same name is never written over, by a run or by the report command.
func TestForeignReportIsNotOverwritten(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ReportName)
	os.WriteFile(path, []byte("<h1>Quarterly</h1>"), 0o600)
	if _, err := Write(dir, base()); !errors.Is(err, delivery.ErrNotOurs) {
		t.Errorf("written: %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "<h1>Quarterly</h1>" {
		t.Errorf("the user's page now holds %.60q", b)
	}
	os.Remove(path)
	for range 2 { // its own page is written over: today's page is one that Ours knows
		if _, err := Write(dir, base()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOldPageSaysToReload(t *testing.T) {
	in := base()
	in.Scan.LaunchedBy = "schedule"
	html := render(t, in)
	inOrder(t, html, "This page is out of date", RunNowCommand, "When the scan has finished (a few minutes), reload this page (F5).")
}

// A code alone tells nobody what to do about it.
func TestForeignUrgentIsExplained(t *testing.T) {
	const say = "holds a file named URGENT.md that PatchSeer did not write"
	in := base()
	in.Scan.Outcome, in.Scan.FailedBecause = "failed", []string{"urgent_not_written"}
	mustContain(t, render(t, in), say, "Move or rename it, or choose another digest_folder in settings.json.")
	mustNot(t, render(t, base()), say)
}
