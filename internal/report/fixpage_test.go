package report

import (
	"html"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/delivery"
	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/state"
	"github.com/patchseer/patchseer/internal/translate"
)

// csp is the policy as the page has it; TestOnlyTheOneScript checks what it says.
var csp = `<meta http-equiv="Content-Security-Policy" content="` + pagePolicy + `">`

// eventAttr is any on...= attribute inside a tag.
var eventAttr = regexp.MustCompile(`(?i)<[^>]*\son[a-z]+\s*=`)

// ackBox is an acknowledge command that runs as pasted: the program is not on the user's PATH.
func ackBox(id string) string {
	return `<code class="cmd">` + html.EscapeString(paths.ExeCommand+" ack "+id) + `</code>`
}

// No page or URGENT.md command is the bare name, which PowerShell does not find (2026-12-09).
func TestAckCommandRunsAsPasted(t *testing.T) {
	in := withAcme()
	in.Store["CVE-8|u"] = &findings.Record{Finding: findings.Finding{Advisory: "CVE-8", Item: "u", Tier: findings.Urgent,
		Reason: findings.ReasonExploitedAffected, Product: "Urgent One", Installed: "1", What: "Bad", Fixed: "2"},
		FirstSeen: at, LastSeen: at, Urgent: &findings.UrgentItem{ID: "cccc3333", OpenedAt: at}}
	page := render(t, in)
	mustContain(t, page, ackBox("cccc3333"))
	mustNot(t, page, "patchseer ack")
	open, acked := in.Store.Open(at)
	md := string(delivery.UrgentMarkdown(at, open, acked, at, true, time.UTC))
	mustContain(t, md, "`"+paths.ExeCommand+" ack <ID>`")
	mustNot(t, md, "patchseer ack")
}

const hint = "Click a command once to select all of it, press Ctrl+C, then paste it into PowerShell. PatchSeer never runs it."

func withAcme() Input {
	in := base()
	in.Store = findings.Store{"CVE-9|acme": {Finding: findings.Finding{Advisory: "CVE-9", Item: "program:acme desktop|acme, inc.",
		Tier: findings.AffectsYou, Reason: findings.ReasonAffected, Product: "Acme Desktop", Installed: "1", What: "Affected", Fixed: "2"},
		FirstSeen: at, LastSeen: at}}
	in.Inventory = []inventory.Item{wg("Acme.AcmeDesktop")}
	in.InventoryOK = true
	in.WingetIDs = map[string]string{"program:acme desktop|acme, inc.": "Acme.AcmeDesktop"}
	return in
}

func TestCardShowsTheCommandBox(t *testing.T) {
	html := render(t, withAcme())
	mustContain(t, html, `<code class="cmd">winget upgrade --id Acme.AcmeDesktop --exact --source winget</code>`, hint)
}

func TestPageStillLoadsNoScript(t *testing.T) {
	html := render(t, withAcme())
	mustContain(t, html, csp)
	mustNot(t, html, "<script", "onclick", "<button", "<form", "javascript:")
	if m := eventAttr.FindString(html); m != "" {
		t.Errorf("an event attribute: %q", m)
	}
}

func TestUnreadableInventoryShowsNoCommands(t *testing.T) {
	in := withAcme()
	in.InventoryOK = false // a stale list left in place must not be used
	in.Store["CVE-8|u"] = &findings.Record{Finding: findings.Finding{Advisory: "CVE-8", Item: "u", Tier: findings.Urgent,
		Reason: findings.ReasonExploitedAffected, Product: "Urgent One", Installed: "1", What: "Bad", Fixed: "2"},
		FirstSeen: at, LastSeen: at, Urgent: &findings.UrgentItem{ID: "cccc3333", OpenedAt: at}}
	html := render(t, in)
	mustNot(t, html, `class="cmd">winget`, hint)
	mustContain(t, html, ackBox("cccc3333"))
	note := "Update commands are not shown: the list of installed software could not be read."
	if n := strings.Count(html, note); n != 1 {
		t.Errorf("the note appears %d times, want 1", n)
	}
}

func TestFolderTextIsEscaped(t *testing.T) {
	in := base()
	in.Store = findings.Store{"CVE-3|z": {Finding: findings.Finding{Advisory: "CVE-3", Item: "pkg:npm:zod", Tier: findings.AffectsYou,
		Reason: findings.ReasonAffected, Product: "zod", Installed: "1.0.0", What: "Affected", Fixed: "2.0.0"}, FirstSeen: at, LastSeen: at}}
	in.Inventory = []inventory.Item{pkg("npm", "zod", "1.0.0", `C:\x<b>y\package-lock.json`, "")}
	in.InventoryOK = true
	html := render(t, in)
	mustContain(t, html, `C:\x&lt;b&gt;y`, "No safe command for this folder. Update it there by hand.")
	mustNot(t, html, `C:\x<b>y`, "npm audit fix")
}

func TestLoadReadsInventory(t *testing.T) {
	dir := t.TempDir()
	state.WriteJSON(filepath.Join(dir, "inventory.json"), []inventory.Item{wg("A.B"), wg("C.D")})
	if in := Load(dir); !in.InventoryOK || len(in.Inventory) != 2 {
		t.Fatalf("ok %v, %d items", in.InventoryOK, len(in.Inventory))
	}
	os.WriteFile(filepath.Join(dir, "inventory.json"), []byte("{not json"), 0o600)
	if in := Load(dir); in.InventoryOK || in.Inventory != nil {
		t.Errorf("corrupt file: ok %v, %d items", in.InventoryOK, len(in.Inventory))
	}
	os.Remove(filepath.Join(dir, "inventory.json"))
	if in := Load(dir); in.InventoryOK {
		t.Error("missing file read as ok")
	}
}

func TestWingetIDsFromTheUsersConfig(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "translations.json"), []byte(`[
{"key":"acme desktop|acme, inc.","status":"watched","keywords":["acme"],"confirmed":"x","winget_id":"Acme.AcmeDesktop"},
{"key":"other|o","status":"watched","keywords":["o"],"confirmed":"x"}]`), 0o600)
	got := WingetIDs(dir)
	shared, _ := translate.Shared()
	if len(got) > len(shared)+1 || got["program:other|o"] != "" || got["program:acme desktop|acme, inc."] != "Acme.AcmeDesktop" {
		t.Errorf("got %v", got)
	}
	if got := WingetIDs(t.TempDir()); len(got) == 0 || len(got) > len(shared) { // the shared list alone
		t.Errorf("no config: got %v", got)
	}
}

// Review 2026-12-09, finding 3: a scan whose inventory reader failed, fell below its floor or halved may
// list only some copies, and a scan with no status cannot say. Then no command is shown, and the page
// says why once.
func TestIncompleteInventoryShowsNoCommands(t *testing.T) {
	note := "Update commands are not shown: the last scan did not read all of the installed software."
	for _, status := range []string{"failed", "below_floor", "dropped_by_half"} {
		in := withAcme()
		in.Scan.Readers = []Reader{{Name: "winget", Status: "ok"}, {Name: "python_envs", Status: status}}
		html := render(t, in)
		mustNot(t, html, `class="cmd">winget`)
		if n := strings.Count(html, note); n != 1 {
			t.Errorf("%s: the note appears %d times, want 1", status, n)
		}
	}
	in := withAcme()
	in.Scan = nil
	mustNot(t, render(t, in), `class="cmd">winget`)
	in = withAcme()
	in.Scan.Readers = []Reader{{Name: "winget", Status: "ok"}, {Name: "chrome_beta", Status: "not_present"}}
	mustContain(t, render(t, in), `class="cmd">winget`)
}

// withNpmTrio is three npm findings whose copies sit in one folder, and one winget program between
// them by EPSS: five advisories' worth of cards before grouping, two after.
func withNpmTrio(tier findings.Tier, reason string) Input {
	in := withAcme()
	rows := []struct {
		name, adv string
		epss      float64
	}{{"vite", "GHSA-vite-0001", 0.9}, {"cross-spawn", "GHSA-xspn-0002", 0.3}, {"nanoid", "GHSA-nano-0003", 0.2}}
	for _, r := range rows {
		e := r.epss
		in.Store[r.adv+"|pkg:npm:"+r.name] = &findings.Record{Finding: findings.Finding{Advisory: r.adv, Item: "pkg:npm:" + r.name,
			Tier: tier, Reason: reason, Product: r.name, Installed: "1.0.0", What: "Affected", Fixed: "2.0.0"},
			FirstSeen: at, LastSeen: at, EPSS: &e}
		in.Inventory = append(in.Inventory, pkg("npm", r.name, "1.0.0", `C:\work\app\package-lock.json`, ""))
	}
	acme := 0.5
	in.Store["CVE-9|acme"].EPSS = &acme
	return in
}

// groupArticle matches a group card element (the CSS also names the class, so the bare word proves nothing).
var groupArticle = regexp.MustCompile(`<article class="[^"]*card-group`)

func fixSoonSection(t *testing.T, html string) string {
	t.Helper()
	i := strings.Index(html, `<section id="fix-soon">`)
	if i < 0 {
		t.Fatal("no fix-soon section")
	}
	j := strings.Index(html[i:], "</section>")
	return html[i : i+j]
}

func TestFixSoonGroupsSharedCommand(t *testing.T) {
	html := render(t, withNpmTrio(findings.AffectsYou, findings.ReasonAffected))
	sec := fixSoonSection(t, html)
	if n := strings.Count(sec, `; npm audit fix</code>`); n != 1 {
		t.Errorf("npm audit fix boxes: %d, want 1", n)
	}
	if n := strings.Count(sec, `<code class="cmd">winget upgrade --id Acme.AcmeDesktop`); n != 1 {
		t.Errorf("Acme boxes: %d, want 1", n)
	}
	mustContain(t, sec, "Show the 3 advisories", "4 findings, grouped by fix into 2 cards.")
	for _, id := range []string{"CVE-9", "GHSA-vite-0001", "GHSA-xspn-0002", "GHSA-nano-0003"} {
		if n := strings.Count(sec, `<p class="advid">`+id+`</p>`); n != 1 {
			t.Errorf("%s appears %d times in Fix soon, want 1", id, n)
		}
	}
}

func TestTitleCountsFindingsNotCards(t *testing.T) {
	html := render(t, withNpmTrio(findings.AffectsYou, findings.ReasonAffected))
	mustContain(t, html, "4 things need attention")
}

func TestWatchingGroupsToo(t *testing.T) {
	in := withNpmTrio(findings.Possibly, findings.ReasonNotComparable)
	delete(in.Store, "CVE-9|acme") // only the three Possibly findings
	html := render(t, in)
	mustContain(t, html, "Watching (3)", "Show the 3 advisories", "3 findings, grouped by fix into 1 card.")
	i := strings.Index(html, `<section id="watching">`)
	sec := html[i : i+strings.Index(html[i:], "</section>")]
	if n := strings.Count(sec, `; npm audit fix</code>`); n != 1 {
		t.Errorf("npm audit fix boxes in Watching: %d, want 1", n)
	}
	if n := strings.Count(sec, `<article class="card card-watch`); n != 4 { // the group plus three members
		t.Errorf("articles in Watching: %d, want 4", n)
	}
}

func TestFixNowIsNotGrouped(t *testing.T) {
	in := base()
	in.Store = findings.Store{}
	for i, id := range []string{"aaaa1111", "bbbb2222"} {
		adv := []string{"CVE-1", "CVE-2"}[i]
		in.Store[adv+"|u"+id] = &findings.Record{Finding: findings.Finding{Advisory: adv, Item: "u" + id, Tier: findings.Urgent,
			Reason: findings.ReasonExploitedAffected, Product: "Same Tool", Installed: "1", What: "Bad", Fixed: "2"},
			FirstSeen: at, LastSeen: at, Urgent: &findings.UrgentItem{ID: id, OpenedAt: at}}
	}
	html := render(t, in)
	mustContain(t, html, ackBox("aaaa1111"), ackBox("bbbb2222"))
	mustNot(t, html, "grouped by fix")
	if groupArticle.MatchString(html) {
		t.Error("an open-urgent finding was grouped")
	}
}

func TestGroupStillLoadsNoScript(t *testing.T) {
	html := render(t, withNpmTrio(findings.AffectsYou, findings.ReasonAffected))
	mustContain(t, html, csp)
	if !groupArticle.MatchString(html) {
		t.Error("no group card was rendered")
	}
	mustNot(t, html, "<script", "onclick", "<button", "<form", "javascript:")
	if m := eventAttr.FindString(html); m != "" {
		t.Errorf("an event attribute: %q", m)
	}
}

// withTwoWingetFindings is two findings on one winget program: fixes 2 and 3, one shared command.
func withTwoWingetFindings(tier findings.Tier, reason string) Input {
	in := withAcme()
	delete(in.Store, "CVE-9|acme")
	for adv, fixed := range map[string]string{"CVE-21": "2", "CVE-22": "3"} {
		in.Store[adv+"|acme"] = &findings.Record{Finding: findings.Finding{Advisory: adv, Item: "program:acme desktop|acme, inc.",
			Tier: tier, Reason: reason, Product: "Acme Desktop", Installed: "1", What: "Affected", Fixed: fixed},
			FirstSeen: at, LastSeen: at}
	}
	return in
}

// outsideDetails is a group card's text before its closed member list.
func outsideDetails(t *testing.T, html string) string {
	t.Helper()
	i := groupArticle.FindStringIndex(html)
	if i == nil {
		t.Fatal("no group card")
	}
	rest := html[i[0]:]
	j := strings.Index(rest, "<details")
	if j < 0 {
		t.Fatal("group card has no details")
	}
	return rest[:j]
}

func TestGroupCardWithCommandNamesTheTargetVersions(t *testing.T) {
	html := render(t, withTwoWingetFindings(findings.AffectsYou, findings.ReasonAffected))
	head := outsideDetails(t, html)
	mustContain(t, head, `winget upgrade --id Acme.AcmeDesktop`, "Update to 2 or later.", "Update to 3 or later.")
}

func TestEachFixLineIsItsOwnElement(t *testing.T) {
	in := withTwoWingetFindings(findings.Possibly, findings.ReasonNotComparable)
	in.InventoryOK = false // no command: the same page as a no-steps group
	head := outsideDetails(t, render(t, in))
	if n := strings.Count(head, "<li>"); n != 2 {
		t.Errorf("fix lines as <li>: %d, want 2 (%s)", n, head)
	}
	mustNot(t, head, "or later. Update to")
}

func TestStaleGroupKeepsEachMembersStaleLine(t *testing.T) {
	in := withNpmTrio(findings.AffectsYou, findings.ReasonAffected)
	// The trio was last seen by the match before this one; the failed scan matched Acme only.
	for k, r := range in.Store {
		if k != "CVE-9|acme" {
			r.LastSeen = at.Add(-6 * time.Hour)
		}
	}
	in.Scan.Outcome = "failed"
	html := render(t, in)
	i := groupArticle.FindStringIndex(html)
	if i == nil {
		t.Fatal("no group card")
	}
	article := html[i[0]:]
	if open := article[:strings.Index(article, ">")]; !strings.Contains(open, "is-stale") {
		t.Errorf("the group card is not marked stale: %s", open)
	}
	article = article[:strings.Index(article, "</section>")]
	if n := strings.Count(article, "This scan did not confirm it again."); n != 3 {
		t.Errorf("members with the stale line: %d, want 3", n)
	}
}

func TestCommandNotesOnThePage(t *testing.T) {
	page := render(t, withAcme())
	if n := strings.Count(page, html.EscapeString(wingetNote)); n != 1 {
		t.Errorf("the winget note appears %d times, want 1", n)
	}
	mustNot(t, page, html.EscapeString(npmNote))
}

// 2026-12-10, the case that broke a project's tests: a pip card shows the warning, and its command ends
// with the check that would have said so.
func TestPipCardWarnsAndChecks(t *testing.T) {
	in := withAcme()
	in.Store["CVE-2025-71176|pkg:PyPI:pytest"] = &findings.Record{Finding: findings.Finding{Advisory: "CVE-2025-71176", Item: "pkg:PyPI:pytest",
		Tier: findings.AffectsYou, Reason: findings.ReasonAffected, Product: "pytest", Installed: "8.4.2", What: "Affected", Fixed: "9.0.3"},
		FirstSeen: at, LastSeen: at}
	in.Inventory = append(in.Inventory, pkg("PyPI", "pytest", "8.4.2", `C:\work\app\.venv\Lib\site-packages`, "venv"))
	sec := fixSoonSection(t, render(t, in))
	if n := strings.Count(sec, html.EscapeString(pipNote)); n != 1 {
		t.Errorf("the pip note appears %d times, want 1", n)
	}
	box := regexp.MustCompile(`<code class="cmd">([^<]*pip install[^<]*)</code>`).FindStringSubmatch(sec)
	if box == nil {
		t.Fatal("no pip command box")
	}
	if got := html.UnescapeString(box[1]); !strings.HasSuffix(got, `; & 'C:\work\app\.venv\Scripts\python.exe' -m pip check`) {
		t.Errorf("the pip command does not end with its check: %s", got)
	}
}

func TestCommandNoteShowsOncePerGroup(t *testing.T) {
	sec := fixSoonSection(t, render(t, withNpmTrio(findings.AffectsYou, findings.ReasonAffected)))
	if n := strings.Count(sec, html.EscapeString(npmNote)); n != 1 {
		t.Errorf("the npm note appears %d times, want 1 (a group of three)", n)
	}
}

const (
	nextScanLong  = "Updated something? It comes off the lists below after the next scan, at 01:00 (or when this computer wakes, if it was asleep then). To check now, paste this into PowerShell, wait a few minutes (a scan may show no window), then refresh this page:"
	nextScanShort = "Updated something? It comes off the lists below after the next scan."
	runNowBox     = `<code class="cmd">Start-ScheduledTask -TaskName PatchSeer</code>`
)

// withNextScan is withAcme (one thing to fix soon, scans on a schedule) with the next slot known.
func withNextScan() Input {
	in := withAcme()
	in.NextScan = time.Date(2026, 10, 22, 1, 0, 0, 0, time.UTC)
	return in
}

func TestNextScanNote(t *testing.T) {
	page := today(t, render(t, withNextScan()))
	mustContain(t, page, nextScanLong, csp)
	if n := strings.Count(page, runNowBox); n != 1 {
		t.Errorf("the run-now box appears %d times, want 1", n)
	}
	in := withNextScan()
	in.Loc = time.FixedZone("x", 3600)
	mustContain(t, today(t, render(t, in)), "at 02:00 (or when") // the page's own local time
}

// A PC with no scheduled task has nothing for Start-ScheduledTask to start.
func TestNextScanWithoutASchedule(t *testing.T) {
	in := withNextScan()
	in.Scan.LaunchedBy = "hand"
	in.Runs = []Run{{LaunchedBy: "hand"}}
	page := today(t, render(t, in))
	mustContain(t, page, nextScanShort)
	mustNot(t, page, "Start-ScheduledTask")

	in.Runs = append(in.Runs, Run{LaunchedBy: "schedule"}) // a hand run on a PC that also has the task
	mustContain(t, today(t, render(t, in)), nextScanLong, runNowBox)

	in = withNextScan()
	in.NextScan = time.Time{}
	page = today(t, render(t, in))
	mustContain(t, page, nextScanShort)
	mustNot(t, page, "Start-ScheduledTask")
}

func TestNextScanOnlyWhenSomethingNeedsFixing(t *testing.T) {
	clear := base()
	clear.NextScan = withNextScan().NextScan
	unread := withNextScan()
	unread.StoreOK = false
	watch := withNextScan()
	watch.Store["CVE-9|acme"].Tier = findings.Possibly
	for name, in := range map[string]Input{"all clear": clear, "findings unreadable": unread, "only watching": watch} {
		if page := today(t, render(t, in)); strings.Contains(page, "Updated something?") || strings.Contains(page, "Start-ScheduledTask") {
			t.Errorf("%s: the page offers a next scan", name)
		}
	}
	urgent := clear
	urgent.Store = findings.Store{"CVE-8|u": {Finding: findings.Finding{Advisory: "CVE-8", Item: "u", Tier: findings.Urgent,
		Reason: findings.ReasonExploitedAffected, Product: "Urgent One", Installed: "1", What: "Bad", Fixed: "2"},
		FirstSeen: at, LastSeen: at, Urgent: &findings.UrgentItem{ID: "cccc3333", OpenedAt: at}}}
	mustContain(t, today(t, render(t, urgent)), nextScanLong)
}

// A fix-soon finding that is gone is never listed as resolved (only an urgent item is), so the
// page must not answer "Updated something?" with "Nothing was resolved" (final review, 2026-12-09).
func TestAFixedFindingIsNotDenied(t *testing.T) {
	in := withNextScan()
	old := at.Add(-6 * time.Hour)
	in.Store["CVE-9|acme"].FirstSeen = old // found before, still here
	in.Store["CVE-7|gone"] = &findings.Record{Finding: findings.Finding{Advisory: "CVE-7", Item: "g", Tier: findings.AffectsYou,
		Reason: findings.ReasonAffected, Product: "Gone Tool", Installed: "1", What: "Bad", Fixed: "2"}, FirstSeen: old, LastSeen: old}
	page := render(t, in)
	mustContain(t, page, "It comes off the lists below", "Nothing new since the last completed scan. No urgent item was resolved.")
	mustNot(t, page, "Gone Tool", "Nothing was resolved", "shows as fixed")
}

// An empty Fixed means none was found for this version: the advisory may name fixes for others.
func TestNoFixNoteSpeaksForThisVersionOnly(t *testing.T) {
	in := withAcme()
	in.Store["CVE-9|acme"].Fixed = ""
	page := render(t, in)
	mustContain(t, page, "PatchSeer found no fixed version for yours in the advisory.")
	mustNot(t, page, "The advisory names no fixed version")
}
