package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
)

const (
	acmeBox  = `<code class="cmd">winget upgrade --id Acme.AcmeDesktop --exact --source winget</code>`
	acmePage = "https://acme.example/download"
	daysLong = 24 * time.Hour
)

// stuckAcme is withAcme whose finding has waited for d, with a download page in the user's config.
func stuckAcme(d time.Duration) Input {
	in := withAcme()
	in.Store["CVE-9|acme"].WaitingSince = at.Add(-d)
	in.UpdateURLs = map[string]string{"acme.acmedesktop": acmePage}
	return in
}

// inOrder fails unless every want is on the page, each after the one before it.
func inOrder(t *testing.T, html string, wants ...string) {
	t.Helper()
	rest := html
	for _, w := range wants {
		i := strings.Index(rest, w)
		if i < 0 {
			t.Fatalf("missing, or out of order: %q", w)
		}
		rest = rest[i+len(w):]
	}
}

func TestStuckWingetLeadsWithTheLink(t *testing.T) {
	html := render(t, stuckAcme(3*daysLong))
	inOrder(t, html, "Waiting since 2026-10-18.", "If the command below finds no upgrade, download the update from ",
		`<a href="`+acmePage+`" rel="noopener noreferrer" referrerpolicy="no-referrer">acme.example</a>`, " instead.", acmeBox)
	mustNot(t, html, "If winget finds no upgrade")
}

func TestStuckWingetWithoutALink(t *testing.T) {
	in := stuckAcme(3 * daysLong)
	in.UpdateURLs = nil
	html := render(t, in)
	inOrder(t, html, "Waiting since 2026-10-18.",
		"If the command below finds no upgrade, update from inside the program or from its maker&#39;s website.", acmeBox)
	mustNot(t, html, "acme.example", "If winget finds no upgrade")
}

func TestStuckPython(t *testing.T) {
	in := withAcme()
	r := in.Store["CVE-9|acme"]
	r.Item, r.Installed, r.Fixed, r.WaitingSince = pyKey, "3.14.11", "3.14.12", at.Add(-5*daysLong)
	in.Inventory = []inventory.Item{pyItem("3.14.11", "3.14-64")}
	const waiting = "If the command below says Python is already up to date, the fixed version may not be released yet."
	inOrder(t, render(t, in), "Waiting since 2026-10-16.", waiting+" Nothing more to do for now.", "pymanager install --update 3.14-64")

	// Known exploited: waiting is not enough.
	r.Tier, r.Reason, r.Urgent = findings.Urgent, findings.ReasonExploitedAffected, &findings.UrgentItem{ID: "cccc3333", OpenedAt: at}
	html := render(t, in)
	mustContain(t, html, waiting+" Until it is, see the advisory for a workaround.")
	mustNot(t, html, "Nothing more to do")
}

func TestNotStuck(t *testing.T) {
	urls := map[string]string{"a.b": acmePage}
	winget := []fixStep{{Command: wingetUpgrade("A.B")}}
	long := func(fixed string) *findings.Record {
		r := rec("x", fixed)
		r.WaitingSince = at.Add(-30 * daysLong)
		return r
	}
	if stuckFor(long("2"), winget, urls, at, time.UTC) == nil {
		t.Fatal("30 days with a fix and a winget command is stuck: the cases below would prove nothing")
	}
	young, undated := long("2"), long("2")
	young.WaitingSince, undated.WaitingSince = at.Add(-stuckAfter+time.Second), time.Time{}
	for _, c := range []struct {
		name  string
		r     *findings.Record
		steps []fixStep
	}{
		{"a second under 3 days", young, winget},
		{"no date recorded", undated, winget},
		{"no fix is known", long(""), winget},
		{"npm", long("2"), []fixStep{{Command: npmAuditFix(`C:\a`)}}},
		{"pip", long("2"), []fixStep{{Command: pipUpgrade(`C:\a\python.exe`, "pillow")}}},
		{"uv", long("2"), []fixStep{{Command: uvUpgrade(`C:\a`, "pillow")}}},
		{"Windows Update", long("2"), []fixStep{{Command: windowsUpdateCommand}}},
		{"no steps", long("2"), nil},
		{"a folder without a command", long("2"), []fixStep{{Where: `C:\a`}}},
	} {
		if l := stuckFor(c.r, c.steps, urls, at, time.UTC); l != nil {
			t.Errorf("%s: got %+v", c.name, *l)
		}
	}
}

// A finding this scan did not confirm may already be fixed.
func TestStaleCardIsNotCalledStuck(t *testing.T) {
	in := stuckAcme(9 * daysLong)
	fx := fixInputsOf(in)
	if c := makeCard(in.Store["CVE-9|acme"], "soon", false, fx); c.Lead == nil {
		t.Fatal("the same card, confirmed, has no line: the check below would prove nothing")
	}
	if c := makeCard(in.Store["CVE-9|acme"], "soon", true, fx); c.Lead != nil {
		t.Errorf("got %+v", *c.Lead)
	}
}

func TestStuckGroupShowsTheOldestDateOnce(t *testing.T) {
	in := stuckAcme(4 * daysLong)
	older := *in.Store["CVE-9|acme"]
	older.Advisory, older.WaitingSince = "CVE-8", at.Add(-9*daysLong)
	in.Store["CVE-8|acme"] = &older
	fresh := older
	fresh.Advisory, fresh.WaitingSince = "CVE-7", at
	in.Store["CVE-7|acme"] = &fresh
	html := render(t, in)
	mustContain(t, html, "3 advisories share this fix.", "Waiting since 2026-10-12.")
	if n := strings.Count(html, "Waiting since"); n != 1 {
		t.Errorf("the line appears %d times, want 1", n)
	}
	mustNot(t, html, "If winget finds no upgrade")
}

func TestUpdateURLsKeepsOnlyHTTPS(t *testing.T) {
	dir := t.TempDir()
	entry := func(key, id, link string) string {
		return `{"key":"` + key + `","status":"watched","keywords":["k"],"confirmed":"x","winget_id":"` + id + `","update_url":"` + link + `"}`
	}
	os.WriteFile(filepath.Join(dir, "translations.json"), []byte("["+strings.Join([]string{
		entry("good", "Acme.AcmeDesktop", acmePage),
		entry("plain", "A.Http", "http://acme.example/"),
		entry("script", "A.Script", "javascript:alert(1)"),
		entry("user", "A.User", "https://user@acme.example/"),
		entry("noid", "", acmePage),
		entry("nolink", "A.None", ""),
	}, ",")+"]"), 0o600)
	alone := UpdateURLs(t.TempDir()) // no list of the user's own: the shared one's
	if got := UpdateURLs(dir); len(got) != len(alone)+1 || got["acme.acmedesktop"] != acmePage {
		t.Errorf("got %v, the shared list alone gives %v", got, alone)
	}
	for id, link := range alone {
		if !strings.HasPrefix(link, "https://") {
			t.Errorf("%s: %q", id, link)
		}
	}
}

const (
	byHand = "No safe command for this folder. Update it there by hand."
	toWork = "see the advisory for a workaround."
)

// pillowPage is a package at its newest release, whose advisory names no fixed version.
func pillowPage(tier findings.Tier, reason string) Input {
	in := withAcme()
	r := in.Store["CVE-9|acme"]
	r.Item, r.Product, r.Installed, r.Fixed, r.Tier, r.Reason = "pkg:PyPI:pillow", "pillow", "13.0.0", "", tier, reason
	if tier == findings.Urgent {
		r.Urgent = &findings.UrgentItem{ID: "cccc3333", OpenedAt: at}
	}
	in.Inventory = []inventory.Item{pkg("PyPI", "pillow", "13.0.0", `C:\py\Lib\site-packages`, "global")}
	return in
}

// Seen 2026-12-23: the card said "Update it there by hand", so its reader opened the folder. No fixed
// Pillow existed.
func TestNoFixPackageSaysNothingToDo(t *testing.T) {
	html := render(t, pillowPage(findings.AffectsYou, findings.ReasonAffected))
	inOrder(t, html, "No fix is listed for your version yet.", "Nothing to do for now; a newer release may bring a fix.",
		"It is in this folder, for reference:", `C:\py<`)
	mustNot(t, html, byHand, hint)

	in := pillowPage(findings.AffectsYou, findings.ReasonAffected)
	in.Inventory = append(in.Inventory, pkg("PyPI", "pillow", "13.0.0", `C:\py2\Lib\site-packages`, "global"))
	mustContain(t, render(t, in), "It is in these folders, for reference:")
}

// A Gitleaks card, the same evening: the command found nothing, and the reason sat below it.
func TestNoFixProgramSaysSoBeforeTheCommand(t *testing.T) {
	in := stuckAcme(30 * daysLong)
	in.Store["CVE-9|acme"].Fixed = ""
	html := render(t, in)
	inOrder(t, html, "There may be no fix yet.",
		"PatchSeer found no fixed version for yours in the advisory. If the command below finds nothing newer, there is probably nothing to install yet.", acmeBox, hint)
	mustNot(t, html, "Waiting since", "If winget finds no upgrade", toWork)
}

func TestNoFixUrgentNeverSaysNothingToDo(t *testing.T) {
	html := render(t, pillowPage(findings.Urgent, findings.ReasonExploitedAffected))
	mustContain(t, html, "No fix is listed for your version yet.", "A newer release may bring a fix. Until then, "+toWork)
	mustNot(t, html, "Nothing to do for now")

	in := withAcme()
	r := in.Store["CVE-9|acme"]
	r.Fixed, r.Tier, r.Reason, r.Urgent = "", findings.Urgent, findings.ReasonExploitedAffected, &findings.UrgentItem{ID: "cccc3333", OpenedAt: at}
	mustContain(t, render(t, in), "There may be no fix yet.", "there is probably nothing to install yet. Until there is, "+toWork)
}

// A fix exists, only the folder's name is unsafe to put in a command: "by hand" is right there.
func TestFixWithoutSafeCommandStillSaysByHand(t *testing.T) {
	in := pillowPage(findings.AffectsYou, findings.ReasonAffected)
	in.Store["CVE-9|acme"].Fixed = "13.0.1"
	in.Inventory = []inventory.Item{pkg("PyPI", "pillow", "13.0.0", `C:\p&y\Lib\site-packages`, "global")}
	html := render(t, in)
	mustContain(t, html, byHand)
	mustNot(t, html, "No fix is listed for your version yet.", "for reference:", hint)
}

func TestMixedGroupKeepsEachNoFixLine(t *testing.T) {
	in := withAcme()
	none := *in.Store["CVE-9|acme"]
	none.Advisory, none.Fixed = "CVE-8", ""
	in.Store["CVE-8|acme"] = &none
	html := render(t, in)
	inOrder(t, html, "2 advisories share this fix.", acmeBox, "Show the 2 advisories", "There may be no fix yet.")
	if n := strings.Count(html, "There may be no fix yet."); n != 1 {
		t.Errorf("the line appears %d times, want 1", n)
	}
	mustContain(t, html, "If winget finds no upgrade") // the group has a fix to install: its note stays
	mustNot(t, html, "the command below")              // the command is above this member, on the group

	in.Store["CVE-9|acme"].Fixed = "" // now no member has a fix: said once, on the group
	html = render(t, in)
	inOrder(t, html, "2 advisories share this fix.", "There may be no fix yet.", acmeBox, "Show the 2 advisories")
	if n := strings.Count(html, "There may be no fix yet."); n != 1 {
		t.Errorf("shared line appears %d times, want 1", n)
	}
}

func TestDetailNotReadIsNotNoFix(t *testing.T) {
	const why = "The advisory&#39;s details could not be read, so PatchSeer does not know yet whether there is a fix."
	in := pillowPage(findings.AffectsYou, findings.ReasonAffected)
	in.Store["CVE-9|acme"].DetailMissing = true
	html := render(t, in)
	mustContain(t, html, "The fix is not known yet.", why+" The next scan tries again.", `C:\py<`)
	mustNot(t, html, "No fix is listed for your version yet.", "Nothing to do", byHand, toWork)

	in = pillowPage(findings.Urgent, findings.ReasonExploitedAffected)
	in.Store["CVE-9|acme"].DetailMissing = true
	mustContain(t, render(t, in), why+" The next scan tries again. Until then, "+toWork)
}

// Two findings in one folder, one with no fix and one not read: neither may speak for the other.
func TestGroupKeepsDifferentNoFixLines(t *testing.T) {
	in := pillowPage(findings.AffectsYou, findings.ReasonAffected)
	unread := *in.Store["CVE-9|acme"]
	unread.Advisory, unread.DetailMissing = "CVE-8", true
	in.Store["CVE-8|acme"] = &unread
	html := render(t, in)
	inOrder(t, html, "2 advisories share this fix.", "Show the 2 advisories")
	head, members, _ := strings.Cut(html, "Show the 2 advisories")
	mustNot(t, head, "No fix is listed for your version yet.", "The fix is not known yet.", byHand)
	mustContain(t, members, "No fix is listed for your version yet.", "The fix is not known yet.")
}

// An urgent finding stays on the page when a scan does not confirm it, and may already be fixed.
func TestUnconfirmedUrgentIsNotCalledStuck(t *testing.T) {
	for _, acked := range []bool{false, true} {
		in := stuckAcme(9 * daysLong)
		r := in.Store["CVE-9|acme"]
		r.Tier, r.Reason, r.Urgent = findings.Urgent, findings.ReasonExploitedAffected, &findings.UrgentItem{ID: "cccc3333", OpenedAt: at}
		if acked {
			r.Urgent.AckedAt = at
		}
		mustContain(t, render(t, in), "Waiting since", acmeBox)
		r.LastSeen = at.Add(-6 * time.Hour)
		html := render(t, in)
		mustContain(t, html, acmeBox)
		mustNot(t, html, "Waiting since")
	}
}
