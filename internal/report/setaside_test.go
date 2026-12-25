package report

import (
	"fmt"
	"html"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/paths"
)

// soonRec is one finding to fix soon, confirmed by the scan at `at`.
func soonRec(adv, item string) *findings.Record {
	return &findings.Record{Finding: findings.Finding{Advisory: adv, Item: item, Tier: findings.AffectsYou, Reason: findings.ReasonAffected,
		Product: "Product " + item, Installed: "1", What: "Affected", Fixed: "2"}, FirstSeen: at, LastSeen: at}
}

func asideStore(recs ...*findings.Record) findings.Store {
	s := findings.Store{}
	for _, r := range recs {
		s[findings.Key(r.Advisory, r.Item)] = r
	}
	return s
}

func setAside(r *findings.Record, when time.Time, why string) *findings.Record {
	r.SetAside = &findings.SetAside{At: when, Why: why, Places: findings.Places{r.Installed: {r.Fixed}}}
	return r
}

func idOf(r *findings.Record) string { return findings.UrgentID(findings.Key(r.Advisory, r.Item)) }

// cmdBox is a command the page shows, as it is written in the HTML.
func cmdBox(cmd string) string {
	return `<code class="cmd">` + html.EscapeString(paths.ExeCommand+" "+cmd) + `</code>`
}

// asideSection is the "Set aside" list, and soonOnly the "Fix soon" section without it.
func asideSection(t *testing.T, page string) (aside, soonOnly string) {
	t.Helper()
	sec := fixSoonSection(t, page)
	i := strings.Index(sec, `<details id="set-aside">`)
	if i < 0 {
		return "", sec
	}
	return sec[i:], sec[:i]
}

func TestSetAsideLeavesFixSoon(t *testing.T) {
	in := base()
	gone := setAside(soonRec("CVE-1", "a"), at.Add(-24*time.Hour), "not the part I use")
	in.Store = asideStore(gone, soonRec("CVE-2", "b"))
	page := render(t, in)
	mustContain(t, page, "1 thing needs attention", "1 set aside.", "Updated something?")
	aside, soon := asideSection(t, page)
	inOrder(t, aside, "Set aside (1)", "Still checked on every scan. Each comes back by itself if a fix is named or changes, attackers start using it, another version or copy is affected, or 90 days pass.", "CVE-1")
	mustContain(t, aside, "Set aside (1)", "CVE-1", "Set aside 2026-10-20, back by 2027-01-18. Why: not the part I use", cmdBox("bring-back "+idOf(gone)))
	mustNot(t, soon, "CVE-1")
	mustContain(t, soon, "CVE-2", "Checked it? Set it aside", cmdBox("set-aside --seen "+findings.Shown([]*findings.Record{soonRec("CVE-2", "b")})+" "+idOf(soonRec("CVE-2", "b"))))
	mustNot(t, aside, "CVE-2", "Why: </p>", "Checked it?")
}

func TestSetAsideWithoutAReason(t *testing.T) {
	in := base()
	in.Store = asideStore(setAside(soonRec("CVE-1", "a"), at, ""))
	page := render(t, in)
	mustContain(t, page, "Set aside 2026-10-21, back by 2027-01-19.")
	mustNot(t, page, "Why:")
}

func TestAllClearStillCountsSetAside(t *testing.T) {
	in := base()
	in.Store = asideStore(setAside(soonRec("CVE-1", "a"), at, ""))
	page := render(t, in)
	mustContain(t, page, "All clear", "1 set aside.", "Set aside (1)", "CVE-1")
	mustNot(t, page, "Updated something?")
}

// Every title says how many are set aside: a page that hides something always says so.
func TestEveryTitleCountsSetAside(t *testing.T) {
	urgent := soonRec("CVE-9", "u")
	urgent.Tier, urgent.Reason = findings.Urgent, findings.ReasonExploitedAffected
	urgent.Urgent = &findings.UrgentItem{ID: "aaaa1111", OpenedAt: at}
	for name, change := range map[string]func(*Input){
		"Urgent":                        func(in *Input) { in.Store["u"] = urgent },
		"Last scan needs a look":        func(in *Input) { in.Scan.Outcome = "failed" },
		"No scan recorded":              func(in *Input) { in.StatusMissing, in.Scan = true, nil },
		"Scan status could not be read": func(in *Input) { in.StatusUnreadable, in.Scan = true, nil },
	} {
		in := base()
		in.Store = asideStore(setAside(soonRec("CVE-1", "a"), at, ""))
		change(&in)
		page := render(t, in)
		mustContain(t, page, "<h1>"+name+"</h1>", "1 set aside.")
	}
}

func TestGroupCommandListsEveryID(t *testing.T) {
	in := withNpmTrio(findings.AffectsYou, findings.ReasonAffected)
	_, soon := asideSection(t, render(t, in))
	var ids []string
	var recs []*findings.Record
	for _, key := range []string{"GHSA-vite-0001|pkg:npm:vite", "GHSA-xspn-0002|pkg:npm:cross-spawn", "GHSA-nano-0003|pkg:npm:nanoid"} {
		r := in.Store[key]
		ids, recs = append(ids, findings.UrgentID(key)), append(recs, r)
		mustContain(t, soon, cmdBox("set-aside --seen "+findings.Shown([]*findings.Record{r})+" "+findings.UrgentID(key)))
	}
	mustContain(t, soon, cmdBox("set-aside --seen "+findings.Shown(recs)+" "+strings.Join(ids, " ")))
	for _, m := range regexp.MustCompile(`set-aside --seen ([^<]*)</code>`).FindAllStringSubmatch(soon, -1) {
		for _, id := range strings.Fields(m[1]) {
			if !ackID.MatchString(id) {
				t.Errorf("not an ID: %q", id)
			}
		}
	}
	// Set aside together, one command brings them back together.
	for _, r := range in.Store {
		if strings.HasPrefix(r.Item, "pkg:npm:") {
			setAside(r, at, "together")
		}
	}
	aside, _ := asideSection(t, render(t, in))
	mustContain(t, aside, "Set aside (3)", cmdBox("bring-back "+strings.Join(ids, " ")))
}

func TestMoreThanFortyHasNoGroupCommand(t *testing.T) {
	many := func(n int) string {
		in := base()
		in.Store = findings.Store{}
		for i := range n {
			r := soonRec(fmt.Sprintf("CVE-%03d", i), "program:p")
			in.Store[findings.Key(r.Advisory, r.Item)] = r
		}
		_, soon := asideSection(t, render(t, in))
		return soon
	}
	if got := strings.Count(many(40), "Checked it?"); got != 41 {
		t.Errorf("40 findings: %d commands, want one for the card and one each", got)
	}
	if got := strings.Count(many(41), "Checked it?"); got != 41 {
		t.Errorf("41 findings: %d commands, want one each and none for the card", got)
	}
}

func TestReturnedCardSaysWhy(t *testing.T) {
	for code, words := range map[string]string{
		findings.EndedUrgent: "attackers are now using it or it was flagged as malicious",
		findings.EndedCopy:   "another version or copy is affected",
		findings.EndedFix:    "a fixed version is now named, or a different one",
		findings.EndedTime:   "90 days have passed",
		"x<script>":          "something about it changed",
	} {
		in := base()
		r := setAside(soonRec("CVE-1", "a"), at.Add(-24*time.Hour), "")
		r.SetAside.EndedAt, r.SetAside.Ended = at, code
		in.Store = asideStore(r)
		page := render(t, in)
		mustContain(t, page, "1 thing needs attention", "You set this aside on 2026-10-20. It is back because "+words+".")
		mustNot(t, page, " set aside.", "x<script>", "x&lt;script&gt;")
	}
	// One that became urgent says so in "Fix now".
	in := base()
	r := setAside(soonRec("CVE-1", "a"), at.Add(-24*time.Hour), "")
	r.SetAside.EndedAt, r.SetAside.Ended = at, findings.EndedUrgent
	r.Tier, r.Reason, r.Urgent = findings.Urgent, findings.ReasonExploitedAffected, &findings.UrgentItem{ID: "aaaa1111", OpenedAt: at}
	in.Store = asideStore(r)
	mustContain(t, render(t, in), "<h1>Urgent</h1>", "It is back because attackers are now using it")
}

// A group's own card says that some of it came back: its members are folded away.
func TestReturnedMemberShowsOnTheGroup(t *testing.T) {
	in := withNpmTrio(findings.AffectsYou, findings.ReasonAffected)
	r := setAside(in.Store["GHSA-nano-0003|pkg:npm:nanoid"], at.Add(-24*time.Hour), "")
	r.SetAside.EndedAt, r.SetAside.Ended = at, findings.EndedFix
	_, soon := asideSection(t, render(t, in))
	head := soon[:strings.Index(soon, `<details class="members">`)]
	mustContain(t, head, "1 of these came back after you set it aside. The list below says why.")
	mustContain(t, soon, "It is back because a fixed version is now named, or a different one.")
}

func TestReasonIsEscaped(t *testing.T) {
	in := base()
	in.Store = asideStore(setAside(soonRec("CVE-1", "a"), at, "<b>x</b>"+string(rune(0x202E))))
	page := render(t, in)
	mustContain(t, page, "Why: &lt;b&gt;x&lt;/b&gt;", "(hidden text removed)")
	mustNot(t, page, "<b>x")
}

func TestExpiredOrFutureSetAsideIsShown(t *testing.T) {
	in := base()
	in.Store = asideStore(setAside(soonRec("CVE-1", "a"), at.Add(-91*24*time.Hour), ""), setAside(soonRec("CVE-2", "b"), at.Add(24*time.Hour), ""))
	page := render(t, in)
	aside, soon := asideSection(t, page)
	if aside != "" {
		t.Errorf("hidden: %s", aside)
	}
	mustContain(t, soon, "CVE-1", "CVE-2", "It is back because 90 days have passed.")
	mustContain(t, page, "2 things need attention")
}

func TestFailedScanKeepsSetAside(t *testing.T) {
	in := base()
	old := at.Add(-6 * time.Hour)
	in.Scan.Outcome = "failed"
	r := setAside(soonRec("CVE-1", "a"), old, "")
	r.LastSeen = old // the match before this one
	in.Store = asideStore(r, soonRec("CVE-2", "b"))
	page := render(t, in)
	aside, soon := asideSection(t, page)
	mustContain(t, aside, "CVE-1", "Set aside (1)")
	mustNot(t, soon, "CVE-1")
}

// A practice page's commands would change the real state, so it shows none of them.
func TestPracticePageOffersNoCommands(t *testing.T) {
	in := base()
	urgent := soonRec("CVE-9", "u")
	urgent.Tier, urgent.Reason, urgent.Urgent = findings.Urgent, findings.ReasonExploitedAffected, &findings.UrgentItem{ID: "aaaa1111", OpenedAt: at}
	in.Store = asideStore(soonRec("CVE-1", "a"), setAside(soonRec("CVE-2", "b"), at, ""), urgent)
	in.Scan.LaunchedBy, in.NextScan = "schedule", at.Add(time.Hour)
	mustContain(t, render(t, in), "Start-ScheduledTask", html.EscapeString(paths.ExeCommand)) // not practice: they are there
	in.Practice = true
	page := render(t, in)
	mustNot(t, page, "Start-ScheduledTask", html.EscapeString(paths.ExeCommand), "Checked it?", "paste this into PowerShell")
	mustContain(t, page, "Set aside (1)", "Updated something?")
}

func TestSetAsidePageLoadsNoScript(t *testing.T) {
	in := withNpmTrio(findings.AffectsYou, findings.ReasonAffected)
	setAside(in.Store["GHSA-nano-0003|pkg:npm:nanoid"], at, "<script>alert(1)</script>")
	page := render(t, in)
	mustContain(t, page, csp)
	mustNot(t, page, "<script", "<button", "<form", "javascript:", "<details open")
	if m := eventAttr.FindString(page); m != "" {
		t.Errorf("an event attribute: %q", m)
	}
}

// Nothing is dropped: each finding to fix soon is on the page once, set aside or not.
func TestSetAsideDropsNothing(t *testing.T) {
	in := withNpmTrio(findings.AffectsYou, findings.ReasonAffected)
	setAside(in.Store["GHSA-nano-0003|pkg:npm:nanoid"], at, "")
	sec := fixSoonSection(t, render(t, in))
	for _, id := range []string{"CVE-9", "GHSA-vite-0001", "GHSA-xspn-0002", "GHSA-nano-0003"} {
		if n := strings.Count(sec, `<p class="advid">`+id+`</p>`); n != 1 {
			t.Errorf("%s appears %d times, want 1", id, n)
		}
	}
}
