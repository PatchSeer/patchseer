package report

import (
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/findings"
)

// "Could not tell" says so on the card, keeps the update command (an update clears it), never claims
// the installed version is affected or has no fix, and is not a reason for the weekly pop-up.
func TestSingleVersionsCard(t *testing.T) {
	in := withAcme()
	r := in.Store["CVE-9|acme"]
	r.Tier, r.Reason, r.Fixed = findings.AffectsYou, findings.ReasonSingleVersions, ""
	r.Item, r.What = "program:acme desktop|acme, inc.", "CVE-9 names Acme Desktop, and is rated critical"
	r.Do = "Could not tell, check the advisory: it lists single versions of Acme Desktop only, and does not say whether 1 is affected"
	html := render(t, in)
	mustContain(t, html, "Check advisory", "rated critical", "Could not tell, check the advisory", "winget upgrade --id Acme.AcmeDesktop",
		"The advisory lists single versions only, one or more of them older than yours on the same release line, so PatchSeer could not tell whether yours is affected.")
	mustNot(t, html, "Affects you", "There may be no fix yet", "Recorded reason")
	if n := FixSoonPrograms(in); n != 0 {
		t.Errorf("the weekly pop-up counts it: %d", n)
	}
}

// The line under "Fix soon" speaks for every card there, and one may be "could not tell", or exploited.
func TestFixSoonLineIsTrueOfEveryCard(t *testing.T) {
	in := withAcme()
	r := in.Store["CVE-9|acme"]
	r.Reason, r.Fixed, r.What = findings.ReasonSingleVersions, "", "Actively exploited: CVE-9"
	html := render(t, in)
	mustContain(t, html, "Actively exploited: CVE-9",
		`<p class="lead">Your version is affected, or the flaw is serious and PatchSeer could not tell. Each card says which.</p>`)
	mustNot(t, html, "The installed version is affected", "not on the known-exploited list")
}

// The line in an empty "Fix now" stays true when an exploited flaw is elsewhere: under "Fix soon" as
// "could not tell", or acknowledged, which a confirmed one can be too.
func TestEmptyFixNowLineIsTrue(t *testing.T) {
	const line = `<p class="empty">Nothing known-exploited is confirmed to affect you, apart from anything you acknowledged.</p>`
	in := withAcme()
	r := in.Store["CVE-9|acme"]
	r.Reason, r.Fixed, r.What = findings.ReasonSingleVersions, "", "Actively exploited: CVE-9"
	html := render(t, in)
	mustContain(t, html, "Actively exploited: CVE-9", line)
	mustNot(t, html, "needs a fix")

	r.Tier, r.Reason, r.Fixed = findings.Urgent, findings.ReasonExploitedAffected, "2"
	r.Urgent = &findings.UrgentItem{ID: "1a2b3c4d", OpenedAt: at, AckedAt: at}
	mustContain(t, render(t, in), "Acknowledged, still installed (1)", line)

	r.Urgent.AckedAt = time.Time{}
	mustNot(t, render(t, in), line) // open: the card is there instead
}
