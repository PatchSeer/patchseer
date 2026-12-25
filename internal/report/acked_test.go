package report

import (
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/findings"
)

// ackedRecord is an urgent finding of tier, seen by the last scan and acknowledged at the time given.
func ackedRecord(tier findings.Tier, reason, product string, ackedAt time.Time) *findings.Record {
	return &findings.Record{Finding: findings.Finding{Advisory: "CVE-" + product, Item: "i", Tier: tier, Reason: reason, Product: product, Installed: "1", What: "Bug"},
		FirstSeen: ackedAt, LastSeen: at, InDigest: true, Urgent: &findings.UrgentItem{ID: "abcd1234", OpenedAt: ackedAt, AckedAt: ackedAt}}
}

// The page is drawn from the store as it is: on day 90 it must agree with URGENT.md, scan or no scan.
func TestDayNinetyAgreesEverywhere(t *testing.T) { // Review Focus 5
	for _, c := range []struct {
		name string
		at   time.Time
		open bool
	}{{"a second before", at.Add(time.Second - findings.AckFor), false}, {"on it", at.Add(-findings.AckFor), true}} {
		in := base()
		in.Store = findings.Store{"k": ackedRecord(findings.Urgent, findings.ReasonExploitedUnknown, "Old Ack", c.at)}
		open, acked := in.Store.Open(at)
		if (len(open) == 1) != c.open || (len(acked) == 1) == c.open {
			t.Errorf("%s: URGENT.md's lists: open %d, acknowledged %d", c.name, len(open), len(acked))
		}
		html := render(t, in)
		if c.open {
			mustContain(t, html, "Old Ack", ackBox("abcd1234"), `<h1>Urgent</h1>`)
			mustNot(t, html, "Acknowledged, still installed", "All clear")
		} else {
			mustContain(t, html, "Old Ack", "Acknowledged, still installed (1)", "All clear")
			mustNot(t, html, ackBox("abcd1234"))
		}
	}
}

func TestBackCardSaysWhy(t *testing.T) {
	for code, words := range map[string]string{
		findings.EndedCopy: "another version or copy is affected", findings.EndedFix: "a fixed version is now named, or a different one",
		findings.EndedClock: "the clock of this computer is set to an earlier date",
		findings.EndedWorse: "it is now confirmed to affect you, or was flagged as malicious", findings.EndedTime: "90 days have passed",
		"<b>odd": "something about it changed",
	} {
		in := base()
		r := ackedRecord(findings.Urgent, findings.ReasonExploitedUnknown, "Back Again", at.Add(-time.Hour))
		r.Urgent = &findings.UrgentItem{ID: "abcd1234", OpenedAt: at, BackFrom: at.AddDate(0, 0, -5), BackWhy: code}
		// Set aside before it was urgent: what was said last speaks.
		r.SetAside = &findings.SetAside{At: at.AddDate(0, 0, -9), EndedAt: at.AddDate(0, 0, -8), Ended: findings.EndedUrgent}
		in.Store = findings.Store{"k": r}
		html := render(t, in)
		mustContain(t, html, "You acknowledged this on 2026-10-16. It is back because "+words+".", ackBox("abcd1234"))
		mustNot(t, html, "You set this aside", "<b>odd")
	}
}

func TestAckedCardSaysUntilWhen(t *testing.T) {
	in := base()
	in.Store = findings.Store{"k": ackedRecord(findings.Urgent, findings.ReasonExploitedUnknown, "Quiet", at.AddDate(0, 0, -31))}
	mustContain(t, render(t, in), "Acknowledged 2026-09-20, back by 2026-12-19.",
		"Still checked on every scan. Each comes back by itself if another copy is affected, it is confirmed to affect you, a fix is named or changes, or 90 days pass.",
		"A newer version alone does not bring it back while PatchSeer cannot compare it.")
}

func TestLowerTierIsNotHiddenByAnAck(t *testing.T) {
	in := base()
	in.Store = findings.Store{"k": ackedRecord(findings.AffectsYou, findings.ReasonAffected, "Calmer", at.Add(-time.Hour))}
	html := render(t, in)
	mustContain(t, html, "Calmer", "1 thing needs attention", "set-aside --seen")
	mustNot(t, html, "Acknowledged, still installed")
}
