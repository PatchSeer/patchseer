package report

import (
	"testing"

	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
)

func noPatchPage(tier findings.Tier, reason string) Input {
	in := withAcme()
	r := &findings.Record{Finding: findings.Finding{Advisory: "ADV260003", Item: "windows", Reader: "windows", Tier: tier, Reason: reason, NoPatch: true,
		Product: "Windows 11 26H1", Installed: "28000.3231", What: "SMB Signing", Do: "Microsoft's advisory lists no fix yet. See the advisory."}, FirstSeen: at, LastSeen: at}
	if tier == findings.Urgent {
		r.Urgent = &findings.UrgentItem{ID: "cccc3333", OpenedAt: at}
	}
	in.Store = findings.Store{"ADV260003|windows": r}
	in.Inventory = []inventory.Item{{Kind: inventory.KindWindows, Name: "Windows", Version: "28000.3231"}}
	return in
}

// A flaw with no fix out offers nothing to run: Windows Update would find nothing.
func TestNoPatchCard(t *testing.T) {
	in := noPatchPage(findings.AffectsYou, findings.ReasonAffected)
	sec := fixSoonSection(t, render(t, in))
	mustContain(t, sec, "No patch yet", "Windows 11 26H1", "advisory lists no fix yet.",
		"Microsoft lists your version of Windows as affected. It is not on the known-exploited list.")
	mustNot(t, sec, windowsUpdateCommand, windowsNote, "Affects you", "affected range")
	if n := FixSoonPrograms(in); n != 0 {
		t.Errorf("the weekly pop-up counts %d, want 0: there is nothing to install", n)
	}
	// Not known whether this PC is affected: still nothing to install.
	for _, page := range []Input{noPatchPage(findings.Urgent, findings.ReasonExploitedUnknown), noPatchPage(findings.Possibly, findings.ReasonNotComparable)} {
		mustNot(t, render(t, page), windowsUpdateCommand, windowsNote)
	}
	html := render(t, noPatchPage(findings.Urgent, findings.ReasonExploitedAffected))
	mustContain(t, html, "Known exploited", "advisory lists no fix yet.", ackBox("cccc3333"))
	mustNot(t, html, windowsUpdateCommand)
}

// Once a fix is out the same finding is an ordinary Windows card again.
func TestPatchedWindowsKeepsItsCommand(t *testing.T) {
	in := noPatchPage(findings.AffectsYou, findings.ReasonAffected)
	r := in.Store["ADV260003|windows"]
	r.NoPatch, r.Fixed = false, "28000.3400"
	html := render(t, in)
	mustContain(t, html, windowsUpdateCommand)
	mustNot(t, html, "No patch yet")
}
