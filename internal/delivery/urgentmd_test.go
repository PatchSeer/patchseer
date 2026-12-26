package delivery

import (
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/findings"
)

var at = time.Date(2026, 10, 21, 9, 12, 0, 0, time.UTC)

func TestUrgentMarkdownEmptyAndUnreadable(t *testing.T) {
	if got := string(UrgentMarkdown(at, nil, nil, at, true, time.UTC)); got != "# Urgent security items\n\nNo open urgent items (last checked 2026-10-21 09:12).\n" {
		t.Fatalf("%q", got)
	}
	if got := string(UrgentMarkdown(at, nil, nil, at, false, time.UTC)); !strings.Contains(got, "could not be read this run") || strings.Contains(got, "No open urgent items") {
		t.Fatalf("an unreadable store must never read as 'nothing open': %q", got)
	}
}

func TestUrgentMarkdownItemsEscapedAndLinked(t *testing.T) {
	r := &findings.Record{Finding: findings.Finding{Advisory: "CVE-2026-1", Item: "windows", Reason: findings.ReasonExploitedAffected,
		Product: "Windows (windows11, x64)", Installed: "26200.9700", What: "Remote code | execution <b>", Do: "Install the update",
		Links: []string{"https://support.microsoft.com/help/1", "javascript:alert(1)"}},
		Urgent: &findings.UrgentItem{ID: "1a2b3c4d", OpenedAt: at}}
	acked := &findings.Record{Finding: findings.Finding{What: "Old one"}, Urgent: &findings.UrgentItem{ID: "99999999", OpenedAt: at, AckedAt: at}}
	got := string(UrgentMarkdown(at, []*findings.Record{r}, []*findings.Record{acked}, at, true, time.UTC))
	for _, want := range []string{"1 open (last checked 2026-10-21 09:12).", "## 1. Remote code \\| execution &lt;b&gt;",
		"- **ID:** 1a2b3c4d", "- **Why urgent:** Actively exploited, and your version is affected",
		"- **Links:** <https://support.microsoft.com/help/1>", "## Acknowledged (listed until they come back or are fixed)", "- Old one (ID 99999999), acknowledged 2026-10-21"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "javascript") || strings.Contains(got, "![") {
		t.Fatalf("a refused link or an image got through:\n%s", got)
	}
}

func TestUrgentMarkdownSaysWhyItIsBack(t *testing.T) {
	f := findings.Finding{What: "Old one", Tier: findings.Urgent, Reason: findings.ReasonExploitedUnknown}
	changed := &findings.Record{Finding: f, Urgent: &findings.UrgentItem{ID: "1a2b3c4d", OpenedAt: at, BackFrom: at.AddDate(0, 0, -1), BackWhy: findings.EndedCopy}}
	ranOut := &findings.Record{Finding: f, Urgent: &findings.UrgentItem{ID: "5e6f7a8b", OpenedAt: at, AckedAt: at.Add(-findings.AckFor)}} // no scan since
	first := &findings.Record{Finding: f, Urgent: &findings.UrgentItem{ID: "00000001", OpenedAt: at}}
	open := []*findings.Record{changed, ranOut, first}
	for name, got := range map[string]string{"URGENT.md": string(UrgentMarkdown(at, open, nil, at, true, time.UTC)),
		"the digest": string(DigestMarkdown(Digest{Date: "2026-10-21", Now: at, Loc: time.UTC, Outcome: "ok", StoreOK: true, Open: open}))} {
		for _, want := range []string{"\n- **Back:** You acknowledged this on 2026-10-20. It is back because another version or copy is affected.\n",
			"\n- **Back:** You acknowledged this on 2026-07-23. It is back because 90 days have passed.\n"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: missing %q in:\n%s", name, want, got)
			}
		}
		if n := strings.Count(got, "**Back:**"); n != 2 {
			t.Errorf("%s: %d back lines, want 2", name, n)
		}
	}
}

func TestUrgentMarkdownShowsEPSS(t *testing.T) { // milestone 3c: the score that orders the list
	score := 0.01512
	scored := &findings.Record{Finding: findings.Finding{What: "Scored", Reason: findings.ReasonExploitedAffected}, EPSS: &score,
		Urgent: &findings.UrgentItem{ID: "1a2b3c4d", OpenedAt: at}}
	plain := &findings.Record{Finding: findings.Finding{What: "Plain", Reason: findings.ReasonExploitedAffected},
		Urgent: &findings.UrgentItem{ID: "5e6f7a8b", OpenedAt: at}}
	got := string(UrgentMarkdown(at, []*findings.Record{scored, plain}, nil, at, true, time.UTC))
	if !strings.Contains(got, "\n- **EPSS:** 0.015\n") || strings.Count(got, "EPSS") != 1 {
		t.Fatalf("one EPSS line, three decimals, only on the scored item:\n%s", got)
	}
}

// Before any scan has finished its checks, an empty list is not good news (whole-program review R5).
func TestUrgentMarkdownNothingCheckedYet(t *testing.T) {
	got := string(UrgentMarkdown(at, nil, nil, time.Time{}, true, time.UTC))
	if want := "# Urgent security items\n\nNot checked yet: no scan has finished its checks. This is not an all-clear.\n"; got != want {
		t.Errorf("got %q", got)
	}
}
