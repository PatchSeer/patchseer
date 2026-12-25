package match

import (
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/records"
	"github.com/patchseer/patchseer/internal/sources"
	"github.com/patchseer/patchseer/internal/translate"
)

// What an acknowledgement is compared with comes from the matchers, so these go through the real
// ones (fresh review, 2026-12-24).

// ackScans applies each scan's findings, acknowledging everything open after the first, and gives
// what the last one changed.
func ackScans(t *testing.T, scans ...[]findings.Finding) findings.Changes {
	t.Helper()
	at := time.Date(2026, 12, 1, 7, 0, 0, 0, time.UTC)
	s := findings.Store{}
	var c findings.Changes
	for i, found := range scans {
		c = s.Apply(at, found, func(findings.Record) bool { return false })
		if i == 0 {
			open, _ := s.Open(at)
			if len(open) != 1 {
				t.Fatalf("setup: %d open items, want 1", len(open))
			}
			if _, err := s.Ack(open[0].Urgent.ID, at); err != nil {
				t.Fatal(err)
			}
		} else if i < len(scans)-1 && c.Opened != 0 {
			t.Errorf("scan %d: opened %d, want 0", i+1, c.Opened)
		}
		at = at.Add(6 * time.Hour)
	}
	return c
}

// Brave updates before its release notes list the new version, so for one scan it cannot be compared.
func TestUpdatedThenConfirmedReopens(t *testing.T) {
	chrome := []advisory.ChromeRelease{{Fixed: "157.0.8103.50", CVEs: []string{"CVE-2026-1"}, InTheWild: []string{"CVE-2026-1"}}}
	before := []advisory.BraveRelease{{Version: "1.100.60", Chromium: "157.0.8103.30"}}
	after := append([]advisory.BraveRelease{{Version: "1.100.62", Chromium: "157.0.8103.39"}}, before...)
	scan := func(v string, notes []advisory.BraveRelease) []findings.Finding {
		f, _ := Browsers([]inventory.Item{{Kind: inventory.KindProgram, Name: "Brave", Publisher: "Brave Software Inc", Version: v}}, chrome, nil, notes, nil)
		return f
	}
	if c := ackScans(t, scan("157.1.100.60", before), scan("157.1.100.62", before), scan("157.1.100.62", after)); c.Opened != 1 {
		t.Errorf("the new version is confirmed affected: opened %d, want 1", c.Opened)
	}
}

// Two installs of one program are one finding: the surer one speaks, whatever order they are read in.
func TestTwoInstallsTheSurerOneSpeaks(t *testing.T) {
	scan := func(r advisory.Range, versions ...string) []findings.Finding {
		rec := advisory.CVERecord{ID: "CVE-2025-1", State: "PUBLISHED", Products: []advisory.Product{{Vendor: "7-Zip", Name: "7-Zip", DefaultStatus: "unknown", Versions: []advisory.Range{r}}}}
		var items []inventory.Item
		for _, v := range versions {
			items = append(items, program("7-Zip", "Igor Pavlov", v))
		}
		f, _ := Programs(items, []translate.Entry{entry("7-Zip", "Igor Pavlov", [2]string{"7-Zip", "7-Zip"})},
			[]advisory.KEVEntry{{CVE: rec.ID, Vendor: "7-Zip", Product: "7-Zip"}}, map[string]records.CVEEntry{rec.ID: {Record: rec}})
		return f
	}
	upTo := advisory.Range{Version: "0", LessThanOrEqual: "24.08", Status: "affected"} // no fix named; 26.05 cannot be told
	other := advisory.Range{Version: "24.06", Status: "affected"}                      // neither can be told
	for name, c := range map[string]findings.Changes{
		"updated, uncertain copy first": ackScans(t, scan(upTo, "26.05", "24.07"), scan(upTo, "26.05", "24.08")),
		"updated, confirmed copy first": ackScans(t, scan(upTo, "24.07", "26.05"), scan(upTo, "24.08", "26.05")),
		"confirmed, it is read last":    ackScans(t, scan(other, "26.05", "24.07"), scan(upTo, "26.05", "24.07")),
		"confirmed, it is read first":   ackScans(t, scan(other, "24.07", "26.05"), scan(upTo, "24.07", "26.05")),
	} {
		if c.Opened != 1 {
			t.Errorf("%s: opened %d, want 1", name, c.Opened)
		}
	}
}

func TestGitHubRecordsEveryInstallItCannotCompare(t *testing.T) {
	repo := func(affected string) map[string]RepoInput {
		stored := ghsaList(advisory.GHSA{ID: "GHSA-dddd-dddd-dddd", CVE: "CVE-2025-1", Vulns: []advisory.GHSAVuln{{Range: affected}}})
		return map[string]RepoInput{"a/git": {Gate: sources.Gate{ProgramNames: []string{"git"}}, Stored: stored, Fresh: true}}
	}
	scan := func(affected string, versions ...string) []findings.Finding {
		var items []inventory.Item
		for _, v := range versions {
			items = append(items, inventory.Item{Kind: inventory.KindProgram, Name: "Git", Publisher: "A", Version: v})
		}
		f, _, _ := GitHub(repo(affected), items, nil, nil, map[string]bool{"CVE-2025-1": true})
		return f
	}
	if c := ackScans(t, scan("all of them", "2.56.1"), scan("all of them", "2.56.1", "2.40.0")); c.Opened != 1 {
		t.Errorf("a second copy that cannot be compared: opened %d, want 1", c.Opened)
	}
	// An affected install takes over alone: the others are not known to be this serious.
	f := scan("< 2.50", "nightly", "2.40.0", "beta", "2.41.0")
	if len(f) != 1 || f[0].Reason != findings.ReasonExploitedAffected || len(f[0].Places) != 2 {
		t.Errorf("%+v", f)
	}
}
