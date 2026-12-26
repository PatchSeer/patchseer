package match

import (
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/records"
	"github.com/patchseer/patchseer/internal/translate"
)

// Some known-exploited records give no version that can be compared (7-Zip's CVE-2025-0411 names
// "24.08 (x64)"; Firefox's CVE-2013-1675 names nothing). A list entry can hold the fixed version, read
// from the maker's own bulletin: it decides only where the record could not.
func TestKnownFixDecidesWhereTheRecordCannot(t *testing.T) {
	record := func(id string, ps ...advisory.Product) map[string]records.CVEEntry {
		return map[string]records.CVEEntry{id: {Record: advisory.CVERecord{ID: id, State: "PUBLISHED", Products: ps}, FetchedAt: time.Now()}}
	}
	text := advisory.Product{Container: "cna", Vendor: "7-Zip", Name: "7-Zip", DefaultStatus: "unknown", Versions: []advisory.Range{{Version: "24.08 (x64)", Status: "affected"}}}
	clear := text
	clear.Versions = []advisory.Range{{Version: "0", LessThan: "30.0", Status: "affected"}}
	none := advisory.Product{Container: "cna", Vendor: "n/a", Name: "n/a", Versions: []advisory.Range{{Version: "n/a", Status: "affected"}}}
	e := entry("7-Zip", "Igor Pavlov", [2]string{"7-Zip", "7-Zip"})
	e.KnownFixes = []translate.KnownFix{{CVE: "CVE-2025-0411", Fixed: "24.09"}}
	kev := []advisory.KEVEntry{{CVE: "CVE-2025-0411", Vendor: "7-Zip", Product: "7-Zip"}}
	other := []advisory.KEVEntry{{CVE: "CVE-2025-9999", Vendor: "7-Zip", Product: "7-Zip"}}
	for _, c := range []struct {
		name, installed string
		kev             []advisory.KEVEntry
		product         advisory.Product
		reason, fixed   string // "" is no finding
	}{
		{"past the fix", "26.06", kev, text, "", ""},
		{"at the fix", "24.09", kev, text, "", ""},
		{"below the fix", "23.01", kev, text, findings.ReasonExploitedAffected, "24.09"},
		{"a record that names nothing", "26.06", kev, none, "", ""},
		{"a record that names nothing, below", "23.01", kev, none, findings.ReasonExploitedAffected, "24.09"},
		{"no version read", "", kev, text, findings.ReasonExploitedUnknown, ""},
		{"another CVE", "26.06", other, text, findings.ReasonExploitedUnknown, ""},
		{"a record that can be compared decides itself", "26.06", kev, clear, findings.ReasonExploitedAffected, "30.0"},
	} {
		got, _ := Programs([]inventory.Item{program("7-Zip", "Igor Pavlov", c.installed)}, []translate.Entry{e}, c.kev, record(c.kev[0].CVE, c.product))
		switch {
		case c.reason == "" && len(got) != 0:
			t.Errorf("%s: %+v, want nothing", c.name, got)
		case c.reason != "" && (len(got) != 1 || got[0].Reason != c.reason || got[0].Fixed != c.fixed):
			t.Errorf("%s: %+v, want %s %q", c.name, got, c.reason, c.fixed)
		}
	}
	// The daily records are judged by the same rule.
	recs := map[string]ProgramRecord{"CVE-2025-0411": {Record: record("CVE-2025-0411", text)["CVE-2025-0411"].Record}}
	if got, _ := Records([]inventory.Item{program("7-Zip", "Igor Pavlov", "26.06")}, []translate.Entry{e}, recs, nil, false, nil, time.Now()); len(got) != 0 {
		t.Errorf("daily record: %+v", got)
	}
}
