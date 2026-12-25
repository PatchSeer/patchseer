package match

import (
	"slices"
	"testing"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/inventory"
)

func TestBrowsersCountChannelInstalls(t *testing.T) { // Review Focus 5
	fix := []advisory.ChromeRelease{{Fixed: "155.0.8059.100", CVEs: []string{"CVE-2026-9"}}}
	chrome := func(channel string) inventory.Item {
		return inventory.Item{Kind: inventory.KindProgram, Name: "Google Chrome", Publisher: "Google LLC", Version: "140.0.7339.80", Extra: map[string]string{"channel": channel}}
	}
	found, cov := Browsers([]inventory.Item{chrome("extended")}, fix, nil, nil, nil)
	// a cause leaves the area not fully checked: the channel install was counted, not compared
	if len(found) != 0 || cov.Status != StatusNotFullyChecked || !slices.Contains(cov.Causes, "browser_channel_not_stable") {
		t.Fatalf("extended stable compared against the stable line: %+v %+v", found, cov)
	}
	if found, _ := Browsers([]inventory.Item{chrome("stable")}, fix, nil, nil, nil); len(found) != 1 { // the control
		t.Fatalf("stable below the fix is a finding: %+v", found)
	}
	beta := inventory.Item{Kind: inventory.KindProgram, Name: "Google Chrome Beta", Publisher: "Google LLC", Version: "156.0.8100.0", Extra: map[string]string{}}
	if found, cov := Browsers([]inventory.Item{beta}, fix, nil, nil, nil); len(found) != 0 || !slices.Contains(cov.Causes, "browser_channel_not_stable") {
		t.Fatalf("a Beta install is counted: %+v %+v", found, cov)
	}
}

func TestBrowsersCoverage(t *testing.T) {
	if _, cov := Browsers(nil, nil, nil, nil, nil); cov.Status != "not_present" {
		t.Fatalf("%+v", cov)
	}
	chrome := []inventory.Item{{Kind: inventory.KindProgram, Name: "Google Chrome", Publisher: "Google LLC", Version: "155.0.8059.80"}}
	if _, cov := Browsers(chrome, nil, nil, nil, nil); cov.Causes[0] != "chrome_releases_empty" {
		t.Fatalf("%+v", cov)
	}
}
