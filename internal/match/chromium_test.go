package match

import (
	"maps"
	"testing"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/translate"
)

// Second review C1: what the runner compares a browser item's stored fix with, per installed browser:
// Chrome's own version, Brave's Chromium through its release notes, "" for a Brave not listed
// there; and (milestone 3e, 3b second review M4) Edge and WebView2 at their own versions, since
// their notes can drop a section too.
func TestBrowserFixVersions(t *testing.T) {
	chrome := "program:" + translate.Key("Google Chrome", "Google LLC")
	brave := "program:" + translate.Key("Brave", "Brave Software Inc")
	edge := "program:" + translate.Key("Microsoft Edge", "Microsoft Corporation")
	webview := "program:" + translate.Key("Microsoft Edge WebView2 Runtime", "Microsoft Corporation")
	items := []inventory.Item{
		{Kind: inventory.KindProgram, Name: "Google Chrome", Publisher: "Google LLC", Version: "155.0.8059.80"},
		{Kind: inventory.KindProgram, Name: "Brave", Publisher: "Brave Software Inc", Version: "1.97.57"},
		{Kind: inventory.KindProgram, Name: "Microsoft Edge", Publisher: "Microsoft Corporation", Version: "152.0.4191.60"},
		{Kind: inventory.KindProgram, Name: "Microsoft Edge WebView2 Runtime", Publisher: "Microsoft Corporation", Version: "152.0.4191.55"},
	}
	notes := []advisory.BraveRelease{{Version: "1.97.57", Chromium: "155.0.8059.40"}}
	want := map[string]string{chrome: "155.0.8059.80", brave: "155.0.8059.40", edge: "152.0.4191.60", webview: "152.0.4191.55"}
	if got := BrowserFixVersions(items, notes); !maps.Equal(got, want) {
		t.Fatalf("mapped: %v, want %v", got, want)
	}
	if got := BrowserFixVersions(items[1:2], nil); len(got) != 1 || got[brave] != "" {
		t.Fatalf("unmapped Brave: %v, want present with no version", got)
	}
}

// Second review C1: an unmapped Brave's exploited finding carries Chrome's fix, so it can clear
// once Brave is mapped at or above it (with no fix it could never clear while Brave is installed).
func TestUnmappedBraveCarriesChromesFix(t *testing.T) {
	items := []inventory.Item{{Kind: inventory.KindProgram, Name: "Brave", Publisher: "Brave Software Inc", Version: "1.50.1"}}
	chrome := []advisory.ChromeRelease{{Fixed: "155.0.8059.84", CVEs: []string{"CVE-2026-1234"}, InTheWild: []string{"CVE-2026-1234"}}}
	notes := []advisory.BraveRelease{{Version: "1.97.57", Chromium: "155.0.8059.80"}}
	got, _ := Browsers(items, chrome, nil, notes, nil)
	for _, f := range got {
		if f.Advisory == "CVE-2026-1234" {
			if f.Tier != findings.Urgent || f.Fixed != "155.0.8059.84" {
				t.Fatalf("tier %v fixed %q, want urgent with Chrome's fix", f.Tier, f.Fixed)
			}
			return
		}
	}
	t.Fatalf("no finding for the exploited CVE: %+v", got)
}
