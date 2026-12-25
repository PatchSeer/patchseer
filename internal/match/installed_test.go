package match

import (
	"testing"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/records"
	"github.com/patchseer/patchseer/internal/sources"
)

func TestInstalledVersion(t *testing.T) {
	for _, c := range []struct{ name, version, want string }{
		{"Python 3.14.6", "3.14-64", "3.14.6"},      // probe finding 7: the installer's version is not the release's
		{"Python 3.14 (64-bit)", "3.14-64", "3.14"}, // the name's number wins when the version is not plain
		{"Sandboxie-Plus v1.17.6", "1.17.6", "1.17.6"},
		{"Git", "2.55.0.3", "2.55.0.3"},
		{"Notepad++ (64-bit x64)", "8.9.7", "8.9.7"},
		{"Python 3.14.6", "", "3.14.6"},
		{"Tailscale", "1.0", "1.0"},
		{"Thing 2", "", ""},                 // a bare number is not a version
		{"Thing", "2.0.0-rc1", "2.0.0-rc1"}, // not plain, nothing in the name: left for Loose to judge
		// Final review I5: a plain DisplayVersion that is not the release beside the name's version
		// (version pairs seen on this laptop, 2026-10-22; names illustrative): the name's wins.
		{"Microsoft .NET Runtime - 8.0.32 (x64)", "64.128.61381", "8.0.32"},
		{"Windows Software Development Kit - Windows 10.0.26100.7705", "10.1.26100.7705", "10.0.26100.7705"},
		{"Python 3.14.6 (64-bit)", "3.14.6150.0", "3.14.6"},
		{"Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.38.33130", "14.38.33130.0", "14.38.33130.0"}, // agrees: the longer kept
		{"PostgreSQL 16", "16.4", "16.4"},
	} {
		if got := InstalledVersion(inventory.Item{Kind: inventory.KindProgram, Name: c.name, Version: c.version}); got != c.want {
			t.Errorf("InstalledVersion(%q, %q) = %q, want %q", c.name, c.version, got, c.want)
		}
	}
}

// The milestone 3c matchers report the version they compared (as ProductFeeds does), so a finding
// never reads "installed 3.14-64, fixed 3.14.7".
func TestNewMatchersReportTheComparedVersion(t *testing.T) {
	item := []inventory.Item{{Kind: inventory.KindProgram, Name: "Thing 2.0.0", Version: "2.0-64"}}
	gate := sources.Gate{ProgramNames: []string{"thing"}}
	gh, _, _ := GitHub(map[string]RepoInput{"o/r": {Gate: gate, Fresh: true, Stored: records.RepoAdvisories{
		Advisories: []advisory.GHSA{{ID: "GHSA-aaaa-bbbb-cccc", Vulns: []advisory.GHSAVuln{{Range: "< 2.1.0", Patched: "2.1.0"}}}}}}}, item, nil, nil, nil)
	nd, _ := Node([]advisory.NodeVuln{{Key: "1", Vulnerable: "2.x", Patched: "^2.1.0"}}, gate, item, nil, nil, nil)
	if len(gh) != 1 || gh[0].Installed != "2.0.0" || len(nd) != 1 || nd[0].Installed != "2.0.0" {
		t.Fatalf("github %+v node %+v", gh, nd)
	}
}
