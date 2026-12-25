package match

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/records"
	"github.com/patchseer/patchseer/internal/sources"
)

// ghsaList is a stored advisory list from literal advisories.
func ghsaList(as ...advisory.GHSA) records.RepoAdvisories {
	return records.RepoAdvisories{FetchedAt: time.Now(), Advisories: as}
}

func TestGitHubComponentIsCompared(t *testing.T) { // Question 36 ends: the engine's own version line
	stored := ghsaList(
		advisory.GHSA{ID: "GHSA-aaaa-aaaa-aaaa", CVE: "CVE-2026-1", Vulns: []advisory.GHSAVuln{{Ecosystem: "go", Package: "github.com/moby/moby", Range: ">= 25.0.0, < 29.9.3", Patched: "29.9.3"}}},
		advisory.GHSA{ID: "GHSA-bbbb-bbbb-bbbb", CVE: "CVE-2026-2", Vulns: []advisory.GHSAVuln{{Ecosystem: "go", Package: "github.com/moby/moby", Range: "< 29.0.0", Patched: "29.0.0"}}},
	)
	engine := inventory.Item{Kind: inventory.KindComponent, Name: "docker-engine", ID: "docker-engine", Version: "29.9.2", Extra: map[string]string{"reader": "docker_engine", "host": "docker desktop"}}
	repos := map[string]RepoInput{"moby/moby": {Gate: sources.Gate{Readers: []string{"docker_engine"}}, Stored: stored, Fresh: true}}
	found, covs, _ := GitHub(repos, []inventory.Item{engine}, map[string][]inventory.Item{"docker_engine": {engine}}, nil, nil)
	if len(found) != 1 || found[0].Tier != findings.AffectsYou || found[0].Item != "component:docker-engine" || found[0].Reader != "docker_engine" || found[0].Installed != "29.9.2" || found[0].Fixed != "29.9.3" {
		t.Fatalf("%+v", found)
	}
	if len(covs) != 1 || covs[0].Status != StatusChecked || covs[0].Examined != 2 || len(covs[0].Causes) != 0 {
		t.Fatalf("%+v", covs)
	}
}

// Milestone 3e, Task 11 (3d minor M5): a repository with two gate keys walks its advisories once per
// key; a vulnerability is not gated only when no key of the repository accepts it, counted once.
func TestGitHubNotGatedCountedOncePerRepository(t *testing.T) {
	stored := ghsaList(advisory.GHSA{ID: "GHSA-dddd-dddd-dddd", Vulns: []advisory.GHSAVuln{
		{Ecosystem: "npm", Package: "P1", Range: "< 1.0.0"}, {Ecosystem: "npm", Package: "P2", Range: "< 1.0.0"}, {Ecosystem: "npm", Package: "P3", Range: "< 1.0.0"}}})
	one := inventory.Item{Kind: inventory.KindProgram, Name: "One", Publisher: "A", Version: "2.0.0"}
	two := inventory.Item{Kind: inventory.KindProgram, Name: "Two", Publisher: "A", Version: "2.0.0"}
	repos := map[string]RepoInput{
		"a/r":     {Gate: sources.Gate{ProgramNames: []string{"one"}, AdvisoryPackages: []string{"P1"}}, Stored: stored, Fresh: true},
		"a/r#two": {Gate: sources.Gate{ProgramNames: []string{"two"}, AdvisoryPackages: []string{"P2"}}, Stored: stored, Fresh: true},
	}
	if _, _, notGated := GitHub(repos, []inventory.Item{one, two}, nil, nil, nil); notGated != 1 {
		t.Fatalf("not gated %d, want 1 (P3 only, once)", notGated)
	}
}

// Milestone 3e, Task 11 (Question 56, 3d minor M9 closed as a documented limit): two installs of one
// product share one finding key, so one finding stands for both; it stays while any install is
// affected, and shows that install's version.
func TestGitHubTwoInstallsKeepTheItemOpen(t *testing.T) {
	stored := ghsaList(advisory.GHSA{ID: "GHSA-eeee-eeee-eeee", Vulns: []advisory.GHSAVuln{{Ecosystem: "nuget", Package: "Example.Runtime", Range: ">= 9.0.0, < 9.0.12", Patched: "9.0.12"}}})
	old := inventory.Item{Kind: inventory.KindProgram, Name: "Example Runtime 8.0.32", Publisher: "Example Corp", Version: "8.0.32"}
	cur := inventory.Item{Kind: inventory.KindProgram, Name: "Example Runtime 9.0.11", Publisher: "Example Corp", Version: "9.0.11"}
	repos := map[string]RepoInput{"example/runtime": {Gate: sources.Gate{ProgramNames: []string{"example runtime"}}, Stored: stored, Fresh: true}}
	found, _, _ := GitHub(repos, []inventory.Item{old, cur}, nil, nil, nil)
	if itemKey(old) != itemKey(cur) {
		t.Fatalf("precondition: the installs share one key: %s, %s", itemKey(old), itemKey(cur))
	}
	if len(found) != 1 || found[0].Installed != "9.0.11" || found[0].Item != itemKey(cur) || found[0].Tier != findings.AffectsYou {
		t.Fatalf("%+v", found)
	}
}

// A labelled gate key (anthropics/claude-code#desktop) is matched like any other, and its findings
// name the repository's input without the label: availability is per repository (Task 11).
func TestGitHubLabelledGateInputsNameTheRepo(t *testing.T) {
	desktop := inventory.Item{Kind: inventory.KindStoreApp, Name: "Claude", ID: "Claude", Version: "3.6556.1.0", Extra: map[string]string{"family": "Claude_pzs8sxrjxfjjc"}}
	stored := ghsaList(advisory.GHSA{ID: "GHSA-cccc-cccc-cccc", Vulns: []advisory.GHSAVuln{{Ecosystem: "other", Package: "Claude Desktop", Range: "< 3.7000.0", Patched: "3.7000.0"}}})
	repos := map[string]RepoInput{"anthropics/claude-code#desktop": {Gate: sources.Gate{StoreFamilies: []string{"Claude_pzs8sxrjxfjjc"}, AdvisoryPackages: []string{"Claude Desktop"}}, Stored: stored, Fresh: true}}
	found, _, _ := GitHub(repos, []inventory.Item{desktop}, nil, nil, nil)
	if len(found) != 1 || found[0].Tier != findings.AffectsYou || strings.Join(found[0].Inputs, ",") != "gh-advisories:anthropics/claude-code" {
		t.Fatalf("%+v", found)
	}
}

func TestGitHubReaderGatedItemsWithoutAVersionArePossibly(t *testing.T) { // Review Focus 2
	stored := records.RepoAdvisories{FetchedAt: time.Now(), Advisories: []advisory.GHSA{{ID: "GHSA-aaaa-bbbb-cccc", CVE: "CVE-2026-1234", Vulns: []advisory.GHSAVuln{{Ecosystem: "npm", Package: "sdk", Range: "< 1.0.0"}}}}}
	repo := map[string]RepoInput{"modelcontextprotocol/typescript-sdk": {Gate: sources.Gate{Readers: []string{"mcp_servers"}}, Stored: stored, Fresh: true}}
	by := map[string][]inventory.Item{"mcp_servers": {{Kind: inventory.KindMCPServer, Name: "one", Version: "2.0.0"}, {Kind: inventory.KindMCPServer, Name: "two"}}}
	found, covs, _ := GitHub(repo, nil, by, nil, nil)
	if len(found) != 1 || found[0].Tier != findings.Possibly || found[0].Reason != findings.ReasonVersionUnknown || found[0].Item != "reader:mcp_servers" || covs[0].Area != AreaAITooling {
		t.Fatalf("one possibly per advisory, keyed on the reader: %+v %+v", found, covs)
	}
}

// Ruling (build): a gate that also names the product itself (VS Code's program and winget IDs beside
// its extensions reader) compares the product's own version; the reader's items, whose versions are
// not the product's, add no "version unknown" item then.
func TestGitHubReaderItemsAddNothingWhenTheProductIsCompared(t *testing.T) {
	stored := records.RepoAdvisories{FetchedAt: time.Now(), Advisories: []advisory.GHSA{{ID: "GHSA-aaaa-bbbb-cccc", Vulns: []advisory.GHSAVuln{{Range: "< 1.90.0"}}}}}
	gate := sources.Gate{ProgramNames: []string{"microsoft visual studio code"}, Readers: []string{"vscode"}}
	repo := map[string]RepoInput{"microsoft/vscode": {Gate: gate, Stored: stored, Fresh: true}}
	by := map[string][]inventory.Item{"vscode": {{Kind: inventory.KindVSCodeExt, Name: "a.b", ID: "a.b", Version: "0.1.0"}}}
	found, _, _ := GitHub(repo, []inventory.Item{{Kind: inventory.KindProgram, Name: "Microsoft Visual Studio Code", Version: "1.95.0"}}, by, nil, nil)
	if len(found) != 0 {
		t.Fatalf("VS Code 1.95.0 is outside the range, and its extensions are not VS Code: %+v", found)
	}
	found, _, _ = GitHub(repo, nil, by, nil, nil)
	if len(found) != 1 || found[0].Item != "reader:vscode" || found[0].Reason != findings.ReasonVersionUnknown {
		t.Fatalf("seen only through its extensions, VS Code's version is unknown: %+v", found)
	}
}

// The 2026-11-19 false alarms: a GitHub advisory whose vulnerable range has no upper bound
// (`>= 1.12`) and whose fix is only in patched_versions was "affects you" for an install already
// past that fix. These are the ten advisories named in docs/to-do.md, with the ranges the
// repository advisory API returns. An install at or past the applicable patched version is not
// affected; one between two patched lines is not comparable.
func TestGitHubOpenEndedRangeUsesPatchedVersions(t *testing.T) {
	docker := []advisory.GHSA{
		{ID: "GHSA-232p-vwff-86mp", CVE: "CVE-2023-28840", Vulns: []advisory.GHSAVuln{{Ecosystem: "go", Package: "github.com/docker/docker", Range: ">= 1.12", Patched: ">= 23.0.3, >= 20.10.24"}}},
		{ID: "GHSA-33pg-m6jh-5237", CVE: "CVE-2023-28841", Vulns: []advisory.GHSAVuln{{Ecosystem: "go", Package: "github.com/docker/docker", Range: ">= 1.12", Patched: ">= 23.0.3, >= 20.10.24"}}},
		{ID: "GHSA-6wrf-mxfj-pf5p", CVE: "CVE-2023-28842", Vulns: []advisory.GHSAVuln{{Ecosystem: "go", Package: "github.com/docker/docker", Range: ">= 1.12", Patched: ">= 23.0.3, >= 20.10.24"}}},
	}
	desktop := []advisory.GHSA{
		{ID: "GHSA-f4gx-53p6-27gv", Vulns: []advisory.GHSAVuln{{Ecosystem: "other", Package: "GitHub Desktop", Range: ">= 0.0.23", Patched: "3.6.6-beta1, 3.6.6"}}},
		{ID: "GHSA-36mm-rh9q-cpqq", CVE: "CVE-2025-23040", Vulns: []advisory.GHSAVuln{{Package: "GitHub Desktop", Range: ">= 3.3.15", Patched: ">= 3.4.12"}}},
		{ID: "GHSA-2g23-3f32-64gr", Vulns: []advisory.GHSAVuln{{Ecosystem: "github desktop", Range: ">= 0.8.0", Patched: ">= 3.3.15"}}},
	}
	cli := []advisory.GHSA{
		{ID: "GHSA-vfhh-p7hm-pxfh", CVE: "CVE-2026-72924", Vulns: []advisory.GHSAVuln{{Ecosystem: "go", Package: "github.com/cli/cli/v2", Range: ">=v2.28.0", Patched: "v2.98.0"}}},
		{ID: "GHSA-8cg3-r6g9-fpg2", CVE: "CVE-2026-59831", Vulns: []advisory.GHSAVuln{{Ecosystem: "go", Package: "github.com/cli/cli/v2", Range: ">= v2.10.0", Patched: "v2.96.0"}}},
		{ID: "GHSA-crc3-h8v6-qh57", CVE: "CVE-2026-45803", Vulns: []advisory.GHSAVuln{{Ecosystem: "go", Package: "gh", Range: "> v1.6.0", Patched: "v2.92.0"}}},
		{ID: "GHSA-fgw4-v983-mgp8", CVE: "CVE-2025-25204", Vulns: []advisory.GHSAVuln{{Ecosystem: "go", Package: "gh", Range: ">= v2.49.0", Patched: "v2.67.0"}}},
	}
	prog := func(name, version string) []inventory.Item {
		return []inventory.Item{{Kind: inventory.KindProgram, Name: name, Publisher: "P", Version: version}}
	}
	match := func(name string, list []advisory.GHSA, version string) []findings.Finding {
		gate := sources.Gate{ProgramNames: []string{strings.ToLower(name)}}
		found, _, _ := GitHub(map[string]RepoInput{"o/r": {Gate: gate, Stored: ghsaList(list...), Fresh: true}}, prog(name, version), nil, nil, nil)
		return found
	}
	if found := match("Docker Engine", docker, "29.9.3"); len(found) != 0 {
		t.Fatalf("Docker Engine 29.9.3 is past 23.0.3: %+v", found)
	}
	if found := match("GitHub Desktop", desktop, "3.6.10"); len(found) != 0 {
		t.Fatalf("GitHub Desktop 3.6.10 is past every listed fix: %+v", found)
	}
	if found := match("GitHub CLI", cli, "2.103.3"); len(found) != 0 {
		t.Fatalf("GitHub CLI 2.103.3 is past every listed fix: %+v", found)
	}

	// Still inside the open range, on a patched line, below that line's fix.
	found := match("Docker Engine", docker[:1], "23.0.2")
	if len(found) != 1 || found[0].Tier != findings.AffectsYou || found[0].Fixed != "23.0.3" || found[0].Advisory != "CVE-2023-28840" {
		t.Fatalf("23.0.2 is below 23.0.3: %+v", found)
	}
	found = match("Docker Engine", docker[:1], "20.10.23")
	if len(found) != 1 || found[0].Tier != findings.AffectsYou || found[0].Fixed != "20.10.24" {
		t.Fatalf("20.10.23 is below its line's fix: %+v", found)
	}
	if found = match("Docker Engine", docker[:1], "20.10.24"); len(found) != 0 {
		t.Fatalf("20.10.24 is the 20.10 fix: %+v", found)
	}
	// 22 sits on neither the 20.10 line nor the 23.0 line. The list does not say it is fixed,
	// and it does not say every version above 20.10.24 is.
	found = match("Docker Engine", docker[:1], "22.0.0")
	if len(found) != 1 || found[0].Tier != findings.Possibly || found[0].Reason != findings.ReasonNotComparable {
		t.Fatalf("22.0.0 is between the patched lines: %+v", found)
	}
	found = match("Docker Engine", docker[:1], "1.13.1")
	if len(found) != 1 || found[0].Tier != findings.AffectsYou || found[0].Fixed != "23.0.3" {
		t.Fatalf("1.13.1 is below every patched line and inside >= 1.12: %+v", found)
	}

	// A range that already has an upper bound is unchanged: the patched text is not a second opinion.
	bounded := []advisory.GHSA{{ID: "GHSA-bbbb-bbbb-bbbb", CVE: "CVE-2026-9", Vulns: []advisory.GHSAVuln{{Range: ">= 1.0.0, < 2.0.0", Patched: "1.5.0"}}}}
	found = match("Example", bounded, "1.9.0")
	if len(found) != 1 || found[0].Tier != findings.AffectsYou || found[0].Reason != findings.ReasonAffected {
		t.Fatalf("1.9.0 is inside a bounded range whose patched text is a backport, not a ceiling: %+v", found)
	}

	// No patched version at all: the open range still means affected.
	open := []advisory.GHSA{{ID: "GHSA-cccc-cccc-cccc", Vulns: []advisory.GHSAVuln{{Range: ">= 1.0.0", Patched: ""}}}}
	found = match("Example", open, "9.0.0")
	if len(found) != 1 || found[0].Tier != findings.AffectsYou || found[0].Fixed != "" || !strings.Contains(found[0].Do, "no fixed version") {
		t.Fatalf("an open range with no patched version: %+v", found)
	}

	// KEV does not revive a version that is already past the fix, and it does make the between-lines
	// case urgent.
	if found = match("Docker Engine", docker[:1], "29.9.3"); len(found) != 0 {
		t.Fatalf("past the fix: %+v", found)
	}
	repos := map[string]RepoInput{"o/r": {Gate: sources.Gate{ProgramNames: []string{"docker engine"}}, Stored: ghsaList(docker[0]), Fresh: true}}
	found, _, _ = GitHub(repos, prog("Docker Engine", "29.9.3"), nil, nil, map[string]bool{"CVE-2023-28840": true})
	if len(found) != 0 {
		t.Fatalf("KEV does not affect a patched install: %+v", found)
	}
	found, _, _ = GitHub(repos, prog("Docker Engine", "22.0.0"), nil, nil, map[string]bool{"CVE-2023-28840": true})
	if len(found) != 1 || found[0].Tier != findings.Urgent || found[0].Reason != findings.ReasonExploitedUnknown {
		t.Fatalf("KEV makes the between-lines case urgent: %+v", found)
	}
}

// A second affected install of a program is another place, whichever decides the finding (the
// set-aside plan's final review, I3); one that is not affected is none.
func TestGitHubRecordsEveryAffectedInstall(t *testing.T) {
	stored := ghsaList(advisory.GHSA{ID: "GHSA-dddd-dddd-dddd", Vulns: []advisory.GHSAVuln{{Range: "< 2.51.0", Patched: "2.51.0"}}})
	repo := map[string]RepoInput{"a/git": {Gate: sources.Gate{ProgramNames: []string{"git"}, WingetIDs: []string{"Git.Git"}}, Stored: stored, Fresh: true}}
	items := []inventory.Item{
		{Kind: inventory.KindProgram, Name: "Git", Publisher: "A", Version: "2.50.0"},
		{Kind: inventory.KindProgram, Name: "Git", Publisher: "A", Version: "2.60.0"},
		{Kind: inventory.KindWingetPackage, Name: "Git.Git", ID: "Git.Git", Version: "2.30.0"},
	}
	found, _, _ := GitHub(repo, items, nil, nil, nil)
	want := findings.Places{"2.50.0": {"2.51.0"}, "2.30.0": {"2.51.0"}}
	if len(found) != 1 || found[0].Installed != "2.50.0" || !reflect.DeepEqual(found[0].Places, want) {
		t.Errorf("%+v", found)
	}
}
