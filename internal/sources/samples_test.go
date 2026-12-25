package sources

import (
	"slices"
	"testing"

	"github.com/patchseer/patchseer/internal/inventory"
)

var backbone = []string{"kev", "cve-delta", "msrc-csaf-changes", "chrome-releases-stable",
	"gh-advisories", "vsmarketplace-removed", "chrome-mal-ids", "malext-sentry"}

func TestV1ListShape(t *testing.T) {
	list, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 42 { // 2026-12-24 added Microsoft's advisories and their products
		t.Fatalf("%d sources, want 42", len(list))
	}
	got := map[string]bool{}
	roles := map[string]int{}
	for _, s := range list {
		if s.Backbone {
			got[s.ID] = true
		}
		roles[s.Role]++
	}
	for _, id := range backbone {
		if !got[id] {
			t.Errorf("%s must be backbone (spec §5.3)", id)
		}
	}
	if len(got) != len(backbone) {
		t.Errorf("%d backbone sources, want %d", len(got), len(backbone))
	}
	// 16 exact: milestone 3b added edge-relnotes-security and brave-latest (Question 8); 3c retired
	// cve-deltalog; 2026-12-24 added msrc-advisories and msrc-advisory-products.
	if roles["exact"] != 16 || roles["mention"] != 9 || roles["headline"] != 6 || roles["notice"] != 4 || roles["talks"] != 7 {
		t.Errorf("roles = %v", roles)
	}
	gatedSources, gatedRepos := 0, 0
	for _, s := range list {
		if s.WhenInstalled != nil {
			gatedSources++
		}
		gatedRepos += len(s.RepoWhenInstalled)
	}
	// 12 gate keys: anthropics/claude-code has two (the CLI, and Claude Desktop by its family)
	if gatedSources != 10 || gatedRepos != 12 {
		t.Errorf("%d gated sources and %d gated repo keys, want 10 and 12", gatedSources, gatedRepos)
	}
	// Peak memory (spec §9, Question 31): only the CVE delta keeps no parsed items (Question 34: its
	// items were never matched; the daily bundle covers its gaps).
	var countOnly []string
	for _, s := range list {
		if s.CountOnly {
			countOnly = append(countOnly, s.ID)
		}
		if s.GapFallback != "" {
			t.Errorf("%s: gap_fallback %q, want none (the retired delta log was the only one)", s.ID, s.GapFallback)
		}
	}
	if len(countOnly) != 1 || countOnly[0] != "cve-delta" {
		t.Errorf("count_only sources %v, want exactly cve-delta", countOnly)
	}
	// Of the GitHub repos, exactly one has no gate key (milestone 3e: the shape the removed Needed
	// check pinned, counted directly, Question 59).
	for _, s := range list {
		if s.ID != "gh-advisories" {
			continue
		}
		var ungated []string
		for _, r := range s.Repos {
			gated := false
			for k := range s.RepoWhenInstalled {
				gated = gated || RepoOf(k) == r
			}
			if !gated {
				ungated = append(ungated, r)
			}
		}
		if len(ungated) != 1 || ungated[0] != "ggml-org/llama.cpp" {
			t.Errorf("gh-advisories repos with no gate key = %v, want only ggml-org/llama.cpp", ungated)
		}
	}
}

func TestPythonGateCoversTheStoreApp(t *testing.T) { // the 3b to-do item: a Store Python is a store app, not a program
	list, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	store := inventory.Item{Kind: inventory.KindStoreApp, Name: "Python 3.14", ID: "PythonSoftwareFoundation.Python.3.14_qbz5n2kfra8p0"}
	for _, s := range list {
		if s.ID == "python-security-announce" {
			if hits, _ := GateItems(*s.WhenInstalled, []inventory.Item{store}, nil, nil); len(hits) != 1 {
				t.Fatalf("the Store Python is not gated by python-security-announce: %v", hits)
			}
			return
		}
	}
	t.Fatal("python-security-announce not in the list")
}

func TestGatesCarryTheNewFields(t *testing.T) {
	list, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range list {
		if s.ID != "gh-advisories" {
			continue
		}
		// milestone 3d: moby is compared with Docker Desktop's bundled engine, no longer counted
		if g := s.RepoWhenInstalled["moby/moby"]; g.VersionUnknown || !slices.Equal(g.Readers, []string{"docker_engine"}) {
			t.Errorf("moby/moby: %+v, want the docker_engine reader and no version_unknown", g)
		}
		if p := s.RepoWhenInstalled["anthropics/claude-code"].AdvisoryPackages; len(p) != 1 || p[0] != "@anthropic-ai/claude-code" {
			t.Errorf("anthropics/claude-code advisory_packages %v", p)
		}
		// Claude Desktop by its package family, fixed by Anthropic's signing identity (Question 37)
		if g := s.RepoWhenInstalled["anthropics/claude-code#desktop"]; !slices.Equal(g.StoreFamilies, []string{"Claude_pzs8sxrjxfjjc"}) ||
			!slices.Equal(g.AdvisoryPackages, []string{"Claude Desktop"}) {
			t.Errorf("anthropics/claude-code#desktop: %+v", g)
		}
		return
	}
	t.Fatal("no gh-advisories source")
}
