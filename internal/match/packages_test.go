package match

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/osv"
)

func TestPackagesNotCheckedAndMissingDetail(t *testing.T) {
	items := []inventory.Item{
		{Kind: inventory.KindPackage, Ecosystem: "npm", Name: "a", Version: "1.0.0", Public: true},
		{Kind: inventory.KindPackage, Ecosystem: "npm", Name: "b", Version: "1.0.0", Public: true},
	}
	plan := osv.Build(items)
	res := osv.Result{
		Vulns:          map[osv.Query][]string{{Ecosystem: "npm", Name: "a", Version: "1.0.0"}: {"GHSA-zzzz-zzzz-zzzz"}},
		NotChecked:     map[osv.Query]bool{{Ecosystem: "npm", Name: "b", Version: "1.0.0"}: true},
		DetailsMissing: 1,
	}
	got, cov := Packages(plan, res, nil, items)
	if len(got) != 1 || got[0].Advisory != "GHSA-zzzz-zzzz-zzzz" || got[0].Tier != findings.AffectsYou {
		t.Fatalf("an advisory without its detail is still a finding: %+v", got)
	}
	if cov[0].Area != "code_dependencies" || cov[0].Status != "not_fully_checked" || len(cov[0].Causes) != 2 {
		t.Fatalf("%+v", cov[0])
	}
}

func TestPackagesWithdrawnIsNoFinding(t *testing.T) {
	items := []inventory.Item{{Kind: inventory.KindPackage, Ecosystem: "npm", Name: "a", Version: "1.0.0", Public: true}}
	plan := osv.Build(items)
	w := advisory.OSVVuln{ID: "GHSA-wwww-wwww-wwww", Withdrawn: true}
	got, _ := Packages(plan, osv.Result{Vulns: map[osv.Query][]string{{Ecosystem: "npm", Name: "a", Version: "1.0.0"}: {w.ID}}, Details: map[string]advisory.OSVVuln{w.ID: w}}, nil, items)
	if len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}

// A package's finding is one record for every copy, so it names the affected ones: a set-aside
// ends when another copy is affected (the set-aside plan).
func TestPackagePlaces(t *testing.T) {
	py := func(version, source string) inventory.Item {
		return inventory.Item{Kind: inventory.KindPackage, Ecosystem: "PyPI", Name: "pytest", Version: version, Source: source, Public: true}
	}
	private := py("8.4.2", `C:\private`)
	private.Public = false
	other := py("8.4.2", `C:\other`)
	other.Name = "pytest-cov"
	items := []inventory.Item{py("8.4.2", `C:\b`), py("9.1.1", `C:\c`), py("8.4.2", `C:\a`), py("8.4.2", `C:\a`), private, other}
	q := osv.Query{Ecosystem: "PyPI", Name: "pytest", Version: "8.4.2"}
	res := osv.Result{Vulns: map[osv.Query][]string{q: {"GHSA-aaaa-aaaa-aaaa"}, {Ecosystem: "PyPI", Name: "pytest", Version: "9.1.1"}: {}}}
	got, _ := Packages(osv.Build(items), res, nil, items)
	if len(got) != 1 || !reflect.DeepEqual(got[0].Places, findings.Places{`8.4.2|C:\a`: nil, `8.4.2|C:\b`: nil}) {
		t.Errorf("got %+v", got)
	}
}

func TestPlacesAreOnlyForPackages(t *testing.T) {
	items := []inventory.Item{
		{Kind: inventory.KindMCPServer, Name: "fs", Ecosystem: "npm", Version: "1.0.0", Public: true, Extra: map[string]string{"package": "srv"}},
		{Kind: inventory.KindClaudeCode, Name: "Claude Code", Version: "2.0.0"},
	}
	res := osv.Result{Vulns: map[osv.Query][]string{
		{Ecosystem: "npm", Name: "srv", Version: "1.0.0"}:                       {"GHSA-aaaa-aaaa-aaaa"},
		{Ecosystem: "npm", Name: "@anthropic-ai/claude-code", Version: "2.0.0"}: {"GHSA-bbbb-bbbb-bbbb"},
	}}
	got, _ := Packages(osv.Build(items), res, nil, items)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	for _, f := range got {
		if len(f.Places) != 0 {
			t.Errorf("%s: places %v", f.Item, f.Places)
		}
	}
}

// The real reader, the real matcher and the store: a finding set aside for one project comes back
// when a second project has the same package, wherever that project sorts; a Claude Code worktree of
// the same project is not another project (the set-aside plan's final review, C1).
func TestASecondProjectEndsASetAside(t *testing.T) {
	root := t.TempDir()
	write := func(dir string) {
		p := filepath.Join(root, filepath.FromSlash(dir), "package-lock.json")
		os.MkdirAll(filepath.Dir(p), 0o700)
		os.WriteFile(p, []byte(`{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.20","resolved":"https://registry.npmjs.org/lodash.tgz"}}}`), 0o600)
	}
	when := time.Date(2026, 12, 9, 13, 0, 0, 0, time.UTC)
	s := findings.Store{}
	scan := func() (findings.Changes, *findings.Record) {
		items := inventory.Lockfiles{Roots: []string{root}}.Read(context.Background()).Items
		res := osv.Result{Vulns: map[osv.Query][]string{{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"}: {"GHSA-aaaa-aaaa-aaaa"}}}
		got, _ := Packages(osv.Build(items), res, nil, items)
		when = when.Add(6 * time.Hour)
		c := s.Apply(when, got, func(findings.Record) bool { return false })
		return c, s["GHSA-aaaa-aaaa-aaaa|pkg:npm:lodash"]
	}
	write("mproj")
	if _, r := scan(); r == nil {
		t.Fatal("no finding")
	}
	for _, c := range []struct {
		dir  string
		ends bool
	}{{"mproj/.claude/worktrees/some-task", false}, {"zproj", true}, {"aproj", true}} {
		if _, err := s.SetAside([]string{findings.UrgentID("GHSA-aaaa-aaaa-aaaa|pkg:npm:lodash")}, "", when); err != nil {
			t.Fatal(err)
		}
		write(c.dir)
		if _, r := scan(); r.IsSetAside(when) == c.ends {
			t.Errorf("%s: set aside %v", c.dir, !c.ends)
		}
	}
	// A project or worktree that goes away changes nothing.
	if _, err := s.SetAside([]string{findings.UrgentID("GHSA-aaaa-aaaa-aaaa|pkg:npm:lodash")}, "", when); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"aproj", "mproj/.claude"} {
		os.RemoveAll(filepath.Join(root, filepath.FromSlash(dir)))
		if _, r := scan(); !r.IsSetAside(when) {
			t.Errorf("%s removed: it came back", dir)
		}
	}
}

// Self-check plan, Task 4 (to-do 2026-12-11): Go's standard library in the scanner's own build and in
// an installed Go are two findings, each saying what to do about its own copy.
func goStdlibItems() []inventory.Item {
	return []inventory.Item{
		{Kind: inventory.KindGoStdlib, Name: "stdlib", Ecosystem: "Go", Version: "1.27.4", Public: true,
			Source: "the scanner's own build", Extra: map[string]string{"where": "self", "reader": "self_build"}},
		{Kind: inventory.KindGoStdlib, Name: "stdlib", Ecosystem: "Go", Version: "1.27.4", Public: true,
			Source: `C:\Program Files\Go`, Extra: map[string]string{"where": "installed", "root": `C:\Program Files\Go`, "reader": "go_install"}},
	}
}

// Review Focus 5: OSV down is never "nothing found" for Go's standard library.
func TestStdlibNotCheckedWhenOSVDown(t *testing.T) {
	items := goStdlibItems()
	plan := osv.Build(items)
	q := osv.Query{Ecosystem: "Go", Name: "stdlib", Version: "1.27.4"}
	got, cov := Packages(plan, osv.Result{NotChecked: map[osv.Query]bool{q: true}}, nil, items)
	if len(got) != 0 {
		t.Fatalf("findings %+v, want none", got)
	}
	if cov[0].Area != "code_dependencies" || cov[0].Status == "checked" || len(cov[0].Causes) == 0 {
		t.Errorf("coverage %+v, want code dependencies not fully checked", cov[0])
	}
	if cov[1].Status != StatusNotPresent {
		t.Errorf("AI tooling %+v: the standard library is not AI tooling", cov[1])
	}
}

// A module built into the scanner names the reader that found it (self_build), not lockfiles.
func TestSelfBuildModuleNamesItsReader(t *testing.T) {
	items := []inventory.Item{{Kind: inventory.KindPackage, Ecosystem: "Go", Name: "golang.org/x/sys", Version: "v0.40.0", Public: true,
		Source: "the scanner's own build", Extra: map[string]string{"reader": "self_build"}}}
	plan := osv.Build(items)
	q := osv.Query{Ecosystem: "Go", Name: "golang.org/x/sys", Version: "v0.40.0"}
	got, _ := Packages(plan, osv.Result{Vulns: map[osv.Query][]string{q: {"GO-2099-0001"}}}, nil, items)
	if len(got) != 1 || got[0].Reader != "self_build" {
		t.Fatalf("findings %+v, want one naming self_build", got)
	}
}

// Without its detail an advisory's fix is unknown, which is not the same as "no fix is listed".
func TestDetailNotReadIsSaid(t *testing.T) {
	items := []inventory.Item{{Kind: inventory.KindPackage, Ecosystem: "npm", Name: "a", Version: "1.0.0", Public: true}}
	res := osv.Result{Vulns: map[osv.Query][]string{{Ecosystem: "npm", Name: "a", Version: "1.0.0"}: {"GHSA-zzzz-zzzz-zzzz"}}, DetailsMissing: 1}
	got, _ := Packages(osv.Build(items), res, nil, items)
	if len(got) != 1 || !got[0].DetailMissing || got[0].Do != "The advisory's details could not be read, so its fix is not known yet: the next scan tries again" {
		t.Fatalf("detail not read: %+v", got)
	}
	res.Details = map[string]advisory.OSVVuln{"GHSA-zzzz-zzzz-zzzz": {ID: "GHSA-zzzz-zzzz-zzzz"}}
	res.DetailsMissing = 0
	got, _ = Packages(osv.Build(items), res, nil, items)
	if len(got) != 1 || got[0].DetailMissing || got[0].Do != "No fixed version is listed yet: see the advisory" {
		t.Fatalf("detail read, no fix in it: %+v", got)
	}
}
